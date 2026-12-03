/*
 * Wazuh Inventory Harvester - Mirror completeness
 * Copyright (C) 2015, Wazuh Inc.
 * November 30, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _MIRROR_COMPLETENESS_HPP
#define _MIRROR_COMPLETENESS_HPP

#include "../common/fullSyncRequester.hpp"
#include "chainOfResponsability.hpp"
#include "indexerConnector.hpp"
#include "loggerHelper.h"
#include "socketDBWrapper.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

/**
 * @brief Guards the index sync. The index sync deletes every document of the agent that the local mirror does not
 * hold, and the mirror is only filled by the events this node receives: when wazuh-db already matches the agent, the
 * agent sends nothing else, so a partial mirror would cut the index down for good. When the mirror lacks items
 * wazuh-db has, the index sync is skipped; when they are still missing one session later, the agent is asked to
 * resend its full state, which fills the mirror and the index.
 *
 * The handler runs on the event thread and only hands the connector a guard; the check itself runs on the sync
 * worker of the component's connector, once the request has passed the connector's rate limit and right before the
 * reconciliation. So the event thread never waits for wazuh-db, nothing is read for a sync that would not run, and
 * the components compare their mirrors in parallel; the wazuh-db reads take turns on the one client. The guards of
 * every component share this object's state.
 */
template<typename TContext, typename TIndexerConnector = IndexerConnector, typename TSocketDBWrapper = SocketDBWrapper>
class MirrorCompleteness final : public AbstractHandler<std::shared_ptr<TContext>>
{
    using Sender = std::function<void(std::string_view, const std::string&)>;
    using Type = typename TContext::AffectedComponentType;
    using Items = std::unordered_set<std::string>;

    // wazuh-db answers in milliseconds; a slow wazuh-db is given up quickly and the checks pause for a while instead
    // of holding the component's reconciliations, and the agent's sync-in-progress mark, for long. The budget covers
    // the whole read of an agent's IDs, every page included, not each answer.
    static constexpr std::chrono::seconds WDB_TIMEOUT {5};
    static constexpr std::chrono::seconds WDB_COOLDOWN {60};
    // A wazuh-db answer is one socket message (OS_MAXSTR, 64 KiB), so the IDs are read in pages ordered by rowid:
    // each page is an indexed seek, not a scan and a sort of the table, so a check costs the table once however
    // many pages it takes. The page is sized for 40-byte IDs with room to spare; a page that still overflows is
    // cut and read again.
    static constexpr std::size_t WDB_PAGE {400};
    static constexpr std::size_t WDB_MIN_PAGE {25};
    static constexpr std::size_t LOGGED_ITEMS {10};

    // What the check needs from the integrity check it guards, copied: it runs later, on another thread.
    struct Check
    {
        Type type;
        std::string agentId;
        std::string_view table;
        std::string_view column;
        std::string_view keys;
        int64_t session;
        std::string begin;
        std::string end;
        std::string attributesType;
    };

    // The last session that found the mirror short, with the connector's applied count then and the items missing.
    struct Sighting
    {
        int64_t session;
        std::uint64_t applied;
        Items missing;
    };

    const std::map<Type, std::unique_ptr<TIndexerConnector>, std::less<>>& m_indexerConnectorInstances;
    TSocketDBWrapper& m_db;
    Sender m_sender;
    const std::chrono::milliseconds m_budget;
    // The wazuh-db reads of every component take turns on the one client, and the cooldown goes with them. Never
    // held together with the state mutex.
    std::mutex m_dbMutex;
    std::chrono::steady_clock::time_point m_cooldownUntil {};
    // The state, keyed by agent and component, shared by the sync workers and, for the latest sessions, the event
    // thread: held for the updates and across the request to the agent (a local socket send bounded to 1 s), never
    // across the wazuh-db reads.
    std::mutex m_stateMutex;
    std::unordered_map<std::string, int64_t> m_latest;
    std::unordered_map<std::string, Sighting> m_seen;
    std::unordered_map<std::string, int64_t> m_requested;

    // What the element builders need from a wazuh-db row to make it a document: the table, the column that becomes
    // the document ID and, where the builder rejects rows on other fields, those fields as one SQL expression that
    // is empty when they all are (the service builder needs the service ID; the browser extension builder, any of
    // the key fields). A row without them never becomes a document and must not be waited for.
    struct Source
    {
        std::string_view table;
        std::string_view column;
        std::string_view keys;
    };

    static Source source(Type type)
    {
        switch (type)
        {
            case Type::Package: return {"sys_programs", "item_id", ""};
            case Type::Process: return {"sys_processes", "pid", ""};
            case Type::System: return {"sys_osinfo", "os_name", ""};
            case Type::Port: return {"sys_ports", "item_id", ""};
            case Type::Hotfix: return {"sys_hotfixes", "hotfix", ""};
            case Type::Hardware: return {"sys_hwinfo", "board_serial", ""};
            case Type::NetProto: return {"sys_netproto", "item_id", ""};
            case Type::NetIface: return {"sys_netiface", "item_id", ""};
            case Type::NetworkAddress: return {"sys_netaddr", "item_id", ""};
            case Type::User: return {"sys_users", "user_name", ""};
            case Type::Group: return {"sys_groups", "group_name", ""};
            case Type::BrowserExtension:
                return {"sys_browser_extensions",
                        "item_id",
                        "COALESCE(browser_name, '') || COALESCE(user_id, '') || COALESCE(browser_profile_path, '') || "
                        "COALESCE(package_name, '') || COALESCE(package_version, '')"};
            case Type::Service: return {"sys_services", "item_id", "COALESCE(service_id, '')"};
            default: return {};
        }
    }

    // The item part of the document ID for a wazuh-db row, as the element builders derive it: the hardware builder
    // maps an empty serial to "unknown", the system builder accepts an empty name, the process builder parses the
    // pid as a number, every other builder rejects an empty ID or, where `keys` is read, empty key fields. Such a
    // row never becomes a document.
    static std::optional<std::string> docItem(Type type, const nlohmann::json& row)
    {
        const auto& id = row.at("id");
        std::string value = id.is_string() ? id.template get<std::string>() : id.dump();
        if (value.empty())
        {
            if (type == Type::Hardware)
            {
                return "unknown";
            }
            if (type != Type::System)
            {
                return std::nullopt;
            }
        }
        else if (type == Type::Process &&
                 !std::all_of(value.begin(), value.end(), [](const unsigned char c) { return std::isdigit(c); }))
        {
            return std::nullopt;
        }
        if (const auto keys = row.find("keys");
            keys != row.end() && keys->is_string() && keys->template get_ref<const std::string&>().empty())
        {
            return std::nullopt;
        }
        return value;
    }

    // Every value of the ID column, as text, in wazuh-db for the agent, in rowid order, with the key fields where
    // the builder needs them. std::nullopt when the wazuh-db client has been closed (the module is stopping): its
    // query returns nothing instead of answering.
    std::optional<std::vector<nlohmann::json>> wdbRows(std::string_view agentId, const Source& from)
    {
        std::vector<nlohmann::json> rows;
        std::optional<int64_t> last;
        std::size_t pageSize {WDB_PAGE};
        const auto deadline = std::chrono::steady_clock::now() + m_budget;
        while (true)
        {
            std::string query {"agent "};
            query.append(agentId)
                .append(" sql SELECT rowid, COALESCE(CAST(")
                .append(from.column)
                .append(" AS TEXT), '') AS id");
            if (!from.keys.empty())
            {
                query.append(", ").append(from.keys).append(" AS keys");
            }
            query.append(" FROM ").append(from.table);
            if (last.has_value())
            {
                query.append(" WHERE rowid > ").append(std::to_string(*last));
            }
            query.append(" ORDER BY rowid LIMIT ").append(std::to_string(pageSize));

            const auto remaining =
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (remaining <= std::chrono::milliseconds::zero())
            {
                throw std::runtime_error("DB query timed out: the " + std::to_string(m_budget.count()) +
                                         " ms budget of the check ran out after " + std::to_string(rows.size()) +
                                         " rows");
            }
            nlohmann::json page;
            try
            {
                m_db.query(query, page, remaining);
            }
            catch (const std::runtime_error& e)
            {
                // wazuh-db cuts an answer at OS_MAXSTR, which leaves unparseable JSON: read fewer rows.
                if (std::string_view(e.what()).find("Error parsing JSON") == std::string_view::npos ||
                    pageSize <= WDB_MIN_PAGE)
                {
                    throw;
                }
                pageSize /= 4;
                continue;
            }
            if (page.is_null())
            {
                return std::nullopt;
            }
            if (!page.is_array())
            {
                throw std::runtime_error("Unexpected wazuh-db response: " + page.dump());
            }
            for (const auto& row : page)
            {
                rows.emplace_back(row);
            }
            if (page.size() < pageSize)
            {
                return rows;
            }
            last = rows.back().at("rowid").template get<int64_t>();
        }
    }

    static std::string sample(const Items& items)
    {
        std::string text;
        std::size_t listed {0};
        for (const auto& item : items)
        {
            if (listed++ == LOGGED_ITEMS)
            {
                text.append("...");
                break;
            }
            text.append(listed > 1 ? ", " : "").append(item);
        }
        return text;
    }

    // The check: whether the connector may reconcile the agent's documents. Runs on the connector's sync worker.
    bool allows(const TIndexerConnector& connector, const Check& check)
    {
        const auto& agentId = check.agentId;
        const auto table = check.table.data();
        const auto key = agentId + ":" + std::string(check.table);
        const auto session = check.session;
        {
            // The sync worker runs behind the event thread, so this check may belong to a session the agent has
            // already left; a request with an old session id would make the agent serve it and drop the answers of
            // the live one. The check of the latest session decides, so this one reads nothing.
            std::scoped_lock lock {m_stateMutex};
            if (const auto latest = m_latest.find(key); latest != m_latest.end() && latest->second != session)
            {
                logDebug1(LOGGER_DEFAULT_TAG,
                          "Mirror check of agent '%s', '%s', for session %lld superseded by session %lld: skipped.",
                          agentId.c_str(),
                          table,
                          static_cast<long long>(session),
                          static_cast<long long>(latest->second));
                return false;
            }
        }

        const auto started = std::chrono::steady_clock::now();
        const auto mirror = connector.agentDocumentIds(agentId);
        if (!mirror.has_value())
        {
            return true;
        }

        std::vector<std::string> wdbIds;
        {
            // One wazuh-db client, so the reads take turns under the lock, and the cooldown is checked right before
            // each one: a read queued behind a timeout skips at once instead of waiting for its own.
            std::scoped_lock lock {m_dbMutex};
            // Without the wazuh-db IDs the mirror cannot be trusted, and a sync on an unverified mirror deletes.
            if (std::chrono::steady_clock::now() < m_cooldownUntil)
            {
                logDebug1(LOGGER_DEFAULT_TAG,
                          "wazuh-db timed out recently: index sync of agent '%s' skipped until the next check.",
                          agentId.c_str());
                return false;
            }

            try
            {
                const auto rows = wdbRows(agentId, Source {check.table, check.column, check.keys});
                if (!rows.has_value())
                {
                    logDebug1(LOGGER_DEFAULT_TAG,
                              "wazuh-db client closed: index sync of agent '%s' skipped.",
                              agentId.c_str());
                    return false;
                }
                for (const auto& row : *rows)
                {
                    if (auto item = docItem(check.type, row); item.has_value())
                    {
                        wdbIds.emplace_back(std::move(*item));
                    }
                }
            }
            catch (const std::exception& e)
            {
                if (std::string_view(e.what()).find("timed out") != std::string_view::npos)
                {
                    m_cooldownUntil = std::chrono::steady_clock::now() + WDB_COOLDOWN;
                }
                logWarn(LOGGER_DEFAULT_TAG,
                        "Unable to read the '%s' items of agent '%s' from wazuh-db: index sync skipped until the "
                        "next check. %s",
                        table,
                        agentId.c_str(),
                        e.what());
                return false;
            }
        }

        const auto agentPrefix = agentId + "_";
        Items missing;
        for (const auto& id : wdbIds)
        {
            if (mirror->count(agentPrefix + id) == 0)
            {
                missing.insert(id);
            }
        }

        logDebug2(LOGGER_DEFAULT_TAG,
                  "Mirror check of agent '%s', '%s': %zu wazuh-db items, %zu mirror documents, %zu missing, %.1f ms.",
                  agentId.c_str(),
                  table,
                  wdbIds.size(),
                  mirror->size(),
                  missing.size(),
                  std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - started).count());

        std::unique_lock lock {m_stateMutex};
        if (missing.empty())
        {
            m_seen.erase(key);
            m_requested.erase(key);
            return true;
        }

        if (const auto requested = m_requested.find(key);
            requested != m_requested.end() && requested->second == session)
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Local mirror lacks %zu of the %zu '%s' items of agent '%s', resync already requested for "
                      "session %lld: index sync skipped.",
                      missing.size(),
                      wdbIds.size(),
                      table,
                      agentId.c_str(),
                      static_cast<long long>(session));
            return false;
        }

        // The mirror and wazuh-db are fed by two paths that race: the events of the scan behind this check may be
        // queued in the connector or still on their way, and a deletion can reach the mirror before wazuh-db. So an
        // item is asked for only when it is still missing one session later, with wazuh-db still holding it: by
        // then the scan interval has let the events of the previous scan through. Items that go missing at every
        // session (a table that changes at every scan) are never asked for; a backlog longer than an interval can
        // cost one resend the agent did not need. A connector that applied nothing in a whole interval with writes
        // still queued (indexer unavailable) could not apply a resend either, so none is asked for until it moves.
        const auto applied = connector.appliedMirrorWrites();
        const auto seen = m_seen.find(key);
        if (seen == m_seen.end() || seen->second.session == session)
        {
            m_seen[key] = Sighting {session, applied, missing};
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Local mirror lacks %zu of the %zu '%s' items of agent '%s' (session %lld): index sync "
                      "skipped; a resend is asked for if they are still missing next session.",
                      missing.size(),
                      wdbIds.size(),
                      table,
                      agentId.c_str(),
                      static_cast<long long>(session));
            return false;
        }
        if (applied == seen->second.applied && connector.pendingMirrorWrites() > 0)
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Local mirror lacks %zu of the %zu '%s' items of agent '%s', writes still queued and none "
                      "applied since the last check (%llu): index sync skipped until the next check.",
                      missing.size(),
                      wdbIds.size(),
                      table,
                      agentId.c_str(),
                      static_cast<unsigned long long>(applied));
            return false;
        }

        Items still;
        for (const auto& item : missing)
        {
            if (seen->second.missing.count(item) > 0)
            {
                still.insert(item);
            }
        }
        if (still.empty())
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Local mirror lacks %zu of the %zu '%s' items of agent '%s', none of them missing in session "
                      "%lld: index sync skipped; a resend is asked for if they are still missing next session.",
                      missing.size(),
                      wdbIds.size(),
                      table,
                      agentId.c_str(),
                      static_cast<long long>(seen->second.session));
            seen->second = Sighting {session, applied, missing};
            return false;
        }

        // The reads above took time, and a newer session may have arrived meanwhile: its own check decides. The
        // request goes out under the state lock, so no session can slip in between this check and the send.
        if (const auto latest = m_latest.find(key); latest != m_latest.end() && latest->second != session)
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Local mirror lacks %zu of the %zu '%s' items of agent '%s' in session %lld, superseded by "
                      "session %lld while reading wazuh-db: index sync skipped.",
                      missing.size(),
                      wdbIds.size(),
                      table,
                      agentId.c_str(),
                      static_cast<long long>(session),
                      static_cast<long long>(latest->second));
            return false;
        }

        const nlohmann::json range {{"begin", check.begin}, {"end", check.end}, {"id", session}};
        std::string message {check.attributesType};
        message.append(" dbsync no_data ").append(range.dump());

        try
        {
            m_sender(agentId, message);
            m_requested[key] = session;
            // The resend itself takes a session to land: the next sighting starts over.
            m_seen.erase(key);
            lock.unlock();
            logWarn(LOGGER_DEFAULT_TAG,
                    "Local mirror lacks %zu of the %zu '%s' items wazuh-db has for agent '%s', %zu of them since the "
                    "previous session: index sync skipped, full resync requested.",
                    missing.size(),
                    wdbIds.size(),
                    table,
                    agentId.c_str(),
                    still.size());
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Items of agent '%s' missing from the '%s' mirror: %s.",
                      agentId.c_str(),
                      table,
                      sample(still).c_str());
        }
        catch (const std::exception& e)
        {
            logWarn(LOGGER_DEFAULT_TAG,
                    "Local mirror lacks %zu of the %zu '%s' items wazuh-db has for agent '%s': index sync skipped, "
                    "full resync request failed: %s",
                    missing.size(),
                    wdbIds.size(),
                    table,
                    agentId.c_str(),
                    e.what());
        }

        return false;
    }

public:
    // LCOV_EXCL_START
    ~MirrorCompleteness() = default;

    explicit MirrorCompleteness(
        const std::map<Type, std::unique_ptr<TIndexerConnector>, std::less<>>& indexerConnectorInstances,
        TSocketDBWrapper& db,
        Sender sender = FullSyncRequester::send,
        std::chrono::milliseconds budget = WDB_TIMEOUT)
        : m_indexerConnectorInstances(indexerConnectorInstances)
        , m_db(db)
        , m_sender(std::move(sender))
        , m_budget(budget)
    {
    }
    // LCOV_EXCL_STOP

    /**
     * @brief Asks the component's connector to sync the agent, guarded by the check, and ends the chain. A component
     * without a connector or a wazuh-db table passes to the next step.
     *
     * @param data Context.
     * @return std::shared_ptr<TContext> Abstract handler.
     */
    std::shared_ptr<TContext> handleRequest(std::shared_ptr<TContext> data) override
    {
        const auto it = m_indexerConnectorInstances.find(data->affectedComponentType());
        const auto from = source(data->affectedComponentType());
        if (it == m_indexerConnectorInstances.end() || from.table.empty())
        {
            return AbstractHandler<std::shared_ptr<TContext>>::handleRequest(std::move(data));
        }

        Check check {data->affectedComponentType(),
                     std::string {data->agentId()},
                     from.table,
                     from.column,
                     from.keys,
                     data->syncSessionId(),
                     std::string {data->syncRangeBegin()},
                     std::string {data->syncRangeEnd()},
                     std::string {data->syncAttributesType()}};
        {
            std::scoped_lock lock {m_stateMutex};
            m_latest[check.agentId + ":" + std::string(from.table)] = check.session;
        }
        const auto* connector = it->second.get();
        const auto agentId = check.agentId;
        // The connector outlives its workers, and the guards run on them, so the raw pointer is safe there.
        it->second->sync(agentId,
                         [this, connector, check = std::move(check)](const std::string&)
                         { return allows(*connector, check); });
        return nullptr;
    }
};

#endif // _MIRROR_COMPLETENESS_HPP
