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
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

/**
 * @brief Guards the index sync. The index sync deletes every document of the agent that the local mirror does not
 * hold, and the mirror is only filled by the events this node receives: when wazuh-db already matches the agent, the
 * agent sends nothing else, so a partial mirror would cut the index down for good. The check hands the index sync the
 * documents of the items wazuh-db has and the mirror lacks, which it does not delete; when those items are still
 * missing one session later, the agent is asked to resend its full state, which fills the mirror and the index.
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
    using Clock = std::chrono::steady_clock;

    // wazuh-db answers in milliseconds; a slow wazuh-db is given up quickly and the checks pause for a while instead
    // of holding the component's reconciliations, and the agent's sync-in-progress mark, for long. The budget covers
    // the wait for the wazuh-db client and the whole read of an agent's IDs, every page included.
    static constexpr std::chrono::seconds WDB_TIMEOUT {5};
    static constexpr std::chrono::seconds WDB_COOLDOWN {60};
    static constexpr std::chrono::seconds BUSY_WARNING_INTERVAL {60};
    // A wazuh-db answer is one socket message (OS_MAXSTR, 64 KiB), so the IDs are read in pages ordered by rowid:
    // each page is an indexed seek, not a scan and a sort of the table, so a check costs the table once however
    // many pages it takes. The page is sized for 40-byte IDs with room to spare; a page that still overflows is
    // cut and read again.
    static constexpr std::size_t WDB_PAGE {400};
    static constexpr std::size_t WDB_MIN_PAGE {25};
    static constexpr std::size_t LOGGED_ITEMS {10};
    // Each resend that leaves the items missing doubles the checks before the next one (2, 4, 8, 16, then 32), and
    // from the third one on the items are reported as never reaching the mirror.
    static constexpr unsigned MAX_BACKOFF {4};
    static constexpr unsigned UNANSWERED_RESENDS {3};
    // The state of an agent this node no longer checks (moved to another node, or removed without the event reaching
    // this module) is dropped after this long without a check.
    static constexpr std::chrono::hours STATE_TTL {24 * 7};
    static constexpr std::chrono::hours SWEEP_INTERVAL {1};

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

    // The last check that found the mirror short: its session, the connector's applied count and queue size then,
    // the items missing, and in how many checks in a row they have been missing.
    struct Sighting
    {
        int64_t session;
        std::uint64_t applied;
        std::size_t pending;
        Items missing;
        unsigned checks;
        Clock::time_point at;
    };

    // The last resend asked for, and how many were asked for in a row without the mirror filling.
    struct Request
    {
        int64_t session;
        unsigned attempts;
        Clock::time_point at;
    };

    struct Latest
    {
        int64_t session;
        Clock::time_point at;
    };

    const std::map<Type, std::unique_ptr<TIndexerConnector>, std::less<>>& m_indexerConnectorInstances;
    TSocketDBWrapper& m_db;
    Sender m_sender;
    const std::chrono::milliseconds m_budget;
    // The wazuh-db reads of every component take turns on the one client, and the cooldown goes with them.
    std::timed_mutex m_dbMutex;
    Clock::time_point m_cooldownUntil {};
    // The session each agent and component is in, set by the event thread. Taken alone and never held across a read
    // or a send, so the event thread never waits for either.
    std::mutex m_latestMutex;
    std::unordered_map<std::string, Latest> m_latest;
    // The sightings and requests, keyed by agent and component, shared by the sync workers. Never held across a read
    // or a send; m_latestMutex may be taken under it, never the other way round.
    std::mutex m_stateMutex;
    std::unordered_map<std::string, Sighting> m_seen;
    std::unordered_map<std::string, Request> m_requested;
    Clock::time_point m_nextSweep {};
    std::optional<Clock::time_point> m_busyWarnedAt;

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
    // maps an empty serial to "unknown", the system builder accepts an empty name, the process builder converts the
    // pid with std::stoull, every other builder rejects an empty ID or, where `keys` is read, empty key fields. Such
    // a row never becomes a document.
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
        else if (type == Type::Process)
        {
            try
            {
                static_cast<void>(std::stoull(value));
            }
            catch (const std::exception&)
            {
                return std::nullopt;
            }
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
    std::optional<std::vector<nlohmann::json>>
    wdbRows(std::string_view agentId, const Source& from, Clock::time_point deadline)
    {
        std::vector<nlohmann::json> rows;
        std::optional<int64_t> last;
        std::size_t pageSize {WDB_PAGE};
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

            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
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

    // The item IDs wazuh-db holds for the agent that can become documents, or std::nullopt when they cannot be read:
    // without them the mirror cannot be trusted, and a sync on an unverified mirror deletes.
    std::optional<std::vector<std::string>> wdbIds(const Check& check)
    {
        const auto& agentId = check.agentId;
        const auto table = check.table.data();
        // The wait for the one client counts against the budget: when the reads queue up for longer, the check is
        // skipped instead of holding the worker, and the component's sync queue, behind them.
        const auto deadline = Clock::now() + m_budget;
        std::unique_lock lock {m_dbMutex, deadline};
        if (!lock.owns_lock())
        {
            warnBusy();
            return std::nullopt;
        }
        // Checked right before each read: a read queued behind a timeout skips at once instead of waiting for its own.
        if (Clock::now() < m_cooldownUntil)
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "wazuh-db timed out recently: index sync of agent '%s' skipped until the next check.",
                      agentId.c_str());
            return std::nullopt;
        }

        try
        {
            const auto rows = wdbRows(agentId, Source {check.table, check.column, check.keys}, deadline);
            if (!rows.has_value())
            {
                logDebug1(
                    LOGGER_DEFAULT_TAG, "wazuh-db client closed: index sync of agent '%s' skipped.", agentId.c_str());
                return std::nullopt;
            }
            std::vector<std::string> ids;
            ids.reserve(rows->size());
            for (const auto& row : *rows)
            {
                if (auto item = docItem(check.type, row); item.has_value())
                {
                    ids.emplace_back(std::move(*item));
                }
            }
            return ids;
        }
        catch (const std::exception& e)
        {
            const std::string_view reason {e.what()};
            if (reason.find("Agent not found") != std::string_view::npos)
            {
                // Not in this node's global.db yet (enrolled, the master's agent sync still on its way), or removed
                // with a sync still queued: expected, as for analysisd.
                logDebug1(LOGGER_DEFAULT_TAG,
                          "Agent '%s' is not in this node's global.db: index sync skipped until the next check.",
                          agentId.c_str());
                return std::nullopt;
            }
            if (reason.find("timed out") != std::string_view::npos)
            {
                m_cooldownUntil = Clock::now() + WDB_COOLDOWN;
            }
            logWarn(LOGGER_DEFAULT_TAG,
                    "Unable to read the '%s' items of agent '%s' from wazuh-db: index sync skipped until the next "
                    "check. %s",
                    table,
                    agentId.c_str(),
                    e.what());
            return std::nullopt;
        }
    }

    void warnBusy()
    {
        {
            std::scoped_lock lock {m_stateMutex};
            const auto now = Clock::now();
            if (m_busyWarnedAt.has_value() && now - *m_busyWarnedAt < BUSY_WARNING_INTERVAL)
            {
                return;
            }
            m_busyWarnedAt = now;
        }
        logWarn(LOGGER_DEFAULT_TAG,
                "The wazuh-db reads of the inventory mirror checks are queued for longer than %lld ms: index syncs "
                "are skipped until they catch up.",
                static_cast<long long>(m_budget.count()));
    }

    // The session of a newer integrity check of the same agent and component, if one has arrived since `session`.
    std::optional<int64_t> newerSession(const std::string& key, int64_t session)
    {
        std::scoped_lock lock {m_latestMutex};
        if (const auto latest = m_latest.find(key); latest != m_latest.end() && latest->second.session != session)
        {
            return latest->second.session;
        }
        return std::nullopt;
    }

    // Caller holds m_stateMutex.
    void sweep(Clock::time_point now)
    {
        if (now < m_nextSweep)
        {
            return;
        }
        m_nextSweep = now + SWEEP_INTERVAL;
        const auto expired = [limit = now - STATE_TTL](const auto& entry)
        {
            return entry.second.at < limit;
        };
        const auto drop = [&expired](auto& map)
        {
            for (auto it = map.begin(); it != map.end();)
            {
                it = expired(*it) ? map.erase(it) : std::next(it);
            }
        };
        drop(m_seen);
        drop(m_requested);
        std::scoped_lock lock {m_latestMutex};
        drop(m_latest);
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

    // The check: whether the connector may reconcile the agent's documents, and which ones it must keep. Runs on the
    // connector's sync worker.
    std::optional<Items> allows(const TIndexerConnector& connector, const Check& check)
    {
        const auto& agentId = check.agentId;
        const auto table = check.table.data();
        const auto key = agentId + ":" + std::string(check.table);
        const auto session = check.session;

        // The sync worker runs behind the event thread, so this check may belong to a session the agent has already
        // left; a request with an old session id would make the agent serve it and drop the answers of the live one.
        // The check of the latest session decides, so this one reads nothing.
        if (const auto latest = newerSession(key, session); latest.has_value())
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Mirror check of agent '%s', '%s', for session %lld superseded by session %lld: skipped.",
                      agentId.c_str(),
                      table,
                      static_cast<long long>(session),
                      static_cast<long long>(*latest));
            return std::nullopt;
        }

        const auto started = Clock::now();
        const auto mirror = connector.agentDocumentIds(agentId);
        if (!mirror.has_value())
        {
            return Items {};
        }

        const auto ids = wdbIds(check);
        if (!ids.has_value())
        {
            return std::nullopt;
        }

        const auto agentPrefix = agentId + "_";
        Items missing;
        Items keep;
        for (const auto& id : *ids)
        {
            if (auto document = agentPrefix + id; mirror->count(document) == 0)
            {
                keep.insert(std::move(document));
                missing.insert(id);
            }
        }

        logDebug2(LOGGER_DEFAULT_TAG,
                  "Mirror check of agent '%s', '%s': %zu wazuh-db items, %zu mirror documents, %zu missing, %.1f ms.",
                  agentId.c_str(),
                  table,
                  ids->size(),
                  mirror->size(),
                  missing.size(),
                  std::chrono::duration<double, std::milli>(Clock::now() - started).count());

        unsigned attempts {0};
        std::size_t persistent {0};
        {
            std::scoped_lock lock {m_stateMutex};
            const auto now = Clock::now();
            sweep(now);
            if (missing.empty())
            {
                m_seen.erase(key);
                m_requested.erase(key);
                return keep;
            }

            const auto requested = m_requested.find(key);
            if (requested != m_requested.end())
            {
                if (requested->second.session == session)
                {
                    logDebug1(LOGGER_DEFAULT_TAG,
                              "Local mirror lacks %zu of the %zu '%s' items of agent '%s', resync already requested "
                              "for session %lld: their documents are kept.",
                              missing.size(),
                              ids->size(),
                              table,
                              agentId.c_str(),
                              static_cast<long long>(session));
                    return keep;
                }
                attempts = requested->second.attempts;
                requested->second.at = now;
            }

            // The mirror and wazuh-db are fed by two paths that race: the events of the scan behind this check may be
            // queued in the connector or still on their way, and a deletion can reach the mirror before wazuh-db. So
            // an item is asked for only when it is still missing one session later, with wazuh-db still holding it:
            // by then the scan interval has let the events of the previous scan through. Items that go missing at
            // every session (a table that changes at every scan) are never asked for.
            const auto applied = connector.appliedMirrorWrites();
            const auto pending = connector.pendingMirrorWrites();
            const auto seen = m_seen.find(key);
            if (seen == m_seen.end() || seen->second.session == session)
            {
                m_seen[key] = Sighting {session, applied, pending, missing, 1, now};
                logDebug1(LOGGER_DEFAULT_TAG,
                          "Local mirror lacks %zu of the %zu '%s' items of agent '%s' (session %lld): their documents "
                          "are kept; a resend is asked for if they are still missing next session.",
                          missing.size(),
                          ids->size(),
                          table,
                          agentId.c_str(),
                          static_cast<long long>(session));
                return keep;
            }

            auto& last = seen->second;
            // The connector applies its queue in order: until it has applied as many writes as were queued at the
            // last check, the items missing then may still be among them. And a connector that applied nothing while
            // writes wait (indexer unavailable) could not apply a resend either. An empty queue ends both waits: a
            // batch is counted before it leaves the queue, so the size sampled then may include writes already
            // counted, which the count would never make up for.
            if (pending > 0 && (applied - last.applied < last.pending || applied == last.applied))
            {
                logDebug1(LOGGER_DEFAULT_TAG,
                          "Local mirror lacks %zu of the %zu '%s' items of agent '%s', the writes queued at the last "
                          "check are not all applied yet (%llu of %zu): their documents are kept.",
                          missing.size(),
                          ids->size(),
                          table,
                          agentId.c_str(),
                          static_cast<unsigned long long>(applied - last.applied),
                          last.pending);
                return keep;
            }

            Items still;
            for (const auto& item : missing)
            {
                if (last.missing.count(item) > 0)
                {
                    still.insert(item);
                }
            }
            if (still.empty())
            {
                logDebug1(LOGGER_DEFAULT_TAG,
                          "Local mirror lacks %zu of the %zu '%s' items of agent '%s', none of them missing in session "
                          "%lld: their documents are kept; a resend is asked for if they are still missing next "
                          "session.",
                          missing.size(),
                          ids->size(),
                          table,
                          agentId.c_str(),
                          static_cast<long long>(last.session));
                last = Sighting {session, applied, pending, missing, 1, now};
                return keep;
            }

            // A resend keeps landing for a while: a check that finds fewer of the items missing than the last one
            // does not count towards the next resend. The first comparison after a sighting does not tell, as the
            // sighting may hold items that were only on their way.
            const bool landing =
                requested != m_requested.end() && last.checks > 1 && still.size() < last.missing.size();
            const auto checks = last.checks + (landing ? 0U : 1U);
            const auto needed = 2U << std::min(attempts, MAX_BACKOFF);
            if (checks < needed)
            {
                logDebug1(LOGGER_DEFAULT_TAG,
                          "Local mirror lacks %zu of the %zu '%s' items of agent '%s', %zu of them for %u checks%s: "
                          "their documents are kept; a resend is asked for after %u.",
                          missing.size(),
                          ids->size(),
                          table,
                          agentId.c_str(),
                          still.size(),
                          checks,
                          landing ? ", fewer than at the last check" : "",
                          needed);
                last = Sighting {session, applied, pending, std::move(still), checks, now};
                return keep;
            }
            persistent = still.size();
            m_seen[key].missing = std::move(still);
        }

        // The reads above took time, and a newer session may have arrived meanwhile: its own check decides.
        if (const auto latest = newerSession(key, session); latest.has_value())
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Local mirror lacks %zu of the %zu '%s' items of agent '%s' in session %lld, superseded by "
                      "session %lld while reading wazuh-db: index sync skipped.",
                      missing.size(),
                      ids->size(),
                      table,
                      agentId.c_str(),
                      static_cast<long long>(session),
                      static_cast<long long>(*latest));
            return std::nullopt;
        }

        const nlohmann::json range {{"begin", check.begin}, {"end", check.end}, {"id", session}};
        std::string message {check.attributesType};
        message.append(" dbsync no_data ").append(range.dump());

        try
        {
            m_sender(agentId, message);
        }
        catch (const std::exception& e)
        {
            logWarn(LOGGER_DEFAULT_TAG,
                    "Local mirror lacks %zu of the %zu '%s' items wazuh-db has for agent '%s': their documents are "
                    "kept, full resync request failed: %s",
                    missing.size(),
                    ids->size(),
                    table,
                    agentId.c_str(),
                    e.what());
            return keep;
        }

        Items asked;
        {
            std::scoped_lock lock {m_stateMutex};
            if (const auto seen = m_seen.find(key); seen != m_seen.end())
            {
                asked = std::move(seen->second.missing);
                m_seen.erase(seen);
            }
            // The resend itself takes a session to land: the next sighting starts over.
            m_requested[key] = Request {session, attempts + 1, Clock::now()};
        }

        if (attempts + 1 >= UNANSWERED_RESENDS)
        {
            logWarn(LOGGER_DEFAULT_TAG,
                    "Local mirror still lacks %zu '%s' items wazuh-db has for agent '%s' after %u full resyncs: they "
                    "may never reach the mirror. Their documents are kept; full resync requested again, the next one "
                    "after %u checks.",
                    persistent,
                    table,
                    agentId.c_str(),
                    attempts,
                    2U << std::min(attempts + 1, MAX_BACKOFF));
        }
        else
        {
            logWarn(LOGGER_DEFAULT_TAG,
                    "Local mirror lacks %zu of the %zu '%s' items wazuh-db has for agent '%s', %zu of them since the "
                    "previous session: their documents are kept, full resync requested.",
                    missing.size(),
                    ids->size(),
                    table,
                    agentId.c_str(),
                    persistent);
        }
        logDebug1(LOGGER_DEFAULT_TAG,
                  "Items of agent '%s' missing from the '%s' mirror: %s.",
                  agentId.c_str(),
                  table,
                  sample(asked).c_str());
        return keep;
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
     * @brief Drops what the check keeps for an agent, which the manager has removed.
     *
     * @param agentId Agent ID.
     */
    void forget(std::string_view agentId)
    {
        std::string prefix {agentId};
        prefix += ':';
        const auto drop = [&prefix](auto& map)
        {
            for (auto it = map.begin(); it != map.end();)
            {
                it = it->first.compare(0, prefix.size(), prefix) == 0 ? map.erase(it) : std::next(it);
            }
        };
        std::scoped_lock lock {m_stateMutex};
        drop(m_seen);
        drop(m_requested);
        std::scoped_lock latestLock {m_latestMutex};
        drop(m_latest);
    }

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
            std::scoped_lock lock {m_latestMutex};
            m_latest[check.agentId + ":" + std::string(from.table)] = Latest {check.session, Clock::now()};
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

/**
 * @brief Drops the mirror check's state of an agent the manager has removed, then passes the request on.
 */
template<typename TContext, typename TCheck>
class ForgetMirrorCheckState final : public AbstractHandler<std::shared_ptr<TContext>>
{
    std::shared_ptr<TCheck> m_check;

public:
    // LCOV_EXCL_START
    explicit ForgetMirrorCheckState(std::shared_ptr<TCheck> check) : m_check(std::move(check)) {}
    // LCOV_EXCL_STOP

    /**
     * @brief Forgets the agent and passes the request to the next step.
     *
     * @param data Context.
     * @return std::shared_ptr<TContext> Abstract handler.
     */
    std::shared_ptr<TContext> handleRequest(std::shared_ptr<TContext> data) override
    {
        m_check->forget(data->agentId());
        return AbstractHandler<std::shared_ptr<TContext>>::handleRequest(std::move(data));
    }
};

#endif // _MIRROR_COMPLETENESS_HPP
