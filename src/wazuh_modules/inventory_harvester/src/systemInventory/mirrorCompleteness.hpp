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
#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

/**
 * @brief Runs before IndexSync. The index sync deletes every document of the agent that the local mirror does not
 * hold, and the mirror is only filled by the events this node receives: when wazuh-db already matches the agent, the
 * agent sends nothing else, so a partial mirror would cut the index down for good. When the mirror lacks any of the
 * items wazuh-db has, the index sync is skipped and the agent is asked to resend its full state, which fills the
 * mirror and the index. Runs on the single thread of the event dispatcher.
 */
template<typename TContext, typename TIndexerConnector = IndexerConnector, typename TSocketDBWrapper = SocketDBWrapper>
class MirrorCompleteness final : public AbstractHandler<std::shared_ptr<TContext>>
{
    using Sender = std::function<void(std::string_view, const std::string&)>;

    // wazuh-db answers in milliseconds; the wait runs on the harvester's only event thread, so a slow wazuh-db is
    // given up quickly and the checks pause for a while instead of holding every agent's inventory. The budget
    // covers the whole read of an agent's IDs, every page included, not each answer.
    static constexpr std::chrono::seconds WDB_TIMEOUT {5};
    static constexpr std::chrono::seconds WDB_COOLDOWN {60};
    // A wazuh-db answer is one socket message (OS_MAXSTR, 64 KiB), so the IDs are read in pages ordered by rowid:
    // each page is an indexed seek, not a scan and a sort of the table, so a check costs the table once however
    // many pages it takes. The page is sized for 40-byte IDs with room to spare; a page that still overflows is
    // cut and read again.
    static constexpr std::size_t WDB_PAGE {400};
    static constexpr std::size_t WDB_MIN_PAGE {25};

    const std::map<typename TContext::AffectedComponentType, std::unique_ptr<TIndexerConnector>, std::less<>>&
        m_indexerConnectorInstances;
    TSocketDBWrapper& m_db;
    Sender m_sender;
    const std::chrono::milliseconds m_budget;
    // Sync session the last resync was requested for, per agent and component. A session gets one request: the
    // agent answers it within the session, and a new session with the mirror still short means the request was
    // lost, so it is repeated at the pace of the agent's own scans.
    std::unordered_map<std::string, int64_t> m_requested;
    // Sync session in which the decision was deferred for pending mirror writes, per agent and component, and the
    // connector's applied count at which those writes are known to be in the mirror.
    struct Deferral
    {
        int64_t session;
        std::uint64_t applied;
    };
    std::unordered_map<std::string, Deferral> m_deferred;
    std::chrono::steady_clock::time_point m_cooldownUntil {};

    // wazuh-db table and the column that becomes the document ID (see the element builders).
    static std::pair<std::string_view, std::string_view> source(typename TContext::AffectedComponentType type)
    {
        using Type = typename TContext::AffectedComponentType;
        switch (type)
        {
            case Type::Package: return {"sys_programs", "item_id"};
            case Type::Process: return {"sys_processes", "pid"};
            case Type::System: return {"sys_osinfo", "os_name"};
            case Type::Port: return {"sys_ports", "item_id"};
            case Type::Hotfix: return {"sys_hotfixes", "hotfix"};
            case Type::Hardware: return {"sys_hwinfo", "board_serial"};
            case Type::NetProto: return {"sys_netproto", "item_id"};
            case Type::NetIface: return {"sys_netiface", "item_id"};
            case Type::NetworkAddress: return {"sys_netaddr", "item_id"};
            case Type::User: return {"sys_users", "user_name"};
            case Type::Group: return {"sys_groups", "group_name"};
            case Type::BrowserExtension: return {"sys_browser_extensions", "item_id"};
            case Type::Service: return {"sys_services", "item_id"};
            default: return {};
        }
    }

    // The item part of the document ID for a wazuh-db value, as the element builders derive it: the hardware
    // builder maps an empty serial to "unknown", the system builder accepts an empty name, every other builder
    // rejects an empty ID, so such a row never becomes a document and must not be waited for.
    static std::optional<std::string> docItem(typename TContext::AffectedComponentType type, const nlohmann::json& row)
    {
        using Type = typename TContext::AffectedComponentType;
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
        return value;
    }

    // Every value of the ID column, as text, in wazuh-db for the agent, in rowid order.
    std::vector<nlohmann::json> wdbRows(std::string_view agentId, std::string_view table, std::string_view column)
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
                .append(column)
                .append(" AS TEXT), '') AS id FROM ")
                .append(table);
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

public:
    // LCOV_EXCL_START
    ~MirrorCompleteness() = default;

    explicit MirrorCompleteness(
        const std::map<typename TContext::AffectedComponentType, std::unique_ptr<TIndexerConnector>, std::less<>>&
            indexerConnectorInstances,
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
     * @brief Handles request and passes control to the next step of the chain.
     *
     * @param data Context.
     * @return std::shared_ptr<TContext> Abstract handler.
     */
    std::shared_ptr<TContext> handleRequest(std::shared_ptr<TContext> data) override
    {
        const auto it = m_indexerConnectorInstances.find(data->affectedComponentType());
        const auto [table, column] = source(data->affectedComponentType());
        if (it == m_indexerConnectorInstances.end() || table.empty())
        {
            return AbstractHandler<std::shared_ptr<TContext>>::handleRequest(std::move(data));
        }

        const std::string agentId {data->agentId()};
        const auto mirror = it->second->agentDocumentIds(agentId);
        if (!mirror.has_value())
        {
            return AbstractHandler<std::shared_ptr<TContext>>::handleRequest(std::move(data));
        }

        // Without the wazuh-db IDs the mirror cannot be trusted, and a sync on an unverified mirror deletes.
        if (std::chrono::steady_clock::now() < m_cooldownUntil)
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "wazuh-db timed out recently: index sync of agent '%s' skipped until the next check.",
                      agentId.c_str());
            return nullptr;
        }

        std::vector<std::string> wdbIds;
        try
        {
            for (const auto& row : wdbRows(agentId, table, column))
            {
                if (auto item = docItem(data->affectedComponentType(), row); item.has_value())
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
                    "Unable to read the '%s' items of agent '%s' from wazuh-db: index sync skipped until the next "
                    "check. %s",
                    table.data(),
                    agentId.c_str(),
                    e.what());
            return nullptr;
        }

        const auto agentPrefix = agentId + "_";
        std::size_t missing {0};
        for (const auto& id : wdbIds)
        {
            if (mirror->count(agentPrefix + id) == 0)
            {
                ++missing;
            }
        }

        const auto key = agentId + ":" + std::string(table);
        if (missing == 0)
        {
            m_requested.erase(key);
            m_deferred.erase(key);
            return AbstractHandler<std::shared_ptr<TContext>>::handleRequest(std::move(data));
        }

        // The mirror is written by the connector's own queue, so the events of the scan that preceded this check
        // may not be in it yet while wazuh-db already has them. Decide on the next session instead of asking the
        // agent for a resend it does not need: a scan interval is time enough for the queue to apply them, so the
        // next session asks as long as the connector applied anything in between. A connector that applied
        // nothing in a whole interval (indexer unavailable) could not apply a resend either, so none is asked for
        // until it advances or empties (the applied count moves before the batch leaves the queue, so a check in
        // between records the final count next to a queue about to drain). Progress, not a count, is what is
        // waited for: no mark can be left unreachable by an event the queue dropped or a batch counted twice. The
        // queue is shared by every agent of the component, so a backlog longer than an interval can cost one
        // resend the agent did not need.
        const auto session = data->syncSessionId();
        const auto applied = it->second->appliedMirrorWrites();
        if (const auto deferred = m_deferred.find(key); deferred == m_deferred.end())
        {
            if (const auto pending = it->second->pendingMirrorWrites(); pending > 0)
            {
                m_deferred[key] = Deferral {session, applied};
                logDebug1(LOGGER_DEFAULT_TAG,
                          "Local mirror lacks %zu of the %zu '%s' items of agent '%s' with %zu writes pending: "
                          "index sync skipped until the next check.",
                          missing,
                          wdbIds.size(),
                          table.data(),
                          agentId.c_str(),
                          pending);
                return nullptr;
            }
        }
        else if (deferred->second.session == session ||
                 (applied == deferred->second.applied && it->second->pendingMirrorWrites() > 0))
        {
            deferred->second.applied = applied;
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Local mirror lacks %zu of the %zu '%s' items of agent '%s', writes still queued and none "
                      "applied since the last check (%llu): index sync skipped until the next check.",
                      missing,
                      wdbIds.size(),
                      table.data(),
                      agentId.c_str(),
                      static_cast<unsigned long long>(applied));
            return nullptr;
        }

        if (const auto requested = m_requested.find(key);
            requested != m_requested.end() && requested->second == session)
        {
            logDebug1(LOGGER_DEFAULT_TAG,
                      "Local mirror lacks %zu of the %zu '%s' items of agent '%s', resync already requested for "
                      "session %lld: index sync skipped.",
                      missing,
                      wdbIds.size(),
                      table.data(),
                      agentId.c_str(),
                      static_cast<long long>(session));
            return nullptr;
        }

        const nlohmann::json range {{"begin", data->syncRangeBegin()}, {"end", data->syncRangeEnd()}, {"id", session}};
        std::string message {data->syncAttributesType()};
        message.append(" dbsync no_data ").append(range.dump());

        try
        {
            m_sender(agentId, message);
            m_requested[key] = session;
            // The resend itself queues writes: the next busy session defers again before a repeat is considered.
            m_deferred.erase(key);
            logWarn(LOGGER_DEFAULT_TAG,
                    "Local mirror lacks %zu of the %zu '%s' items wazuh-db has for agent '%s': index sync skipped, "
                    "full resync requested.",
                    missing,
                    wdbIds.size(),
                    table.data(),
                    agentId.c_str());
        }
        catch (const std::exception& e)
        {
            logWarn(LOGGER_DEFAULT_TAG,
                    "Local mirror lacks %zu of the %zu '%s' items wazuh-db has for agent '%s': index sync skipped, "
                    "full resync request failed: %s",
                    missing,
                    wdbIds.size(),
                    table.data(),
                    agentId.c_str(),
                    e.what());
        }

        return nullptr;
    }
};

#endif // _MIRROR_COMPLETENESS_HPP
