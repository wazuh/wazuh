/*
 * Wazuh - Indexer connector.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "HTTPRequest.hpp"
#include "indexerConnector.hpp"
#include "indexerConnectorSyncImpl.hpp"
#include "indexerSession.hpp"
#include "loggerHelper.h"
#include "serverSelector.hpp"

// LCOV_EXCL_START
// Implementation of the facade IndexerConnectorSync
class IndexerConnectorSync::Impl
{
private:
    IndexerConnectorSyncImpl<TServerSelector<HTTPRequest>, HTTPRequest> m_impl;

public:
    Impl(const nlohmann::json& config, LoggingContext logging)
        : m_impl(config, std::move(logging.second), nullptr, nullptr, std::move(logging.first))
    {
    }

    /// Shared-session overload: adopts the session's monitor and transport settings, so this
    /// connector performs no health check and no keystore read of its own.
    Impl(const nlohmann::json& config, const IndexerSession& session, LoggingContext logging)
        : m_impl(config,
                 std::move(logging.second),
                 nullptr,
                 makeSharedSelector(config, session),
                 std::move(logging.first),
                 sessionData(session).m_secureCommunication)
    {
    }

    void deleteByQuery(const std::string& index, const std::string& agentId, const std::string& clusterName)
    {
        m_impl.deleteByQuery(index, agentId, clusterName);
    }

    void executeUpdateByQuery(const std::vector<std::string>& indices, const nlohmann::json& updateQuery)
    {
        m_impl.executeUpdateByQuery(indices, updateQuery);
    }

    nlohmann::json executeSearchQuery(const std::string& index, const nlohmann::json& searchQuery)
    {
        return m_impl.executeSearchQuery(index, searchQuery);
    }

    void executeSearchQueryWithPagination(const std::string& index,
                                          const nlohmann::json& query,
                                          std::function<void(const nlohmann::json&)> onResponse)
    {
        m_impl.executeSearchQueryWithPagination(index, query, onResponse);
    }

    PointInTime
    createPointInTime(const std::vector<std::string>& indices, std::string_view keepAlive, bool expandWildcards = false)
    {
        return m_impl.createPointInTime(indices, keepAlive, expandWildcards);
    }

    void deletePointInTime(const PointInTime& pit)
    {
        m_impl.deletePointInTime(pit);
    }

    nlohmann::json search(const PointInTime& pit,
                          std::size_t size,
                          const nlohmann::json& query,
                          const nlohmann::json& sort,
                          const std::optional<nlohmann::json>& searchAfter = std::nullopt,
                          const std::optional<nlohmann::json>& source = std::nullopt,
                          const std::optional<nlohmann::json>& slice = std::nullopt)
    {
        return m_impl.search(pit, size, query, sort, searchAfter, source, slice);
    }

    void bulkDelete(std::string_view id, std::string_view index)
    {
        m_impl.bulkDelete(id, index);
    }

    void bulkIndex(std::string_view id, std::string_view index, std::string_view data)
    {
        m_impl.bulkIndex(id, index, data);
    }

    void bulkIndex(std::string_view id, std::string_view index, std::string_view data, std::string_view version)
    {
        m_impl.bulkIndex(id, index, data, version);
    }

    void bulkIndex(std::string_view id,
                   std::string_view index,
                   std::string_view data,
                   std::string_view version,
                   UnchangedDocument unchanged)
    {
        m_impl.bulkIndex(id, index, data, version, unchanged);
    }

    void flush()
    {
        m_impl.flush();
    }

    void invokePendingCallbacks()
    {
        m_impl.invokePendingCallbacks();
    }

    [[nodiscard]] std::unique_lock<std::mutex> scopeLock()
    {
        return m_impl.scopeLock();
    }

    void registerNotify(std::function<void()> callback)
    {
        m_impl.registerNotify(std::move(callback));
    }

    void trackStored()
    {
        m_impl.trackStored();
    }

    std::unordered_set<std::string> takeStored()
    {
        return m_impl.takeStored();
    }

    void refresh(std::string_view indexPattern)
    {
        m_impl.refresh(indexPattern);
    }

    bool isAvailable() const
    {
        return m_impl.isAvailable();
    }

    bool hasAvailableServer() const
    {
        return m_impl.hasAvailableServer();
    }

    IndexerBulkRequestStats takeBulkRequestStats()
    {
        return m_impl.takeBulkRequestStats();
    }
};

IndexerConnectorSync::IndexerConnectorSync(const nlohmann::json& config, LoggingContext logging)
    : m_impl(std::make_unique<Impl>(config, std::move(logging)))
{
}

IndexerConnectorSync::IndexerConnectorSync(const nlohmann::json& config,
                                           const IndexerSession& session,
                                           LoggingContext logging)
    : m_impl(std::make_unique<Impl>(config, session, std::move(logging)))
{
}

IndexerConnectorSync::~IndexerConnectorSync() = default;

void IndexerConnectorSync::deleteByQuery(const std::string& index,
                                         const std::string& agentId,
                                         const std::string& clusterName)
{
    m_impl->deleteByQuery(index, agentId, clusterName);
}

void IndexerConnectorSync::executeUpdateByQuery(const std::vector<std::string>& indices,
                                                const nlohmann::json& updateQuery)
{
    m_impl->executeUpdateByQuery(indices, updateQuery);
}

nlohmann::json IndexerConnectorSync::executeSearchQuery(const std::string& index, const nlohmann::json& searchQuery)
{
    return m_impl->executeSearchQuery(index, searchQuery);
}

void IndexerConnectorSync::executeSearchQueryWithPagination(const std::string& index,
                                                            const nlohmann::json& query,
                                                            std::function<void(const nlohmann::json&)> onResponse)
{
    m_impl->executeSearchQueryWithPagination(index, query, onResponse);
}

PointInTime IndexerConnectorSync::createPointInTime(const std::vector<std::string>& indices,
                                                    std::string_view keepAlive,
                                                    bool expandWildcards)
{
    return m_impl->createPointInTime(indices, keepAlive, expandWildcards);
}

void IndexerConnectorSync::deletePointInTime(const PointInTime& pit)
{
    m_impl->deletePointInTime(pit);
}

nlohmann::json IndexerConnectorSync::search(const PointInTime& pit,
                                            std::size_t size,
                                            const nlohmann::json& query,
                                            const nlohmann::json& sort,
                                            const std::optional<nlohmann::json>& searchAfter,
                                            const std::optional<nlohmann::json>& source,
                                            const std::optional<nlohmann::json>& slice)
{
    return m_impl->search(pit, size, query, sort, searchAfter, source, slice);
}

void IndexerConnectorSync::bulkDelete(std::string_view id, std::string_view index)
{
    m_impl->bulkDelete(id, index);
}

void IndexerConnectorSync::bulkIndex(std::string_view id, std::string_view index, std::string_view data)
{
    m_impl->bulkIndex(id, index, data);
}

void IndexerConnectorSync::bulkIndex(std::string_view id,
                                     std::string_view index,
                                     std::string_view data,
                                     std::string_view version)
{
    m_impl->bulkIndex(id, index, data, version);
}

void IndexerConnectorSync::bulkIndex(std::string_view id,
                                     std::string_view index,
                                     std::string_view data,
                                     std::string_view version,
                                     UnchangedDocument unchanged)
{
    m_impl->bulkIndex(id, index, data, version, unchanged);
}

void IndexerConnectorSync::flush()
{
    m_impl->flush();
}

void IndexerConnectorSync::invokePendingCallbacks()
{
    m_impl->invokePendingCallbacks();
}

[[nodiscard]] std::unique_lock<std::mutex> IndexerConnectorSync::scopeLock()
{
    return m_impl->scopeLock();
}

void IndexerConnectorSync::registerNotify(std::function<void()> callback)
{
    m_impl->registerNotify(std::move(callback));
}

void IndexerConnectorSync::trackStored()
{
    m_impl->trackStored();
}

std::unordered_set<std::string> IndexerConnectorSync::takeStored()
{
    return m_impl->takeStored();
}

void IndexerConnectorSync::refresh(std::string_view indexPattern)
{
    m_impl->refresh(indexPattern);
}

bool IndexerConnectorSync::isAvailable() const
{
    return m_impl->isAvailable();
}

bool IndexerConnectorSync::hasAvailableServer() const
{
    return m_impl->hasAvailableServer();
}

IndexerBulkRequestStats IndexerConnectorSync::takeBulkRequestStats()
{
    return m_impl->takeBulkRequestStats();
}

// LCOV_EXCL_STOP
