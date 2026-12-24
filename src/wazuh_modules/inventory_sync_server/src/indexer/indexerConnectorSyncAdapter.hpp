/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_INDEXER_CONNECTOR_SYNC_ADAPTER_HPP
#define _INVSYNC_INDEXER_CONNECTOR_SYNC_ADAPTER_HPP

#include "IIndexerConnectorSync.hpp"

#include <indexerConnector.hpp>

#include <json.hpp>
#include <utility>

namespace invsync::indexer
{

    /**
     * @brief Wraps the real `IndexerConnectorSync`, built on a shared session.
     *
     * This is the connector class the older `inventory_sync` module uses, and the whole point of this
     * module is to eventually replace it -- reusing the class means reusing its config keys
     * (`max_bulk_size`, `flush_interval_seconds`) and its staged-bulk/query API.
     * `scopeLock`/`registerNotify`/`invokePendingCallbacks` stay behind the seam on purpose (see
     * IIndexerConnectorSync.hpp).
     *
     * The STAGING forwards (`bulkIndex`/`bulkDelete`/`deleteByQuery`) take the connector's own
     * scopeLock around the call, honoring the class's caller-locks contract. This module runs its
     * connectors with `flush_interval_seconds` = 0 (no background flush thread -- see
     * PIPELINE_CONNECTOR_FLUSH_INTERVAL_SECS), so the lock is uncontended; it stays because the
     * contract is the connector's, not this module's. `flush()` and the query methods take no
     * lock here: they take the mutex themselves where they need it.
     *
     * `flush()`, `bulkIndex()`, `bulkDelete()`, `executeUpdateByQuery()` and `executeSearchQuery()`
     * translate the connector's exception into the seam's ConnectorError. Only the search looks at the HTTP status: a
     * 5xx answer to a read becomes IndexerUnavailable, which the pipeline answers 503. A 5xx on a write keeps the cause
     * of its category.
     *
     * The class is a template over the connector so a unit test can drive these translations
     * through the production overrides with a test connector; `IndexerConnectorSyncAdapter` is the
     * instantiation for the real one.
     *
     * `m_inner` is held by value in the member-init-list, so a constructor failure (`hosts` not
     * matching the session's, an unreasonable `max_retry_delay_seconds`) throws out of THIS
     * constructor too -- which is exactly the signal the facade's startup gate is built on.
     *
     * Taking the session means this constructor performs NO health check and NO keystore read of its
     * own: the session already did both, once, for every connector built from it.
     */
    template<typename TConnector>
    class TIndexerConnectorSyncAdapter final : public IIndexerConnectorSync
    {
    public:
        /// @brief Builds the wrapped connector in place from its own constructor arguments
        ///        (`config, session, logging` for the real one).
        template<typename... TArgs>
        explicit TIndexerConnectorSyncAdapter(TArgs&&... args)
            : m_inner(std::forward<TArgs>(args)...)
        {
        }

        // LCOV_EXCL_START - integration-only: pure delegation onto the connector, with no behaviour of
        // its own. It is exercised by the qa/ suite, which runs in the integration workflow (real
        // indexer container) and is never part of a coverage capture.
        bool isAvailable() const override
        {
            return m_inner.isAvailable();
        }

        void
        deleteByQuery(const std::string& index, const std::string& agentId, const std::string& clusterName) override
        {
            const auto lock = m_inner.scopeLock();
            m_inner.deleteByQuery(index, agentId, clusterName);
        }

        BulkRequestStats takeBulkRequestStats() override
        {
            const auto stats = m_inner.takeBulkRequestStats();
            return {stats.requests, stats.bytes, stats.conflictRetries};
        }
        // LCOV_EXCL_STOP

        // Staging an operation can flush: the connector sends what it holds when the next operation
        // would not fit. That flush fails like flush() does, so it is translated like flush().
        void bulkIndex(std::string_view id, std::string_view index, std::string_view data) override
        {
            try
            {
                const auto lock = m_inner.scopeLock();
                m_inner.bulkIndex(id, index, data);
            }
            catch (const IndexerConnectorException& e)
            {
                throw ConnectorError {e.what(), causeOf(e.category())};
            }
        }

        void bulkIndex(std::string_view id,
                       std::string_view index,
                       std::string_view data,
                       std::string_view version,
                       UnchangedDocument unchanged) override
        {
            try
            {
                const auto lock = m_inner.scopeLock();
                m_inner.bulkIndex(id,
                                  index,
                                  data,
                                  version,
                                  unchanged == UnchangedDocument::Skip ? ::UnchangedDocument::Skip
                                                                       : ::UnchangedDocument::Write);
            }
            catch (const IndexerConnectorException& e)
            {
                throw ConnectorError {e.what(), causeOf(e.category())};
            }
        }

        void bulkDelete(std::string_view id, std::string_view index) override
        {
            try
            {
                const auto lock = m_inner.scopeLock();
                m_inner.bulkDelete(id, index);
            }
            catch (const IndexerConnectorException& e)
            {
                throw ConnectorError {e.what(), causeOf(e.category())};
            }
        }

        void executeUpdateByQuery(const std::vector<std::string>& indices, const nlohmann::json& updateQuery) override
        {
            try
            {
                m_inner.executeUpdateByQuery(indices, updateQuery);
            }
            catch (const IndexerConnectorException& e)
            {
                throw ConnectorError {e.what(), causeOf(e.category())};
            }
        }

        nlohmann::json executeSearchQuery(const std::string& index, const nlohmann::json& searchQuery) override
        {
            try
            {
                return m_inner.executeSearchQuery(index, searchQuery);
            }
            catch (const IndexerConnectorException& e)
            {
                throw ConnectorError {e.what(), searchCauseOf(e)};
            }
        }

        void flush() override
        {
            try
            {
                m_inner.flush();
            }
            catch (const IndexerConnectorException& e)
            {
                throw ConnectorError {e.what(), causeOf(e.category())};
            }
        }

    private:
        static ConnectorError::Cause causeOf(IndexerConnectorException::Category category)
        {
            switch (category)
            {
                case IndexerConnectorException::Category::DocumentRejected:
                    return ConnectorError::Cause::DocumentRejected;
                case IndexerConnectorException::Category::RetryExhausted: return ConnectorError::Cause::RetryExhausted;
                case IndexerConnectorException::Category::ConflictsExhausted:
                    return ConnectorError::Cause::ConflictsExhausted;
                case IndexerConnectorException::Category::Other: break;
            }
            return ConnectorError::Cause::Other;
        }

        /// @brief Cause of a failed read. The status outranks the category: a 5xx means the indexer
        ///        answered and could not serve the read, whatever else the exception says.
        static ConnectorError::Cause searchCauseOf(const IndexerConnectorException& e)
        {
            constexpr long SERVER_ERROR_FIRST {500};
            constexpr long SERVER_ERROR_END {600};
            if (e.statusCode() >= SERVER_ERROR_FIRST && e.statusCode() < SERVER_ERROR_END)
            {
                return ConnectorError::Cause::IndexerUnavailable;
            }
            return causeOf(e.category());
        }

        TConnector m_inner;
    };

    /// @brief The production adapter: the seam over the real connector.
    using IndexerConnectorSyncAdapter = TIndexerConnectorSyncAdapter<IndexerConnectorSync>;

} // namespace invsync::indexer

#endif // _INVSYNC_INDEXER_CONNECTOR_SYNC_ADAPTER_HPP
