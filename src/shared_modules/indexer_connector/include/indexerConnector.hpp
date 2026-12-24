/*
 * Wazuh - Indexer connector.
 * Copyright (C) 2015, Wazuh Inc.
 * June 2, 2023.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INDEXER_CONNECTOR_HPP
#define _INDEXER_CONNECTOR_HPP

#include <cstdint>
#include <json.hpp>
#include <optional>
#include <set>
#include <string>
#include <unordered_set>

#include "hashHelper.h"
#include "rocksDBWrapper.hpp"
#include "threadDispatcher.h"
#include "threadEventDispatcher.hpp"

#if __GNUC__ >= 4
#define EXPORTED __attribute__((visibility("default")))
#else
#define EXPORTED
#endif

static constexpr auto DEFAULT_INTERVAL = 60u;
static constexpr auto IC_NAME {"indexer-connector"};

class ServerSelector;
class SecureCommunication;

using ThreadDispatchQueue = ThreadEventDispatcher<std::string, std::function<void(std::queue<std::string>&)>>;
/**
 * @brief Runs on the sync worker right before the agent's documents are reconciled with the indexer. Returns the IDs
 * of documents the reconciliation must not delete even though the local mirror lacks them, or std::nullopt to skip
 * the reconciliation; the agent is then not counted as synced.
 */
using SyncGuard = std::function<std::optional<std::unordered_set<std::string>>(const std::string& agentId)>;

/**
 * @brief A sync request queued for the sync worker.
 */
struct SyncRequest
{
    std::string agentId; ///< Agent whose documents are reconciled.
    SyncGuard guard;     ///< Run before the reconciliation; empty to reconcile unconditionally.
};

using ThreadSyncQueue = Utils::AsyncDispatcher<SyncRequest, std::function<void(const SyncRequest&)>>;
using TimePoint = std::chrono::system_clock::time_point;

/**
 * @brief IndexerConnector class.
 *
 */
class EXPORTED IndexerConnector final
{
    /**
     * @brief Initialized status.
     *
     */
    std::atomic<bool> m_initialized {false};
    std::thread m_initializeThread;
    std::condition_variable m_cv;
    std::mutex m_mutex;
    std::atomic<bool> m_stopping {false};
    std::atomic<std::uint64_t> m_mirrorWritesApplied {0};
    std::unique_ptr<Utils::RocksDBWrapper> m_db;
    std::unique_ptr<ThreadSyncQueue> m_syncQueue;
    std::string m_indexName;
    std::mutex m_syncMutex;
    std::unique_ptr<ThreadDispatchQueue> m_dispatcher;
    std::unordered_map<std::string, TimePoint> m_lastSync;
    std::unordered_set<std::string> m_syncInProgress;
    uint32_t m_successCount {0};
    bool m_error413FirstTime {false};
    std::optional<std::chrono::steady_clock::time_point> m_retryingSince;
    const bool m_useSeekDelete;
    bool m_blockedIndex {false};
    bool m_pendingRollback {false};
    bool m_deletedIndex {false};
    bool m_exclusiveTemplate {false};
    long m_requestTimeoutMs {0};
    long m_stepTimeoutMs {0};
    long m_dataRequestTimeoutMs {0};

    /**
     * @brief Intialize method used to load template data and initialize the index.
     *
     * @param templateData Template data.
     * @param updateMappingsData Create mappings data.
     * @param indexName Index name.
     * @param selector Server selector.
     * @param secureCommunication Secure communication.
     */
    void initialize(const nlohmann::json& templateData,
                    const nlohmann::json& updateMappingsData,
                    const std::shared_ptr<ServerSelector>& selector,
                    const SecureCommunication& secureCommunication);

    /**
     * @brief This method is used to calculate the diff between the inventory database and the indexer.
     * @param responseJson Response JSON.
     * @param agentId Agent ID.
     * @param secureCommunication Secure communication.
     * @param selector Server selector.
     * @param keep Documents not deleted even though the local mirror lacks them.
     */
    void diff(const nlohmann::json& responseJson,
              const std::string& agentId,
              const SecureCommunication& secureCommunication,
              const std::shared_ptr<ServerSelector>& selector,
              const std::unordered_set<std::string>& keep = {});

    /**
     * @brief Get agent ids of documents from the indexer.
     * @param url Indexer URL.
     * @param agentId Agent ID.
     * @param secureCommunication Secure communication.
     * @return Agent documents.
     */
    nlohmann::json getAgentDocumentsIds(const std::string& url,
                                        const std::string& agentId,
                                        const SecureCommunication& secureCommunication) const;

    /**
     * @brief Initializing steps before the module starts.
     *
     * @param logFunction Callback function to be called when trying to log a message.
     * @param config Indexer configuration, including database_path and servers.
     */
    void preInitialization(
        const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
            logFunction,
        const nlohmann::json& config);

    /*
     * @brief Send bulk reactive, this method is used to send a bulk request to the indexer.
     * @param actions Actions to be sent.
     * @param url Indexer URL.
     * @param secureCommunication Secure communication.
     * @param depth Depth for recursive calls.
     */
    void sendBulkReactive(const std::vector<std::pair<std::string, bool>>& actions,
                          const std::string& url,
                          const SecureCommunication& secureCommunication,
                          int depth = 1);

public:
    /**
     * @brief Class constructor that initializes the publisher.
     *
     * @param config Indexer configuration, including database_path and servers.
     * @param templatePath Path to the template file.
     * @param updateMappingsPath Path to the update mappings query.
     * @param useSeekDelete If true, the connector will index the seek method to delete operation.
     * @param logFunction Callback function to be called when trying to log a message.
     * @param timeout Server selector time interval.
     * @param compression Compression of the local database and of the queue of pending documents. Default: none.
     */
    explicit IndexerConnector(
        const nlohmann::json& config,
        const std::string& templatePath,
        const std::string& updateMappingsPath,
        bool useSeekDelete = true,
        const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
            logFunction = {},
        const uint32_t& timeout = DEFAULT_INTERVAL,
        Utils::RocksDBCompression compression = Utils::RocksDBCompression::NONE);

    /**
     * @brief Class constructor that initializes the publisher in a simplified state that neither indexes the data nor
     * keeps it in the local DB, which it removes if a previous run left one. The caller has to publish the data again
     * once the indexer is enabled.
     *
     * @param config Indexer configuration, including database_path and servers.
     * @param useSeekDelete Unused: no operation is applied in this state.
     * @param logFunction Callback function to be called when trying to log a message.
     * @param compression Compression of the queue of pending documents. Default: none.
     */
    explicit IndexerConnector(
        const nlohmann::json& config,
        bool useSeekDelete = true,
        const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
            logFunction = {},
        Utils::RocksDBCompression compression = Utils::RocksDBCompression::NONE);

    /**
     * @brief Class destructor.
     */
    ~IndexerConnector();

    /**
     * @brief Publish a message into the queue map.
     *
     * @param message Message to be published.
     */
    void publish(const std::string& message);

    /**
     * @brief Sync the inventory database with the indexer.
     * This method is used to synchronize the inventory database to the indexer.
     *
     * @param agentId Agent ID.
     * @param guard Run on the sync worker once the request passes the rate limit, just before the reconciliation:
     * the documents it returns are not deleted, and std::nullopt skips the reconciliation and leaves the agent out of
     * the rate limit, so the next request is examined again. Not run for a request the rate limit or a sync in
     * progress drops.
     */
    void sync(const std::string& agentId, SyncGuard guard = {});

    /**
     * @brief IDs of the documents the local mirror holds for an agent.
     *
     * @param agentId Agent ID.
     * @return Document IDs ("<agent>_<item>"), or std::nullopt when there is no local mirror (indexer disabled).
     */
    std::optional<std::unordered_set<std::string>> agentDocumentIds(const std::string& agentId) const;

    /**
     * @brief Published events still waiting to be applied to the local mirror.
     *
     * @return Elements in the event queue, in-flight bulk included.
     */
    std::size_t pendingMirrorWrites() const;

    /**
     * @brief Published events applied to the local mirror since the connector started.
     *
     * A progress indicator: it only grows, by one batch at a time, when a batch's indexer requests complete or, for
     * a batch that produces no request, once it is applied to the mirror. A batch whose request is still being
     * retried is already in the mirror but not counted yet. The queue is applied in order, so once the count has
     * grown by the number of writes queued at some moment, every write queued then has been applied.
     *
     * @return Applied events.
     */
    std::uint64_t appliedMirrorWrites() const;

    /**
     * @brief Hash mappings.
     *
     * @param mappings Mappings to be hashed.
     * @return Hash of the mappings.
     */
    std::string hashMappings(const std::string& mappings);

    /**
     * @brief Validate mappings.
     *
     * @param templateData Template data.
     * @param server Address of the server that gets every request.
     * @param secureCommunication Secure communication.
     */
    void validateMappings(const nlohmann::json& templateData,
                          const std::string& server,
                          const SecureCommunication& secureCommunication);

    /**
     * @brief Rollback index changes in case of failure during reindexing.
     *
     * @param server Address of the server that gets the request.
     * @param secureCommunication Secure communication.
     */
    void rollbackIndexChanges(const std::string& server, const SecureCommunication& secureCommunication);
};

#endif // _INDEXER_CONNECTOR_HPP
