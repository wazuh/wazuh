// SPDX-License-Identifier: AGPL-3.0-or-later
#ifndef _WINDEXER_CONNECTOR_HPP
#define _WINDEXER_CONNECTOR_HPP

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include <wiconnector/iindexerConnectorAsync.hpp>
#include <wiconnector/iwindexerconnector.hpp>

namespace wiconnector
{

using LogFunctionType =
    std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>;

struct Config
{
    std::vector<std::string> hosts;   ///< The list of hosts to connect to. i.e. ["https://localhost:9200"]
    size_t maxQueueBytes {0};         ///< Maximum bytes in the indexer queue. 0 means unlimited.
    size_t maxRetryDelaySeconds {15}; ///< Maximum delay in seconds for indexer retry backoff.

    struct
    {
        std::vector<std::string> cacert; ///< Path to the CA bundle file. '/certificate_authorities'
        std::string cert;                ///< The certificate to connect to OpenSearch. '/certificate'
        std::string key;                 ///< The key to connect to OpenSearch.'/key'
    } ssl;                               ///< SSL options. '/ssl'

    std::string toJson() const;
};

/**
 * @brief Clock, sleep and jitter used by the per-page retry of the IOC download.
 *
 * Every member left empty takes its default: `std::chrono::steady_clock::now`, `std::this_thread::sleep_for` and a
 * uniform real number in [-0.5, 0.5]. Tests inject them so that no retry sleeps.
 */
struct RetryTiming
{
    std::function<std::chrono::steady_clock::time_point()> now; ///< Current time
    std::function<void(std::chrono::milliseconds)> sleep;       ///< Sleeps for one slice of a wait
    std::function<double()> jitter;                             ///< Relative jitter of a wait, in [-0.5, 0.5]
};

/**
 * @brief Concrete implementation of the WIndexer connector interface.
 *
 * This class provides a thread-safe wrapper around an asynchronous indexer connector,
 * implementing the IWIndexerConnector interface to handle document indexing operations.
 * It manages the lifecycle of the underlying async connector and ensures thread safety
 * through a shared mutex.
 *
 * The connector supports initialization through either a Config object with logging
 * function or a JSON OSSEC configuration string. It provides indexing capabilities
 * and proper shutdown functionality.
 *
 */
class WIndexerConnector : public IWIndexerConnector
{

private:
    std::unique_ptr<IIndexerConnectorAsync> m_indexerConnectorAsync;
    std::shared_mutex m_mutex;
    std::size_t m_maxHitsPerRequest;
    std::atomic<bool> m_shutdownRequested {false}; ///< Flag to signal in-flight pagination loops to abort
    RetryTiming m_retryTiming;                     ///< Clock, sleep and jitter of the per-page retry

    std::optional<std::size_t>
    queryByBatches(std::string_view indexName,
                   std::string_view query,
                   std::size_t batchSize,
                   const std::function<void(const json::Json&)>& onDocument,
                   const std::optional<std::string_view>& sourceFilter = std::nullopt,
                   const std::optional<std::string_view>& consumerIdToValidate = std::nullopt,
                   bool retryThrottledPages = false);

    bool existsIndex(std::string_view indexName);

public:
    WIndexerConnector() = delete;
    ~WIndexerConnector();

    /**
     * @brief Constructs a WIndexerConnector instance with the specified configuration and logging function.
     *
     * @param config The configuration object containing settings for the indexer connector
     * @param logFunction The logging function to be used for output and error reporting
     * @param maxHitsPerRequest The maximum number of hits per request
     * @throws std::runtime_error if the configuration is invalid or if the indexer connector fails to initialize
     */
    WIndexerConnector(const Config&, const LogFunctionType& logFunction, const std::size_t maxHitsPerRequest);

    /**
     * @brief Constructs a WIndexerConnector instance using a JSON OSSEC configuration string.
     *
     * @param jsonOssecConfig The JSON string containing the OSSEC configuration for the indexer connector
     * @param maxHitsPerRequest The maximum number of hits per request
     * @throws std::runtime_error if the JSON configuration is invalid or empty
     */
    WIndexerConnector(std::string_view jsonOssecConfig, const std::size_t maxHitsPerRequest);

    /**
     * @brief Test-only constructor: inject a custom IIndexerConnectorAsync (e.g. a gMock).
     *
     * @param async Owned implementation of IIndexerConnectorAsync used for every backend call.
     * @param maxHitsPerRequest Maximum number of hits per paginated request (clamped to 1 if zero).
     * @param timing Clock, sleep and jitter of the per-page retry; empty members take their defaults.
     */
    WIndexerConnector(std::unique_ptr<IIndexerConnectorAsync> async,
                      const std::size_t maxHitsPerRequest,
                      RetryTiming timing = {});

    /**
     * @brief Indexes the given data into the specified index.
     *
     * Every call generates a new document `_id` (generateDocId()), so two calls with the same body produce
     * two documents. If the generation fails a warning is logged and the event is not indexed.
     *
     * @param index The name of the index where the data will be stored
     * @param data The data content to be indexed as a string view (JSON format)
     */
    void index(std::string_view index, std::string_view data) override;

    /**
     * @copydoc IWIndexerConnector::getPolicy
     */
    std::optional<PolicyResources>
    getPolicy(std::string_view space,
              const std::optional<std::string_view>& consumerIdToValidate = std::nullopt) override;

    /**
     * @copydoc IWIndexerConnector::getPolicyHashAndEnabled
     */
    std::optional<std::pair<std::string, bool>>
    getPolicyHashAndEnabled(std::string_view space,
                            const std::optional<std::string_view>& consumerIdToValidate = std::nullopt) override;

    /**
     * @copydoc IWIndexerConnector::existsPolicy
     */
    bool existsPolicy(std::string_view space) override;

    /**
     * @copydoc IWIndexerConnector::existsIocDataIndex
     */
    bool existsIocDataIndex() override;

    /**
     * @copydoc IWIndexerConnector::getIocTypeHashes
     */
    std::optional<std::unordered_map<std::string, std::string>>
    getIocTypeHashes(const std::optional<std::string_view>& consumerIdToValidate = std::nullopt) override;

    /**
     * @copydoc IWIndexerConnector::streamIocsByType
     */
    std::optional<std::size_t>
    streamIocsByType(std::string_view iocType,
                     std::size_t batchSize,
                     const IocRecordCallback& onIoc,
                     const std::optional<std::string_view>& consumerIdToValidate = std::nullopt) override;

    /**
     * @copydoc IWIndexerConnector::getEngineRemoteConfig
     */
    json::Json getEngineRemoteConfig() override;

    /**
     * @copydoc IWIndexerConnector::isConsumerReadyForSync
     */
    bool isConsumerReadyForSync(std::string_view consumerId) override;

    /**
     * @copydoc IWIndexerConnector::getQueueSize
     */
    uint64_t getQueueSize() override;

    /**
     * @copydoc IWIndexerConnector::getDroppedEvents
     */
    uint64_t getDroppedEvents() override;

    /**
     * @copydoc IWIndexerConnector::getRequeuedEvents
     */
    uint64_t getRequeuedEvents() override;

    /**
     * @brief Number of items of a resent `_bulk` that the indexer already had (409
     * `version_conflict_engine_exception` on `create`), counted as applied.
     *
     * These are not lost events. Returns 0 when there is no connector.
     *
     * @return Number of deduplicated items.
     */
    uint64_t getDeduplicatedEvents();

    /**
     * @brief Shuts down the indexer connector, releasing resources and stopping operations.
     *
     * This method ensures that the underlying asynchronous indexer connector is properly
     * shut down and that all associated resources are released.
     */
    void shutdown();

    /**
     * @brief Requests a graceful shutdown of in-flight pagination operations.
     *
     * Sets an internal flag checked between batches in @ref getPolicy and @ref queryByBatches
     * (used by @ref streamIocsByType and @ref getIocTypeHashes), and during the wait before a page of
     * @ref streamIocsByType is retried. This allows long-running
     * synchronization operations to abort promptly without waiting for full pagination to
     * complete. Unlike @ref shutdown, this method is non-destructive: it only signals intent
     * and does not destroy the underlying async connector.
     *
     * Intended to be invoked before @ref shutdown so that worker threads holding shared locks
     * can release them quickly, allowing @ref shutdown to acquire the exclusive lock without
     * blocking on long pagination loops.
     */
    void requestShutdown();
};
}; // namespace wiconnector

#endif // _WINDEXER_CONNECTOR_HPP
