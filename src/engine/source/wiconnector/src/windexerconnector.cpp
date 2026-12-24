// SPDX-License-Identifier: AGPL-3.0-or-later
#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <optional>
#include <random>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <vector>

#include <indexerConnector.hpp>
#include <json.hpp>

#include <base/logging.hpp>
#include <base/utils/generator.hpp>

#include <wiconnector/windexerconnector.hpp>

#include "indexerConnectorAsyncAdapter.hpp"

namespace wiconnector
{

namespace
{

/**
 * @brief List of policy resource aliases in the indexer
 */
const std::vector<std::string> POLICY_ALIASES = {"wazuh-threatintel-kvdbs",
                                                 "wazuh-threatintel-decoders",
                                                 "wazuh-threatintel-filters",
                                                 "wazuh-threatintel-integrations",
                                                 "wazuh-threatintel-policies"};

constexpr std::string_view PIT_KEEP_ALIVE {"5m"};                       ///< Keep alive duration for Point In Time
constexpr std::string_view POLICY_INDEX {"wazuh-threatintel-policies"}; ///< Policy index name
constexpr std::string_view IOC_INDEX {"wazuh-threatintel-enrichments"}; ///< IOC index name
constexpr std::string_view IOC_HASHES_DOC_ID {"__ioc_type_hashes__"};   ///< IOC hash manifest document ID
constexpr std::size_t SINGLE_RESULT_SIZE {1};                           ///< Size for single result queries
constexpr std::size_t HASH_QUERY_SIZE {1};          ///< Size for hash query (expecting single result)
constexpr std::size_t SAFE_STREAM_PAGE_SIZE {1000}; ///< Hard cap for streaming page size

// Retry of one page of the IOC download that the indexer throttled or could not answer. The point in time is renewed
// by every request the indexer receives, so the waits of a page must end within its keep-alive counted from the last
// request that went through; the window leaves a 60 s margin before the 5 m keep-alive.
constexpr std::size_t MAX_PAGE_RETRIES {5};                       ///< Retries of one page
constexpr std::chrono::milliseconds PAGE_RETRY_BASE {2000};       ///< Wait before the first retry, before jitter
constexpr std::chrono::milliseconds PAGE_RETRY_CAP {30000};       ///< Longest wait, after jitter
constexpr std::chrono::milliseconds PAGE_RETRY_WINDOW {240000};   ///< Waits end within this of the last good request
constexpr std::chrono::milliseconds PAGE_RETRY_SLICE {100};       ///< Longest sleep between two stop checks
constexpr std::string_view REMOTE_CONF_INDEX {".wazuh-settings"}; ///< remote conf index name
constexpr std::string_view CTI_CONSUMERS_INDEX {".wazuh-cti-consumers"}; ///< CTI consumers index name
constexpr long HTTP_NOT_FOUND {404};                                     ///< Status of a search on a missing index

// Ceilings on what one download may bring from the indexer. The page loops below end when the indexer says
// so (an empty or short page, the total its first page announced), so without them a host answering in the
// indexer's place decides how much memory and time a download takes. All are far above any real content.
constexpr std::size_t MAX_POLICY_DOCUMENTS {100'000};           ///< Documents of one space (getPolicy)
constexpr std::size_t MAX_POLICY_BYTES {std::size_t {1} << 30}; ///< Serialised bytes of one space (getPolicy)
constexpr std::size_t MAX_STREAM_PAGES {100'000};               ///< Pages of one batched query
constexpr std::size_t MAX_STREAM_BYTES {std::size_t {8} << 30}; ///< Serialised bytes of one batched query
const std::array<std::string_view, 12> IOC_SOURCE_FILTER_INCLUDES = {"document.name",
                                                                     "document.type",
                                                                     "document.id",
                                                                     "document.software.type",
                                                                     "document.software.name",
                                                                     "document.software.alias",
                                                                     "document.confidence",
                                                                     "document.first_seen",
                                                                     "document.last_seen",
                                                                     "document.feed.name",
                                                                     "document.tags",
                                                                     "document.provider"};

/// @brief Types of indexer resources
enum class IndexResourceType
{
    KVDB,
    DECODER,
    FILTER,
    INTEGRATION_DECODER,
    POLICY
};

IndexResourceType fromIndexName(std::string_view indexName)
{
    // Substring search instead of std::regex: libstdc++'s regex recurses per character, so an unbounded name
    // overflows the stack.
    static constexpr std::array<std::pair<std::string_view, IndexResourceType>, 5> patterns = {
        {{"kvdbs", IndexResourceType::KVDB},
         {"decoders", IndexResourceType::DECODER},
         {"filters", IndexResourceType::FILTER},
         {"integrations", IndexResourceType::INTEGRATION_DECODER},
         {"policies", IndexResourceType::POLICY}}};

    for (const auto& [pattern, resourceType] : patterns)
    {
        if (indexName.find(pattern) != std::string_view::npos)
        {
            return resourceType;
        }
    }

    throw IndexerConnectorException("Cannot determine resource type from index name: " + std::string(indexName));
}

// Helpers
nlohmann::json getQueryFilter(std::string_view space)
{
    if (space.empty())
    {
        throw std::runtime_error("Space name cannot be empty");
    }
    nlohmann::json query = R"({"bool": {"filter": [{ "term": { "space.name": "" }}]}})"_json;
    query["bool"]["filter"][0]["term"]["space.name"] = space;
    return query;
}

nlohmann::json getSortCriteria()
{
    nlohmann::json sort = R"([{"_shard_doc": "asc"}, {"_id": "asc"}])"_json;
    return sort;
}

/**
 * @brief Sort criteria of the consumer lookup inside a point in time.
 *
 * The lookup asks for one document by id, so there is no tie to break. Sorting it on `_id` would make the indexer build
 * and keep loaded the `_id` fielddata of every index of the point in time, the data index included.
 */
nlohmann::json getConsumerSortCriteria()
{
    nlohmann::json sort = R"([{"_shard_doc": "asc"}])"_json;
    return sort;
}

/**
 * @brief Sort criteria of the paged searches of queryByBatches.
 *
 * `_shard_doc` only identifies a document inside its own index, so the tiebreaker has to tell apart documents of
 * different indices of the same point in time. `document.id` does it, for the documents that carry it, with doc values,
 * without loading the fielddata that sorting on `_id` makes the indexer build. `unmapped_type` is needed because the
 * index of the point in time that holds the consumers has no such field.
 */
nlohmann::json getBatchSortCriteria()
{
    nlohmann::json sort =
        R"([{"_shard_doc": "asc"}, {"document.id": {"order": "asc", "unmapped_type": "keyword"}}])"_json;
    return sort;
}

/**
 * @brief The array of hits of a search answer.
 *
 * Every member of an answer is looked up through a check: the answer comes from the network, and looking up
 * a missing key on a const nlohmann::json is undefined behaviour in a build without assertions.
 *
 * @param hits The `hits` object of a search answer.
 * @return The `hits.hits` array, or nullptr when the answer has none (an object without the member, or with
 * a member that is not an array).
 * @throws std::runtime_error When @p hits is not an object.
 */
const nlohmann::json* findHitArray(const nlohmann::json& hits)
{
    if (!hits.is_object())
    {
        throw std::runtime_error("Search answer is invalid: 'hits' is not an object");
    }

    const auto hitArray = hits.find("hits");
    if (hitArray == hits.end() || !hitArray->is_array())
    {
        return nullptr;
    }

    return &*hitArray;
}

nlohmann::json getSearchAfter(const nlohmann::json& hits)
{
    const auto* hitArray = findHitArray(hits);
    if (hitArray == nullptr || hitArray->empty())
    {
        throw std::runtime_error("Search answer is invalid: no hits to continue from");
    }

    const auto& last = hitArray->back();
    if (!last.is_object())
    {
        throw std::runtime_error("Search answer is invalid: the last hit is not an object");
    }

    const auto sort = last.find("sort");
    if (sort == last.end() || !sort->is_array() || sort->empty())
    {
        throw std::runtime_error("Search answer is invalid: the last hit carries no 'sort' values");
    }

    return *sort;
}

/**
 * @brief Cursor of the next page, which must differ from the one that produced this page.
 *
 * A point in time search sorted by `_shard_doc` plus a tiebreaker never repeats a cursor while the tiebreaker
 * tells apart documents of different indices. An answer that does would make the next request identical to this
 * one, and the loop endless.
 */
nlohmann::json getNextSearchAfter(const nlohmann::json& hits, const std::optional<nlohmann::json>& current)
{
    auto next = getSearchAfter(hits);
    if (current.has_value() && next == *current)
    {
        throw IndexerConnectorException("Search answer is invalid: the page cursor did not advance");
    }

    return next;
}

size_t getTotalHits(const nlohmann::json& hits)
{
    if (!hits.is_object())
    {
        throw std::runtime_error("Search answer is invalid: 'hits' is not an object");
    }

    const auto total = hits.find("total");
    if (total == hits.end() || !total->is_object())
    {
        throw std::runtime_error("Search answer is invalid: it does not carry the total of hits");
    }

    const auto value = total->find("value");
    // A parsed answer holds it as unsigned; a document built in code may hold the same value as signed.
    const bool nonNegative =
        value != total->end()
        && (value->is_number_unsigned() || (value->is_number_integer() && value->get<int64_t>() >= 0));
    if (!nonNegative)
    {
        throw std::runtime_error("Search answer is invalid: the total of hits is not a non-negative integer");
    }

    return value->get<size_t>();
}

/**
 * @brief The `_source.document` of a hit, as an engine document.
 *
 * @param hit One hit of a search answer.
 * @param serializedBytes When not null, receives the size of the document as serialised for the conversion.
 */
json::Json extractDocumentFromHit(const nlohmann::json& hit, std::size_t* serializedBytes = nullptr)
{
    if (!hit.is_object() || !hit.contains("_source") || !hit["_source"].is_object())
    {
        throw std::runtime_error("Hit does not contain _source field");
    }

    const auto& source = hit["_source"];
    if (!source.contains("document"))
    {
        throw std::runtime_error("Source does not contain document field");
    }

    const auto serialized = source["document"].dump();
    if (serializedBytes != nullptr)
    {
        *serializedBytes = serialized.size();
    }

    try
    {
        return json::Json {serialized.c_str()};
    }
    catch (const std::exception& e)
    {
        // The document is content: its size says enough, and quoting it would put it in the log.
        throw std::runtime_error(
            fmt::format("Failed to parse document JSON ({} bytes). Original error: {}", serialized.size(), e.what()));
    }
}

std::unordered_map<std::string, std::string> parseIocHashesDocument(const json::Json& hashesDoc)
{
    const auto parsed = nlohmann::json::parse(hashesDoc.str(), nullptr, false);
    if (parsed.is_discarded() || !parsed.is_object())
    {
        throw IndexerConnectorException("Invalid __ioc_type_hashes__ document format");
    }

    const nlohmann::json* typeHashesObj = &parsed;
    if (parsed.contains("type_hashes") && parsed["type_hashes"].is_object())
    {
        typeHashesObj = &parsed["type_hashes"];
    }

    std::unordered_map<std::string, std::string> typeHashes;
    for (auto it = typeHashesObj->begin(); it != typeHashesObj->end(); ++it)
    {
        const auto& iocType = it.key();
        const auto& iocObject = it.value();

        if (!iocObject.is_object() || !iocObject.contains("hash") || !iocObject["hash"].is_object()
            || !iocObject["hash"].contains("sha256") || !iocObject["hash"]["sha256"].is_string())
        {
            continue;
        }

        const auto hash = iocObject["hash"]["sha256"].get<std::string>();
        if (!hash.empty())
        {
            typeHashes.emplace(iocType, hash);
        }
    }

    return typeHashes;
}

std::string buildIocSourceFilter()
{
    nlohmann::json includes = nlohmann::json::array();
    for (const auto field : IOC_SOURCE_FILTER_INCLUDES)
    {
        includes.push_back(field);
    }

    return nlohmann::json {{"includes", std::move(includes)}, {"excludes", nlohmann::json::array()}}.dump();
}

/// @brief RAII guard type for automatic PIT cleanup
using PitGuard = std::unique_ptr<PointInTime, std::function<void(PointInTime*)>>;

/**
 * @brief Creates a RAII guard that deletes the PIT on scope exit.
 * @param pit Reference to the PIT object to guard (must outlive the guard).
 * @param async Reference to the async connector used to delete the PIT.
 * @return PitGuard that will call deletePointInTime on destruction.
 */
PitGuard makePitGuard(PointInTime& pit, IIndexerConnectorAsync& async)
{
    return PitGuard(&pit,
                    [&async](PointInTime* p)
                    {
                        try
                        {
                            async.deletePointInTime(*p);
                        }
                        catch (const IndexerConnectorException& e)
                        {
                            // Reported at DEBUG: the context is bounded by the keep_alive it was opened
                            // with, so the indexer releases it on its own and there is nothing for an
                            // operator to do; at INFO it repeated on every cycle while the indexer
                            // refused requests.
                            LOG_DEBUG_L("pitGuard",
                                        "[indexer-connector] The Point In Time could not be deleted ({}). The indexer "
                                        "releases it on its own within {} of the last search that used it; no operator "
                                        "action is needed.",
                                        e.what(),
                                        PIT_KEEP_ALIVE);
                        }
                    });
}

/**
 * @brief Builds the list of PIT indices, appending the CTI consumers index when consumer validation is needed.
 * @param baseIndices The base set of indices for the query.
 * @param consumerIdToValidate If present, CTI_CONSUMERS_INDEX is appended.
 * @return The (potentially augmented) vector of index names.
 */
std::vector<std::string> buildPitIndices(std::vector<std::string> baseIndices,
                                         const std::optional<std::string_view>& consumerIdToValidate)
{
    if (consumerIdToValidate.has_value())
    {
        baseIndices.emplace_back(CTI_CONSUMERS_INDEX);
    }
    return baseIndices;
}

/**
 * @brief Validates that a CTI consumer is in "ready" state within a PIT snapshot.
 *
 * Queries the consumer document by ID inside the given PIT and checks its status field.
 *
 * @param async Reference to the async connector.
 * @param pit The PIT snapshot to query within.
 * @param consumerId The consumer document ID to look up.
 * @return true if consumer status is "ready".
 * @return false if consumer status is NOT "ready" (logs DEBUG).
 * @throws IndexerConnectorException if the consumer document is not found or has invalid structure.
 */
bool validateConsumerReadyInPit(IIndexerConnectorAsync& async, const PointInTime& pit, std::string_view consumerId)
{
    nlohmann::json consumerQuery = {{"ids", {{"values", {consumerId}}}}};
    nlohmann::json consumerSort = getConsumerSortCriteria();
    nlohmann::json consumerSource = {{"includes", {"status"}}, {"excludes", nlohmann::json::array()}};

    nlohmann::json consumerHits =
        async.search(pit, SINGLE_RESULT_SIZE, consumerQuery, consumerSort, std::nullopt, consumerSource);

    size_t consumerTotalHits = getTotalHits(consumerHits);
    if (consumerTotalHits == 0)
    {
        throw IndexerConnectorException("Consumer document not found in PIT: " + std::string(consumerId));
    }

    const auto& consumerHitArray = consumerHits["hits"];
    if (!consumerHitArray.is_array() || consumerHitArray.empty() || !consumerHitArray[0].contains("_source"))
    {
        throw IndexerConnectorException("Invalid consumer hit in PIT for: " + std::string(consumerId));
    }

    const auto& consumerSrc = consumerHitArray[0]["_source"];
    if (!consumerSrc.contains("status") || !consumerSrc["status"].is_string())
    {
        throw IndexerConnectorException("Consumer document missing 'status' in PIT for: " + std::string(consumerId));
    }

    const auto status = consumerSrc["status"].get<std::string>();
    if (status != "ready")
    {
        LOG_DEBUG("[indexer-connector] Consumer '{}' is not ready (status: {}), returning nullopt",
                  std::string(consumerId),
                  status);
        return false;
    }

    LOG_DEBUG("[indexer-connector] Consumer '{}' PIT check: ready", std::string(consumerId));
    return true;
}

/**
 * @brief Uniform jitter in [-0.5, 0.5], from an engine of the calling thread: a scheduled sync and a manual one may
 * retry at the same time.
 */
double defaultRetryJitter()
{
    thread_local std::mt19937_64 engine {std::random_device {}()};
    std::uniform_real_distribution<double> distribution(-0.5, 0.5);
    return distribution(engine);
}

/// @brief @p timing with every empty member set to its default.
RetryTiming completeRetryTiming(RetryTiming timing)
{
    if (!timing.now)
    {
        timing.now = []()
        {
            return std::chrono::steady_clock::now();
        };
    }
    if (!timing.sleep)
    {
        timing.sleep = [](std::chrono::milliseconds duration)
        {
            std::this_thread::sleep_for(duration);
        };
    }
    if (!timing.jitter)
    {
        timing.jitter = defaultRetryJitter;
    }
    return timing;
}

/**
 * @brief Whether a failed page search is worth retrying on the same cursor.
 *
 * The indexer throttled it or could not answer it (429, 502, 503, 504), or no answer came at all: a transport
 * failure, a timeout included, carries no HTTP status. A body that cannot be used is not transport (it is
 * DocumentRejected), and any other status will not change by asking again.
 */
bool isTransientPageFailure(const IndexerConnectorException& e)
{
    const auto status = e.statusCode();
    if (status == 429 || status == 502 || status == 503 || status == 504)
    {
        return true;
    }
    return status <= 0 && e.category() == IndexerConnectorException::Category::Other;
}

/// @brief Wait before retry @p retry (from 1): exponential, jittered, then capped.
std::chrono::milliseconds pageRetryWait(std::size_t retry, double jitter)
{
    const double factor = 1.0 + std::clamp(jitter, -0.5, 0.5);
    const double scaled = static_cast<double>(PAGE_RETRY_BASE.count()) * std::ldexp(1.0, static_cast<int>(retry - 1));
    const auto wait = std::chrono::milliseconds {std::llround(scaled * factor)};
    return std::min(PAGE_RETRY_CAP, wait);
}

/// @brief One page of a batched search, and the number of hits it was asked for.
struct PageAnswer
{
    nlohmann::json hits;
    std::size_t requestedSize;
};

/**
 * @brief Searches one page, retrying it on the same point in time and cursor while the failure is transient.
 *
 * Every retry asks for half the hits of the previous attempt (at least one) after a wait that grows with the retry.
 * It gives up, throwing the last failure, after MAX_PAGE_RETRIES retries, when the wait would end later than
 * PAGE_RETRY_WINDOW after @p lastGoodSend, or when a stop is requested during the wait.
 *
 * @param lastGoodSend When the last request that went through was sent; moved to the send of this page on success.
 */
PageAnswer searchPageWithRetry(IIndexerConnectorAsync& async,
                               const PointInTime& pit,
                               std::size_t size,
                               const nlohmann::json& query,
                               const nlohmann::json& sort,
                               const std::optional<nlohmann::json>& searchAfter,
                               const std::optional<nlohmann::json>& source,
                               const RetryTiming& timing,
                               std::chrono::steady_clock::time_point& lastGoodSend,
                               const std::atomic<bool>& shutdownRequested,
                               std::string_view indexName,
                               std::size_t page)
{
    std::size_t retry = 0;
    while (true)
    {
        const auto sentAt = timing.now();
        try
        {
            auto hits = async.search(pit, size, query, sort, searchAfter, source);
            lastGoodSend = sentAt;
            return {std::move(hits), size};
        }
        catch (const IndexerConnectorException& e)
        {
            if (!isTransientPageFailure(e))
            {
                throw;
            }

            ++retry;
            const auto wait = pageRetryWait(retry, timing.jitter());
            if (retry > MAX_PAGE_RETRIES || lastGoodSend + PAGE_RETRY_WINDOW < timing.now() + wait)
            {
                throw;
            }

            size = std::max<std::size_t>(1, size / 2);
            // Without an HTTP status the status alone does not tell a timeout from a refused connection
            const auto reason = e.statusCode() > 0 ? fmt::format("status {}", e.statusCode())
                                                   : fmt::format("status {}: {}", e.statusCode(), e.what());
            LOG_WARNING("[indexer-connector] Page {} of '{}' failed ({}); retrying {} of {} with {} hits in {} ms",
                        page,
                        indexName,
                        reason,
                        retry,
                        MAX_PAGE_RETRIES,
                        size,
                        wait.count());

            // Slept in slices so that a stop does not wait for the backoff
            auto remaining = wait;
            while (true)
            {
                if (shutdownRequested.load(std::memory_order_relaxed))
                {
                    throw;
                }
                if (remaining.count() <= 0)
                {
                    break;
                }
                const auto slice = std::min(PAGE_RETRY_SLICE, remaining);
                timing.sleep(slice);
                remaining -= slice;
            }
        }
    }
}

} // namespace

/****************************************************************************************
 * Config class implementation
 ****************************************************************************************/

/*
 * Example:
 * {
 *   "hosts": [
 *     "http://10.2.20.2:9200",
 *     "https://10.2.20.42:9200"
 *   ],
 *   "ssl": {
 *     "certificate_authorities": [
 *       "/var/wazuh-manager/",
 *       "/var/wazuh-manager_cert/"
 *     ],
 *     "certificate": "cert",
 *     "key": "key_example"
 *   }
 * }
 */
std::string Config::toJson() const
{
    nlohmann::json config {};
    config["hosts"] = hosts;

    if (!ssl.cacert.empty() || !ssl.cert.empty() || !ssl.key.empty())
    {
        nlohmann::json sslJson {};
        if (!ssl.cacert.empty())
        {
            sslJson["certificate_authorities"] = ssl.cacert;
        }
        if (!ssl.cert.empty())
        {
            sslJson["certificate"] = ssl.cert;
        }
        if (!ssl.key.empty())
        {
            sslJson["key"] = ssl.key;
        }
        config["ssl"] = sslJson;
    }

    config["max_queue_bytes"] = maxQueueBytes;
    config["max_retry_delay_seconds"] = maxRetryDelaySeconds;

    return config.dump();
}

/****************************************************************************************
 * Wrapper of IndexerConnector class implementation
 ****************************************************************************************/
WIndexerConnector::WIndexerConnector(std::string_view jsonOssecConfig, const std::size_t maxHitsPerRequest)
    : m_retryTiming(completeRetryTiming({}))
{
    if (maxHitsPerRequest == 0)
    {
        LOG_WARNING("[indexer-connector] maxHitsPerRequest must be greater than zero, default to 1");
        m_maxHitsPerRequest = 1;
    }
    else
    {
        m_maxHitsPerRequest = maxHitsPerRequest;
    }

    if (jsonOssecConfig.empty())
    {
        throw std::runtime_error("Empty JSON configuration for IndexerConnector");
    }

    const auto jsonParsed = nlohmann::json::parse(jsonOssecConfig, nullptr, false);
    if (jsonParsed.is_discarded())
    {
        throw std::runtime_error("Invalid JSON configuration for IndexerConnector");
    }

    const auto logFunction = logging::createStandaloneLogFunction();
    auto inner =
        std::make_unique<IndexerConnectorAsync>(jsonParsed, LoggingContext {logging::default_tag(), logFunction});
    m_indexerConnectorAsync = std::make_unique<IndexerConnectorAsyncAdapter>(std::move(inner));
}

WIndexerConnector::WIndexerConnector(const Config& config,
                                     const LogFunctionType& logFunction,
                                     const std::size_t maxHitsPerRequest)
    : m_retryTiming(completeRetryTiming({}))
{
    if (maxHitsPerRequest == 0)
    {
        LOG_WARNING("[indexer-connector] maxHitsPerRequest must be greater than zero, default to 1");
        m_maxHitsPerRequest = 1;
    }
    else
    {
        m_maxHitsPerRequest = maxHitsPerRequest;
    }

    nlohmann::json jsonConfig = nlohmann::json::parse(config.toJson(), nullptr, false);
    if (jsonConfig.is_discarded())
    {
        throw std::runtime_error("Invalid JSON configuration for IndexerConnector");
    }

    auto inner =
        std::make_unique<IndexerConnectorAsync>(jsonConfig, LoggingContext {logging::default_tag(), logFunction});
    m_indexerConnectorAsync = std::make_unique<IndexerConnectorAsyncAdapter>(std::move(inner));
}

WIndexerConnector::WIndexerConnector(std::unique_ptr<IIndexerConnectorAsync> async,
                                     const std::size_t maxHitsPerRequest,
                                     RetryTiming timing)
    : m_retryTiming(completeRetryTiming(std::move(timing)))
{
    if (!async)
    {
        throw std::runtime_error("IndexerConnectorAsync instance cannot be null");
    }
    m_indexerConnectorAsync = std::move(async);

    if (maxHitsPerRequest == 0)
    {
        LOG_WARNING("[indexer-connector] maxHitsPerRequest must be greater than zero, default to 1");
        m_maxHitsPerRequest = 1;
    }
    else
    {
        m_maxHitsPerRequest = maxHitsPerRequest;
    }
}

WIndexerConnector::~WIndexerConnector() = default;

void WIndexerConnector::shutdown()
{
    LOG_INFO("[indexer-connector] Shutdown initiated");
    m_shutdownRequested.store(true, std::memory_order_relaxed);
    std::unique_lock lock(m_mutex); // Wait for any in-flight operations (syncs)
    m_indexerConnectorAsync.reset();
}

void WIndexerConnector::requestShutdown()
{
    m_shutdownRequested.store(true, std::memory_order_relaxed);
    LOG_INFO("[indexer-connector] Shutdown requested");
}

uint64_t WIndexerConnector::getQueueSize()
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        return 0;
    }
    return m_indexerConnectorAsync->getQueueSize();
}

uint64_t WIndexerConnector::getDroppedEvents()
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        return 0;
    }
    return m_indexerConnectorAsync->getDroppedEvents();
}

uint64_t WIndexerConnector::getRequeuedEvents()
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        return 0;
    }
    return m_indexerConnectorAsync->getRequeuedEvents();
}

uint64_t WIndexerConnector::getDeduplicatedEvents()
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        return 0;
    }
    return m_indexerConnectorAsync->getDeduplicatedEvents();
}

void WIndexerConnector::index(std::string_view index, std::string_view data)
{
    std::shared_lock lock(m_mutex);
    if (m_indexerConnectorAsync)
    {
        try
        {
            const auto id = base::utils::generators::generateDocId();
            m_indexerConnectorAsync->indexDataStream(index, id, data);
        }
        catch (const IndexerConnectorException& e)
        {
            LOG_WARNING("[indexer-connector] Error indexing data: {}", e.what());
            return;
        }
        catch (const std::exception& e)
        {
            LOG_WARNING("[indexer-connector] Error indexing data: {}", e.what());
            return;
        }
    }
    else
    {
        LOG_DEBUG("[indexer-connector] IndexerConnectorAsync shutdown, cannot index data");
    }
}

std::optional<PolicyResources> WIndexerConnector::getPolicy(std::string_view space,
                                                            const std::optional<std::string_view>& consumerIdToValidate)
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        throw std::runtime_error("IndexerConnectorAsync is not initialized");
    }

    std::vector<std::pair<IndexResourceType, json::Json>> resourceList;

    // Build PIT indices: policy aliases + optionally the CTI consumers index
    auto pitIndices = buildPitIndices(POLICY_ALIASES, consumerIdToValidate);

    // Create Point In Time (PIT) - Can throw IndexerConnectorException
    auto pit = m_indexerConnectorAsync->createPointInTime(pitIndices, PIT_KEEP_ALIVE, true);
    auto pitGuard = makePitGuard(pit, *m_indexerConnectorAsync);

    // --- Pre-check: validate consumer is ready within the PIT snapshot ---
    if (consumerIdToValidate.has_value())
    {
        if (!validateConsumerReadyInPit(*m_indexerConnectorAsync, pit, *consumerIdToValidate))
        {
            return std::nullopt;
        }
    }

    // Prepare query and sort criteria
    nlohmann::json query = getQueryFilter(space);
    nlohmann::json sort = getSortCriteria();
    std::optional<nlohmann::json> searchAfter = std::nullopt;

    size_t total_hits = 0;
    size_t retrievedSoFar = 0;
    std::size_t retrievedBytes = 0;
    bool moreHits = true;

    // Organize resources into PolicyResources structure
    PolicyResources policyMap {};

    do
    {
        if (m_shutdownRequested.load(std::memory_order_relaxed))
        {
            throw IndexerConnectorException("Shutdown requested during policy retrieval");
        }

        nlohmann::json hits = m_indexerConnectorAsync->search(pit, m_maxHitsPerRequest, query, sort, searchAfter);

        if (!searchAfter.has_value())
        {
            total_hits = getTotalHits(hits);
            // Checked before the reserve below: the total is the indexer's word.
            if (total_hits > MAX_POLICY_DOCUMENTS)
            {
                throw IndexerConnectorException(
                    fmt::format("Policy download for space '{}' refused: the indexer announces {} documents, "
                                "more than the {} a space may hold",
                                space,
                                total_hits,
                                MAX_POLICY_DOCUMENTS));
            }
            resourceList.reserve(total_hits);
            LOG_TRACE("[indexer-connector] Total hits to retrieve: {}", total_hits);
        }

        const auto* hitArray = findHitArray(hits);

        // Just in case total_hits was greater than zero but no hits were returned
        if (hitArray == nullptr || hitArray->empty())
        {
            LOG_TRACE("[indexer-connector] No more hits retrieved, ending pagination");
            break;
        }

        retrievedSoFar += hitArray->size();
        for (const auto& hit : *hitArray)
        {
            if (!hit.is_object())
            {
                throw IndexerConnectorException("Search answer is invalid: a hit is not an object");
            }

            const auto indexMember = hit.find("_index");
            if (indexMember == hit.end() || !indexMember->is_string())
            {
                throw IndexerConnectorException("Search answer is invalid: a hit carries no '_index' name");
            }
            const auto& indexName = indexMember->get_ref<const std::string&>();

            // Skip documents from the CTI consumers index (they were included only for PIT consistency)
            if (indexName == CTI_CONSUMERS_INDEX)
            {
                continue;
            }

            std::size_t documentBytes = 0;
            auto sourceData = extractDocumentFromHit(hit, &documentBytes);
            retrievedBytes += documentBytes;
            if (retrievedBytes > MAX_POLICY_BYTES)
            {
                throw IndexerConnectorException(fmt::format(
                    "Policy download for space '{}' refused: its documents exceed {} bytes", space, MAX_POLICY_BYTES));
            }
            IndexResourceType resourceType = fromIndexName(indexName);

            if (resourceType == IndexResourceType::POLICY)
            {
                policyMap.policy = std::move(sourceData);

                // extractDocumentFromHit() has checked that '_source' is an object.
                static const auto HASH_POINTER = "/space/hash/sha256"_json_pointer;
                const auto& source = *hit.find("_source");
                if (!source.contains(HASH_POINTER) || !source.at(HASH_POINTER).is_string())
                {
                    throw IndexerConnectorException("space.hash.sha256 field not found for policy");
                }
                policyMap.policy.setString(source.at(HASH_POINTER).get_ref<const std::string&>(), "/hash");
            }
            else
            {
                resourceList.emplace_back(resourceType, std::move(sourceData));
            }
        }

        moreHits = retrievedSoFar < total_hits;
        if (moreHits)
        {
            searchAfter = getNextSearchAfter(hits, searchAfter);
        }
        LOG_TRACE("[indexer-connector] Retrieved {} / {} hits so far", retrievedSoFar, total_hits);

    } while (moreHits);

    // The walk must reach the total its first page announced: a page that comes back empty before
    // that would otherwise end it early and return a space missing documents, whose policy would then
    // reference assets that were never downloaded.
    if (retrievedSoFar < total_hits)
    {
        throw IndexerConnectorException(fmt::format(
            "Policy download for space '{}' ended after {} of {} documents", space, retrievedSoFar, total_hits));
    }

    // Avoid memory reallocations
    {
        std::size_t kvdbCount = 0;
        std::size_t decoderCount = 0;
        std::size_t filterCount = 0;
        std::size_t integrationDecoderCount = 0;
        for (const auto& [type, _] : resourceList)
        {
            switch (type)
            {
                case IndexResourceType::KVDB: ++kvdbCount; break;
                case IndexResourceType::DECODER: ++decoderCount; break;
                case IndexResourceType::FILTER: ++filterCount; break;
                case IndexResourceType::INTEGRATION_DECODER: ++integrationDecoderCount; break;
                case IndexResourceType::POLICY: break;
            }
        }
        policyMap.kvdbs.reserve(kvdbCount);
        policyMap.filters.reserve(filterCount);
        policyMap.decoders.reserve(decoderCount);
        policyMap.integration.reserve(integrationDecoderCount);
    }

    // Move resources to appropriate vectors
    for (auto& [type, data] : resourceList)
    {
        switch (type)
        {
            case IndexResourceType::KVDB: policyMap.kvdbs.emplace_back(std::move(data)); break;
            case IndexResourceType::DECODER: policyMap.decoders.emplace_back(std::move(data)); break;
            case IndexResourceType::FILTER: policyMap.filters.emplace_back(std::move(data)); break;
            case IndexResourceType::INTEGRATION_DECODER: policyMap.integration.emplace_back(std::move(data)); break;
        }
    }

    // Enrich policy with origin_space if not present
    if (policyMap.policy.isObject() && policyMap.policy.size() > 0)
    {
        policyMap.policy.setString(space, "/origin_space");
    }

    return policyMap;
}

std::optional<std::pair<std::string, bool>>
WIndexerConnector::getPolicyHashAndEnabled(std::string_view space,
                                           const std::optional<std::string_view>& consumerIdToValidate)
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        throw std::runtime_error("IndexerConnectorAsync is not initialized");
    }

    // Prepare query filter for the space
    nlohmann::json query = getQueryFilter(space);

    // Prepare source filter to only retrieve the needed fields
    nlohmann::json source = {
        {"includes", {"space.hash.sha256", "document.enabled", "document.integrations", "document.root_decoder"}},
        {"excludes", nlohmann::json::array()}};

    nlohmann::json hits;

    if (consumerIdToValidate.has_value())
    {
        // Use PIT with consumer validation
        auto pitIndices = buildPitIndices({std::string(POLICY_INDEX)}, consumerIdToValidate);
        auto pit = m_indexerConnectorAsync->createPointInTime(pitIndices, PIT_KEEP_ALIVE, true);
        auto pitGuard = makePitGuard(pit, *m_indexerConnectorAsync);

        if (!validateConsumerReadyInPit(*m_indexerConnectorAsync, pit, *consumerIdToValidate))
        {
            return std::nullopt;
        }

        // Query policy hash within the same PIT
        nlohmann::json policySort = getSortCriteria();
        hits = m_indexerConnectorAsync->search(pit, HASH_QUERY_SIZE, query, policySort, std::nullopt, source);
    }
    else
    {
        // Direct search without PIT (no consumer validation needed)
        hits = m_indexerConnectorAsync->search(POLICY_INDEX, HASH_QUERY_SIZE, query, source);
    }

    // Check total hits
    size_t totalHits = getTotalHits(hits);

    if (totalHits == 0)
    {
        throw IndexerConnectorException("No policy found for space: " + std::string(space));
    }

    if (totalHits > 1)
    {
        throw IndexerConnectorException("Multiple policies found for space: " + std::string(space)
                                        + " (expected 1, got " + std::to_string(totalHits) + ")");
    }

    // Extract the hash from the first (and only) hit
    const auto& hitArray = hits["hits"];
    if (!hitArray.is_array() || hitArray.empty())
    {
        throw IndexerConnectorException("No hits returned despite total_hits > 0 for space: " + std::string(space));
    }

    const auto& firstHit = hitArray[0];
    if (!firstHit.contains("_source"))
    {
        throw IndexerConnectorException("Hit does not contain _source field for space: " + std::string(space));
    }

    const auto& source_data = firstHit["_source"];
    // Validate the presence of space.hash.sha256 in the source data
    if (!source_data.contains("space") || !source_data["space"].contains("hash")
        || !source_data["space"]["hash"].contains("sha256") || !source_data["space"]["hash"]["sha256"].is_string())
    {
        throw IndexerConnectorException("space.hash.sha256 field not found for space: " + std::string(space));
    }

    // Validate that the document.enabled exist
    if (!source_data.contains("document") || !source_data["document"].contains("enabled")
        || !source_data["document"]["enabled"].is_boolean())
    {
        throw IndexerConnectorException("document.enabled field not found or invalid for space: " + std::string(space));
    }

    // Validate that the document.integrations exist and is an array
    if (!source_data.contains("document") || !source_data["document"].contains("integrations")
        || !source_data["document"]["integrations"].is_array())
    {
        throw IndexerConnectorException("document.integrations field not found or invalid for space: "
                                        + std::string(space));
    }

    // If the document hasn't integrations or a root decoder, we consider the policy as disabled: there is nothing to
    // build (the policy build fails with "Missing root decoder"), avoiding the need of sync between enabled field and
    // the policy content. Anything but a non-empty string (missing, null, "" or another type) means no root decoder.
    const auto& document = source_data["document"];
    const bool hasIntegrations = !document["integrations"].empty();
    const bool hasRootDecoder = document.contains("root_decoder") && document["root_decoder"].is_string()
                                && !document["root_decoder"].get_ref<const std::string&>().empty();
    const bool enabled = document["enabled"].get<bool>();

    return std::make_pair(source_data["space"]["hash"]["sha256"].get<std::string>(),
                          enabled && hasIntegrations && hasRootDecoder);
}

bool WIndexerConnector::existsPolicy(std::string_view space)
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        throw std::runtime_error("IndexerConnectorAsync is not initialized");
    }

    // Prepare query filter for the space
    nlohmann::json query = getQueryFilter(space);

    // Prepare source filter to only retrieve space.name field
    nlohmann::json source = {{"includes", {"space.name"}}, {"excludes", nlohmann::json::array()}};

    // Execute search query with size=1 (we only need to know if at least one exists)
    nlohmann::json hits = m_indexerConnectorAsync->search(POLICY_INDEX, SINGLE_RESULT_SIZE, query, source);

    // Check total hits
    size_t totalHits = getTotalHits(hits);

    return totalHits > 0;
}

bool WIndexerConnector::existsIndex(std::string_view indexName)
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        throw std::runtime_error("IndexerConnectorAsync is not initialized");
    }

    try
    {
        // Try a simple count query with size=0
        nlohmann::json query = R"({"match_all": {}})"_json;
        nlohmann::json source = {{"includes", nlohmann::json::array()}, {"excludes", nlohmann::json::array()}};

        m_indexerConnectorAsync->search(indexName, 0, query, source);
        return true;
    }
    catch (const IndexerConnectorException& e)
    {
        if (e.statusCode() == HTTP_NOT_FOUND)
        {
            return false;
        }
        throw;
    }
}

bool WIndexerConnector::existsIocDataIndex()
{
    return existsIndex(IOC_INDEX);
}

bool WIndexerConnector::isConsumerReadyForSync(std::string_view consumerId)
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        LOG_DEBUG("[indexer-connector] IndexerConnectorAsync not initialized, consumer '{}' not ready",
                  std::string(consumerId));
        return false;
    }

    nlohmann::json query = {{"ids", {{"values", {consumerId}}}}};
    nlohmann::json source = {{"includes", {"status", "local_offset"}}, {"excludes", nlohmann::json::array()}};

    nlohmann::json hits;
    try
    {
        hits = m_indexerConnectorAsync->search(CTI_CONSUMERS_INDEX, SINGLE_RESULT_SIZE, query, source);
    }
    catch (const IndexerConnectorException& e)
    {
        if (e.statusCode() != HTTP_NOT_FOUND)
        {
            throw;
        }
        LOG_DEBUG("[indexer-connector] Index '{}' not found, consumer '{}' not ready",
                  CTI_CONSUMERS_INDEX,
                  std::string(consumerId));
        return false;
    }

    size_t totalHits = getTotalHits(hits);
    if (totalHits == 0)
    {
        LOG_DEBUG("[indexer-connector] Consumer document '{}' not found", std::string(consumerId));
        return false;
    }

    const auto& hitArray = hits["hits"];
    if (!hitArray.is_array() || hitArray.empty() || !hitArray[0].contains("_source"))
    {
        LOG_DEBUG("[indexer-connector] Invalid consumer hit for '{}'", std::string(consumerId));
        return false;
    }

    const auto& src = hitArray[0]["_source"];

    // Check status == "ready"
    if (!src.contains("status") || !src["status"].is_string())
    {
        LOG_DEBUG("[indexer-connector] Consumer '{}' missing 'status' field", std::string(consumerId));
        return false;
    }

    const auto status = src["status"].get<std::string>();
    if (status != "ready")
    {
        LOG_DEBUG("[indexer-connector] Consumer '{}' is not ready (status: {})", std::string(consumerId), status);
        return false;
    }

    // Check local_offset != 0
    if (!src.contains("local_offset") || !src["local_offset"].is_number())
    {
        LOG_DEBUG("[indexer-connector] Consumer '{}' missing or non-numeric 'local_offset' field",
                  std::string(consumerId));
        return false;
    }

    const auto localOffset = src["local_offset"].get<int64_t>();
    if (localOffset == 0)
    {
        LOG_DEBUG("[indexer-connector] Consumer '{}' has local_offset=0, data not yet available",
                  std::string(consumerId));
        return false;
    }

    LOG_DEBUG("[indexer-connector] Consumer '{}' is ready for sync (ready, local_offset={})",
              std::string(consumerId),
              localOffset);
    return true;
}

std::optional<std::unordered_map<std::string, std::string>>
WIndexerConnector::getIocTypeHashes(const std::optional<std::string_view>& consumerIdToValidate)
{
    // Hash retrieval with consumer validation delegated to queryByBatches
    // (creates a single PIT including CTI consumers index and validates ready atomically)
    std::optional<json::Json> hashesDoc = std::nullopt;
    const std::string queryBody = fmt::format(R"({{"ids": {{"values": ["{}"]}}}})", IOC_HASHES_DOC_ID);

    auto result = queryByBatches(
        IOC_INDEX,
        queryBody,
        1,
        [&hashesDoc](const json::Json& doc)
        {
            if (hashesDoc.has_value())
            {
                return;
            }

            auto docCopy = doc;
            docCopy.erase("/_id");
            hashesDoc = std::move(docCopy);
        },
        std::nullopt,
        consumerIdToValidate);

    // Consumer was not ready — propagate nullopt
    if (!result.has_value())
    {
        return std::nullopt;
    }

    // Hashes document not found, is expected on fresh installs without any IOC indexed yet — return nullopt
    if (!hashesDoc.has_value())
    {
        LOG_DEBUG("[indexer-connector] Hash document '{}' not found in index '{}'", IOC_HASHES_DOC_ID, IOC_INDEX);
        return std::nullopt;
    }

    return parseIocHashesDocument(*hashesDoc);
}

std::optional<std::size_t>
WIndexerConnector::streamIocsByType(std::string_view iocType,
                                    std::size_t batchSize,
                                    const IocRecordCallback& onIoc,
                                    const std::optional<std::string_view>& consumerIdToValidate)
{
    if (iocType.empty())
    {
        throw std::runtime_error("iocType cannot be empty");
    }

    if (!onIoc)
    {
        throw std::runtime_error("onIoc callback cannot be empty");
    }

    const std::string queryBody = fmt::format(R"({{"term": {{"document.type": "{}"}}}})", iocType);
    const auto sourceFilter = buildIocSourceFilter();
    std::size_t streamedDocs = 0;

    auto result = queryByBatches(
        IOC_INDEX,
        queryBody,
        batchSize,
        [&iocType, &onIoc, &streamedDocs](const json::Json& doc)
        {
            std::string docName;
            if (doc.getString(docName, "/document/name") != json::RetGet::Success || docName.empty())
            {
                LOG_WARNING("[indexer-connector] IOC document without document.name field, skipping");
                return;
            }

            auto optDocument = doc.getJson("/document");
            if (!optDocument.has_value())
            {
                LOG_WARNING("[indexer-connector] IOC document without /document object, skipping");
                return;
            }

            onIoc(docName, optDocument->str());
            ++streamedDocs;
        },
        sourceFilter,
        consumerIdToValidate,
        /*retryThrottledPages=*/true);

    if (!result.has_value())
    {
        return std::nullopt;
    }

    return streamedDocs;
}

std::optional<std::size_t>
WIndexerConnector::queryByBatches(std::string_view indexName,
                                  std::string_view queryStr,
                                  std::size_t batchSize,
                                  const std::function<void(const json::Json&)>& onDocument,
                                  const std::optional<std::string_view>& sourceFilter,
                                  const std::optional<std::string_view>& consumerIdToValidate,
                                  bool retryThrottledPages)
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        throw std::runtime_error("IndexerConnectorAsync is not initialized");
    }

    if (!onDocument)
    {
        throw std::runtime_error("onDocument callback cannot be empty");
    }

    nlohmann::json query = nlohmann::json::parse(queryStr, nullptr, false);
    if (query.is_discarded())
    {
        throw std::runtime_error("Invalid query JSON");
    }

    std::optional<nlohmann::json> source = std::nullopt;
    if (sourceFilter.has_value())
    {
        const auto parsedSource = nlohmann::json::parse(sourceFilter.value(), nullptr, false);
        if (parsedSource.is_discarded())
        {
            throw std::runtime_error("Invalid source filter JSON");
        }

        source = parsedSource;
    }

    const std::size_t effectiveBatchSize = std::max<std::size_t>(1, std::min(batchSize, SAFE_STREAM_PAGE_SIZE));

    // Build PIT indices: include consumer index when consumer validation is requested
    auto pitIndices = buildPitIndices({std::string(indexName)}, consumerIdToValidate);

    // Send time of the last request that went through: the retry window of a page is counted from it
    auto lastGoodSend = m_retryTiming.now();
    auto pit = m_indexerConnectorAsync->createPointInTime(pitIndices, PIT_KEEP_ALIVE, true);
    auto pitGuard = makePitGuard(pit, *m_indexerConnectorAsync);

    // Validate consumer is ready within the PIT snapshot before streaming
    if (consumerIdToValidate.has_value())
    {
        const auto sentAt = m_retryTiming.now();
        if (!validateConsumerReadyInPit(*m_indexerConnectorAsync, pit, *consumerIdToValidate))
        {
            return std::nullopt;
        }
        lastGoodSend = sentAt;
    }

    nlohmann::json sort = getBatchSortCriteria();
    std::optional<nlohmann::json> searchAfter = std::nullopt;
    std::size_t processedDocs = 0;
    std::size_t pages = 0;
    std::size_t streamedBytes = 0;
    // Hits asked for in the next page: a retried page asks for fewer, and the size grows back after it
    std::size_t currentSize = effectiveBatchSize;

    while (true)
    {
        if (pages == MAX_STREAM_PAGES)
        {
            throw IndexerConnectorException(fmt::format(
                "Batched query on '{}' refused: the indexer keeps answering after {} pages", indexName, pages));
        }
        ++pages;

        nlohmann::json hits;
        std::size_t requestedSize = currentSize;
        if (retryThrottledPages)
        {
            auto answer = searchPageWithRetry(*m_indexerConnectorAsync,
                                              pit,
                                              currentSize,
                                              query,
                                              sort,
                                              searchAfter,
                                              source,
                                              m_retryTiming,
                                              lastGoodSend,
                                              m_shutdownRequested,
                                              indexName,
                                              pages);
            hits = std::move(answer.hits);
            requestedSize = answer.requestedSize;
        }
        else
        {
            hits = m_indexerConnectorAsync->search(pit, currentSize, query, sort, searchAfter, source);
        }
        currentSize = std::min(effectiveBatchSize, requestedSize * 2);

        const auto* hitArray = findHitArray(hits);
        if (hitArray == nullptr || hitArray->empty())
        {
            break;
        }

        for (const auto& hit : *hitArray)
        {
            if (!hit.is_object() || !hit.contains("_source") || !hit["_source"].is_object())
            {
                LOG_WARNING("[indexer-connector] Hit without _source, skipping");
                continue;
            }

            nlohmann::json fullDoc = hit["_source"];
            if (hit.contains("_id"))
            {
                fullDoc["_id"] = hit["_id"];
            }

            const auto serialized = fullDoc.dump();
            streamedBytes += serialized.size();
            if (streamedBytes > MAX_STREAM_BYTES)
            {
                throw IndexerConnectorException(fmt::format(
                    "Batched query on '{}' refused: its documents exceed {} bytes", indexName, MAX_STREAM_BYTES));
            }

            try
            {
                onDocument(json::Json {serialized.c_str()});
                ++processedDocs;
            }
            catch (const std::exception& e)
            {
                LOG_WARNING("[indexer-connector] Failed to parse/process document: {}", e.what());
            }
        }

        // Compared with what this page asked for: a page cut down by a retry is not the last one
        if (hitArray->size() < requestedSize)
        {
            break;
        }

        if (m_shutdownRequested.load(std::memory_order_relaxed))
        {
            // Throw to ensure callers (e.g. IOC sync) discard the partial result instead of
            // promoting an incomplete dataset (e.g. via hot-swap).
            throw IndexerConnectorException(
                fmt::format("Shutdown requested during batched query after {} processed docs", processedDocs));
        }

        searchAfter = getNextSearchAfter(hits, searchAfter);
        LOG_TRACE("[indexer-connector] Processed docs {}", processedDocs);
    }

    return processedDocs;
}

json::Json WIndexerConnector::getEngineRemoteConfig()
{
    std::shared_lock lock(m_mutex);
    if (!m_indexerConnectorAsync)
    {
        throw std::runtime_error("IndexerConnectorAsync is not initialized");
    }

    nlohmann::json query = {{"match_all", nlohmann::json::object()}};
    nlohmann::json source = {{"includes", {"engine"}}, {"excludes", nlohmann::json::array()}};

    nlohmann::json hits = m_indexerConnectorAsync->search(REMOTE_CONF_INDEX, SINGLE_RESULT_SIZE, query, source);
    size_t totalHits = getTotalHits(hits);

    if (totalHits == 0)
    {
        throw IndexerConnectorException("Remote settings document not found");
    }

    if (totalHits > 1)
    {
        throw IndexerConnectorException("Multiple remote settings documents found in index "
                                        + std::string(REMOTE_CONF_INDEX) + " (expected 1, got "
                                        + std::to_string(totalHits) + ")");
    }

    const auto& hitArray = hits["hits"];
    if (!hitArray.is_array() || hitArray.empty())
    {
        throw IndexerConnectorException("No hits returned for remote settings");
    }

    const auto& firstHit = hitArray[0];
    if (!firstHit.contains("_source"))
    {
        throw IndexerConnectorException("Remote settings hit does not contain _source");
    }

    const auto& sourceData = firstHit["_source"];
    if (!sourceData.contains("engine") || !sourceData["engine"].is_object())
    {
        throw IndexerConnectorException("Remote settings _source.engine missing or invalid");
    }

    return json::Json {sourceData["engine"].dump().c_str()};
}

}; // namespace wiconnector
