/*
 * Wazuh - Indexer connector implementation.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "IURLRequest.hpp"
#include "asyncValueDispatcher.hpp"
#include "external/nlohmann/json.hpp"
#include "indexerBulkQueue.hpp"
#include "indexerConnector.hpp"
#include "indexerResponse.hpp"
#include "indexerTransport.hpp"
#include "loggerHelper.h"
#include "reflectiveJson.hpp"
#include "safeIndexName.hpp"
#include "secureCommunication.hpp"
#include "simdjson.h"
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

/**
 * @brief Appends an ID to bulkData, escaping special characters if necessary
 * @param bulkData The string to append the ID to
 * @param id The ID to append (will be escaped if needed)
 */
inline void appendEscapedId(std::string& bulkData, std::string_view id)
{
    if (needEscape(id))
    {
        std::string escapedId;
        escapeJSONString(id, escapedId);
        bulkData.append(escapedId);
    }
    else
    {
        bulkData.append(id);
    }
}

/// What a per-document error line may say about the document: never its content.
struct BulkEntryMetadata
{
    std::string index;             ///< `_index` of the action line, empty when absent.
    std::string id;                ///< `_id` of the action line, empty when absent.
    std::size_t documentBytes {0}; ///< Size of the document line (0 for a delete).
};

/**
 * @brief Read the metadata of one NDJSON bulk entry (action line, then the document unless a delete).
 *
 * Only the action line, which the connector itself writes, is parsed. The document is event content:
 * it is measured and never copied, so nothing of it can reach a log line.
 */
inline BulkEntryMetadata bulkEntryMetadata(std::string_view entry)
{
    BulkEntryMetadata metadata;

    const auto newline = entry.find('\n');
    const auto actionLine = entry.substr(0, newline);
    if (newline != std::string_view::npos)
    {
        auto document = entry.substr(newline + 1);
        while (!document.empty() && (document.back() == '\n' || document.back() == '\r'))
        {
            document.remove_suffix(1);
        }
        metadata.documentBytes = document.size();
    }

    // Separate from the parser holding the response being walked: reusing it would invalidate its elements.
    thread_local simdjson::dom::parser actionParser;
    simdjson::dom::object action;
    if (actionParser.parse(actionLine.data(), actionLine.size()).get(action) != simdjson::SUCCESS)
    {
        return metadata;
    }

    for (const auto field : action)
    {
        simdjson::dom::object operation;
        if (field.value.get(operation) == simdjson::SUCCESS)
        {
            if (std::string_view index; operation["_index"].get(index) == simdjson::SUCCESS)
            {
                metadata.index = index;
            }
            if (std::string_view id; operation["_id"].get(id) == simdjson::SUCCESS)
            {
                metadata.id = id;
            }
        }
        break;
    }
    return metadata;
}

constexpr auto HTTP_VERSION_CONFLICT {409};
constexpr auto HTTP_CONTENT_LENGTH {413};
constexpr auto HTTP_TOO_MANY_REQUESTS {429};
constexpr auto HTTP_INTERNAL_SERVER_ERROR {500};
constexpr auto HTTP_BAD_GATEWAY {502};
constexpr auto HTTP_SERVICE_UNAVAILABLE {503};
constexpr auto HTTP_GATEWAY_TIMEOUT {504};

// Overhead is the fixed JSON scaffolding for one bulk item:
// {"index":{"_index":"<index>","id":"<id>"}}
constexpr auto FORMATTED_LENGTH {20 + 8 + 2 + 2 + 1};

class IndexerResponse final
{
public:
    std::string m_payload;
    std::vector<uint64_t> m_boundaries;
    std::string m_response;

    IndexerResponse() = default;

    explicit IndexerResponse(std::string&& payload, std::vector<uint64_t>&& boundaries, std::string&& response)
        : m_payload(std::move(payload))
        , m_boundaries(std::move(boundaries))
        , m_response(std::move(response))
    {
    }

    // Delete copy constructor and assignment operator.
    IndexerResponse(const IndexerResponse&) = delete;
    IndexerResponse& operator=(const IndexerResponse&) = delete;

    IndexerResponse(IndexerResponse&& data) noexcept
    {
        m_payload = std::move(data.m_payload);
        m_boundaries = std::move(data.m_boundaries);
        m_response = std::move(data.m_response);
    }
    IndexerResponse& operator=(IndexerResponse&& data) noexcept
    {
        m_payload = std::move(data.m_payload);
        m_boundaries = std::move(data.m_boundaries);
        m_response = std::move(data.m_response);
        return *this;
    }
};

using ThreadLoggerQueue = Utils::AsyncValueDispatcher<IndexerResponse, std::function<void(IndexerResponse&&)>>;

template<typename TSelector,
         typename THttpRequest,
         size_t BulkMaxBytes = (size_t {0x1} << 22),
         size_t FlushInterval = 20,
         size_t RetryDelay = 1,
         size_t MaxSuccessCount = 5,
         size_t MaxRetryDelay = 15,
         size_t MaxServerErrorRetries = 10>
class IndexerConnectorAsyncImpl final
{
    static_assert(RetryDelay > 0, "RetryDelay must be greater than 0");
    static_assert(MaxServerErrorRetries > 0, "MaxServerErrorRetries must be greater than 0");

    SecureCommunication m_secureCommunication;
    std::unique_ptr<TSelector> m_selector;
    THttpRequest* m_httpRequest;
    std::atomic<bool> m_stopping {false};
    LogFn m_logFn;
    std::unique_ptr<IndexerBulkQueue> m_queue;
    std::unique_ptr<ThreadLoggerQueue> m_loggerProcessor;
    bool m_error413Logged {false};
    bool m_loggerDropLogged {false};
    size_t m_successCount {0};
    /// Consecutive HTTP 500 answers to the _bulk request at the head of the queue. Reset by any
    /// other HTTP outcome. Touched only from the processor and its callbacks, which run on the
    /// queue's dispatch thread, so it needs no synchronization.
    size_t m_consecutiveServerErrors {0};
    /// Discard log window (dispatch thread only, like m_consecutiveServerErrors): the first discard
    /// is logged with a WARN and opens the window; later ones are accumulated per cause and
    /// summarized at most once every m_discardSummaryInterval seconds.
    bool m_discardWindowOpen {false};
    std::chrono::steady_clock::time_point m_discardWindowStart {};
    size_t m_pendingDiscardEvents {0};
    size_t m_pendingDiscardBatches {0};
    size_t m_pendingDiscard500Exhausted {0};
    size_t m_pendingDiscardOther {0};
    /// Log window for batches kept and resent after a 502, 503 or 504 (dispatch thread only), same rules
    /// as the discard window.
    bool m_serverRetryWindowOpen {false};
    std::chrono::steady_clock::time_point m_serverRetryWindowStart {};
    size_t m_pendingServerRetries {0};
    size_t m_pendingServerRetry500 {0};
    /// Events and bytes of the batch the last such answer was given to. That batch is in the processor's
    /// hands, not in the queue, while it is being resent: the queue's own size does not include it.
    size_t m_heldRetryEvents {0};
    size_t m_heldRetryBytes {0};
    size_t m_pendingServerRetry502 {0};
    size_t m_pendingServerRetry503 {0};
    size_t m_pendingServerRetry504 {0};
    /// Requeue log window (dispatch thread only), same rules as the discard window: the first requeue
    /// is logged with a WARN that opens the window, later ones are summarized per cause.
    bool m_requeueWindowOpen {false};
    std::chrono::steady_clock::time_point m_requeueWindowStart {};
    size_t m_pendingRequeueEvents {0};
    size_t m_pendingRequeueBatches {0};
    size_t m_pendingRequeueClusterBlocked {0};
    size_t m_pendingRequeueThrottled {0};
    /// Log window for bulk responses whose errors could not be classified (dispatch thread only), same
    /// rules as the discard window.
    bool m_unclassifiedWindowOpen {false};
    std::chrono::steady_clock::time_point m_unclassifiedWindowStart {};
    size_t m_pendingUnclassifiedEvents {0};
    size_t m_pendingUnclassifiedBatches {0};
    size_t m_pendingUnclassifiedNotRead {0};
    /// Parser for the items of a bulk response that reports errors (dispatch thread only).
    simdjson::dom::parser m_bulkParser;
    /// Deduplication WARN edge (dispatch thread only, like m_consecutiveServerErrors): armed until a
    /// bulk answer reports already applied `create` items, re-armed by an answer without any (see noteDeduplicated()).
    bool m_dedupArmed {true};
    /// `create` items answered with a per-item 409 version_conflict_engine_exception (already
    /// applied by an earlier attempt). Written on the dispatch thread, read by the metrics from
    /// another thread.
    std::atomic<uint64_t> m_deduplicated {0};
    size_t m_maxQueueBytes {0};
    size_t m_flushInterval {FlushInterval};
    size_t m_bulkMaxBytes {BulkMaxBytes};
    size_t m_loggerQueueSize {DEFAULT_LOGGER_QUEUE_SIZE};
    size_t m_loggerThreads {DEFAULT_LOGGER_THREADS};
    size_t m_maxRetryDelay {MaxRetryDelay};
    /// Minimum seconds between two summaries of the discard, requeue or unclassified-response log windows (test
    /// hook, 30 in production).
    size_t m_discardSummaryInterval {30};
    /// Fallback for 'request_timeout_seconds' when the configuration has no opinion.
    static constexpr long DEFAULT_REQUEST_TIMEOUT_SECONDS {60};
    /// Upper bound in milliseconds for one data request against the indexer
    /// ('request_timeout_seconds'; 0 disables the bound).
    long m_requestTimeoutMs {DEFAULT_REQUEST_TIMEOUT_SECONDS * 1000};
    /// Fallback for 'monitoring_interval_seconds' when the configuration has no opinion. Kept
    /// equal to monitoring.hpp's DEFAULT_MONITORING_INTERVAL, which this selector-agnostic
    /// template deliberately does not include.
    static constexpr long DEFAULT_MONITORING_INTERVAL_SECONDS {10};

public:
    static constexpr size_t DEFAULT_LOGGER_QUEUE_SIZE {8}; ///< Default cap of the error-logger queue (elements).
    static constexpr size_t DEFAULT_LOGGER_THREADS {1};    ///< Default number of error-logger threads.
    static constexpr size_t MAX_DOC_ID_BYTES {512};        ///< Longest caller-supplied document id (before escaping).

    /**
     * @brief Whether one _bulk response item is a `create` the indexer had already applied.
     *
     * A resend of a document with a caller-supplied `_id` that an earlier attempt did apply is
     * answered with a per-item 409 `version_conflict_engine_exception` on the `create` action.
     *
     * @param item One element of the response's "items" array.
     * @return true only when the item has a "create" key whose "status" is 409 and whose
     * "error.type" is "version_conflict_engine_exception"; false if any of them is missing or of
     * another type.
     */
    static bool isAppliedCreateConflict(simdjson::dom::element item)
    {
        simdjson::dom::element create;
        if (item["create"].get(create) != simdjson::SUCCESS)
        {
            return false;
        }

        int64_t status {0};
        if (create["status"].get_int64().get(status) != simdjson::SUCCESS || status != HTTP_VERSION_CONFLICT)
        {
            return false;
        }

        std::string_view errorType;
        if (create["error"]["type"].get_string().get(errorType) != simdjson::SUCCESS)
        {
            return false;
        }

        return errorType == "version_conflict_engine_exception";
    }

    /**
     * @brief Cheap check of the "errors" field in the head of an OpenSearch _bulk response.
     *
     * A bulk response starts with {"took":N,"errors":false,...}. This scans the first bytes
     * for the "errors" key and inspects its value token, so the happy path skips parsing the
     * items and never parks a copy of the payload + response in the logger queue.
     * Conservative: if the field cannot be found or recognized in the head, reports true so
     * the full parse of the items decides.
     *
     * @param response Raw HTTP _bulk response body.
     * @return false only when the response head contains "errors": false; true otherwise.
     */
    static bool bulkResponseHasErrors(std::string_view response)
    {
        constexpr std::string_view KEY {"\"errors\""};
        constexpr size_t HEAD_BYTES {256};

        const auto keyPos = response.substr(0, HEAD_BYTES).find(KEY);
        if (keyPos == std::string_view::npos)
        {
            return true; // conservative: let the full parse decide
        }

        auto pos = keyPos + KEY.size();
        while (pos < response.size() && (response[pos] == ':' || response[pos] == ' ' || response[pos] == '\t' ||
                                         response[pos] == '\n' || response[pos] == '\r'))
        {
            ++pos;
        }
        return !(pos < response.size() && response[pos] == 'f');
    }

    ~IndexerConnectorAsyncImpl()
    {
        m_stopping.store(true);
        if (m_queue)
        {
            m_queue->stop();
        }
    }

    explicit IndexerConnectorAsyncImpl(
        const nlohmann::json& config,
        const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
            logFunction,
        THttpRequest* httpRequest = nullptr,
        std::unique_ptr<TSelector> selector = nullptr,
        std::string callerName = "",
        std::optional<SecureCommunication> secureCommunication = std::nullopt,
        IndexerBulkQueue::PauseObserver pauseObserver = {},
        size_t discardSummaryIntervalSec = 30)
        : m_httpRequest(httpRequest ? httpRequest : &THttpRequest::instance())
        , m_logFn {}
        , m_discardSummaryInterval(discardSummaryIntervalSec)
    {
        m_logFn = LogFn {callerName}.compose("indexer-connector");
        // Install caller context so sub-objects (queues, dispatchers) pick up the right base tag
        // via makeLibLogFn(). Restores the previous TL value when the constructor exits.
        const Log::ScopedModuleLogFn guard {callerName.empty() ? LogFn {"indexer-connector"} : LogFn {callerName}};

        if (logFunction)
        {
            Log::assignLogFunction(logFunction);
        }

        // `hosts` FIRST. Deliberately reordered: it used to be checked between the ssl block and the
        // keystore read. It is the cheapest check and the most common one to fail, and doing it first
        // means a config with no hosts never opens `queue/keystore` (RocksDB) on its way to throwing.
        // Only observable change: with BOTH a nonexistent CA file and no hosts, the reported error is
        // now the hosts one.
        if (!config.contains("hosts") || config.at("hosts").empty())
        {
            throw IndexerConnectorException("No hosts found in the configuration");
        }

        // Supplied by an IndexerSession when several connectors share one; built here otherwise.
        // Either way this connector keeps its own copy: the selector is only one of six consumers,
        // every bulk/search request below uses it too.
        m_secureCommunication =
            secureCommunication ? std::move(*secureCommunication) : buildSecureCommunication(config, m_logFn);

        if (selector)
        {
            m_selector = std::move(selector);
        }
        else
        {
            // Health-monitor polling period, read only by whoever builds the monitor.
            const auto monitoringInterval = config.contains("monitoring_interval_seconds") &&
                                                    config.at("monitoring_interval_seconds").is_number_integer()
                                                ? config.at("monitoring_interval_seconds").get<long>()
                                                : DEFAULT_MONITORING_INTERVAL_SECONDS;
            if (monitoringInterval < 1)
            {
                throw IndexerConnectorException("monitoring_interval_seconds must be >= 1");
            }

            m_selector = std::make_unique<TSelector>(
                config.at("hosts"), static_cast<uint32_t>(monitoringInterval), m_secureCommunication);
        }

        // Read max queue size (in bytes) from config, default to unlimited if not specified
        m_maxQueueBytes = config.contains("max_queue_bytes") && config.at("max_queue_bytes").is_number_unsigned()
                              ? config.at("max_queue_bytes").get<size_t>()
                              : 0; // 0 means unlimited

        // Read flush interval from config; the template parameter acts as a fallback default.
        // Accept both signed and unsigned JSON integers (nlohmann stores bare literals as signed).
        m_flushInterval =
            config.contains("flush_interval_seconds") && config.at("flush_interval_seconds").is_number_integer()
                ? config.at("flush_interval_seconds").get<size_t>()
                : FlushInterval;

        m_bulkMaxBytes = config.contains("bulk_max_bytes") && config.at("bulk_max_bytes").is_number_integer()
                             ? config.at("bulk_max_bytes").get<size_t>()
                             : BulkMaxBytes;

        m_maxRetryDelay =
            config.contains("max_retry_delay_seconds") && config.at("max_retry_delay_seconds").is_number_integer()
                ? config.at("max_retry_delay_seconds").get<size_t>()
                : MaxRetryDelay;
        if (m_maxRetryDelay < RetryDelay)
        {
            throw IndexerConnectorException("max_retry_delay_seconds must be >= the base retry delay");
        }

        m_requestTimeoutMs =
            config.contains("request_timeout_seconds") && config.at("request_timeout_seconds").is_number_integer()
                ? config.at("request_timeout_seconds").get<long>() * 1000
                : m_requestTimeoutMs;
        if (m_requestTimeoutMs < 0)
        {
            throw IndexerConnectorException("request_timeout_seconds must be >= 0 (0 disables the bound)");
        }

        // Error-logger sizing: bounded queue (elements) and thread count. Only responses with item
        // errors that are not retried are enqueued (see onSuccess), so small defaults suffice. The
        // logger only writes diagnostics: what is requeued and the backoff are decided in onSuccess.
        m_loggerQueueSize = config.contains("logger_queue_size") && config.at("logger_queue_size").is_number_integer()
                                ? config.at("logger_queue_size").get<size_t>()
                                : DEFAULT_LOGGER_QUEUE_SIZE;
        m_loggerThreads = config.contains("logger_threads") && config.at("logger_threads").is_number_integer()
                              ? config.at("logger_threads").get<size_t>()
                              : DEFAULT_LOGGER_THREADS;
        if (m_loggerQueueSize == 0)
        {
            m_loggerQueueSize = DEFAULT_LOGGER_QUEUE_SIZE;
        }
        if (m_loggerThreads == 0)
        {
            m_loggerThreads = DEFAULT_LOGGER_THREADS;
        }

        m_loggerProcessor = std::make_unique<ThreadLoggerQueue>(
            [this](const IndexerResponse& data)
            {
                // Use thread_local parser for better performance and memory reuse
                thread_local simdjson::dom::parser parser;
                simdjson::dom::element parsedResponse;

                if (auto parseResult = parser.parse(data.m_response).get(parsedResponse);
                    parseResult != simdjson::SUCCESS)
                {
                    LOGFN_DEBUG2(
                        m_logFn, "Failed to parse the indexer response %s", printableForLog(data.m_response).c_str());
                    return;
                }

                // Fast path: check errors field first
                if (simdjson::dom::element errorsElement;
                    parsedResponse["errors"].get(errorsElement) != simdjson::SUCCESS ||
                    !errorsElement.get_bool().value_unsafe())
                {
                    return;
                }

                // Get items array. onSuccess only enqueues responses whose items it could match with the
                // events, so a missing array or a count mismatch was already reported there.
                simdjson::dom::array itemsArray;
                if (parsedResponse["items"].get_array().get(itemsArray) != simdjson::SUCCESS)
                {
                    return;
                }

                const size_t itemsSize = itemsArray.size();
                if (data.m_boundaries.size() != itemsSize)
                {
                    return;
                }

                // Pre-compute payload view once
                const std::string_view payloadView = data.m_payload;
                const size_t payloadSize = payloadView.size();

                // Process items with optimized iteration
                size_t itemIndex = 0;
                for (const auto& item : itemsArray)
                {
                    // An already applied `create` (resend of a document an earlier attempt indexed)
                    // is counted by onSuccess as deduplicated: no line, not a failure.
                    if (isAppliedCreateConflict(item))
                    {
                        ++itemIndex;
                        continue;
                    }

                    // Try to find the operation element (could be "index", "create", "delete")
                    simdjson::dom::element operationElement;
                    bool foundOperation = false;
                    bool isDelete = false;

                    if (item["index"].get(operationElement) == simdjson::SUCCESS)
                    {
                        foundOperation = true;
                    }
                    else if (item["create"].get(operationElement) == simdjson::SUCCESS)
                    {
                        foundOperation = true;
                    }
                    else if (item["delete"].get(operationElement) == simdjson::SUCCESS)
                    {
                        foundOperation = true;
                        isDelete = true;
                    }

                    if (!foundOperation)
                    {
                        ++itemIndex;
                        continue;
                    }

                    simdjson::dom::element errorElement;
                    if (operationElement["error"].get(errorElement) != simdjson::SUCCESS)
                    {
                        ++itemIndex;
                        continue;
                    }

                    // Per-item 429 (circuit_breaking_exception, es_rejected_execution_exception): the
                    // indexer is shedding load. onSuccess already requeued the item and logged the batch.
                    if (int64_t itemStatus = 0;
                        operationElement["status"].get_int64().get(itemStatus) == simdjson::SUCCESS &&
                        itemStatus == HTTP_TOO_MANY_REQUESTS)
                    {
                        ++itemIndex;
                        continue;
                    }

                    // Extract error details with zero-copy string views
                    std::string_view errorReason = "Unknown reason";
                    std::string_view errorType = "Unknown type";
                    std::string_view causedByReason {""};
                    std::string_view causedByType {""};

                    if (simdjson::dom::element reasonElement;
                        errorElement["reason"].get(reasonElement) == simdjson::SUCCESS)
                    {
                        errorReason = reasonElement.get_string().value_unsafe();
                    }

                    if (simdjson::dom::element typeElement; errorElement["type"].get(typeElement) == simdjson::SUCCESS)
                    {
                        errorType = typeElement.get_string().value_unsafe();
                    }

                    // The cluster refusing writes: onSuccess already requeued the item and logged the batch.
                    if (errorType == "cluster_block_exception")
                    {
                        ++itemIndex;
                        continue;
                    }

                    // Extract caused_by information if available
                    simdjson::dom::element causedByElement;
                    if (errorElement["caused_by"].get(causedByElement) == simdjson::SUCCESS)
                    {
                        if (simdjson::dom::element causedByReasonElement;
                            causedByElement["reason"].get(causedByReasonElement) == simdjson::SUCCESS)
                        {
                            causedByReason = causedByReasonElement.get_string().value_unsafe();
                        }

                        if (simdjson::dom::element causedByTypeElement;
                            causedByElement["type"].get(causedByTypeElement) == simdjson::SUCCESS)
                        {
                            causedByType = causedByTypeElement.get_string().value_unsafe();
                        }
                    }

                    // Optimized payload extraction with boundary checks
                    const size_t startPos = data.m_boundaries[itemIndex];
                    const size_t endPos =
                        (itemIndex == (itemsSize - 1)) ? payloadSize : data.m_boundaries[itemIndex + 1];

                    // The document is event content and never reaches the log: the line names the
                    // target index, the document id and the size. The indexer's own text is escaped
                    // and bounded, since it can quote part of a rejected value.
                    const auto entry = bulkEntryMetadata(payloadView.substr(startPos, endPos - startPos));
                    const auto loggedType = printableForLog(errorType);
                    const auto loggedReason = printableForLog(errorReason);
                    std::string target = "index: '" + printableForLog(entry.index.empty() ? "unknown" : entry.index) +
                                         "', id: '" + printableForLog(entry.id.empty() ? "none" : entry.id) + "'";
                    if (!isDelete)
                    {
                        target += ", document size: " + std::to_string(entry.documentBytes) + " bytes";
                    }

                    // Build error message with caused_by info if available
                    if (!causedByReason.empty() && !causedByType.empty())
                    {
                        const auto loggedCausedByType = printableForLog(causedByType);
                        const auto loggedCausedByReason = printableForLog(causedByReason);
                        LOGFN_WARN(m_logFn,
                                   "Error %s document (type %s - reason: '%s' - caused by: %s - '%s') - %s",
                                   isDelete ? "deleting" : "indexing",
                                   loggedType.c_str(),
                                   loggedReason.c_str(),
                                   loggedCausedByType.c_str(),
                                   loggedCausedByReason.c_str(),
                                   target.c_str());
                    }
                    else
                    {
                        LOGFN_WARN(m_logFn,
                                   "Error %s document (type %s - reason: '%s') - %s",
                                   isDelete ? "deleting" : "indexing",
                                   loggedType.c_str(),
                                   loggedReason.c_str(),
                                   target.c_str());
                    }

                    ++itemIndex;
                }
            },
            static_cast<unsigned int>(m_loggerThreads),
            m_loggerQueueSize);

        m_queue = std::make_unique<IndexerBulkQueue>(
            [this](uint64_t sequence, std::vector<std::string>& dataQueue)
            {
                if (m_stopping.load())
                {
                    LOGFN_DEBUG2(m_logFn, "IndexerConnector is stopping, event processing will be skipped.");
                    throw IndexerConnectorException("IndexerConnector is stopping, event processing will be skipped.");
                }

                // Accumulator for data to be sent to the indexer via bulk requests.
                std::string bulkData;
                std::vector<uint64_t> boundaries;

                const auto bulkSize = dataQueue.size();
                boundaries.reserve(bulkSize);

                for (auto& item : dataQueue)
                {
                    boundaries.push_back(bulkData.size());
                    bulkData.append(item);
                }

                const auto onSuccess = [this, &dataQueue, &bulkData, &boundaries, sequence](std::string&& response)
                {
                    if (m_queue->bulkMaxBytes() != m_bulkMaxBytes && m_successCount == MaxSuccessCount)
                    {
                        LOGFN_DEBUG2(m_logFn, "Resetting bulk max bytes to %zu.", m_bulkMaxBytes);
                        m_queue->bulkMaxBytes(m_bulkMaxBytes);
                        m_error413Logged = false;
                    }

                    if (m_successCount < MaxSuccessCount)
                    {
                        m_successCount++;
                    }

                    // Any HTTP answer other than 500 ends a run of consecutive 500s.
                    m_consecutiveServerErrors = 0;
                    maybeLogDiscardSummary();
                    maybeLogServerRetrySummary();
                    maybeLogRequeueSummary();
                    maybeLogUnclassifiedSummary();

                    // Fast path: when the bulk head reports "errors":false there is nothing to
                    // classify or log — drop payload and response right here instead of parking a
                    // full copy of both in the logger queue (the main RSS driver under sustained load).
                    if (!bulkResponseHasErrors(response))
                    {
                        m_dedupArmed = true;
                        m_queue->reportHealthyResponse(sequence);
                        return;
                    }

                    // The items are classified here, on the dispatch thread, so the ones to retry are back
                    // at the front of the queue before the next batch is taken. Nothing may escape this
                    // block: HTTPRequest would report the exception as a transport failure and the whole
                    // batch, documents the indexer already wrote included, would be sent again.
                    bool decided = false;
                    try
                    {
                        auto verdict = classifyBulkItems(response, dataQueue.size());
                        if (!verdict.classified)
                        {
                            // Nothing requeued and the backoff left as it is: the response says neither
                            // that the indexer is refusing writes nor that it is healthy.
                            noteUnclassified(verdict.reason, dataQueue.size());
                            return;
                        }

                        if (!verdict.retryable.empty())
                        {
                            // Item i of the response is dataQueue[i]. The indexer wrote none of these
                            // items, so resending them cannot duplicate a document. bulkData holds its
                            // own copy for the logger.
                            std::vector<std::string> entries;
                            entries.reserve(verdict.retryable.size());
                            for (const auto index : verdict.retryable)
                            {
                                entries.push_back(std::move(dataQueue[index]));
                            }
                            m_queue->requeueFront(std::move(entries));
                            m_queue->requestBackoff(sequence);
                            decided = true;
                            noteRequeue(verdict.clusterBlocked, verdict.throttled);
                        }
                        else
                        {
                            // Item errors present, but none asked the connector to slow down.
                            m_queue->reportHealthyResponse(sequence);
                            decided = true;
                        }

                        // `create` items an earlier attempt had already applied (a resend after a timeout or a
                        // lost connection): counted, never resent and not logged per document.
                        noteDeduplicated(verdict.applied);

                        if (!verdict.otherErrors)
                        {
                            return;
                        }

                        // Dispatch the other item errors to the logger (bounded queue: drop + warn when it
                        // is full; only their log lines are lost).
                        IndexerResponse responseData(std::move(bulkData), std::move(boundaries), std::move(response));
                        if (m_loggerProcessor->push(std::move(responseData)))
                        {
                            m_loggerDropLogged = false;
                        }
                        else if (!m_loggerDropLogged)
                        {
                            m_loggerDropLogged = true;
                            LOGFN_WARN(m_logFn,
                                       "Indexer error-logger queue is full (%zu elements): bulk error details "
                                       "dropped. Increase 'logger_queue_size' to keep them.",
                                       m_loggerQueueSize);
                        }
                    }
                    catch (...)
                    {
                        // Once the queue holds the decision, only log lines and the logger handoff can fail: the
                        // items are where they belong and only their log lines are lost.
                        if (!decided)
                        {
                            try
                            {
                                noteUnclassified("internal error", dataQueue.size());
                            }
                            catch (...)
                            {
                                // Not even this log line may escape, for the reason above.
                            }
                        }
                    }
                };

                const auto onError = [this, &bulkData, bulkSize](const std::string& error,
                                                                 const long statusCode,
                                                                 const std::string& responseBody)
                {
                    if (isResponseTooLarge(error))
                    {
                        // The indexer answered, so it processed the bulk; only the answer was refused
                        // for its size. Resending would index the batch again, and its outcome per
                        // item is unknown: account for it like any other answer that cannot be read.
                        m_consecutiveServerErrors = 0;
                        noteUnclassified("response larger than the limit", bulkSize, false);
                        return;
                    }
                    else if (statusCode == HTTP_CONTENT_LENGTH)
                    {
                        m_consecutiveServerErrors = 0;
                        constexpr size_t MINIMAL_BULK_BYTES {4096};
                        LOGFN_DEBUG2(m_logFn, "Received 413 error (Payload Too Large). Reducing bulk threshold.");
                        const auto currentBulkMax = m_queue->bulkMaxBytes();
                        const auto halved = currentBulkMax / 2;

                        if (halved < MINIMAL_BULK_BYTES)
                        {
                            // The batch cannot be shrunk any further without going below a sane minimum,
                            // so it can never fit. Log loudly (once) and drop it instead of throwing:
                            // throwing here would make the queue requeue and retry this same batch
                            // forever, since it will never become small enough to succeed.
                            if (!m_error413Logged)
                            {
                                m_error413Logged = true;
                                LOGFN_WARN(m_logFn,
                                           "Bulk threshold too small to halve further (%zu bytes). "
                                           "Review 'http.max_content_length' in wazuh-indexer settings. "
                                           "Current payload size: %zu bytes. Discarding this batch.",
                                           currentBulkMax,
                                           bulkData.size());
                            }
                            // Do not throw, avoid infinite retry loop. Drop this batch and continue with the next.
                            return;
                        }
                        else
                        {
                            LOGFN_DEBUG2(m_logFn, "Reducing bulk max bytes from %zu to %zu.", currentBulkMax, halved);
                            this->m_queue->bulkMaxBytes(halved);
                            m_successCount = 0;
                            throw IndexerConnectorException("Bulk payload too large, reducing threshold.");
                        }
                    }
                    else if (statusCode == HTTP_VERSION_CONFLICT)
                    {
                        m_consecutiveServerErrors = 0;
                        LOGFN_DEBUG2(m_logFn, "Document version conflict, retrying with exponential backoff.");
                        throw IndexerConnectorException(error);
                    }
                    else if (statusCode == HTTP_TOO_MANY_REQUESTS)
                    {
                        m_consecutiveServerErrors = 0;
                        LOGFN_DEBUG2(m_logFn, "Too many requests, retrying with exponential backoff.");
                        throw IndexerConnectorException(error);
                    }
                    else if (statusCode <= 0)
                    {
                        // No HTTP response at all (timeout, connection refused, TLS failure):
                        // Discarding here would turn every transient outage into silent data loss.
                        m_consecutiveServerErrors = 0;
                        LOGFN_DEBUG2(m_logFn,
                                     "Transport-level failure, no HTTP status received (code %ld): %s. "
                                     "Requeueing the batch for retry.",
                                     statusCode,
                                     error.c_str());
                        throw IndexerConnectorException(error);
                    }
                    else if (statusCode == HTTP_BAD_GATEWAY || statusCode == HTTP_SERVICE_UNAVAILABLE ||
                             statusCode == HTTP_GATEWAY_TIMEOUT)
                    {
                        // 503: the indexer refused the request without processing it (no master, shards
                        // unassigned). 502/504: a proxy lost the indexer or its answer, so the bulk may or
                        // may not have been applied. All three describe an indexer that cannot be reached
                        // right now, like a refused connection, and are retried the same way: with backoff
                        // and no attempt limit. Resending a bulk that was applied is harmless for an action
                        // that carries a document id (a `create` is answered with a per-item 409 and counted
                        // as deduplicated, an `index` or `delete` repeats itself); only a data stream
                        // document queued without an id is indexed twice.
                        m_consecutiveServerErrors = 0;
                        noteServerRetry(statusCode, bulkSize, bulkData.size(), 0);
                        throw IndexerConnectorException(error);
                    }
                    else if (statusCode == HTTP_INTERNAL_SERVER_ERROR)
                    {
                        // 500: the indexer failed while handling this request. It may be a passing fault
                        // or this batch may trigger it every time, so it is resent, but not forever: a
                        // batch that always fails would hold the head of the queue. The queue requeues the
                        // batch at the front, so consecutive 500s are answers to the same head batch.
                        // Accepted imprecision: if the bulk threshold changes between attempts or the head
                        // absorbs newer items, the discarded batch may hold items tried fewer times.
                        if (++m_consecutiveServerErrors < MaxServerErrorRetries)
                        {
                            noteServerRetry(statusCode, bulkSize, bulkData.size(), m_consecutiveServerErrors);
                            throw IndexerConnectorException(error);
                        }
                        // Retries exhausted: discard. Note the queue's backoff stays high after this
                        // discard (only reportHealthyResponse() resets it, and a 500 is not a healthy
                        // response), and each retry also waits for the next flush (the requeued batch
                        // does not fill the bulk threshold). Under a persistent 500 each following batch
                        // takes about (MaxServerErrorRetries - 1) x (max retry delay + flush interval) to
                        // be discarded, not the ramp-up time of the first one.
                        m_consecutiveServerErrors = 0;
                        discardBatch(statusCode, bulkSize, error, responseBody, true);
                        return;
                    }
                    else
                    {
                        // Any other status: a 4xx the request itself earned, an unexpected 5xx, or a
                        // redirection, which is never followed (the transport reports it here with its
                        // 3xx status). Resending the same request cannot change the answer.
                        m_consecutiveServerErrors = 0;
                        discardBatch(statusCode, bulkSize, error, responseBody, false);
                    }
                };

                std::string url;
                url = m_selector->getNext();
                url += "/_bulk";
                LOGFN_DEBUG2(m_logFn, "Bulk data: %zu bytes, %zu entries.", bulkData.size(), bulkSize);

                m_httpRequest->post(
                    RequestParameters {
                        .url = HttpURL(url), .data = bulkData, .secureCommunication = m_secureCommunication},
                    PostRequestParametersRValue {.onSuccess = onSuccess, .onError = onError},
                    ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                             .maxResponseSize = IndexerResponseLimits::MAX_BULK_RESPONSE_BYTES,
                                             .followRedirects = false});
            },
            m_maxQueueBytes,
            m_bulkMaxBytes,
            m_flushInterval,
            RetryDelay,
            m_maxRetryDelay,
            std::move(pauseObserver),
            IndexerBulkQueue::DEFAULT_SUMMARY_INTERVAL_SEC,
            m_logFn);
    }

    void bulkIndex(std::string_view id, std::string_view index, std::string_view data)
    {
        bulkIndex(id, index, data, std::string_view());
    }

    void bulkIndex(std::string_view id, std::string_view index, std::string_view data, std::string_view version)
    {
        constexpr auto FORMATTED_SIZE {FORMATTED_LENGTH};
        constexpr auto ID_SIZE {64};
        constexpr auto VERSION_SIZE {32};

        // Validate input parameters
        if (index.empty())
        {
            LOGFN_ERROR(
                m_logFn, "Index name cannot be empty for document: %.*s", static_cast<int>(id.size()), id.data());
            throw IndexerConnectorException("Index name cannot be empty");
        }

        if (data.empty())
        {
            LOGFN_WARN(m_logFn,
                       "Empty data provided for document %.*s in index %.*s",
                       static_cast<int>(id.size()),
                       id.data(),
                       static_cast<int>(index.size()),
                       index.data());
        }

        std::string bulkData;
        bulkData.reserve(data.size() + index.size() + ID_SIZE + FORMATTED_SIZE + VERSION_SIZE);

        bulkData.append(R"({"index":{"_index":")");
        bulkData.append(index);
        if (!version.empty())
        {
            // In case the version is provided, the id must be provided too
            if (!id.empty())
            {
                bulkData.append(R"(","_id":")");
                appendEscapedId(bulkData, id);
            }
            else
            {
                LOGFN_ERROR(m_logFn, "Id must be provided if version value is provided");
                throw IndexerConnectorException("Id must be provided if version value is provided");
            }

            bulkData.append(R"(","version":")");
            bulkData.append(version);
            bulkData.append(R"(","version_type":"external_gte)");
            LOGFN_DEBUG2(m_logFn,
                         "Using external version %.*s for document %.*s",
                         static_cast<int>(version.size()),
                         version.data(),
                         static_cast<int>(id.size()),
                         id.data());
        }
        else
        {
            if (!id.empty())
            {
                bulkData.append(R"(","_id":")");
                appendEscapedId(bulkData, id);
            }
            LOGFN_DEBUG2(m_logFn,
                         "No version specified for document %.*s, using default versioning",
                         static_cast<int>(id.size()),
                         id.data());
        }
        bulkData.append(R"("}})");
        bulkData.append("\n");
        bulkData.append(data);
        bulkData.append("\n");
        m_queue->push(std::move(bulkData));
    }

    /**
     * @brief Queue a delete of ONE document by id, into the same bulk queue as bulkIndex().
     *
     * The queue is the point. It is FIFO, and a batch that fails is pushed back to its FRONT, so a
     * delete queued after an index of the same document is applied after it -- in the same bulk or
     * a later one, never before. A caller that has to remove a document whose own earlier index()
     * may still be sitting in this queue cannot get that ordering any other way: a delete issued
     * through a different connector races the queue, and a `_delete_by_query` would not even see an
     * unrefreshed document.
     *
     * Deleting a document that is not there is not an error: the item comes back `404`
     * ("result": "not_found") with no `error` element, and the response handler above, which inspects
     * `delete` items as well as `index`/`create` ones, only acts on items that carry an `error`, so
     * it is ignored. That makes repeating a delete free.
     */
    void bulkDelete(std::string_view id, std::string_view index)
    {
        constexpr auto FORMATTED_SIZE {24}; // {"delete":{"_index":"","_id":""}} + newline
        constexpr auto ID_SIZE {64};

        if (index.empty())
        {
            LOGFN_ERROR(
                m_logFn, "Index name cannot be empty for document: %.*s", static_cast<int>(id.size()), id.data());
            throw IndexerConnectorException("Index name cannot be empty");
        }

        if (id.empty())
        {
            // A delete action without an `_id` is not a no-op, it is a malformed bulk item that
            // would fail the whole request. There is no by-query form here on purpose.
            LOGFN_ERROR(m_logFn,
                        "Document id cannot be empty for a delete in index %.*s",
                        static_cast<int>(index.size()),
                        index.data());
            throw IndexerConnectorException("Document id cannot be empty for a delete");
        }

        std::string bulkData;
        bulkData.reserve(index.size() + ID_SIZE + FORMATTED_SIZE);

        bulkData.append(R"({"delete":{"_index":")");
        bulkData.append(index);
        bulkData.append(R"(","_id":")");
        appendEscapedId(bulkData, id);
        bulkData.append(R"("}})");
        bulkData.append("\n");
        m_queue->push(std::move(bulkData));
    }

    void bulkIndexDataStream(std::string_view index, std::string_view data)
    {
        bulkIndexDataStream(index, std::string_view(), data);
    }

    void bulkIndexDataStream(std::string_view index, std::string_view id, std::string_view data)
    {
        constexpr auto FORMATTED_SIZE {24};   // {"create":{"_index":""}} + newlines"
        constexpr auto ID_FORMATTED_SIZE {9}; // ,"_id":""

        // Validate input parameters
        if (index.empty())
        {
            throw IndexerConnectorException("Data stream name cannot be empty");
        }

        if (data.empty())
        {
            throw IndexerConnectorException("Data cannot be empty for data stream: " + std::string(index));
        }

        if (id.size() > MAX_DOC_ID_BYTES)
        {
            throw IndexerConnectorException("Document id longer than " + std::to_string(MAX_DOC_ID_BYTES) +
                                            " bytes for data stream: " + std::string(index));
        }

        std::string bulkData;
        bulkData.reserve(data.size() + index.size() + FORMATTED_SIZE +
                         (id.empty() ? 0 : id.size() + ID_FORMATTED_SIZE));

        bulkData.append(R"({"create":{"_index":")");
        bulkData.append(index);
        if (!id.empty())
        {
            bulkData.append(R"(","_id":")");
            appendEscapedId(bulkData, id);
        }
        bulkData.append(R"("}})");
        bulkData.append("\n");
        bulkData.append(data);
        bulkData.append("\n");
        m_queue->push(std::move(bulkData));
    }

    bool isAvailable() const
    {
        return m_selector->isAvailable();
    }

    uint64_t getQueueSize() const
    {
        return m_queue->byteSize();
    }

    uint64_t getDroppedEvents() const
    {
        return m_queue->droppedEvents();
    }

    uint64_t getRequeuedEvents() const
    {
        return m_queue->requeuedEvents();
    }

    uint64_t getDeduplicatedEvents() const
    {
        return m_deduplicated.load(std::memory_order_relaxed);
    }

    PointInTime
    createPointInTime(const std::vector<std::string>& indices, std::string_view keepAlive, bool expandWildcards)
    {
        if (indices.empty())
        {
            throw IndexerConnectorException("Indices list cannot be empty for PIT creation");
        }

        if (keepAlive.empty())
        {
            throw IndexerConnectorException("keepAlive parameter cannot be empty for PIT creation");
        }

        for (const auto& idx : indices)
        {
            if (!isSafeIndexName(idx))
            {
                throw IndexerConnectorException("createPointInTime: unsafe index name '" + idx +
                                                "' (empty or contains characters outside [a-zA-Z0-9._*-])");
            }
        }

        // Build the indices string (comma-separated)
        std::string indicesStr;
        auto reservedSize = [&]() -> std::size_t
        {
            std::size_t size = 0;
            for (const auto& index : indices)
            {
                size += index.size();
            }
            size += indices.size() - 1; // for commas
            return size;
        }();
        indicesStr.reserve(reservedSize);
        for (size_t i = 0; i < indices.size(); ++i)
        {
            if (i > 0)
            {
                indicesStr += ",";
            }
            indicesStr += indices[i];
        }

        // Build the URL with query parameters
        const std::string baseUrl {m_selector->getNext()};
        std::string url;
        // Pre-reserve: base_url + '/' + indices + '/_search/point_in_time?keep_alive=' + keepAlive + potential
        // '&expand_wildcards=all' + '&allow_partial_pit_creation=false'
        url.reserve(baseUrl.size() + 1 + indicesStr.size() + 35 + keepAlive.size() + 25 + 33);
        url = baseUrl;
        url += "/";
        url += indicesStr;
        url += "/_search/point_in_time?keep_alive=";
        url += keepAlive;

        if (expandWildcards)
        {
            url += "&expand_wildcards=all";
        }

        // A PIT over the shards that happen to be reachable hides the missing ones from every search
        // that uses it, so the indexer must refuse to create it instead.
        url += "&allow_partial_pit_creation=false";

        // Variables to capture the response
        std::string pitId;
        uint64_t creationTime = 0;
        bool success = false;
        long errorStatus = 0;
        std::string errorMessage;

        const auto onSuccess = [this, &pitId, &creationTime, &success, &errorMessage](std::string&& response)
        {
            try
            {
                auto jsonResponse = parseIndexerJson(response);

                if (!jsonResponse.contains("pit_id"))
                {
                    errorMessage = "Response does not contain 'pit_id' field";
                    return;
                }

                if (!jsonResponse.contains("creation_time"))
                {
                    errorMessage = "Response does not contain 'creation_time' field";
                    return;
                }

                pitId = jsonResponse["pit_id"].get<std::string>();
                creationTime = jsonResponse["creation_time"].get<uint64_t>();
                success = true;

                LOGFN_DEBUG2(
                    m_logFn, "PIT created successfully. PIT ID: %s, Creation time: %lu", pitId.c_str(), creationTime);
            }
            catch (const std::exception& e)
            {
                errorMessage = std::string("Failed to parse PIT response: ") + e.what();
                LOGFN_DEBUG1(m_logFn, "%s", errorMessage.c_str());
            }
        };

        const auto onError = [this, &errorMessage, &errorStatus](
                                 const std::string& error, const long statusCode, const std::string& responseBody)
        {
            errorStatus = statusCode;
            errorMessage = "Failed to create PIT. Error: " + error + ", Status code: " + std::to_string(statusCode) +
                           ", Response: " + indexerErrorBodyForLog(responseBody);
            LOGFN_DEBUG1(m_logFn, "%s", errorMessage.c_str());
        };

        // Execute the POST request synchronously
        m_httpRequest->post(
            RequestParameters {.url = HttpURL(url), .secureCommunication = m_secureCommunication},
            PostRequestParametersRValue {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                     .maxResponseSize = IndexerResponseLimits::MAX_CONTROL_RESPONSE_BYTES,
                                     .followRedirects = false});

        if (!success)
        {
            throw IndexerConnectorException(errorMessage.empty() ? "Failed to create PIT" : errorMessage,
                                            IndexerConnectorException::Category::Other,
                                            errorStatus);
        }

        // Return the PointInTime object
        return PointInTime(std::move(pitId), creationTime, keepAlive);
    }

    void deletePointInTime(const PointInTime& pit)
    {
        try
        {
            const std::string& pitId = pit.getPitId();
            if (pitId.empty())
            {
                throw IndexerConnectorException("PIT ID is empty, cannot delete PIT");
            }

            const std::string baseUrl {m_selector->getNext()};
            std::string url;
            url.reserve(baseUrl.size() + 25); // base_url + '/_search/point_in_time'
            url = baseUrl;
            url += "/_search/point_in_time";

            nlohmann::json deleteBody;
            deleteBody["pit_id"] = pitId;

            const auto onSuccess = [this](const std::string& response)
            {
                LOGFN_DEBUG2(m_logFn, "PIT successfully deleted. Response: %s", printableForLog(response).c_str());
            };

            const auto onError =
                [&pitId](const std::string& error, const long statusCode, const std::string& responseBody)
            {
                throw IndexerConnectorException("Failed to delete PIT " + pitId + ". Error: " + error +
                                                ", Status: " + std::to_string(statusCode) +
                                                ", Response: " + indexerErrorBodyForLog(responseBody));
            };

            m_httpRequest->delete_(
                RequestParameters {
                    .url = HttpURL(url), .data = deleteBody.dump(), .secureCommunication = m_secureCommunication},
                PostRequestParametersRValue {.onSuccess = onSuccess, .onError = onError},
                ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                         .maxResponseSize = IndexerResponseLimits::MAX_CONTROL_RESPONSE_BYTES,
                                         .followRedirects = false});
        }
        catch (const std::exception& e)
        {
            throw IndexerConnectorException(std::string("Error deleting PIT: ") + e.what());
        }
        catch (...)
        {
            throw IndexerConnectorException("Unknown error deleting PIT");
        }
    }
    nlohmann::json search(const PointInTime& pit,
                          std::size_t size,
                          const nlohmann::json& query,
                          const nlohmann::json& sort,
                          const std::optional<nlohmann::json>& searchAfter,
                          const std::optional<nlohmann::json>& source,
                          const std::optional<nlohmann::json>& slice = std::nullopt)
    {
        // Build the search request body
        nlohmann::json requestBody;
        requestBody["size"] = size;
        requestBody["pit"]["id"] = pit.getPitId();
        requestBody["pit"]["keep_alive"] = pit.getKeepAlive();
        requestBody["query"] = query;
        requestBody["sort"] = sort;

        if (source.has_value())
        {
            requestBody["_source"] = source.value();
        }

        if (slice.has_value())
        {
            requestBody["slice"] = slice.value();
        }

        // Add track_total_hits only if searchAfter is not provided
        if (!searchAfter.has_value())
        {
            requestBody["track_total_hits"] = true;
        }
        else
        {
            requestBody["search_after"] = searchAfter.value();
        }

        // Build the URL
        const std::string baseUrl {m_selector->getNext()};
        std::string url;
        url.reserve(baseUrl.size() + 46); // base_url + '/_search?allow_partial_search_results=false'
        url = baseUrl;
        url += "/_search?allow_partial_search_results=false";

        // Variables to capture the response
        nlohmann::json hitsResult;
        bool success = false;
        std::string errorMessage;

        // An answer that cannot be used is recorded here and thrown once post() has returned: the transport
        // reports an exception that leaves a success callback as a transport failure of its own, which would
        // bury the reason under a status and a text that describe neither the indexer nor the answer.
        std::optional<std::string> invalidResponse;
        const auto onSuccess = [&hitsResult, &success, &invalidResponse](std::string&& response)
        {
            try
            {
                auto jsonResponse = parseIndexerJson(response);

                // Check if the response contains hits
                if (!jsonResponse.contains("hits"))
                {
                    invalidResponse = "Response does not contain 'hits' field";
                    return;
                }

                hitsResult = std::move(jsonResponse["hits"]);
                success = true;
            }
            catch (const nlohmann::json::exception& e)
            {
                invalidResponse = std::string("Failed to parse search response: ") + e.what();
            }
        };

        const auto onError = [](const std::string& error, const long statusCode, const std::string& responseBody)
        {
            throw IndexerConnectorException("Search request failed with status " + std::to_string(statusCode) + ": " +
                                                error + ". Response: " + indexerErrorBodyForLog(responseBody),
                                            IndexerConnectorException::Category::Other,
                                            statusCode);
        };

        // Execute the POST request synchronously
        m_httpRequest->post(
            RequestParameters {
                .url = HttpURL(url), .data = requestBody.dump(), .secureCommunication = m_secureCommunication},
            PostRequestParametersRValue {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                     .maxResponseSize = IndexerResponseLimits::MAX_SEARCH_RESPONSE_BYTES,
                                     .followRedirects = false});

        if (invalidResponse)
        {
            throw IndexerConnectorException("Search request returned an invalid response: " + *invalidResponse,
                                            IndexerConnectorException::Category::DocumentRejected);
        }

        if (!success)
        {
            throw IndexerConnectorException("Search request failed",
                                            IndexerConnectorException::Category::DocumentRejected);
        }

        return hitsResult;
    }

    /**
     * @brief Execute a search query on an index or alias without PIT.
     *
     * @param index Index or alias name.
     * @param size Maximum number of documents to return.
     * @param query Query object.
     * @param source Optional source filtering configuration.
     * @return The hits object from the search response.
     * @throws IndexerConnectorException if the index name fails isSafeIndexName() or the search fails.
     */
    nlohmann::json search(std::string_view index,
                          std::size_t size,
                          const nlohmann::json& query,
                          const std::optional<nlohmann::json>& source)
    {
        if (!isSafeIndexName(index))
        {
            throw IndexerConnectorException("search: unsafe index name '" + std::string(index) +
                                            "' (empty or contains characters outside [a-zA-Z0-9._*-])");
        }

        // Build the search request body
        nlohmann::json requestBody;
        requestBody["size"] = size;
        requestBody["track_total_hits"] = true;
        requestBody["stored_fields"] = nlohmann::json::array();
        requestBody["query"] = query;

        // Add source filtering if provided
        if (source.has_value())
        {
            requestBody["_source"] = source.value();
        }

        // Build the URL
        std::string url {};
        url.reserve(128);
        url = m_selector->getNext();
        url += "/";
        url += index;
        url += "/_search?allow_partial_search_results=false";

        // Variables to capture the response
        bool success = false;
        nlohmann::json hitsResult;

        // Define success callback
        // Recorded and thrown after post(), for the reason given in the point in time search above.
        std::optional<std::string> invalidResponse;
        auto onSuccess = [&success, &hitsResult, &invalidResponse](const std::string& responseBody)
        {
            try
            {
                auto jsonResponse = parseIndexerJson(responseBody);

                // Check if the response contains hits
                if (!jsonResponse.contains("hits"))
                {
                    invalidResponse = "Search response does not contain 'hits' field";
                    return;
                }

                hitsResult = jsonResponse["hits"];
                success = true;
            }
            catch (const nlohmann::json::exception& e)
            {
                invalidResponse = "Failed to parse search response: " + std::string(e.what());
            }
        };

        // Define error callback
        auto onError = [](const std::string& error, const long statusCode, const std::string& responseBody)
        {
            throw IndexerConnectorException("Search request failed with status " + std::to_string(statusCode) + ": " +
                                                error + ". Response: " + indexerErrorBodyForLog(responseBody),
                                            IndexerConnectorException::Category::Other,
                                            statusCode);
        };

        // Execute the POST request synchronously
        m_httpRequest->post(
            RequestParameters {
                .url = HttpURL(url), .data = requestBody.dump(), .secureCommunication = m_secureCommunication},
            PostRequestParametersRValue {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                     .maxResponseSize = IndexerResponseLimits::MAX_SEARCH_RESPONSE_BYTES,
                                     .followRedirects = false});

        if (invalidResponse)
        {
            throw IndexerConnectorException("Search request returned an invalid response: " + *invalidResponse);
        }

        if (!success)
        {
            throw IndexerConnectorException("Search request failed");
        }

        return hitsResult;
    }

private:
    /// Outcome of classifying the items of a bulk response that reports errors (see classifyBulkItems()).
    struct BulkItemVerdict
    {
        /// False when the items could not be matched with the events sent; `reason` says why.
        bool classified {false};
        const char* reason {""};
        /// Indexes of the items to resend, ascending: rejected with a cluster_block_exception or a 429.
        std::vector<size_t> retryable;
        size_t clusterBlocked {0};
        size_t throttled {0};
        /// `create` items answered 409 version_conflict_engine_exception: an earlier attempt had already
        /// applied them. Neither retried nor an error (see isAppliedCreateConflict()).
        size_t applied {0};
        /// Some item failed with another error, which is logged with its document and not retried.
        bool otherErrors {false};
    };

    /**
     * @brief Classifies the items of a bulk response that reports errors. Dispatch thread only (it uses
     * m_bulkParser).
     *
     * An item is retried when the indexer rejected it without writing it, for a reason that goes away on its
     * own: a 429 (load shedding) or a cluster_block_exception (writes blocked). A response whose "errors" is
     * false or absent is classified with nothing to retry. It is unclassified when it cannot be parsed, has
     * no items array, or its item count differs from the events sent: item i must be event i.
     * A `create` item answered 409 version_conflict_engine_exception is counted in `applied`: the document is
     * already there, so it is neither retried nor another error.
     *
     * Known limitation: each item is judged on its own. When a batch holds several operations on the same
     * document and the indexer rejects an earlier one but writes a later one, the earlier one is still resent
     * and lands after it, so it can overwrite the newer document or recreate a deleted one.
     *
     * @param response Raw HTTP _bulk response body.
     * @param events Number of events in the batch.
     * @return The verdict; never throws (an internal failure yields an unclassified verdict).
     */
    BulkItemVerdict classifyBulkItems(std::string_view response, const size_t events) noexcept
    {
        BulkItemVerdict verdict;
        try
        {
            simdjson::dom::element parsedResponse;
            if (m_bulkParser.parse(response.data(), response.size()).get(parsedResponse) != simdjson::SUCCESS)
            {
                verdict.reason = "unparseable response";
                return verdict;
            }

            if (bool errors = false; parsedResponse["errors"].get_bool().get(errors) != simdjson::SUCCESS || !errors)
            {
                verdict.classified = true;
                return verdict;
            }

            simdjson::dom::array items;
            if (parsedResponse["items"].get_array().get(items) != simdjson::SUCCESS)
            {
                verdict.reason = "no items array";
                return verdict;
            }

            if (items.size() != events)
            {
                verdict.reason = "item count mismatch";
                return verdict;
            }

            size_t index = 0;
            for (const auto& item : items)
            {
                simdjson::dom::element operation;
                simdjson::dom::element error;
                if (isAppliedCreateConflict(item))
                {
                    ++verdict.applied;
                }
                else if ((item["index"].get(operation) == simdjson::SUCCESS ||
                          item["create"].get(operation) == simdjson::SUCCESS ||
                          item["delete"].get(operation) == simdjson::SUCCESS) &&
                         operation["error"].get(error) == simdjson::SUCCESS)
                {
                    int64_t status = 0;
                    std::string_view type;
                    if (operation["status"].get_int64().get(status) == simdjson::SUCCESS &&
                        status == HTTP_TOO_MANY_REQUESTS)
                    {
                        ++verdict.throttled;
                        verdict.retryable.push_back(index);
                    }
                    else if (error["type"].get_string().get(type) == simdjson::SUCCESS &&
                             type == "cluster_block_exception")
                    {
                        ++verdict.clusterBlocked;
                        verdict.retryable.push_back(index);
                    }
                    else
                    {
                        verdict.otherErrors = true;
                    }
                }
                ++index;
            }
            verdict.classified = true;
        }
        catch (...)
        {
            verdict = BulkItemVerdict {};
            verdict.reason = "internal error";
        }
        return verdict;
    }

    /**
     * @brief Counts the already applied `create` items of one classified bulk response. One WARN per streak:
     * it is logged again only after a classified response without any (an HTTP error answer, or a response
     * whose items cannot be matched with the batch, does not end the streak). Dispatch thread only.
     *
     * @param applied Items of the response counted in BulkItemVerdict::applied.
     */
    void noteDeduplicated(const size_t applied)
    {
        if (applied == 0)
        {
            m_dedupArmed = true;
            return;
        }

        m_deduplicated.fetch_add(applied, std::memory_order_relaxed);
        if (m_dedupArmed)
        {
            m_dedupArmed = false;
            LOGFN_WARN(m_logFn,
                       "Indexer already had %zu document(s) of a resent bulk (an earlier attempt was applied after a "
                       "timeout or connection loss); they were not indexed twice.",
                       applied);
        }
    }

    /**
     * @brief Logs the items of one batch requeued for retry: one WARN that opens a window plus, while
     * requeues continue, a summary at most once every m_discardSummaryInterval seconds (the discard
     * window's rules, see discardBatch()). Dispatch thread only.
     *
     * @param clusterBlocked Items rejected with a cluster_block_exception.
     * @param throttled Items rejected with a 429.
     */
    void noteRequeue(const size_t clusterBlocked, const size_t throttled)
    {
        const auto events = clusterBlocked + throttled;
        LOGFN_DEBUG1(m_logFn,
                     "Requeued %zu rejected document(s) for retry (cluster_block_exception: %zu, HTTP 429: %zu).",
                     events,
                     clusterBlocked,
                     throttled);

        if (!m_requeueWindowOpen)
        {
            LOGFN_WARN(m_logFn,
                       "Indexer rejected %zu document(s) in this batch (cluster_block_exception: %zu, HTTP 429: "
                       "%zu); requeued for retry. Backing off future sends. Further requeues are summarized every "
                       "%zu seconds.",
                       events,
                       clusterBlocked,
                       throttled,
                       m_discardSummaryInterval);
            m_requeueWindowOpen = true;
            m_requeueWindowStart = std::chrono::steady_clock::now();
            return;
        }

        m_pendingRequeueEvents += events;
        ++m_pendingRequeueBatches;
        m_pendingRequeueClusterBlocked += clusterBlocked;
        m_pendingRequeueThrottled += throttled;
        maybeLogRequeueSummary();
    }

    /// Closes the requeue log window after m_discardSummaryInterval seconds, with a "Requeues continue"
    /// summary when requeues happened in it (see maybeLogDiscardSummary()). Dispatch thread only.
    void maybeLogRequeueSummary()
    {
        if (!m_requeueWindowOpen)
        {
            return;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_requeueWindowStart);
        if (elapsed < std::chrono::seconds(m_discardSummaryInterval))
        {
            return;
        }

        if (m_pendingRequeueBatches == 0)
        {
            m_requeueWindowOpen = false;
            return;
        }

        LOGFN_WARN(m_logFn,
                   "Requeues continue: %zu document(s) in %zu batch(es) in the last %lld seconds "
                   "(cluster_block_exception: %zu, HTTP 429: %zu).",
                   m_pendingRequeueEvents,
                   m_pendingRequeueBatches,
                   static_cast<long long>(elapsed.count()),
                   m_pendingRequeueClusterBlocked,
                   m_pendingRequeueThrottled);

        m_pendingRequeueEvents = 0;
        m_pendingRequeueBatches = 0;
        m_pendingRequeueClusterBlocked = 0;
        m_pendingRequeueThrottled = 0;
        m_requeueWindowStart = now;
    }

    /**
     * @brief Logs a bulk answer whose outcome per item is not known: nothing of it was requeued and the
     * backoff was left as it was. Same window rules as noteRequeue(). Dispatch thread only.
     *
     * @param reason Why (static text).
     * @param events Number of events in the batch.
     * @param answerRead False when the answer itself was refused (larger than the size limit), so it
     * reported nothing; true when it was read, reported errors, and its items could not be matched.
     */
    void noteUnclassified(const char* reason, const size_t events, const bool answerRead = true)
    {
        LOGFN_DEBUG1(m_logFn, "Bulk response not classified (%s), %zu event(s).", reason, events);

        if (!m_unclassifiedWindowOpen)
        {
            if (answerRead)
            {
                LOGFN_WARN(m_logFn,
                           "Indexer bulk response reports errors but could not be classified (%s): %zu document(s) "
                           "were not requeued and their delivery is unknown. Further occurrences are summarized "
                           "every %zu seconds.",
                           reason,
                           events,
                           m_discardSummaryInterval);
            }
            else
            {
                LOGFN_WARN(m_logFn,
                           "Indexer bulk response could not be read (%s): %zu document(s) were not sent again and "
                           "their delivery is unknown. Further occurrences are summarized every %zu seconds.",
                           reason,
                           events,
                           m_discardSummaryInterval);
            }
            m_unclassifiedWindowOpen = true;
            m_unclassifiedWindowStart = std::chrono::steady_clock::now();
            return;
        }

        m_pendingUnclassifiedEvents += events;
        ++m_pendingUnclassifiedBatches;
        if (!answerRead)
        {
            ++m_pendingUnclassifiedNotRead;
        }
        maybeLogUnclassifiedSummary();
    }

    /// Closes the unclassified-response log window after m_discardSummaryInterval seconds, with a summary
    /// when more such responses arrived in it (see maybeLogDiscardSummary()). Dispatch thread only.
    void maybeLogUnclassifiedSummary()
    {
        if (!m_unclassifiedWindowOpen)
        {
            return;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_unclassifiedWindowStart);
        if (elapsed < std::chrono::seconds(m_discardSummaryInterval))
        {
            return;
        }

        if (m_pendingUnclassifiedBatches == 0)
        {
            m_unclassifiedWindowOpen = false;
            return;
        }

        LOGFN_WARN(m_logFn,
                   "Unclassified bulk responses continue: %zu batch(es), %zu document(s) in the last %lld seconds "
                   "(response not read: %zu batch(es), errors not matched with the batch: %zu).",
                   m_pendingUnclassifiedBatches,
                   m_pendingUnclassifiedEvents,
                   static_cast<long long>(elapsed.count()),
                   m_pendingUnclassifiedNotRead,
                   m_pendingUnclassifiedBatches - m_pendingUnclassifiedNotRead);

        m_pendingUnclassifiedEvents = 0;
        m_pendingUnclassifiedBatches = 0;
        m_pendingUnclassifiedNotRead = 0;
        m_unclassifiedWindowStart = now;
    }

    /**
     * @brief Discards a batch after an indexer response: counts it in getDroppedEvents() and logs it
     * with one WARN that opens a window plus, while discards continue, a summary at most once every
     * m_discardSummaryInterval seconds (see maybeLogDiscardSummary()). Dispatch thread only.
     *
     * @param statusCode HTTP status of the _bulk response.
     * @param events Number of events in the discarded batch.
     * @param error Error message of the request.
     * @param responseBody Body of the response (logged at DEBUG2 only).
     * @param exhausted True when the batch is discarded after MaxServerErrorRetries consecutive 500.
     */
    void discardBatch(const long statusCode,
                      const size_t events,
                      const std::string& error,
                      const std::string& responseBody,
                      const bool exhausted)
    {
        m_queue->recordDiscarded(events);

        LOGFN_DEBUG1(
            m_logFn, "Bulk request discarded: HTTP %ld, %zu event(s), error: %s.", statusCode, events, error.c_str());
        LOGFN_DEBUG2(m_logFn, "Discarded bulk response body: %s", printableForLog(responseBody).c_str());

        if (!m_discardWindowOpen)
        {
            if (exhausted)
            {
                LOGFN_WARN(m_logFn,
                           "Discarding %zu event(s): bulk request answered HTTP %ld on %zu consecutive attempts. "
                           "Further discards are summarized every %zu seconds.",
                           events,
                           statusCode,
                           MaxServerErrorRetries,
                           m_discardSummaryInterval);
            }
            else
            {
                LOGFN_WARN(m_logFn,
                           "Discarding %zu event(s): bulk request answered HTTP %ld. "
                           "Further discards are summarized every %zu seconds.",
                           events,
                           statusCode,
                           m_discardSummaryInterval);
            }
            m_discardWindowOpen = true;
            m_discardWindowStart = std::chrono::steady_clock::now();
            return;
        }

        m_pendingDiscardEvents += events;
        ++m_pendingDiscardBatches;
        if (exhausted)
        {
            m_pendingDiscard500Exhausted += events;
        }
        else
        {
            m_pendingDiscardOther += events;
        }

        maybeLogDiscardSummary();
    }

    /**
     * @brief Closes the discard log window once m_discardSummaryInterval seconds have passed since it
     * was opened or last summarized: with pending discards it logs a "Discards continue" summary and
     * starts a new window; without them it closes the window, so the next discard logs a fresh WARN.
     * Evaluated on the next discard or the next successful response (no timer of its own), so the
     * reliable figure is getDroppedEvents(), not the log. Dispatch thread only.
     */
    void maybeLogDiscardSummary()
    {
        if (!m_discardWindowOpen)
        {
            return;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_discardWindowStart);
        if (elapsed < std::chrono::seconds(m_discardSummaryInterval))
        {
            return;
        }

        if (m_pendingDiscardBatches == 0)
        {
            m_discardWindowOpen = false;
            return;
        }

        LOGFN_WARN(m_logFn,
                   "Discards continue: %zu event(s) in %zu batch(es) in the last %lld seconds (HTTP 500 retries "
                   "exhausted: %zu, other: %zu).",
                   m_pendingDiscardEvents,
                   m_pendingDiscardBatches,
                   static_cast<long long>(elapsed.count()),
                   m_pendingDiscard500Exhausted,
                   m_pendingDiscardOther);

        m_pendingDiscardEvents = 0;
        m_pendingDiscardBatches = 0;
        m_pendingDiscard500Exhausted = 0;
        m_pendingDiscardOther = 0;
        m_discardWindowStart = now;
    }

    /**
     * @brief Logs a batch kept and resent after a 502, 503, 504 or (within its limit) a 500: one WARN that
     * opens a window plus, while such answers continue, a summary at most once every
     * m_discardSummaryInterval seconds (see maybeLogServerRetrySummary()). Nothing is lost here; the line
     * is what tells an operator why the queue is not draining. Dispatch thread only.
     *
     * @param statusCode HTTP status of the _bulk response.
     * @param events Number of events in the batch that is kept.
     * @param bytes Size of that batch.
     * @param attempt For a 500, which consecutive attempt this was (the batch is discarded at
     * MaxServerErrorRetries); 0 for the statuses resent without a limit.
     */
    void noteServerRetry(const long statusCode, const size_t events, const size_t bytes, const size_t attempt)
    {
        LOGFN_DEBUG2(m_logFn,
                     "Bulk request answered HTTP %ld, %zu event(s) kept, retrying with exponential backoff.",
                     statusCode,
                     events);

        m_heldRetryEvents = events;
        m_heldRetryBytes = bytes;

        if (!m_serverRetryWindowOpen)
        {
            if (attempt == 0)
            {
                LOGFN_WARN(m_logFn,
                           "Indexer answered a bulk request with HTTP %ld: its %zu event(s) are kept and sent "
                           "again with backoff until the indexer accepts them. Further occurrences are summarized "
                           "every %zu seconds.",
                           statusCode,
                           events,
                           m_discardSummaryInterval);
            }
            else
            {
                LOGFN_WARN(m_logFn,
                           "Indexer answered a bulk request with HTTP %ld (attempt %zu of %zu): its %zu event(s) "
                           "are kept and sent again with backoff, and discarded if the last attempt gets the same "
                           "answer. Further occurrences are summarized every %zu seconds.",
                           statusCode,
                           attempt,
                           MaxServerErrorRetries,
                           events,
                           m_discardSummaryInterval);
            }
            m_serverRetryWindowOpen = true;
            m_serverRetryWindowStart = std::chrono::steady_clock::now();
            return;
        }

        ++m_pendingServerRetries;
        if (statusCode == HTTP_INTERNAL_SERVER_ERROR)
        {
            ++m_pendingServerRetry500;
        }
        else if (statusCode == HTTP_BAD_GATEWAY)
        {
            ++m_pendingServerRetry502;
        }
        else if (statusCode == HTTP_GATEWAY_TIMEOUT)
        {
            ++m_pendingServerRetry504;
        }
        else
        {
            ++m_pendingServerRetry503;
        }

        maybeLogServerRetrySummary();
    }

    /// Closes the server-retry log window after m_discardSummaryInterval seconds, with a summary when
    /// more such answers arrived in it (see maybeLogDiscardSummary()). Dispatch thread only.
    void maybeLogServerRetrySummary()
    {
        if (!m_serverRetryWindowOpen)
        {
            return;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - m_serverRetryWindowStart);
        if (elapsed < std::chrono::seconds(m_discardSummaryInterval))
        {
            return;
        }

        if (m_pendingServerRetries == 0)
        {
            m_serverRetryWindowOpen = false;
            return;
        }

        // The batch being resent is not in the queue while the processor holds it, so both are given.
        LOGFN_WARN(m_logFn,
                   "Bulk requests are still being refused and resent: %zu attempt(s) in the last %lld seconds "
                   "(HTTP 500: %zu, 502: %zu, 503: %zu, 504: %zu). The batch last refused holds %zu event(s) "
                   "(%zu bytes); %llu more byte(s) wait in the queue behind it.",
                   m_pendingServerRetries,
                   static_cast<long long>(elapsed.count()),
                   m_pendingServerRetry500,
                   m_pendingServerRetry502,
                   m_pendingServerRetry503,
                   m_pendingServerRetry504,
                   m_heldRetryEvents,
                   m_heldRetryBytes,
                   static_cast<unsigned long long>(m_queue->byteSize()));

        m_pendingServerRetries = 0;
        m_pendingServerRetry500 = 0;
        m_pendingServerRetry502 = 0;
        m_pendingServerRetry503 = 0;
        m_pendingServerRetry504 = 0;
        m_serverRetryWindowStart = now;
    }
};
