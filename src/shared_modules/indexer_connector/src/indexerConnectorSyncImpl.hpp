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
#include "defer.hpp"
#include "exponentialBackoff.hpp"
#include "external/nlohmann/json.hpp"
#include "indexerConnector.hpp"
#include "indexerResponse.hpp"
#include "indexerTransport.hpp"
#include "loggerHelper.h"
#include "reflectiveJson.hpp"
#include "safeIndexName.hpp"
#include "secureCommunication.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <exception>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

constexpr auto HTTP_OK {200};
constexpr auto HTTP_CREATED {201};
constexpr auto HTTP_NOT_FOUND {404};
constexpr auto HTTP_VERSION_CONFLICT {409};
constexpr auto HTTP_CONTENT_LENGTH {413};
constexpr auto HTTP_TOO_MANY_REQUESTS {429};
constexpr auto HTTP_BAD_GATEWAY {502};
constexpr auto HTTP_SERVICE_UNAVAILABLE {503};
constexpr auto HTTP_GATEWAY_TIMEOUT {504};

/// Longest bulk operation name (the key of a response item: "index", "delete"...) quoted in a log line.
constexpr std::size_t MAX_LOGGED_OPERATION_BYTES {32};

// A proxy, load balancer or an overloaded node answering for the indexer: transient, retried
// with backoff like 429. 500 is not here: it may be deterministic, and retrying it would only
// burn the budget.
constexpr bool isRetryableServerError(const long statusCode)
{
    return statusCode == HTTP_BAD_GATEWAY || statusCode == HTTP_SERVICE_UNAVAILABLE ||
           statusCode == HTTP_GATEWAY_TIMEOUT;
}
static_assert(isRetryableServerError(502) && isRetryableServerError(503) && isRetryableServerError(504) &&
                  !isRetryableServerError(500) && !isRetryableServerError(501) && !isRetryableServerError(505),
              "only 502, 503 and 504 are retryable server errors");

// JSON structure components for bulk operations
constexpr auto INDEX_OPERATION_PREFIX {20};  // {"index":{"_index":"
constexpr auto DELETE_OPERATION_PREFIX {21}; // {"delete":{"_index":"
constexpr auto ID_FIELD_PREFIX {8};          // ","_id":"
constexpr auto DELETE_ID_FIELD_PREFIX {9};   // ","_id":"
constexpr auto CLOSING_BRACES {2};           // "}}
constexpr auto NEWLINE_CHAR {1};             // \n

// Overhead is the fixed JSON scaffolding for one bulk item:
// {"index":{"_index":"<index>","_id":"<id>"}}
constexpr auto FORMATTED_LENGTH {INDEX_OPERATION_PREFIX + ID_FIELD_PREFIX + CLOSING_BRACES + CLOSING_BRACES +
                                 NEWLINE_CHAR};
// Overhead for delete operations:
// {"delete":{"_index":"<index>","_id":"<id>"}}
constexpr auto DELETE_FORMATTED_LENGTH {DELETE_OPERATION_PREFIX + DELETE_ID_FIELD_PREFIX + CLOSING_BRACES +
                                        NEWLINE_CHAR};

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

// Retries OpenSearch does inside a bulk `update` item on a seq_no conflict before answering 409.
constexpr auto UPDATE_RETRY_ON_CONFLICT {5};

// The 5.0.1 script: external_gte on state.document_version, every admitted document is written.
constexpr std::string_view VERSION_GUARD_SCRIPT {
    R"(if (ctx._source?.state?.document_version == null || ctx._source.state.document_version <= params.doc_version) { ctx._source = params.doc } else { ctx.op = 'none' })"};

// The same guard, plus a no-op for an admitted document identical to the stored one.
constexpr std::string_view SKIP_UNCHANGED_SCRIPT {
    R"(if (ctx.op == 'create') { ctx._source = params.doc } else if (ctx._source?.state?.document_version == null || ctx._source.state.document_version <= params.doc_version) { if (ctx._source.state?.document_version != params.doc.state?.document_version || !ctx._source.equals(params.doc)) { ctx._source = params.doc } else { ctx.op = 'none' } } else { ctx.op = 'none' })"};

/**
 * @brief Builds an update operation with Painless script for version checking
 * @param bulkData The string to append the update operation to
 * @param index Index name
 * @param id Document ID (will be escaped if needed)
 * @param version Document version to check against state.document_version
 * @param data Document data (JSON string)
 * @param unchanged Whether a document identical to the stored one is written again or skipped
 *
 * Both scripts implement external_gte behavior on state.document_version:
 * - Create the document when it does not exist yet
 * - Replace it if state.document_version is null or <= provided version
 * - No-op if state.document_version > provided version
 *
 * UnchangedDocument::Skip adds one rule: an admitted document identical to the stored one is a no-op. It is meant for a
 * caller that resends unchanged documents, such as a session the manager refused and the agent sends again in full on
 * each synchronization cycle; without it the indexer would store a new version of every document the resend carries.
 * Every other writer uses UnchangedDocument::Write and does not pay for the comparison.
 *
 * In the Skip script, creation is decided before the comparison: with `scripted_upsert` the script also runs on a
 * missing document, with `ctx._source` already holding the upsert body, so comparing first would skip the creation
 * itself. The whole-document comparison only runs when the stored and the sent document carry the same
 * `state.document_version`: a differing field already means the documents differ, so the `||` writes without walking
 * them. Both values are read from the documents themselves, not from `params.doc_version`, because the caller passes
 * that version separately from the body and nothing makes them equal. Painless `!=` compares numbers by value, so two
 * equal versions above the boxed-Integer cache (127) are still equal.
 *
 * The no-op is `ctx.op = 'none'`, the value the update API accepts; any other value is still skipped but
 * logged by OpenSearch as a WARN per document. `_update_by_query` scripts use `noop` instead and reject `none`.
 *
 * The action carries `retry_on_conflict`: the update API writes with the seq_no it read the document at, so a
 * concurrent write to the same document (a group or metadata `_update_by_query` from another node) makes the
 * item answer 409 and drop its data. With it, OpenSearch re-reads the document and re-runs the script instead.
 */
inline void appendScriptedUpdate(std::string& bulkData,
                                 std::string_view index,
                                 std::string_view id,
                                 std::string_view version,
                                 std::string_view data,
                                 UnchangedDocument unchanged = UnchangedDocument::Write)
{
    // Build update operation metadata
    bulkData.append(R"({"update":{"_index":")");
    bulkData.append(index);
    bulkData.append(R"(","_id":")");
    appendEscapedId(bulkData, id);
    bulkData.append(R"(","retry_on_conflict":)");
    bulkData.append(std::to_string(UPDATE_RETRY_ON_CONFLICT));
    bulkData.append(R"(}})");
    bulkData.append("\n");

    // Build script that checks state.document_version field
    bulkData.append(R"({"script":{"source":")");
    bulkData.append(unchanged == UnchangedDocument::Skip ? SKIP_UNCHANGED_SCRIPT : VERSION_GUARD_SCRIPT);
    bulkData.append(R"(","lang":"painless","params":{"doc_version":)");
    bulkData.append(version);
    bulkData.append(R"(,"doc":)");
    bulkData.append(data);
    bulkData.append(R"(}},"upsert":)");
    bulkData.append(data);
    bulkData.append(R"(,"scripted_upsert":true})");
    bulkData.append("\n");
}

/// Adds the `_id` of a bulk response item that counts as done to @p stored, when the caller tracks them.
inline void noteStoredItem(const nlohmann::json& result, std::unordered_set<std::string>* stored)
{
    if (!stored)
    {
        return;
    }
    if (const auto id = result.find("_id"); id != result.end() && id->is_string())
    {
        stored->insert(id->get_ref<const std::string&>());
    }
}

/**
 * @brief Validates bulk API response at document level
 * @param response The bulk API response JSON string
 * @param stored When not null, receives the `_id` of every item that counts as done, also when other items failed.
 * @return true if all operations succeeded (or had acceptable version conflicts), false otherwise
 * @throws std::exception if response parsing fails
 *
 * This function validates each document in the bulk response individually.
 * It treats version conflicts where the same document version already exists as success for `index`, `delete`
 * and `create` items; a version conflict on an `update` item is a failure, since its write was refused.
 * Memory-safe: uses nlohmann::json which handles large documents efficiently.
 */
inline bool
validateBulkResponse(const std::string& response, const char* tag, std::unordered_set<std::string>* stored = nullptr)
{
    try
    {
        // Parse response - nlohmann::json handles large documents efficiently
        auto responseJson = parseIndexerJson(response);

        // A _bulk answer always carries `errors`; a 200 body without it is not a bulk result and
        // confirms nothing, so treating it as success would report unindexed documents as indexed.
        if (!responseJson.contains("errors"))
        {
            logWarn(tag, "Bulk response missing 'errors' field, treating as failure");
            return false;
        }

        // If no errors reported, success
        if (!responseJson["errors"].get<bool>())
        {
            if (const auto items = responseJson.find("items"); stored && items != responseJson.end())
            {
                for (const auto& item : *items)
                {
                    if (!item.empty())
                    {
                        noteStoredItem(item.begin().value(), stored);
                    }
                }
            }
            logDebug2(tag, "Bulk operation completed with no errors");
            return true;
        }

        // Errors were reported, validate each item
        if (!responseJson.contains("items") || !responseJson["items"].is_array())
        {
            logWarn(tag, "Bulk response has errors but missing 'items' array");
            return false;
        }

        size_t totalItems = responseJson["items"].size();
        size_t successCount = 0;
        size_t versionConflictAcceptedCount = 0;
        size_t alreadyAbsentDeleteCount = 0;
        size_t realFailureCount = 0;

        // Validate each item individually
        for (const auto& item : responseJson["items"])
        {
            // Each item is an object with one key (operation type: index, delete, update, create)
            if (item.empty())
            {
                realFailureCount++;
                continue;
            }

            // Get the first (and only) key-value pair
            auto it = item.begin();
            const auto& operation = it.key(); // "index", "delete", etc.
            const auto& result = it.value();

            // Check status code
            if (!result.contains("status"))
            {
                logDebug1(tag, "Item missing status field");
                realFailureCount++;
                continue;
            }

            int status = result["status"].get<int>();

            // Success statuses
            if (status == HTTP_OK || status == HTTP_CREATED)
            {
                noteStoredItem(result, stored);
                successCount++;
                continue;
            }

            // Version conflict - check if it's the acceptable type
            if (status == HTTP_VERSION_CONFLICT)
            {
                // A scripted update is retried by OpenSearch itself (retry_on_conflict), so a 409 that still comes
                // back means a concurrent writer refused the write and this item's data was not stored.
                if (operation == "update")
                {
                    const auto docIdIt = result.find("_id");
                    logWarn(tag,
                            "Version conflict on the update of document '%s': the write was refused and its data was "
                            "not stored",
                            docIdIt != result.end() && docIdIt->is_string()
                                ? printableForLog(docIdIt->get_ref<const std::string&>()).c_str()
                                : "unknown");
                    realFailureCount++;
                    continue;
                }

                bool isAcceptableConflict = false;

                // Check if this is a version_conflict_engine_exception
                if (result.contains("error"))
                {
                    const auto& error = result["error"];
                    if (error.contains("type") && error["type"].is_string())
                    {
                        std::string errorType = error["type"].get<std::string>();
                        // version_conflict_engine_exception means document version already exists
                        // This is acceptable for inventory sync - treat as success
                        if (errorType == "version_conflict_engine_exception")
                        {
                            isAcceptableConflict = true;
                            noteStoredItem(result, stored);
                            versionConflictAcceptedCount++;
                            logDebug2(tag,
                                      "Document version conflict (same version already indexed) for %s operation - "
                                      "treating as success",
                                      operation.c_str());
                        }
                    }
                }

                if (!isAcceptableConflict)
                {
                    // Version conflict without the expected error type - treat as failure
                    logWarn(tag,
                            "Version conflict without version_conflict_engine_exception for %s operation",
                            operation.c_str());
                    realFailureCount++;
                }
                continue;
            }

            // A delete of a document that is no longer there answers 404 "result":"not_found" with no `error`: the
            // delete's goal is already met, so it counts as done -- the async connector ignores the very same item.
            // A delete on a missing index carries `index_not_found_exception` and stays a failure.
            if (status == HTTP_NOT_FOUND && operation == "delete" && !result.contains("error") &&
                result.contains("result") && result["result"].is_string() &&
                result["result"].get_ref<const std::string&>() == "not_found")
            {
                noteStoredItem(result, stored);
                alreadyAbsentDeleteCount++;
                const auto docIdIt = result.find("_id");
                logDebug2(tag,
                          "Delete of document '%s' answered 404 not_found: already absent, treating as success",
                          docIdIt != result.end() && docIdIt->is_string()
                              ? docIdIt->get_ref<const std::string&>().c_str()
                              : "?");
                continue;
            }

            // Any other error status is a real failure
            std::string errorMsg = "Unknown error";
            if (result.contains("error"))
            {
                const auto& error = result["error"];
                if (error.is_string())
                {
                    errorMsg = error.get<std::string>();
                }
                else if (error.is_object() && error.contains("reason"))
                {
                    errorMsg = error["reason"].get<std::string>();
                }
            }

            // 'operation' and 'errorMsg' are the indexer's words: one line each, bounded.
            logWarn(tag,
                    "Indexing failure for %s operation (status %d): %s",
                    printableForLog(operation, MAX_LOGGED_OPERATION_BYTES).c_str(),
                    status,
                    printableForLog(errorMsg).c_str());
            realFailureCount++;
        }

        if (realFailureCount > 0)
        {
            logWarn(
                tag,
                "Bulk operation summary: %zu total, %zu success, %zu acceptable version conflicts, %zu already-absent "
                "deletes, %zu failures",
                totalItems,
                successCount,
                versionConflictAcceptedCount,
                alreadyAbsentDeleteCount,
                realFailureCount);
        }
        else
        {
            logDebug2(tag,
                      "Bulk operation summary: %zu total, %zu success, %zu acceptable version conflicts, %zu "
                      "already-absent deletes",
                      totalItems,
                      successCount,
                      versionConflictAcceptedCount,
                      alreadyAbsentDeleteCount);
        }

        // Return success only if no real failures occurred
        return realFailureCount == 0;
    }
    catch (const nlohmann::json::exception& e)
    {
        logWarn(tag, "Failed to parse bulk response: %s", printableForLog(e.what()).c_str());
        return false;
    }
    catch (const std::exception& e)
    {
        logWarn(tag, "Error validating bulk response: %s", printableForLog(e.what()).c_str());
        return false;
    }
}

template<typename TSelector,
         typename THttpRequest,
         size_t MaxBulkSize = 10 * 1024 * 1024,
         size_t RetryDelay = 1,
         size_t FlushInterval = 20,
         size_t MaxRetryDelay = 15,
         size_t ConflictRetryDelayMs = 3000>
class IndexerConnectorSyncImpl final
{
    static_assert(RetryDelay > 0, "RetryDelay must be greater than 0");

    LogFn m_logFn;
    SecureCommunication m_secureCommunication;
    std::unique_ptr<TSelector> m_selector;
    THttpRequest* m_httpRequest;
    std::string m_bulkData;
    std::map<std::string, nlohmann::json, std::less<>> m_deleteByQuery;
    std::vector<std::function<void()>> m_notify;
    /// The `_id` of every document a bulk confirmed while a caller tracks them (trackStored() until
    /// takeStored()); nullopt otherwise. Guarded by m_mutex.
    std::optional<std::unordered_set<std::string>> m_stored;
    std::chrono::steady_clock::time_point m_lastBulkTime;
    std::condition_variable m_cv;
    std::mutex m_mutex;
    // Dedicated to the retry-backoff sleep: processBulk()/processBulkChunk() hold m_mutex while
    // running (see the bulk-thread loop below), so reusing it here would self-deadlock on failure.
    std::mutex m_retryMutex;
    std::condition_variable m_retryCv;
    std::thread m_bulkThread;
    std::atomic<bool> m_stopping {false};
    std::vector<size_t> m_boundaries;
    bool m_shouldNotifyAfterBulk {false};
    size_t m_maxBulkSize {MaxBulkSize};
    size_t m_flushInterval {FlushInterval};
    size_t m_maxRetryDelay {MaxRetryDelay};
    /// Fallbacks for the retry budget ('max_retry_attempts' / 'max_retry_duration_seconds';
    /// 0 disables the corresponding bound). Every retry loop is bounded by both: without a
    /// budget, a persistent 429 or an unreachable indexer blocks the flushing worker -- and the
    /// shard behind it -- forever, long after the caller's response window closed. Sized to fail
    /// a flush before that window (remoted's downstream response timeout, default 20 s) closes;
    /// the cross-team sizing of the whole timeout chain is decided elsewhere.
    static constexpr size_t DEFAULT_MAX_RETRY_ATTEMPTS {5};

    /// A by-query version conflict clears itself after one index refresh, so it retries on its own
    /// attempt count and its own backoff, leaving the budget above intact for a 429 that follows.
    /// `refresh_interval` is not uniform across the state indices: 2s for most of them, but 5s for
    /// `wazuh-states-sca`, which this same retry also covers (isAgentScopedStateIndex,
    /// AGENT_DELETION_SCOPE_BY_QUERY). Three attempts wait 3s and then up to 6s: the second delay is
    /// drawn uniformly from [base, 2*base], so the base has to be 3s for the cumulative wait to clear
    /// a 5s segment on EVERY draw -- at 2s the range is 4s to 6s and the low half of it exhausts the
    /// allowance before the refresh, failing the caller exactly as it did before the retry existed.
    /// And no longer than that: the wait is on the caller's request and on the shard queue behind
    /// it. The wall bound is shared, because the window the caller has to answer in is absolute.
    static constexpr size_t CONFLICT_RETRY_ATTEMPTS {3};
    static constexpr size_t DEFAULT_MAX_RETRY_DURATION_SECONDS {15};
    size_t m_maxRetryAttempts {DEFAULT_MAX_RETRY_ATTEMPTS};
    std::chrono::milliseconds m_maxRetryDuration {std::chrono::seconds {DEFAULT_MAX_RETRY_DURATION_SECONDS}};
    /// The `_bulk` requests actually sent (attempts, splits and retries included), for callers
    /// whose own flush accounting would otherwise under-count the real request traffic. Atomics:
    /// bumped under m_mutex by the flushing thread but drained by takeBulkRequestStats() from any
    /// thread.
    std::atomic<uint64_t> m_bulkRequestsSent {0};
    std::atomic<uint64_t> m_bulkBytesSent {0};
    /// Conflict waits spent. A conflict that clears fails no flush, so nothing else counts it.
    std::atomic<uint64_t> m_conflictRetries {0};

    /// Fallback for 'request_timeout_seconds' when the configuration has no opinion.
    static constexpr long DEFAULT_REQUEST_TIMEOUT_SECONDS {60};
    /// Upper bound in milliseconds for one data request against the indexer
    /// ('request_timeout_seconds'; 0 disables the bound). Unreachable hosts are the monitor's
    /// job -- this bound is the only thing that catches a host that ACCEPTED the connection and
    /// then never answers, which otherwise blocks the caller inside curl_easy_perform forever.
    long m_requestTimeoutMs {DEFAULT_REQUEST_TIMEOUT_SECONDS * 1000};
    /// Fallback for 'monitoring_interval_seconds' when the configuration has no opinion. Kept
    /// equal to monitoring.hpp's DEFAULT_MONITORING_INTERVAL, which this selector-agnostic
    /// template deliberately does not include.
    static constexpr long DEFAULT_MONITORING_INTERVAL_SECONDS {10};

    /// What @p deadline has left, for a budget that must not open a window of its own on top of
    /// the one the caller is waiting in. Never 0 while the bound is enabled, because
    /// IndexerRetryBudget reads 0 as "no wall bound", the opposite of a spent operation.
    std::chrono::milliseconds budgetLeft(const std::chrono::steady_clock::time_point deadline) const
    {
        if (m_maxRetryDuration.count() == 0)
        {
            return std::chrono::milliseconds {0};
        }

        return std::max(
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()),
            std::chrono::milliseconds {1});
    }

    /// Waits out a by-query version conflict, and answers false once the allowance is spent and
    /// the documents left behind become the caller's problem.
    bool retryAfterVersionConflict(std::size_t conflicts,
                                   IndexerExponentialBackoff& backoff,
                                   IndexerRetryBudget& budget,
                                   const char* operation)
    {
        const auto delay = backoff.nextDelay();
        if (budget.exhausted(delay))
        {
            const auto wallBound = m_maxRetryDuration.count() > 0
                                       ? ", " + std::to_string(m_maxRetryDuration.count()) + " ms"
                                       : std::string {};
            LOGFN_WARN(m_logFn,
                       "%s left documents behind: %zu version conflict(s) survived its conflict retry "
                       "allowance (%zu of %zu attempt(s)%s).",
                       operation,
                       conflicts,
                       budget.attempts(),
                       CONFLICT_RETRY_ATTEMPTS,
                       wallBound.c_str());
            return false;
        }
        m_conflictRetries.fetch_add(1, std::memory_order_relaxed);
        LOGFN_DEBUG2(m_logFn, "Retrying %s in %lld ms.", operation, static_cast<long long>(delay.count()));
        std::unique_lock<std::mutex> lock(m_retryMutex);
        m_retryCv.wait_for(lock, delay, [this]() { return m_stopping.load(); });
        // A stop cut the wait short, so nothing re-runs the query: the skipped documents stay.
        return !m_stopping.load();
    }

    /// How much of the indexer's response body the search / update_by_query failure text carries.
    /// OpenSearch puts the error type near the start of the body, so the type survives the cut. The
    /// kept part is quoted through printableForLog(), so it carries no control byte.
    static constexpr std::size_t MAX_FAILURE_BODY_LENGTH {256};

    /// @brief True when the indexer answered "this index does not exist" rather than failing.
    ///
    /// The single definition of the rule: the HTTP status AND the error type must both say so, so a
    /// body that merely quotes `index_not_found_exception` inside another error (a
    /// `search_phase_execution_exception` with it as `caused_by`, a 500) is NOT a missing index.
    /// Callers classify on it (the scanner's `vulnscan::isMissingIndexResponse` reads the same two
    /// facts back off the exception), so it may not drift between the search and the update_by_query paths.
    static bool isIndexNotFound(const long statusCode, const std::string& responseBody)
    {
        return statusCode == HTTP_NOT_FOUND && responseBody.find("index_not_found_exception") != std::string::npos;
    }

    /// @brief Build the failure text of the search / update_by_query error contract.
    ///
    /// The transport reduces every HTTP failure to "Client error"/"Server error", so without the
    /// status and the (truncated) body the exception is undiagnosable AND unclassifiable -- callers
    /// must be able to tell "no such index" (an empty dataset, e.g. no Windows agent ever synced a
    /// hotfix) from a real outage. One definition for both paths: the shape is documented as a
    /// contract in docs/ref/modules/indexer_connector/README.md.
    ///
    /// @param prefix What failed ("Search query failed", "Update by query failed").
    /// @param error Transport error text.
    /// @param statusCode HTTP status the indexer answered with.
    /// @param responseBody Response body, truncated into the text when not empty.
    /// @return std::string "<prefix> (status N): <error>[ - <body>]".
    static std::string failureDetail(const std::string& prefix,
                                     const std::string& error,
                                     const long statusCode,
                                     const std::string& responseBody)
    {
        std::string detail = prefix + " (status " + std::to_string(statusCode) + "): " + error;
        if (!responseBody.empty())
        {
            detail += " - ";
            detail += printableForLog(std::string_view {responseBody}.substr(0, MAX_FAILURE_BODY_LENGTH));
        }

        return detail;
    }

    /// Who runs a flush, which decides what a failed one leaves staged.
    enum class FlushOwner
    {
        Caller, ///< flush() or a size-triggered flush while staging: the failure is thrown to the caller.
        Timer   ///< The background thread: the failure is only logged.
    };

    void processBulk(const FlushOwner owner = FlushOwner::Caller)
    {
        bool needToRetry = false;
        long lastServerStatus {0};
        if (m_bulkData.empty() && m_deleteByQuery.empty())
        {
            throw IndexerConnectorException("No data to process");
        }

        // A flush that fails in front of its caller leaves nothing staged, whatever failed and in
        // which phase: the caller is told and stages its own operations again. Kept here, they
        // would be sent by the next flush, whose result then depends on operations it did not stage
        // (bulk writes), or would run again after the retry already succeeded (queries).
        //
        // Not on the timer: nobody is told about that failure, so dropping here what the failure
        // paths below do not drop themselves (a flush that finds no host) would lose operations
        // whose owner then flushes an empty buffer and reads it as stored.
        DEFER(
            [this, owner, uncaught = std::uncaught_exceptions()]()
            {
                if (owner == FlushOwner::Caller && std::uncaught_exceptions() > uncaught)
                {
                    m_bulkData.clear();
                    m_boundaries.clear();
                    m_deleteByQuery.clear();
                    m_lastBulkTime = std::chrono::steady_clock::now();
                }
            });

        // No success callback below may throw: THttpRequest::post() invokes them inside its own
        // try block and remaps anything thrown there to onError(statusCode = -1), which the error
        // handlers read as a transport outage to retry -- resending a buffer that no longer
        // matches what the callback saw. Callbacks report through these flags; the throw happens
        // after post() returns, from this frame.
        bool deleteByQueryLeftDocuments = false;
        bool indexingFailures = false;
        std::size_t deleteByQueryConflicts {0};

        // A _delete_by_query answers 200 even when it deleted nothing it was asked to: per-shard
        // errors come back in a `failures` array inside the body. Reporting that run as success is
        // how documents survive a deletion that everyone upstream believes worked, so the failures
        // are raised like a transport error and the caller decides whether to retry.
        const auto onSuccessDeleteByQuery =
            [this, &deleteByQueryLeftDocuments, &deleteByQueryConflicts](const std::string& response)
        {
            LOGFN_DEBUG2(m_logFn, "Response: %s", printableForLog(response).c_str());

            const auto parsed = parseIndexerJsonNoThrow(response);
            if (parsed.is_discarded())
            {
                // An unparseable 200 confirms nothing; passing it would report a deletion that
                // may never have happened.
                LOGFN_WARN(m_logFn,
                           "deleteByQuery response could not be parsed, cannot confirm the deletion. Response: %s",
                           printableForLog(response).c_str());
                deleteByQueryLeftDocuments = true;
                return;
            }

            const auto failures =
                (parsed.contains("failures") && parsed.at("failures").is_array()) ? parsed.at("failures").size() : 0;

            // The OTHER way a 200 leaves documents behind: `conflicts: "proceed"` (set when the
            // query is staged) skips a document whose version moved between the search and the
            // delete, and OpenSearch tallies those skips in `version_conflicts`, NOT in `failures`.
            // Unlike a shard failure it clears itself -- a write the indexer has acknowledged but
            // not yet refreshed makes every document it touched conflict, which is how a clean
            // collides with the bulk flushed right before it -- so it is retried, not raised.
            const auto conflicts =
                (parsed.contains("version_conflicts") && parsed.at("version_conflicts").is_number_integer())
                    ? parsed.at("version_conflicts").get<std::size_t>()
                    : 0;

            if (failures == 0 && conflicts == 0)
            {
                return;
            }

            if (failures == 0)
            {
                LOGFN_DEBUG2(m_logFn,
                             "deleteByQuery skipped %zu document(s) on a version conflict, retrying the delete.",
                             conflicts);
                deleteByQueryConflicts = conflicts;
                return;
            }

            LOGFN_WARN(m_logFn,
                       "deleteByQuery left documents behind: %zu shard failure(s), %zu version conflict(s). "
                       "Response: %s",
                       failures,
                       conflicts,
                       printableForLog(response).c_str());
            deleteByQueryLeftDocuments = true;
        };

        bool deleteByQueryNeedsRetry = false;
        const auto onErrorDeleteByQuery = [this, &deleteByQueryNeedsRetry](const std::string& error,
                                                                           const long statusCode,
                                                                           const std::string& responseBody)
        {
            if (statusCode == HTTP_NOT_FOUND)
            {
                // Index doesn't exist - this is OK, nothing to delete
                LOGFN_DEBUG2(m_logFn, "Index not found (404) for deleteByQuery - nothing to delete, continuing.");
                return;
            }
            else if (statusCode == HTTP_TOO_MANY_REQUESTS)
            {
                // Rate-limited before anything ran: retry with backoff like the bulk loops.
                // Confirming it instead reports a deletion that never happened.
                deleteByQueryNeedsRetry = true;
                LOGFN_DEBUG2(m_logFn, "Too many requests for deleteByQuery, retrying with exponential backoff.");
            }
            else
            {
                // Includes request-level 409 (with conflicts=proceed staged in the query, a 409
                // means the run was refused, not that one document moved) and transport-level
                // failures (timeout, connection refused: statusCode <= 0).
                // Raise it and let the catch around the post drop the staged queries -- the caller
                // retries by re-staging them. The staged BULK data is deliberately left alone: it
                // has not been attempted yet (deletes go out before the bulk POST) and the next
                // flush sends it; clearing it here without clearing m_boundaries desyncs the two
                // and a later 413 split would then index past the end of the buffer.
                LOGFN_WARN(m_logFn, "deleteByQuery error: %s, status code: %ld.", error.c_str(), statusCode);
                throw IndexerConnectorException(error);
            }
        };

        // Track if we have pending deleteByQuery operations that need notification
        const bool hasDeleteByQuery = !m_deleteByQuery.empty();

        // One wall clock for the whole flush, so the deletes, the conflict allowance and the bulk
        // draw from the same window instead of each opening its own.
        const auto flushDeadline = std::chrono::steady_clock::now() + m_maxRetryDuration;

        // One conflict allowance for the whole flush: the refresh boundary is a property of the
        // flush, so the first index to wait it out clears the rest, and a per-index allowance would
        // only multiply the wait by the number of indices a Cleans staged.
        IndexerExponentialBackoff conflictBackoff {std::chrono::milliseconds {ConflictRetryDelayMs},
                                                   std::chrono::seconds {m_maxRetryDelay}};
        IndexerRetryBudget conflictBudget {CONFLICT_RETRY_ATTEMPTS, budgetLeft(flushDeadline)};

        for (const auto& [index, query] : m_deleteByQuery)
        {
            try
            {
                IndexerExponentialBackoff retryBackoff {std::chrono::seconds {RetryDelay},
                                                        std::chrono::seconds {m_maxRetryDelay}};
                IndexerRetryBudget retryBudget {m_maxRetryAttempts, budgetLeft(flushDeadline)};
                do
                {
                    if (m_stopping.load())
                    {
                        LOGFN_DEBUG2(m_logFn, "Stopping requested, aborting deleteByQuery");
                        return;
                    }
                    deleteByQueryNeedsRetry = false;
                    deleteByQueryConflicts = 0;
                    // Resolved per attempt, like every other request in this file: a host is
                    // consumed only by the request actually sent to it, and a retry rotates to
                    // the next healthy host.
                    std::string url;
                    url += m_selector->getNext();
                    url += "/";
                    url += index;
                    url += "/_delete_by_query";
                    LOGFN_DEBUG2(m_logFn, "Deleting by query: %s", url.c_str());
                    m_httpRequest->post(
                        RequestParameters {
                            .url = HttpURL(url), .data = query.dump(), .secureCommunication = m_secureCommunication},
                        PostRequestParameters {.onSuccess = onSuccessDeleteByQuery, .onError = onErrorDeleteByQuery},
                        ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                                 .maxResponseSize = IndexerResponseLimits::MAX_CONTROL_RESPONSE_BYTES,
                                                 .followRedirects = false});
                    if (deleteByQueryConflicts > 0 &&
                        !retryAfterVersionConflict(
                            deleteByQueryConflicts, conflictBackoff, conflictBudget, "deleteByQuery"))
                    {
                        throw IndexerConnectorException(
                            "deleteByQuery left documents behind: its version-conflict allowance ran out",
                            IndexerConnectorException::Category::ConflictsExhausted);
                    }
                    if (deleteByQueryLeftDocuments)
                    {
                        throw IndexerConnectorException("deleteByQuery did not delete every matching document",
                                                        IndexerConnectorException::Category::DocumentRejected);
                    }
                    if (deleteByQueryNeedsRetry)
                    {
                        const auto retryDelay = retryBackoff.nextDelay();
                        if (retryBudget.exhausted(retryDelay))
                        {
                            throw IndexerConnectorException("deleteByQuery retry budget exhausted",
                                                            IndexerConnectorException::Category::RetryExhausted);
                        }
                        LOGFN_DEBUG2(
                            m_logFn, "Retrying deleteByQuery in %lld ms.", static_cast<long long>(retryDelay.count()));
                        std::unique_lock<std::mutex> lock(m_retryMutex);
                        m_retryCv.wait_for(lock, retryDelay, [this]() { return m_stopping.load(); });
                    }
                } while (deleteByQueryNeedsRetry || deleteByQueryConflicts > 0);
            }
            catch (...)
            {
                // Drop the staged queries on the way out. The caller is being told this flush
                // failed, and it retries by re-staging its own queries; queries kept here would
                // instead be re-fired by whatever flushes next -- after the retry already
                // succeeded -- deleting documents written in between.
                m_deleteByQuery.clear();
                m_lastBulkTime = std::chrono::steady_clock::now();
                throw;
            }
        }

        const auto onSuccess = [this, &needToRetry, &indexingFailures](const std::string& response)
        {
            LOGFN_DEBUG2(m_logFn, "Response: %s", printableForLog(response).c_str());

            // Validate bulk response at document level
            if (!validateBulkResponse(response, m_logFn.c_str(), m_stored ? &*m_stored : nullptr))
            {
                indexingFailures = true;
                return;
            }

            m_shouldNotifyAfterBulk = true;
            needToRetry = false;
        };

        // One budget for the whole bulk operation: the chunks of a 413 split, nested ones
        // included, draw from it too, so a split cannot multiply what a flush may spend.
        IndexerRetryBudget retryBudget {m_maxRetryAttempts, budgetLeft(flushDeadline)};
        const auto onError =
            [this, &needToRetry, &retryBudget, &lastServerStatus](
                const std::string& error, const long statusCode, const std::string& responseBody) -> void
        {
            // Same rule as executeSearchQuery(): the exhaustion carries the status of the last failed
            // attempt when it was a 502/503/504, and 0 for a 429 or a transport failure.
            lastServerStatus = isRetryableServerError(statusCode) ? statusCode : 0;
            if (statusCode == HTTP_CONTENT_LENGTH)
            {
                LOGFN_DEBUG2(m_logFn, "Received 413 error (Payload Too Large). Splitting bulk data.");
                if (const size_t currentOperations = m_boundaries.size(); currentOperations <= 1)
                {
                    LOGFN_WARN(m_logFn,
                               "Unable to send data even with single operation. "
                               "Consider increasing http.max_content_length in OpenSearch settings. "
                               "Current data size: %zu bytes.",
                               m_bulkData.size());
                    m_bulkData.clear();
                    m_boundaries.clear();
                    throw IndexerConnectorException("Single operation exceeds server payload limits");
                }
                splitAndProcessBulk(retryBudget);
            }
            else if (statusCode == HTTP_VERSION_CONFLICT)
            {
                LOGFN_WARN(m_logFn,
                           "Bulk request returned 409 version conflict at request level. Document-level conflicts are "
                           "handled by validateBulkResponse().");
                m_bulkData.clear();
                m_boundaries.clear();
                m_lastBulkTime = std::chrono::steady_clock::now();
                throw IndexerConnectorException("Bulk version conflict at request level");
            }
            else if (statusCode == HTTP_TOO_MANY_REQUESTS)
            {
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn, "Too many requests, retrying with exponential backoff.");
            }
            else if (statusCode <= 0)
            {
                // No HTTP response at all (timeout, connection refused, TLS failure): the transport
                // reports these as a negative status. Discarding here would turn every transient
                // outage into silent data loss, so keep the batch and retry with backoff.
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn,
                             "Transport-level failure, no HTTP status received (code %ld): %s. Retrying bulk request.",
                             statusCode,
                             error.c_str());
            }
            else if (isRetryableServerError(statusCode))
            {
                // A 502/504 request may have reached the indexer. Resending is idempotent because every
                // production caller passes an _id; an id-less bulkIndex() is not, as on a transport retry.
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn, "Server unavailable (HTTP %ld), retrying with exponential backoff.", statusCode);
            }
            else
            {
                LOGFN_WARN(m_logFn, "%s, status code: %ld.", error.c_str(), statusCode);
                m_bulkData.clear();
                m_boundaries.clear();
                m_lastBulkTime = std::chrono::steady_clock::now();
                throw IndexerConnectorException(error);
            }
        };

        // Only process bulk data if there is data to process
        if (!m_bulkData.empty())
        {
            IndexerExponentialBackoff retryBackoff {std::chrono::seconds {RetryDelay},
                                                    std::chrono::seconds {m_maxRetryDelay}};
            do
            {
                if (m_stopping.load())
                {
                    LOGFN_DEBUG2(m_logFn, "Stopping requested, aborting bulk processing");
                    return;
                }
                needToRetry = false;
                indexingFailures = false;

                std::string url;
                url += m_selector->getNext();
                url += "/_bulk";
                LOGFN_DEBUG2(m_logFn, "Sending bulk data to: %s", url.c_str());
                LOGFN_DEBUG2(m_logFn, "Bulk data: %zu bytes.", m_bulkData.size());

                m_bulkRequestsSent.fetch_add(1);
                m_bulkBytesSent.fetch_add(m_bulkData.size());
                m_httpRequest->post(
                    RequestParameters {
                        .url = HttpURL(url), .data = m_bulkData, .secureCommunication = m_secureCommunication},
                    PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                    ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                             .maxResponseSize = IndexerResponseLimits::MAX_BULK_RESPONSE_BYTES,
                                             .followRedirects = false});
                if (indexingFailures)
                {
                    m_bulkData.clear();
                    m_boundaries.clear();
                    m_lastBulkTime = std::chrono::steady_clock::now();
                    throw IndexerConnectorException("Bulk operation had indexing failures",
                                                    IndexerConnectorException::Category::DocumentRejected);
                }
                if (needToRetry)
                {
                    const auto retryDelay = retryBackoff.nextDelay();
                    if (retryBudget.exhausted(retryDelay))
                    {
                        m_bulkData.clear();
                        m_boundaries.clear();
                        m_lastBulkTime = std::chrono::steady_clock::now();
                        throw IndexerConnectorException("Bulk retry budget exhausted",
                                                        IndexerConnectorException::Category::RetryExhausted,
                                                        lastServerStatus);
                    }
                    LOGFN_DEBUG2(
                        m_logFn, "Retrying bulk request in %lld ms.", static_cast<long long>(retryDelay.count()));
                    std::unique_lock<std::mutex> lock(m_retryMutex);
                    m_retryCv.wait_for(lock, retryDelay, [this]() { return m_stopping.load(); });
                }
            } while (needToRetry);
        }

        if (hasDeleteByQuery && m_bulkData.empty())
        {
            m_shouldNotifyAfterBulk = true;
        }

        m_bulkData.clear();
        m_boundaries.clear();
        m_deleteByQuery.clear();
        m_lastBulkTime = std::chrono::steady_clock::now();
    }

    void splitAndProcessBulk(IndexerRetryBudget& retryBudget)
    {
        // Clear on every exit path: on failure the caller re-stages, so bytes kept here would be
        // re-sent by whoever flushes next.
        DEFER(
            [this]()
            {
                m_bulkData.clear();
                m_boundaries.clear();
                m_lastBulkTime = std::chrono::steady_clock::now();
            });

        const size_t totalOperations = m_boundaries.size();
        if (totalOperations <= 1)
        {
            throw IndexerConnectorException(
                "Cannot split bulk data with less than two operations. Consider increasing http.max_content_length in "
                "Wazuh-Indexer settings.");
        }
        LOGFN_DEBUG2(m_logFn, "Splitting %zu operations into two halves", totalOperations);

        const size_t midPoint = totalOperations / 2;
        std::span<size_t> firstBoundaries(m_boundaries.begin(), m_boundaries.begin() + midPoint);
        const size_t firstEndPos = m_boundaries[midPoint - 1];
        std::string_view firstHalf(m_bulkData.data(), firstEndPos);
        std::span<size_t> secondBoundaries(m_boundaries.begin() + midPoint, m_boundaries.end());
        const size_t secondStartPos = m_boundaries[midPoint - 1];
        std::string_view secondHalf(m_bulkData.data() + secondStartPos, m_bulkData.size() - secondStartPos);
        bool allProcessed = true;

        if (!firstHalf.empty() && !firstBoundaries.empty())
        {
            try
            {
                processBulkChunk(firstHalf, firstBoundaries, retryBudget);
            }
            catch (const IndexerConnectorException& e)
            {
                LOGFN_DEBUG1(m_logFn, "Failed to process first half: %s", e.what());
                allProcessed = false;
                throw;
            }
        }
        if (!secondHalf.empty() && !secondBoundaries.empty())
        {
            try
            {
                processBulkChunk(secondHalf, secondBoundaries, retryBudget);
            }
            catch (const IndexerConnectorException& e)
            {
                LOGFN_DEBUG1(m_logFn, "Failed to process second half: %s", e.what());
                allProcessed = false;
                throw;
            }
        }
        if (allProcessed)
        {
            m_shouldNotifyAfterBulk = true;
        }
    }

    void processBulkChunk(std::string_view data, const std::span<size_t>& boundaries, IndexerRetryBudget& retryBudget)
    {
        bool needToRetry = false;
        long lastServerStatus {0};
        // Reported instead of thrown: see processBulk() on why success callbacks must not throw.
        // Throwing here additionally livelocked -- the remapped onError(-1) retried the same
        // chunk, whose 200 answer carried the same failing items, forever.
        bool indexingFailures = false;

        const auto onSuccess = [this, &indexingFailures](const std::string& response)
        {
            LOGFN_DEBUG2(m_logFn, "Chunk processed successfully: %s", printableForLog(response).c_str());

            // Validate bulk response at document level
            if (!validateBulkResponse(response, m_logFn.c_str(), m_stored ? &*m_stored : nullptr))
            {
                indexingFailures = true;
            }
        };
        const auto onError = [this, &needToRetry, &retryBudget, &lastServerStatus, boundaries, data](
                                 const std::string& error, const long statusCode, const std::string& responseBody)
        {
            // Same rule as executeSearchQuery(): the exhaustion carries the status of the last failed
            // attempt when it was a 502/503/504, and 0 for a 429 or a transport failure.
            lastServerStatus = isRetryableServerError(statusCode) ? statusCode : 0;
            if (statusCode == HTTP_CONTENT_LENGTH)
            {
                if (boundaries.size() > 1)
                {
                    LOGFN_DEBUG2(m_logFn, "Chunk still too large, splitting recursively");
                    const size_t midPoint = boundaries.size() / 2;
                    std::span<size_t> firstBoundaries(boundaries.begin(),
                                                      boundaries.begin() + static_cast<long>(midPoint));
                    std::span<size_t> secondBoundaries(boundaries.begin() + static_cast<long>(midPoint),
                                                       boundaries.end());
                    // Boundaries are absolute offsets into m_bulkData, but this chunk may start
                    // anywhere in it: both halves must be subviews of `data`, never rebuilt from
                    // the whole buffer, or a nested split resends other chunks' operations.
                    const size_t chunkStart = static_cast<size_t>(data.data() - m_bulkData.data());
                    const size_t splitPos = boundaries[midPoint - 1];
                    if (splitPos <= chunkStart || splitPos - chunkStart >= data.size())
                    {
                        throw IndexerConnectorException("Bulk split boundary falls outside its chunk");
                    }
                    const std::string_view firstHalf = data.substr(0, splitPos - chunkStart);
                    const std::string_view secondHalf = data.substr(splitPos - chunkStart);
                    processBulkChunk(firstHalf, firstBoundaries, retryBudget);
                    processBulkChunk(secondHalf, secondBoundaries, retryBudget);
                    return;
                }
                LOGFN_WARN(m_logFn, "Single operation too large for server limits");
                throw IndexerConnectorException("Single operation exceeds server limits");
            }
            else if (statusCode == HTTP_VERSION_CONFLICT)
            {
                LOGFN_WARN(m_logFn,
                           "Bulk chunk returned 409 version conflict at request level. Document-level conflicts are "
                           "handled by validateBulkResponse().");
                throw IndexerConnectorException("Bulk version conflict at request level");
            }
            else if (statusCode == HTTP_TOO_MANY_REQUESTS)
            {
                LOGFN_DEBUG2(m_logFn, "Too many requests, retrying with exponential backoff.");
                needToRetry = true;
            }
            else if (statusCode <= 0)
            {
                // Transport-level failure (timeout, connection refused, TLS failure): retry the
                // chunk with backoff instead of throwing, which would abandon the whole split and
                // resend the full oversized batch just to hit 413 and split again. The chunk views
                // stay valid across retries: they point into m_bulkData, which is only cleared by
                // splitAndProcessBulk() after every chunk went through.
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn,
                             "Transport-level failure, no HTTP status received (code %ld): %s. Retrying bulk chunk.",
                             statusCode,
                             error.c_str());
            }
            else if (isRetryableServerError(statusCode))
            {
                // Same as processBulk(): resending is idempotent for operations with an _id (every
                // production caller passes one), and the chunk views stay valid across retries.
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn, "Server unavailable (HTTP %ld). Retrying bulk chunk.", statusCode);
            }
            else
            {
                LOGFN_WARN(m_logFn, "Chunk processing failed: %s, status code: %ld", error.c_str(), statusCode);
                throw IndexerConnectorException(error);
            }
        };
        IndexerExponentialBackoff retryBackoff {std::chrono::seconds {RetryDelay},
                                                std::chrono::seconds {m_maxRetryDelay}};
        do
        {
            if (m_stopping.load())
            {
                LOGFN_DEBUG2(m_logFn, "Stopping requested, aborting bulk chunk processing");
                return;
            }
            needToRetry = false;
            indexingFailures = false;
            // Resolved inside the loop so a retry rotates to the next healthy host -- and throws
            // (batch retained, resent by a later flush) once the monitor marks every host down,
            // instead of hammering the same dead host forever while holding m_mutex.
            std::string url;
            url += m_selector->getNext();
            url += "/_bulk";
            LOGFN_DEBUG2(m_logFn, "Sending bulk chunk to: %s", url.c_str());
            m_bulkRequestsSent.fetch_add(1);
            m_bulkBytesSent.fetch_add(data.size());
            m_httpRequest->post(
                RequestParametersStringView {
                    .url = HttpURL(url), .data = data, .secureCommunication = m_secureCommunication},
                PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                         .maxResponseSize = IndexerResponseLimits::MAX_BULK_RESPONSE_BYTES,
                                         .followRedirects = false});
            if (indexingFailures)
            {
                throw IndexerConnectorException("Bulk chunk operation had indexing failures",
                                                IndexerConnectorException::Category::DocumentRejected);
            }
            if (needToRetry)
            {
                const auto retryDelay = retryBackoff.nextDelay();
                if (retryBudget.exhausted(retryDelay))
                {
                    throw IndexerConnectorException("Bulk chunk retry budget exhausted",
                                                    IndexerConnectorException::Category::RetryExhausted,
                                                    lastServerStatus);
                }
                LOGFN_DEBUG2(m_logFn, "Retrying bulk chunk in %lld ms.", static_cast<long long>(retryDelay.count()));
                std::unique_lock<std::mutex> lock(m_retryMutex);
                m_retryCv.wait_for(lock, retryDelay, [this]() { return m_stopping.load(); });
            }
        } while (needToRetry);
    }

public:
    ~IndexerConnectorSyncImpl()
    {
        // Order matters: set m_stopping (lock-free) and wake m_retryCv before touching m_mutex - if
        // the bulk thread is retrying inside processBulk()/etc, it holds m_mutex while asleep on
        // m_retryCv, so locking m_mutex first would block until that retry gives up on its own.
        m_stopping.store(true);
        {
            std::lock_guard<std::mutex> lock(m_retryMutex);
            m_retryCv.notify_all();
        }
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_cv.notify_one();
        }
        if (m_bulkThread.joinable())
        {
            m_bulkThread.join();
        }
    }

    explicit IndexerConnectorSyncImpl(
        const nlohmann::json& config,
        const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
            logFunction,
        THttpRequest* httpRequest = nullptr,
        std::unique_ptr<TSelector> selector = nullptr,
        std::string callerName = "",
        std::optional<SecureCommunication> secureCommunication = std::nullopt)
        : m_logFn {}
        , m_httpRequest(httpRequest ? httpRequest : &THttpRequest::instance())
    {
        m_logFn = LogFn {callerName}.compose("indexer-connector");
        // Install caller context so sub-objects (RocksDB queues, dispatchers) pick up the right base tag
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
        // Either way this connector keeps its own copy: the selector is only one of ten consumers,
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

        m_maxBulkSize = config.contains("max_bulk_size") && config.at("max_bulk_size").is_number_integer()
                            ? config.at("max_bulk_size").get<size_t>()
                            : MaxBulkSize;

        m_flushInterval =
            config.contains("flush_interval_seconds") && config.at("flush_interval_seconds").is_number_integer()
                ? config.at("flush_interval_seconds").get<size_t>()
                : FlushInterval;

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

        const auto maxRetryAttempts =
            config.contains("max_retry_attempts") && config.at("max_retry_attempts").is_number_integer()
                ? config.at("max_retry_attempts").get<long>()
                : static_cast<long>(DEFAULT_MAX_RETRY_ATTEMPTS);
        if (maxRetryAttempts < 0)
        {
            throw IndexerConnectorException("max_retry_attempts must be >= 0 (0 disables the bound)");
        }
        m_maxRetryAttempts = static_cast<size_t>(maxRetryAttempts);

        const auto maxRetryDurationSeconds =
            config.contains("max_retry_duration_seconds") && config.at("max_retry_duration_seconds").is_number_integer()
                ? config.at("max_retry_duration_seconds").get<long>()
                : static_cast<long>(DEFAULT_MAX_RETRY_DURATION_SECONDS);
        if (maxRetryDurationSeconds < 0)
        {
            throw IndexerConnectorException("max_retry_duration_seconds must be >= 0 (0 disables the bound)");
        }
        m_maxRetryDuration = std::chrono::seconds {maxRetryDurationSeconds};

        m_lastBulkTime = std::chrono::steady_clock::now();

        // 0 = no background flush thread; the caller owns every flush.
        if (m_flushInterval == 0)
        {
            return;
        }
        m_bulkThread = std::thread(
            [this]()
            {
                std::unique_lock timeoutLock(m_mutex);
                while (!m_stopping.load())
                {
                    auto timeoutResult = m_cv.wait_for(
                        timeoutLock, std::chrono::seconds(m_flushInterval), [this] { return m_stopping.load(); });

                    // Process bulk data or deleteByQuery if there's data to process
                    if (!m_bulkData.empty() || !m_deleteByQuery.empty())
                    {
                        try
                        {
                            processBulk(FlushOwner::Timer);

                            // Invoke pending callbacks after releasing mutex
                            if (m_shouldNotifyAfterBulk)
                            {
                                std::vector<std::function<void()>> callbacksCopy = std::move(m_notify);
                                m_notify.clear();
                                m_shouldNotifyAfterBulk = false;

                                timeoutLock.unlock();
                                for (const auto& callback : callbacksCopy)
                                {
                                    callback();
                                }
                                timeoutLock.lock();
                            }
                        }
                        catch (const IndexerConnectorException& e)
                        {
                            LOGFN_WARN(m_logFn, "Error processing bulk: %s", printableForLog(e.what()).c_str());
                        }
                        catch (const std::exception& e)
                        {
                            LOGFN_DEBUG2(m_logFn, "Cannot process bulk: %s", e.what());
                        }
                    }

                    // Exit if stopping was requested
                    if (timeoutResult || m_stopping.load())
                    {
                        break;
                    }
                }
            });
    }

    void deleteByQuery(const std::string& index, const std::string& agentId, const std::string& clusterName = {})
    {
        if (!isSafeIndexName(index))
        {
            throw IndexerConnectorException("deleteByQuery: unsafe index name '" + index +
                                            "' (empty or contains characters outside [a-zA-Z0-9._*-])");
        }

        auto [it, success] = m_deleteByQuery.try_emplace(index, nlohmann::json::object());
        if (success)
        {
            // OpenSearch defaults `conflicts` to "abort": ONE document whose version moved between
            // the query's search phase and its delete phase stops the whole run, and the request
            // still answers 200 with the rest of the agent's documents left behind. "proceed" makes
            // it skip that document and carry on -- a conflicting document is one that was just
            // rewritten, and for a whole-agent deletion re-running the delete is the recovery.
            it->second["conflicts"] = "proceed";
        }
        auto& boolQuery = it->second["query"]["bool"];

        if (clusterName.empty())
        {
            // No cluster name: filter by agent.id only.
            boolQuery["filter"]["terms"]["wazuh.agent.id"].push_back(agentId);
            return;
        }

        // Filter by agent.id and cluster.name.
        if (success)
        {
            nlohmann::json agentClause;
            agentClause["terms"]["wazuh.agent.id"] = nlohmann::json::array();
            nlohmann::json clusterClause;
            clusterClause["term"]["wazuh.cluster.name"] = clusterName;
            boolQuery["filter"] = nlohmann::json::array({agentClause, clusterClause});
        }
        boolQuery["filter"][0]["terms"]["wazuh.agent.id"].push_back(agentId);
    }

    void executeUpdateByQuery(const std::vector<std::string>& indices, const nlohmann::json& updateQuery)
    {
        // Reject any entry that fails the connector's safe-name check
        std::string indexList;
        for (const auto& idx : indices)
        {
            if (!isSafeIndexName(idx))
            {
                LOGFN_WARN(m_logFn,
                           "Skipping index '%s' for update by query: empty or contains characters outside "
                           "[a-zA-Z0-9._*-].",
                           idx.c_str());
                continue;
            }

            if (!indexList.empty())
            {
                indexList.append(",");
            }
            indexList.append(idx);
        }

        if (indexList.empty())
        {
            LOGFN_WARN(m_logFn,
                       "Update by query skipped: no valid indices after filtering (input had %zu entries)",
                       indices.size());
            // No HTTP request needed, but pending notify callbacks (e.g. unlockAgent)
            // must still fire so the session terminates cleanly. Treat the
            // missing/filtered indices as a no-op success.
            m_shouldNotifyAfterBulk = true;
            return;
        }

        bool needToRetry = false;
        long lastServerStatus {0};
        // Reported instead of thrown: see processBulk() on why success callbacks must not throw.
        bool updateByQueryFailed = false;
        std::size_t updateByQueryConflicts {0};

        const auto onSuccess = [this, &updateByQueryFailed, &updateByQueryConflicts](const std::string& response)
        {
            LOGFN_DEBUG2(m_logFn, "Update by query response: %s", printableForLog(response).c_str());

            try
            {
                const auto responseJson = parseIndexerJson(response);

                // Same contract as _delete_by_query's 200, conflict handling included: `failures`
                // is raised, and the skips `conflicts=proceed` tallies in `version_conflicts` are
                // the refresh boundary, so they are retried.
                const auto failures = (responseJson.contains("failures") && responseJson.at("failures").is_array())
                                          ? responseJson.at("failures").size()
                                          : 0;
                const auto conflicts = (responseJson.contains("version_conflicts") &&
                                        responseJson.at("version_conflicts").is_number_integer())
                                           ? responseJson.at("version_conflicts").get<std::size_t>()
                                           : 0;
                if (failures == 0 && conflicts > 0)
                {
                    LOGFN_DEBUG2(m_logFn,
                                 "Update by query skipped %zu document(s) on a version conflict, retrying the update.",
                                 conflicts);
                    updateByQueryConflicts = conflicts;
                    return;
                }
                if (failures > 0)
                {
                    LOGFN_WARN(m_logFn,
                               "Update by query left documents behind: %zu failure(s), %zu version conflict(s). "
                               "Response: %s",
                               failures,
                               conflicts,
                               printableForLog(response).c_str());
                    updateByQueryFailed = true;
                    return;
                }

                const auto updated = responseJson.at("updated").get<int>();
                const auto total = responseJson.at("total").get<int>();
                const auto noops = responseJson.contains("noops") ? responseJson.at("noops").get<int>() : 0;

                if (updated > 0)
                {
                    LOGFN_INFO(m_logFn,
                               "Update by query completed: %d documents updated out of %d total (%d unchanged)",
                               updated,
                               total,
                               noops);
                }
                else
                {
                    LOGFN_DEBUG2(m_logFn,
                                 "Update by query completed: no documents needed updating (all %d documents already "
                                 "up-to-date)",
                                 total);
                }
            }
            catch (const std::exception& e)
            {
                // Unparseable body or one without the documented fields confirms nothing.
                LOGFN_WARN(
                    m_logFn, "Update by query response could not be validated: %s", printableForLog(e.what()).c_str());
                updateByQueryFailed = true;
                return;
            }

            m_shouldNotifyAfterBulk = true;
        };

        const auto onError = [this, &needToRetry, &lastServerStatus](
                                 const std::string& error, const long statusCode, const std::string& responseBody)
        {
            // Same rule as executeSearchQuery(): the exhaustion carries the status of the last failed
            // attempt when it was a 502/503/504, and 0 for a 429 or a transport failure.
            lastServerStatus = isRetryableServerError(statusCode) ? statusCode : 0;
            if (statusCode == HTTP_VERSION_CONFLICT)
            {
                LOGFN_WARN(m_logFn,
                           "Update by query returned 409 version conflict. This indicates documents were modified by "
                           "another process.");
                m_notify.clear();
                throw IndexerConnectorException("Update by query version conflict");
            }
            else if (statusCode == HTTP_TOO_MANY_REQUESTS)
            {
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn, "Too many requests, retrying with exponential backoff.");
            }
            else if (statusCode <= 0)
            {
                // Transport-level failure (timeout, connection refused, TLS failure): retry with
                // backoff like a 429 -- `conflicts=proceed` makes the update idempotent to re-run.
                // Failing here instead would clear m_notify and silently drop the pending session
                // completion callbacks.
                needToRetry = true;
                LOGFN_DEBUG2(
                    m_logFn,
                    "Transport-level failure, no HTTP status received (code %ld): %s. Retrying update by query.",
                    statusCode,
                    error.c_str());
            }
            else if (isRetryableServerError(statusCode))
            {
                // 502/503/504: the node is reshuffling, not refusing the update. `conflicts=proceed`
                // plus the caller-side idempotency contract (a version gate, or a script that goes
                // `ctx.op = 'noop'` when the document already matches) makes a re-run safe, exactly
                // as for the transport retry above.
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn,
                             "Update by query: server unavailable (HTTP %ld), retrying with exponential backoff.",
                             statusCode);
            }
            else
            {
                // Same rule as the search: a missing index is the caller's decision (for the VD an
                // empty dataset), so it is logged at debug level; any other failure warns.
                if (isIndexNotFound(statusCode, responseBody))
                {
                    LOGFN_DEBUG2(m_logFn, "Update by query failed: %s, status code: %ld.", error.c_str(), statusCode);
                    // A no-op for the caller, so it may not drop the session's pending callbacks
                    // (e.g. unlockAgent) the way a real failure does: the filtered-indices no-op
                    // above keeps them for the same reason. The caller still gets the exception and
                    // decides; its flush/invokePendingCallbacks then fires them.
                    m_shouldNotifyAfterBulk = true;
                }
                else
                {
                    LOGFN_WARN(m_logFn, "Update by query failed: %s, status code: %ld.", error.c_str(), statusCode);
                    m_notify.clear();
                }
                throw IndexerConnectorException(
                    failureDetail("Update by query failed", error, statusCode, responseBody),
                    IndexerConnectorException::Category::Other,
                    statusCode);
            }
        };

        // One wall clock for the call, shared by the transport retries and the conflict allowance.
        const auto callDeadline = std::chrono::steady_clock::now() + m_maxRetryDuration;
        IndexerExponentialBackoff retryBackoff {std::chrono::seconds {RetryDelay},
                                                std::chrono::seconds {m_maxRetryDelay}};
        IndexerRetryBudget retryBudget {m_maxRetryAttempts, budgetLeft(callDeadline)};
        IndexerExponentialBackoff conflictBackoff {std::chrono::milliseconds {ConflictRetryDelayMs},
                                                   std::chrono::seconds {m_maxRetryDelay}};
        IndexerRetryBudget conflictBudget {CONFLICT_RETRY_ATTEMPTS, budgetLeft(callDeadline)};
        do
        {
            if (m_stopping.load())
            {
                LOGFN_DEBUG2(m_logFn, "Stopping requested, aborting update by query");
                m_notify.clear();
                return;
            }

            needToRetry = false;
            updateByQueryFailed = false;
            updateByQueryConflicts = 0;
            auto serverUrl = m_selector->getNext();
            std::string url;
            url += serverUrl;
            url += "/";
            url += indexList;
            url += "/_update_by_query?conflicts=proceed";

            m_httpRequest->post(
                RequestParameters {
                    .url = HttpURL(url), .data = updateQuery.dump(), .secureCommunication = m_secureCommunication},
                PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                         .maxResponseSize = IndexerResponseLimits::MAX_CONTROL_RESPONSE_BYTES,
                                         .followRedirects = false});

            if (updateByQueryConflicts > 0 &&
                !retryAfterVersionConflict(updateByQueryConflicts, conflictBackoff, conflictBudget, "Update by query"))
            {
                m_notify.clear();
                throw IndexerConnectorException(
                    "Update by query left documents behind: its version-conflict allowance ran out",
                    IndexerConnectorException::Category::ConflictsExhausted);
            }
            if (updateByQueryFailed)
            {
                m_notify.clear();
                throw IndexerConnectorException("Update by query did not confirm every requested update",
                                                IndexerConnectorException::Category::DocumentRejected);
            }
            if (needToRetry)
            {
                const auto retryDelay = retryBackoff.nextDelay();
                if (retryBudget.exhausted(retryDelay))
                {
                    m_notify.clear();
                    throw IndexerConnectorException("Update by query retry budget exhausted",
                                                    IndexerConnectorException::Category::RetryExhausted,
                                                    lastServerStatus);
                }
                LOGFN_DEBUG2(
                    m_logFn, "Retrying update by query in %lld ms.", static_cast<long long>(retryDelay.count()));
                std::unique_lock<std::mutex> lock(m_retryMutex);
                m_retryCv.wait_for(lock, retryDelay, [this]() { return m_stopping.load(); });
            }
        } while (needToRetry || updateByQueryConflicts > 0);
    }

    nlohmann::json executeSearchQuery(const std::string& index, const nlohmann::json& searchQuery)
    {
        if (!isSafeIndexName(index))
        {
            throw IndexerConnectorException("executeSearchQuery: unsafe index name '" + index +
                                            "' (empty or contains characters outside [a-zA-Z0-9._*-])");
        }

        nlohmann::json resultJson;
        bool needToRetry = false;
        // Status of the last failed attempt when it was a 502/503/504, 0 otherwise (429, transport):
        // the exhaustion exception carries it so callers can tell an indexer that could not serve the
        // read from a rate-limited or unreachable one.
        long lastServerStatus {0};
        std::optional<std::string> invalidResponse;

        // The parse failure must be caught here, not left to propagate: HTTPRequest::post() runs
        // onSuccess inside its own try and forwards any exception to onError with status -1, which
        // the transport-failure branch below would retry until the budget ran out, losing the
        // parse error. A 2xx with a body that is not JSON is deterministic, so it fails at once.
        const auto onSuccess = [this, &resultJson, &invalidResponse](const std::string& response)
        {
            LOGFN_DEBUG2(m_logFn, "Search query response: %s", printableForLog(response).c_str());
            try
            {
                resultJson = parseIndexerJson(response);
            }
            catch (const nlohmann::json::exception& e)
            {
                std::string detail = e.what();
                if (!response.empty())
                {
                    detail += " - ";
                    detail += printableForLog(std::string_view {response}.substr(0, MAX_FAILURE_BODY_LENGTH));
                }
                invalidResponse = std::move(detail);
            }
        };

        const auto onError = [this, &needToRetry, &lastServerStatus](
                                 const std::string& error, const long statusCode, const std::string& responseBody)
        {
            lastServerStatus = isRetryableServerError(statusCode) ? statusCode : 0;
            if (statusCode == HTTP_TOO_MANY_REQUESTS)
            {
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn, "Search query rate-limited (429), retrying with exponential backoff.");
            }
            else if (statusCode <= 0)
            {
                // No HTTP response at all (timeout, connection refused, TLS failure): the transport
                // reports these as a negative status. A search is a read, so re-running it is
                // idempotent; failing here turns an indexer rolling restart into a lost caller
                // operation -- for the VD, a whole scan including the new findings it had computed.
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn,
                             "Transport-level failure, no HTTP status received (code %ld): %s. Retrying search query.",
                             statusCode,
                             error.c_str());
            }
            else if (isRetryableServerError(statusCode))
            {
                // 502/503/504 are what a cluster answers while it reshuffles; the next attempt goes
                // to another host (m_selector->getNext()). 500 stays out of this branch: it may be
                // deterministic, and retrying it would only burn the budget.
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn,
                             "Search query: server unavailable (HTTP %ld), retrying with exponential backoff.",
                             statusCode);
            }
            else
            {
                // A missing index is not an indexer failure: the caller owns the decision (for the
                // VD it is an empty dataset), so it is logged at debug level instead of warning on
                // every scan. Any other failure keeps the warning.
                if (isIndexNotFound(statusCode, responseBody))
                {
                    LOGFN_DEBUG2(m_logFn, "Search query failed: %s, status code: %ld", error.c_str(), statusCode);
                }
                else
                {
                    LOGFN_WARN(m_logFn, "Search query failed: %s, status code: %ld", error.c_str(), statusCode);
                }
                throw IndexerConnectorException(failureDetail("Search query failed", error, statusCode, responseBody),
                                                IndexerConnectorException::Category::Other,
                                                statusCode);
            }
        };

        IndexerExponentialBackoff retryBackoff {std::chrono::seconds {RetryDelay},
                                                std::chrono::seconds {m_maxRetryDelay}};
        IndexerRetryBudget retryBudget {m_maxRetryAttempts, m_maxRetryDuration};
        do
        {
            if (m_stopping.load())
            {
                throw IndexerConnectorException("Search query aborted: stopping requested");
            }

            needToRetry = false;
            auto serverUrl = m_selector->getNext();
            std::string url;
            url += serverUrl;
            url += "/";
            url += index;
            // The caller takes the answer as the whole result, so ask the indexer to refuse it when some
            // shards cannot take part instead of answering 200 without their documents.
            url += "/_search?allow_partial_search_results=false";

            LOGFN_DEBUG2(m_logFn, "Executing search query on: %s", url.c_str());

            m_httpRequest->post(
                RequestParameters {
                    .url = HttpURL(url), .data = searchQuery.dump(), .secureCommunication = m_secureCommunication},
                PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                         .maxResponseSize = IndexerResponseLimits::MAX_SEARCH_RESPONSE_BYTES,
                                         .followRedirects = false});

            if (invalidResponse)
            {
                LOGFN_WARN(m_logFn, "Search query returned an invalid response: %s", invalidResponse->c_str());
                throw IndexerConnectorException("Search query returned an invalid response: " + *invalidResponse,
                                                IndexerConnectorException::Category::Other);
            }

            if (needToRetry)
            {
                const auto retryDelay = retryBackoff.nextDelay();
                if (retryBudget.exhausted(retryDelay))
                {
                    throw IndexerConnectorException("Search query retry budget exhausted",
                                                    IndexerConnectorException::Category::RetryExhausted,
                                                    lastServerStatus);
                }
                LOGFN_DEBUG2(m_logFn, "Retrying search query in %lld ms.", static_cast<long long>(retryDelay.count()));
                std::unique_lock<std::mutex> lock(m_retryMutex);
                m_retryCv.wait_for(lock, retryDelay, [this]() { return m_stopping.load(); });
            }
        } while (needToRetry);

        return resultJson;
    }

    void executeSearchQueryWithPagination(const std::string& index,
                                          const nlohmann::json& query,
                                          std::function<void(const nlohmann::json&)> onResponse)
    {
        if (!isSafeIndexName(index))
        {
            throw IndexerConnectorException("executeSearchQueryWithPagination: unsafe index name '" + index +
                                            "' (empty or contains characters outside [a-zA-Z0-9._*-])");
        }

        nlohmann::json currentQuery = query;
        while (true)
        {
            nlohmann::json searchResult = executeSearchQuery(index, currentQuery);

            // Always call the callback, even for empty pages, to notify the caller of each page's result (including
            // empty pages).
            onResponse(searchResult);

            const auto itHits = searchResult.find("hits");
            if (itHits == searchResult.end())
            {
                LOGFN_DEBUG2(m_logFn, "No 'hits' object in response, breaking pagination loop");
                break;
            }

            const auto itInner = itHits->find("hits");
            if (itInner == itHits->end() || !itInner->is_array() || itInner->empty())
            {
                LOGFN_DEBUG2(m_logFn, "No 'hits' array in response or it is empty, breaking pagination loop");
                break;
            }

            const auto& hits = *itInner;

            // If we got less results than requested, this is the last page
            if (currentQuery.contains("size") && hits.size() < currentQuery["size"].template get<size_t>())
            {
                LOGFN_DEBUG2(m_logFn, "Fewer results than page size, breaking pagination loop");
                break;
            }

            // Advance the search_after cursor using the full sort array of the last hit.
            // Using the complete array (rather than just the first element) correctly handles
            // both single-field string sorts (e.g. ["_id"]) and multi-field or non-string
            // sorts (e.g. [integer_offset, "_id"]).
            const auto& lastHit = hits.back();
            const auto itSort = lastHit.find("sort");
            if (itSort != lastHit.end() && itSort->is_array() && !itSort->empty())
            {
                currentQuery["search_after"] = *itSort;
            }
            else
            {
                LOGFN_DEBUG2(m_logFn,
                             "Pagination loop finished: Last hit has no 'sort' field, it is not an array, or it is "
                             "empty.");
                break;
            }
        }
    }

    PointInTime
    createPointInTime(const std::vector<std::string>& indices, std::string_view keepAlive, bool expandWildcards = false)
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

        std::string indicesStr;
        for (size_t i = 0; i < indices.size(); ++i)
        {
            if (i > 0)
            {
                indicesStr += ",";
            }
            indicesStr += indices[i];
        }

        std::string url;
        url += m_selector->getNext();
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

        std::string pitId;
        uint64_t creationTime = 0;
        bool success = false;
        long errorStatus = 0;
        std::string errorMessage;

        const auto onSuccess = [this, &pitId, &creationTime, &success, &errorMessage](const std::string& response)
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

        const auto onError =
            [this, &errorMessage, &errorStatus](const std::string& error, const long statusCode, const std::string&)
        {
            errorStatus = statusCode;
            errorMessage = "Failed to create PIT. Error: " + error + ", Status code: " + std::to_string(statusCode);
            LOGFN_DEBUG1(m_logFn, "%s", errorMessage.c_str());
        };

        m_httpRequest->post(
            RequestParameters {.url = HttpURL(url), .secureCommunication = m_secureCommunication},
            PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                     .maxResponseSize = IndexerResponseLimits::MAX_CONTROL_RESPONSE_BYTES,
                                     .followRedirects = false});

        if (!success)
        {
            throw IndexerConnectorException(errorMessage.empty() ? "Failed to create PIT" : errorMessage,
                                            IndexerConnectorException::Category::Other,
                                            errorStatus);
        }

        return PointInTime(std::move(pitId), creationTime, keepAlive);
    }

    void deletePointInTime(const PointInTime& pit)
    {
        const std::string& pitId = pit.getPitId();
        if (pitId.empty())
        {
            throw IndexerConnectorException("PIT ID is empty, cannot delete PIT");
        }

        std::string url;
        url += m_selector->getNext();
        url += "/_search/point_in_time";

        nlohmann::json deleteBody;
        deleteBody["pit_id"] = pitId;

        const auto onSuccess = [this](const std::string& response)
        {
            LOGFN_DEBUG2(m_logFn, "PIT successfully deleted. Response: %s", printableForLog(response).c_str());
        };

        const auto onError = [&pitId](const std::string& error, const long statusCode, const std::string&)
        {
            throw IndexerConnectorException("Failed to delete PIT " + pitId + ". Error: " + error +
                                            ", Status: " + std::to_string(statusCode));
        };

        m_httpRequest->delete_(
            RequestParameters {
                .url = HttpURL(url), .data = deleteBody.dump(), .secureCommunication = m_secureCommunication},
            PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                     .maxResponseSize = IndexerResponseLimits::MAX_CONTROL_RESPONSE_BYTES,
                                     .followRedirects = false});
    }

    nlohmann::json search(const PointInTime& pit,
                          std::size_t size,
                          const nlohmann::json& query,
                          const nlohmann::json& sort,
                          const std::optional<nlohmann::json>& searchAfter = std::nullopt,
                          const std::optional<nlohmann::json>& source = std::nullopt,
                          const std::optional<nlohmann::json>& slice = std::nullopt)
    {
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

        if (!searchAfter.has_value())
        {
            requestBody["track_total_hits"] = true;
        }
        else
        {
            requestBody["search_after"] = searchAfter.value();
        }

        nlohmann::json hitsResult;
        bool success = false;
        bool needToRetry = false;
        std::string errorMessage;

        // An answer that cannot be used is recorded here and thrown once post() has returned: the transport
        // reports an exception that leaves a success callback as a transport failure of its own (status -1),
        // which the error callback below would then describe instead of the answer.
        std::optional<std::string> invalidResponse;
        const auto onSuccess = [&hitsResult, &success, &invalidResponse](const std::string& response)
        {
            try
            {
                auto jsonResponse = parseIndexerJson(response);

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

        const auto onError = [this, &needToRetry](const std::string& error, const long statusCode, const std::string&)
        {
            if (statusCode == HTTP_TOO_MANY_REQUESTS)
            {
                needToRetry = true;
                LOGFN_DEBUG2(m_logFn, "Too many requests, retrying with exponential backoff.");
            }
            else
            {
                LOGFN_WARN(m_logFn, "Search request failed: %s, status code: %ld", error.c_str(), statusCode);
                throw IndexerConnectorException("Search request failed with status " + std::to_string(statusCode) +
                                                    ": " + error,
                                                IndexerConnectorException::Category::Other,
                                                statusCode);
            }
        };

        IndexerExponentialBackoff retryBackoff {std::chrono::seconds {RetryDelay},
                                                std::chrono::seconds {m_maxRetryDelay}};
        IndexerRetryBudget retryBudget {m_maxRetryAttempts, m_maxRetryDuration};
        do
        {
            if (m_stopping.load())
            {
                throw IndexerConnectorException("Search request aborted: stopping requested");
            }

            needToRetry = false;
            std::string url;
            url += m_selector->getNext();
            url += "/_search?allow_partial_search_results=false";

            m_httpRequest->post(
                RequestParameters {
                    .url = HttpURL(url), .data = requestBody.dump(), .secureCommunication = m_secureCommunication},
                PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
                ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                         .maxResponseSize = IndexerResponseLimits::MAX_SEARCH_RESPONSE_BYTES,
                                         .followRedirects = false});

            if (invalidResponse)
            {
                LOGFN_WARN(m_logFn,
                           "Search request returned an invalid response: %s",
                           printableForLog(*invalidResponse).c_str());
                throw IndexerConnectorException("Search request returned an invalid response: " + *invalidResponse);
            }

            if (needToRetry)
            {
                const auto retryDelay = retryBackoff.nextDelay();
                if (retryBudget.exhausted(retryDelay))
                {
                    throw IndexerConnectorException("Search request retry budget exhausted",
                                                    IndexerConnectorException::Category::RetryExhausted);
                }
                LOGFN_DEBUG2(
                    m_logFn, "Retrying search request in %lld ms.", static_cast<long long>(retryDelay.count()));
                std::unique_lock<std::mutex> lock(m_retryMutex);
                m_retryCv.wait_for(lock, retryDelay, [this]() { return m_stopping.load(); });
            }
        } while (needToRetry);

        if (!success)
        {
            throw IndexerConnectorException("Search request failed");
        }

        return hitsResult;
    }

    /**
     * @brief Stage the deletion of ONE document by id.
     *
     * Deleting a document that is not there is not an error: the item comes back `404` ("result": "not_found")
     * with no `error` element and validateBulkResponse() counts it as done, so repeating a delete is free. A
     * delete on an index that does not exist carries `index_not_found_exception` and still fails the bulk.
     */
    void bulkDelete(std::string_view id, std::string_view index)
    {
        if (!isSafeIndexName(index))
        {
            throw IndexerConnectorException("bulkDelete: unsafe index name '" + std::string(index) +
                                            "' (empty or contains characters outside [a-zA-Z0-9._*-]) on document '" +
                                            std::string(id) + "'");
        }

        // Only flush if there is data already buffered.
        if (const auto FORMATTED_SIZE {DELETE_FORMATTED_LENGTH};
            !m_bulkData.empty() && m_bulkData.length() + FORMATTED_SIZE + index.size() + id.size() > m_maxBulkSize)
        {
            processBulk();
        }
        m_bulkData.append(R"({"delete":{"_index":")");
        m_bulkData.append(index);
        m_bulkData.append(R"(","_id":")");
        appendEscapedId(m_bulkData, id);
        m_bulkData.append(R"("}})");
        m_bulkData.append("\n");
        m_boundaries.push_back(m_bulkData.size());
    }

    void bulkIndex(std::string_view id, std::string_view index, std::string_view data)
    {
        bulkIndex(id, index, data, std::string_view());
    }

    void bulkIndex(std::string_view id, std::string_view index, std::string_view data, std::string_view version)
    {
        bulkIndex(id, index, data, version, UnchangedDocument::Write);
    }

    void bulkIndex(std::string_view id,
                   std::string_view index,
                   std::string_view data,
                   std::string_view version,
                   UnchangedDocument unchanged)
    {
        constexpr auto FORMATTED_SIZE {FORMATTED_LENGTH};
        constexpr auto VERSION_SIZE {32};

        // Validate input parameters
        if (!isSafeIndexName(index))
        {
            throw IndexerConnectorException("bulkIndex: unsafe index name '" + std::string(index) +
                                            "' (empty or contains characters outside [a-zA-Z0-9._*-]) on document '" +
                                            std::string(id) + "'");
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

        const auto totalSize =
            m_bulkData.length() + FORMATTED_SIZE + VERSION_SIZE + index.size() + id.size() + data.size();

        // Only flush if there is data already buffered.
        if (!m_bulkData.empty() && totalSize > m_maxBulkSize)
        {
            processBulk();
        }

        if (!version.empty())
        {
            // When version is provided, use update operation with Painless script
            // to check state.document_version instead of OpenSearch's internal _version.
            if (id.empty())
            {
                LOGFN_ERROR(m_logFn, "Id must be provided if version value is provided");
                throw IndexerConnectorException("Id must be provided if version value is provided");
            }

            appendScriptedUpdate(m_bulkData, index, id, version, data, unchanged);

            LOGFN_DEBUG2(m_logFn,
                         "Using document version %.*s for document %.*s (checking state.document_version)",
                         static_cast<int>(version.size()),
                         version.data(),
                         static_cast<int>(id.size()),
                         id.data());
        }
        else
        {
            // No version provided, use standard index operation
            m_bulkData.append(R"({"index":{"_index":")");
            m_bulkData.append(index);
            if (!id.empty())
            {
                m_bulkData.append(R"(","_id":")");
                appendEscapedId(m_bulkData, id);
            }
            m_bulkData.append(R"("}})");
            m_bulkData.append("\n");
            m_bulkData.append(data);
            m_bulkData.append("\n");

            LOGFN_DEBUG2(m_logFn,
                         "No version specified for document %.*s, using default versioning",
                         static_cast<int>(id.size()),
                         id.data());
        }

        m_boundaries.push_back(m_bulkData.size());
    }

    void flush()
    {
        std::vector<std::function<void()>> callbacksCopy;

        {
            std::lock_guard lock(m_mutex);
            m_shouldNotifyAfterBulk = false;

            if (!m_bulkData.empty() || !m_deleteByQuery.empty())
            {
                processBulk();
            }

            if (m_shouldNotifyAfterBulk)
            {
                callbacksCopy = std::move(m_notify);
                m_notify.clear();
                m_shouldNotifyAfterBulk = false;
            }
        }

        for (const auto& callback : callbacksCopy)
        {
            callback();
        }
    }

    [[nodiscard]] std::unique_lock<std::mutex> scopeLock()
    {
        return std::unique_lock<std::mutex> {m_mutex};
    }

    void invokePendingCallbacks()
    {
        std::vector<std::function<void()>> callbacksCopy;

        {
            std::lock_guard lock(m_mutex);
            if (m_shouldNotifyAfterBulk)
            {
                callbacksCopy = std::move(m_notify);
                m_notify.clear();
                m_shouldNotifyAfterBulk = false;
            }
        }

        for (const auto& callback : callbacksCopy)
        {
            callback();
        }
    }

    void registerNotify(std::function<void()> callback)
    {
        m_notify.push_back(std::move(callback));
    }

    void trackStored()
    {
        m_stored.emplace();
    }

    std::unordered_set<std::string> takeStored()
    {
        std::lock_guard lock(m_mutex);
        auto stored = std::move(m_stored).value_or(std::unordered_set<std::string> {});
        m_stored.reset();
        return stored;
    }

    void refresh(std::string_view indexPattern)
    {
        if (!isSafeIndexName(indexPattern))
        {
            throw IndexerConnectorException("refresh: unsafe index pattern '" + std::string(indexPattern) +
                                            "' (empty or contains characters outside [a-zA-Z0-9._*-])");
        }

        std::string url;
        url += m_selector->getNext();
        url += "/";
        url += indexPattern;
        url += "/_refresh";
        LOGFN_DEBUG2(m_logFn, "Forcing index refresh: %s", url.c_str());

        const auto onSuccess = [this](const std::string& response)
        {
            LOGFN_DEBUG2(m_logFn, "Index refresh response: %s", printableForLog(response).c_str());
        };
        const auto onError = [this](const std::string& error, const long statusCode, const std::string&)
        {
            LOGFN_WARN(m_logFn, "Index refresh failed: %s, status code: %ld", error.c_str(), statusCode);
        };

        m_httpRequest->post(
            RequestParameters {.url = HttpURL(url), .secureCommunication = m_secureCommunication},
            PostRequestParameters {.onSuccess = onSuccess, .onError = onError},
            ConfigurationParameters {.timeout = m_requestTimeoutMs,
                                     .maxResponseSize = IndexerResponseLimits::MAX_CONTROL_RESPONSE_BYTES,
                                     .followRedirects = false});
    }

    bool isAvailable() const
    {
        return m_selector->isAvailable();
    }

    bool hasAvailableServer() const
    {
        return m_selector->hasAvailableServer();
    }

    /**
     * @brief Returns the `_bulk` request counts accumulated since the previous call and resets them.
     */
    IndexerBulkRequestStats takeBulkRequestStats()
    {
        return {m_bulkRequestsSent.exchange(0), m_bulkBytesSent.exchange(0), m_conflictRetries.exchange(0)};
    }
};
