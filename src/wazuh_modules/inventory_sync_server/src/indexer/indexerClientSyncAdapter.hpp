/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_INDEXER_CLIENT_SYNC_ADAPTER_HPP
#define _INVSYNC_INDEXER_CLIENT_SYNC_ADAPTER_HPP

#include "IIndexerConnectorSync.hpp"
#include "inventory_sync_server.h"

#include "indexer_client/chunking.hpp"
#include "indexer_client/client.hpp"
#include "indexer_client/runtime.hpp"
#include "indexer_client/types.hpp"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace invsync::sync
{
    class CaseStash;
} // namespace invsync::sync

namespace wazuh::metrics
{
    class IManager;
} // namespace wazuh::metrics

namespace invsync::indexer
{

    /// The consumer name invsync registers with the process runtime, and its two buckets.
    constexpr auto INDEXER_CLIENT_CONSUMER {"inventory_sync_server"};
    constexpr auto INVENTORY_BUCKET {"inventory"};
    constexpr auto AGENT_STATE_BUCKET {"agent-state"};

    /// Bytes the library charges per operation besides its payload (`IC/src/write/bucket.hpp` RESULT_RESERVE).
    constexpr std::size_t RESULT_RESERVE_BYTES {2048};

    /// The only path of a stored inventory document an upsert keeps: the user's annotation, written on the indexer
    /// side. The manager never writes inside it and never removes the stored one; a document an agent sends with
    /// the path loses it before the write (the session processor's overlay), so only the indexer side creates it.
    /// Every upsert (plain or versioned) is a `ReplacePreserving` write of this path.
    constexpr std::string_view PRESERVED_PATH {"wazuh.case"};

    /**
     * @brief `retry_on_conflict` of every inventory upsert: each one is a scripted `update` (it keeps
     *        PRESERVED_PATH), so a concurrent write of the same document can make it answer 409.
     *
     * The update writes with the seq_no it read the document at, so a concurrent `_update_by_query` of the same
     * agent (a group or metadata session applied by another manager node) or a user editing the annotation makes
     * the item answer 409 and drop its data. With it the indexer re-reads the document and re-runs the script; a 409
     * that still comes back is requeued on the bucket's retry lane, at most CONFLICT_REQUEUE_CAP times and within the
     * bucket's attempts and duration, and then fails the session (`RetryExhausted`), so the agent sends it again
     * instead of getting a 200 for data the index does not hold. `delete` keeps the bucket's `Success` policy.
     */
    constexpr std::uint32_t UPDATE_RETRY_ON_CONFLICT {5};

    /// How many times the client requeues an upsert whose own 409 survived UPDATE_RETRY_ON_CONFLICT; then the
    /// session fails (`RetryExhausted`). The bucket's attempts and duration still apply and may end it earlier.
    constexpr std::uint32_t CONFLICT_REQUEUE_CAP {3};

    /**
     * @brief Time budgets of the adapter's calls.
     *
     * `stateful` bounds a `/stateful` batch (from its first add) and each query of an Immediate
     * session: it stays under remoted's 20 s response window. `deletion` bounds the by-query of a
     * whole-agent deletion, whose caller waits up to 600 s.
     */
    struct Budgets
    {
        std::chrono::milliseconds stateful {18000};
        std::chrono::milliseconds deletion {70000};
        std::chrono::milliseconds statefulRetry {15000}; ///< `maxDuration` of writes and Immediate queries.
        std::chrono::milliseconds deletionRetry {15000}; ///< `maxDuration` of the deletion's by-query.
    };

    /**
     * @brief Budgets from the module's retry options.
     *
     * With d = `indexer_sync_max_retry_duration_seconds` (0 = no bound, < 0 = default 15 s):
     * stateful = clamp(d + 3 s, 5 s, 18 s) (18 s when d = 0); deletion = min(3·d + 25 s, 540 s)
     * (70 s when d = 0); each retry duration = min(d or 15 s, its budget − 3 s).
     */
    Budgets budgets(const inventory_sync_server_config_t& config);

    /**
     * @brief The `inventory` bucket.
     *
     * quotaBytes = clamp(max(64 MiB, bulk.maxBytes + RESULT_RESERVE_BYTES + 1 MiB), <= quotaBudget); when even
     * the budget cannot hold one bulk, bulk.maxBytes is clipped to fit and `warning` says so. bulk.maxBytes =
     * `indexer_sync_connector_max_bulk_size` (<= 0 -> 10 MiB, the v1 default); retry.maxAttempts =
     * `indexer_sync_max_retry_attempts` (0 -> unlimited, < 0 -> 5); retry.maxDuration = Budgets::statefulRetry;
     * retry.cap = `indexer_sync_max_retry_delay_seconds` (<= 0 -> 15 s); overflow Block with `blockTimeout`; 409
     * Success (deletes; upserts override it per operation with Retry); ambiguous 5xx Retry; not ordered.
     *
     * @param config Module configuration.
     * @param quotaBudget What the runtime's `global_quota_bytes` leaves once `agent-state` took its quota:
     *                    `snapshot().globalQuotaBytes − agentStateBucketSpec(...).quotaBytes`.
     * @param blockTimeout How long an add may wait for quota (2 s in production).
     * @param warning Set when bulk.maxBytes had to be clipped; may be null.
     */
    indexer_client::BucketSpec inventoryBucketSpec(const inventory_sync_server_config_t& config,
                                                   std::uint64_t quotaBudget,
                                                   std::chrono::milliseconds blockTimeout,
                                                   std::string* warning = nullptr);

    /**
     * @brief The `agent-state` bucket of POST /stats, POST /config and the deletion's by-id deletes.
     *
     * ordered; overflow Reject (503 to the agent); ambiguous 5xx Retry; 409 Success; retry without an attempt or a
     * duration bound (the v1 async queue buffered through outages too; the quota bounds it), cap =
     * `indexer_async_max_retry_delay_seconds` (<= 0 -> 15 s). bulk.maxBytes = `indexer_async_bulk_max_bytes`
     * (<= 0 -> 4 MiB). quotaBytes = min(max(requested, bulk + 6 KiB, 16 KiB), top) with requested =
     * `indexer_async_max_queue_bytes` (0 -> global / 4) and top = max(global / 4, min(16 KiB, global / 2)): the
     * floor lets the two deletes of a deletion share one Group; the top leaves `inventory` the rest. When the bulk
     * does not fit it is clipped to quota − 6 KiB (or quota / 2) and `warning` says so; a capped request warns too.
     * Valid for every option value with a global quota of 8 KiB or more.
     */
    indexer_client::BucketSpec agentStateBucketSpec(const inventory_sync_server_config_t& config,
                                                    std::uint64_t globalQuotaBytes,
                                                    std::string* warning = nullptr);

    /// Per-worker chunk cap: 0.8 · quota / (2 · lanes), lanes = pipeline + scan-lane workers; shared
    /// with VD in indexer_client/chunking.hpp.
    using indexer_client::chunkCap;

    /// The seam's class of a library cause; every indexer_client::Cause maps to exactly one.
    ConnectorError::Cause translateCause(indexer_client::Cause cause);

    /**
     * @brief How a failed open or page of a capture ends, from what the library returned.
     *
     * NotFound on the open: Missing. A 2xx page over the response cap: PageTooLarge. Client4xx 400 or 405: Rejected.
     * The library's deadline outcome (Unavailable) with the clock at or past the capture's `until`: Cut, or Failed
     * when no node is usable. Anything else -- a returned 401 or 403 at any time, an oversized error reply --
     * Failed, with translateCause(cause) and a non-empty reason.
     *
     * @param onOpen True for the point-in-time open, false for a page.
     * @param pastUntil Whether the clock is at or past the capture's `until` now.
     * @param nodeUsable Whether the client has a usable node now.
     */
    CaptureResult classifyCaptureFailure(indexer_client::Cause cause,
                                         int httpStatus,
                                         bool responseTooLarge,
                                         const std::string& reason,
                                         bool onOpen,
                                         bool pastUntil,
                                         bool nodeUsable);

    /**
     * @brief The QueryOptions of a capture's open and pages, with @p left the time to its `until`: one counted
     *        attempt (a throttled request is sent again 100 ms apart, no jitter) within half of @p left rounded up to a
     *        millisecond (at least 1 ms), and @p pageDeadline.
     */
    indexer_client::QueryOptions captureQueryOptions(std::chrono::steady_clock::duration left,
                                                     std::chrono::milliseconds pageDeadline);

    /// The page size of a capture's cursor.
    constexpr std::uint32_t CAPTURE_PAGE_SIZE {32};

    struct AdapterOptions
    {
        std::size_t capBytes {0};                       ///< chunkCap(); > 0.
        std::chrono::milliseconds blockSlice {250};     ///< Granularity of every wait (closing, deadline).
        Budgets budgets;                                ///< Deadlines and query retry durations.
        indexer_client::RetryPolicy queryRetry;         ///< Base query policy; maxDuration set per call.
        std::chrono::milliseconds pageDeadline {30000}; ///< QueryOptions::pageDeadline of each query.
        /// The process runtime: settleAbandoned() takes its bound from snapshot().requestTimeout and gives up
        /// once shutdownDeadline() is set. An invalid reference (tests) means the default request timeout.
        indexer_client::RuntimeRef runtime;
        /// The process's kept annotations: bulkIndexRestoring() looks its document up here. Null: it is bulkIndex().
        std::shared_ptr<invsync::sync::CaseStash> caseStash;
        /// Where the restore counters are registered; null counts nothing.
        std::shared_ptr<wazuh::metrics::IManager> metrics;
        /// At most one warning per interval about upserts written without their kept annotation.
        std::chrono::milliseconds restoreWarnInterval {60000};
    };

    /**
     * @brief IIndexerConnectorSync over indexer_client: one adapter per pipeline or scan-lane worker,
     *        all sharing one Client and its `inventory` bucket.
     *
     * Staging adds to an open Group; a chunk is committed before the add that would pass `capBytes`; at most one
     * committed-or-abandoned chunk is unresolved per adapter besides the open one, and its results are harvested
     * (ticket and Group dropped) before the next commit. Two operations with the same (index, _id) are
     * never unresolved at once. An add refused by the library marks its session failed without throwing.
     *A batch's deadline starts at its first add; past it, or with `closing` set, the unresolved chunk is
     * cancelled by tag without waiting and its sessions fail Unavailable. By-query, update and
     * search calls first wait for every pending write. isAvailable() = health().anyUsable().
     *
     * Not thread-safe: each instance is driven by its one worker thread.
     */
    class IndexerClientSyncAdapter final : public IIndexerConnectorSync
    {
    public:
        /**
         * @param client The consumer's Client; writer(INVENTORY_BUCKET) and query() are taken here, once.
         * @param options Cap, slices, budgets.
         * @param closing Set by the module's stop() before requestClose(); every wait returns when it flips.
         * @param tag This worker's cancellation tag (`w<i>` / `vd<i>`).
         * @throws std::runtime_error if the client hands out no writer or no query (closed, or no such bucket).
         */
        IndexerClientSyncAdapter(std::shared_ptr<indexer_client::IClient> client,
                                 AdapterOptions options,
                                 std::shared_ptr<const std::atomic<bool>> closing,
                                 std::string tag);
        ~IndexerClientSyncAdapter() override;

        bool isAvailable() const override;
        void bulkIndex(std::string_view id, std::string_view index, std::string_view data) override;
        void bulkIndex(std::string_view id,
                       std::string_view index,
                       std::string_view data,
                       std::string_view version,
                       UnchangedDocument unchanged) override;
        /**
         * The upsert, carrying as its create value the annotation kept for (@p agentId, @p index, @p id), looked up
         * once the same-key wait is over. Such an op that does not fit (PayloadTooLarge, or GroupTooLarge in a fresh
         * group) is staged again without the value (as bulkIndex()); once that add returned, the kept entry is dropped
         * and counted as skipped. A staged value is settled from its item's result: created (applied), updated or
         * noop (settled), a 413 (skipped) drop the entry while it still has the generation that was read.
         * @p unchanged applies to a versioned upsert only, as in bulkIndex(), with or without the value.
         */
        void bulkIndexRestoring(std::string_view id,
                                std::string_view index,
                                std::string_view data,
                                std::string_view version,
                                std::string_view agentId,
                                UnchangedDocument unchanged = UnchangedDocument::Write) override;
        void bulkDelete(std::string_view id, std::string_view index) override;
        void
        deleteByQuery(const std::string& index, const std::string& agentId, const std::string& clusterName) override;
        /// Budgets::stateful.
        std::chrono::milliseconds cleanBudget() const override;
        /// The by-query barrier (commit what is open, wait for what is pending) bounded by @p until; it also throws
        /// Unavailable when the clock is at or past @p until as the barrier returns.
        void settlePendingWrites(std::chrono::steady_clock::time_point until) override;
        void deleteByQueryUntil(const std::string& index,
                                const std::string& agentId,
                                const std::string& clusterName,
                                std::chrono::steady_clock::time_point until) override;
        /**
         * A point in time of @p index (keep-alive: the time left + 5 s, within 1-30 s) read by a cursor of
         * CAPTURE_PAGE_SIZE hits with the delete's own filter plus `exists` on @p path, each request sent
         * once (again only when throttled) within half the time left. Runs no barrier. The handles are released before
         * it returns.
         */
        CaptureResult captureAnnotations(const std::string& index,
                                         const std::string& agentId,
                                         const std::string& clusterName,
                                         std::string_view path,
                                         std::chrono::steady_clock::time_point until,
                                         const CaptureSink& sink) override;
        void deleteAgentByQuery(const std::string& index,
                                const std::string& agentId,
                                const std::string& clusterName) override;
        void executeUpdateByQuery(const std::vector<std::string>& indices, const nlohmann::json& updateQuery) override;
        nlohmann::json executeSearchQuery(const std::string& index, const nlohmann::json& searchQuery) override;
        void flush() override;
        void endSession() override;
        std::vector<SessionOutcome> flushSessions(std::size_t sessions) override;
        void discard() override;
        /// Waits for the abandoned chunk, if any, up to the runtime's request timeout + 5 s (one request at most:
        /// a cancelled op is never sent again), watching `closing` and the runtime's shutdown every blockSlice.
        /// Still unresolved past that, the chunk stays pending (its keys keep their barrier).
        AbandonedWrite settleAbandoned() override;
        /// True while an abandoned chunk's ticket is not ready and `closing` is unset.
        bool holdsAbandonedWrite() override;

        /// Tests only, changes nothing: whether a committed chunk is pending and its ticket is ready.
        bool pendingReadyForTests() const;

        /// Tests only: the lowest level this library writes to the log (its Log::setLogLevel; 0 debug, 2 warning,
        /// 3 error). The library's log level is private to it, so a test can only set it through here.
        static void setLogLevelForTests(int level);

    private:
        struct Impl;
        std::unique_ptr<Impl> m_impl;
    };

} // namespace invsync::indexer

#endif // _INVSYNC_INDEXER_CLIENT_SYNC_ADAPTER_HPP
