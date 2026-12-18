/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_COMMON_METRIC_NAMES_HPP
#define _INVSYNC_COMMON_METRIC_NAMES_HPP

/**
 * @file metricNames.hpp
 * @brief This module's metric catalog (D18) and the shared per-code counter set.
 *
 * Names encode their dimensions (wazuh_metrics has no labels on purpose):
 * `sync.requests.total.<code>`, `sync.shard.<i>.depth`. The catalog lives here
 * so the dump reads as one coherent namespace and no two components invent
 * competing names for the same thing.
 */

#include <cstddef>
#include <memory>
#include <string>

#include <wazuh_metrics/iManager.hpp>

namespace invsync::metrics
{
    // -- pipeline ---------------------------------------------------------------------------
    constexpr auto REQUESTS_TOTAL_PREFIX {"sync.requests.total."}; ///< + HTTP status code
    constexpr auto PIPELINE_SHED_TOTAL {"sync.pipeline.shed.total"};
    constexpr auto AGENT_BUSY_TOTAL {"sync.agent_busy.total"}; ///< D28: per-agent session cap refusals
    constexpr auto BULK_FLUSHES {"sync.bulk.flushes"};
    constexpr auto BULK_BYTES_TOTAL {"sync.bulk.bytes.total"};
    constexpr auto BULK_SESSIONS_TOTAL {"sync.bulk.sessions.total"};
    constexpr auto SESSION_DURATION_BULK {"sync.session.duration.bulk"};
    constexpr auto SESSION_DURATION_IMMEDIATE {"sync.session.duration.immediate"};
    constexpr auto SHARD_PREFIX {"sync.shard."}; ///< + <worker> + ".depth" / ".bytes"
    constexpr auto INDEXER_BULK_REQUESTS {"sync.indexer.bulk.requests"};
    constexpr auto INDEXER_BULK_BYTES {"sync.indexer.bulk.bytes.total"};
    constexpr auto INDEXER_CONFLICT_RETRIES {"sync.indexer.conflict.retries"};
    constexpr auto INDEXER_CONFLICT_EXHAUSTED {"sync.indexer.conflict.exhausted"};
    /// The process's indexer_client runtime (RuntimeRef::snapshot()): published by this module ONLY, once
    /// per process (every consumer of the runtime shares them); the node family is `<prefix><i>.<field>`.
    constexpr auto INDEXER_CLIENT_RUNTIME_PREFIX {"indexer_client.runtime."};
    constexpr auto INDEXER_CLIENT_NODE_PREFIX {"indexer_client.node."};
    constexpr auto INDEXER_CLIENT_QUERY_PREFIX {"indexer_client.query."};
    constexpr auto INDEXER_CLIENT_PIT_PREFIX {"indexer_client.pit."};
    /// + documents/exhausted/unavailable/other (failureMetric()): one per failed session.
    constexpr auto BULK_FLUSH_FAILURES_PREFIX {"sync.bulk.flush.failures."};
    constexpr auto BULK_SESSIONS_FAILED {"sync.bulk.sessions.failed"};
    /// The post-deletion sweep: passes run, failed DBQ chunks, documents it found and deleted
    /// (the residual a late write left behind), ids abandoned (stop() or a chunk that failed twice), ids withdrawn
    /// because a /config or /stats write for them was accepted (forget()).
    constexpr auto AGENT_DELETE_SWEEP_RUNS {"sync.agent_delete.sweep.runs"};
    constexpr auto AGENT_DELETE_SWEEP_FAILURES {"sync.agent_delete.sweep.failures"};
    constexpr auto AGENT_DELETE_SWEEP_RESIDUAL {"sync.agent_delete.sweep.residual"};
    constexpr auto AGENT_DELETE_SWEEP_DROPPED {"sync.agent_delete.sweep.dropped"};
    constexpr auto AGENT_DELETE_SWEEP_FORGOTTEN {"sync.agent_delete.sweep.forgotten"};

    // -- session application ----------------------------------------------------------------
    constexpr auto DOCS_INDEXED {"sync.docs.indexed"};
    constexpr auto DOCS_SKIPPED {"sync.docs.skipped"};
    constexpr auto BYTES_INGESTED {"sync.bytes.ingested"};

    // -- annotations kept across a clean (the case stash) -------------------------------------------
    /// Captures that failed -- a read the indexer denied or could not serve, or a local failure of the capture (an
    /// exception) -- and failed their clean (nothing deleted from that index on).
    constexpr auto CASE_STASH_CAPTURES_FAILED {"sync.case_stash.captures.failed"};
    /// Captures that ran and ended incomplete, by why: the deadline, the cursor, the stash's cap, the page size, a
    /// refused read. Its stashed entries are dropped and its delete is then attempted (it may still fail).
    constexpr auto CASE_STASH_INCOMPLETE_TIME {"sync.case_stash.captures.incomplete.time"};
    constexpr auto CASE_STASH_INCOMPLETE_CURSOR {"sync.case_stash.captures.incomplete.cursor"};
    constexpr auto CASE_STASH_INCOMPLETE_CAP {"sync.case_stash.captures.incomplete.cap"};
    constexpr auto CASE_STASH_INCOMPLETE_SIZE {"sync.case_stash.captures.incomplete.size"};
    constexpr auto CASE_STASH_INCOMPLETE_REJECTED {"sync.case_stash.captures.incomplete.rejected"};
    /// Indices whose capture a clean skipped (after a cut or a full stash, or past the capture instant); their delete
    /// is still attempted and may fail.
    constexpr auto CASE_STASH_CAPTURES_SKIPPED {"sync.case_stash.captures.skipped"};
    /// Values over the per-entry cap, not kept.
    constexpr auto CASE_STASH_ENTRIES_OVERSIZE {"sync.case_stash.entries.oversize"};
    /// Microseconds a clean spent in capture work, failed attempts included (one sample per clean that attempted a
    /// capture); it can pass the request cutoff by the processing of the reply in hand.
    constexpr auto CASE_STASH_CAPTURE_DURATION {"sync.case_stash.capture.duration"};
    /// The stash's own levels, set after every clean and agent deletion.
    constexpr auto CASE_STASH_ENTRIES {"sync.case_stash.entries"};
    constexpr auto CASE_STASH_BYTES {"sync.case_stash.bytes"};
    constexpr auto CASE_STASH_EXPIRED {"sync.case_stash.expired"};
    /// Upserts that carried a kept value, by their item's result (registered by every inventory adapter): created with
    /// it (applied); written over an existing document, which keeps what it has (settled); written without it because
    /// the document did not fit with it, or refused by the indexer for size (skipped). Each one drops its entry.
    constexpr auto CASE_STASH_RESTORES_APPLIED {"sync.case_stash.restores.applied"};
    constexpr auto CASE_STASH_RESTORES_SETTLED {"sync.case_stash.restores.settled"};
    constexpr auto CASE_STASH_RESTORES_SKIPPED {"sync.case_stash.restores.skipped"};
    constexpr auto CASE_STASH_RESTORES_APPLIED_DESCRIPTION {
        "Inventory upserts that created their document with the wazuh.case annotation kept across a clean"};
    constexpr auto CASE_STASH_RESTORES_SETTLED_DESCRIPTION {
        "Inventory upserts that carried a kept wazuh.case annotation and found their document present (it keeps "
        "its own)"};
    constexpr auto CASE_STASH_RESTORES_SKIPPED_DESCRIPTION {
        "Kept wazuh.case annotations given up because their document did not fit with them, or the indexer refused "
        "it for size or naming a field of the annotation"};

    // -- transport diagnostics (pull metrics over IUdsHttpServer::diagnostics(), U10) --------
    constexpr auto SERVER_BUDGET_AVAILABLE_BYTES {"server.budget.available.bytes"};
    constexpr auto SERVER_BUDGET_IN_FLIGHT_BYTES {"server.budget.inflight.bytes"};
    constexpr auto SERVER_BUDGET_IN_FLIGHT_REQUESTS {"server.budget.inflight.requests"};
    constexpr auto SERVER_SESSIONS_LIVE {"server.sessions.live"};
    constexpr auto SERVER_SESSIONS_DATA {"server.sessions.data"};
    constexpr auto SERVER_SESSIONS_CONTROL {"server.sessions.control"};
    constexpr auto SERVER_SESSIONS_LIVENESS {"server.sessions.liveness"};
    /// Transport-level 503s by cause; see wazuh::uds_http::TransportDiagnostics for why they are
    /// invisible to the sync.* families.
    constexpr auto SERVER_REJECTED_BUDGET {"server.rejected.budget"};
    constexpr auto SERVER_REJECTED_SESSION_CAP {"server.rejected.session_cap"};
    constexpr auto SERVER_REJECTED_SHUTDOWN {"server.rejected.shutdown"};
    constexpr auto SERVER_REJECTED_NO_RESPONSE {"server.rejected.no_response"};

    // -- vulnerability-detection lane -------------------------------------------------------
    constexpr auto VD_CAPACITY_503_TOTAL {"vd.capacity.503.total"};
    constexpr auto VD_LANE_DEPTH {"vd.lane.depth"};
    constexpr auto VD_LANE_TIME {"vd.lane.time"};
    constexpr auto VD_OFFSET_MISMATCH_TOTAL {"vd.offset_mismatch.total"};
    constexpr auto VD_RETRY_AFTER_TOTAL {"vd.retry_after.total"};
    constexpr auto VD_SCAN_DURATION {"vd.scan.duration"};
    constexpr auto VD_SCANS_OK {"vd.scans.ok"};
    constexpr auto VD_SCANS_FAILED {"vd.scans.failed"};
    constexpr auto VD_SCANS_SKIPPED {"vd.scans.skipped"};

    /// @brief Gauge name for one pipeline shard: sync.shard.<index>.depth / .bytes
    inline std::string shardName(std::size_t index, const char* what)
    {
        return std::string {SHARD_PREFIX} + std::to_string(index) + "." + what;
    }

    /**
     * @brief Resolves vd.retry_after.total -- the ONE registration of its strings.
     *
     * Only the VD lane increments it, for sessions and on-demand scans alike, but
     * Manager::getOrCreate keeps only the FIRST registration's description/unit: any future
     * caller must resolve it through this helper too, so there is no second copy of the strings
     * to silently drift.
     */
    inline std::shared_ptr<wazuh::metrics::ICounter> makeVdRetryAfterCounter(wazuh::metrics::IManager& manager)
    {
        return manager.getOrCreateCounter(
            VD_RETRY_AFTER_TOTAL, "503 responses carrying a Retry-After header (the CVE feed was not ready)", "count");
    }

    /**
     * @brief The `sync.requests.total.<code>` counter family, pre-resolved.
     *
     * One counter per contract status, selected by a switch -- the hot path never
     * formats a metric name. Every component that SENDS a response (endpoint,
     * pipeline, scan lane) holds one of these; they resolve to the SAME underlying
     * counters because the names match on one manager. Each request is counted at
     * the single place its response is sent, so a request is never counted twice.
     *
     * Default-constructed (all null) it counts nothing -- the null-object the
     * tests rely on.
     */
    struct RequestCounters
    {
        std::shared_ptr<wazuh::metrics::ICounter> c200;
        std::shared_ptr<wazuh::metrics::ICounter> c400;
        std::shared_ptr<wazuh::metrics::ICounter> c403;
        std::shared_ptr<wazuh::metrics::ICounter> c409;
        std::shared_ptr<wazuh::metrics::ICounter> c500;
        std::shared_ptr<wazuh::metrics::ICounter> c503;
        std::shared_ptr<wazuh::metrics::ICounter> other;

        static RequestCounters make(wazuh::metrics::IManager& manager)
        {
            const auto counter = [&manager](const char* code)
            {
                return manager.getOrCreateCounter(std::string {REQUESTS_TOTAL_PREFIX} + code,
                                                  "POST /stateful, agent-deletion and on-demand VD scan responses "
                                                  "the handlers sent with this status (transport-level answers -- "
                                                  "413, 504, malformed HTTP -- are not counted)",
                                                  "count");
            };
            return RequestCounters {counter("200"),
                                    counter("400"),
                                    counter("403"),
                                    counter("409"),
                                    counter("500"),
                                    counter("503"),
                                    counter("other")};
        }

        void count(int status) const
        {
            const auto& counter = [this, status]() -> const std::shared_ptr<wazuh::metrics::ICounter>&
            {
                switch (status)
                {
                    case 200: return c200;
                    case 400: return c400;
                    case 403: return c403;
                    case 409: return c409;
                    case 500: return c500;
                    case 503: return c503;
                    default: return other;
                }
            }();
            if (counter)
            {
                counter->add();
            }
        }
    };

} // namespace invsync::metrics

#endif // _INVSYNC_COMMON_METRIC_NAMES_HPP
