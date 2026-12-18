/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _INVSYNC_VD_VD_SCAN_LANE_HPP
#define _INVSYNC_VD_VD_SCAN_LANE_HPP

#include "indexer/IIndexerConnectorSync.hpp"
#include "sync/sessionProcessor.hpp"
#include "sync/syncPipeline.hpp"
#include "vd/IVdScanner.hpp"
#include "vd/agentInFlightRegistry.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace invsync::vd
{

    struct VdScanLaneConfig
    {
        /// Scan workers; each worker owns one IIndexerConnectorSync. Raising this above 1 is safe
        /// -- VD's own ScanOrchestrator has a matching per-slot pool (REQ-VDQ-7, its
        /// "scanWorkers" setting). Placeholder default; the facade overwrites it with
        /// resolveVdWorkers()'s resolved value (vd_workers, or half the host's cores) before the
        /// lane starts.
        std::size_t workers {1};
        /// Short admission queue; full => the strand answers 503 "scan capacity exhausted" (D22).
        /// 0 resolves to 2x workers.
        std::size_t queueSlots {0};
        /// Retry-After attached to the 503 a lane worker answers while the CVE feed is not ready
        /// (or the scanner is still starting up), after indexing the session's inventory.
        int retryAfterSeconds {10};
    };

    /**
     * @brief The dedicated lane for vulnerability-detection sessions (D22).
     *
     * index inventory + flush -> feed ready -> feed_offset -> scan -> answer. The inventory is
     * indexed whatever the scan does; the scan decides the answer, and only its success (or a
     * legitimate skip) answers 200 -- the answer that makes the agent stop re-sending a first-scan
     * session. A feed that is not ready answers 503 + Retry-After, a stale offset 409, a failed
     * scan 500; each makes the agent re-send the same session, which retries the scan and finds
     * its documents already indexed. An indexing failure answers before any scan.
     *
     * Sessions ride the same Item shape as the pipeline; the lane keeps its own short bounded
     * queue (bytes already counted by the transport budget) and shares the AgentInFlightRegistry
     * with the pipeline so one agent never has two sessions being applied at once, whichever lane
     * they took.
     */
    class VdScanLane final
    {
    public:
        using Item = sync::SyncPipeline::Item;

        enum class Admission
        {
            Accepted,
            Full,     ///< queue at capacity -> 503 scan capacity
            Stopping, ///< shutting down -> 503
            AgentBusy ///< VdScanRequest only: that agent already has a scan in flight -> 409
        };

        /// @param metrics OPTIONAL registry for the D18 statistics; null falls back to a private
        ///                disconnected manager (branch-free instrumentation, tests unchanged).
        /// @param caseStash OPTIONAL annotation stash for the lane's processor: the deletes the lane stages drop
        ///                their entries.
        VdScanLane(VdScanLaneConfig config,
                   std::shared_ptr<IVdScanner> scanner,
                   std::vector<std::shared_ptr<indexer::IIndexerConnectorSync>> connectors,
                   std::shared_ptr<AgentInFlightRegistry> registry,
                   std::string managerClusterName,
                   std::shared_ptr<wazuh::metrics::IManager> metrics = nullptr,
                   std::shared_ptr<sync::CaseStash> caseStash = nullptr);

        ~VdScanLane();

        VdScanLane(const VdScanLane&) = delete;
        VdScanLane& operator=(const VdScanLane&) = delete;

        /**
         * @brief Admit one VD session or one on-demand scan request. O(1), called from I/O strands.
         *
         * A `VdScanRequest` for an agent that already has something in flight is REFUSED
         * (`AgentBusy`) rather than parked, unlike a session. The two callers want opposite things:
         * an agent re-POSTing a session is happy to wait its turn behind its own earlier one, while
         * the Task Manager's dispatcher is re-posting after ITS timeout expired -- the first scan is
         * very likely still running, and parking would hold the connection until the transport's
         * backstop fires. Refusing turns that into an immediate `409`, which the dispatcher reads as
         * "busy": deferred without consuming an attempt.
         *
         * The check is a probe, not a reservation: a worker can acquire the agent immediately after
         * it passes. That race is benign -- it degrades to the parked behaviour a session gets.
         */
        Admission tryEnqueue(Item item);

        /**
         * @brief Stop: answer 503 to everything queued and join the workers.
         *
         * A scan ALREADY RUNNING cannot be aborted; it is the caller's responsibility so
         * stop() waits for it (same exposure the legacy module had on its completion thread; the
         * risk window is one scan). Everything not yet dispatched answers 503 immediately.
         * Idempotent.
         */
        void stop();

        std::size_t workerCount() const noexcept
        {
            return m_connectors.size();
        }

    private:
        void workerLoop(std::size_t index);
        void respond(Item& item, int status, const std::string& body);
        /// Answers @p item for an indexing failure by its cause alone (failureResponse()).
        void respondConnectorFailure(Item& item, indexer::ConnectorError::Cause cause);
        /// After a failed indexing: waits (bounded) for a chunk @p connector abandoned on the wire, before the
        /// agent is released; WARNs when it gives up (one unresolved op per key across
        /// connectors, VD abandon() parity).
        void settleAbandonedWrite(indexer::IIndexerConnectorSync& connector, const std::string& agentId);
        /// The 503 + Retry-After for a CVE feed that is not ready. Counts it, samples its lane time
        /// and releases the responder, so the caller's finish(0, "") only frees the agent.
        void respondFeedNotReady(Item& item);
        /// One vd.lane.time sample for @p item (no-op on an unstamped enqueuedAt). Split out of
        /// respond() so the one send that cannot go through it -- the feed-not-ready 503, which
        /// carries a Retry-After header -- still lands in the histogram like every other outcome.
        void observeLaneTime(const Item& item);

        VdScanLaneConfig m_config;
        std::shared_ptr<IVdScanner> m_scanner;
        std::vector<std::shared_ptr<indexer::IIndexerConnectorSync>> m_connectors;
        std::shared_ptr<AgentInFlightRegistry> m_registry;
        /// Declared before m_processor: the processor resolves its counters from it. Never reset.
        std::shared_ptr<wazuh::metrics::IManager> m_metrics;
        sync::SessionProcessor m_processor;

        // D18 instruments, resolved once at construction (see common/metricNames.hpp).
        invsync::metrics::RequestCounters m_requestCounters;
        std::shared_ptr<wazuh::metrics::ICounter> m_capacity503;
        std::shared_ptr<wazuh::metrics::ICounter> m_retryAfterTotal;
        std::shared_ptr<wazuh::metrics::ICounter> m_scansOk;
        std::shared_ptr<wazuh::metrics::ICounter> m_scansFailed;
        std::shared_ptr<wazuh::metrics::ICounter> m_scansSkipped;
        std::shared_ptr<wazuh::metrics::ICounter> m_offsetMismatchTotal;
        std::shared_ptr<wazuh::metrics::IGaugeInt> m_laneDepth;
        std::shared_ptr<wazuh::metrics::IHistogram> m_laneTime;
        std::shared_ptr<wazuh::metrics::IHistogram> m_scanDuration;

        mutable std::mutex m_mutex;   ///< Guards the queue and the in-flight bookkeeping.
        std::condition_variable m_cv; ///< Wakes workers on enqueue/release/stop.
        std::deque<Item> m_queue;
        std::atomic<bool> m_stopping {false};
        std::mutex m_stopMutex;
        bool m_stopped {false};
        std::vector<std::thread> m_workers;
    };

} // namespace invsync::vd

#endif // _INVSYNC_VD_VD_SCAN_LANE_HPP
