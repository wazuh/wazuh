/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "vd/vdScanLane.hpp"

#include "indexer/connectorFailure.hpp"
#include "json.hpp"
#include "loggerHelper.h"
#include "vdFeedNotReady.hpp"

#include <uds_http_server/logThrottle.hpp>
#include <wazuh_metrics/manager.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <exception>
#include <stdexcept>
#include <utility>

namespace
{
    constexpr auto LANE_LOGTAG {"wazuh-manager-modulesd:inventory-sync-server:vd"};

    const LogFn& logFn()
    {
        static const LogFn instance {LANE_LOGTAG};
        return instance;
    }

    constexpr auto SHUTTING_DOWN_BODY {R"({"error":"Service unavailable","code":503})"};
    constexpr auto SCAN_FAILED_BODY {R"({"error":"vulnerability scan failed","code":500})"};
    /* A scan that failed because the indexer is unreachable is retryable, so it answers 503 rather
     * than the 500 an agent logs as a protocol error. */
    constexpr auto SCAN_INDEXER_UNAVAILABLE_BODY {R"({"error":"Service unavailable","code":503})"};
    /* The agent recognizes this answer by its `error` text, which both sides take from vdFeedNotReady.hpp. */
    constexpr auto FEED_NOT_READY_BODY {"{\"error\":\"" VD_FEED_NOT_READY_ERROR "\",\"code\":503}"};

    /* On-demand scan outcomes. The caller is the Task Manager's dispatcher, which classifies by
     * STATUS first and reads `error` only for the log line, so the statuses carry the meaning:
     * 5xx is retryable, 4xx is terminal for this task type, 200 is done. */
    constexpr auto SCAN_OK_BODY {R"({"status":"ok"})"};
    /* 503, NOT a 200: no scan happened, and the dispatcher records a 200 as `completed`, which in
     * MANAGER_TASKS means the work was performed. That distinction is the reason the table exists
     * apart from TASKS, where `delivered` only ever meant "handed over".
     *
     * Reachable without a cluster: the row is admitted while this node has a scanner (admission
     * refuses otherwise), and executed after it no longer does -- VD disabled and the manager
     * restarted, or the module failing to load. Answering 200 there marks a scan that never ran as
     * done, and nothing afterwards revisits it.
     *
     * Retryable rather than terminal because the condition can lift on the next restart, and a
     * returning scanner should still do the work. It terminates regardless: vd_scan carries the
     * default attempt budget, so this dead-letters after it runs out. */
    constexpr auto SCAN_NO_SCANNER_BODY {R"({"error":"no vulnerability scanner on this node","code":503})"};
    constexpr auto SCAN_NOT_READY_BODY {R"({"error":"vulnerability scanner not ready","code":503})"};
    /// 404 so the dispatcher stops: the agent has no record to scan, and no amount of retrying
    /// will produce one. Most often it was deleted between the request and its execution.
    constexpr auto SCAN_AGENT_NOT_FOUND_BODY {R"({"error":"agent_not_found","code":404})"};

    /// Same shape as the /scan/vd REST endpoint's 409 body, so agents handle both the same way.
    std::string versionMismatchBody(std::uint64_t currentOffset)
    {
        return nlohmann::json {{"error", "version_mismatch"}, {"current_version", currentOffset}}.dump();
    }

} // namespace

namespace invsync::vd
{

    VdScanLane::VdScanLane(VdScanLaneConfig config,
                           std::shared_ptr<IVdScanner> scanner,
                           std::vector<std::shared_ptr<indexer::IIndexerConnectorSync>> connectors,
                           std::shared_ptr<AgentInFlightRegistry> registry,
                           std::string managerClusterName,
                           std::shared_ptr<wazuh::metrics::IManager> metrics)
        : m_config {config}
        , m_scanner {std::move(scanner)}
        , m_connectors {std::move(connectors)}
        , m_registry {std::move(registry)}
        // Null-object, same as the pipeline: instrumentation stays branch-free without a caller.
        , m_metrics {metrics ? std::move(metrics) : std::make_shared<wazuh::metrics::Manager>()}
        , m_processor {std::move(managerClusterName), m_metrics}
    {
        if (!m_scanner || m_connectors.empty() || !m_registry)
        {
            throw std::invalid_argument {"the VD scan lane needs a scanner, a registry and at least one connector"};
        }
        if (m_config.queueSlots == 0)
        {
            m_config.queueSlots = 2 * m_connectors.size();
        }

        m_requestCounters = invsync::metrics::RequestCounters::make(*m_metrics);
        m_capacity503 = m_metrics->getOrCreateCounter(invsync::metrics::VD_CAPACITY_503_TOTAL,
                                                      "VD sessions refused because the scan queue was full "
                                                      "('wazuh_modules.inventory_sync_server_vd_scan_queue_slots')",
                                                      "count");
        m_retryAfterTotal = invsync::metrics::makeVdRetryAfterCounter(*m_metrics);
        m_scansOk =
            m_metrics->getOrCreateCounter(invsync::metrics::VD_SCANS_OK, "Vulnerability scans completed", "count");
        m_scansFailed = m_metrics->getOrCreateCounter(
            invsync::metrics::VD_SCANS_FAILED, "Vulnerability scans failed (the scanner threw)", "count");
        m_scansSkipped = m_metrics->getOrCreateCounter(
            invsync::metrics::VD_SCANS_SKIPPED, "Vulnerability scans skipped legitimately", "count");
        m_offsetMismatchTotal =
            m_metrics->getOrCreateCounter(invsync::metrics::VD_OFFSET_MISMATCH_TOTAL,
                                          "VD data sessions rejected for a stale or ahead-of-node feed offset",
                                          "count");
        m_laneDepth =
            m_metrics->getOrCreateGaugeInt(invsync::metrics::VD_LANE_DEPTH, "VD sessions queued in the lane", "items");
        m_laneTime = m_metrics->getOrCreateHistogram(invsync::metrics::VD_LANE_TIME,
                                                     "Enqueue-to-response time of VD data sessions, all outcomes",
                                                     "microseconds");
        m_scanDuration = m_metrics->getOrCreateHistogram(
            invsync::metrics::VD_SCAN_DURATION, "Time inside the vulnerability scanner", "microseconds");

        // An agent released by the PIPELINE may be exactly what a parked lane item waits for.
        m_registry->addReleaseListener([this] { m_cv.notify_all(); });

        m_workers.reserve(m_connectors.size());
        for (std::size_t i = 0; i < m_connectors.size(); ++i)
        {
            m_workers.emplace_back(&VdScanLane::workerLoop, this, i);
        }

        LOGFN_DEBUG1(logFn(),
                     "VD scan lane running with %zu worker(s) and %zu queue slot(s).",
                     m_connectors.size(),
                     m_config.queueSlots);
    }

    VdScanLane::~VdScanLane()
    {
        stop();
    }

    VdScanLane::Admission VdScanLane::tryEnqueue(Item item)
    {
        if (m_stopping.load(std::memory_order_acquire))
        {
            return Admission::Stopping;
        }

        {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (m_stopping.load(std::memory_order_acquire))
            {
                return Admission::Stopping;
            }
            if (m_queue.size() >= m_config.queueSlots)
            {
                m_capacity503->add(); // the endpoint answers the 503 for this refusal
                return Admission::Full;
            }

            // The in-flight interlock, and only for an on-demand scan -- see tryEnqueue()'s header
            // for why a session parks here instead. Under m_mutex, so two admissions cannot both
            // pass for one agent; a worker acquiring right after is the benign race documented
            // there. `couldAcquire` with the same arguments the worker uses, so the two agree on
            // what "busy" means -- including an agent the scanner has paused.
            if (item.kind == Item::Kind::VdScanRequest &&
                !m_registry->couldAcquire(item.session.agentId, AgentInFlightRegistry::Lane::Scan, /*reentrant=*/false))
            {
                return Admission::AgentBusy;
            }

            m_queue.push_back(std::move(item));
            m_laneDepth->add(1);
        }
        m_cv.notify_one();
        return Admission::Accepted;
    }

    void VdScanLane::stop()
    {
        {
            std::lock_guard<std::mutex> lock(m_stopMutex);
            if (m_stopped)
            {
                return;
            }
            m_stopped = true;
        }

        m_stopping.store(true, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            m_cv.notify_all();
        }

        // A worker inside a scan finishes it (no cancellation point in VD); one inside an inventory
        // flush finishes the flush and answers 503 without scanning; everything else exits promptly
        // on the stop flag.
        for (auto& worker : m_workers)
        {
            if (worker.joinable())
            {
                worker.join();
            }
        }

        std::size_t abandoned {0};
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            for (auto& item : m_queue)
            {
                respond(item, 503, SHUTTING_DOWN_BODY);
                ++abandoned;
            }
            m_queue.clear();
            m_laneDepth->set(0);
        }

        if (abandoned > 0)
        {
            LOGFN_INFO(logFn(),
                       "VD scan lane stopped; %zu queued session(s) were answered 503 for the agents to retry.",
                       abandoned);
        }
    }

    void VdScanLane::observeLaneTime(const Item& item)
    {
        if (item.enqueuedAt != std::chrono::steady_clock::time_point {})
        {
            const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                                     std::chrono::steady_clock::now() - item.enqueuedAt)
                                     .count();
            m_laneTime->observe(static_cast<uint64_t>(elapsed));
        }
    }

    void VdScanLane::respond(Item& item, int status, const std::string& body)
    {
        if (item.responder)
        {
            m_requestCounters.count(status);
            observeLaneTime(item);
            item.responder->send(wazuh::uds_http::HttpResponse::json(status, body));
        }
    }

    void VdScanLane::respondConnectorFailure(Item& item, indexer::ConnectorError::Cause cause)
    {
        // Decided by the cause alone, never by re-asking isAvailable() after the fact. The
        // lane only stages and flushes documents, so the by-query contention answer (the one with a
        // Retry-After) cannot come out of here; its status and body still follow the table.
        const auto failure = indexer::failureResponse(cause, m_config.retryAfterSeconds);
        respond(item, failure.status, failure.body);
    }

    void VdScanLane::settleAbandonedWrite(indexer::IIndexerConnectorSync& connector, const std::string& agentId)
    {
        auto result = indexer::AbandonedWrite::Settled;
        try
        {
            result = connector.settleAbandoned();
        }
        catch (...) // LCOV_EXCL_LINE -- the adapter answers through its ticket; never let it escape.
        {
        }
        if (result != indexer::AbandonedWrite::Settled)
        {
            LOGFN_WARN(logFn(),
                       "The indexing of agent %s was abandoned with a write still unresolved (%s); the agent is "
                       "released and a late write of that session may still be applied by the indexer.",
                       agentId.c_str(),
                       result == indexer::AbandonedWrite::Closing ? "the module is closing"
                                                                  : "past the request timeout");
        }
    }

    void VdScanLane::respondFeedNotReady(Item& item)
    {
        if (!item.responder)
        {
            return;
        }
        auto response = wazuh::uds_http::HttpResponse::json(503, FEED_NOT_READY_BODY);
        response.headers.emplace_back("Retry-After", std::to_string(m_config.retryAfterSeconds));
        m_retryAfterTotal->add();
        m_requestCounters.count(503);
        // The one send that cannot go through respond() (the header), so it takes its lane-time
        // sample here -- the histogram covers ALL outcomes.
        observeLaneTime(item);
        item.responder->send(std::move(response));
        // The caller's finish() must not answer twice. The reset is ALSO what keeps finish(0, "")
        // out of the metrics: with a live responder it would count a bogus
        // sync.requests.total.other and a duplicate lane-time sample.
        item.responder.reset();
    }

    void VdScanLane::workerLoop(std::size_t index)
    {
        auto& connector = *m_connectors[index];

        while (true)
        {
            Item item;
            bool hasItem {false};
            {
                std::unique_lock<std::mutex> lock(m_mutex);
                m_cv.wait(lock,
                          [this]
                          {
                              if (m_stopping.load(std::memory_order_acquire))
                              {
                                  return true;
                              }
                              // Dispatchable = some queued item whose agent is free in the shared
                              // registry. A busy agent's item stays queued (FIFO per agent) while
                              // other agents' items may pass it.
                              return std::any_of(m_queue.begin(),
                                                 m_queue.end(),
                                                 [this](const Item& queued)
                                                 { return m_registry->isFree(queued.session.agentId); });
                          });

                if (m_stopping.load(std::memory_order_acquire))
                {
                    break;
                }

                for (auto it = m_queue.begin(); it != m_queue.end(); ++it)
                {
                    // isFree() then tryAcquire under the LANE mutex: two lane workers cannot grab
                    // the same item, and a same-agent second item stays parked because tryAcquire
                    // is non-reentrant for the scan lane.
                    if (m_registry->tryAcquire(it->session.agentId,
                                               AgentInFlightRegistry::Lane::Scan,
                                               /*reentrant=*/false))
                    {
                        item = std::move(*it);
                        m_queue.erase(it);
                        m_laneDepth->sub(1);
                        hasItem = true;
                        break;
                    }
                }
                if (!hasItem)
                {
                    continue; // every queued agent is busy; wait for a release notification
                }
            }

            const auto finish = [&](int status, const std::string& body)
            {
                respond(item, status, body);
                m_registry->release(item.session.agentId, AgentInFlightRegistry::Lane::Scan);
            };

            // A failed scan is answered 500, EXCEPT when the cause is an unreachable indexer: that is
            // transient and retryable, so it answers 503 like respondConnectorFailure() does for the
            // non-scan failures. Without this a cluster outage reaches the agent as a protocol error
            // it cannot act on, instead of "manager not ready".
            const auto indexerUnavailable = [&]()
            {
                try
                {
                    return !connector.isAvailable();
                }
                catch (...) // LCOV_EXCL_LINE -- isAvailable() does not throw in the real connector
                {
                    return false;
                }
            };

            if (m_stopping.load(std::memory_order_acquire))
            {
                finish(503, SHUTTING_DOWN_BODY);
                continue;
            }

            // Indexer availability first: an inventory that could not land, or a scan that could not
            // write its findings, would only end in the 503 the connector already knows.
            if (!connector.isAvailable())
            {
                finish(503, R"({"error":"Service unavailable","code":503})");
                continue;
            }

            // The on-demand rescan. It parts company with a session here: there is no inventory
            // to index -- VD reads the agent's stored packages and writes its findings with its own
            // connector -- so once the feed is ready the scan's outcome IS the answer. Everything
            // below this branch is session-shaped and does not apply to it.
            if (item.kind == Item::Kind::VdScanRequest)
            {
                // The feed can become unready between admission and here (a new feed download
                // started). Rejected without scanning, with the Retry-After.
                if (!m_scanner->feedReady())
                {
                    respondFeedNotReady(item);
                    finish(0, "");
                    continue;
                }

                const auto scanStart = std::chrono::steady_clock::now();
                const auto outcome = m_scanner->scanAgent(item.session.agentId);

                m_scanDuration->observe(static_cast<uint64_t>(
                    std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - scanStart)
                        .count()));

                switch (outcome)
                {
                    case AgentScanOutcome::Ok:
                        m_scansOk->add();
                        finish(200, SCAN_OK_BODY);
                        break;

                    case AgentScanOutcome::Skipped:
                        m_scansSkipped->add();
                        // WARN, not DEBUG1: a scan was requested of a node that cannot perform it,
                        // which is a misconfiguration on the only node that will ever hold this row.
                        LOGFN_WARN(logFn(),
                                   "On-demand vulnerability scan for agent %s could not run: this node runs no "
                                   "vulnerability scanner. The task will be retried and then dead-lettered.",
                                   item.session.agentId.c_str());
                        finish(503, SCAN_NO_SCANNER_BODY);
                        break;

                    case AgentScanOutcome::NotReady:
                        // Not counted as a failed scan: nothing was attempted. Counting it would
                        // make vd.scans.failed read as a scanner problem during an ordinary feed
                        // download.
                        LOGFN_DEBUG1(logFn(),
                                     "On-demand vulnerability scan for agent %s deferred: the scanner is not ready.",
                                     item.session.agentId.c_str());
                        finish(503, SCAN_NOT_READY_BODY);
                        break;

                    case AgentScanOutcome::NotFound:
                        LOGFN_DEBUG1(logFn(),
                                     "On-demand vulnerability scan for agent %s refused: the agent is not known to "
                                     "this manager.",
                                     item.session.agentId.c_str());
                        finish(404, SCAN_AGENT_NOT_FOUND_BODY);
                        break;

                    case AgentScanOutcome::Failed:
                    default:
                        m_scansFailed->add();
                        if (indexerUnavailable())
                        {
                            LOGFN_WARN(logFn(),
                                       "The on-demand vulnerability scan for agent %s failed and the indexer is "
                                       "unreachable. Answering 503; the caller will retry.",
                                       item.session.agentId.c_str());
                            finish(503, SCAN_INDEXER_UNAVAILABLE_BODY);
                        }
                        else
                        {
                            LOGFN_WARN(logFn(),
                                       "The on-demand vulnerability scan for agent %s failed. The caller will retry.",
                                       item.session.agentId.c_str());
                            finish(500, SCAN_FAILED_BODY);
                        }
                        break;
                }

                continue;
            }

            // The session's inventory is indexed BEFORE anything about its scan is decided: it belongs
            // in the indexer whatever the feed or the scanner do, and the scan reads the session
            // itself, not the indexer. What waits for the scan is the answer: a 200 tells the agent
            // its first-scan session is done, so it only leaves once the scan has returned. Every
            // other answer makes the agent re-send the same session and retries the scan. No group
            // commit here -- one VD session at a time per worker, staged and flushed within the
            // request.
            //
            // While the feed is not ready, the agent re-sends the session unchanged on every cycle until
            // it loads, so its documents are staged asking the indexer to skip the ones identical to
            // what it stores. With the feed ready they are written like any other session: the
            // comparison would only cost the indexer work. The feed is read again below for the answer;
            // a feed that changes state in between only means one write staged the other way, with
            // the same stored result.
            const auto unchanged =
                m_scanner->feedReady() ? indexer::UnchangedDocument::Write : indexer::UnchangedDocument::Skip;
            sync::ProcessOutcome staging;
            // Documents the indexer rejected (a mapping error, say) do not stop the scan: it reads the
            // session, not the indexer, and the same documents would be rejected on every re-send, so
            // stopping here would leave the agent without findings until they change. The session still
            // gets the failure answer, after the scan, as when the inventory was indexed after it.
            bool documentsRejected {false};
            try
            {
                staging = m_processor.stageBulk(item.session, connector, unchanged);
                if (staging.staged)
                {
                    // One session: flush() throws the session's ConnectorError when any of its
                    // operations failed.
                    connector.flush();
                    staging.staged = false;
                }
            }
            catch (const std::exception& e)
            {
                // Drop whatever part of the session a failed staging left staged instead of sending
                // it (after a failed flush() there is nothing left and this is a no-op); the re-POST
                // redoes the whole session.
                try
                {
                    connector.discard();
                }
                catch (...) // LCOV_EXCL_LINE -- discard() drops local state only
                {
                }
                const auto* typed = dynamic_cast<const indexer::ConnectorError*>(&e);
                const auto cause = typed ? typed->cause() : indexer::ConnectorError::Cause::Other;
                documentsRejected = cause == indexer::ConnectorError::Cause::DocumentRejected;
                if (!documentsRejected)
                {
                    LOGFN_WARN(logFn(),
                               "Indexing the inventory of agent %s failed: %s. Nothing was scanned; the agent will "
                               "retry.",
                               item.session.agentId.c_str(),
                               e.what());
                    respondConnectorFailure(item, cause);
                    // Same contract as respondFeedNotReady(): the reset keeps finish(0, "") from counting
                    // a bogus sync.requests.total.other / duplicate lane-time sample.
                    item.responder.reset();
                    // Answered already; the agent stays held until a chunk the failure cancelled with its
                    // `_bulk` on the wire has resolved. Released now, a pipeline worker (another connector,
                    // whose barrier cannot see this one) could run the agent's delete-by-query first and the
                    // late `_bulk` bring the deleted documents back. Bounded by one request; cut by closing.
                    settleAbandonedWrite(connector, item.session.agentId);
                    finish(0, "");
                    continue;
                }
                LOGFN_WARN(logFn(),
                           "The indexer rejected part of the inventory of agent %s: %s. The session goes on to the "
                           "vulnerability scan checks, but it is not acknowledged and the agent will send it again.",
                           item.session.agentId.c_str(),
                           e.what());
                // A session split in chunks can have another one unresolved: the agent stays held through
                // the scan anyway, so the wait costs its answer nothing.
                settleAbandonedWrite(connector, item.session.agentId);
            }

            // A protocol error (an operation outside the enum) staged nothing and is final: the
            // re-sent session would be refused the same way, so there is nothing to scan for.
            if (!documentsRejected && staging.status != 200)
            {
                finish(staging.status, staging.body);
                continue;
            }

            // The flush can wait on the indexer for a long time, and stop() may have been called
            // meanwhile. Checked again before the scan, which has no cancellation point: stop() joins
            // this worker. The inventory is stored, and the agent sends the session again.
            if (m_stopping.load(std::memory_order_acquire))
            {
                finish(503, SHUTTING_DOWN_BODY);
                continue;
            }

            // The feed is checked at dispatch, not at admission: a session queued while it loads is
            // still indexed. The 503 body is the one the agent recognizes, and it keeps the agent's
            // first-scan marker unset, so the re-sent session gets its first scan once the feed is
            // ready.
            if (!m_scanner->feedReady())
            {
                // Summarised in one line per window, because every agent re-sends on each cycle until the
                // feed loads. A function-local static, like the endpoint's throttles: one summary per process.
                static wazuh::uds_http::LogThrottle feedNotReadyThrottle;
                if (const auto decision = feedNotReadyThrottle.record())
                {
                    LOGFN_DEBUG1(logFn(),
                                 "Indexed the inventory of %llu vulnerability-detection session(s) %s and answered "
                                 "503 + Retry-After for their scan: the CVE feed is not ready, or the scanner is still "
                                 "starting up.",
                                 static_cast<unsigned long long>(decision.total),
                                 decision.period().c_str());
                }
                respondFeedNotReady(item);
                finish(0, "");
                continue;
            }

            // Offset gate: reject a VDFirst/VDSync session built against a feed offset this node
            // doesn't currently have, mirroring /scan/vd's version check on the REST on-demand
            // path. Its inventory is already indexed; only the scan waits for the offsets to align.
            // Non-VD sessions don't carry a meaningful feed_offset.
            //
            // Only while this node runs a scanner, though. Without one -- vulnerability detection
            // disabled, or failed to start -- there is no version to disagree about, so the
            // session takes the legitimate-skip path below and is answered 200 without a scan.
            // Rejecting it instead would leave agents that hold an offset from before the module
            // was disabled re-sending forever.
            //
            // Gated on the scanner, not on the offset reading 0: a running scanner reports 0 too
            // while the content manager's offset store is not answering yet (a window on every
            // restart with a feed already on disk), and skipping the check there would answer 200
            // for an agent whose packages were never scanned on a node whose vulnerability detection
            // is enabled.
            if (item.session.isVD && m_scanner->scannerRunning())
            {
                // Read once: two loads could disagree if a feed update lands between them.
                const auto currentOffset = m_scanner->currentFeedOffset();
                if (item.session.feedOffset != currentOffset)
                {
                    LOGFN_DEBUG1(logFn(),
                                 "VD session offset mismatch for agent %s: session=%llu, current=%llu. "
                                 "Inventory indexed; rejecting with 409 so the agent retries the scan once offsets "
                                 "align.",
                                 item.session.agentId.c_str(),
                                 item.session.feedOffset,
                                 currentOffset);
                    m_offsetMismatchTotal->add();
                    finish(409, versionMismatchBody(currentOffset));
                    continue;
                }
            }

            // The scan decides the answer: only an OK (or a legitimate skip) answers 200.
            ScanVerdict verdict {};
            const auto scanStart = std::chrono::steady_clock::now();
            const auto observeScanDuration = [this, &scanStart]
            {
                const auto elapsed =
                    std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - scanStart)
                        .count();
                m_scanDuration->observe(static_cast<uint64_t>(elapsed));
            };
            try
            {
                verdict = m_scanner->scan(item.session);
                observeScanDuration();
            }
            catch (const std::exception& e)
            {
                observeScanDuration();
                m_scansFailed->add();
                if (indexerUnavailable())
                {
                    LOGFN_WARN(logFn(),
                               "The vulnerability scan for agent %s failed and the indexer is unreachable: %s. "
                               "Answering 503; its inventory is indexed and the agent will re-send the session for "
                               "the scan.",
                               item.session.agentId.c_str(),
                               e.what());
                    finish(503, SCAN_INDEXER_UNAVAILABLE_BODY);
                }
                else
                {
                    LOGFN_WARN(logFn(),
                               "The vulnerability scan for agent %s failed: %s. Answering 500; its inventory is "
                               "indexed and the agent will re-send the session for the scan.",
                               item.session.agentId.c_str(),
                               e.what());
                    finish(500, SCAN_FAILED_BODY);
                }
                continue;
            }

            if (verdict == ScanVerdict::Skipped)
            {
                m_scansSkipped->add();
                LOGFN_DEBUG1(logFn(),
                             "Vulnerability scan for agent %s skipped legitimately; its inventory is indexed.",
                             item.session.agentId.c_str());
            }
            else
            {
                m_scansOk->add();
            }

            if (documentsRejected)
            {
                respondConnectorFailure(item, indexer::ConnectorError::Cause::DocumentRejected);
                item.responder.reset();
                finish(0, "");
                continue;
            }

            finish(staging.status, staging.body);
        }
    }

} // namespace invsync::vd
