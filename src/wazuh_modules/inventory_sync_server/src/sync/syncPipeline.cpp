/*
 * Wazuh inventory sync server module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "sync/syncPipeline.hpp"

#include "loggerHelper.h"

#include <wazuh_metrics/manager.hpp>

#include <algorithm>
#include <chrono>
#include <exception>
#include <functional>
#include <stdexcept>
#include <utility>

namespace
{
    constexpr auto PIPELINE_LOGTAG {"wazuh-manager-modulesd:inventory-sync-server:sync"};

    const LogFn& logFn()
    {
        static const LogFn instance {PIPELINE_LOGTAG};
        return instance;
    }

    constexpr auto SHUTTING_DOWN_BODY {R"({"error":"Service unavailable","code":503})"};
    constexpr auto INDEXER_UNAVAILABLE_BODY {R"({"error":"Service unavailable","code":503})"};
    constexpr auto INTERNAL_ERROR_BODY {R"({"error":"Internal error","code":500})"};
    constexpr auto INDEXER_CONTENTION_BODY {
        R"({"error":"indexer contention","code":503,"reason":"version_conflicts"})"};
} // namespace

namespace invsync::sync
{

    SyncPipeline::SyncPipeline(SyncPipelineConfig config,
                               std::vector<std::shared_ptr<indexer::IIndexerConnectorSync>> connectors,
                               std::string managerClusterName,
                               std::shared_ptr<vd::AgentInFlightRegistry> registry,
                               std::shared_ptr<wazuh::metrics::IManager> metrics)
        : m_config {config}
        , m_metrics {metrics ? std::move(metrics) : std::make_shared<wazuh::metrics::Manager>()}
        , m_processor {std::move(managerClusterName), m_metrics, config.sessionQueryBatchSize}
        , m_registry {std::move(registry)}
        , m_connectors {std::move(connectors)}
    {
        if (m_connectors.empty())
        {
            throw std::invalid_argument {"the sync pipeline needs at least one indexer connector"};
        }

        m_requestCounters = invsync::metrics::RequestCounters::make(*m_metrics);
        m_shedTotal =
            m_metrics->getOrCreateCounter(invsync::metrics::PIPELINE_SHED_TOTAL,
                                          "Enqueue refusals: the pipeline queue byte cap "
                                          "('wazuh_modules.inventory_sync_server_sync_queue_bytes') was reached",
                                          "count");
        m_bulkFlushes = m_metrics->getOrCreateCounter(
            invsync::metrics::BULK_FLUSHES, "Successful pipeline group-commit flushes", "count");
        m_bulkBytesTotal = m_metrics->getOrCreateCounter(
            invsync::metrics::BULK_BYTES_TOTAL,
            "Request payload bytes of the sessions flushed by group commits (wire FlatBuffer "
            "bytes; the serialized indexer bytes are sync.bytes.ingested)",
            "bytes");
        m_bulkSessionsTotal = m_metrics->getOrCreateCounter(
            invsync::metrics::BULK_SESSIONS_TOTAL, "Sessions answered by group-commit flushes", "count");
        m_indexerBulkRequests =
            m_metrics->getOrCreateCounter(invsync::metrics::INDEXER_BULK_REQUESTS,
                                          "_bulk HTTP requests the sync connectors actually sent (splits "
                                          "and retries included), vs. sync.bulk.flushes group commits",
                                          "count");
        m_indexerBulkBytes = m_metrics->getOrCreateCounter(
            invsync::metrics::INDEXER_BULK_BYTES, "NDJSON payload bytes those _bulk requests carried", "bytes");
        m_indexerConflictRetries =
            m_metrics->getOrCreateCounter(invsync::metrics::INDEXER_CONFLICT_RETRIES,
                                          "By-query version conflicts waited out and retried; a conflict that "
                                          "clears never reaches sync.bulk.flush.failures.documents",
                                          "count");
        m_indexerConflictExhausted =
            m_metrics->getOrCreateCounter(invsync::metrics::INDEXER_CONFLICT_EXHAUSTED,
                                          "By-query operations whose version-conflict allowance ran out, "
                                          "answered 503 + Retry-After: a competing writer of the same "
                                          "agent's documents was still running",
                                          "count");
        const auto failureCounter = [this](const char* cause, const char* description)
        {
            return m_metrics->getOrCreateCounter(
                std::string {invsync::metrics::BULK_FLUSH_FAILURES_PREFIX} + cause, description, "count");
        };
        m_flushFailuresDocuments = failureCounter(
            "documents", "Group-commit flushes failed because the indexer rejected documents or confirmed nothing");
        m_flushFailuresExhausted =
            failureCounter("exhausted", "Group-commit flushes failed by an exhausted retry budget (429, transport)");
        m_flushFailuresOther = failureCounter("other", "Group-commit flushes failed for any other reason");
        m_bulkSessionsFailed = m_metrics->getOrCreateCounter(
            invsync::metrics::BULK_SESSIONS_FAILED,
            "Sessions answered 500/503 after a failed group commit: all of its sessions when the failure "
            "cannot be attributed, only the ones that fail again on their own when it can",
            "count");
        m_bulkSessionsRetried = m_metrics->getOrCreateCounter(
            invsync::metrics::BULK_SESSIONS_RETRIED,
            "Sessions staged and flushed again on their own after the group commit that carried them failed",
            "count");
        m_durationBulk = m_metrics->getOrCreateHistogram(
            invsync::metrics::SESSION_DURATION_BULK, "Enqueue-to-response time of bulk sessions", "microseconds");
        m_durationImmediate = m_metrics->getOrCreateHistogram(invsync::metrics::SESSION_DURATION_IMMEDIATE,
                                                              "Enqueue-to-response time of immediate sessions",
                                                              "microseconds");

        m_shards.reserve(m_connectors.size());
        m_shardDepth.reserve(m_connectors.size());
        m_shardBytes.reserve(m_connectors.size());
        for (std::size_t i = 0; i < m_connectors.size(); ++i)
        {
            m_shards.push_back(std::make_unique<Shard>());
            m_shardDepth.push_back(m_metrics->getOrCreateGaugeInt(
                invsync::metrics::shardName(i, "depth"), "Items queued on this shard", "items"));
            m_shardBytes.push_back(m_metrics->getOrCreateGaugeInt(
                invsync::metrics::shardName(i, "bytes"), "Payload bytes queued on this shard", "bytes"));
        }

        // Threads last, once every shard exists: a workerLoop indexes into m_shards/m_connectors
        // from its first instruction.
        m_workers.reserve(m_connectors.size());
        for (std::size_t i = 0; i < m_connectors.size(); ++i)
        {
            m_workers.emplace_back(&SyncPipeline::workerLoop, this, i);
        }

        if (m_registry)
        {
            // A scan-lane release may be exactly what a parked shard waits for. The registry
            // outlives this pipeline (facade teardown order), and by the time it is destroyed no
            // lane is left to fire this.
            m_registry->addReleaseListener(
                [this]
                {
                    for (auto& shard : m_shards)
                    {
                        std::lock_guard<std::mutex> lock(shard->mutex);
                        shard->cv.notify_all();
                    }
                });
        }

        LOGFN_DEBUG1(logFn(), "Sync pipeline running with %zu worker(s).", m_connectors.size());
    }

    SyncPipeline::~SyncPipeline()
    {
        stop();
    }

    bool SyncPipeline::enqueue(Item item)
    {
        if (m_stopping.load(std::memory_order_acquire))
        {
            return false;
        }

        const auto bytes = item.request ? item.request->body.size() : 0;
        const auto queued = m_queuedBytes.fetch_add(bytes, std::memory_order_acq_rel) + bytes;
        if (m_config.maxQueueBytes != 0 && queued > m_config.maxQueueBytes)
        {
            m_queuedBytes.fetch_sub(bytes, std::memory_order_acq_rel);
            m_shedTotal->add(); // the endpoint answers 503 for this refusal
            return false;
        }

        const auto shardIndex = std::hash<std::string> {}(item.session.agentId) % m_shards.size();
        auto& shard = *m_shards[shardIndex];
        {
            std::lock_guard<std::mutex> lock(shard.mutex);
            if (m_stopping.load(std::memory_order_acquire))
            {
                m_queuedBytes.fetch_sub(bytes, std::memory_order_acq_rel);
                return false;
            }
            shard.queue.push_back(std::move(item));
            m_shardDepth[shardIndex]->add(1);
            m_shardBytes[shardIndex]->add(static_cast<int64_t>(bytes));
        }
        shard.cv.notify_one();
        return true;
    }

    void SyncPipeline::stop()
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
        for (auto& shard : m_shards)
        {
            // Taking the lock before notifying closes the race against a worker that checked
            // m_stopping and is about to wait: it cannot be BETWEEN the check and the wait while
            // we hold its shard mutex.
            std::lock_guard<std::mutex> lock(shard->mutex);
            shard->cv.notify_all();
        }

        for (auto& worker : m_workers)
        {
            if (worker.joinable())
            {
                worker.join();
            }
        }

        // With every worker joined the queues are frozen; whatever they left is answered 503 so no
        // peer is left waiting out its own timeout. The transport guarantees a late send() after
        // its own stop() is a harmless no-op.
        std::size_t abandoned {0};
        for (auto& shard : m_shards)
        {
            for (auto& item : shard->queue)
            {
                respond(item, 503, SHUTTING_DOWN_BODY);
                ++abandoned;
            }
            shard->queue.clear();
        }
        m_queuedBytes.store(0, std::memory_order_release);
        for (std::size_t i = 0; i < m_shards.size(); ++i)
        {
            m_shardDepth[i]->set(0);
            m_shardBytes[i]->set(0);
        }

        if (abandoned > 0)
        {
            LOGFN_INFO(logFn(),
                       "Sync pipeline stopped; %zu queued request(s) were answered 503 for the agents to retry.",
                       abandoned);
        }
    }

    void SyncPipeline::respond(Item& item,
                               int status,
                               const std::string& body,
                               const std::vector<std::pair<std::string, std::string>>& headers)
    {
        if (item.responder)
        {
            m_requestCounters.count(status);
            if (item.kind == Item::Kind::Session && item.enqueuedAt != std::chrono::steady_clock::time_point {})
            {
                const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                                         std::chrono::steady_clock::now() - item.enqueuedAt)
                                         .count();
                const auto& histogram =
                    (classify(item.session) == SessionKind::BulkData) ? m_durationBulk : m_durationImmediate;
                histogram->observe(static_cast<uint64_t>(elapsed));
            }
            auto response = wazuh::uds_http::HttpResponse::json(status, body);
            response.headers.insert(response.headers.end(), headers.begin(), headers.end());
            item.responder->send(std::move(response));
        }
        if (m_registry)
        {
            // Lane-checked: for a never-acquired item (the stop() drain) this is a no-op and can
            // never free the scan lane's hold on the same agent.
            m_registry->release(item.session.agentId, vd::AgentInFlightRegistry::Lane::Pipeline);
        }
    }

    bool SyncPipeline::popDispatchable(Shard& shard, Item& item)
    {
        // Caller holds shard.mutex.
        if (!m_registry)
        {
            if (shard.queue.empty())
            {
                return false;
            }
            item = std::move(shard.queue.front());
            shard.queue.pop_front();
            return true;
        }

        // First item whose agent the registry lets the pipeline take. Skipping a busy agent's
        // item keeps per-agent FIFO (its items stay queued, in order) without head-of-line
        // blocking the shard's OTHER agents while a scan runs. Reentrant: with group commit,
        // several staged sessions of one agent hold it at once, released one by one on respond.
        for (auto it = shard.queue.begin(); it != shard.queue.end(); ++it)
        {
            if (m_registry->tryAcquire(
                    it->session.agentId, vd::AgentInFlightRegistry::Lane::Pipeline, /*reentrant=*/true))
            {
                item = std::move(*it);
                shard.queue.erase(it);
                return true;
            }
        }
        return false;
    }

    void SyncPipeline::respondConnectorFailure(std::vector<Item>& items,
                                               indexer::IIndexerConnectorSync& connector,
                                               indexer::ConnectorError::Cause cause)
    {
        // 503 when the indexer is the problem (the agent retries next cycle, like Offline today);
        // 503 + Retry-After when a by-query lost its race against a competing writer of the same
        // agent's documents (the documents are consistent; the header keeps the re-send from
        // racing it again); 500 when it is neither (the agent also retries, but the log line is
        // operator-actionable).
        //
        // An indexer that answered a read with a 5xx IS the problem, and it said so itself: the
        // answer does not wait for the availability query below, which reflects the last health
        // check and can still say "available" while a node is restarting.
        if (cause == indexer::ConnectorError::Cause::IndexerUnavailable)
        {
            for (auto& item : items)
            {
                respond(item, 503, INDEXER_UNAVAILABLE_BODY);
            }
            return;
        }

        bool available {false};
        try
        {
            available = connector.isAvailable();
        }
        catch (...) // LCOV_EXCL_LINE -- isAvailable() does not throw in the real connector
        {
        }

        if (available && cause == indexer::ConnectorError::Cause::ConflictsExhausted)
        {
            m_indexerConflictExhausted->add();
            const std::vector<std::pair<std::string, std::string>> headers {
                {"Retry-After", std::to_string(m_config.conflictRetryAfterSeconds)}};
            for (auto& item : items)
            {
                respond(item, 503, INDEXER_CONTENTION_BODY, headers);
            }
            return;
        }

        const auto status = available ? 500 : 503;
        const auto& body = available ? INTERNAL_ERROR_BODY : INDEXER_UNAVAILABLE_BODY;
        for (auto& item : items)
        {
            respond(item, status, body);
        }
    }

    void SyncPipeline::flushAndRespond(std::vector<Item>& batch,
                                       std::size_t& batchBytes,
                                       indexer::IIndexerConnectorSync& connector)
    {
        if (batch.empty())
        {
            return;
        }

        try
        {
            // The whole durability contract in one call: flush() sends the staged operations on
            // THIS thread and only returns cleanly when the indexer took them (REQ-SYNC-4 without
            // registerNotify -- there is no callback machinery left to go stale).
            connector.flush();
            m_bulkFlushes->add();
            m_bulkBytesTotal->add(batchBytes);
            m_bulkSessionsTotal->add(batch.size());
            for (auto& item : batch)
            {
                respond(item, 200, R"({"status":"ok"})");
            }
        }
        catch (const std::exception& e)
        {
            LOGFN_WARN(
                logFn(), "A bulk flush of %zu session(s) failed: %s. The agents will retry.", batch.size(), e.what());
            const auto* typed = dynamic_cast<const indexer::ConnectorError*>(&e);
            const auto cause = typed ? typed->cause() : indexer::ConnectorError::Cause::Other;
            switch (cause)
            {
                case indexer::ConnectorError::Cause::DocumentRejected:
                case indexer::ConnectorError::Cause::ConflictsExhausted: m_flushFailuresDocuments->add(); break;
                case indexer::ConnectorError::Cause::RetryExhausted: m_flushFailuresExhausted->add(); break;
                case indexer::ConnectorError::Cause::IndexerUnavailable:
                case indexer::ConnectorError::Cause::Other: m_flushFailuresOther->add(); break;
            }
            if (isAttributable(batch.size(), cause, connector))
            {
                retryOneByOne(batch, connector);
            }
            else
            {
                m_bulkSessionsFailed->add(batch.size());
                respondConnectorFailure(batch, connector, cause);
            }
        }

        // Drained here, once per flush attempt, so auto-flushes fired during staging are also
        // picked up by the next group commit's drain.
        drainConnectorStats(connector);

        batch.clear();
        batchBytes = 0;
    }

    bool SyncPipeline::isAttributable(const std::size_t sessions,
                                      const indexer::ConnectorError::Cause cause,
                                      indexer::IIndexerConnectorSync& connector) const
    {
        // A batch of one already has its owner. An exhausted retry budget, a lost by-query race and
        // an unreachable indexer say nothing about any one session: every retry would fail the same
        // way and only add load to an indexer that is already in trouble.
        if (sessions < 2 || m_stopping.load(std::memory_order_acquire))
        {
            return false;
        }
        if (cause != indexer::ConnectorError::Cause::DocumentRejected && cause != indexer::ConnectorError::Cause::Other)
        {
            return false;
        }
        try
        {
            return connector.isAvailable();
        }
        catch (...) // LCOV_EXCL_LINE -- isAvailable() does not throw in the real connector
        {
            return false; // LCOV_EXCL_LINE
        }
    }

    void SyncPipeline::retryOneByOne(std::vector<Item>& items, indexer::IIndexerConnectorSync& connector)
    {
        // The failed flush dropped the connector's buffer, so nothing of these sessions is staged.
        // Staging a session again writes the same operations (idempotence is the contract every
        // re-POST already relies on), and flushing it alone gives it an answer that is its own: the
        // session whose document the indexer refuses fails, and the others are no longer failed
        // with it on this attempt and on every re-POST after it.
        //
        // Bounded: one extra flush per session of the failed batch, on this worker, which is the
        // one already serving these agents.
        //
        // A refusal the indexer does not tie to a document (cause Other) may belong to one session,
        // such as an operation over the indexer's payload limit, or to none, such as an indexer that
        // refuses every write. Two sessions in a row refused that way are read as the second: the
        // rest get the batch's answer without one more request each.
        constexpr std::size_t MAX_CONSECUTIVE_UNTIED_REFUSALS {2};
        std::size_t untiedRefusals {0};
        bool indexerGone {false};
        for (auto& item : items)
        {
            if (m_stopping.load(std::memory_order_acquire))
            {
                m_bulkSessionsFailed->add();
                respond(item, 503, SHUTTING_DOWN_BODY);
                continue;
            }
            if (indexerGone)
            {
                m_bulkSessionsFailed->add();
                respond(item, 503, INDEXER_UNAVAILABLE_BODY);
                continue;
            }
            if (untiedRefusals >= MAX_CONSECUTIVE_UNTIED_REFUSALS)
            {
                m_bulkSessionsFailed->add();
                std::vector<Item> just;
                just.push_back(std::move(item));
                respondConnectorFailure(just, connector, indexer::ConnectorError::Cause::Other);
                continue;
            }

            m_bulkSessionsRetried->add();
            try
            {
                const auto outcome = m_processor.stageBulk(item.session, connector, SessionProcessor::Staging::Again);
                if (outcome.staged)
                {
                    connector.flush();
                }
                respond(item, outcome.status, outcome.body);
                untiedRefusals = 0;
            }
            catch (const std::exception& e)
            {
                LOGFN_WARN(logFn(),
                           "A session from agent %s failed against the indexer on its own: %s. The agent will retry.",
                           item.session.agentId.c_str(),
                           e.what());
                const auto* typed = dynamic_cast<const indexer::ConnectorError*>(&e);
                const auto cause = typed ? typed->cause() : indexer::ConnectorError::Cause::Other;
                untiedRefusals = cause == indexer::ConnectorError::Cause::Other ? untiedRefusals + 1 : 0;

                // Whatever a failed staging left behind must not ride with the next session.
                try
                {
                    connector.flush();
                }
                catch (...)
                {
                    // The buffer was dropped by the connector's own cleanup.
                }

                m_bulkSessionsFailed->add();
                std::vector<Item> just;
                just.push_back(std::move(item));
                respondConnectorFailure(just, connector, cause);

                // The remaining sessions are not tried against an indexer that stopped answering.
                bool available {false};
                try
                {
                    available = connector.isAvailable();
                }
                catch (...) // LCOV_EXCL_LINE -- isAvailable() does not throw in the real connector
                {
                }
                indexerGone = !available || cause == indexer::ConnectorError::Cause::IndexerUnavailable ||
                              cause == indexer::ConnectorError::Cause::RetryExhausted;
            }
        }
    }

    void SyncPipeline::drainConnectorStats(indexer::IIndexerConnectorSync& connector)
    {
        const auto requestStats = connector.takeBulkRequestStats();
        m_indexerBulkRequests->add(requestStats.requests);
        m_indexerBulkBytes->add(requestStats.bytes);
        m_indexerConflictRetries->add(requestStats.conflictRetries);
    }

    void SyncPipeline::workerLoop(std::size_t index)
    {
        auto& shard = *m_shards[index];
        auto& connector = *m_connectors[index];

        std::vector<Item> batch;
        std::size_t batchBytes {0};

        while (true)
        {
            Item item;
            bool hasItem {false};
            {
                std::unique_lock<std::mutex> lock(shard.mutex);
                if (batch.empty())
                {
                    // Wait for stop, or for SOMETHING dispatchable: a non-empty queue whose every
                    // agent is scan-busy must keep sleeping (the registry's release listener wakes
                    // this cv), or the worker would spin.
                    shard.cv.wait(lock,
                                  [this, &shard]
                                  {
                                      if (m_stopping.load(std::memory_order_acquire))
                                      {
                                          return true;
                                      }
                                      if (!m_registry)
                                      {
                                          return !shard.queue.empty();
                                      }
                                      return std::any_of(shard.queue.begin(),
                                                         shard.queue.end(),
                                                         [this](const Item& queued)
                                                         {
                                                             return m_registry->couldAcquire(
                                                                 queued.session.agentId,
                                                                 vd::AgentInFlightRegistry::Lane::Pipeline,
                                                                 /*reentrant=*/true);
                                                         });
                                  });
                }
                hasItem = popDispatchable(shard, item);
            }

            if (!hasItem)
            {
                // Queue drained. Close the open batch -- THIS is the group commit's low-load path:
                // one session in, one flush out, same latency as flush-per-request.
                if (!batch.empty())
                {
                    if (m_stopping.load(std::memory_order_acquire))
                    {
                        // Shutdown must not wait on indexer I/O: the staged batch is abandoned and
                        // its sessions answered 503; the agents re-POST next cycle (RF-13).
                        for (auto& pending : batch)
                        {
                            respond(pending, 503, SHUTTING_DOWN_BODY);
                        }
                        batch.clear();
                        batchBytes = 0;
                    }
                    else
                    {
                        flushAndRespond(batch, batchBytes, connector);
                    }
                    continue; // re-check the queue before blocking
                }
                if (m_stopping.load(std::memory_order_acquire))
                {
                    break;
                }
                continue;
            }

            const auto itemBytes = item.request ? item.request->body.size() : 0;
            m_queuedBytes.fetch_sub(itemBytes, std::memory_order_acq_rel);
            m_shardDepth[index]->sub(1);
            m_shardBytes[index]->sub(static_cast<int64_t>(itemBytes));

            if (m_stopping.load(std::memory_order_acquire))
            {
                respond(item, 503, SHUTTING_DOWN_BODY);
                continue;
            }

            // Re-check at dispatch (the admission check may be minutes stale for a queued item):
            // refuse BEFORE staging, so nothing of this session sits in a buffer that cannot
            // flush. The open batch stays -- it was staged when the connector was available, and
            // its own flush will judge it.
            if (!connector.isAvailable())
            {
                respond(item, 503, INDEXER_UNAVAILABLE_BODY);
                continue;
            }

            if (item.kind == Item::Kind::DeleteAgent)
            {
                // The caller is waiting: the endpoint enqueued this item WITH its responder and
                // answered nothing, so respond() below carries the purge's outcome and releases the
                // agent from the registry.
                //
                // Same batch-cut rule as an Immediate session: the deletion executes its own I/O
                // now, and staged writes of an EARLIER session of this agent must reach the indexer
                // first or the delete-then-reinsert order would invert.
                flushAndRespond(batch, batchBytes, connector);

                try
                {
                    auto outcome = m_processor.executeDeleteAgent(item.session.agentId, connector);
                    respond(item, outcome.status, outcome.body);
                }
                catch (const std::exception& e)
                {
                    LOGFN_WARN(logFn(),
                               "Deleting the state documents of agent %s failed: %s. The caller may retry.",
                               item.session.agentId.c_str(),
                               e.what());
                    const auto* typed = dynamic_cast<const indexer::ConnectorError*>(&e);
                    std::vector<Item> just;
                    just.push_back(std::move(item));
                    respondConnectorFailure(
                        just, connector, typed ? typed->cause() : indexer::ConnectorError::Cause::Other);
                }
                continue;
            }

            if (classify(item.session) == SessionKind::Immediate)
            {
                // Batch cut: an immediate session executes its own I/O NOW, so the staged batch
                // must reach the indexer first or this session's effects (deletes, a checksum
                // read) would overtake bulk writes of an EARLIER session of the same agent.
                flushAndRespond(batch, batchBytes, connector);

                try
                {
                    auto outcome = m_processor.executeImmediate(item.session, connector);
                    respond(item, outcome.status, outcome.body);
                }
                catch (const std::exception& e)
                {
                    LOGFN_WARN(logFn(),
                               "A session from agent %s failed against the indexer: %s. The agent will retry.",
                               item.session.agentId.c_str(),
                               e.what());
                    const auto* typed = dynamic_cast<const indexer::ConnectorError*>(&e);
                    std::vector<Item> just {std::move(item)};
                    respondConnectorFailure(
                        just, connector, typed ? typed->cause() : indexer::ConnectorError::Cause::Other);
                }

                // flushAndRespond above returns without draining when the batch is empty, and the
                // session's own I/O happened after it either way.
                drainConnectorStats(connector);
                continue;
            }

            ProcessOutcome outcome;
            bool stagingFailed {false};
            auto stagingCause = indexer::ConnectorError::Cause::Other;
            try
            {
                outcome = m_processor.stageBulk(item.session, connector);
            }
            catch (const std::exception& e)
            {
                LOGFN_WARN(logFn(),
                           "Staging a session from agent %s failed: %s. The agent will retry.",
                           item.session.agentId.c_str(),
                           e.what());
                stagingFailed = true;
                if (const auto* typed = dynamic_cast<const indexer::ConnectorError*>(&e))
                {
                    stagingCause = typed->cause();
                }
            }

            if (stagingFailed)
            {
                // The connector's buffer state is unknown (an auto-flush inside bulkIndex may have
                // failed halfway through this session), so the open batch is poisoned with it.
                // Drain whatever is left in the buffer first: if that leftover flush indexes a
                // partial session, staging it again or its re-POST overwrites it -- idempotence is
                // what makes this recovery safe.
                std::vector<Item> failed;
                failed.reserve(batch.size() + 1);
                for (auto& pending : batch)
                {
                    failed.push_back(std::move(pending));
                }
                failed.push_back(std::move(item)); // last: it arrived after the batch it joined
                batch.clear();
                batchBytes = 0;
                try
                {
                    connector.flush();
                }
                catch (...)
                {
                    // The buffer was dropped by the connector's own cleanup.
                }

                if (isAttributable(failed.size(), stagingCause, connector))
                {
                    retryOneByOne(failed, connector);
                }
                else
                {
                    m_bulkSessionsFailed->add(failed.size());
                    respondConnectorFailure(failed, connector, stagingCause);
                }
                drainConnectorStats(connector);
                continue;
            }

            if (!outcome.staged)
            {
                respond(item, outcome.status, outcome.body); // 400 or a no-op 200
                continue;
            }

            batch.push_back(std::move(item));
            batchBytes += itemBytes;

            if (batchBytes >= m_config.bulkFlushBytes)
            {
                flushAndRespond(batch, batchBytes, connector);
            }
        }
    }

} // namespace invsync::sync
