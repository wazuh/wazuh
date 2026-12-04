/*
 * Wazuh inventory sync server module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "vd/vdScanLane.hpp"

#include "sync/caseStash.hpp"
#include "sync/fullSessionValidator.hpp"
#include "sync/syncPipeline.hpp"
#include "testIndexerConnectorFakes.hpp"
#include "testSessionBuilder.hpp"
#include "vd/agentInFlightRegistry.hpp"
#include "vd/serverScanCoordinator.hpp"

#include <wazuh_metrics/manager.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <chrono>
#include <future>
#include <json.hpp>
#include <memory>
#include <string>
#include <thread>
#include <variant>
#include <vector>

using invsync::sync::SyncPipeline;
using invsync::test::ConnectorEvents;
using invsync::test::FakeIndexerConnectorSync;
using invsync::test::FakeVdScanner;
using invsync::test::SessionSpec;
using invsync::test::ValueSpec;
using invsync::vd::AgentInFlightRegistry;
using invsync::vd::VdScanLane;
using invsync::vd::VdScanLaneConfig;
using wazuh::uds_http::HttpRequest;
using wazuh::uds_http::HttpResponse;
using wazuh::uds_http::IHttpResponder;

namespace
{
    constexpr auto CLUSTER {"test-cluster"};
    constexpr auto WAIT {std::chrono::seconds {10}};

    class FutureResponder final : public IHttpResponder
    {
    public:
        void send(HttpResponse response) override
        {
            if (!m_sent.exchange(true))
            {
                m_promise.set_value(std::move(response));
            }
        }

        HttpResponse get()
        {
            auto future = m_promise.get_future();
            if (future.wait_for(WAIT) != std::future_status::ready)
            {
                ADD_FAILURE() << "no response arrived within the deadline";
                return HttpResponse {0, "", {}};
            }
            return future.get();
        }

        bool answered() const
        {
            return m_sent.load();
        }

    private:
        std::promise<HttpResponse> m_promise;
        std::atomic<bool> m_sent {false};
    };

    SyncPipeline::Item makeItem(std::string body, std::shared_ptr<FutureResponder> responder, const char* agent = "001")
    {
        auto request = std::make_shared<HttpRequest>();
        request->body = std::move(body);

        auto result = invsync::sync::validateFullSession(request->body, agent, CLUSTER);
        auto* session = std::get_if<invsync::sync::ValidatedSession>(&result);
        if (session == nullptr)
        {
            throw std::runtime_error {"test session failed validation"};
        }
        return SyncPipeline::Item {request, std::move(responder), std::move(*session)};
    }

    std::string vdDeltaBody(const char* docId = "doc-1",
                            invsync::test::fb::Option option = invsync::test::fb::Option_VDFirst,
                            const char* agentId = "001",
                            std::uint64_t feedOffset = 0)
    {
        SessionSpec spec;
        spec.option = option;
        spec.agentId = agentId;
        spec.feedOffset = feedOffset;
        ValueSpec value;
        value.id = docId;
        return invsync::test::buildSyncDataSession(spec, {value});
    }

    /// The operations the sync connector and the scanner recorded, in order, by name only.
    std::vector<std::string> opNames(ConnectorEvents& events)
    {
        std::vector<std::string> names;
        for (const auto& op : events.syncOps())
        {
            names.push_back(std::get<0>(op));
        }
        return names;
    }

    bool waitFor(const std::function<bool()>& condition)
    {
        const auto deadline = std::chrono::steady_clock::now() + WAIT;
        while (std::chrono::steady_clock::now() < deadline)
        {
            if (condition())
            {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        return false;
    }

    struct LaneUnderTest
    {
        std::shared_ptr<ConnectorEvents> events {std::make_shared<ConnectorEvents>()};
        std::shared_ptr<AgentInFlightRegistry> registry {std::make_shared<AgentInFlightRegistry>()};
        std::shared_ptr<VdScanLane> lane;

        explicit LaneUnderTest(VdScanLaneConfig config = {},
                               std::shared_ptr<wazuh::metrics::IManager> metrics = nullptr)
        {
            lane = std::make_shared<VdScanLane>(config,
                                                std::make_shared<FakeVdScanner>(events),
                                                std::vector<std::shared_ptr<invsync::indexer::IIndexerConnectorSync>> {
                                                    std::make_shared<FakeIndexerConnectorSync>(events, "sync")},
                                                registry,
                                                CLUSTER,
                                                std::move(metrics));
        }

        ~LaneUnderTest()
        {
            // A test that failed an ASSERT may leave a worker parked at a closed gate; the lane's
            // stop() would then join forever. Opening the gates first makes teardown unconditional.
            events->openScanGate();
            events->openFlushGate();
        }
    };
} // namespace

/**
 * The contract in one test: the inventory is indexed and flushed FIRST, then the scan runs, and only
 * its success answers 200 -- the answer that tells the agent its session is done.
 */
TEST(VdScanLaneTest, TheInventoryIsIndexedBeforeTheScanAndTheScanBeforeThe200)
{
    LaneUnderTest fixture;
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(200, response.status);
    EXPECT_EQ(R"({"status":"ok"})", response.body);

    const auto ops = fixture.events->syncOps();
    ASSERT_EQ(2U, ops.size());
    EXPECT_EQ("bulkIndex", std::get<0>(ops[0])) << "the inventory is indexed whatever the scan does";
    EXPECT_EQ("scan", std::get<0>(ops[1]));
    EXPECT_EQ("001", std::get<1>(ops[1]));
    EXPECT_EQ(1, fixture.events->m_syncFlushes.load()) << "the 200 must mean flushed";
}

TEST(VdScanLaneTest, AFailedScanAnswers500WithTheInventoryIndexed)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "scan";
    }
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(500, response.status);
    EXPECT_NE(std::string::npos, response.body.find("vulnerability scan failed"));
    // The scan threw, so it recorded nothing: the inventory is what stays, and the 500 makes the agent
    // re-send the session for the scan.
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events));
    EXPECT_EQ(1, fixture.events->m_syncFlushes.load());
}

/// Same split the indexing failures already make: a scan that failed while the indexer is
/// unreachable is a transient outage the agent should back off from, so it answers 503 and not the
/// 500 the agent logs as a protocol error. The indexer was up when the inventory was written and
/// goes away during the scan, which is what makes the scan fail.
TEST(VdScanLaneTest, AFailedScanWithAnUnavailableIndexerAnswers503)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "scan";
        fixture.events->m_syncAvailableOnThrow = false;
    }
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_NE(std::string::npos, response.body.find("Service unavailable"));
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events));
    EXPECT_EQ(1, fixture.events->m_syncFlushes.load());
}

TEST(VdScanLaneTest, ALegitimateSkipStillIndexesAndAnswers200)
{
    LaneUnderTest fixture;
    fixture.events->m_vdScanSkip.store(true);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    EXPECT_EQ(200, responder->get().status);
    // The feed-update fleet scan reads packages FROM THE INDEXER, so a skipped session must still
    // deliver its inventory -- and, with no scan to wait for, be answered 200.
    EXPECT_EQ(std::vector<std::string>({"bulkIndex", "scan"}), opNames(*fixture.events));
}

TEST(VdScanLaneTest, AFullQueueRefusesAtAdmission)
{
    VdScanLaneConfig config;
    config.workers = 1;
    config.queueSlots = 1;
    LaneUnderTest fixture {config};
    fixture.events->closeScanGate();

    // First session occupies the worker (parked inside its scan); second fills the single slot;
    // the third must bounce.
    auto first = std::make_shared<FutureResponder>();
    ASSERT_EQ(
        VdScanLane::Admission::Accepted,
        fixture.lane->tryEnqueue(makeItem(vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001"), first)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    auto second = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(
                  makeItem(vdDeltaBody("doc-2", invsync::test::fb::Option_VDFirst, "002"), second, "002")));

    auto third = std::make_shared<FutureResponder>();
    EXPECT_EQ(VdScanLane::Admission::Full,
              fixture.lane->tryEnqueue(
                  makeItem(vdDeltaBody("doc-3", invsync::test::fb::Option_VDFirst, "003"), third, "003")));
    EXPECT_FALSE(third->answered()) << "the caller answers a refused admission, not the lane";

    fixture.events->openScanGate();
    EXPECT_EQ(200, first->get().status);
    EXPECT_EQ(200, second->get().status);
}

TEST(VdScanLaneTest, FeedTurningUnreadyBetweenAdmissionAndDispatchAnswers503WithRetryAfter)
{
    VdScanLaneConfig config;
    config.retryAfterSeconds = 99;
    LaneUnderTest fixture {config};
    fixture.events->closeScanGate(); // hold the worker so we can flip the feed under a QUEUED item

    auto first = std::make_shared<FutureResponder>();
    ASSERT_EQ(
        VdScanLane::Admission::Accepted,
        fixture.lane->tryEnqueue(makeItem(vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001"), first)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    auto queued = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(
                  makeItem(vdDeltaBody("doc-2", invsync::test::fb::Option_VDFirst, "002"), queued, "002")));

    fixture.events->m_vdFeedReady.store(false);
    fixture.events->openScanGate();

    EXPECT_EQ(200, first->get().status);
    const auto response = queued->get();
    EXPECT_EQ(503, response.status);
    bool hasRetryAfter {false};
    for (const auto& [name, value] : response.headers)
    {
        if (name == "Retry-After")
        {
            hasRetryAfter = true;
            EXPECT_EQ("99", value);
        }
    }
    EXPECT_TRUE(hasRetryAfter) << "the feed check at dispatch must carry the Retry-After";
    // Both inventories were indexed; only doc-1 was scanned.
    EXPECT_EQ(2, fixture.events->m_syncFlushes.load());
    EXPECT_EQ(std::vector<std::string>({"bulkIndex", "scan", "bulkIndex"}), opNames(*fixture.events));
}

// The dispatch-time feed gate is a lane outcome like any other: counted once in the shared
// sync.requests.total.503 cell, once in vd.retry_after.total, and -- because the item spent
// real queue time -- sampled into vd.lane.time. Regression guard: this is the one send that
// bypasses respond() (it carries the Retry-After header) and it used to silently skip the
// histogram. Also pins the single-source registration of vd.retry_after.total's metadata
// (makeVdRetryAfterCounter): a second registration's strings would be silently discarded.
TEST(VdScanLaneTest, FeedUnreadyAtDispatchCountsOnceAndSamplesLaneTime)
{
    auto metrics = std::make_shared<wazuh::metrics::Manager>();
    VdScanLaneConfig config;
    config.retryAfterSeconds = 42;
    LaneUnderTest fixture {config, metrics};
    fixture.events->closeScanGate(); // hold the worker so we can flip the feed under a QUEUED item

    auto first = std::make_shared<FutureResponder>();
    auto firstItem = makeItem(vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001"), first);
    firstItem.enqueuedAt = std::chrono::steady_clock::now(); // the endpoint stamps this in production
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(std::move(firstItem)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    auto queued = std::make_shared<FutureResponder>();
    auto queuedItem = makeItem(vdDeltaBody("doc-2", invsync::test::fb::Option_VDFirst, "002"), queued, "002");
    queuedItem.enqueuedAt = std::chrono::steady_clock::now();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(std::move(queuedItem)));

    fixture.events->m_vdFeedReady.store(false);
    fixture.events->openScanGate();

    EXPECT_EQ(200, first->get().status);
    EXPECT_EQ(503, queued->get().status);

    const auto valueOf = [&metrics](const char* name)
    {
        return static_cast<uint64_t>(metrics->get(name)->value());
    };
    EXPECT_EQ(1U, valueOf("sync.requests.total.503"));   // counted exactly once, at the send
    EXPECT_EQ(1U, valueOf("sync.requests.total.200"));   // the first session's own count
    EXPECT_EQ(0U, valueOf("sync.requests.total.other")); // the responder reset kept finish(0,"") out
    EXPECT_EQ(1U, valueOf("vd.retry_after.total"));

    const auto laneTime = std::dynamic_pointer_cast<wazuh::metrics::IHistogram>(metrics->get("vd.lane.time"));
    ASSERT_NE(nullptr, laneTime);
    EXPECT_EQ(2U, laneTime->snapshot().count) << "both outcomes sampled: the 200 AND the header-carrying 503";

    EXPECT_EQ("503 responses carrying a Retry-After header (the CVE feed was not ready)",
              metrics->getMetadata("vd.retry_after.total").description);
}

TEST(VdScanLaneTest, TheRegistrySerializesTwoSessionsOfTheSameAgent)
{
    VdScanLaneConfig config;
    config.workers = 2; // two workers, but the same agent must never scan twice concurrently
    config.queueSlots = 8;
    LaneUnderTest fixture {config};
    fixture.events->closeScanGate();

    auto first = std::make_shared<FutureResponder>();
    auto second = std::make_shared<FutureResponder>();
    ASSERT_EQ(
        VdScanLane::Admission::Accepted,
        fixture.lane->tryEnqueue(makeItem(vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001"), first)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));
    ASSERT_EQ(
        VdScanLane::Admission::Accepted,
        fixture.lane->tryEnqueue(makeItem(vdDeltaBody("doc-2", invsync::test::fb::Option_VDFirst, "001"), second)));

    // Give the second worker every chance to (wrongly) dispatch the same agent.
    std::this_thread::sleep_for(std::chrono::milliseconds {100});
    EXPECT_EQ(1, fixture.events->m_scanEntered.load())
        << "the second session of agent 001 must wait for the first scan (legacy dedup, done right)";

    fixture.events->openScanGate();
    EXPECT_EQ(200, first->get().status);
    EXPECT_EQ(200, second->get().status);
    EXPECT_EQ(2, fixture.events->m_scanEntered.load());
}

TEST(VdScanLaneTest, ThePipelineParksItemsOfAnAgentWhoseScanIsInFlight)
{
    LaneUnderTest fixture;
    fixture.events->closeScanGate();

    // Same registry on both lanes: this is the cross-lane exclusion of D22.
    invsync::sync::SyncPipelineConfig pipelineConfig;
    auto pipeline = std::make_shared<invsync::sync::SyncPipeline>(
        pipelineConfig,
        std::vector<std::shared_ptr<invsync::indexer::IIndexerConnectorSync>> {
            std::make_shared<FakeIndexerConnectorSync>(fixture.events, "sync")},
        CLUSTER,
        fixture.registry);

    // Park agent 001 inside its scan…
    auto scanResponder = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(
                  makeItem(vdDeltaBody("doc-vd", invsync::test::fb::Option_VDFirst, "001"), scanResponder)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    // …then feed the pipeline one item of the SAME agent and one of another.
    auto blocked = std::make_shared<FutureResponder>();
    SessionSpec sameAgent;
    ValueSpec blockedValue;
    blockedValue.id = "doc-after-scan";
    ASSERT_TRUE(pipeline->enqueue(makeItem(invsync::test::buildSyncDataSession(sameAgent, {blockedValue}), blocked)));

    auto other = std::make_shared<FutureResponder>();
    SessionSpec otherAgent;
    otherAgent.agentId = "002";
    ValueSpec otherValue;
    otherValue.id = "doc-other";
    ASSERT_TRUE(
        pipeline->enqueue(makeItem(invsync::test::buildSyncDataSession(otherAgent, {otherValue}), other, "002")));

    // The OTHER agent flows while agent 001 is fenced; 001's item stays parked.
    EXPECT_EQ(200, other->get().status);
    std::this_thread::sleep_for(std::chrono::milliseconds {50});
    EXPECT_FALSE(blocked->answered()) << "an agent mid-scan must not have pipeline items applied";

    // Scan finishes -> the release wakes the shard -> the parked item flows.
    fixture.events->openScanGate();
    EXPECT_EQ(200, scanResponder->get().status);
    EXPECT_EQ(200, blocked->get().status);

    // Ordering on the shared timeline: the parked delta's bulkIndex must come AFTER the scan.
    const auto ops = fixture.events->syncOps();
    std::size_t scanAt {ops.size()};
    std::size_t blockedAt {ops.size()};
    for (std::size_t i = 0; i < ops.size(); ++i)
    {
        if (std::get<0>(ops[i]) == "scan")
        {
            scanAt = i;
        }
        if (std::get<1>(ops[i]) == "test-cluster_001_doc-after-scan")
        {
            blockedAt = i;
        }
    }
    ASSERT_LT(scanAt, ops.size());
    ASSERT_LT(blockedAt, ops.size());
    EXPECT_LT(scanAt, blockedAt);

    pipeline->stop();
}

namespace
{
    /// A pipeline sharing the lane fixture's registry and events, with @p hold as its abandoned-write window.
    std::shared_ptr<invsync::sync::SyncPipeline> pipelineOn(LaneUnderTest& fixture, std::chrono::milliseconds hold)
    {
        invsync::sync::SyncPipelineConfig config;
        config.abandonedWriteHold = hold;
        return std::make_shared<invsync::sync::SyncPipeline>(
            config,
            std::vector<std::shared_ptr<invsync::indexer::IIndexerConnectorSync>> {
                std::make_shared<FakeIndexerConnectorSync>(fixture.events, "sync")},
            CLUSTER,
            fixture.registry);
    }

    std::string pipelineBody(const char* agentId, const char* docId)
    {
        SessionSpec spec;
        spec.agentId = agentId;
        ValueSpec value;
        value.id = docId;
        return invsync::test::buildSyncDataSession(spec, {value});
    }
} // namespace

/**
 * The mirror of the lane's own wait: a pipeline batch fails with its `_bulk` still on the wire (the connector
 * holdsAbandonedWrite()). The pipeline answers at once and keeps the agent held in the registry -- without
 * blocking its shard -- so a VD session of that agent parks on the lane instead of writing its documents under
 * the late `_bulk` through another connector. Once the write resolves the hold is dropped and the lane runs.
 */
TEST(VdScanLaneTest, APipelineAbandonedWriteParksTheLaneUntilItResolves)
{
    LaneUnderTest fixture;
    auto pipeline = pipelineOn(fixture, std::chrono::seconds {30});
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::Unavailable;
    }
    fixture.events->m_holdsAbandonedWrite.store(true);

    auto failed = std::make_shared<FutureResponder>();
    ASSERT_TRUE(pipeline->enqueue(makeItem(pipelineBody("001", "doc-p"), failed)));
    EXPECT_EQ(503, failed->get().status) << "the agent is answered without waiting for the late write";
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn.clear();
    }

    auto vd = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(vdDeltaBody("doc-vd", invsync::test::fb::Option_VDFirst, "001"), vd)));

    // The shard is not blocked: another agent, and the held agent's own next session, still flow.
    auto other = std::make_shared<FutureResponder>();
    ASSERT_TRUE(pipeline->enqueue(makeItem(pipelineBody("002", "doc-o"), other, "002")));
    EXPECT_EQ(200, other->get().status);
    auto again = std::make_shared<FutureResponder>();
    ASSERT_TRUE(pipeline->enqueue(makeItem(pipelineBody("001", "doc-p2"), again)));
    EXPECT_EQ(200, again->get().status);

    std::this_thread::sleep_for(std::chrono::milliseconds {300});
    EXPECT_EQ(0, fixture.events->m_scanEntered.load()) << "the lane wrote under the pipeline's abandoned write";
    EXPECT_FALSE(vd->answered());

    fixture.events->m_holdsAbandonedWrite.store(false); // The late `_bulk` resolved.
    EXPECT_EQ(200, vd->get().status);
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
    pipeline->stop();
}

/// The hold is bounded (request timeout + 5 s in production): past it the agent is released anyway.
TEST(VdScanLaneTest, APipelineAbandonedWriteHoldEndsAtItsBound)
{
    LaneUnderTest fixture;
    auto pipeline = pipelineOn(fixture, std::chrono::milliseconds {400});
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::Unavailable;
    }
    fixture.events->m_holdsAbandonedWrite.store(true); // Never resolves.

    auto failed = std::make_shared<FutureResponder>();
    ASSERT_TRUE(pipeline->enqueue(makeItem(pipelineBody("001", "doc-p"), failed)));
    EXPECT_EQ(503, failed->get().status);
    const auto answeredAt = std::chrono::steady_clock::now();
    EXPECT_FALSE(fixture.registry->isFree("001"));

    ASSERT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
    const auto heldFor =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - answeredAt).count();
    EXPECT_GE(heldFor, 300);
    EXPECT_LT(heldFor, 2000);
    pipeline->stop();
    EXPECT_TRUE(fixture.registry->isFree("001"));
}

/// Stopping never keeps an agent held.
TEST(VdScanLaneTest, StoppingThePipelineDropsAbandonedWriteHolds)
{
    LaneUnderTest fixture;
    auto pipeline = pipelineOn(fixture, std::chrono::seconds {30});
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::Unavailable;
    }
    fixture.events->m_holdsAbandonedWrite.store(true);

    auto failed = std::make_shared<FutureResponder>();
    ASSERT_TRUE(pipeline->enqueue(makeItem(pipelineBody("001", "doc-p"), failed)));
    EXPECT_EQ(503, failed->get().status);
    EXPECT_FALSE(fixture.registry->isFree("001"));

    const auto started = std::chrono::steady_clock::now();
    pipeline->stop();
    EXPECT_LT(std::chrono::steady_clock::now() - started, std::chrono::seconds {2});
    EXPECT_TRUE(fixture.registry->isFree("001"));
}

TEST(VdScanLaneTest, AnAgentMidScanCannotBeQuiescedInstantlyButPauseSucceedsOnceItFinishes)
{
    LaneUnderTest fixture;
    fixture.events->closeScanGate();

    invsync::vd::ServerScanCoordinator coordinator {fixture.registry, std::chrono::seconds {0}};

    auto vdFirst = std::make_shared<FutureResponder>();
    ASSERT_EQ(
        VdScanLane::Admission::Accepted,
        fixture.lane->tryEnqueue(makeItem(vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001"), vdFirst)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    EXPECT_FALSE(coordinator.pauseAgent("001", "test", nullptr)) << "an agent mid-scan cannot be quiesced instantly";

    fixture.events->openScanGate();
    EXPECT_EQ(200, vdFirst->get().status);

    EXPECT_TRUE(coordinator.pauseAgent("001", "test", nullptr));
    EXPECT_FALSE(fixture.registry->isFree("001")) << "a paused agent must not dispatch";
    coordinator.resumeAgent("001");
    EXPECT_TRUE(fixture.registry->isFree("001"));
}

/**
 * The INDEXING failed, so the session ends there: nothing is scanned, and the answer follows the
 * failure's CAUSE alone, never a second look at isAvailable(). A failure the connector does not
 * classify is OUR problem (500); a transient one is an outage the agent should back off from (503).
 *
 * Either way the lane drops whatever it had staged before answering (discard(), not flush()): the
 * re-POST re-stages the whole session, so leftover partial staging would be indexed twice.
 */
TEST(VdScanLaneTest, IndexingFailingAnswers500WithoutScanningWhileTheIndexerLooksHealthy)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "bulkIndex";
    }
    fixture.events->m_syncAvailable.store(true);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(500, response.status);
    EXPECT_NE(std::string::npos, response.body.find("Internal error"));

    const auto names = opNames(*fixture.events);
    EXPECT_EQ(names.end(), std::find(names.begin(), names.end(), "scan")) << "an indexing failure scans nothing";
    EXPECT_EQ(0, fixture.events->m_syncFlushes.load()) << "a failed staging is dropped, never sent";
    EXPECT_EQ(1, fixture.events->m_discards.load()) << "partial staging is discarded before answering";

    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }))
        << "a failed session must still release the agent, or it is fenced forever";
}

TEST(VdScanLaneTest, IndexingFailingWithAnUnavailableCauseAnswers503)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "bulkIndex";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::Unavailable;
    }
    fixture.events->m_syncAvailable.store(true); // The cause alone decides, whatever the connector says.
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_NE(std::string::npos, response.body.find("Service unavailable"));
    EXPECT_EQ(1, fixture.events->m_discards.load());
}

/// The flush of a good session can fail too (the real adapter reports it from flush()): the same table.
TEST(VdScanLaneTest, AFailedFlushAfterAGoodScanFollowsItsCause)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::RetryExhausted;
    }
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    EXPECT_EQ(503, responder->get().status) << "the retry budget ran out: the agent comes back";
}

/**
 * A failed flush can leave a chunk whose `_bulk` is already on the wire: cancel() cannot stop it, and the
 * pipeline's connectors cannot see it from their barriers. The lane answers at once but keeps the agent
 * until that write settles, so the agent's next delete-by-query (a Cleans on the pipeline) cannot be
 * overtaken by it. The fake's settle gate stands for the chunk still held by the indexer.
 */
TEST(VdScanLaneTest, AFailedFlushHoldsTheAgentUntilTheAbandonedWriteSettles)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::Unavailable;
    }
    fixture.events->closeSettleGate();
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    EXPECT_EQ(503, responder->get().status) << "the agent is answered without waiting for the late write";
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_settleEntered.load() == 1; }))
        << "the lane never waited for the abandoned write";
    EXPECT_EQ(1, fixture.events->m_discards.load()) << "discard() comes first: it is what cancels the chunk";
    std::this_thread::sleep_for(std::chrono::milliseconds {100});
    EXPECT_FALSE(fixture.registry->isFree("001")) << "released with its write still on the wire";
    EXPECT_FALSE(fixture.registry->couldAcquire("001", AgentInFlightRegistry::Lane::Pipeline, /*reentrant=*/true));

    fixture.events->openSettleGate();
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); })) << "never released once settled";
}

/// Giving up (closing, or past the request timeout) still releases the agent: the wait is bounded, never a fence.
TEST(VdScanLaneTest, AnUnsettledAbandonedWriteStillReleasesTheAgent)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::Unavailable;
    }
    fixture.events->m_settleResult.store(invsync::indexer::AbandonedWrite::TimedOut);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    EXPECT_EQ(503, responder->get().status);
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
    EXPECT_EQ(1, fixture.events->m_settleEntered.load());
}

/// The dispatch gate still refuses BEFORE the scan when the connector reports no usable node: a scan
/// whose inventory could never land would waste minutes to answer a 503 already known.
TEST(VdScanLaneTest, AnUnavailableConnectorAtDispatchAnswers503BeforeScanning)
{
    LaneUnderTest fixture;
    fixture.events->m_syncAvailable.store(false);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_NE(std::string::npos, response.body.find("Service unavailable"));
    EXPECT_TRUE(fixture.events->syncOps().empty()) << "nothing was scanned or staged";
}

/// The failure answer goes out through respondConnectorFailure(), not finish(): it must still count
/// one request by its status and take one lane-time sample, not a second "other" one.
TEST(VdScanLaneTest, AnIndexingFailureIsCountedOnceAndSampledOnce)
{
    auto metrics = std::make_shared<wazuh::metrics::Manager>();
    LaneUnderTest fixture {VdScanLaneConfig {}, metrics};
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "bulkIndex";
    }
    fixture.events->m_syncAvailable.store(true);
    auto responder = std::make_shared<FutureResponder>();
    auto item = makeItem(vdDeltaBody(), responder);
    item.enqueuedAt = std::chrono::steady_clock::now();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(std::move(item)));
    EXPECT_EQ(500, responder->get().status);
    ASSERT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));

    const auto valueOf = [&metrics](const char* name)
    {
        return static_cast<uint64_t>(metrics->get(name)->value());
    };
    EXPECT_EQ(1U, valueOf("sync.requests.total.500"));
    EXPECT_EQ(0U, valueOf("sync.requests.total.other"));
    const auto laneTime = std::dynamic_pointer_cast<wazuh::metrics::IHistogram>(metrics->get("vd.lane.time"));
    ASSERT_NE(nullptr, laneTime);
    EXPECT_EQ(1U, laneTime->snapshot().count);
}

/// A flush that fails after the staging succeeded ends the session the same way: no scan.
TEST(VdScanLaneTest, AFlushFailureAnswers500WithoutScanning)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
    }
    fixture.events->m_syncAvailable.store(true);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    EXPECT_EQ(500, responder->get().status);
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events));
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
}

/**
 * Documents the indexer REJECTED (a mapping error) are not a connector failure: the same documents come
 * back on every re-send, so stopping at them would leave the agent without a scan for as long as they do
 * not change. The scan still runs, and the session is answered as failed after it.
 */
TEST(VdScanLaneTest, RejectedDocumentsStillScanAndAnswer500AfterTheScan)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::DocumentRejected;
    }
    fixture.events->m_syncAvailable.store(true);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(500, response.status);
    EXPECT_NE(std::string::npos, response.body.find("Internal error"));
    const auto names = opNames(*fixture.events);
    EXPECT_NE(names.end(), std::find(names.begin(), names.end(), "scan"))
        << "rejected documents must not stop the scan";
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
}

TEST(VdScanLaneTest, RejectedDocumentsWhileTheFeedIsNotReadyGetTheFeedAnswer)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::DocumentRejected;
    }
    fixture.events->m_vdFeedReady.store(false);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_NE(std::string::npos, response.body.find("vulnerability feed not ready"));
    const auto names = opNames(*fixture.events);
    EXPECT_EQ(names.end(), std::find(names.begin(), names.end(), "scan"));
}

/// The offset check applies to a session with rejected documents as to any other: no scan, and the 409.
TEST(VdScanLaneTest, RejectedDocumentsWithAStaleFeedOffsetGetTheVersionMismatch)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::DocumentRejected;
    }
    fixture.events->m_syncAvailable.store(true);
    fixture.events->m_vdCurrentOffset.store(100);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(
                  vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001", /*feedOffset=*/50), responder)));

    const auto response = responder->get();
    EXPECT_EQ(409, response.status);
    EXPECT_NE(std::string::npos, response.body.find("version_mismatch"));
    const auto names = opNames(*fixture.events);
    EXPECT_EQ(names.end(), std::find(names.begin(), names.end(), "scan"));
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
}

/// The failure answer after the scan goes out through respondConnectorFailure() too: one request by
/// its status and one lane-time sample, with the scan counted as run.
TEST(VdScanLaneTest, RejectedDocumentsAreCountedOnceAndSampledOnceAfterTheScan)
{
    auto metrics = std::make_shared<wazuh::metrics::Manager>();
    LaneUnderTest fixture {VdScanLaneConfig {}, metrics};
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::DocumentRejected;
    }
    fixture.events->m_syncAvailable.store(true);
    auto responder = std::make_shared<FutureResponder>();
    auto item = makeItem(vdDeltaBody(), responder);
    item.enqueuedAt = std::chrono::steady_clock::now();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(std::move(item)));
    EXPECT_EQ(500, responder->get().status);
    ASSERT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));

    const auto valueOf = [&metrics](const char* name)
    {
        return static_cast<uint64_t>(metrics->get(name)->value());
    };
    EXPECT_EQ(1U, valueOf("sync.requests.total.500"));
    EXPECT_EQ(0U, valueOf("sync.requests.total.200"));
    EXPECT_EQ(0U, valueOf("sync.requests.total.other"));
    EXPECT_EQ(1U, valueOf("vd.scans.ok"));
    const auto laneTime = std::dynamic_pointer_cast<wazuh::metrics::IHistogram>(metrics->get("vd.lane.time"));
    ASSERT_NE(nullptr, laneTime);
    EXPECT_EQ(1U, laneTime->snapshot().count);
}

/// Any other connector failure still ends the session before the scan, whatever its cause.
TEST(VdScanLaneTest, AConnectorFailureOtherThanRejectedDocumentsScansNothing)
{
    LaneUnderTest fixture;
    {
        std::lock_guard<std::mutex> lock(fixture.events->m_mutex);
        fixture.events->m_syncThrowOn = "flush";
        fixture.events->m_syncThrowCause = invsync::indexer::ConnectorError::Cause::RetryExhausted;
    }
    fixture.events->m_syncAvailable.store(true);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status) << "an exhausted retry budget is a transient cause";
    const auto names = opNames(*fixture.events);
    EXPECT_EQ(names.end(), std::find(names.begin(), names.end(), "scan"));
}

// The feed is read twice: before staging, to choose what happens to unchanged documents, and after the
// flush, to choose the answer. A feed that changes state while the inventory is being flushed must be
// answered by its state AFTER the flush, whatever the staging chose.

namespace
{
    std::string versionedVdBody()
    {
        SessionSpec spec;
        spec.option = invsync::test::fb::Option_VDFirst;
        spec.agentId = "001";
        ValueSpec value;
        value.id = "doc-1";
        value.version = 5;
        return invsync::test::buildSyncDataSession(spec, {value});
    }

    std::string retryAfterOf(const HttpResponse& response)
    {
        for (const auto& [name, value] : response.headers)
        {
            if (name == "Retry-After")
            {
                return value;
            }
        }
        return {};
    }
} // namespace

TEST(VdScanLaneTest, AFeedTurningUnreadyWhileTheInventoryIsFlushedAnswers503)
{
    VdScanLaneConfig config;
    config.retryAfterSeconds = 77;
    LaneUnderTest fixture {config};
    fixture.events->closeFlushGate();
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(versionedVdBody(), responder)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_flushEntered.load() == 1; }));

    fixture.events->m_vdFeedReady.store(false);
    fixture.events->openFlushGate();

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_EQ("77", retryAfterOf(response));
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events)) << "no scan once the feed is gone";
    EXPECT_EQ(std::vector<invsync::indexer::UnchangedDocument> {invsync::indexer::UnchangedDocument::Write},
              fixture.events->unchangedModes())
        << "staged while the feed was still ready";
}

TEST(VdScanLaneTest, AFeedTurningReadyWhileTheInventoryIsFlushedScansAndAnswers200)
{
    LaneUnderTest fixture;
    fixture.events->m_vdFeedReady.store(false);
    fixture.events->closeFlushGate();
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(versionedVdBody(), responder)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_flushEntered.load() == 1; }));

    fixture.events->m_vdFeedReady.store(true);
    fixture.events->openFlushGate();

    const auto response = responder->get();
    EXPECT_EQ(200, response.status);
    EXPECT_EQ(std::vector<std::string>({"bulkIndex", "scan"}), opNames(*fixture.events));
    EXPECT_EQ(std::vector<invsync::indexer::UnchangedDocument> {invsync::indexer::UnchangedDocument::Skip},
              fixture.events->unchangedModes())
        << "staged while the feed was not ready";
}

TEST(VdScanLaneTest, StopAnswers503ToQueuedSessions)
{
    LaneUnderTest fixture;
    fixture.events->closeScanGate();

    auto inFlight = std::make_shared<FutureResponder>();
    ASSERT_EQ(
        VdScanLane::Admission::Accepted,
        fixture.lane->tryEnqueue(makeItem(vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001"), inFlight)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    auto queued = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(
                  makeItem(vdDeltaBody("doc-2", invsync::test::fb::Option_VDFirst, "002"), queued, "002")));

    std::thread opener {[&fixture]
                        {
                            std::this_thread::sleep_for(std::chrono::milliseconds {50});
                            fixture.events->openScanGate();
                        }};
    fixture.lane->stop();
    opener.join();

    EXPECT_EQ(200, inFlight->get().status) << "the in-flight scan completes (no cancellation point)";
    EXPECT_EQ(503, queued->get().status);

    auto late = std::make_shared<FutureResponder>();
    EXPECT_EQ(VdScanLane::Admission::Stopping,
              fixture.lane->tryEnqueue(
                  makeItem(vdDeltaBody("doc-3", invsync::test::fb::Option_VDFirst, "003"), late, "003")));
}

/// A stop that arrives while the inventory is being flushed is seen after the flush: the session gets
/// the shutdown 503 and is not scanned, since a scan cannot be cancelled and stop() waits for it.
TEST(VdScanLaneTest, StopDuringTheInventoryFlushAnswers503WithoutScanning)
{
    LaneUnderTest fixture;
    fixture.events->closeFlushGate();

    auto inFlight = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), inFlight)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_flushEntered.load() == 1; }));

    std::thread stopper {[&fixture] { fixture.lane->stop(); }};
    // The lane refuses new work once the stop flag is set: only then is the flush released.
    ASSERT_TRUE(waitFor(
        [&]
        {
            return fixture.lane->tryEnqueue(makeItem(vdDeltaBody("doc-2", invsync::test::fb::Option_VDFirst, "002"),
                                                     std::make_shared<FutureResponder>(),
                                                     "002")) == VdScanLane::Admission::Stopping;
        }));
    fixture.events->openFlushGate();
    stopper.join();

    const auto response = inFlight->get();
    EXPECT_EQ(503, response.status);
    EXPECT_NE(std::string::npos, response.body.find("Service unavailable"));
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events)) << "the inventory is stored, no scan";
}

/**
 * The offset gate (mirrors /scan/vd's REST version check, see vdScanLane.cpp's comment right
 * above the check): a VDFirst/VDSync session built against a feed offset this node doesn't
 * currently have must be rejected with 409 before ever reaching the scanner, so the agent retries
 * once offsets align instead of scanning against a node whose feed doesn't match what the agent
 * synced its session against.
 */
TEST(VdScanLaneTest, VdSessionWithMatchingFeedOffsetProceedsToScan)
{
    LaneUnderTest fixture;
    fixture.events->m_vdCurrentOffset.store(100);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(
                  vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001", /*feedOffset=*/100), responder)));

    EXPECT_EQ(200, responder->get().status);
    EXPECT_EQ(std::vector<std::string>({"bulkIndex", "scan"}), opNames(*fixture.events))
        << "a matching offset must let the session reach the scanner";
}

TEST(VdScanLaneTest, VdSessionWithMismatchedFeedOffsetIsIndexedAndRejectedWith409BeforeScanning)
{
    LaneUnderTest fixture;
    fixture.events->m_vdCurrentOffset.store(100);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(
                  vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001", /*feedOffset=*/50), responder)));

    const auto response = responder->get();
    EXPECT_EQ(409, response.status);
    const auto body = nlohmann::json::parse(response.body);
    EXPECT_EQ("version_mismatch", body.at("error").get<std::string>());
    EXPECT_EQ(100u, body.at("current_version").get<std::uint64_t>());

    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events))
        << "a stale-offset VD session is indexed but never reaches the scanner";
    EXPECT_EQ(1, fixture.events->m_syncFlushes.load());

    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }))
        << "a rejected session must still release the agent, or it is fenced forever";
}

// A node that runs no scanner at all (vulnerability detection disabled, or failed to start) has
// no version to disagree about, so the gate must not fire even for a session built against an
// offset the agent kept from before. The session reaches the scanner, which legitimately skips
// it, and is answered 200 instead of being rejected forever. A feed that is merely still loading
// never gets here: the feed check before the gate answers those 503 + Retry-After.
TEST(VdScanLaneTest, VdSessionWithAnyFeedOffsetIsAcceptedWhenTheNodeRunsNoScanner)
{
    LaneUnderTest fixture;
    fixture.events->m_vdScannerRunning.store(false);
    fixture.events->m_vdCurrentOffset.store(0);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(
                  vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001", /*feedOffset=*/849527), responder)));

    EXPECT_EQ(200, responder->get().status);
    EXPECT_EQ(std::vector<std::string>({"bulkIndex", "scan"}), opNames(*fixture.events))
        << "with no scanner here the session must reach the scanner, not a 409";
}

// The exemption above is about the scanner being absent, NOT about the offset reading 0: a
// running scanner reports 0 too while the content manager's offset store is not answering yet
// (a window on every restart with a feed already on disk). Answering 200 there would tell the
// agent its packages were scanned on a node whose vulnerability detection is enabled, so the
// mismatch must still be rejected after the inventory is indexed.
TEST(VdScanLaneTest, VdSessionIsStillRejectedWhenARunningScannerReportsOffsetZero)
{
    LaneUnderTest fixture;
    fixture.events->m_vdScannerRunning.store(true);
    fixture.events->m_vdCurrentOffset.store(0);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(
                  vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001", /*feedOffset=*/849527), responder)));

    EXPECT_EQ(409, responder->get().status);
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events))
        << "a rejected session must never reach the scanner";
}

TEST(VdScanLaneTest, NonVdSessionIgnoresFeedOffsetMismatch)
{
    LaneUnderTest fixture;
    fixture.events->m_vdCurrentOffset.store(100);
    auto responder = std::make_shared<FutureResponder>();

    // option=Sync -> isVD is false (fullSessionValidator.cpp), so feedOffset (here, deliberately
    // way off from currentFeedOffset) must be irrelevant: this is a plain syscollector delta, not
    // a VD session, and must proceed exactly as any other non-VD item would.
    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(
                  vdDeltaBody("doc-1", invsync::test::fb::Option_Sync, "001", /*feedOffset=*/999999), responder)));

    EXPECT_EQ(200, responder->get().status);
    EXPECT_EQ(std::vector<std::string>({"bulkIndex", "scan"}), opNames(*fixture.events));
}

/// The feed is not ready from the start: the inventory is indexed and flushed, the scan never runs,
/// and the answer is the 503 the agent recognizes, byte for byte, with the Retry-After.
TEST(VdScanLaneTest, AFeedNotReadySessionIsIndexedAndAnswers503WithoutScanning)
{
    VdScanLaneConfig config;
    config.retryAfterSeconds = 30;
    LaneUnderTest fixture {config};
    fixture.events->m_vdFeedReady.store(false);
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_EQ(R"({"error":"vulnerability feed not ready","code":503})", response.body);
    bool hasRetryAfter {false};
    for (const auto& [name, value] : response.headers)
    {
        if (name == "Retry-After")
        {
            hasRetryAfter = true;
            EXPECT_EQ("30", value);
        }
    }
    EXPECT_TRUE(hasRetryAfter);
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events));
    EXPECT_EQ(1, fixture.events->m_syncFlushes.load());
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
}

/// A session whose every document is skipped stages nothing, which the staging answers as a 200
/// no-op. That answer must not leave before the feed and the scan are checked: it would tell the
/// agent its first-scan session is done while nothing was scanned.
TEST(VdScanLaneTest, ASessionThatStagesNothingStillWaitsForTheFeed)
{
    LaneUnderTest fixture;
    fixture.events->m_vdFeedReady.store(false);
    SessionSpec spec;
    spec.option = invsync::test::fb::Option_VDFirst;
    ValueSpec outside;
    outside.index = "not-a-state-index";
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(invsync::test::buildSyncDataSession(spec, {outside}), responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_NE(std::string::npos, response.body.find("vulnerability feed not ready"));
    EXPECT_TRUE(opNames(*fixture.events).empty()) << "nothing to index and nothing scanned";
}

/// An operation outside the enum is a protocol error: the staging refuses the whole session with
/// 400 before writing anything, and there is nothing to scan for.
TEST(VdScanLaneTest, AnInvalidOperationAnswers400WithoutScanning)
{
    LaneUnderTest fixture;
    SessionSpec spec;
    spec.option = invsync::test::fb::Option_VDFirst;
    ValueSpec forged;
    forged.rawOperation = 7;
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(makeItem(invsync::test::buildSyncDataSession(spec, {forged}), responder)));

    EXPECT_EQ(400, responder->get().status);
    EXPECT_TRUE(opNames(*fixture.events).empty());
    EXPECT_EQ(0, fixture.events->m_syncFlushes.load());
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
}

// --- On-demand scan requests (Kind::VdScanRequest) --------------------------------------------
//
// The other thing this lane carries: a rescan of ONE agent, with no session and no inventory. It
// shares everything up to the scan -- shutdown, indexer health, the feed gate, the per-agent
// registry -- and nothing after it, because there is no inventory to index.

namespace
{
    /// What the Task Manager's dispatcher enqueues: an agent id, a responder, and nothing else.
    SyncPipeline::Item makeScanRequest(std::shared_ptr<FutureResponder> responder, const char* agentId = "001")
    {
        SyncPipeline::Item item;
        item.request = std::make_shared<HttpRequest>();
        item.responder = std::move(responder);
        item.kind = SyncPipeline::Item::Kind::VdScanRequest;
        item.session.agentId = agentId;
        return item;
    }
} // namespace

TEST(VdScanLaneTest, AnOnDemandScanAnswers200AndIndexesNothing)
{
    LaneUnderTest fixture;
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(responder)));

    const auto response = responder->get();
    EXPECT_EQ(200, response.status);
    EXPECT_EQ(R"({"status":"ok"})", response.body);

    // Exactly one op, and it is the scan. A `bulkIndex` here would mean the branch fell through
    // into the session path, whose stageBulk() would be reading a null FlatBuffer.
    const auto ops = fixture.events->syncOps();
    ASSERT_EQ(1U, ops.size());
    EXPECT_EQ("scanAgent", std::get<0>(ops[0]));
    EXPECT_EQ("001", std::get<1>(ops[0]));
}

/// Each outcome maps to the status its caller needs, and the mapping is the whole contract: the
/// dispatcher retries a 5xx, gives up on a 4xx, and records a 200 as done.
TEST(VdScanLaneTest, EachScanOutcomeMapsToTheStatusTheDispatcherNeeds)
{
    const std::vector<std::pair<invsync::vd::AgentScanOutcome, int>> expected {
        {invsync::vd::AgentScanOutcome::Ok, 200},
        // 503, not 200. No scan ran, and 200 would be recorded as `completed`, i.e. as a scan that
        // was performed. Retrying is bounded: vd_scan carries the default attempt budget, so this
        // dead-letters rather than looping forever, and a scanner that comes back still does the
        // work in the meantime.
        {invsync::vd::AgentScanOutcome::Skipped, 503},
        {invsync::vd::AgentScanOutcome::NotReady, 503},
        // The one non-retryable failure: the agent has no record to scan.
        {invsync::vd::AgentScanOutcome::NotFound, 404},
        {invsync::vd::AgentScanOutcome::Failed, 500},
    };

    for (const auto& [outcome, status] : expected)
    {
        LaneUnderTest fixture;
        fixture.events->m_vdAgentScanOutcome.store(outcome);

        auto responder = std::make_shared<FutureResponder>();
        ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(responder)));

        EXPECT_EQ(status, responder->get().status) << "outcome " << static_cast<int>(outcome);
    }
}

/// The on-demand route makes the same distinction, so the Task Manager dispatcher backs off instead
/// of burning its attempt budget against an indexer that is simply down.
TEST(VdScanLaneTest, AFailedOnDemandScanWithAnUnavailableIndexerAnswers503)
{
    LaneUnderTest fixture;
    fixture.events->m_vdAgentScanOutcome.store(invsync::vd::AgentScanOutcome::Failed);
    fixture.events->m_syncAvailable.store(false);

    auto responder = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_NE(std::string::npos, response.body.find("Service unavailable"));
}

/**
 * THE interlock (§7.2). A client-side timeout does not cancel server-side work: the dispatcher
 * gives up at its own deadline and re-posts while the first scan is still running. Without this,
 * the second request either parks until the transport's backstop fires or starts a concurrent scan
 * of the same agent.
 */
TEST(VdScanLaneTest, ASecondScanOfAnAgentAlreadyScanningIsRefusedAtAdmission)
{
    LaneUnderTest fixture;
    fixture.events->closeScanGate();

    auto first = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(first)));

    // Not a race: the worker is demonstrably parked inside the scan, so it holds the agent in the
    // registry. m_scanEntered is bumped at the gate, before the op is recorded, which is exactly
    // what makes this observable while the gate is still shut.
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    auto second = std::make_shared<FutureResponder>();
    EXPECT_EQ(VdScanLane::Admission::AgentBusy, fixture.lane->tryEnqueue(makeScanRequest(second)));
    EXPECT_FALSE(second->answered()) << "the refusal is the endpoint's to answer, not the lane's";

    fixture.events->openScanGate();
    EXPECT_EQ(200, first->get().status);

    // Only ONE scan ever ran. A second would have been the concurrent scan the interlock exists to
    // prevent, and it would have been invisible to the pipeline's own per-agent ordering.
    EXPECT_EQ(1U, fixture.events->syncOps().size());
}

/// A SESSION of a busy agent still parks, exactly as before. The two callers want opposite things,
/// and the interlock above must not have changed the one that was already right.
TEST(VdScanLaneTest, ASessionOfABusyAgentIsStillQueuedRatherThanRefused)
{
    VdScanLaneConfig config;
    config.queueSlots = 4;
    LaneUnderTest fixture {config};
    fixture.events->closeScanGate();

    auto scan = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(scan, "001")));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    // Agent "1" and agent id "001" are the SAME agent: validateFullSession() pads, and so does the
    // endpoint that builds a scan request. That shared canonical form is what makes the per-agent
    // exclusion work across the two lanes at all.
    auto session = std::make_shared<FutureResponder>();
    EXPECT_EQ(VdScanLane::Admission::Accepted,
              fixture.lane->tryEnqueue(
                  makeItem(vdDeltaBody("doc-1", invsync::test::fb::Option_VDFirst, "001"), session, "001")));

    fixture.events->openScanGate();
    EXPECT_EQ(200, scan->get().status);
    EXPECT_EQ(200, session->get().status) << "the parked session runs once the agent is released";
}

/// The feed gate covers an on-demand scan too: it is the same feed, and an on-demand scan against one
/// that is still loading would find nothing to compare the packages with.
TEST(VdScanLaneTest, AnOnDemandScanWaitsForTheFeedLikeASession)
{
    LaneUnderTest fixture;
    fixture.events->m_vdFeedReady.store(false);

    auto responder = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(responder)));

    const auto response = responder->get();
    EXPECT_EQ(503, response.status);
    EXPECT_TRUE(fixture.events->syncOps().empty()) << "nothing may reach the scanner while the feed is loading";
}

/**
 * The on-demand rescan fences its own agent from inside the scan (the vulnerability scanner's
 * per-agent fence), on the lane worker that holds that agent. The fence's drain must not wait for
 * that hold: it used to, so every on-demand scan waited the full default quiesce bound (30 s) for
 * itself. With the PRODUCTION bound, the fence must now be granted at once.
 */
TEST(VdScanLaneTest, AnOnDemandScanFencesItsOwnAgentWithoutWaitingForItsOwnLaneHold)
{
    LaneUnderTest fixture;
    auto coordinator = std::make_shared<invsync::vd::ServerScanCoordinator>(fixture.registry);

    std::atomic<bool> fenced {false};
    std::atomic<long long> fenceMs {-1};
    fixture.events->m_scanAgentHook = [&](const std::string& agentId)
    {
        const auto start = std::chrono::steady_clock::now();
        fenced.store(coordinator->pauseAgent(agentId, "on-demand scan", nullptr));
        fenceMs.store(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count());
        coordinator->resumeAgent(agentId);
    };

    auto responder = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(responder)));

    EXPECT_EQ(200, responder->get().status);
    EXPECT_TRUE(fenced.load()) << "the agent is quiesced: the only hold is the scan's own";
    EXPECT_GE(fenceMs.load(), 0);
    EXPECT_LT(fenceMs.load(), 1000) << "the fence waited for the caller's own lane hold";
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
}

/// The other half: a session of the agent applied by ANOTHER thread is real in-flight work, and the
/// fence still waits for it (refused here at a zero bound, granted once it is released).
TEST(VdScanLaneTest, TheFenceStillWaitsForAnotherThreadsScanOfTheAgent)
{
    LaneUnderTest fixture;
    fixture.events->closeScanGate();
    invsync::vd::ServerScanCoordinator coordinator {fixture.registry, std::chrono::seconds {0}};

    auto scan = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(scan)));
    ASSERT_TRUE(waitFor([&] { return fixture.events->m_scanEntered.load() == 1; }));

    EXPECT_FALSE(coordinator.pauseAgent("001", "test", nullptr)) << "the lane worker's hold is not this thread's";

    fixture.events->openScanGate();
    EXPECT_EQ(200, scan->get().status);
    EXPECT_TRUE(waitFor([&] { return fixture.registry->isFree("001"); }));
    EXPECT_TRUE(coordinator.pauseAgent("001", "test", nullptr));
    coordinator.resumeAgent("001");
}

// --- A stopping scanner -----------------------------------------------------------
//
// VulnerabilityScannerFacade::stop() lowers isInitialized() first; from then on the adapter's scan() throws "VD
// stopping" and its scanAgent() answers NotReady. The lane has to turn the first into a failed session (500, nothing
// indexed: a skip would index an inventory that was never scanned) and the second into a retryable 503, without
// taking its worker thread down.

namespace
{
    /// The adapter's behaviour once its scanner is stopping.
    class StoppedVdScanner final : public invsync::vd::IVdScanner
    {
    public:
        bool feedReady() const override
        {
            return true;
        }

        bool scannerRunning() const override
        {
            return true;
        }

        std::uint64_t currentFeedOffset() const override
        {
            return 0;
        }

        invsync::vd::ScanVerdict scan(const invsync::sync::ValidatedSession&) override
        {
            scans.fetch_add(1);
            throw std::runtime_error("VD stopping");
        }

        invsync::vd::AgentScanOutcome scanAgent(const std::string&) override
        {
            agentScans.fetch_add(1);
            return invsync::vd::AgentScanOutcome::NotReady;
        }

        std::atomic<int> scans {0};
        std::atomic<int> agentScans {0};
    };

    struct StoppedLaneUnderTest
    {
        std::shared_ptr<ConnectorEvents> events {std::make_shared<ConnectorEvents>()};
        std::shared_ptr<AgentInFlightRegistry> registry {std::make_shared<AgentInFlightRegistry>()};
        std::shared_ptr<StoppedVdScanner> scanner {std::make_shared<StoppedVdScanner>()};
        std::shared_ptr<VdScanLane> lane {
            std::make_shared<VdScanLane>(VdScanLaneConfig {},
                                         scanner,
                                         std::vector<std::shared_ptr<invsync::indexer::IIndexerConnectorSync>> {
                                             std::make_shared<FakeIndexerConnectorSync>(events, "sync")},
                                         registry,
                                         CLUSTER,
                                         nullptr)};
    };
} // namespace

TEST(VdScanLaneTest, StoppedScannerFailsSession)
{
    StoppedLaneUnderTest fixture;
    auto responder = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), responder)));

    const auto response = responder->get();
    EXPECT_EQ(500, response.status);
    EXPECT_NE(std::string::npos, response.body.find("vulnerability scan failed"));
    EXPECT_EQ(1, fixture.scanner->scans.load());
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events))
        << "the inventory is indexed before the scan; a scan cut by stop() only fails the answer";
    EXPECT_EQ(1, fixture.events->m_syncFlushes.load());
}

TEST(VdScanLaneTest, StoppedScannerOnDemandIs503)
{
    StoppedLaneUnderTest fixture;
    auto first = std::make_shared<FutureResponder>();

    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(first)));
    EXPECT_EQ(503, first->get().status);

    // The worker thread is still alive: the next request (another agent, then a session) is answered too.
    auto second = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeScanRequest(second, "002")));
    EXPECT_EQ(503, second->get().status);

    auto session = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted, fixture.lane->tryEnqueue(makeItem(vdDeltaBody(), session)));
    EXPECT_EQ(500, session->get().status);

    EXPECT_EQ(2, fixture.scanner->agentScans.load());
    EXPECT_EQ(std::vector<std::string>({"bulkIndex"}), opNames(*fixture.events))
        << "only the session indexes: an on-demand scan has no inventory";
}

TEST(VdScanLaneTest, DeleteItemDropsStashEntry)
{
    constexpr auto INDEX {"wazuh-states-inventory-packages"};
    constexpr auto ELEMENT_ID {"test-cluster_001_doc-1"};
    auto stash = std::make_shared<invsync::sync::CaseStash>();
    {
        auto walk = stash->beginCapture("001", INDEX);
        ASSERT_EQ(invsync::sync::CaseStash::AddResult::Kept, walk.add(ELEMENT_ID, R"({"status":"closed"})"));
        stash->publish(std::move(walk));
    }
    ASSERT_TRUE(stash->find("001", INDEX, ELEMENT_ID).has_value());

    auto events = std::make_shared<ConnectorEvents>();
    auto lane = std::make_shared<VdScanLane>(VdScanLaneConfig {},
                                             std::make_shared<FakeVdScanner>(events),
                                             std::vector<std::shared_ptr<invsync::indexer::IIndexerConnectorSync>> {
                                                 std::make_shared<FakeIndexerConnectorSync>(events, "sync")},
                                             std::make_shared<AgentInFlightRegistry>(),
                                             CLUSTER,
                                             nullptr,
                                             stash);

    SessionSpec spec;
    spec.option = invsync::test::fb::Option_VDFirst;
    ValueSpec deletion;
    deletion.operation = invsync::test::fb::Operation_Delete;
    deletion.id = "doc-1";
    auto responder = std::make_shared<FutureResponder>();
    ASSERT_EQ(VdScanLane::Admission::Accepted,
              lane->tryEnqueue(makeItem(invsync::test::buildSyncDataSession(spec, {deletion}), responder)));

    EXPECT_EQ(200, responder->get().status);
    const auto ops = events->syncOps();
    ASSERT_EQ(2U, ops.size());
    // The lane indexes the session before it scans.
    EXPECT_EQ("bulkDelete", std::get<0>(ops[0]));
    EXPECT_EQ("scan", std::get<0>(ops[1]));
    EXPECT_FALSE(stash->find("001", INDEX, ELEMENT_ID).has_value());
    EXPECT_EQ(0U, stash->stats().entries);
    lane->stop();
}
