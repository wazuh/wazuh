/*
 * Wazuh inventory sync server module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "common/metricNames.hpp"
#include "inventorySyncServerTestHooks.hpp"
#include "inventory_sync_server.h"
#include "sync/caseStash.hpp"

#include "testIndexerConnectorFakes.hpp"
#include "testLogRecorder.hpp"
#include "testRealIndexer.hpp"
#include "testSessionBuilder.hpp"
#include "udsTestClient.hpp"

#include "hashHelper.h"
#include "wazuhCommon.hpp"

#include <gtest/gtest.h>
#include <json.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <unistd.h>
#include <vector>

/*
 * The minimal end-to-end QA of POST /stateful over the module's OWN socket (design doc 12, F2
 * acceptance): every contract code -- 200 (ok and no-op), 400, 403, 404, 409, 413 and the VD
 * 503 + Retry-After -- produced by real HTTP against the real facade wiring, with only the indexer
 * faked.
 */

using invsync::test::LogRecorder;
using invsync::test::SessionSpec;
using invsync::test::testLogCallback;
using invsync::test::ValueSpec;

namespace
{
    std::string uniqueSocketPath(const char* tag)
    {
        static std::atomic<int> counter {0};
        return "/tmp/isse2e_" + std::string {tag} + "_" + std::to_string(::getpid()) + "_" +
               std::to_string(counter.fetch_add(1)) + ".sock";
    }

    inventory_sync_server_config_t makeConfig(const std::string& socketPath)
    {
        inventory_sync_server_config_t config {};
        std::snprintf(config.cluster_name, sizeof(config.cluster_name), "%s", "test-cluster");
        std::snprintf(config.socket_path, sizeof(config.socket_path), "%s", socketPath.c_str());
        config.io_threads = 1;
        config.drain_timeout = 1;
        config.sync_workers = 1;
        config.vd_feed_retry_after_seconds = 77;
        return config;
    }

    /// POST with the authenticated-agent header remoted would set. peerRequest() has no headers
    /// parameter, so the head is assembled here, matching the peer's wire shape.
    std::string statefulRequest(const std::string& body, const std::string& agentId = "001")
    {
        std::string request = "POST /stateful HTTP/1.1\r\nHost: localhost\r\n";
        if (!agentId.empty())
        {
            request += "X-Wazuh-Agent-Id: " + agentId + "\r\n";
        }
        request += "Content-Type: application/octet-stream\r\nContent-Length: " + std::to_string(body.size()) +
                   "\r\nConnection: close\r\n\r\n" + body;
        return request;
    }

    std::string expectedSha1Hex(const std::string& concatenated)
    {
        Utils::HashData hash(Utils::HashType::Sha1);
        hash.update(concatenated.c_str(), concatenated.length());
        const auto digest {hash.hash()};
        return wazuh::hex_encode(digest.data(), digest.size());
    }
} // namespace

class StatefulEndpointE2ETest : public ::testing::Test
{
protected:
    void SetUp() override
    {
        LogRecorder::clear();
        m_events = invsync::test::installAlwaysAvailableFakeIndexers();
        m_path = uniqueSocketPath("stateful");
        const auto config = makeConfig(m_path);
        ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
        ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));
    }

    void TearDown() override
    {
        inventory_sync_server_stop();
        invsync::test::resetIndexerConnectorFactoriesToProduction();
    }

    std::shared_ptr<invsync::test::ConnectorEvents> m_events;
    std::string m_path;
};

TEST_F(StatefulEndpointE2ETest, AValidDeltaIsAppliedFlushedAndAnswered200)
{
    const auto body = invsync::test::buildSyncDataSession(SessionSpec {}, {invsync::test::ValueSpec {}});
    const auto response = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(body));

    EXPECT_EQ(200, response.status) << response.body;
    EXPECT_EQ(R"({"status":"ok"})", response.body);

    const auto ops = m_events->syncOps();
    ASSERT_EQ(1U, ops.size());
    EXPECT_EQ("bulkIndex", std::get<0>(ops[0]));
    EXPECT_EQ("test-cluster_001_doc-1", std::get<1>(ops[0]));
    EXPECT_EQ(1, m_events->m_syncFlushes.load()) << "the 200 must mean flushed, not just staged";
}

TEST_F(StatefulEndpointE2ETest, AnAllSkippedSessionAnswersNoOp)
{
    ValueSpec outside;
    outside.index = "alerts";
    const auto body = invsync::test::buildSyncDataSession(SessionSpec {}, {outside});
    const auto response = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(body));

    EXPECT_EQ(200, response.status);
    EXPECT_EQ(R"({"status":"ok","noop":true})", response.body);
    EXPECT_TRUE(m_events->syncOps().empty());
}

// The agent chooses the index name: it must not reach the log raw, or a newline in it forges a line
// of another daemon, and one line per skipped document lets the agent write to the log at will.
TEST_F(StatefulEndpointE2ETest, SkippedIndexNamesAreEscapedAndLoggedOncePerSession)
{
    ValueSpec forged;
    forged.index = "evil\n2026/01/01 00:00:00 authd: ERROR: forged \x1b[31m";
    std::vector<ValueSpec> values(5, forged);
    for (std::size_t i = 0; i < values.size(); ++i)
    {
        values[i].id = "doc-" + std::to_string(i);
    }

    const auto body = invsync::test::buildSyncDataSession(SessionSpec {}, values);
    const auto response = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(body));

    EXPECT_EQ(200, response.status) << response.body;
    EXPECT_TRUE(m_events->syncOps().empty());
    EXPECT_TRUE(LogRecorder::sawMessageContaining(
        "Skipping bulk entry for agent 001: index 'evil\\x0a2026/01/01 00:00:00 authd: ERROR: forged "
        "\\x1b[31m' does not belong to the wazuh-states-* family."));
    EXPECT_FALSE(LogRecorder::sawMessageContaining("evil\n2026"));
    EXPECT_TRUE(LogRecorder::sawMessageContaining(
        "Skipped 4 more bulk entries of agent 001 in this session, for the reasons logged above."));
}

TEST_F(StatefulEndpointE2ETest, ADocumentWithADottedIdentityIsSkippedAndTheRestIsIndexed)
{
    // Over the real endpoint: agent 001 sends one honest document and one carrying a dotted
    // "wazuh.agent.id" that the indexer would store as a second agent id. Only the honest one may
    // reach the indexer, the request still succeeds, and the skip is logged with the agent's id.
    ValueSpec honest;
    honest.id = "doc-honest";
    ValueSpec forged;
    forged.id = "doc-forged";
    forged.data = R"({"package":{"name":"vim"},"wazuh.agent.id":"002"})";

    const auto body = invsync::test::buildSyncDataSession(SessionSpec {}, {honest, forged});
    const auto response = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(body));

    EXPECT_EQ(200, response.status) << response.body;
    EXPECT_EQ(R"({"status":"ok"})", response.body);

    const auto ops = m_events->syncOps();
    ASSERT_EQ(1U, ops.size());
    EXPECT_EQ("test-cluster_001_doc-honest", std::get<1>(ops[0]));
    EXPECT_TRUE(LogRecorder::sawMessageContaining(
        "Skipping bulk entry for agent 001: DataValue body has a dotted member name that would expand into the "
        "wazuh.* fields."));
}

TEST_F(StatefulEndpointE2ETest, CleansReachTheIndexerAsDeleteByQuery)
{
    const auto body = invsync::test::buildCleansSession(SessionSpec {}, {"wazuh-states-fim-files"});
    const auto response = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(body));

    EXPECT_EQ(200, response.status) << response.body;
    const auto ops = m_events->syncOps();
    ASSERT_EQ(1U, ops.size());
    EXPECT_EQ("deleteByQuery", std::get<0>(ops[0]));
    EXPECT_EQ("wazuh-states-fim-files", std::get<2>(ops[0]));
}

/// A VD-flagged clean takes the pipeline, like any clean: its one capture reaches a pipeline worker's connector,
/// never the scan lane's.
TEST_F(StatefulEndpointE2ETest, VdFlaggedCleanCapturesOnThePipeline)
{
    SessionSpec spec;
    spec.option = invsync::test::fb::Option_VDSync;
    const auto body = invsync::test::buildCleansSession(spec, {"wazuh-states-inventory-packages"});
    const auto response = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(body));

    EXPECT_EQ(200, response.status) << response.body;
    const auto captures = m_events->captures();
    ASSERT_EQ(1U, captures.size());
    EXPECT_EQ("wazuh-states-inventory-packages", captures[0].index);
    EXPECT_EQ(0U, captures[0].tag.rfind('w', 0)) << captures[0].tag;
    EXPECT_NE(0U, captures[0].tag.rfind("vd", 0)) << captures[0].tag;
    const auto ops = m_events->syncOps();
    ASSERT_EQ(1U, ops.size());
    EXPECT_EQ("deleteByQuery", std::get<0>(ops[0]));
}

TEST_F(StatefulEndpointE2ETest, ChecksumVerificationAnswers200OnMatchAnd409OnMismatch)
{
    nlohmann::json hit;
    hit["_source"]["checksum"]["hash"]["sha1"] = "abc123";
    hit["sort"] = nlohmann::json::array({"abc123"});
    nlohmann::json page;
    page["hits"]["hits"] = nlohmann::json::array({hit});
    {
        std::lock_guard<std::mutex> lock(m_events->m_mutex);
        m_events->m_searchResponse = page;
    }

    SessionSpec spec;
    spec.mode = invsync::test::fb::Mode_ModuleCheck;

    const auto match =
        wazuh::uds_http::test::sendRaw(m_path,
                                       statefulRequest(invsync::test::buildChecksumSession(
                                           spec, "wazuh-states-inventory-packages", expectedSha1Hex("abc123"))));
    EXPECT_EQ(200, match.status) << match.body;

    const auto mismatch = wazuh::uds_http::test::sendRaw(
        m_path,
        statefulRequest(invsync::test::buildChecksumSession(spec, "wazuh-states-inventory-packages", "deadbeef")));
    EXPECT_EQ(409, mismatch.status);
    EXPECT_EQ(R"({"status":"checksum_mismatch"})", mismatch.body);
}

TEST_F(StatefulEndpointE2ETest, AMetadataSessionRunsItsUpdateByQuery)
{
    SessionSpec spec;
    spec.mode = invsync::test::fb::Mode_MetadataDelta;
    const auto response =
        wazuh::uds_http::test::sendRaw(m_path, statefulRequest(invsync::test::buildBareSession(spec)));

    EXPECT_EQ(200, response.status) << response.body;
    const auto ops = m_events->syncOps();
    ASSERT_EQ(1U, ops.size());
    EXPECT_EQ("executeUpdateByQuery", std::get<0>(ops[0]));
}

TEST_F(StatefulEndpointE2ETest, GarbageIs400AndAForeignIdentityIs403)
{
    EXPECT_EQ(400, wazuh::uds_http::test::sendRaw(m_path, statefulRequest("junk")).status);

    const auto body = invsync::test::buildSyncDataSession(SessionSpec {}, {invsync::test::ValueSpec {}});
    const auto spoofed = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(body, "042"));
    EXPECT_EQ(403, spoofed.status);
    EXPECT_NE(std::string::npos, spoofed.body.find("identity mismatch"));
    EXPECT_TRUE(m_events->syncOps().empty()) << "rejections must never reach the indexer";
}

TEST_F(StatefulEndpointE2ETest, AVDSessionWithTheScannerDisabledIndexesAndAnswers200)
{
    // The PRODUCTION scanner adapter against an uninitialized vulnerability scanner (this test
    // process never starts it): the D22 legitimate-skip row -- the scan is skipped, the inventory
    // still lands, the agent gets its 200.
    SessionSpec spec;
    spec.option = invsync::test::fb::Option_VDSync;
    const auto body = invsync::test::buildSyncDataSession(spec, {invsync::test::ValueSpec {}});
    const auto response = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(body));

    EXPECT_EQ(200, response.status) << response.body;
    const auto ops = m_events->syncOps();
    ASSERT_EQ(1U, ops.size());
    EXPECT_EQ("bulkIndex", std::get<0>(ops[0]));
    EXPECT_EQ(1, m_events->m_syncFlushes.load());
}

TEST_F(StatefulEndpointE2ETest, VdConfiguredEnabledFromConfigReachesTheScannerFactory)
{
    // Pins the chain a silent regression could otherwise revert while every other test stays
    // green: inventory_sync_server_config_t::vd_configured_enabled -> the facade's Phase-A
    // snapshot -> scannerFactory(vdConfiguredEnabled) -> VdScannerAdapter::m_configuredEnabled.
    inventory_sync_server_stop();
    LogRecorder::clear();

    invsync::test::installFakeVdScanner(m_events);

    const auto path = uniqueSocketPath("vdconfigured");
    auto config = makeConfig(path);
    config.vd_configured_enabled = true;
    ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));

    EXPECT_TRUE(m_events->m_vdConfiguredEnabled.load());
}

TEST_F(StatefulEndpointE2ETest, AVDSessionWhileTheFeedDownloadsIsIndexedAndAnsweredWithRetryAfter)
{
    // Same wiring, FAKE scanner reporting "feed not ready": the inventory is indexed, the scan is not
    // run, and the configured Retry-After reaches the wire.
    inventory_sync_server_stop();
    LogRecorder::clear();

    invsync::test::installFakeVdScanner(m_events);
    m_events->m_vdFeedReady.store(false);

    const auto path = uniqueSocketPath("vdfeed");
    const auto config = makeConfig(path);
    ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));

    SessionSpec spec;
    spec.option = invsync::test::fb::Option_VDSync;
    const auto body = invsync::test::buildSyncDataSession(spec, {invsync::test::ValueSpec {}});
    const auto response = wazuh::uds_http::test::sendRaw(path, statefulRequest(body));

    EXPECT_EQ(503, response.status);
    ASSERT_TRUE(response.hasHeader("Retry-After")) << response.raw;
    EXPECT_EQ("77", response.header("Retry-After")) << "the configured value must reach the wire";
    const auto ops = m_events->syncOps();
    ASSERT_EQ(1U, ops.size()) << "indexed, not scanned";
    EXPECT_EQ("bulkIndex", std::get<0>(ops[0]));
}

/**
 * The offset gate over the REAL wire (design doc's /scan/vd version check, mirrored here for
 * VDFirst/VDSync sessions -- see vdScanLane.cpp's comment right above the check). This is what
 * vdScanLane_test.cpp already covers by calling VdScanLane::tryEnqueue() directly in C++; this
 * pair instead sends a real flatbuffer-encoded session over the real UDS socket through the real
 * facade/routing/decode stack, so a wire-format or routing regression would show up here even if
 * the direct-call unit tests still passed.
 */
TEST_F(StatefulEndpointE2ETest, AVDSessionWithMatchingFeedOffsetIsScannedAndAnswers200OverRealHttp)
{
    inventory_sync_server_stop();
    LogRecorder::clear();

    invsync::test::installFakeVdScanner(m_events);
    m_events->m_vdCurrentOffset.store(500);

    const auto path = uniqueSocketPath("vdoffsetmatch");
    const auto config = makeConfig(path);
    ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));

    SessionSpec spec;
    spec.option = invsync::test::fb::Option_VDFirst;
    spec.feedOffset = 500;
    const auto body = invsync::test::buildSyncDataSession(spec, {invsync::test::ValueSpec {}});
    const auto response = wazuh::uds_http::test::sendRaw(path, statefulRequest(body));

    EXPECT_EQ(200, response.status) << response.body;
    const auto ops = m_events->syncOps();
    ASSERT_EQ(2U, ops.size()) << "a matching offset must let the session reach the scanner and the indexer";
    EXPECT_EQ("bulkIndex", std::get<0>(ops[0]));
    EXPECT_EQ("scan", std::get<0>(ops[1]));
}

TEST_F(StatefulEndpointE2ETest, AVDSessionWithMismatchedFeedOffsetIsRejectedWith409OverRealHttp)
{
    inventory_sync_server_stop();
    LogRecorder::clear();

    invsync::test::installFakeVdScanner(m_events);
    m_events->m_vdCurrentOffset.store(500);

    const auto path = uniqueSocketPath("vdoffsetmismatch");
    const auto config = makeConfig(path);
    ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));

    SessionSpec spec;
    spec.option = invsync::test::fb::Option_VDFirst;
    spec.feedOffset = 100; // stale relative to m_vdCurrentOffset=500
    const auto body = invsync::test::buildSyncDataSession(spec, {invsync::test::ValueSpec {}});
    const auto response = wazuh::uds_http::test::sendRaw(path, statefulRequest(body));

    EXPECT_EQ(409, response.status) << response.body;
    const auto json = nlohmann::json::parse(response.body);
    EXPECT_EQ("version_mismatch", json.at("error").get<std::string>());
    EXPECT_EQ(500u, json.at("current_version").get<uint64_t>());
    const auto ops = m_events->syncOps();
    ASSERT_EQ(1U, ops.size()) << "a stale-offset VD session is indexed but never reaches the scanner";
    EXPECT_EQ("bulkIndex", std::get<0>(ops[0]));
}

/// Deletion over the REAL transport, with the bytes the Task Manager's dispatcher puts on the wire:
/// POST, the agent id in the body, and no headers of its own.
static std::string deleteRequestFor(const std::string& body)
{
    return "POST /_internal/agents/delete HTTP/1.1\r\nHost: localhost\r\n"
           "Content-Type: application/json\r\nContent-Length: " +
           std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
}

/*
 * A deletion has TWO halves, and this E2E is where the facade's wiring of both is proved end to end over the REAL
 * transport, the real Client and its two buckets (see AGENT_DELETION_SCOPE_BY_QUERY / _BY_ID); only the indexer is
 * the library's fake, which keeps no documents, so the oracle is the wire:
 *
 *  - by query, on the `inventory` bucket's connector, on the agent's pipeline shard: the states pattern only --
 *    one delete-by-query per deletion;
 *  - by document id, on the `agent-state` bucket's Group, committed by the same worker: ONE `_bulk` holding the
 *    deletes of `wazuh-agent-config` and `wazuh-agent-stats` per deletion.
 *
 * Both halves are done before the 200: the response is the pipeline's, sent at completion.
 */
TEST_F(StatefulEndpointE2ETest, DeleteAgentsWipesTheAgentAcrossBothHalves)
{
    inventory_sync_server_stop();
    invsync::test::resetIndexerConnectorFactoriesToProduction();

    invsync::test::RealIndexer real;
    real.startRuntime();
    ASSERT_TRUE(real.runtimeStarted) << real.startError;
    invsync::test::installFakeIndexersOverRealClient();

    LogRecorder::clear();
    const auto path = uniqueSocketPath("deleteboth");
    auto config = makeConfig(path);
    config.indexer_runtime = &real.ref;
    ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));

    // Until the first health probe lands every write answers 503: retry like the dispatcher would.
    const auto deleteUntilOk = [&](const std::string& body)
    {
        wazuh::uds_http::test::Response response;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {10};
        do
        {
            response = wazuh::uds_http::test::sendRaw(path, deleteRequestFor(body));
            if (response.status == 200)
            {
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {50});
        } while (std::chrono::steady_clock::now() < deadline);
        return response;
    };

    // Answered at COMPLETION: "ok" is the pipeline's own answer, sent after the flush and the by-id tickets,
    // which is what lets the dispatcher record its task row `completed` and have that mean purged.
    const auto first = deleteUntilOk(R"({"agent_id":"9"})");
    EXPECT_EQ(200, first.status) << first.body;
    EXPECT_EQ(R"({"status":"ok"})", first.body);
    EXPECT_EQ(200, deleteUntilOk(R"({"agent_id":"10"})").status);

    // The by-query half: the states pattern, and NOT the two wazuh-agent-* indices (they are the by-id half's).
    // Canonical like every document _id: the first deletion is agent 9, the second agent 10.
    EXPECT_EQ(0U, real.dbqRequests("wazuh-agent-config").size());
    EXPECT_EQ(0U, real.dbqRequests("wazuh-agent-stats").size());
    const auto byQuery = real.dbqRequests("wazuh-states-*");
    ASSERT_EQ(2U, byQuery.size()) << "one delete-by-query per deletion";
    EXPECT_NE(std::string::npos, byQuery[0].body.find("009")) << byQuery[0].body;
    EXPECT_NE(std::string::npos, byQuery[1].body.find("010")) << byQuery[1].body;

    // The by-id half: each deletion sent its two deletes in ONE `_bulk`, config first, then stats.
    std::vector<std::vector<indexer_client::testing::BulkOp>> byIdBulks;
    for (const auto& request : real.bulk->received())
    {
        if (!request.empty() && request.front().action == "delete")
        {
            byIdBulks.push_back(request);
        }
    }
    ASSERT_EQ(2U, byIdBulks.size());
    ASSERT_EQ(2U, byIdBulks[0].size());
    EXPECT_EQ("wazuh-agent-config", byIdBulks[0][0].index);
    EXPECT_EQ("wazuh-agent-stats", byIdBulks[0][1].index);
    EXPECT_EQ("009", byIdBulks[0][0].id.value_or(""));
    EXPECT_EQ("009", byIdBulks[0][1].id.value_or(""));
    ASSERT_EQ(2U, byIdBulks[1].size());
    EXPECT_EQ("010", byIdBulks[1][0].id.value_or(""));
    EXPECT_EQ("010", byIdBulks[1][1].id.value_or(""));

    // A body naming no usable agent. The header is NOT a fallback -- setting one here would still be
    // a 400, which is the point: the dispatcher never sends one.
    EXPECT_EQ(400, wazuh::uds_http::test::sendRaw(path, deleteRequestFor(R"({"agent_id":"nope"})")).status);

    inventory_sync_server_stop();
}

TEST_F(StatefulEndpointE2ETest, TheProvisionalPathIsGone)
{
    const auto body = invsync::test::buildSyncDataSession(SessionSpec {}, {invsync::test::ValueSpec {}});
    std::string request = "POST /inventory/sync HTTP/1.1\r\nHost: localhost\r\nX-Wazuh-Agent-Id: 1\r\n"
                          "Content-Length: " +
                          std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
    EXPECT_EQ(404, wazuh::uds_http::test::sendRaw(m_path, request).status);
}

/**
 * D5: with no body cap of its own, a session that declares more than the WHOLE in-flight budget is
 * a 413 at headers-complete -- a contract error the agent fixes by splitting, not a 503 it would
 * retry forever. The rejection happens from the DECLARED length: no body bytes are sent at all.
 */
TEST_F(StatefulEndpointE2ETest, DeclaringMoreThanTheWholeBudgetIs413)
{
    inventory_sync_server_stop();
    LogRecorder::clear(); // or the FIRST server's "listening on" satisfies the wait below

    const auto path = uniqueSocketPath("budget");
    auto config = makeConfig(path);
    config.max_inflight_bytes = 4 * 1024 * 1024; // the effective session limit
    ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));

    const std::string head = "POST /stateful HTTP/1.1\r\nHost: localhost\r\nX-Wazuh-Agent-Id: 1\r\n"
                             "Content-Length: 16777216\r\nConnection: close\r\n\r\n";
    const auto response = wazuh::uds_http::test::sendRaw(path, head);
    EXPECT_EQ(413, response.status);
}

/*
 * U10: the transport's bounded resources are published as pull metrics through the module's own
 * GET /metrics, resolved live via the facade's weak target -- the acceptance check of the
 * transport extraction (the only wire delta it is allowed to add).
 */
TEST_F(StatefulEndpointE2ETest, TransportDiagnosticsArePublishedOnMetrics)
{
    const std::string head = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n"
                             "Connection: close\r\n\r\n";
    const auto response = wazuh::uds_http::test::sendRaw(m_path, head);

    EXPECT_EQ(200, response.status) << response.body;
    EXPECT_NE(std::string::npos, response.body.find("server.budget.available.bytes")) << response.body;
    EXPECT_NE(std::string::npos, response.body.find("server.budget.inflight.requests"));
    EXPECT_NE(std::string::npos, response.body.find("server.sessions.live"));
}

/*
 * E2 route classes, proven through wire behaviour: deletions are CONTROL (empty body by contract,
 * so their 64 KiB class cap answers 413 to an oversized one), while /stateful is DATA (the same
 * declared size sails through admission and fails only later, as FlatBuffers garbage -> 400).
 * A saturated ingest budget can therefore never starve a deletion -- the signed E2 decision.
 */
TEST_F(StatefulEndpointE2ETest, DeletionsAreControlClassAndStatefulIsDataClass)
{
    const std::string oversized(100 * 1024, 'x'); // over Control's 64 KiB, nothing to Data

    const auto rejected = wazuh::uds_http::test::sendRaw(m_path, deleteRequestFor(oversized));
    EXPECT_EQ(413, rejected.status);
    EXPECT_NE(std::string::npos, rejected.body.find("control-class")) << rejected.body;

    const auto accepted = wazuh::uds_http::test::sendRaw(m_path, statefulRequest(oversized));
    EXPECT_EQ(400, accepted.status) << "data class must ADMIT the size; only the payload itself is garbage";

    // And the liveness plane has the tightest cap of all.
    const std::string bigProbe = "GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 8192\r\n"
                                 "Connection: close\r\n\r\n" +
                                 std::string(8192, 'y');
    EXPECT_EQ(413, wazuh::uds_http::test::sendRaw(m_path, bigProbe).status);
}

/*
 * The facade owns ONE annotation stash for its lifetime: the pipeline built by a failed start attempt and the
 * lane built by its retry share it, each delete consumes its own entry through its own lane, stop() empties it
 * only once the lanes are joined, and a restart keeps the same object.
 */
TEST(StatefulEndpointE2E, OneCaseStashAcrossStartRetryAndStop)
{
    constexpr auto INDEX {"wazuh-states-inventory-packages"};
    LogRecorder::clear();
    const auto events = invsync::test::installAlwaysAvailableFakeIndexers();

    // The scanner factory fails the first lane attempt only, after that attempt built the pipeline.
    auto scannerAttempts = std::make_shared<std::atomic<int>>(0);
    auto scannerFailures = std::make_shared<std::atomic<int>>(0);
    invsync::test_hooks::setVdScannerFactoryForTests(
        [events, scannerAttempts, scannerFailures](bool) -> std::shared_ptr<invsync::vd::IVdScanner>
        {
            if (scannerAttempts->fetch_add(1) == 0)
            {
                scannerFailures->fetch_add(1);
                throw std::runtime_error("scanner not ready yet");
            }
            return std::make_shared<invsync::test::FakeVdScanner>(events);
        });

    // Opens the gates before joining, so a failed assertion never leaves a thread parked behind it.
    struct Cleanup
    {
        std::shared_ptr<invsync::test::ConnectorEvents> events;
        std::vector<std::thread> threads;

        void joinAll()
        {
            events->openFlushGate();
            events->openScanGate();
            for (auto& thread : threads)
            {
                if (thread.joinable())
                {
                    thread.join();
                }
            }
        }

        ~Cleanup()
        {
            joinAll();
            inventory_sync_server_stop();
            invsync::test::resetIndexerConnectorFactoriesToProduction();
        }
    } cleanup {events, {}};

    const auto waitUntil = [](const std::function<bool()>& condition)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {10};
        while (std::chrono::steady_clock::now() < deadline)
        {
            if (condition())
            {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        return false;
    };
    const auto deleteOf = [](const char* docId, invsync::test::fb::Option option)
    {
        SessionSpec spec;
        spec.option = option;
        ValueSpec deletion;
        deletion.operation = invsync::test::fb::Operation_Delete;
        deletion.id = docId;
        return invsync::test::buildSyncDataSession(spec, {deletion});
    };

    const auto path = uniqueSocketPath("casestash");
    auto config = makeConfig(path);
    // Two pipeline workers: the pipeline builds connector `w1` itself, so a rebuilt pipeline would show twice.
    config.sync_workers = 2;
    ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("could not start"));

    const auto stash = invsync::test_hooks::caseStashForTests();
    ASSERT_NE(nullptr, stash);
    ASSERT_TRUE(
        invsync::test_hooks::seedCaseStashForTests("001", INDEX, "test-cluster_001_doc-1", R"({"status":"regular"})"));
    ASSERT_TRUE(
        invsync::test_hooks::seedCaseStashForTests("001", INDEX, "test-cluster_001_doc-2", R"({"status":"vd"})"));
    ASSERT_EQ(2U, stash->stats().entries);

    invsync::test_hooks::forceRetryForTests();
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));
    EXPECT_EQ(stash, invsync::test_hooks::caseStashForTests()) << "the retry must not build another stash";
    EXPECT_EQ(2, scannerAttempts->load());
    EXPECT_EQ(1, scannerFailures->load()) << "the scanner factory failed the first attempt only";
    {
        const auto tags = events->syncTags();
        const auto built = [&tags](const char* tag)
        {
            return std::count(tags.begin(), tags.end(), tag);
        };
        EXPECT_EQ(1, built("w0"));
        EXPECT_EQ(1, built("w1")) << "the retry reuses the pipeline the failed attempt built";
        EXPECT_EQ(1, built("vd0")) << "the lane is built by the retry only";
    }
    const auto scans = [&events]
    {
        int count {0};
        for (const auto& op : events->syncOps())
        {
            count += std::get<0>(op) == "scan" ? 1 : 0;
        }
        return count;
    };

    // A regular delete rides the pipeline (built by the failed attempt) and consumes only its own entry.
    auto response =
        wazuh::uds_http::test::sendRaw(path, statefulRequest(deleteOf("doc-1", invsync::test::fb::Option_Sync)));
    EXPECT_EQ(200, response.status) << response.body;
    EXPECT_EQ(0, scans()) << "a regular delete runs no scan";
    {
        const auto deletes = events->taggedDeletes();
        ASSERT_EQ(1U, deletes.size());
        EXPECT_EQ(0U, std::get<0>(deletes[0]).rfind("w", 0)) << "the pipeline's connector, not the lane's";
        EXPECT_EQ("test-cluster_001_doc-1", std::get<1>(deletes[0]));
        EXPECT_EQ(INDEX, std::get<2>(deletes[0]));
    }
    EXPECT_FALSE(stash->find("001", INDEX, "test-cluster_001_doc-1").has_value());
    EXPECT_TRUE(stash->find("001", INDEX, "test-cluster_001_doc-2").has_value());

    // A VD delete rides the lane (built by the retry), which scans first and then consumes its entry.
    response =
        wazuh::uds_http::test::sendRaw(path, statefulRequest(deleteOf("doc-2", invsync::test::fb::Option_VDFirst)));
    EXPECT_EQ(200, response.status) << response.body;
    EXPECT_EQ(1, scans()) << "the VD delete must have gone through the scan lane, once";
    {
        const auto deletes = events->taggedDeletes();
        ASSERT_EQ(2U, deletes.size());
        EXPECT_EQ(0U, std::get<0>(deletes[1]).rfind("vd", 0)) << "the lane's connector, not the pipeline's";
        EXPECT_EQ("test-cluster_001_doc-2", std::get<1>(deletes[1]));
        EXPECT_EQ(INDEX, std::get<2>(deletes[1]));
    }
    EXPECT_FALSE(stash->find("001", INDEX, "test-cluster_001_doc-2").has_value());
    EXPECT_EQ(0U, stash->stats().entries);

    /*
     * Stop with a worker held, once in each lane: the seeded entry must survive while stop() joins the held worker
     * and be gone once stop() returned. What this can prove: a clear() that runs before that lane has joined
     * (before either lane's stop, or between the two) is caught, unless the stop thread is descheduled for longer
     * than the sample below. What it cannot: nothing observable from the fakes marks the join boundary, so the
     * sample is taken a fixed time after requestClose() -- the last thing stop() does that the fakes see before
     * stopping the lanes -- not at the join itself.
     */
    const auto stopWhileHeld = [&](const std::string& socket,
                                   const std::string& heldRequest,
                                   const std::atomic<int>& entered,
                                   const char* lane)
    {
        SCOPED_TRACE(lane);
        // On every exit, a failed assertion included: both gates open and this helper's threads joined.
        struct JoinOnExit
        {
            Cleanup& cleanup;

            ~JoinOnExit()
            {
                cleanup.joinAll();
            }
        } joinOnExit {cleanup};
        // The witness is a key neither held request names: only clear() can remove it.
        ASSERT_TRUE(invsync::test_hooks::seedCaseStashForTests(
            "001", INDEX, "test-cluster_001_stop-witness", R"({"status":"held"})"));
        const auto enteredBefore = entered.load();
        cleanup.threads.emplace_back([socket, heldRequest]
                                     { static_cast<void>(wazuh::uds_http::test::sendRaw(socket, heldRequest)); });
        ASSERT_TRUE(waitUntil([&] { return entered.load() > enteredBefore; }));

        const auto closesBefore = events->m_clientCloses.load();
        auto stopped = std::make_shared<std::atomic<bool>>(false);
        cleanup.threads.emplace_back(
            [stopped]
            {
                inventory_sync_server_stop();
                stopped->store(true);
            });
        ASSERT_TRUE(waitUntil([&] { return events->m_clientCloses.load() > closesBefore; }));
        std::this_thread::sleep_for(std::chrono::milliseconds {100});
        EXPECT_FALSE(stopped->load()) << "stop() must still be joining the held worker";
        EXPECT_TRUE(stash->find("001", INDEX, "test-cluster_001_stop-witness").has_value())
            << "nothing clears the stash while a worker can still use it";

        cleanup.joinAll();
        EXPECT_TRUE(stopped->load());
        EXPECT_FALSE(stash->find("001", INDEX, "test-cluster_001_stop-witness").has_value());
        EXPECT_EQ(0U, stash->stats().entries) << "stop() empties the stash once both lanes are joined";
    };

    // A pipeline worker held inside its flush.
    events->closeFlushGate();
    stopWhileHeld(path,
                  statefulRequest(invsync::test::buildSyncDataSession(SessionSpec {}, {ValueSpec {}})),
                  events->m_flushEntered,
                  "pipeline worker held");
    if (::testing::Test::HasFatalFailure())
    {
        return;
    }

    // Restart: the same stash, empty.
    LogRecorder::clear();
    const auto restartPath = uniqueSocketPath("casestash_restart");
    const auto restartConfig = makeConfig(restartPath);
    ASSERT_EQ(0, inventory_sync_server_start(testLogCallback, &restartConfig));
    ASSERT_TRUE(LogRecorder::waitForMessageContaining("listening on"));
    EXPECT_EQ(stash, invsync::test_hooks::caseStashForTests()) << "one stash for the facade's lifetime";
    EXPECT_EQ(0U, stash->stats().entries);

    // A scan-lane worker held inside its scan.
    events->closeScanGate();
    stopWhileHeld(restartPath,
                  statefulRequest(deleteOf("doc-9", invsync::test::fb::Option_VDFirst)),
                  events->m_scanEntered,
                  "scan-lane worker held");
}

// ---- The resend after a clean, through the facade's wiring ------------------------------------------------------

namespace
{
    constexpr auto PACKAGES {"wazuh-states-inventory-packages"};
    constexpr auto RESENT_ID {"test-cluster_001_doc-1"};
    constexpr auto KEPT_CASE {R"({"status":"open"})"};

    /// What the session processor stages for @p data in a session of the builder's defaults (SessionSpec {}): the
    /// document with the authoritative `wazuh.*` overlay, built here independently of the processor.
    std::string overlaid(const std::string& data)
    {
        auto document = nlohmann::json::parse(data);
        auto& agent = document["wazuh"]["agent"];
        agent["id"] = "001";
        agent["name"] = "agent-one";
        agent["version"] = "v5.0.0";
        agent["groups"] = nlohmann::json::array({"default"});
        agent["host"]["architecture"] = "x86_64";
        agent["host"]["hostname"] = "host-one";
        agent["host"]["os"] = {{"name", "Ubuntu"}, {"platform", "ubuntu"}, {"type", "linux"}, {"version", "22.04"}};
        document["wazuh"]["cluster"]["name"] = "test-cluster";
        return document.dump();
    }

    /// Starts the module on fakes with two pipeline workers and one scan-lane worker (fake scanner).
    std::string startWithBothLanes(const std::shared_ptr<invsync::test::ConnectorEvents>& events, const char* tag)
    {
        invsync::test::installFakeVdScanner(events);
        LogRecorder::clear();
        const auto path = uniqueSocketPath(tag);
        auto config = makeConfig(path);
        config.sync_workers = 2;
        config.vd_workers = 1;
        EXPECT_EQ(0, inventory_sync_server_start(testLogCallback, &config));
        EXPECT_TRUE(LogRecorder::waitForMessageContaining("listening on"));
        return path;
    }

    /**
     * A clean whose scripted capture feeds one value, then a delta upserting that document through @p option's
     * lane: it reaches a connector whose tag starts with @p tagPrefix as bulkIndexRestoring() with the agent; once
     * the stash is empty, an upsert takes today's call.
     */
    void resendAfterClean(const std::string& path,
                          const std::shared_ptr<invsync::test::ConnectorEvents>& events,
                          invsync::test::fb::Option option,
                          const std::string& tagPrefix)
    {
        const auto stash = invsync::test_hooks::caseStashForTests();
        ASSERT_NE(nullptr, stash);
        ASSERT_TRUE(stash->empty());

        using End = invsync::indexer::CaptureResult::End;
        events->scriptCapture(PACKAGES, {End::Complete, {{RESENT_ID, KEPT_CASE}}, {}, {}});
        auto response = wazuh::uds_http::test::sendRaw(
            path, statefulRequest(invsync::test::buildCleansSession(SessionSpec {}, {PACKAGES})));
        ASSERT_EQ(200, response.status) << response.body;
        const auto kept = stash->find("001", PACKAGES, RESENT_ID);
        ASSERT_TRUE(kept.has_value()) << "the clean kept nothing";
        EXPECT_EQ(KEPT_CASE, kept->value);

        SessionSpec spec;
        spec.option = option;
        const auto delta = invsync::test::buildSyncDataSession(spec, {ValueSpec {}});
        response = wazuh::uds_http::test::sendRaw(path, statefulRequest(delta));
        ASSERT_EQ(200, response.status) << response.body;
        auto restoring = events->restoringOps();
        ASSERT_EQ(1U, restoring.size());
        EXPECT_EQ(RESENT_ID, restoring[0].id);
        EXPECT_EQ(PACKAGES, restoring[0].index);
        EXPECT_EQ("001", restoring[0].agentId);
        EXPECT_EQ("", restoring[0].version);
        EXPECT_EQ(overlaid(ValueSpec {}.data), restoring[0].data) << "not the overlaid document";
        EXPECT_EQ(0U, restoring[0].tag.rfind(tagPrefix, 0)) << restoring[0].tag;

        stash->clear();
        response = wazuh::uds_http::test::sendRaw(path, statefulRequest(delta));
        ASSERT_EQ(200, response.status) << response.body;
        EXPECT_EQ(1U, events->restoringOps().size()) << "an upsert while the stash is empty took the restoring call";
        // The lane records its scan after the write: the last upsert is what is looked at.
        const auto ops = events->syncOps();
        const auto upsert =
            std::find_if(ops.rbegin(), ops.rend(), [](const auto& op) { return std::get<0>(op) == "bulkIndex"; });
        ASSERT_NE(ops.rend(), upsert);
        EXPECT_EQ(RESENT_ID, std::get<1>(*upsert));
    }
} // namespace

/// Every adapter the facade builds gets its stash and its metrics registry; a clean that captures, then the resend
/// through the pipeline, reaches a `w*` connector as the restoring call.
TEST_F(StatefulEndpointE2ETest, ResendAfterACleanCarriesTheAnnotation)
{
    inventory_sync_server_stop();
    m_events = invsync::test::installAlwaysAvailableFakeIndexers();
    const auto path = startWithBothLanes(m_events, "resend");

    const auto stash = invsync::test_hooks::caseStashForTests();
    const auto tags = m_events->syncTags();
    const auto stashes = m_events->syncStashes();
    const auto registries = m_events->syncMetrics();
    ASSERT_EQ(tags.size(), stashes.size());
    ASSERT_EQ(tags.size(), registries.size());
    for (const auto* tag : {"w0", "w1", "vd0"})
    {
        SCOPED_TRACE(tag);
        const auto at = std::find(tags.begin(), tags.end(), tag);
        ASSERT_NE(tags.end(), at) << "the factory was never asked for this connector";
        const auto index = static_cast<std::size_t>(std::distance(tags.begin(), at));
        EXPECT_EQ(stash, stashes[index]) << "not the facade's stash";
        ASSERT_NE(nullptr, registries[index]);
        EXPECT_EQ(registries.front(), registries[index]) << "not one registry for every connector";
    }

    // The registry the adapters count in is the one the facade's /metrics serves.
    registries.front()
        ->getOrCreateCounter(invsync::metrics::CASE_STASH_RESTORES_APPLIED,
                             invsync::metrics::CASE_STASH_RESTORES_APPLIED_DESCRIPTION,
                             "count")
        ->add(0);
    const auto metrics = wazuh::uds_http::test::sendRaw(
        path, "GET /metrics HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    EXPECT_EQ(200, metrics.status) << metrics.body;
    EXPECT_NE(std::string::npos, metrics.body.find(invsync::metrics::CASE_STASH_RESTORES_APPLIED)) << metrics.body;

    resendAfterClean(path, m_events, invsync::test::fb::Option_Sync, "w");
}

/// The same resend through the scan lane: a VD delta reaches a `vd*` connector as the restoring call.
TEST(VdScanLaneTest, RestoringUpsertThroughTheLane)
{
    const auto events = invsync::test::installAlwaysAvailableFakeIndexers();
    struct Stop
    {
        ~Stop()
        {
            inventory_sync_server_stop();
            invsync::test::resetIndexerConnectorFactoriesToProduction();
        }
    } stop;
    const auto path = startWithBothLanes(events, "resendlane");
    resendAfterClean(path, events, invsync::test::fb::Option_VDFirst, "vd");
    const auto ops = events->syncOps();
    EXPECT_GE(std::count_if(ops.begin(), ops.end(), [](const auto& op) { return std::get<0>(op) == "scan"; }), 1)
        << "the VD delta did not go through the scanner";
}
