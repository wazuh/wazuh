/*
 * Wazuh Indexer Connector - Component tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "indexerConnector_test.hpp"
#include "fakeIndexer.hpp"
#include "indexerConnector.hpp"
#include "json.hpp"
#include "keyStore.hpp"
#include "stringHelper.h"
#include "gtest/gtest.h"
#include <atomic>
#include <chrono>
#include <external/cpp-httplib/httplib.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

// Indexer server addresses.
static const std::string INDEXER_HOSTNAME {"localhost"};
static const auto INDEXER_NAME {"indexer_connector_test"};

static const auto A_IDX {0};
static const auto A_PORT {9999};
static const auto A_ADDRESS {INDEXER_HOSTNAME + ":" + std::to_string(A_PORT)};

static const auto B_IDX {1};
static const auto B_PORT {8888};
static const auto B_ADDRESS {INDEXER_HOSTNAME + ":" + std::to_string(B_PORT)};

static const auto C_IDX {2};
static const auto C_PORT {7777};
static const auto C_ADDRESS {INDEXER_HOSTNAME + ":" + std::to_string(C_PORT)};

// The async tests override flush_interval_seconds=1 in the connector config.
static const auto MAX_ASYNC_PUBLISH_TIME_MS {5000};

namespace
{
    bool seedIndexerCredentials()
    {
        try
        {
            // Keystore::put() opens `queue/keystore` relative to the working directory and creates
            // the store itself, but not the directory above it.
            std::filesystem::create_directories("queue");
            Keystore::put("indexer", "username", "test-user");
            Keystore::put("indexer", "password", "test-password");
            return true;
        }
        catch (const std::exception&)
        {
            return false;
        }
    }

    /// Seeded before main(): the connector caches the indexer credentials on its first use and throws
    /// when they are unset, and TearDown() removes `queue/` after every test.
    const bool g_credentialsSeeded = seedIndexerCredentials();
} // namespace

void IndexerConnectorTest::SetUp()
{
    m_indexerServers.push_back(std::make_unique<FakeIndexer>(INDEXER_HOSTNAME, A_PORT, "green", INDEXER_NAME));
    m_indexerServers.push_back(std::make_unique<FakeIndexer>(INDEXER_HOSTNAME, B_PORT, "red", INDEXER_NAME));
    m_indexerServers.push_back(std::make_unique<FakeIndexer>(INDEXER_HOSTNAME, C_PORT, "red", INDEXER_NAME));

    for (auto& server : m_indexerServers)
    {
        server->start();
    }
}

void IndexerConnectorTest::TearDown()
{
    const auto QUEUE_FOLDER {std::filesystem::current_path() / "queue"};
    std::filesystem::remove_all(QUEUE_FOLDER);

    for (auto& server : m_indexerServers)
    {
        server.reset();
    }
    m_indexerServers.clear();
}

void IndexerConnectorTest::waitUntil(const std::function<bool()>& stopCondition,
                                     const unsigned int& maxSleepTimeMs) const
{
    const unsigned int sleepTimeMilli {100};
    unsigned int totalSleepTime {0};

    do
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(sleepTimeMilli));
        totalSleepTime += sleepTimeMilli;

        if (totalSleepTime > maxSleepTimeMs)
        {
            throw std::runtime_error {"Waiting took too long"};
        }

    } while (!stopCondition());
}

// ─── IndexerConnectorSync connection tests ────────────────────────────────────

/**
 * @brief Health check is synchronous in the constructor.
 * A green server is immediately visible as available after construction.
 */
TEST_F(IndexerConnectorTest, SyncConnectionAvailableServer)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});

    IndexerConnectorSync connector(config);
    ASSERT_TRUE(connector.isAvailable());
}

/**
 * @brief A red server is immediately seen as unavailable after construction.
 */
TEST_F(IndexerConnectorTest, SyncConnectionUnavailableServer)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({B_ADDRESS});

    IndexerConnectorSync connector(config);
    ASSERT_FALSE(connector.isAvailable());
}

/**
 * @brief A host that accepts no connections is treated as unavailable.
 */
TEST_F(IndexerConnectorTest, SyncConnectionInvalidServer)
{
    constexpr auto NONEXISTENT_SERVER {"localhost:6789"};
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({NONEXISTENT_SERVER});

    IndexerConnectorSync connector(config);
    ASSERT_FALSE(connector.isAvailable());
}

/**
 * @brief When several servers are listed, the connector is available as long
 * as at least one of them responds with green/yellow health.
 */
TEST_F(IndexerConnectorTest, SyncConnectionMultipleServersSelectsHealthy)
{
    m_indexerServers[A_IDX]->setHealth("red");
    m_indexerServers[B_IDX]->setHealth("red");
    m_indexerServers[C_IDX]->setHealth("green");

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS, B_ADDRESS, C_ADDRESS});

    IndexerConnectorSync connector(config);
    ASSERT_TRUE(connector.isAvailable());
}

/**
 * @brief Username / password in the config is accepted without errors.
 * (Coverage test — credentials are not verified by the fake indexer.)
 */
TEST_F(IndexerConnectorTest, SyncConnectionWithUserAndPassword)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    config["username"] = "user";
    config["password"] = "password";

    IndexerConnectorSync connector(config);
    ASSERT_TRUE(connector.isAvailable());
}

/**
 * @brief SSL credential paths in the config are accepted without errors.
 * (Coverage test — the fake indexer does not enforce TLS.)
 */
TEST_F(IndexerConnectorTest, SyncConnectionWithSslCredentials)
{
    // Create temporary cert files; the sync impl validates that the CA file exists.
    const std::string caFile {"/tmp/component_ca_test.pem"};
    const std::string certFile {"/tmp/component_cert_test.pem"};
    const std::string keyFile {"/tmp/component_key_test.pem"};
    std::ofstream(caFile) << "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----";
    std::ofstream(certFile) << "-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----";
    std::ofstream(keyFile) << "-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----";

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    config["ssl"]["certificate_authorities"] = nlohmann::json::array({caFile});
    config["ssl"]["certificate"] = certFile;
    config["ssl"]["key"] = keyFile;

    // Construction must succeed; the connector connects to the plain-HTTP fake
    // indexer so TLS is never negotiated, but the config is validated.
    ASSERT_NO_THROW({ IndexerConnectorSync connector(config); });

    std::filesystem::remove(caFile);
    std::filesystem::remove(certFile);
    std::filesystem::remove(keyFile);
}

// ─── IndexerConnectorSync bulk-operation tests ────────────────────────────────

/**
 * @brief bulkIndex followed by flush sends a correctly formatted NDJSON bulk
 * request to the /_bulk endpoint.
 */
TEST_F(IndexerConnectorTest, SyncBulkIndexAndFlush)
{
    std::atomic<bool> bulkReceived {false};
    std::string receivedBody;

    m_indexerServers[A_IDX]->setPublishCallback(
        [&](const std::string& body)
        {
            receivedBody = body;
            bulkReceived = true;
        });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnectorSync connector(config);

    constexpr auto INDEX_NAME {"test_index"};
    constexpr auto DOC_ID {"doc_001"};
    constexpr auto DOC_DATA {R"({"field":"value"})"};

    connector.bulkIndex(DOC_ID, INDEX_NAME, DOC_DATA);
    ASSERT_NO_THROW(connector.flush());

    ASSERT_TRUE(bulkReceived);

    const auto lines = Utils::split(receivedBody, '\n');
    ASSERT_GE(lines.size(), 2u);

    const auto meta = nlohmann::json::parse(lines[0]);
    ASSERT_EQ(meta["index"]["_index"], INDEX_NAME);
    ASSERT_EQ(meta["index"]["_id"], DOC_ID);
    ASSERT_EQ(nlohmann::json::parse(lines[1]), nlohmann::json::parse(DOC_DATA));
}

/**
 * @brief bulkDelete followed by flush sends a correctly formatted NDJSON delete
 * line to the /_bulk endpoint.
 */
TEST_F(IndexerConnectorTest, SyncBulkDeleteAndFlush)
{
    std::atomic<bool> bulkReceived {false};
    std::string receivedBody;

    m_indexerServers[A_IDX]->setPublishCallback(
        [&](const std::string& body)
        {
            receivedBody = body;
            bulkReceived = true;
        });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnectorSync connector(config);

    constexpr auto INDEX_NAME {"test_index"};
    constexpr auto DOC_ID {"doc_001"};

    connector.bulkDelete(DOC_ID, INDEX_NAME);
    ASSERT_NO_THROW(connector.flush());

    ASSERT_TRUE(bulkReceived);

    const auto lines = Utils::split(receivedBody, '\n');
    ASSERT_GE(lines.size(), 1u);

    const auto meta = nlohmann::json::parse(lines[0]);
    ASSERT_EQ(meta["delete"]["_index"], INDEX_NAME);
    ASSERT_EQ(meta["delete"]["_id"], DOC_ID);
}

/**
 * @brief deleteByQuery followed by flush posts the aggregated query JSON to the
 * /{index}/_delete_by_query endpoint.
 */
TEST_F(IndexerConnectorTest, SyncDeleteByQueryAndFlush)
{
    std::atomic<bool> callbackCalled {false};
    std::string receivedBody;

    m_indexerServers[A_IDX]->setPublishCallback(
        [&](const std::string& body)
        {
            receivedBody = body;
            callbackCalled = true;
        });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnectorSync connector(config);

    const std::string agentId {"001"};
    connector.deleteByQuery(INDEXER_NAME, agentId);
    ASSERT_NO_THROW(connector.flush());

    ASSERT_TRUE(callbackCalled);

    const auto body = nlohmann::json::parse(receivedBody);
    ASSERT_EQ(body["query"]["bool"]["filter"]["terms"]["wazuh.agent.id"], nlohmann::json::array({agentId}));
    // Without this, OpenSearch's default ("abort") lets a single version conflict stop the run and
    // still answer 200, leaving the rest of the agent's documents behind.
    EXPECT_EQ("proceed", body["conflicts"]);
}

/// With a cluster name, the delete query filters by agent.id and cluster.name.
TEST_F(IndexerConnectorTest, SyncDeleteByQueryScopedByClusterName)
{
    std::atomic<bool> callbackCalled {false};
    std::string receivedBody;

    m_indexerServers[A_IDX]->setPublishCallback(
        [&](const std::string& body)
        {
            receivedBody = body;
            callbackCalled = true;
        });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnectorSync connector(config);

    const std::string agentId {"001"};
    const std::string clusterName {"prod-cluster"};
    connector.deleteByQuery(INDEXER_NAME, agentId, clusterName);
    ASSERT_NO_THROW(connector.flush());

    ASSERT_TRUE(callbackCalled);

    const auto body = nlohmann::json::parse(receivedBody);
    const auto& filter = body["query"]["bool"]["filter"];
    ASSERT_TRUE(filter.is_array());
    ASSERT_EQ(filter.size(), 2u);
    EXPECT_EQ(filter[0]["terms"]["wazuh.agent.id"], nlohmann::json::array({agentId}));
    EXPECT_EQ(filter[1]["term"]["wazuh.cluster.name"], clusterName);
}

/**
 * @brief IDs containing characters that require JSON escaping (control bytes,
 * backslashes, double quotes) are transmitted correctly over real HTTP so that
 * the server receives a valid, parseable bulk line.
 */
TEST_F(IndexerConnectorTest, SyncBulkIndexSpecialCharactersInId)
{
    const std::vector<std::string> specialIds {
        "test\x04id",
        "DOMAIN\\group",
        "test\"id",
    };

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnectorSync connector(config);

    for (const auto& id : specialIds)
    {
        std::atomic<bool> bulkReceived {false};
        std::string receivedBody;

        m_indexerServers[A_IDX]->setPublishCallback(
            [&](const std::string& body)
            {
                receivedBody = body;
                bulkReceived = true;
            });

        connector.bulkIndex(id, INDEXER_NAME, R"({"data":"value"})");
        ASSERT_NO_THROW(connector.flush());

        ASSERT_TRUE(bulkReceived) << "No bulk received for id: " << id;

        const auto lines = Utils::split(receivedBody, '\n');
        ASSERT_GE(lines.size(), 2u);

        // The meta line must parse as valid JSON and carry the original ID.
        ASSERT_NO_THROW({
            const auto meta = nlohmann::json::parse(lines[0]);
            ASSERT_EQ(meta["index"]["_id"].get<std::string>(), id);
        }) << "Meta JSON unparseable for id: "
           << id;
    }
}

/**
 * @brief flush throws when the only available server returns a 500 error for
 * the bulk request.
 */
TEST_F(IndexerConnectorTest, SyncFlushThrowsOnServerError)
{
    m_indexerServers[A_IDX]->setPublishCallback([](const std::string&)
                                                { throw std::runtime_error {"Forced server error"}; });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnectorSync connector(config);

    connector.bulkIndex("id1", INDEXER_NAME, R"({"x":1})");
    ASSERT_THROW(connector.flush(), std::exception);
}

/**
 * @brief flush throws when no server is reachable (all servers are red).
 */
TEST_F(IndexerConnectorTest, SyncFlushThrowsOnUnavailableServer)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({B_ADDRESS}); // red

    IndexerConnectorSync connector(config);
    ASSERT_FALSE(connector.isAvailable());

    connector.bulkIndex("id1", INDEXER_NAME, R"({"x":1})");
    ASSERT_THROW(connector.flush(), std::exception);
}

/**
 * @brief Multiple bulk operations in a single flush are all delivered in one
 * POST body in NDJSON format.
 */
TEST_F(IndexerConnectorTest, SyncBulkMultipleOperationsInOneFlush)
{
    std::atomic<bool> bulkReceived {false};
    std::string receivedBody;

    m_indexerServers[A_IDX]->setPublishCallback(
        [&](const std::string& body)
        {
            receivedBody = body;
            bulkReceived = true;
        });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerConnectorSync connector(config);

    connector.bulkIndex("id_a", INDEXER_NAME, R"({"val":"a"})");
    connector.bulkIndex("id_b", INDEXER_NAME, R"({"val":"b"})");
    connector.bulkDelete("id_c", INDEXER_NAME);
    ASSERT_NO_THROW(connector.flush());

    ASSERT_TRUE(bulkReceived);

    // Three operations → at least 3 NDJSON lines (index has 2 lines each, delete 1)
    const auto lines = Utils::split(receivedBody, '\n');
    ASSERT_GE(lines.size(), 3u);

    const auto meta0 = nlohmann::json::parse(lines[0]);
    ASSERT_EQ(meta0["index"]["_id"], "id_a");

    const auto meta2 = nlohmann::json::parse(lines[2]);
    ASSERT_EQ(meta2["index"]["_id"], "id_b");

    const auto meta4 = nlohmann::json::parse(lines[4]);
    ASSERT_EQ(meta4["delete"]["_id"], "id_c");
}

// ─── IndexerConnectorAsync tests ─────────────────────────────────────────────

/**
 * @brief index() enqueues data that is eventually dispatched as a valid NDJSON
 * bulk POST to the /_bulk endpoint.
 */
TEST_F(IndexerConnectorTest, AsyncIndexDispatchesToBulk)
{
    std::atomic<bool> bulkReceived {false};
    std::string receivedBody;

    m_indexerServers[A_IDX]->setPublishCallback(
        [&](const std::string& body)
        {
            receivedBody = body;
            bulkReceived = true;
        });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    config["flush_interval_seconds"] = 1; // Speed up flush for tests (default is 20 s)

    {
        IndexerConnectorAsync connector(config, LoggingContext {"component_test", nullptr});
        connector.index("doc_async", INDEXER_NAME, R"({"async":true})");

        ASSERT_NO_THROW(waitUntil([&bulkReceived]() { return bulkReceived.load(); }, MAX_ASYNC_PUBLISH_TIME_MS));
    }

    const auto lines = Utils::split(receivedBody, '\n');
    ASSERT_GE(lines.size(), 2u);

    const auto meta = nlohmann::json::parse(lines[0]);
    ASSERT_EQ(meta["index"]["_index"], INDEXER_NAME);
    ASSERT_EQ(meta["index"]["_id"], "doc_async");
}

/**
 * @brief When the server is unavailable, async index() does not deliver data
 * (the queue is drained on destruction without successful publish).
 */
TEST_F(IndexerConnectorTest, AsyncIndexUnavailableServer)
{
    std::atomic<bool> bulkReceived {false};

    m_indexerServers[B_IDX]->setPublishCallback([&](const std::string&) { bulkReceived = true; });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({B_ADDRESS}); // red
    config["flush_interval_seconds"] = 1;                 // Speed up flush for tests (default is 20 s)

    {
        IndexerConnectorAsync connector(config, LoggingContext {"component_test_unavail", nullptr});
        connector.index("doc1", INDEXER_NAME, R"({"x":1})");
        // Give the dispatcher a moment to attempt delivery.
        ASSERT_THROW(waitUntil([&bulkReceived]() { return bulkReceived.load(); }, MAX_ASYNC_PUBLISH_TIME_MS),
                     std::runtime_error);
    }

    ASSERT_FALSE(bulkReceived);
}

/**
 * @brief A resend of an already applied data-stream bulk is deduplicated by `_id`.
 *
 * The fake indexer stores documents by `_id` and answers a `create` of an existing id with a per-item
 * 409 `version_conflict_engine_exception`. Its first `/_bulk` is applied and then answered 503 (the
 * answer of a processed bulk was lost), so the connector resends the same batch: the indexer keeps
 * one copy of each document and the connector counts the three 409 items as deduplicated, not dropped.
 */
TEST_F(IndexerConnectorTest, AsyncDataStreamResendIsDeduplicated)
{
    constexpr auto DATA_STREAM {"wazuh-events-v5-dedup"};
    const std::vector<std::pair<std::string, std::string>> documents {
        {"doc-1", R"({"n":1})"}, {"doc-2", R"({"n":2})"}, {"doc-3", R"({"n":3})"}};

    m_indexerServers[A_IDX]->enableUniqueIds(1);

    // The three entries go out together: the bulk threshold sits between two and three of them, and
    // the flush timer is far longer than the test, so neither the first send nor the resend splits.
    std::vector<size_t> entrySizes;
    for (const auto& [id, data] : documents)
    {
        entrySizes.push_back(std::string(R"({"create":{"_index":")").size() + std::string(DATA_STREAM).size() +
                             std::string(R"(","_id":")").size() + id.size() + std::string(R"("}})").size() + 1 +
                             data.size() + 1);
    }

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    config["bulk_max_bytes"] = entrySizes[0] + entrySizes[1] + 1;
    config["flush_interval_seconds"] = 60;

    IndexerConnectorAsync connector(config, LoggingContext {"component_test_dedup", nullptr});
    for (const auto& [id, data] : documents)
    {
        connector.indexDataStream(DATA_STREAM, id, data);
    }

    ASSERT_NO_THROW(waitUntil([&connector]() { return connector.getDeduplicatedEvents() >= 3; }, 10000));

    EXPECT_EQ(m_indexerServers[A_IDX]->bulkRequests(), 2) << "exactly one resend";
    EXPECT_EQ(m_indexerServers[A_IDX]->storedDocuments(), 3u) << "each document is stored once";
    const std::map<std::string, std::string> expected(documents.begin(), documents.end());
    EXPECT_EQ(m_indexerServers[A_IDX]->documents(), expected) << "each document is stored under its own _id";
    EXPECT_EQ(connector.getDeduplicatedEvents(), 3u);
    EXPECT_EQ(connector.getDroppedEvents(), 0u);
}

// ─── IndexerSession (shared monitor) tests ────────────────────────────────────

/**
 * @brief A session performs exactly one health-check round for its hosts.
 */
TEST_F(IndexerConnectorTest, SessionPerformsOneHealthCheckRound)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});

    const auto before = m_indexerServers[A_IDX]->healthRequests();

    IndexerSession session(config);

    ASSERT_EQ(before + 1, m_indexerServers[A_IDX]->healthRequests());
}

/**
 * @brief THE point of IndexerSession: a sync AND an async connector built from one session cost ONE
 * health-check round between them, not one each.
 *
 * The contrast is pinned by SessionlessConnectorsEachRunTheirOwnHealthCheckRound below: without a
 * session the same two constructions hit the server twice.
 */
TEST_F(IndexerConnectorTest, TwoConnectorsSharingASessionCostOneHealthCheckRound)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});

    const auto before = m_indexerServers[A_IDX]->healthRequests();

    IndexerSession session(config);
    const auto afterSession = m_indexerServers[A_IDX]->healthRequests();
    ASSERT_EQ(before + 1, afterSession);

    IndexerConnectorSync syncConnector(config, session);
    IndexerConnectorAsync asyncConnector(config, session);

    ASSERT_EQ(afterSession, m_indexerServers[A_IDX]->healthRequests())
        << "connectors sharing a session must not run health checks of their own";
    ASSERT_TRUE(syncConnector.isAvailable());
    ASSERT_TRUE(asyncConnector.isAvailable());
}

/**
 * @brief The baseline the shared session improves on: each sessionless connector runs its own round.
 *
 * This is what makes the assertion above meaningful rather than vacuous.
 */
TEST_F(IndexerConnectorTest, SessionlessConnectorsEachRunTheirOwnHealthCheckRound)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});

    const auto before = m_indexerServers[A_IDX]->healthRequests();

    IndexerConnectorSync syncConnector(config);
    IndexerConnectorAsync asyncConnector(config);

    ASSERT_EQ(before + 2, m_indexerServers[A_IDX]->healthRequests());
}

/**
 * @brief A session constructs fine against a server that is up but unhealthy: the gate is
 * configuration validity, never reachability, so the indexer may come up after the manager.
 */
TEST_F(IndexerConnectorTest, SessionConstructsAgainstAnUnhealthyServer)
{
    m_indexerServers[A_IDX]->setHealth("red");

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});

    ASSERT_NO_THROW({ IndexerSession session(config); });

    IndexerSession session(config);
    IndexerConnectorSync connector(config, session);
    ASSERT_FALSE(connector.isAvailable());
}

/**
 * @brief A session constructs fine against a host that accepts no connections at all.
 */
TEST_F(IndexerConnectorTest, SessionConstructsAgainstAnUnreachableHost)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({"localhost:6789"});

    ASSERT_NO_THROW({ IndexerSession session(config); });
}

/**
 * @brief A session still rejects an invalid configuration, exactly like a connector does.
 */
TEST_F(IndexerConnectorTest, SessionRejectsAConfigWithoutHosts)
{
    ASSERT_THROW({ IndexerSession session(nlohmann::json::object()); }, IndexerConnectorException);
}

TEST_F(IndexerConnectorTest, SessionRejectsANonexistentCaFile)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});
    config["ssl"]["certificate_authorities"] = nlohmann::json::array({"/nonexistent/not-a-real-ca.pem"});

    ASSERT_THROW({ IndexerSession session(config); }, IndexerConnectorException);
}

/**
 * @brief A connector whose hosts differ from the session's is refused at construction.
 *
 * The session's monitor only knows the hosts it was built with, so allowing this would surface later
 * as a std::out_of_range from the first request instead of a clear configuration error here.
 */
TEST_F(IndexerConnectorTest, ConnectorWithHostsThatDoNotMatchTheSessionIsRejected)
{
    nlohmann::json sessionConfig;
    sessionConfig["hosts"] = nlohmann::json::array({A_ADDRESS});
    IndexerSession session(sessionConfig);

    nlohmann::json otherConfig;
    otherConfig["hosts"] = nlohmann::json::array({B_ADDRESS});

    ASSERT_THROW({ IndexerConnectorSync connector(otherConfig, session); }, IndexerConnectorException);
    ASSERT_THROW({ IndexerConnectorAsync connector(otherConfig, session); }, IndexerConnectorException);
}

/**
 * @brief The monitor outlives the session that created it, as documented: a connector holds a counted
 * reference, so destroying the session early must not break it.
 */
TEST_F(IndexerConnectorTest, AConnectorKeepsWorkingAfterItsSessionIsDestroyed)
{
    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});

    std::unique_ptr<IndexerConnectorSync> connector;
    {
        IndexerSession session(config);
        connector = std::make_unique<IndexerConnectorSync>(config, session);
    }

    ASSERT_TRUE(connector->isAvailable());
}

// ─── FakeIndexer health routes ────────────────────────────────────────────────

/**
 * @brief The fake serves the index-scoped health route, with the shape `_cluster/health` really has.
 *
 * This is the route the connector probes with, so the rest of the suite drives it indirectly. What
 * this case adds is the contract the others take for granted: 200, a bare OBJECT (not the one-row
 * array the cluster-wide `_cat/health` answered with) carrying `status`, a health-request count that
 * moves, and -- the part the whole change rests on -- that a path holding `*` and `,` reaches the
 * regex handler at all.
 */
TEST_F(IndexerConnectorTest, ScopedClusterHealthRouteAnswersAnObjectAndCountsAsAHealthRequest)
{
    const auto before = m_indexerServers[A_IDX]->healthRequests();

    httplib::Client client(INDEXER_HOSTNAME, A_PORT);
    const auto response = client.Get("/_cluster/health/wazuh-*,.wazuh-*");

    ASSERT_TRUE(response) << "the fake did not route GET /_cluster/health/wazuh-*,.wazuh-*";
    ASSERT_EQ(200, response->status);

    nlohmann::json body;
    ASSERT_NO_THROW(body = nlohmann::json::parse(response->body)) << response->body;
    ASSERT_TRUE(body.is_object()) << body.dump();
    ASSERT_FALSE(body.is_array()) << body.dump();
    ASSERT_TRUE(body.contains("status")) << body.dump();
    ASSERT_EQ("green", body.at("status").get<std::string>());

    ASSERT_EQ(before + 1, m_indexerServers[A_IDX]->healthRequests());
}

// ─── Answers a host in the indexer's place can give ──────────────────────────

/**
 * @brief A redirection is not followed: the request carries the indexer credentials, which must not reach an
 * address the configuration does not name.
 *
 * B redirects its health route to A, which is green. Followed, the probe would see A's answer and call B
 * available; A must not receive the request at all.
 */
TEST_F(IndexerConnectorTest, HealthProbeDoesNotFollowARedirection)
{
    m_indexerServers[B_IDX]->setHealthAnswer(
        [](httplib::Response& res) { res.set_redirect(A_ADDRESS + "/_cluster/health/wazuh-*,.wazuh-*", 302); });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({B_ADDRESS});

    IndexerConnectorSync connector(config);

    EXPECT_FALSE(connector.isAvailable());
    EXPECT_GE(m_indexerServers[B_IDX]->healthRequests(), 1);
    EXPECT_EQ(m_indexerServers[A_IDX]->healthRequests(), 0) << "the redirection target must not be requested";
}

/**
 * @brief A health answer larger than the limit of the probe is refused: the host is unavailable, whatever the
 * body says.
 */
TEST_F(IndexerConnectorTest, HealthProbeRefusesAnAnswerOverTheSizeLimit)
{
    constexpr std::size_t TWO_MEBIBYTES {2 * 1024 * 1024};
    m_indexerServers[A_IDX]->setHealthAnswer(
        [](httplib::Response& res)
        {
            res.set_content(R"({"status":"green","padding":")" + std::string(TWO_MEBIBYTES, 'p') + R"("})",
                            "application/json");
        });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});

    IndexerConnectorSync connector(config);

    EXPECT_FALSE(connector.isAvailable());
}

/**
 * @brief A health answer nested deeper than the connector handles is refused instead of parsed.
 */
TEST_F(IndexerConnectorTest, HealthProbeRefusesAnAnswerNestedTooDeep)
{
    constexpr std::size_t DEPTH {100000};
    m_indexerServers[A_IDX]->setHealthAnswer(
        [](httplib::Response& res)
        {
            res.set_content(R"({"status":"green","deep":)" + std::string(DEPTH, '[') + std::string(DEPTH, ']') + "}",
                            "application/json");
        });

    nlohmann::json config;
    config["hosts"] = nlohmann::json::array({A_ADDRESS});

    IndexerConnectorSync connector(config);

    EXPECT_FALSE(connector.isAvailable());
}
