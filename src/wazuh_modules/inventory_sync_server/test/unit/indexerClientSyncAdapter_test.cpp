/*
 * Wazuh inventory sync server module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The sync seam over indexer_client: the failure table, the bucket and budget derivations
// from the module's options, and the adapter itself on a REAL runtime of the client
// library served by the library's own in-process fake indexer (IC/tests/fake): per-session results,
// chunking against the quota, the per-key barrier, the by-query barrier, deadlines and cancellation.
#include "indexer/connectorFailure.hpp"
#include "indexer/indexerClientSyncAdapter.hpp"
#include "inventory_sync_server.h"

#include <indexer_client/chunking.hpp>
#include <indexer_client/keyValueConfigSource.hpp>
#include <indexer_client/runtime.hpp>

#include "bulkResponder.hpp"
#include "fakeIndexer.hpp"
#include "healthRules.hpp"

#include <json.hpp>

#include <gtest/gtest.h>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using invsync::indexer::AdapterOptions;
using invsync::indexer::Budgets;
using invsync::indexer::ConnectorError;
using invsync::indexer::SessionOutcome;
using invsync::indexer::UnchangedDocument;
using Adapter = invsync::indexer::IndexerClientSyncAdapter;
using indexer_client::testing::BulkItem;
using indexer_client::testing::BulkOp;
using indexer_client::testing::BulkResponder;
using indexer_client::testing::BulkScript;
using indexer_client::testing::FakeIndexer;
using indexer_client::testing::FakeIndexerOptions;
using indexer_client::testing::Rule;

namespace
{
    using Clock = std::chrono::steady_clock;
    using namespace std::chrono_literals;

    constexpr auto INDEX {"wazuh-states-inventory-packages"};
    constexpr std::uint64_t MIB {1024 * 1024};
    constexpr std::uint64_t GLOBAL_QUOTA {256 * MIB};

    std::int64_t millisSince(Clock::time_point start)
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count();
    }

    bool waitFor(const std::function<bool()>& condition, std::chrono::milliseconds timeout = 5000ms)
    {
        const auto deadline = Clock::now() + timeout;
        while (!condition())
        {
            if (Clock::now() >= deadline)
            {
                return condition();
            }
            std::this_thread::sleep_for(2ms);
        }
        return true;
    }

    /// A loopback port with nothing listening (bound, then closed): connecting to it is refused at once.
    int closedPort()
    {
        const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        sockaddr_in address {};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t length = sizeof(address);
        ::bind(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address));
        ::getsockname(fd, reinterpret_cast<sockaddr*>(&address), &length);
        ::close(fd);
        return ntohs(address.sin_port);
    }

    /// A compact JSON document of exactly `size` payload bytes inside its `v` member.
    std::string document(char tag, std::size_t size = 64)
    {
        return std::string {R"({"v":")"} + std::string(size, tag) + "\"}";
    }

    /// Frozen copy of the library's preserving Painless sources (IC src/write/encoding.hpp PRESERVE_SOURCE and
    /// PRESERVE_VERSIONED_SOURCE). OpenSearch caches one compiled script per source, so any byte that changes here is
    /// a wire change this module must notice; the literals are copied, never included.
    constexpr auto PRESERVE_SOURCE {
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "ctx._source = new HashMap(params.doc); "
        "for (def k : kept) { def p = k[0]; def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); }"};
    constexpr auto PRESERVE_VERSIONED_SOURCE {
        "def t = ctx._source?.state; def v = t instanceof Map ? t.document_version : null; "
        "if (!(v instanceof Number) || v <= params.doc_version) { "
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "def o = new HashMap(params.doc); "
        "for (def k : kept) { def p = k[0]; def cur = o; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); } "
        "if (params.skip == true && ctx.op != 'create' && ctx._source.equals(o)) { ctx.op = 'none' } "
        "else { ctx._source = o } "
        "} else { ctx.op = 'none' }"};

    /// The source line of an inventory upsert of `doc` (`version` empty = unversioned): the annotation path travels
    /// in params.paths, the document once in params.doc, with an empty upsert.
    std::string preservingSource(const std::string& doc, const std::string& version = {})
    {
        return std::string {R"({"script":{"source":")"} +
               (version.empty() ? PRESERVE_SOURCE : PRESERVE_VERSIONED_SOURCE) + R"(","lang":"painless","params":{)" +
               (version.empty() ? "" : R"("doc_version":)" + version + ",") + R"("paths":[["wazuh","case"]],"doc":)" +
               doc + R"(}},"upsert":{},"scripted_upsert":true})";
    }

    /// The two NDJSON lines of an inventory upsert: an `update` that the indexer retries 5 times on a conflict.
    std::string preservingLines(const std::string& id, const std::string& doc, const std::string& version = {})
    {
        return std::string {R"({"update":{"_index":")"} + INDEX + R"(","_id":")" + id + R"(","retry_on_conflict":5}})" +
               "\n" + preservingSource(doc, version) + "\n";
    }

    /// The op the adapter builds for an upsert, for its charge estimate.
    indexer_client::Op upsertOp(const std::string& id, const std::string& doc, const std::string& version = {})
    {
        indexer_client::Op op;
        op.kind = version.empty() ? indexer_client::Op::Kind::Index : indexer_client::Op::Kind::IndexVersionedScript;
        op.index = INDEX;
        op.id = id;
        op.body = doc;
        op.version = version;
        op.mode.kind = indexer_client::WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"wazuh.case"};
        return op;
    }

    /// The module's options with every retry knob at its "no opinion" value (< 0), i.e. the defaults.
    inventory_sync_server_config_t noOpinionConfig()
    {
        inventory_sync_server_config_t config {};
        config.indexer_sync_connector_max_bulk_size = -1;
        config.indexer_sync_max_retry_attempts = -1;
        config.indexer_sync_max_retry_duration_seconds = -1;
        config.indexer_sync_max_retry_delay_seconds = -1;
        return config;
    }

    Rule queryRule(const std::string& route, std::string body)
    {
        Rule rule;
        rule.method = "POST";
        rule.pathRegex = "(/[^/]+)?/" + route;
        rule.body = std::move(body);
        return rule;
    }

    constexpr auto DBQ_OK {R"({"took":1,"timed_out":false,"deleted":1,"version_conflicts":0,"failures":[]})"};
    constexpr auto DBQ_CONFLICTS {R"({"took":1,"timed_out":false,"deleted":0,"version_conflicts":2,"failures":[]})"};

    struct Node
    {
        std::shared_ptr<FakeIndexer> fake;
        std::shared_ptr<BulkResponder> bulk;
        std::size_t dbqRule {0}; ///< Index of its `_delete_by_query` rule, for FakeIndexer::hits().
    };
} // namespace

// ---- The failure table ------------------------------------------------------------

/// The cause-to-HTTP mapping in one place: the code and body of every cause the seam can carry, `Retry-After` only
/// for a by-query's exhausted conflicts, and the metric suffix each one counts under.
TEST(ConnectorFailure, ResponseForEveryCause)
{
    using Cause = ConnectorError::Cause;
    struct Row
    {
        Cause cause;
        int status;
        const char* body;
        bool retryAfter;
        const char* metric;
    };
    // Unavailable is the last enumerator: a member added after it is a member without a row here.
    const std::vector<Row> table {
        {Cause::Other, 500, invsync::indexer::FAILURE_INTERNAL_BODY, false, "other"},
        {Cause::DocumentRejected, 500, invsync::indexer::FAILURE_INTERNAL_BODY, false, "documents"},
        {Cause::RetryExhausted, 503, invsync::indexer::FAILURE_UNAVAILABLE_BODY, false, "exhausted"},
        {Cause::ConflictsExhausted, 503, invsync::indexer::FAILURE_CONTENTION_BODY, true, "documents"},
        {Cause::Unavailable, 503, invsync::indexer::FAILURE_UNAVAILABLE_BODY, false, "unavailable"},
    };
    ASSERT_EQ(static_cast<std::size_t>(Cause::Unavailable) + 1, table.size()) << "a cause without a row";

    for (const auto& row : table)
    {
        const auto response = invsync::indexer::failureResponse(row.cause, 15);
        EXPECT_EQ(row.status, response.status) << static_cast<int>(row.cause);
        EXPECT_STREQ(row.body, response.body) << static_cast<int>(row.cause);
        EXPECT_EQ(row.retryAfter, response.retryAfter.has_value()) << static_cast<int>(row.cause);
        if (row.retryAfter)
        {
            EXPECT_EQ("15", *response.retryAfter);
        }
        EXPECT_STREQ(row.metric, invsync::indexer::failureMetric(row.cause)) << static_cast<int>(row.cause);
    }
}

// ---- Derivations from the module's options ----------------------------------------

class IndexerClientSyncAdapter : public ::testing::Test
{
protected:
    /// A fake indexer node: green (or throttled) health, `_bulk` answered by `script`, and a
    /// `_delete_by_query` that answers `dbq`; `onDbq`, when set, runs as each by-query arrives.
    Node startNode(BulkScript script = BulkScript::items(),
                   bool throttled = false,
                   std::string dbq = DBQ_OK,
                   std::chrono::milliseconds dbqLatency = 0ms,
                   std::function<void()> onDbq = {})
    {
        FakeIndexerOptions options;
        options.recordBodies = true;
        Node node;
        node.fake = std::make_shared<FakeIndexer>(options);
        node.bulk = std::make_shared<BulkResponder>(std::move(script));
        node.fake->addRule(throttled
                               ? indexer_client::testing::throttledRule(indexer_client::testing::Durability::Transient)
                               : indexer_client::testing::healthRule("green"));
        node.fake->addRule(indexer_client::testing::bulkRule(node.bulk));
        auto dbqRule = queryRule("_delete_by_query", std::move(dbq));
        dbqRule.latency = dbqLatency;
        if (onDbq)
        {
            dbqRule.dynamic = [onDbq = std::move(onDbq)](const httplib::Request&, Rule&)
            {
                onDbq();
            };
        }
        node.dbqRule = node.fake->addRule(std::move(dbqRule));
        node.fake->addRule(queryRule("_update_by_query", R"({"updated":0,"version_conflicts":0,"failures":[]})"));
        node.fake->start();
        m_nodes.push_back(node);
        return node;
    }

    void startRuntimeOn(const std::vector<std::string>& hosts, const std::string& extra = {})
    {
        std::string text = "wazuh_modules.indexer_client_network_threads=1\n"
                           "wazuh_modules.indexer_client_cpu_threads=2\n"
                           "wazuh_modules.indexer_client_probe_interval_ms=200\n" +
                           extra;
        std::string json = "{\"hosts\":[";
        for (std::size_t i = 0; i < hosts.size(); ++i)
        {
            json += (i == 0 ? "\"" : ",\"") + hosts[i] + "\"";
        }
        json += "]}";
        auto source =
            indexer_client::KeyValueConfigSource::parse(text, json, indexer_client::Credentials {"admin", "admin"});
        ASSERT_TRUE(source.ok()) << source.reason;
        auto started = indexer_client::RuntimeOwner::start(indexer_client::ProcessId::Modulesd, source.value);
        ASSERT_TRUE(started.ok()) << indexer_client::toString(started.cause) << ": " << started.reason;
        m_ref = started.value;
        m_runtimeStarted = true;
    }

    /// The runtime on the nodes started so far.
    void startRuntime(const std::string& extra = {})
    {
        std::vector<std::string> hosts;
        for (const auto& node : m_nodes)
        {
            hosts.push_back(node.fake->baseUrl());
        }
        startRuntimeOn(hosts, extra);
    }

    /// The module's own bucket for `config`, tuned for a test: quick retries, a bucket whose pending
    /// ops wait long enough for the test to look at them.
    static indexer_client::BucketSpec testSpec(const inventory_sync_server_config_t& config = noOpinionConfig())
    {
        auto spec = invsync::indexer::inventoryBucketSpec(config, GLOBAL_QUOTA, 2000ms);
        spec.retry.base = 20ms;
        spec.bulk.maxAge = 60s;
        return spec;
    }

    void makeClient(const indexer_client::BucketSpec& spec, bool waitAvailable = true)
    {
        auto outcome = m_ref.client(invsync::indexer::INDEXER_CLIENT_CONSUMER, {spec});
        ASSERT_TRUE(outcome.ok()) << indexer_client::toString(outcome.cause) << ": " << outcome.reason;
        m_client = outcome.value;
        if (waitAvailable)
        {
            // The first probe round decides: until a node is Available every write answers Unavailable.
            ASSERT_TRUE(waitFor([this] { return m_client->health().anyAvailable(); })) << "no node became Available";
        }
    }

    /// Runtime on the started nodes + the module's bucket + one adapter: the common start of a test.
    Adapter& startAll(const indexer_client::BucketSpec& spec, const AdapterOptions& options)
    {
        startRuntime();
        makeClient(spec);
        return makeAdapter(options);
    }

    Adapter& makeAdapter(const AdapterOptions& options, const std::string& tag = "w0")
    {
        m_adapters.push_back(std::make_unique<Adapter>(m_client, options, m_closing, tag));
        return *m_adapters.back();
    }

    static AdapterOptions options(std::size_t capBytes,
                                  const inventory_sync_server_config_t& config = noOpinionConfig())
    {
        AdapterOptions result;
        result.capBytes = capBytes;
        result.budgets = invsync::indexer::budgets(config);
        return result;
    }

    /// Closes the client (and its adapters) and opens a fresh one with `spec` on the same runtime.
    void remakeClient(const indexer_client::BucketSpec& spec)
    {
        m_adapters.clear();
        m_client->requestClose();
        const auto closed = m_client->awaitClosed(Clock::now() + 3s);
        ASSERT_TRUE(closed.ok()) << indexer_client::toString(closed.cause) << ": " << closed.reason;
        m_client.reset();
        makeClient(spec);
    }

    std::uint64_t preservingFallbacks() const
    {
        const auto metrics = m_client->metrics();
        return metrics.buckets.empty() ? 0 : metrics.buckets.front().preservingFallbacks;
    }

    std::uint64_t charge() const
    {
        const auto metrics = m_client->metrics();
        return metrics.buckets.empty() ? 0 : metrics.buckets.front().charge;
    }

    std::uint64_t rejected(indexer_client::RejectCause cause) const
    {
        const auto metrics = m_client->metrics();
        return metrics.buckets.empty() ? 0 : metrics.buckets.front().rejected[static_cast<std::size_t>(cause)];
    }

    /// Every op of every `_bulk` the nodes received, in arrival order.
    std::vector<BulkOp> receivedOps(const Node& node) const
    {
        std::vector<BulkOp> ops;
        for (const auto& request : node.bulk->received())
        {
            ops.insert(ops.end(), request.begin(), request.end());
        }
        return ops;
    }

    /// The `source` of every op with `id`, in the order the fake received them.
    std::vector<std::string> sourcesOf(const Node& node, const std::string& id) const
    {
        std::vector<std::string> sources;
        for (const auto& op : receivedOps(node))
        {
            if (op.id && *op.id == id)
            {
                sources.push_back(op.source);
            }
        }
        return sources;
    }

    static void stage(Adapter& adapter, const std::string& id, const std::string& body)
    {
        adapter.bulkIndex(id, INDEX, body);
    }

    void TearDown() override
    {
        m_closing->store(true);
        for (auto& node : m_nodes)
        {
            node.fake->releaseHeld(); // Nothing may wait on a response the test never released.
        }
        m_adapters.clear();
        if (m_client)
        {
            if (auto writer = m_client->writer(invsync::indexer::INVENTORY_BUCKET))
            {
                writer->cancel("occ");
            }
            m_client->requestClose();
            m_client->awaitClosed(Clock::now() + 3s);
            m_client.reset();
        }
        if (m_runtimeStarted)
        {
            indexer_client::RuntimeOwner::beginShutdown(Clock::now() + 5s);
            indexer_client::RuntimeOwner::shutdown();
        }
        m_nodes.clear(); // The fakes outlive the runtime.
    }

    std::vector<Node> m_nodes;
    indexer_client::RuntimeRef m_ref;
    bool m_runtimeStarted {false};
    std::shared_ptr<indexer_client::Client> m_client;
    std::shared_ptr<std::atomic<bool>> m_closing {std::make_shared<std::atomic<bool>>(false)};
    std::vector<std::unique_ptr<Adapter>> m_adapters;
};

/// Every library cause maps to exactly one seam class, and the HTTP answer that class gets is the
/// mapping's: 503 for everything transient (Throttled included), 500 for a rejection a re-send
/// alone will not fix.
TEST_F(IndexerClientSyncAdapter, TranslatesEveryCause)
{
    using C = indexer_client::Cause;
    using S = ConnectorError::Cause;
    const std::vector<std::pair<C, S>> table {
        {C::None, S::Other},
        {C::TransportTimeout, S::Unavailable},
        {C::TransportConnect, S::Unavailable},
        {C::TransportTls, S::Unavailable},
        {C::Throttled, S::Unavailable},
        {C::PayloadTooLarge, S::DocumentRejected},
        {C::Server5xx, S::Unavailable},
        {C::Client4xx, S::DocumentRejected},
        {C::ItemRetryable, S::Unavailable},
        {C::ItemPermanent, S::DocumentRejected},
        {C::VersionConflict, S::ConflictsExhausted},
        {C::Unavailable, S::Unavailable},
        {C::QueueFull, S::Unavailable},
        {C::SubmitTimeout, S::Unavailable},
        {C::WaitTimeout, S::Unavailable},
        {C::GroupTooLarge, S::DocumentRejected},
        {C::RetryExhausted, S::RetryExhausted},
        {C::Shutdown, S::Unavailable},
        {C::ClientClosed, S::Unavailable},
        {C::Cancelled, S::Unavailable},
        {C::Reentrancy, S::Other},
        {C::PitExpired, S::Other},
        {C::PitStaleGeneration, S::Other},
        {C::NotFound, S::Other},
        {C::InvalidConfig, S::Other},
        {C::InvalidArgument, S::Other},
        {C::InvalidState, S::Other},
        {C::UsageError, S::Other},
        {C::Ambiguous, S::Other},
    };
    // Ambiguous is the last enumerator: a cause added after it is a cause without a row here.
    ASSERT_EQ(static_cast<std::size_t>(C::Ambiguous) + 1, table.size()) << "a library cause without a row";

    for (const auto& [library, seam] : table)
    {
        EXPECT_EQ(seam, invsync::indexer::translateCause(library)) << indexer_client::toString(library);
    }

    // The code each cause finally answers: the 503 set and nothing else.
    const std::vector<C> answered503 {C::Unavailable,
                                      C::Throttled,
                                      C::QueueFull,
                                      C::SubmitTimeout,
                                      C::RetryExhausted,
                                      C::TransportTimeout,
                                      C::TransportConnect,
                                      C::TransportTls,
                                      C::Server5xx,
                                      C::Shutdown,
                                      C::ClientClosed,
                                      C::Cancelled,
                                      C::WaitTimeout,
                                      C::ItemRetryable,
                                      C::VersionConflict};
    for (const auto& [library, seam] : table)
    {
        const auto expected =
            std::find(answered503.begin(), answered503.end(), library) != answered503.end() ? 503 : 500;
        EXPECT_EQ(expected, invsync::indexer::failureResponse(seam, 15).status) << indexer_client::toString(library);
    }
}

TEST_F(IndexerClientSyncAdapter, BucketSpecFromConfig)
{
    const auto spec = invsync::indexer::inventoryBucketSpec(noOpinionConfig(), GLOBAL_QUOTA, 2000ms);

    // Defaults: the v1's 10 MiB request cap, a quota that holds one bulk with headroom, 5 attempts for
    // 15 s, delays capped at 15 s, a bounded block, 409 a success, an ambiguous 5xx retried, unordered.
    EXPECT_EQ("inventory", spec.name);
    EXPECT_EQ(10 * MIB, spec.bulk.maxBytes);
    EXPECT_EQ(64 * MIB, spec.quotaBytes);
    ASSERT_TRUE(spec.retry.maxAttempts.has_value());
    EXPECT_EQ(5U, *spec.retry.maxAttempts);
    ASSERT_TRUE(spec.retry.maxDuration.has_value());
    EXPECT_EQ(15000ms, *spec.retry.maxDuration);
    EXPECT_EQ(15000ms, spec.retry.cap);
    EXPECT_EQ(indexer_client::Overflow::Kind::Block, spec.overflow.kind);
    EXPECT_EQ(2000ms, spec.overflow.blockTimeout);
    EXPECT_EQ(indexer_client::ConflictPolicy::Kind::Success, spec.onConflict.kind);
    EXPECT_EQ(indexer_client::AmbiguousPolicy::Retry, spec.onAmbiguous5xx);
    EXPECT_FALSE(spec.ordered);

    // 100 MiB: the quota grows with the request cap (cap + result reserve + 1 MiB), no warning.
    auto big = noOpinionConfig();
    big.indexer_sync_connector_max_bulk_size = static_cast<int>(100 * MIB);
    std::string warning;
    const auto bigSpec = invsync::indexer::inventoryBucketSpec(big, GLOBAL_QUOTA, 2000ms, &warning);
    EXPECT_EQ(100 * MIB, bigSpec.bulk.maxBytes);
    EXPECT_EQ(101 * MIB + invsync::indexer::RESULT_RESERVE_BYTES, bigSpec.quotaBytes);
    EXPECT_TRUE(warning.empty()) << warning;

    // A global quota of 32 MiB cannot hold that bulk: the quota is the global one, the cap is clipped
    // to fit and the operator is told.
    warning.clear();
    const auto clipped = invsync::indexer::inventoryBucketSpec(big, 32 * MIB, 2000ms, &warning);
    EXPECT_EQ(32 * MIB, clipped.quotaBytes);
    EXPECT_LT(clipped.bulk.maxBytes, 32 * MIB);
    EXPECT_LE(clipped.bulk.maxBytes + invsync::indexer::RESULT_RESERVE_BYTES, clipped.quotaBytes);
    EXPECT_FALSE(warning.empty());

    // Zero attempts and zero duration mean "no bound" for the operator: no attempt cap; the bucket's own
    // series stays under the stateful budget (15 s), never unbounded.
    auto unbounded = noOpinionConfig();
    unbounded.indexer_sync_max_retry_attempts = 0;
    unbounded.indexer_sync_max_retry_duration_seconds = 0;
    const auto unboundedSpec = invsync::indexer::inventoryBucketSpec(unbounded, GLOBAL_QUOTA, 2000ms);
    EXPECT_FALSE(unboundedSpec.retry.maxAttempts.has_value());
    ASSERT_TRUE(unboundedSpec.retry.maxDuration.has_value());
    EXPECT_EQ(15000ms, *unboundedSpec.retry.maxDuration);

    // And the runtime accepts every one of them.
    auto fake = startNode();
    startRuntime();
    for (const auto& candidate : {spec, bigSpec, unboundedSpec})
    {
        auto client = m_ref.client(invsync::indexer::INDEXER_CLIENT_CONSUMER, {candidate});
        EXPECT_TRUE(client.ok()) << indexer_client::toString(client.cause) << ": " << client.reason;
        if (client.value)
        {
            client.value->requestClose();
            client.value->awaitClosed(Clock::now() + 3s);
        }
    }
}

TEST_F(IndexerClientSyncAdapter, Budgets)
{
    // Defaults and "0 = no bound": 18 s for a /stateful batch (under remoted's 20 s window), 70 s for a
    // whole-agent deletion; a long operator duration only moves the deletion, up to 540 s.
    for (const int seconds : {-1, 0})
    {
        auto config = noOpinionConfig();
        config.indexer_sync_max_retry_duration_seconds = seconds;
        const auto result = invsync::indexer::budgets(config);
        EXPECT_EQ(18000ms, result.stateful) << seconds;
        EXPECT_EQ(70000ms, result.deletion) << seconds;
        EXPECT_EQ(15000ms, result.statefulRetry) << seconds;
    }

    auto longDuration = noOpinionConfig();
    longDuration.indexer_sync_max_retry_duration_seconds = 3600;
    const auto longBudgets = invsync::indexer::budgets(longDuration);
    EXPECT_EQ(18000ms, longBudgets.stateful);
    EXPECT_EQ(540000ms, longBudgets.deletion);

    // The retry series always ends 3 s before its budget, so a by-query's ConflictsExhausted arrives
    // before the deadline: 15 s with a duration of 30 s and with none.
    for (const int seconds : {30, 0})
    {
        auto config = noOpinionConfig();
        config.indexer_sync_max_retry_duration_seconds = seconds;
        const auto spec = invsync::indexer::inventoryBucketSpec(config, GLOBAL_QUOTA, 2000ms);
        ASSERT_TRUE(spec.retry.maxDuration.has_value());
        EXPECT_EQ(15000ms, *spec.retry.maxDuration) << seconds;
        EXPECT_EQ(15000ms, invsync::indexer::budgets(config).statefulRetry) << seconds;
    }
}

TEST_F(IndexerClientSyncAdapter, ChunkCapIsEightyPercentOfTheQuotaPerLane)
{
    EXPECT_EQ(209715U, invsync::indexer::chunkCap(1 * MIB, 2)); // 0.8 * 1 MiB / (2 * 2)
    EXPECT_EQ(1U, invsync::indexer::chunkCap(0, 4));
    EXPECT_EQ(invsync::indexer::chunkCap(1 * MIB, 1), invsync::indexer::chunkCap(1 * MIB, 0))
        << "no lanes counts as one";
}

TEST_F(IndexerClientSyncAdapter, AvailabilityIsAnyUsable)
{
    // A throttled node is usable: the lenient aggregate keeps the sync endpoint admitting.
    startNode(BulkScript::items(), /*throttled=*/true);
    startRuntime();
    makeClient(testSpec(), /*waitAvailable=*/false);
    ASSERT_TRUE(waitFor(
        [this]
        {
            const auto view = m_client->health();
            return !view.nodes.empty() && view.nodes.front().state == indexer_client::HealthView::NodeState::Throttled;
        }))
        << "the node never became Throttled";
    auto& adapter = makeAdapter(options(1 * MIB));
    EXPECT_TRUE(adapter.isAvailable());
}

TEST_F(IndexerClientSyncAdapter, AvailabilityIsFalseWithEveryNodeDown)
{
    startRuntimeOn({"http://127.0.0.1:" + std::to_string(closedPort())});
    makeClient(testSpec(), /*waitAvailable=*/false);
    auto& adapter = makeAdapter(options(1 * MIB));
    std::this_thread::sleep_for(500ms); // At least one probe round has failed.
    EXPECT_FALSE(adapter.isAvailable());
}

// ---- Session results ----------------------------------------------------------------

TEST_F(IndexerClientSyncAdapter, SessionRangesMapToResults)
{
    // Three sessions of two ops; the indexer rejects the first op of the second (position 2 of the bulk).
    auto node = startNode(BulkScript::items({{2, BulkItem::failed(400, "mapper_parsing_exception", "bad field")}}));
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    for (int session = 0; session < 3; ++session)
    {
        for (int op = 0; op < 2; ++op)
        {
            stage(adapter, "s" + std::to_string(session) + "-" + std::to_string(op), document('a'));
        }
        adapter.endSession();
    }
    const auto outcomes = adapter.flushSessions(3);

    ASSERT_EQ(3U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    EXPECT_FALSE(outcomes[1].ok);
    EXPECT_EQ(ConnectorError::Cause::DocumentRejected, outcomes[1].cause);
    EXPECT_FALSE(outcomes[1].reason.empty());
    EXPECT_TRUE(outcomes[2].ok) << outcomes[2].reason;
    EXPECT_EQ(6U, receivedOps(node).size());
}

TEST_F(IndexerClientSyncAdapter, SessionRangesMapToResultsWhenASessionSpansChunks)
{
    // Chunks of two ops: [a, b0] [b1, b2] [c]; the second session is split between the first two chunks
    // and the indexer rejects the first op of the SECOND chunk, which is the second session's. Each upsert of a
    // 1008-byte body is estimated at 4196 B (3186 + _id + body, the preserving form), so a 10000-byte cap holds
    // two (8392) and never three (12588).
    auto node = startNode();
    node.bulk->push(BulkScript::items());
    node.bulk->push(BulkScript::items({{0, BulkItem::failed(400, "mapper_parsing_exception", "bad field")}}));
    auto& adapter = startAll(testSpec(), options(10000));

    stage(adapter, "a", document('a', 1000));
    adapter.endSession();
    for (const auto* id : {"b0", "b1", "b2"})
    {
        stage(adapter, id, document('b', 1000));
    }
    adapter.endSession();
    stage(adapter, "c", document('c', 1000));
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(3);

    ASSERT_EQ(3U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    EXPECT_FALSE(outcomes[1].ok);
    EXPECT_EQ(ConnectorError::Cause::DocumentRejected, outcomes[1].cause);
    EXPECT_TRUE(outcomes[2].ok) << outcomes[2].reason;
    std::vector<std::size_t> cuts;
    for (const auto& request : node.bulk->received())
    {
        cuts.push_back(request.size());
    }
    EXPECT_EQ((std::vector<std::size_t> {2, 2, 1}), cuts) << "the second session really spanned chunks";
}

// ---- Version conflicts of the upserts, plain and versioned: the update op retries -----------------------

namespace
{
    /// The bodies of every `_bulk` the node received, in arrival order.
    std::vector<std::string> bulkBodies(const FakeIndexer& fake)
    {
        std::vector<std::string> bodies;
        for (const auto& request : fake.requests())
        {
            if (request.path.size() >= 6 && request.path.compare(request.path.size() - 6, 6, "/_bulk") == 0)
            {
                bodies.push_back(request.body);
            }
        }
        return bodies;
    }
} // namespace

TEST_F(IndexerClientSyncAdapter, OnlyAVersionedUpsertAskedToSkipCarriesTheSkipRequest)
{
    auto node = startNode();
    auto& adapter = startAll(testSpec(), options(1 * MIB));
    // The write keeps the stored annotation either way; only the one asked to skip tells the script so.
    const std::string skipping {R"("skip":true)"};

    adapter.bulkIndex("w", INDEX, document('w'), "7", UnchangedDocument::Write);
    adapter.endSession();
    ASSERT_TRUE(adapter.flushSessions(1).at(0).ok);
    adapter.bulkIndex("s", INDEX, document('s'), "7", UnchangedDocument::Skip);
    adapter.endSession();
    ASSERT_TRUE(adapter.flushSessions(1).at(0).ok);

    const auto bodies = bulkBodies(*node.fake);
    ASSERT_EQ(2U, bodies.size());
    EXPECT_EQ(std::string::npos, bodies[0].find(skipping)) << bodies[0];
    EXPECT_NE(std::string::npos, bodies[1].find(skipping)) << bodies[1];
    EXPECT_NE(std::string::npos, bodies[1].find(R"("paths":[["wazuh","case"]])")) << bodies[1];
}

// Both upserts are scripted updates carrying retry_on_conflict 5; the delete keeps its plain line.
TEST_F(IndexerClientSyncAdapter, EveryUpsertCarriesRetryOnConflict)
{
    auto node = startNode();
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    adapter.bulkIndex("v", INDEX, document('v'), "7", UnchangedDocument::Write);
    stage(adapter, "i", document('i'));
    adapter.bulkDelete("d", INDEX);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    const auto bodies = bulkBodies(*node.fake);
    ASSERT_EQ(1U, bodies.size());
    for (const auto* id : {"v", "i"})
    {
        const std::string update = std::string(R"({"update":{"_index":")") + INDEX + R"(","_id":")" + id +
                                   R"(","retry_on_conflict":5}})" + "\n";
        EXPECT_NE(std::string::npos, bodies[0].find(update)) << bodies[0];
    }
    EXPECT_EQ(std::string::npos, bodies[0].find(R"({"index":)")) << bodies[0];
    EXPECT_NE(std::string::npos, bodies[0].find(std::string(R"({"delete":{"_index":")") + INDEX + R"(","_id":"d"}})"))
        << bodies[0];
    std::size_t carriers {0};
    for (auto at = bodies[0].find("retry_on_conflict"); at != std::string::npos;
         at = bodies[0].find("retry_on_conflict", at + 1))
    {
        ++carriers;
    }
    EXPECT_EQ(2U, carriers) << "both update lines and only them carry retry_on_conflict: " << bodies[0];
}

TEST_F(IndexerClientSyncAdapter, ConflictOnTheVersionedUpsertIsSentAgain)
{
    // The indexer still answers 409 after its own retry_on_conflict: the value is sent again, never reported stored.
    auto node = startNode();
    node.bulk->push(BulkScript::items({{0, BulkItem::conflict()}}));
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    adapter.bulkIndex("K", INDEX, R"({"v":"A"})", "7", UnchangedDocument::Write);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    EXPECT_EQ(2U, sourcesOf(node, "K").size()) << "the conflicted update was not sent again";
}

TEST_F(IndexerClientSyncAdapter, PersistentConflictOnTheVersionedUpsertFailsTheSession)
{
    // Every attempt conflicts: the conflict-requeue cap (CONFLICT_REQUEUE_CAP, 3) ends it before the bucket's
    // default 5 attempts, so at the defaults the upsert is sent 4 times and the session fails (the agent re-sends
    // it) instead of being answered as stored.
    auto node = startNode(BulkScript::all(BulkItem::conflict()));
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    adapter.bulkIndex("K", INDEX, R"({"v":"A"})", "7", UnchangedDocument::Write);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_EQ(ConnectorError::Cause::RetryExhausted, outcomes[0].cause) << outcomes[0].reason;
    EXPECT_EQ(4U, sourcesOf(node, "K").size()) << "one send and 3 conflict requeues";
}

TEST_F(IndexerClientSyncAdapter, DeleteStaysPlainAndSuccess)
{
    // A `delete` stays a plain line and answered 409 keeps the bucket's Success policy: done, sent once.
    auto node = startNode(BulkScript::all(BulkItem::conflict()));
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    adapter.bulkDelete("d", INDEX);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    const auto bodies = bulkBodies(*node.fake);
    ASSERT_EQ(1U, bodies.size());
    EXPECT_EQ(std::string(R"({"delete":{"_index":")") + INDEX + R"(","_id":"d"}})" + "\n", bodies[0]);
    EXPECT_EQ(1U, receivedOps(node).size());
}

// ---- Every upsert keeps the stored annotation: the preserving wire ------------------------------------------------

TEST_F(IndexerClientSyncAdapter, PlainUpsertIsPreservingUpdate)
{
    // The whole request, byte for byte: an `update` retried 5 times by the indexer on a conflict, the closed
    // preserving script (frozen copy), the one path it keeps, the document once and an empty upsert.
    auto node = startNode();
    auto& adapter = startAll(testSpec(), options(1 * MIB));
    const std::string doc {R"({"package":{"name":"vim"},"wazuh":{"agent":{"id":"001"}}})"};

    stage(adapter, "p", doc);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    const auto bodies = bulkBodies(*node.fake);
    ASSERT_EQ(1U, bodies.size());
    EXPECT_EQ(preservingLines("p", doc), bodies[0]);
}

TEST_F(IndexerClientSyncAdapter, VersionedUpsertIsPreservingUpdate)
{
    // The versioned form: the guarded preserving script with the envelope version as params.doc_version.
    auto node = startNode();
    auto& adapter = startAll(testSpec(), options(1 * MIB));
    const std::string doc {R"({"package":{"name":"vim"},"state":{"document_version":7}})"};

    adapter.bulkIndex("v", INDEX, doc, "7", UnchangedDocument::Write);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    const auto bodies = bulkBodies(*node.fake);
    ASSERT_EQ(1U, bodies.size());
    EXPECT_EQ(preservingLines("v", doc, "7"), bodies[0]);
}

TEST_F(IndexerClientSyncAdapter, PlainPreservingEstimateMatchesCharge)
{
    startNode();
    startRuntime();
    makeClient(testSpec());
    const auto doc = document('p', 2000);

    // What the library charges for one plain upsert, read while its group is still open.
    std::uint64_t perOp {0};
    {
        auto& lone = makeAdapter(options(1 * MIB));
        lone.bulkIndex("g0", INDEX, doc);
        ASSERT_TRUE(waitFor([this] { return charge() > 0; }));
        perOp = charge();
        lone.discard();
        m_adapters.clear();
        ASSERT_TRUE(waitFor([this] { return charge() == 0; })) << "the abandoned group never returned its reserve";
    }
    auto plainOp = upsertOp("g0", doc);
    plainOp.mode = indexer_client::WriteMode {};
    const auto plainEstimate = indexer_client::estimateCharge(plainOp, invsync::indexer::RESULT_RESERVE_BYTES);
    const auto preservingEstimate =
        indexer_client::estimateCharge(upsertOp("g0", doc), invsync::indexer::RESULT_RESERVE_BYTES);
    EXPECT_GE(preservingEstimate, perOp) << "the estimate is below what the library charges";
    EXPECT_GT(perOp, plainEstimate) << "a plain upsert is charged as a script, above a plain `index`";

    // The adapter cuts by the preserving estimate: with a cap between two plain and two preserving estimates (wire
    // and quota far away) two equal upserts take a chunk each. Estimated as plain `index` lines they would share one.
    auto node = m_nodes.front();
    auto& adapter = makeAdapter(options(plainEstimate + preservingEstimate));
    stage(adapter, "g1", doc);
    stage(adapter, "g2", doc);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    std::vector<std::size_t> cuts;
    for (const auto& request : node.bulk->received())
    {
        cuts.push_back(request.size());
    }
    EXPECT_EQ((std::vector<std::size_t> {1, 1}), cuts) << "the chunk was cut by a plain `index` estimate";
}

TEST_F(IndexerClientSyncAdapter, ConflictOnPlainUpsertIsSentAgain)
{
    // An unversioned upsert answered 409 after the indexer's own retries is sent again, never reported stored.
    auto node = startNode();
    node.bulk->push(BulkScript::items({{0, BulkItem::conflict()}}));
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    stage(adapter, "K", R"({"v":"A"})");
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    EXPECT_EQ(2U, sourcesOf(node, "K").size()) << "the conflicted update was not sent again";
}

TEST_F(IndexerClientSyncAdapter, PersistentConflictFailsTheSession)
{
    // Unlimited attempts, so only the conflict cap ends it: each upsert (session 0 plain, session 1 versioned) is
    // sent once and requeued 3 times, 4 sends, then its session fails RetryExhausted. Eight requests answer 409 for
    // every item; the indexer would accept the ninth, which an uncapped upsert would reach and report stored.
    auto node = startNode();
    for (int i = 0; i < 8; ++i)
    {
        node.bulk->push(BulkScript::all(BulkItem::conflict()));
    }
    auto config = noOpinionConfig();
    config.indexer_sync_max_retry_attempts = 0;
    auto& adapter = startAll(testSpec(config), options(1 * MIB, config));

    stage(adapter, "P", R"({"v":"A"})");
    adapter.endSession();
    adapter.bulkIndex("V", INDEX, R"({"v":"B"})", "7", UnchangedDocument::Write);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(2);

    ASSERT_EQ(2U, outcomes.size());
    for (std::size_t i = 0; i < outcomes.size(); ++i)
    {
        EXPECT_FALSE(outcomes[i].ok) << "session " << i;
        EXPECT_EQ(ConnectorError::Cause::RetryExhausted, outcomes[i].cause)
            << "session " << i << ": " << outcomes[i].reason;
    }
    EXPECT_EQ(4U, sourcesOf(node, "P").size()) << "the plain upsert: one send and 3 conflict requeues";
    EXPECT_EQ(4U, sourcesOf(node, "V").size()) << "the versioned upsert: one send and 3 conflict requeues";
}

TEST_F(IndexerClientSyncAdapter, PersistentConflictAttemptsBiteFirst)
{
    // Two attempts are fewer than the conflict cap allows: the bucket's attempts end it first.
    auto node = startNode(BulkScript::all(BulkItem::conflict()));
    auto config = noOpinionConfig();
    config.indexer_sync_max_retry_attempts = 2;
    auto& adapter = startAll(testSpec(config), options(1 * MIB, config));

    stage(adapter, "K", R"({"v":"A"})");
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_EQ(ConnectorError::Cause::RetryExhausted, outcomes[0].cause) << outcomes[0].reason;
    EXPECT_EQ(2U, sourcesOf(node, "K").size());
}

TEST_F(IndexerClientSyncAdapter, MixedChunkOnlyConflictingSessionFails)
{
    // Three sessions of one upsert each share a chunk; only the second session's item keeps answering 409. It alone
    // is sent again, 3 times, then its session fails; its neighbours are stored.
    auto node = startNode();
    node.bulk->push(BulkScript::items({{1, BulkItem::conflict()}}));
    for (int i = 0; i < 3; ++i)
    {
        node.bulk->push(BulkScript::items({{0, BulkItem::conflict()}}));
    }
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    for (const auto* id : {"m0", "m1", "m2"})
    {
        stage(adapter, id, document('m'));
        adapter.endSession();
    }
    const auto outcomes = adapter.flushSessions(3);

    ASSERT_EQ(3U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    EXPECT_FALSE(outcomes[1].ok);
    EXPECT_EQ(ConnectorError::Cause::RetryExhausted, outcomes[1].cause) << outcomes[1].reason;
    EXPECT_TRUE(outcomes[2].ok) << outcomes[2].reason;
    const auto requests = node.bulk->received();
    ASSERT_EQ(4U, requests.size()) << "the first request and exactly 3 resends";
    EXPECT_EQ(3U, requests[0].size());
    for (std::size_t i = 1; i < requests.size(); ++i)
    {
        ASSERT_EQ(1U, requests[i].size()) << "resend " << i;
        ASSERT_TRUE(requests[i][0].id.has_value());
        EXPECT_EQ("m1", *requests[i][0].id) << "resend " << i;
    }
}

TEST_F(IndexerClientSyncAdapter, CancelDuringConflictRequeue)
{
    // The 409 parks the upsert in the retry lane for a fixed 1 s (no jitter), longer than the batch: the batch
    // expires, cancels it there, its charge goes back and it is never sent again.
    auto node = startNode();
    node.bulk->push(BulkScript::items({{0, BulkItem::conflict()}}));
    auto spec = testSpec();
    spec.retry.base = 1000ms;
    spec.retry.cap = 1000ms;
    spec.retry.jitter = 0;
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 300ms;
    opts.budgets.statefulRetry = 300ms;
    auto& adapter = startAll(spec, opts);
    const auto bucketMetrics = [this]
    {
        return m_client->metrics().buckets.front();
    };

    stage(adapter, "K", R"({"v":"A"})");
    adapter.endSession();
    auto flushed = std::async(std::launch::async, [&adapter] { return adapter.flushSessions(1); });
    EXPECT_TRUE(waitFor(
        [&]
        {
            return bucketMetrics().retries[static_cast<std::size_t>(indexer_client::RetryCause::VersionConflict)] == 1;
        }))
        << "the 409 never entered the retry lane";
    const auto outcomes = flushed.get();

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[0].cause) << outcomes[0].reason;
    EXPECT_TRUE(waitFor(
        [&] { return bucketMetrics().dropped[static_cast<std::size_t>(indexer_client::DropCause::Cancelled)] == 1; }))
        << "the parked upsert was never counted as cancelled";
    EXPECT_TRUE(waitFor([&] { return bucketMetrics().retainedBytes == 0; })) << "the cancelled upsert kept its payload";
    EXPECT_EQ(invsync::indexer::AbandonedWrite::Settled, adapter.settleAbandoned());
    EXPECT_EQ(0U, charge()) << "the abandoned result kept its reserve";
    std::this_thread::sleep_for(1200ms); // Past the parked op's 1 s backoff.
    EXPECT_EQ(1U, sourcesOf(node, "K").size()) << "the cancelled upsert was sent again";
}

// ---- The bulk cap boundary: a plain upsert may fall back, a versioned one never does ---------------------------

namespace
{
    enum class Boundary
    {
        AtCap,
        OneOver
    };
} // namespace

class IndexerClientSyncAdapterBoundary : public IndexerClientSyncAdapter
{
protected:
    /// Stages `version`'s upsert of a 4008-byte body once on a client with the default spec to measure its NDJSON
    /// request, then again on a fresh client whose `bulk.maxBytes` is that size (AtCap) or one byte less (OneOver);
    /// the chunk cap and the quota stay far away. Returns the second batch's outcome; `m_scripted` keeps the size.
    SessionOutcome stageAtBoundary(const std::string& version, Boundary boundary)
    {
        m_node = startNode();
        startRuntime();
        makeClient(testSpec());
        {
            auto& probe = makeAdapter(options(1 * MIB));
            stageUpsert(probe, version);
            probe.endSession();
            const auto probed = probe.flushSessions(1);
            EXPECT_TRUE(probed.size() == 1 && probed[0].ok)
                << "the probe was not stored: " << (probed.empty() ? std::string {} : probed[0].reason);
            const auto bodies = bulkBodies(*m_node.fake);
            EXPECT_EQ(1U, bodies.size());
            m_scripted = bodies.empty() ? 0 : bodies.front().size();
            EXPECT_EQ(preservingLines("b", m_doc, version).size(), m_scripted);
        }
        auto spec = testSpec();
        spec.bulk.maxBytes = boundary == Boundary::AtCap ? m_scripted : m_scripted - 1;
        remakeClient(spec);
        auto& adapter = makeAdapter(options(1 * MIB));
        stageUpsert(adapter, version);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        EXPECT_EQ(1U, outcomes.size());
        return outcomes.empty() ? SessionOutcome {} : outcomes.front();
    }

    void stageUpsert(Adapter& adapter, const std::string& version)
    {
        if (version.empty())
        {
            adapter.bulkIndex("b", INDEX, m_doc);
        }
        else
        {
            adapter.bulkIndex("b", INDEX, m_doc, version, UnchangedDocument::Write);
        }
    }

    Node m_node;
    std::size_t m_scripted {0};
    const std::string m_doc {document('b', 4000)};
};

TEST_F(IndexerClientSyncAdapterBoundary, PlainUpsertAtCapStaysScripted)
{
    const auto outcome = stageAtBoundary({}, Boundary::AtCap);

    EXPECT_TRUE(outcome.ok) << outcome.reason;
    const auto bodies = bulkBodies(*m_node.fake);
    ASSERT_EQ(2U, bodies.size());
    EXPECT_EQ(preservingLines("b", m_doc), bodies[1]);
    EXPECT_EQ(0U, preservingFallbacks());
}

TEST_F(IndexerClientSyncAdapterBoundary, PlainUpsertOneOverFallsBackPlain)
{
    // One byte over the cap as a script, far under it as a plain `index`: written plain (the annotation is not kept
    // on this write), stored, counted once.
    const auto outcome = stageAtBoundary({}, Boundary::OneOver);

    EXPECT_TRUE(outcome.ok) << outcome.reason;
    const auto bodies = bulkBodies(*m_node.fake);
    ASSERT_EQ(2U, bodies.size());
    EXPECT_EQ(std::string(R"({"index":{"_index":")") + INDEX + R"(","_id":"b"}})" + "\n" + m_doc + "\n", bodies[1]);
    EXPECT_EQ(1U, preservingFallbacks());
}

TEST_F(IndexerClientSyncAdapterBoundary, VersionedUpsertAtCapStaysScripted)
{
    const auto outcome = stageAtBoundary("7", Boundary::AtCap);

    EXPECT_TRUE(outcome.ok) << outcome.reason;
    const auto bodies = bulkBodies(*m_node.fake);
    ASSERT_EQ(2U, bodies.size());
    EXPECT_EQ(preservingLines("b", m_doc, "7"), bodies[1]);
    EXPECT_EQ(0U, preservingFallbacks());
}

TEST_F(IndexerClientSyncAdapterBoundary, VersionedUpsertOverCapIsRefused)
{
    // A versioned upsert never falls back to a plain write (it would lose the version guard): refused, never sent.
    const auto outcome = stageAtBoundary("7", Boundary::OneOver);

    EXPECT_FALSE(outcome.ok);
    EXPECT_EQ(ConnectorError::Cause::DocumentRejected, outcome.cause) << outcome.reason;
    EXPECT_EQ(1U, bulkBodies(*m_node.fake).size()) << "only the probe reached the indexer";
    EXPECT_EQ(0U, preservingFallbacks());
}

TEST_F(IndexerClientSyncAdapter, AddRefusalFailsOnlyItsSession)
{
    // A small bucket whose room is almost all taken by other writers' held ops: the first and the last
    // session's small op fit, the middle session's large one is refused by the library (QueueFull or
    // SubmitTimeout). The refusal is that session's result, not an exception, and it spares the others.
    auto node = startNode(BulkScript::items().held());
    auto spec = testSpec();
    spec.quotaBytes = 32 * 1024;
    spec.bulk.maxBytes = 16 * 1024;
    spec.overflow.blockTimeout = 200ms;
    auto& adapter = startAll(spec, options(1 * MIB));

    auto writer = m_client->writer(invsync::indexer::INVENTORY_BUCKET);
    ASSERT_NE(nullptr, writer);
    // Each occupant charges 4126 B; an upsert of a 108-byte body charges 2936 B as a script (2823 + _id + body) and
    // the 8008-byte one 10838 B. Room left in (6374, 10500]: both small ones fit, the large one never does.
    for (int i = 0; charge() < spec.quotaBytes - 10500; ++i)
    {
        indexer_client::Op occupant;
        occupant.index = INDEX;
        occupant.id = "occ-" + std::to_string(i);
        occupant.body = document('o', 2000);
        occupant.tag = "occ";
        ASSERT_TRUE(writer->post(std::move(occupant)).accepted);
    }

    stage(adapter, "first", document('a', 100));
    adapter.endSession();
    EXPECT_NO_THROW(stage(adapter, "refused", document('b', 8000)));
    adapter.endSession();
    stage(adapter, "last", document('c', 100));
    adapter.endSession();

    node.fake->releaseHeld();
    const auto outcomes = adapter.flushSessions(3);

    ASSERT_EQ(3U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    EXPECT_FALSE(outcomes[1].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[1].cause) << outcomes[1].reason;
    EXPECT_TRUE(outcomes[2].ok) << outcomes[2].reason;
}

// ---- Chunking against the quota -----------------------------------------------------

// The cuts of a fixed sequence (index, delete and versioned ops, one `_id` that escapes) under a fixed
// cap. Pinned on the adapter's own chunkCap/estimateCharge before they moved to indexer_client/chunking.hpp; the
// extraction keeps them. Each committed chunk is one `_bulk`. Both upserts are preserving: an unversioned one is
// estimated at 3186 + _id + body, a versioned one at 3187 + _id + body (one version digit), a delete at 2143 + _id;
// under 15500 B that gives {5, 4, 4, 5, 4, 2}.
TEST_F(IndexerClientSyncAdapter, CharacterizationChunkCuts)
{
    auto node = startNode();
    auto& adapter = startAll(testSpec(), options(15500));

    for (int i = 0; i < 24; ++i)
    {
        const auto id = (i == 7 ? std::string {"c\""} : std::string {"c"}) + (i < 10 ? "0" : "") + std::to_string(i);
        switch (i % 3)
        {
            case 0: adapter.bulkIndex(id, INDEX, document('a', 200 + static_cast<std::size_t>(i) * 50)); break;
            case 1: adapter.bulkDelete(id, INDEX); break;
            default: adapter.bulkIndex(id, INDEX, document('v', 300), "7", UnchangedDocument::Write); break;
        }
    }
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);
    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;

    std::vector<std::size_t> cuts;
    for (const auto& request : node.bulk->received())
    {
        cuts.push_back(request.size());
    }
    EXPECT_EQ((std::vector<std::size_t> {5, 4, 4, 5, 4, 2}), cuts);
}

TEST_F(IndexerClientSyncAdapter, ReservesDoNotStarveBatch)
{
    // A 1 MiB bucket and two lanes; the ops' result reserves alone (2 048 B each) add up to over three
    // times the quota. Chunks of at most the lane's share, one unresolved at a time, keep it flowing.
    startNode();
    auto spec = testSpec();
    spec.quotaBytes = 1 * MIB;
    spec.bulk.maxBytes = 512 * 1024;
    auto& adapter = startAll(spec, options(invsync::indexer::chunkCap(1 * MIB, 2)));

    std::atomic<bool> running {true};
    std::atomic<std::uint64_t> peak {0};
    std::thread sampler {[&]
                         {
                             while (running.load())
                             {
                                 const auto now = charge();
                                 auto seen = peak.load();
                                 while (now > seen && !peak.compare_exchange_weak(seen, now))
                                 {
                                 }
                                 std::this_thread::sleep_for(1ms);
                             }
                         }};

    constexpr int SESSIONS {16};
    constexpr int OPS_PER_SESSION {100};
    for (int session = 0; session < SESSIONS; ++session)
    {
        for (int op = 0; op < OPS_PER_SESSION; ++op)
        {
            stage(adapter, "s" + std::to_string(session) + "-" + std::to_string(op), document('a'));
        }
        adapter.endSession();
    }
    const auto outcomes = adapter.flushSessions(SESSIONS);
    running.store(false);
    sampler.join();

    ASSERT_EQ(static_cast<std::size_t>(SESSIONS), outcomes.size());
    for (std::size_t i = 0; i < outcomes.size(); ++i)
    {
        EXPECT_TRUE(outcomes[i].ok) << "session " << i << ": " << outcomes[i].reason;
    }
    EXPECT_GE(static_cast<std::uint64_t>(SESSIONS) * OPS_PER_SESSION * invsync::indexer::RESULT_RESERVE_BYTES, 3 * MIB);
    EXPECT_EQ(0U, rejected(indexer_client::RejectCause::SubmitTimeout));
    EXPECT_LE(peak.load(), spec.quotaBytes * 8 / 10) << "the bucket was driven past 0.8 of its quota";
}

TEST_F(IndexerClientSyncAdapter, VersionedEstimateMatchesCharge)
{
    startNode();
    startRuntime();
    makeClient(testSpec());

    // What the library charges for one versioned op (payload as encoded + result reserve), read while
    // its group is still open.
    std::uint64_t perOp {0};
    {
        auto& lone = makeAdapter(options(1 * MIB));
        lone.bulkIndex("probe", INDEX, document('v', 2000), "7", UnchangedDocument::Write);
        ASSERT_TRUE(waitFor([this] { return charge() > 0; }));
        perOp = charge();
        lone.discard();
        m_adapters.clear();
        ASSERT_TRUE(waitFor([this] { return charge() == 0; })) << "the abandoned group never returned its reserve";
    }
    // The preserving form carries the 2008-byte body once (params.doc, an empty upsert) plus the script.
    ASSERT_GT(perOp, 2008U + invsync::indexer::RESULT_RESERVE_BYTES) << "the body and the script are charged";
    ASSERT_LT(perOp, 2U * 2008U + invsync::indexer::RESULT_RESERVE_BYTES) << "the body travels once";

    // With a cap of 3.5 ops the adapter must cut after three: an estimate below the real charge would let
    // a fourth in, and a chunk would pass its cap. One chunk is one `_bulk` here (one unresolved at a time).
    // estimateCharge of one of these ops (IndexVersionedScript + ReplacePreserving, scripted form only):
    // action frame 64 + index 31 + id (2 for v0-v9, 3 for v10-v11) + reserve 2048 + preserving frame 1024
    // + version 1 + framed paths 19 + body 2008 = 5197 (or 5198). Three fit under the cap, a fourth never
    // does, so twelve ops cut exactly {3,3,3,3}.
    const auto cap = perOp * 7 / 2;
    const auto shortEstimate = indexer_client::estimateCharge(upsertOp("v0", document('v', 2000), "7"),
                                                              invsync::indexer::RESULT_RESERVE_BYTES);
    const auto longEstimate = indexer_client::estimateCharge(upsertOp("v10", document('v', 2000), "7"),
                                                             invsync::indexer::RESULT_RESERVE_BYTES);
    ASSERT_EQ(5197U, shortEstimate);
    ASSERT_EQ(5198U, longEstimate);
    ASSERT_LE(3U * longEstimate, cap) << "three ops must fit under the cap";
    ASSERT_GT(4U * shortEstimate, cap) << "a fourth op must never fit";
    auto node = m_nodes.front();
    auto& adapter = makeAdapter(options(cap));
    for (int i = 0; i < 12; ++i)
    {
        adapter.bulkIndex("v" + std::to_string(i), INDEX, document('v', 2000), "7", UnchangedDocument::Write);
    }
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    std::vector<std::size_t> cuts;
    for (const auto& request : node.bulk->received())
    {
        cuts.push_back(request.size());
    }
    EXPECT_EQ((std::vector<std::size_t> {3, 3, 3, 3}), cuts) << "the cuts do not follow estimateCharge";
}

TEST_F(IndexerClientSyncAdapter, OpLargerThanCapGoesAlone)
{
    // A small upsert (108-byte body) is estimated at 3301 B, the big one (6008 bytes) at 9197 B: under a 7000-byte
    // cap two small ones share a chunk and the big one, above the cap, goes alone.
    auto node = startNode();
    auto& adapter = startAll(testSpec(), options(7000));

    stage(adapter, "small-1", document('a', 100));
    stage(adapter, "small-2", document('c', 100));
    stage(adapter, "big", document('b', 6000));
    stage(adapter, "small-3", document('d', 100));
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    std::vector<std::size_t> cuts;
    for (const auto& request : node.bulk->received())
    {
        cuts.push_back(request.size());
    }
    EXPECT_EQ((std::vector<std::size_t> {2, 1, 1}), cuts)
        << "small adjacent ops share a chunk; the op above the cap must not share one";
}

TEST_F(IndexerClientSyncAdapter, BlockTimeoutIsUnavailable)
{
    // The cap is forced past half the quota, which the production cap formula never does: the committed
    // chunk keeps the room (the fake holds it), the next one cannot grow and the add gives up at the
    // bucket's block timeout. Each upsert (1008-byte body) is estimated at 4196 B and charged 3833 B: a 13 KiB cap
    // takes three per chunk (11499 B held), the quota's remaining 4885 B take one more and the fifth blocks.
    startNode(BulkScript::items().held());
    auto spec = testSpec();
    spec.quotaBytes = 16 * 1024;
    spec.bulk.maxBytes = 8 * 1024;
    spec.overflow.blockTimeout = 200ms;
    auto opts = options(13 * 1024);
    opts.budgets.stateful = 3000ms;
    auto& adapter = startAll(spec, opts);

    const auto started = Clock::now();
    for (int i = 0; i < 8; ++i)
    {
        EXPECT_NO_THROW(stage(adapter, "k" + std::to_string(i), document('a', 1000)));
    }
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[0].cause) << outcomes[0].reason;
    EXPECT_EQ(1U, rejected(indexer_client::RejectCause::SubmitTimeout))
        << "the add gave up at the block timeout, not at the batch deadline";
    EXPECT_LT(millisSince(started), 5000);
}

// ---- Per-key order and the abandoned chunk -------------------------------------------

TEST_F(IndexerClientSyncAdapter, RepeatedKeyWaitsRetry)
{
    // The same (index, _id) in two sessions of one batch; the indexer answers the first with a 429 item,
    // which the library retries. The second K must not leave before the first one resolved.
    auto node = startNode();
    node.bulk->push(BulkScript::items({{0, BulkItem::rejected()}}));
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    stage(adapter, "K", R"({"v":"A"})");
    adapter.endSession();
    stage(adapter, "K", R"({"v":"B"})");
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(2);

    ASSERT_EQ(2U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    EXPECT_TRUE(outcomes[1].ok) << outcomes[1].reason;
    const std::vector<std::string> expected {
        preservingSource(R"({"v":"A"})"), preservingSource(R"({"v":"A"})"), preservingSource(R"({"v":"B"})")};
    EXPECT_EQ(expected, sourcesOf(node, "K")) << "the older write of a key reached the indexer after the newer one";
}

TEST_F(IndexerClientSyncAdapter, GiveUpNeverReordersKey)
{
    // The first batch gives up while the indexer holds its write of K. A later session of K waits for that
    // write to resolve instead of overtaking it.
    auto node = startNode(BulkScript::items().held());
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 1000ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(testSpec(), opts);

    stage(adapter, "K", R"({"v":"A"})");
    adapter.endSession();
    const auto first = adapter.flushSessions(1);
    ASSERT_EQ(1U, first.size());
    EXPECT_FALSE(first[0].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, first[0].cause);

    Clock::time_point releasedAt;
    std::thread releaser {[&]
                          {
                              std::this_thread::sleep_for(400ms);
                              releasedAt = Clock::now();
                              node.fake->releaseHeld();
                          }};
    stage(adapter, "K", R"({"v":"B"})");
    adapter.endSession();
    const auto second = adapter.flushSessions(1);
    releaser.join();

    ASSERT_EQ(1U, second.size());
    EXPECT_TRUE(second[0].ok) << second[0].reason;
    bool sawNewer {false};
    for (const auto& request : node.fake->requests())
    {
        if (request.path.size() >= 6 && request.path.compare(request.path.size() - 6, 6, "/_bulk") == 0 &&
            request.body.find(R"({"v":"B"})") != std::string::npos)
        {
            sawNewer = true;
            EXPECT_GE(request.receivedAt, releasedAt) << "the newer write of K left before the older one resolved";
        }
    }
    EXPECT_TRUE(sawNewer);
}

TEST_F(IndexerClientSyncAdapter, GiveUpDoesNotBlockOtherKeys)
{
    auto node = startNode(BulkScript::items().held());
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 1000ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(testSpec(), opts);

    stage(adapter, "K", R"({"v":"A"})");
    adapter.endSession();
    const auto first = adapter.flushSessions(1);
    ASSERT_EQ(1U, first.size());
    ASSERT_FALSE(first[0].ok);

    // A different key stages at once, with the abandoned write of K still held by the indexer.
    const auto started = Clock::now();
    EXPECT_NO_THROW(stage(adapter, "J", R"({"v":"C"})"));
    EXPECT_LT(millisSince(started), 500) << "staging another key waited for the abandoned chunk";
    adapter.endSession();

    node.fake->releaseHeld();
    const auto second = adapter.flushSessions(1);
    ASSERT_EQ(1U, second.size());
    EXPECT_TRUE(second[0].ok) << second[0].reason;
    EXPECT_EQ(1U, sourcesOf(node, "J").size());
}

TEST_F(IndexerClientSyncAdapter, DiscardKeepsPendingKeys)
{
    // The poisoned-batch path: discard() drops the open chunk but a committed one is still in the
    // indexer's hands, and a later write of its key must not overtake it.
    auto node = startNode(BulkScript::items().held());
    auto& adapter = startAll(testSpec(), options(8000));

    stage(adapter, "K", document('A', 1000)); // Committed by the add of J: it would pass the cap.
    stage(adapter, "J", document('J', 6000));
    adapter.endSession();
    ASSERT_TRUE(waitFor([&] { return !node.bulk->received().empty(); })) << "the chunk of K was never committed";
    adapter.discard();

    Clock::time_point releasedAt;
    std::thread releaser {[&]
                          {
                              std::this_thread::sleep_for(400ms);
                              releasedAt = Clock::now();
                              node.fake->releaseHeld();
                          }};
    const auto started = Clock::now();
    stage(adapter, "K", document('B', 1000));
    const auto waited = millisSince(started);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);
    releaser.join();

    EXPECT_GE(waited, 300) << "the second K did not wait for the first one";
    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    for (const auto& request : node.fake->requests())
    {
        if (request.body.find(std::string(1000, 'B')) != std::string::npos)
        {
            EXPECT_GE(request.receivedAt, releasedAt) << "the newer write of K left before the older one resolved";
        }
    }
}

TEST_F(IndexerClientSyncAdapter, AbandonedChunkNeverTouchesTheNextBatch)
{
    // A chunk abandoned by discard() resolves later, after a new batch began: its failure belongs to
    // sessions already answered, never to the new batch's (the generation guard of harvest()).
    auto node = startNode(); // Every bulk answers ok but the first, held and rejecting K for good.
    node.bulk->push(BulkScript::items({{0, BulkItem::failed(400, "mapper_parsing_exception", "bad field")}}).held());
    auto& adapter = startAll(testSpec(), options(8000));

    stage(adapter, "K", document('A', 1000)); // Committed by the add of J: it would pass the cap.
    stage(adapter, "J", document('J', 6000));
    adapter.endSession();
    ASSERT_TRUE(waitFor([&] { return !node.bulk->received().empty(); })) << "the chunk of K was never committed";
    adapter.discard();

    std::thread releaser {[&]
                          {
                              std::this_thread::sleep_for(300ms);
                              node.fake->releaseHeld();
                          }};
    stage(adapter, "Z", document('Z', 1000));
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);
    releaser.join();

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << "the abandoned chunk's rejection leaked into the new batch: " << outcomes[0].reason;
}

TEST_F(IndexerClientSyncAdapter, NoCommitWhileAbandonedUnresolved)
{
    // The indexer holds everything. Each batch gives up at its own deadline; the abandoned chunk stays
    // unresolved and counts: no further chunk is committed behind it, so the bucket never holds more than
    // one pending and one open chunk, and the third batch fails at ITS deadline, not later.
    startNode(BulkScript::items().held());
    auto spec = testSpec();
    spec.quotaBytes = 1 * MIB;
    spec.bulk.maxBytes = 512 * 1024;
    auto opts = options(450 * 1024);
    opts.budgets.stateful = 1000ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(spec, opts);

    std::atomic<bool> running {true};
    std::atomic<std::uint64_t> peak {0};
    std::thread sampler {[&]
                         {
                             while (running.load())
                             {
                                 const auto now = charge();
                                 auto seen = peak.load();
                                 while (now > seen && !peak.compare_exchange_weak(seen, now))
                                 {
                                 }
                                 std::this_thread::sleep_for(1ms);
                             }
                         }};

    std::int64_t thirdMillis {0};
    std::vector<SessionOutcome> last;
    for (int batch = 0; batch < 3; ++batch)
    {
        const auto started = Clock::now();
        for (int op = 0; op < 17; ++op)
        {
            stage(adapter, "b" + std::to_string(batch) + "-" + std::to_string(op), document('x', 20000));
        }
        adapter.endSession();
        last = adapter.flushSessions(1);
        thirdMillis = millisSince(started);
        ASSERT_EQ(1U, last.size());
        EXPECT_FALSE(last[0].ok) << "batch " << batch;
        EXPECT_EQ(ConnectorError::Cause::Unavailable, last[0].cause) << "batch " << batch;
    }
    running.store(false);
    sampler.join();

    EXPECT_LE(peak.load(), spec.quotaBytes * 8 / 10) << "a chunk was committed behind an unresolved one";
    EXPECT_LE(charge(), spec.quotaBytes * 8 / 10);
    EXPECT_LT(thirdMillis, 1000 + 2000) << "the third batch outlived its own deadline";
}

// ---- By-query calls --------------------------------------------------------------

TEST_F(IndexerClientSyncAdapter, DeleteByQueryAfterPendingWrites)
{
    // a by-query first waits for every write the adapter already handed to the library, so a delete
    // cannot overtake the documents it is meant to remove. The bulk answers after 400 ms.
    BulkScript slow;
    slow.latency = 400ms;
    auto node = startNode(std::move(slow));
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    for (int i = 0; i < 3; ++i)
    {
        stage(adapter, "d" + std::to_string(i), document('a'));
    }
    adapter.endSession();
    adapter.deleteByQuery(INDEX, "007", "c1");

    std::optional<Clock::time_point> bulkAt;
    std::optional<Clock::time_point> dbqAt;
    for (const auto& request : node.fake->requests())
    {
        const auto ends = [&request](const char* suffix)
        {
            const std::string tail {suffix};
            return request.path.size() >= tail.size() &&
                   request.path.compare(request.path.size() - tail.size(), tail.size(), tail) == 0;
        };
        if (ends("/_bulk") && !bulkAt)
        {
            bulkAt = request.receivedAt;
        }
        if (ends("/_delete_by_query") && !dbqAt)
        {
            dbqAt = request.receivedAt;
        }
    }
    ASSERT_TRUE(bulkAt.has_value()) << "the staged writes never reached the indexer";
    ASSERT_TRUE(dbqAt.has_value());
    EXPECT_GE(std::chrono::duration_cast<std::chrono::milliseconds>(*dbqAt - *bulkAt).count(), 300)
        << "the delete-by-query left before the bulk was answered";
}

TEST_F(IndexerClientSyncAdapter, DbqBodyMatchesV1)
{
    auto node = startNode();
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    adapter.deleteByQuery(INDEX, "007", "c1");
    adapter.deleteByQuery(INDEX, "008", "");

    std::vector<std::pair<std::string, nlohmann::json>> sent;
    for (const auto& request : node.fake->requests())
    {
        if (request.path == std::string {"/"} + INDEX + "/_delete_by_query")
        {
            EXPECT_NE(std::string::npos, request.target.find("conflicts=proceed")) << request.target;
            const auto body = nlohmann::json::parse(request.body);
            sent.emplace_back(request.target, body.contains("query") ? body.at("query") : body);
        }
    }
    ASSERT_EQ(2U, sent.size());

    // With a cluster: the agent clause and the cluster clause, as the v1 builds them.
    const auto scoped = nlohmann::json::parse(
        R"({"bool":{"filter":[{"terms":{"wazuh.agent.id":["007"]}},{"term":{"wazuh.cluster.name":"c1"}}]}})");
    EXPECT_EQ(scoped, sent[0].second);
    // Without one: the agent alone.
    const auto unscoped = nlohmann::json::parse(R"({"bool":{"filter":{"terms":{"wazuh.agent.id":["008"]}}}})");
    EXPECT_EQ(unscoped, sent[1].second);
}

/// Slow (>= 9 s of real conflict budget: 3 attempts, 3 s then 6 s apart); it runs once, with an operator
/// duration of 30 s, which must not turn the exhausted conflicts into a deadline failure.
TEST_F(IndexerClientSyncAdapter, DbqConflictsExhausted)
{
    auto node = startNode(BulkScript::items(), false, DBQ_CONFLICTS);
    auto config = noOpinionConfig();
    config.indexer_sync_max_retry_duration_seconds = 30;
    auto& adapter = startAll(testSpec(config), options(1 * MIB, config));

    const auto started = Clock::now();
    std::optional<ConnectorError::Cause> cause;
    try
    {
        adapter.deleteByQuery(INDEX, "007", "c1");
    }
    catch (const ConnectorError& error)
    {
        cause = error.cause();
    }
    const auto elapsed = millisSince(started);

    ASSERT_TRUE(cause.has_value()) << "a by-query that never stops conflicting must fail";
    EXPECT_EQ(ConnectorError::Cause::ConflictsExhausted, *cause);
    EXPECT_GE(elapsed, 8000) << "the conflict budget is 3 attempts with 3 s and 6 s between them";
    EXPECT_LT(elapsed, 18000) << "exhausted conflicts must arrive before the stateful deadline";
    EXPECT_EQ(3U, node.fake->hits(node.dbqRule));
}

// ---- Deadlines, closing and cancellation ---------------------------------------------

TEST_F(IndexerClientSyncAdapter, ClosingWakesWaitingFlush)
{
    startNode(BulkScript::items().held());
    auto& adapter = startAll(testSpec(), options(1 * MIB));

    stage(adapter, "K", document('a'));
    adapter.endSession();

    Clock::time_point closedAt;
    std::thread closer {[&]
                        {
                            std::this_thread::sleep_for(300ms);
                            closedAt = Clock::now();
                            m_closing->store(true);
                        }};
    const auto outcomes = adapter.flushSessions(1);
    const auto returnedAt = Clock::now();
    closer.join();

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[0].cause) << outcomes[0].reason;
    EXPECT_LE(std::chrono::duration_cast<std::chrono::milliseconds>(returnedAt - closedAt).count(), 2000)
        << "a closing module must not wait out the batch deadline";
}

TEST_F(IndexerClientSyncAdapter, BatchDeadlineFromFirstAdd)
{
    startNode(BulkScript::items().held());
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 1000ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(testSpec(), opts);

    const auto started = Clock::now();
    stage(adapter, "K", document('a'));
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);
    const auto elapsed = millisSince(started);

    ASSERT_EQ(1U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[0].cause) << outcomes[0].reason;
    EXPECT_GE(elapsed, 800) << "the batch gave up before its budget";
    EXPECT_LT(elapsed, 1000 + 3000) << "the batch outlived its budget from the first add";
}

TEST_F(IndexerClientSyncAdapter, DeleteAgentUsesLongBudget)
{
    // The indexer takes 3 s to answer the delete-by-query. With a /stateful budget of 1 s a deleteByQuery
    // gives up; the whole-agent deletion, whose caller waits for minutes, waits it out.
    startNode(BulkScript::items(), false, DBQ_OK, 3000ms);
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 1000ms;
    opts.budgets.statefulRetry = 500ms;
    opts.budgets.deletion = 20000ms;
    opts.budgets.deletionRetry = 15000ms;
    auto& adapter = startAll(testSpec(), opts);

    const auto shortStarted = Clock::now();
    std::optional<ConnectorError::Cause> shortCause;
    try
    {
        adapter.deleteByQuery(INDEX, "007", "c1");
    }
    catch (const ConnectorError& error)
    {
        shortCause = error.cause();
    }
    ASSERT_TRUE(shortCause.has_value()) << "the /stateful budget did not bound a by-query";
    EXPECT_EQ(ConnectorError::Cause::Unavailable, *shortCause);
    EXPECT_LT(millisSince(shortStarted), 2900);

    const auto started = Clock::now();
    EXPECT_NO_THROW(adapter.deleteAgentByQuery(INDEX, "007", "c1"));
    EXPECT_GE(millisSince(started), 2900) << "the fake answers after 3 s";
}

TEST_F(IndexerClientSyncAdapter, DeleteByQueryAllSharesOneBudget)
{
    // The indexer takes 700 ms to answer each delete-by-query and the /stateful budget is 1 s: one index fits, and
    // so does each of two taken alone, but a request that deletes from both must end within the one budget its
    // caller waits for. Mutant: a budget per index (both deletes succeed after 1.4 s).
    startNode(BulkScript::items(), false, DBQ_OK, 700ms);
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 1000ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(testSpec(), opts);

    EXPECT_NO_THROW(adapter.deleteByQueryAll({INDEX}, "007", "c1"));

    const auto started = Clock::now();
    std::optional<ConnectorError::Cause> cause;
    try
    {
        adapter.deleteByQueryAll({INDEX, "wazuh-states-inventory-system"}, "007", "c1");
    }
    catch (const ConnectorError& error)
    {
        cause = error.cause();
    }
    ASSERT_TRUE(cause.has_value()) << "two indices got a budget each";
    EXPECT_EQ(ConnectorError::Cause::Unavailable, *cause);
    EXPECT_LT(millisSince(started), 1350);
}

TEST_F(IndexerClientSyncAdapter, ExpiryKeepsResolvedSessions)
{
    // Each session is its own chunk. The first resolves, the second is held by the indexer, the third is
    // still open when the batch deadline passes: only the unresolved sessions fail, and the next batch
    // starts a fresh deadline once the indexer lets go of the abandoned chunk.
    auto node = startNode();
    node.bulk->push(BulkScript::items());
    node.bulk->push(BulkScript::items().held());
    auto opts = options(5000); // One upsert of a 1008-byte body (4196 B estimated) fits, two never do.
    opts.budgets.stateful = 1000ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(testSpec(), opts);

    for (const auto* id : {"s1", "s2", "s3"})
    {
        stage(adapter, id, document('a', 1000));
        adapter.endSession();
    }
    const auto first = adapter.flushSessions(3);

    ASSERT_EQ(3U, first.size());
    EXPECT_TRUE(first[0].ok) << first[0].reason;
    EXPECT_FALSE(first[1].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, first[1].cause) << first[1].reason;
    EXPECT_FALSE(first[2].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, first[2].cause) << first[2].reason;

    node.fake->releaseHeld(); // The indexer lets go once the abandonment (cancel) has reached it.

    const auto started = Clock::now();
    stage(adapter, "s4", document('a', 1000));
    adapter.endSession();
    const auto second = adapter.flushSessions(1);

    ASSERT_EQ(1U, second.size());
    EXPECT_TRUE(second[0].ok) << second[0].reason;
    EXPECT_LT(millisSince(started), 1000) << "the next batch did not get a fresh deadline";
}

TEST_F(IndexerClientSyncAdapter, ExpiryCancelsHeldChunk)
{
    // The indexer holds the first _bulk and, once let go, answers 503 (retryable). The batch expires while it
    // is held: the adapter cancels the chunk, so the library never re-sends its ops after the 503.
    auto node = startNode(BulkScript::request(503, std::string {}).held());
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 500ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(testSpec(), opts);

    stage(adapter, "K", document('a'));
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);
    ASSERT_EQ(1U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[0].cause) << outcomes[0].reason;

    node.fake->releaseHeld(); // Answers the held request with 503.
    EXPECT_TRUE(waitFor(
        [&]
        {
            const auto metrics = m_client->metrics();
            return !metrics.buckets.empty() &&
                   metrics.buckets[0].dropped[static_cast<std::size_t>(indexer_client::DropCause::Cancelled)] >= 1;
        }))
        << "the abandoned chunk was never counted as cancelled";

    std::this_thread::sleep_for(600ms); // Several retry periods (base 20 ms): a retry would have been sent by now.
    EXPECT_EQ(1U, node.bulk->answered()) << "the cancelled chunk was sent again";
    EXPECT_EQ(1U, receivedOps(node).size());
}

TEST_F(IndexerClientSyncAdapter, QueryBarrierAfterBatchExpiry)
{
    // s1 is committed and held by the indexer, s2 stays open behind it. The batch deadline passes, then a
    // by-query arrives (its own, later deadline): the barrier expires the batch, keeps waiting for the abandoned
    // chunk, finds the open chunk gone and sends the query. No hang, no crash; both sessions fail.
    // Responses still held by the fake when the by-query arrives: a held response leaves that count only after the
    // latch has opened, so a non-zero count means the by-query went out before the release.
    auto heldAtQuery = std::make_shared<std::atomic<std::size_t>>(0);
    auto fake = std::make_shared<std::weak_ptr<FakeIndexer>>();
    auto node = startNode(BulkScript::items(),
                          false,
                          DBQ_OK,
                          0ms,
                          [heldAtQuery, fake]
                          {
                              if (const auto indexer = fake->lock())
                              {
                                  heldAtQuery->store(indexer->heldNow());
                              }
                          });
    *fake = node.fake;
    node.bulk->push(BulkScript::items().held());
    auto opts = options(5000); // One upsert of a 1008-byte body (4196 B estimated) fits, two never do.
    opts.budgets.stateful = 500ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(testSpec(), opts);

    const auto firstAdd = Clock::now();
    for (const auto* id : {"s1", "s2"})
    {
        stage(adapter, id, document('a', 1000));
        adapter.endSession();
    }
    // s1 is on the wire, alone in its own `_bulk`, before the batch deadline: the chunk the barrier must wait
    // for is the abandoned one, not one that never left.
    ASSERT_TRUE(waitFor([&] { return !node.bulk->received().empty(); }, 400ms)) << "s1 never reached the indexer";
    const auto sent = node.bulk->received();
    ASSERT_EQ(1U, sent.size());
    ASSERT_EQ(1U, sent[0].size());
    ASSERT_TRUE(sent[0][0].id.has_value());
    EXPECT_EQ("s1", *sent[0][0].id);
    for (const auto& request : node.fake->requests())
    {
        if (request.path.find("_bulk") != std::string::npos)
        {
            EXPECT_LT(request.receivedAt, firstAdd + 500ms) << "s1 reached the indexer after the batch deadline";
        }
    }
    std::this_thread::sleep_for(700ms); // The batch deadline (500 ms from the first add) has passed.

    Clock::time_point releasedAt;
    std::thread releaser {[&]
                          {
                              std::this_thread::sleep_for(300ms);
                              releasedAt = Clock::now();
                              node.fake->releaseHeld();
                          }};
    EXPECT_NO_THROW(adapter.deleteByQuery(INDEX, "007", "c1"));
    releaser.join();
    ASSERT_EQ(1U, node.fake->hits(node.dbqRule)) << "the by-query did not go out after the pending chunk resolved";
    for (const auto& request : node.fake->requests())
    {
        if (request.path.find("_delete_by_query") != std::string::npos)
        {
            EXPECT_GE(request.receivedAt, releasedAt) << "the by-query overtook the abandoned _bulk";
        }
    }
    EXPECT_EQ(0U, heldAtQuery->load()) << "the by-query arrived while the abandoned _bulk was still held";

    const auto outcomes = adapter.flushSessions(2);
    ASSERT_EQ(2U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_FALSE(outcomes[1].ok);
    EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[1].cause) << outcomes[1].reason;
}

// ---- A chunk abandoned on the wire (settleAbandoned) ------------------------------------------------

/// The scan lane's failure path over two real adapters: `vd0` gives its held chunk up (batch deadline), then
/// settles it before the agent is released; only then may `w0` (a pipeline worker, whose barrier cannot see
/// `vd0`) send the agent's delete-by-query. Without the wait the by-query reaches the indexer first, and the
/// late `_bulk` brings the deleted documents back.
TEST_F(IndexerClientSyncAdapter, SettleAbandonedWaitsForChunkOnTheWire)
{
    auto node = startNode(BulkScript::items().held()); // Held, then answered 200 with every item ok.
    startRuntime();
    makeClient(testSpec());
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 500ms;
    opts.budgets.statefulRetry = 500ms;
    opts.runtime = m_ref;
    auto& lane = makeAdapter(opts, "vd0");
    auto& pipeline = makeAdapter(opts, "w0");

    stage(lane, "K", document('a'));
    lane.endSession();
    EXPECT_THROW(lane.flush(), ConnectorError) << "the batch deadline gives the held chunk up";
    ASSERT_EQ(1U, node.bulk->received().size()) << "the chunk never reached the wire";
    lane.discard();

    Clock::time_point releasedAt;
    std::thread releaser {[&]
                          {
                              std::this_thread::sleep_for(700ms);
                              releasedAt = Clock::now();
                              node.fake->releaseHeld();
                          }};
    const auto started = Clock::now();
    const auto settled = lane.settleAbandoned();
    const auto waited = millisSince(started);
    pipeline.deleteByQuery(INDEX, "007", "c1"); // What the pipeline runs once the agent is released.
    releaser.join();

    EXPECT_EQ(invsync::indexer::AbandonedWrite::Settled, settled);
    EXPECT_GE(waited, 600) << "settleAbandoned() returned before the indexer answered the chunk";
    EXPECT_EQ(1U, node.bulk->answered());
    ASSERT_EQ(1U, node.fake->hits(node.dbqRule));
    for (const auto& request : node.fake->requests())
    {
        if (request.path.find("_delete_by_query") != std::string::npos)
        {
            EXPECT_GE(request.receivedAt, releasedAt) << "the by-query overtook the abandoned _bulk";
        }
    }
    EXPECT_EQ(invsync::indexer::AbandonedWrite::Settled, lane.settleAbandoned()) << "nothing is left pending";
}

/// The bound: one request at most (a cancelled op is never sent again), so the request timeout ends the wait.
TEST_F(IndexerClientSyncAdapter, SettleAbandonedEndsWithTheRequest)
{
    auto node = startNode(BulkScript::items().held()); // Never released by the test.
    startRuntime("wazuh_modules.indexer_client_request_timeout_ms=1000\n");
    makeClient(testSpec());
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 300ms;
    opts.budgets.statefulRetry = 300ms;
    opts.runtime = m_ref;
    auto& lane = makeAdapter(opts, "vd0");

    stage(lane, "K", document('a'));
    lane.endSession();
    EXPECT_THROW(lane.flush(), ConnectorError);
    lane.discard();

    const auto started = Clock::now();
    EXPECT_EQ(invsync::indexer::AbandonedWrite::Settled, lane.settleAbandoned());
    const auto waited = millisSince(started);
    EXPECT_GE(waited, 300) << "it did not wait for the request at all";
    EXPECT_LT(waited, 1000 + 5000) << "it outlived the request timeout plus the margin";
    std::this_thread::sleep_for(300ms);
    EXPECT_EQ(1U, node.bulk->received().size()) << "the cancelled chunk was sent again";
}

/// A closing module never waits for the abandoned chunk.
TEST_F(IndexerClientSyncAdapter, ClosingCutsSettleAbandoned)
{
    startNode(BulkScript::items().held());
    startRuntime();
    makeClient(testSpec());
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 300ms;
    opts.budgets.statefulRetry = 300ms;
    opts.runtime = m_ref;
    auto& lane = makeAdapter(opts, "vd0");

    stage(lane, "K", document('a'));
    lane.endSession();
    EXPECT_THROW(lane.flush(), ConnectorError);
    lane.discard();

    Clock::time_point closedAt;
    std::thread closer {[&]
                        {
                            std::this_thread::sleep_for(300ms);
                            closedAt = Clock::now();
                            m_closing->store(true);
                        }};
    const auto settled = lane.settleAbandoned();
    const auto returnedAt = Clock::now();
    closer.join();

    EXPECT_EQ(invsync::indexer::AbandonedWrite::Closing, settled);
    EXPECT_LE(std::chrono::duration_cast<std::chrono::milliseconds>(returnedAt - closedAt).count(), 500)
        << "closing must cut the wait within one slice";
}

/// What the pipeline polls (never waits on): true while the abandoned `_bulk` is unresolved, false once the indexer
/// answers it, and false as soon as the module closes.
TEST_F(IndexerClientSyncAdapter, HoldsAbandonedWriteUntilItResolves)
{
    auto node = startNode(BulkScript::items().held());
    startRuntime();
    makeClient(testSpec());
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 300ms;
    opts.budgets.statefulRetry = 300ms;
    auto& adapter = makeAdapter(opts, "w0");

    EXPECT_FALSE(adapter.holdsAbandonedWrite());
    stage(adapter, "K", document('a'));
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);
    ASSERT_EQ(1U, outcomes.size());
    EXPECT_FALSE(outcomes[0].ok);
    EXPECT_TRUE(adapter.holdsAbandonedWrite()) << "the held _bulk is still on the wire";

    m_closing->store(true);
    EXPECT_FALSE(adapter.holdsAbandonedWrite()) << "a closing module keeps nothing held";
    m_closing->store(false);
    EXPECT_TRUE(adapter.holdsAbandonedWrite());

    node.fake->releaseHeld();
    EXPECT_TRUE(waitFor([&] { return !adapter.holdsAbandonedWrite(); })) << "never let go once the indexer answered";
}
