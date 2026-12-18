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
#include "sync/caseStash.hpp"
#include "sync/fullSessionValidator.hpp"
#include "sync/sessionProcessor.hpp"
#include "testIndexerConnectorFakes.hpp"
#include "testLogRecorder.hpp"
#include "testSessionBuilder.hpp"

#include <indexer_client/chunking.hpp>
#include <indexer_client/keyValueConfigSource.hpp>
#include <indexer_client/runtime.hpp>

#include "bulkResponder.hpp"
#include "fakeIndexer.hpp"
#include "healthRules.hpp"

#include <json.hpp>
#include <wazuh_metrics/manager.hpp>

#include <gtest/gtest.h>

#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <variant>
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

    /**
     * @brief A local point-in-time server for one FakeIndexer, scripted by the test.
     *
     * The test owns a live corpus of hits (`_id`, `_source`); an open freezes a copy of it under a new id, and every
     * page is served from that copy by the request's `size` and numeric `search_after`, with `sort: [k]` (k = the
     * 1-based position) unless the hit carries its own `sort` (a null `sort` is removed). Opens, pages and DELETEs
     * are recorded; `intercept` sees each request (its kind, 1-based ordinal per kind, parsed body) with the default
     * answer and may rewrite any field of it.
     */
    struct PitFake
    {
        enum class Call
        {
            Open,
            Search,
            Delete
        };

        std::mutex mutex;
        std::vector<nlohmann::json> live;
        /// Per index: the corpus an open of that index freezes instead of `live`.
        std::map<std::string, std::vector<nlohmann::json>> corpora;
        std::vector<std::string> openPaths;
        std::map<std::string, std::vector<nlohmann::json>> snapshots;
        std::vector<std::string> openTargets;
        std::vector<std::string> searchBodies;
        std::vector<std::string> deletedIds;
        std::size_t opens {0};
        std::size_t searches {0};
        std::size_t deletes {0};
        std::function<void(Call, std::size_t, const nlohmann::json&, Rule&)> intercept;

        static std::string okShards()
        {
            return R"("_shards":{"total":1,"successful":1,"skipped":0,"failed":0})";
        }

        void install(FakeIndexer& fake)
        {
            Rule open;
            open.method = "POST";
            open.pathRegex = "/[^/]+/_search/point_in_time";
            open.dynamic = [this](const httplib::Request& request, Rule& reply)
            {
                std::size_t ordinal {0};
                std::string id;
                decltype(intercept) hook;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    ordinal = ++opens;
                    id = "pit-" + std::to_string(ordinal);
                    const auto prefix = request.path.substr(1, request.path.find('/', 1) - 1);
                    const auto corpus = corpora.find(prefix);
                    snapshots[id] = corpus != corpora.end() ? corpus->second : live;
                    openTargets.push_back(request.target);
                    openPaths.push_back(request.path);
                    hook = intercept;
                }
                reply.status = 200;
                reply.body = R"({"pit_id":")" + id + R"(",)" + okShards() + R"(,"creation_time":1})";
                if (hook)
                {
                    hook(Call::Open, ordinal, nlohmann::json(), reply);
                }
            };
            fake.addRule(std::move(open));

            Rule remove;
            remove.method = "DELETE";
            remove.pathRegex = "/_search/point_in_time";
            remove.dynamic = [this](const httplib::Request& request, Rule& reply)
            {
                const auto body = nlohmann::json::parse(request.body, nullptr, false);
                std::vector<std::string> ids;
                if (body.is_object() && body.contains("pit_id"))
                {
                    const auto& value = body.at("pit_id");
                    if (value.is_string())
                    {
                        ids.push_back(value.get<std::string>());
                    }
                    else if (value.is_array())
                    {
                        for (const auto& item : value)
                        {
                            ids.push_back(item.get<std::string>());
                        }
                    }
                }
                std::size_t ordinal {0};
                decltype(intercept) hook;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    ordinal = ++deletes;
                    deletedIds.insert(deletedIds.end(), ids.begin(), ids.end());
                    hook = intercept;
                }
                nlohmann::json pits = nlohmann::json::array();
                for (const auto& id : ids)
                {
                    pits.push_back({{"successful", true}, {"pit_id", id}});
                }
                reply.status = 200;
                reply.body = nlohmann::json {{"pits", pits}}.dump();
                if (hook)
                {
                    hook(Call::Delete, ordinal, body, reply);
                }
            };
            fake.addRule(std::move(remove));

            Rule search;
            search.method = "POST";
            search.pathRegex = "/_search";
            search.dynamic = [this](const httplib::Request& request, Rule& reply)
            {
                const auto body = nlohmann::json::parse(request.body, nullptr, false);
                std::size_t ordinal {0};
                std::optional<std::vector<nlohmann::json>> corpus;
                decltype(intercept) hook;
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    ordinal = ++searches;
                    searchBodies.push_back(request.body);
                    hook = intercept;
                    if (body.is_object() && body.contains("pit") && body["pit"].contains("id"))
                    {
                        if (const auto it = snapshots.find(body["pit"]["id"].get<std::string>()); it != snapshots.end())
                        {
                            corpus = it->second;
                        }
                    }
                }
                if (!corpus)
                {
                    reply.status = 404;
                    reply.body = R"({"error":{"type":"search_context_missing_exception","reason":"no such PIT"}})";
                }
                else
                {
                    const auto size = body.value("size", std::size_t {10});
                    std::int64_t after {0};
                    if (body.contains("search_after") && body["search_after"].is_array() &&
                        !body["search_after"].empty() && body["search_after"][0].is_number_integer())
                    {
                        after = body["search_after"][0].get<std::int64_t>();
                    }
                    nlohmann::json hits = nlohmann::json::array();
                    for (std::size_t k = static_cast<std::size_t>(after) + 1; k <= corpus->size() && hits.size() < size;
                         ++k)
                    {
                        auto hit = (*corpus)[k - 1];
                        hit["_index"] = INDEX;
                        if (!hit.contains("sort"))
                        {
                            hit["sort"] = nlohmann::json::array({k});
                        }
                        else if (hit["sort"].is_null())
                        {
                            hit.erase("sort");
                        }
                        hits.push_back(std::move(hit));
                    }
                    reply.status = 200;
                    reply.body = std::string {R"({"took":1,"timed_out":false,)"} + okShards() +
                                 R"(,"hits":{"total":{"value":)" + std::to_string(corpus->size()) +
                                 R"(,"relation":"eq"},"hits":)" + hits.dump() + "}}";
                }
                if (hook)
                {
                    hook(Call::Search, ordinal, body, reply);
                }
            };
            fake.addRule(std::move(search));
        }

        std::size_t openCount()
        {
            std::lock_guard<std::mutex> lock(mutex);
            return opens;
        }

        std::size_t searchCount()
        {
            std::lock_guard<std::mutex> lock(mutex);
            return searches;
        }

        std::vector<std::string> searchRequests()
        {
            std::lock_guard<std::mutex> lock(mutex);
            return searchBodies;
        }

        std::vector<std::string> deleted()
        {
            std::lock_guard<std::mutex> lock(mutex);
            return deletedIds;
        }

        bool waitDeleted(const std::string& id, std::chrono::milliseconds timeout = 5000ms)
        {
            return waitFor(
                [this, &id]
                {
                    const auto ids = deleted();
                    return std::find(ids.begin(), ids.end(), id) != ids.end();
                },
                timeout);
        }

        /// The keep_alive the open asked for, in milliseconds (from `keep_alive=<n>ms`).
        std::int64_t openKeepAliveMs(std::size_t ordinal = 1)
        {
            std::lock_guard<std::mutex> lock(mutex);
            const auto& target = openTargets.at(ordinal - 1);
            const auto start = target.find("keep_alive=") + std::string {"keep_alive="}.size();
            return std::stoll(target.substr(start, target.find("ms", start) - start));
        }
    };

    /**
     * @brief Holds chosen `_bulk` replies, each on its own: the n-th `_bulk` request (1-based) waits while n is held.
     *
     * The fake's own hold latch is one for every rule; this one lets a test release the replies one by one.
     */
    struct BulkGates
    {
        std::mutex mutex;
        std::condition_variable cv;
        std::set<std::size_t> held;
        std::set<std::size_t> waiting;
        std::size_t arrived {0};

        void hold(std::size_t ordinal)
        {
            std::lock_guard<std::mutex> lock(mutex);
            held.insert(ordinal);
        }

        void release(std::size_t ordinal)
        {
            {
                std::lock_guard<std::mutex> lock(mutex);
                held.erase(ordinal);
            }
            cv.notify_all();
        }

        void releaseAll()
        {
            {
                std::lock_guard<std::mutex> lock(mutex);
                held.clear();
            }
            cv.notify_all();
        }

        /// Whether the n-th `_bulk` is waiting at its gate within @p timeout.
        bool waitHeld(std::size_t ordinal, std::chrono::milliseconds timeout = 5000ms)
        {
            std::unique_lock<std::mutex> lock(mutex);
            return cv.wait_for(lock, timeout, [&] { return waiting.count(ordinal) > 0; });
        }

        /// Called by the `_bulk` rule for each request.
        void pass()
        {
            std::unique_lock<std::mutex> lock(mutex);
            const auto ordinal = ++arrived;
            waiting.insert(ordinal);
            cv.notify_all();
            cv.wait_for(lock, 30s, [&] { return held.count(ordinal) == 0; });
            waiting.erase(ordinal);
        }
    };

    /// Joins @p thread on every exit of the scope, a failed assertion included, after @p open lets it finish.
    class JoinOnExit final
    {
    public:
        JoinOnExit(std::thread& thread, std::function<void()> open = {})
            : m_thread {thread}
            , m_open {std::move(open)}
        {
        }
        JoinOnExit(const JoinOnExit&) = delete;
        JoinOnExit& operator=(const JoinOnExit&) = delete;
        ~JoinOnExit()
        {
            if (m_thread.joinable())
            {
                if (m_open)
                {
                    m_open();
                }
                m_thread.join();
            }
        }

    private:
        std::thread& m_thread;
        std::function<void()> m_open;
    };

    /// A hit of the corpus: `_id` and a `_source` whose `wazuh.case` is @p value.
    nlohmann::json caseHit(const std::string& id, const nlohmann::json& value)
    {
        return {{"_id", id}, {"_source", {{"wazuh", {{"case", value}}}}}};
    }

    /// What a capture handed to its sink, in order.
    struct Sunk
    {
        std::vector<std::pair<std::string, std::string>> values;

        invsync::indexer::CaptureSink sink()
        {
            return [this](std::string_view id, std::string value)
            {
                values.emplace_back(std::string {id}, std::move(value));
                return true;
            };
        }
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
        resetAll();
    }

    /// Everything TearDown() releases, so one test can run several independent blocks on fresh nodes and runtimes.
    void resetAll()
    {
        m_closing->store(true);
        for (auto& node : m_nodes)
        {
            node.fake->releaseHeld(); // Nothing may wait on a response the test never released.
        }
        for (auto& gates : m_bulkGates)
        {
            gates->releaseAll();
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
            m_runtimeStarted = false;
        }
        m_nodes.clear(); // The fakes outlive the runtime.
        m_pits.clear();  // And the scripts their rules call outlive the fakes.
        m_bulkGates.clear();
        m_closing->store(false);
    }

    /// A PitFake served by @p node, alive until resetAll().
    PitFake& pitOn(const Node& node)
    {
        m_pits.push_back(std::make_shared<PitFake>());
        m_pits.back()->install(*node.fake);
        return *m_pits.back();
    }

    /// A green node whose health the test turns red (`red`), with a PitFake; nothing started yet.
    struct PitNode
    {
        Node node;
        PitFake* pit {nullptr};
        std::shared_ptr<std::atomic<bool>> red;
        std::shared_ptr<BulkGates> bulkGates; ///< Every `_bulk` passes them; none held unless the test says so.
    };

    PitNode startPitNode(std::string dbq = DBQ_OK, std::chrono::milliseconds dbqLatency = 0ms)
    {
        PitNode result;
        result.red = std::make_shared<std::atomic<bool>>(false);
        FakeIndexerOptions fakeOptions;
        fakeOptions.recordBodies = true;
        Node node;
        node.fake = std::make_shared<FakeIndexer>(fakeOptions);
        node.bulk = std::make_shared<BulkResponder>(BulkScript::items());
        auto health = indexer_client::testing::healthRule("green");
        health.dynamic = [red = result.red](const httplib::Request&, Rule& reply)
        {
            if (red->load())
            {
                reply.body = indexer_client::testing::healthBody("red");
            }
        };
        node.fake->addRule(std::move(health));
        result.bulkGates = std::make_shared<BulkGates>();
        m_bulkGates.push_back(result.bulkGates);
        auto bulk = indexer_client::testing::bulkRule(node.bulk);
        bulk.dynamic = [inner = bulk.dynamic, gates = result.bulkGates](const httplib::Request& request, Rule& reply)
        {
            inner(request, reply);
            gates->pass();
        };
        node.fake->addRule(std::move(bulk));
        auto dbqRule = queryRule("_delete_by_query", std::move(dbq));
        dbqRule.latency = dbqLatency;
        node.dbqRule = node.fake->addRule(std::move(dbqRule));
        node.fake->start();
        m_nodes.push_back(node);
        result.node = node;
        result.pit = &pitOn(node);
        return result;
    }

    std::vector<Node> m_nodes;
    std::vector<std::shared_ptr<PitFake>> m_pits;
    std::vector<std::shared_ptr<BulkGates>> m_bulkGates;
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

TEST_F(IndexerClientSyncAdapter, DeleteByQueryUntilSharesOneDeadline)
{
    // The indexer takes 700 ms to answer each delete-by-query and the clean's budget is 1 s: one index fits, and
    // so does each of two taken alone, but two deletes given the same `until` must end within it. Mutant: a budget
    // per call (both deletes succeed after 1.4 s).
    startNode(BulkScript::items(), false, DBQ_OK, 700ms);
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 1000ms;
    opts.budgets.statefulRetry = 500ms;
    auto& adapter = startAll(testSpec(), opts);
    EXPECT_EQ(1000ms, adapter.cleanBudget());

    EXPECT_NO_THROW(adapter.deleteByQueryUntil(INDEX, "007", "c1", Clock::now() + adapter.cleanBudget()));

    const auto started = Clock::now();
    const auto until = started + adapter.cleanBudget();
    std::optional<ConnectorError::Cause> cause;
    try
    {
        adapter.deleteByQueryUntil(INDEX, "007", "c1", until);
        adapter.deleteByQueryUntil("wazuh-states-inventory-system", "007", "c1", until);
    }
    catch (const ConnectorError& error)
    {
        cause = error.cause();
    }
    ASSERT_TRUE(cause.has_value()) << "two deletes got a deadline each";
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

// ---- Capture of the annotations before a clean --------------------------------------------------

namespace
{
    using End = invsync::indexer::CaptureResult::End;
    using Call = PitFake::Call;

    constexpr auto CASE_PATH {"wazuh.case"};

    /// @p count hits `d1`..`d<count>`, each annotated `{"n":k}`.
    void fill(PitFake& pit, std::size_t count)
    {
        std::lock_guard<std::mutex> lock(pit.mutex);
        for (std::size_t k = 1; k <= count; ++k)
        {
            pit.live.push_back(caseHit("d" + std::to_string(k), nlohmann::json {{"n", k}}));
        }
    }

    /// The sunk pairs of hits `d<first>`..`d<last>` as fill() annotated them.
    std::vector<std::pair<std::string, std::string>> filled(std::size_t first, std::size_t last)
    {
        std::vector<std::pair<std::string, std::string>> values;
        for (std::size_t k = first; k <= last; ++k)
        {
            values.emplace_back("d" + std::to_string(k), nlohmann::json {{"n", k}}.dump());
        }
        return values;
    }

    /// The cursor query of a capture, exactly as the oracle writes it.
    nlohmann::json expectedCaptureQuery(const std::string& cluster)
    {
        return nlohmann::json::parse(
            cluster.empty()
                ? R"({"bool":{"filter":[{"terms":{"wazuh.agent.id":["007"]}},{"exists":{"field":"wazuh.case"}}]}})"
                : R"({"bool":{"filter":[{"terms":{"wazuh.agent.id":["007"]}},{"term":{"wazuh.cluster.name":")" +
                      cluster + R"("}},{"exists":{"field":"wazuh.case"}}]}})");
    }

    /// A rewrite of the PitFake's answers: status and body of one call kind from an ordinal on.
    std::function<void(Call, std::size_t, const nlohmann::json&, Rule&)>
    answer(Call call, std::size_t from, int status, std::string body = "{}", std::size_t times = 0)
    {
        return [=](Call seen, std::size_t ordinal, const nlohmann::json&, Rule& reply)
        {
            if (seen == call && ordinal >= from && (times == 0 || ordinal < from + times))
            {
                reply.status = status;
                reply.body = body;
            }
        };
    }
} // namespace

/// The mapping of a failed open or page, without a node: one assertion per row of the table. A denial (401, 403) is a
/// failure the agent retries, at any time and under any cause the library reports it with; only the library's
/// deadline outcome with a usable node and no denial is a cut.
TEST_F(IndexerClientSyncAdapter, CaptureFailureMapping)
{
    using C = indexer_client::Cause;
    using S = ConnectorError::Cause;
    const auto map = [](C cause, int status, bool tooLarge, bool onOpen, bool pastUntil, bool usable = true)
    {
        return invsync::indexer::classifyCaptureFailure(cause, status, tooLarge, "why", onOpen, pastUntil, usable);
    };
    const auto failedWith = [](const invsync::indexer::CaptureResult& result, S cause)
    {
        return result.end == End::Failed && result.cause == cause && !result.reason.empty();
    };

    EXPECT_EQ(End::Missing, map(C::NotFound, 404, false, true, false).end);
    EXPECT_TRUE(failedWith(map(C::NotFound, 404, false, false, false), S::Other)) << "NotFound on a page";

    EXPECT_EQ(End::PageTooLarge, map(C::ItemPermanent, 200, true, false, false).end);
    EXPECT_TRUE(failedWith(map(C::ItemPermanent, 200, true, true, false), S::DocumentRejected)) << "too large open";
    for (const int denied : {401, 403})
    {
        EXPECT_TRUE(failedWith(map(C::ItemPermanent, denied, true, false, false), S::Unavailable)) << "too large";
        EXPECT_TRUE(failedWith(map(C::ItemPermanent, denied, true, true, true), S::Unavailable)) << "too large open";
        EXPECT_TRUE(failedWith(map(C::Client4xx, denied, false, true, false), S::Unavailable)) << "terminal";
    }

    EXPECT_EQ(End::Rejected, map(C::Client4xx, 400, false, true, false).end);
    EXPECT_EQ(End::Rejected, map(C::Client4xx, 405, false, false, false).end);
    EXPECT_TRUE(failedWith(map(C::Client4xx, 404, false, true, false), S::DocumentRejected));
    EXPECT_TRUE(failedWith(map(C::Client4xx, 409, false, false, false), S::DocumentRejected));

    for (const int status : {401, 403, 408, 429, 500})
    {
        for (const bool pastUntil : {false, true})
        {
            EXPECT_TRUE(failedWith(map(C::RetryExhausted, status, false, true, pastUntil), S::RetryExhausted))
                << status << " past until " << pastUntil;
            EXPECT_TRUE(failedWith(map(C::RetryExhausted, status, false, false, pastUntil), S::RetryExhausted))
                << status << " past until " << pastUntil;
        }
    }

    EXPECT_TRUE(failedWith(map(C::Unavailable, 0, false, false, false), S::Unavailable)) << "a page timeout";
    EXPECT_EQ(End::Cut, map(C::Unavailable, 0, false, false, true).end);
    EXPECT_EQ(End::Cut, map(C::Unavailable, 0, false, true, true).end);
    EXPECT_EQ(End::Cut, map(C::Unavailable, 429, false, true, true).end) << "a throttled request at the deadline";
    for (const int denied : {401, 403})
    {
        EXPECT_TRUE(failedWith(map(C::Unavailable, denied, false, true, true), S::Unavailable))
            << "open, the deadline after a " << denied;
        EXPECT_TRUE(failedWith(map(C::Unavailable, denied, false, false, true), S::Unavailable))
            << "page, the deadline after a " << denied;
    }
    EXPECT_TRUE(failedWith(map(C::Unavailable, 0, false, true, true, false), S::Unavailable)) << "no usable node";

    EXPECT_TRUE(failedWith(map(C::QueueFull, 0, false, true, false), S::Unavailable));
    EXPECT_TRUE(failedWith(map(C::PitExpired, 404, false, false, false), S::Other));
    EXPECT_TRUE(failedWith(map(C::Shutdown, 0, false, true, false), S::Unavailable));
}

/// The options of every request of a capture, without a node.
TEST_F(IndexerClientSyncAdapter, CaptureQueryOptions)
{
    struct Row
    {
        Clock::duration left;
        std::chrono::milliseconds maxDuration;
    };
    for (const auto& row : {Row {9s, 4500ms}, Row {3ms, 2ms}, Row {1us, 1ms}})
    {
        const auto options = invsync::indexer::captureQueryOptions(row.left, 1234ms);
        SCOPED_TRACE(std::chrono::duration_cast<std::chrono::microseconds>(row.left).count());
        ASSERT_TRUE(options.retry.maxAttempts.has_value());
        EXPECT_EQ(1U, *options.retry.maxAttempts) << "a refusal must not be followed by another attempt";
        EXPECT_EQ(100ms, options.retry.base);
        EXPECT_EQ(100ms, options.retry.cap);
        EXPECT_EQ(0.0, options.retry.jitter);
        ASSERT_TRUE(options.retry.maxDuration.has_value());
        EXPECT_EQ(row.maxDuration, *options.retry.maxDuration);
        EXPECT_EQ(1234ms, options.pageDeadline);
    }
}

/// A 70-hit snapshot in three pages, with every annotation shape, read from the point in time while the live corpus
/// changes between pages; the bodies of the three requests are pinned for both cluster variants.
TEST_F(IndexerClientSyncAdapter, CaptureWalksEveryPage)
{
    const std::vector<nlohmann::json> shapes {
        nlohmann::json::parse(R"({"status":"open","owner":"ana","score":3,"flag":true})"),
        nlohmann::json::parse(R"({"ticket":{"id":"T-1","links":{"tracker":"X-9"}}})"),
        nlohmann::json::parse(R"([1,"two",{"three":3}])"),
        nlohmann::json("plain text"),
        nlohmann::json(42.5),
    };

    for (const std::string cluster : {"c1", ""})
    {
        SCOPED_TRACE(cluster.empty() ? "without a cluster" : "with a cluster");
        resetAll();
        auto env = startPitNode();
        // Two indices with their own corpora: the open must reach the one asked for.
        constexpr auto OTHER {"wazuh-states-inventory-system"};
        std::vector<std::pair<std::string, std::string>> expected;
        std::vector<std::pair<std::string, std::string>> expectedOther;
        {
            std::lock_guard<std::mutex> lock(env.pit->mutex);
            for (std::size_t k = 0; k < 70; ++k)
            {
                const auto id = "doc-" + std::to_string(k);
                env.pit->corpora[INDEX].push_back(caseHit(id, shapes[k % shapes.size()]));
                expected.emplace_back(id, shapes[k % shapes.size()].dump());
            }
            for (std::size_t k = 0; k < 3; ++k)
            {
                const auto id = "other-" + std::to_string(k);
                env.pit->corpora[OTHER].push_back(caseHit(id, nlohmann::json {{"other", k}}));
                expectedOther.emplace_back(id, nlohmann::json {{"other", k}}.dump());
            }
        }
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));

        std::vector<std::pair<std::string, std::string>> sunk;
        const auto sink = [&sunk, pit = env.pit](std::string_view id, std::string value)
        {
            sunk.emplace_back(std::string {id}, std::move(value));
            if (sunk.size() == invsync::indexer::CAPTURE_PAGE_SIZE)
            {
                // Between pages 1 and 2: the live corpus changes; the point in time does not.
                std::lock_guard<std::mutex> lock(pit->mutex);
                pit->corpora[INDEX].clear();
                pit->corpora[INDEX].push_back(caseHit("late", "added after the open"));
            }
            return true;
        };
        const auto before = Clock::now();
        const auto until = before + 3s;
        const auto result = adapter.captureAnnotations(INDEX, "007", cluster, CASE_PATH, until, sink);
        const auto after = Clock::now();

        EXPECT_EQ(End::Complete, result.end) << result.reason;
        EXPECT_EQ(expected, sunk);

        const auto keepAlive = env.pit->openKeepAliveMs();
        EXPECT_GE(keepAlive, std::chrono::duration_cast<std::chrono::milliseconds>(until - after).count() + 5000);
        EXPECT_LE(keepAlive, std::chrono::duration_cast<std::chrono::milliseconds>(until - before).count() + 5000);

        const auto bodies = env.pit->searchRequests();
        ASSERT_EQ(3U, bodies.size());
        nlohmann::json page;
        page["size"] = 32;
        page["query"] = expectedCaptureQuery(cluster);
        page["sort"] = nlohmann::json::parse(R"([{"_shard_doc":"asc"}])");
        page["_source"] = nlohmann::json::array({"wazuh.case"});
        page["pit"] = {{"id", "pit-1"}, {"keep_alive", std::to_string(keepAlive) + "ms"}};
        auto first = page;
        first["track_total_hits"] = true;
        EXPECT_EQ(first.dump(), bodies[0]);
        auto second = page;
        second["search_after"] = nlohmann::json::array({32});
        EXPECT_EQ(second.dump(), bodies[1]);
        auto third = page;
        third["search_after"] = nlohmann::json::array({64});
        EXPECT_EQ(third.dump(), bodies[2]);

        EXPECT_TRUE(env.pit->waitDeleted("pit-1")) << "the point in time was not deleted";

        Sunk other;
        const auto otherResult =
            adapter.captureAnnotations(OTHER, "007", cluster, CASE_PATH, Clock::now() + 3s, other.sink());
        EXPECT_EQ(End::Complete, otherResult.end) << otherResult.reason;
        EXPECT_EQ(expectedOther, other.values) << "the capture read another index's corpus";
        {
            std::lock_guard<std::mutex> lock(env.pit->mutex);
            ASSERT_EQ(2U, env.pit->openPaths.size());
            EXPECT_EQ(std::string {"/"} + INDEX + "/_search/point_in_time", env.pit->openPaths[0]);
            EXPECT_EQ(std::string {"/"} + OTHER + "/_search/point_in_time", env.pit->openPaths[1]);
        }
        EXPECT_TRUE(env.pit->waitDeleted("pit-2"));
    }

    {
        SCOPED_TRACE("a window over 25 s");
        resetAll();
        auto env = startPitNode();
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        Sunk sunk;
        const auto result = adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, Clock::now() + 26s, sunk.sink());
        EXPECT_EQ(End::Complete, result.end) << result.reason;
        EXPECT_EQ(30000, env.pit->openKeepAliveMs());
        EXPECT_TRUE(env.pit->waitDeleted("pit-1"));
    }
}

/// One block per row of the outcome table: the result, the exact cause of a failure, and the point in time deleted
/// by id whenever the open returned one.
TEST_F(IndexerClientSyncAdapter, CaptureOutcomes)
{
    struct Block
    {
        std::string name;
        std::size_t corpus {0};
        std::string runtime;
        std::chrono::milliseconds window {3000};
        std::chrono::milliseconds pageDeadline {30000};
        std::function<void(PitNode&)> setup;
        std::function<bool(std::string_view, std::string)> sink;
        End end {End::Complete};
        std::optional<ConnectorError::Cause> cause;
        std::optional<std::vector<std::pair<std::string, std::string>>> delivered;
        bool opened {true}; ///< The open returned a handle: pit-1 must be deleted.
        std::function<void(PitNode&, std::int64_t elapsedMs)> check;
    };

    const auto notFoundBody =
        std::string {R"({"error":{"root_cause":[{"type":"index_not_found_exception","reason":"no such index"}],)"
                     R"("type":"index_not_found_exception","reason":"no such index"},"status":404})"};
    const auto contextMissing =
        std::string {R"({"error":{"root_cause":[{"type":"search_context_missing_exception","reason":"gone"}],)"
                     R"("type":"search_context_missing_exception","reason":"gone"},"status":404})"};
    const auto smallCap = std::string {"wazuh_modules.indexer_client_max_response_bytes=64000\n"};

    std::vector<Block> blocks;
    blocks.push_back({"open 404 index_not_found_exception",
                      0,
                      {},
                      3000ms,
                      30000ms,
                      [&](PitNode& env) { env.pit->intercept = answer(Call::Open, 1, 404, notFoundBody); },
                      {},
                      End::Missing,
                      {},
                      {},
                      false,
                      {}});
    for (const int status : {400, 405})
    {
        blocks.push_back({"open " + std::to_string(status),
                          0,
                          {},
                          3000ms,
                          30000ms,
                          [status](PitNode& env) { env.pit->intercept = answer(Call::Open, 1, status); },
                          {},
                          End::Rejected,
                          {},
                          {},
                          false,
                          {}});
    }
    for (const int status : {401, 403, 408, 500})
    {
        blocks.push_back({"open " + std::to_string(status) + ", sent once",
                          0,
                          {},
                          4000ms,
                          30000ms,
                          [status](PitNode& env) { env.pit->intercept = answer(Call::Open, 1, status); },
                          {},
                          End::Failed,
                          ConnectorError::Cause::RetryExhausted,
                          {},
                          false,
                          [](PitNode& env, std::int64_t elapsed)
                          {
                              EXPECT_EQ(1U, env.pit->openCount()) << "a refused open is not sent again";
                              EXPECT_LT(elapsed, 1500) << "a denial must fail well before the cutoff";
                          }});
    }
    blocks.push_back({"open throttled, then denied: the denial ends it",
                      0,
                      {},
                      5000ms,
                      30000ms,
                      [](PitNode& env)
                      {
                          env.pit->intercept = [](Call call, std::size_t ordinal, const nlohmann::json&, Rule& reply)
                          {
                              if (call == Call::Open)
                              {
                                  reply.status = ordinal == 1 ? 429 : 403;
                                  reply.body = "{}";
                              }
                          };
                      },
                      {},
                      End::Failed,
                      ConnectorError::Cause::RetryExhausted,
                      {},
                      false,
                      [](PitNode& env, std::int64_t elapsed)
                      {
                          EXPECT_EQ(2U, env.pit->openCount()) << "nothing is sent after the denial";
                          EXPECT_LT(elapsed, 1500);
                      }});
    for (const auto& [status, body] : std::vector<std::pair<int, std::string>> {
             {404, R"({"error":{"type":"something_else"},"status":404})"}, {409, "{}"}})
    {
        blocks.push_back({"open " + std::to_string(status),
                          0,
                          {},
                          3000ms,
                          30000ms,
                          [status = status, body = body](PitNode& env)
                          { env.pit->intercept = answer(Call::Open, 1, status, body); },
                          {},
                          End::Failed,
                          ConnectorError::Cause::DocumentRejected,
                          {},
                          false,
                          {}});
    }
    blocks.push_back({"open 429 on every attempt",
                      0,
                      {},
                      3000ms,
                      30000ms,
                      [](PitNode& env) { env.pit->intercept = answer(Call::Open, 1, 429); },
                      {},
                      End::Failed,
                      ConnectorError::Cause::RetryExhausted,
                      {},
                      false,
                      [](PitNode& env, std::int64_t elapsed)
                      {
                          EXPECT_GE(env.pit->openCount(), 2U);
                          EXPECT_LT(elapsed, 3000) << "the retry duration ends a throttled open before the cutoff";
                      }});
    blocks.push_back({"open cut mid-transfer, the node kept down",
                      0,
                      {},
                      4000ms,
                      30000ms,
                      [](PitNode& env)
                      {
                          env.pit->intercept =
                              [red = env.red](Call call, std::size_t, const nlohmann::json&, Rule& reply)
                          {
                              if (call == Call::Open)
                              {
                                  red->store(true);
                                  reply.body = R"({"pit_id":"pit-cut",)" + std::string(4096, ' ') + "}";
                                  reply.cutAfter = 16;
                              }
                          };
                      },
                      {},
                      End::Failed,
                      ConnectorError::Cause::RetryExhausted,
                      {},
                      false,
                      [](PitNode&, std::int64_t elapsed) { EXPECT_LT(elapsed, 4000); }});
    blocks.push_back({"open held past a short until, the node turned down before it",
                      0,
                      {},
                      1500ms,
                      30000ms,
                      [](PitNode& env)
                      {
                          env.pit->intercept =
                              [red = env.red](Call call, std::size_t, const nlohmann::json&, Rule& reply)
                          {
                              if (call == Call::Open)
                              {
                                  red->store(true);
                                  reply.latency = 3000ms;
                              }
                          };
                      },
                      {},
                      End::Failed,
                      ConnectorError::Cause::Unavailable,
                      {},
                      false,
                      {}});
    blocks.push_back({"open 200 over the query cap",
                      0,
                      smallCap,
                      3000ms,
                      30000ms,
                      [](PitNode& env)
                      {
                          env.pit->intercept = [](Call call, std::size_t, const nlohmann::json&, Rule& reply)
                          {
                              if (call == Call::Open)
                              {
                                  reply.body = R"({"pit_id":"pit-1","pad":")" + std::string(9000, 'x') + R"("})";
                              }
                          };
                      },
                      {},
                      End::Failed,
                      ConnectorError::Cause::DocumentRejected,
                      {},
                      false,
                      {}});
    blocks.push_back({"page 2: 403, sent once",
                      40,
                      {},
                      3000ms,
                      30000ms,
                      [](PitNode& env) { env.pit->intercept = answer(Call::Search, 2, 403); },
                      {},
                      End::Failed,
                      ConnectorError::Cause::RetryExhausted,
                      filled(1, 32),
                      true,
                      [](PitNode& env, std::int64_t) { EXPECT_EQ(2U, env.pit->searchCount()); }});
    blocks.push_back({"page 2: 403 over the wire cap",
                      40,
                      smallCap,
                      3000ms,
                      30000ms,
                      [](PitNode& env)
                      {
                          env.pit->intercept = [](Call call, std::size_t ordinal, const nlohmann::json&, Rule& reply)
                          {
                              if (call == Call::Search && ordinal >= 2)
                              {
                                  reply.status = 403;
                                  reply.bodySize = 70000;
                              }
                          };
                      },
                      {},
                      End::Failed,
                      ConnectorError::Cause::Unavailable,
                      filled(1, 32),
                      true,
                      {}});
    blocks.push_back({"page 2: 400",
                      40,
                      {},
                      3000ms,
                      30000ms,
                      [](PitNode& env) { env.pit->intercept = answer(Call::Search, 2, 400); },
                      {},
                      End::Rejected,
                      {},
                      filled(1, 32),
                      true,
                      {}});
    blocks.push_back({"page 2: 404 search_context_missing_exception",
                      40,
                      {},
                      3000ms,
                      30000ms,
                      [&](PitNode& env) { env.pit->intercept = answer(Call::Search, 2, 404, contextMissing); },
                      {},
                      End::Failed,
                      ConnectorError::Cause::Other,
                      filled(1, 32),
                      true,
                      {}});
    blocks.push_back({"page 2: 404 padded between the query cap and the wire cap, the marker at its end",
                      40,
                      smallCap,
                      3000ms,
                      30000ms,
                      [](PitNode& env)
                      {
                          const auto padded =
                              R"({"pad":")" + std::string(20000, 'x') +
                              R"(","error":{"type":"search_context_missing_exception","reason":"gone"},"status":404})";
                          env.pit->intercept = answer(Call::Search, 2, 404, padded);
                      },
                      {},
                      End::Failed,
                      ConnectorError::Cause::Other,
                      filled(1, 32),
                      true,
                      {}});
    blocks.push_back(
        {"page 2: 200 with a failed shard, sent once",
         40,
         {},
         3000ms,
         30000ms,
         [](PitNode& env)
         {
             env.pit->intercept =
                 answer(Call::Search,
                        2,
                        200,
                        R"({"took":1,"timed_out":false,"_shards":{"total":2,"successful":1,"skipped":0,"failed":1,)"
                        R"("failures":[{"shard":0,"reason":{"type":"node_disconnected_exception"}}]},)"
                        R"("hits":{"hits":[]}})");
         },
         {},
         End::Failed,
         ConnectorError::Cause::RetryExhausted,
         filled(1, 32),
         true,
         [](PitNode& env, std::int64_t) { EXPECT_EQ(2U, env.pit->searchCount()); }});
    blocks.push_back({"page 2 held past a short page deadline",
                      40,
                      {},
                      5000ms,
                      400ms,
                      [](PitNode& env)
                      {
                          env.pit->intercept = [](Call call, std::size_t ordinal, const nlohmann::json&, Rule& reply)
                          {
                              if (call == Call::Search && ordinal >= 2)
                              {
                                  reply.latency = 2000ms;
                              }
                          };
                      },
                      {},
                      End::Failed,
                      ConnectorError::Cause::RetryExhausted,
                      filled(1, 32),
                      true,
                      [](PitNode&, std::int64_t elapsed) { EXPECT_LT(elapsed, 2000); }});
    blocks.push_back({"page 2: 200 between the query cap and the wire cap",
                      40,
                      smallCap,
                      3000ms,
                      30000ms,
                      [](PitNode& env)
                      {
                          env.pit->intercept = [](Call call, std::size_t ordinal, const nlohmann::json&, Rule& reply)
                          {
                              if (call == Call::Search && ordinal >= 2)
                              {
                                  reply.bodySize = 20000;
                              }
                          };
                      },
                      {},
                      End::PageTooLarge,
                      {},
                      filled(1, 32),
                      true,
                      {}});

    auto stopCalls = std::make_shared<std::size_t>(0);
    blocks.push_back({"the sink stops on the 5th hit",
                      40,
                      {},
                      3000ms,
                      30000ms,
                      {},
                      [stopCalls](std::string_view, std::string) { return ++*stopCalls < 5; },
                      End::Stopped,
                      {},
                      {},
                      true,
                      [stopCalls](PitNode& env, std::int64_t)
                      {
                          EXPECT_EQ(5U, *stopCalls);
                          std::this_thread::sleep_for(200ms);
                          EXPECT_EQ(1U, env.pit->searchCount()) << "a request after the sink stopped";
                      }});
    blocks.push_back({"a full page 1 whose last hit has no sort",
                      40,
                      {},
                      3000ms,
                      30000ms,
                      [](PitNode& env)
                      {
                          std::lock_guard<std::mutex> lock(env.pit->mutex);
                          env.pit->live[31]["sort"] = nullptr;
                      },
                      {},
                      End::CursorIncomplete,
                      {},
                      filled(1, 32),
                      true,
                      [](PitNode& env, std::int64_t) { EXPECT_EQ(1U, env.pit->searchCount()); }});

    {
        auto delivered = filled(1, 33);
        blocks.push_back(
            {"a last page of 33 hits whose tail has no sort",
             33,
             {},
             3000ms,
             30000ms,
             [](PitNode& env)
             {
                 env.pit->intercept = [](Call call, std::size_t ordinal, const nlohmann::json&, Rule& reply)
                 {
                     if (call != Call::Search || ordinal != 1)
                     {
                         return;
                     }
                     // More hits than the page size, the last without a cursor token: the library takes
                     // it for the last page.
                     nlohmann::json hits = nlohmann::json::array();
                     for (std::size_t k = 1; k <= 33; ++k)
                     {
                         auto hit = caseHit("d" + std::to_string(k), nlohmann::json {{"n", k}});
                         hit["_index"] = INDEX;
                         if (k < 33)
                         {
                             hit["sort"] = nlohmann::json::array({k});
                         }
                         hits.push_back(std::move(hit));
                     }
                     reply.status = 200;
                     reply.body = std::string {R"({"took":1,"timed_out":false,)"} + PitFake::okShards() +
                                  R"(,"hits":{"total":{"value":33,"relation":"eq"},"hits":)" + hits.dump() + "}}";
                 };
             },
             {},
             End::CursorIncomplete,
             {},
             delivered,
             true,
             [](PitNode& env, std::int64_t) { EXPECT_EQ(1U, env.pit->searchCount()); }});
    }

    const std::vector<std::pair<std::string, nlohmann::json>> unusable {
        {"no _id", nlohmann::json {{"_source", {{"wazuh", {{"case", {{"n", 3}}}}}}}}},
        {"a numeric _id", nlohmann::json {{"_id", 3}, {"_source", {{"wazuh", {{"case", {{"n", 3}}}}}}}}},
        {"no value at the path", nlohmann::json {{"_id", "d3"}, {"_source", {{"wazuh", {{"other", 1}}}}}}},
        {"a null value", nlohmann::json {{"_id", "d3"}, {"_source", {{"wazuh", {{"case", nullptr}}}}}}},
    };
    for (const auto& [kind, hit] : unusable)
    {
        auto others = filled(1, 2);
        const auto tail = filled(4, 5);
        others.insert(others.end(), tail.begin(), tail.end());
        blocks.push_back({"one unusable hit (" + kind + ") on a short last page",
                          5,
                          {},
                          3000ms,
                          30000ms,
                          [hit = hit](PitNode& env)
                          {
                              std::lock_guard<std::mutex> lock(env.pit->mutex);
                              env.pit->live[2] = hit;
                          },
                          {},
                          End::CursorIncomplete,
                          {},
                          others,
                          true,
                          {}});
    }
    {
        auto others = filled(1, 9);
        const auto tail = filled(11, 32);
        others.insert(others.end(), tail.begin(), tail.end());
        blocks.push_back({"a full page 1 with one unusable hit and a valid last sort",
                          40,
                          {},
                          3000ms,
                          30000ms,
                          [](PitNode& env)
                          {
                              std::lock_guard<std::mutex> lock(env.pit->mutex);
                              env.pit->live[9]["_source"] = nlohmann::json::object();
                          },
                          {},
                          End::CursorIncomplete,
                          {},
                          others,
                          true,
                          [](PitNode& env, std::int64_t)
                          {
                              std::this_thread::sleep_for(200ms);
                              EXPECT_EQ(1U, env.pit->searchCount()) << "a second page was asked for";
                          }});
    }

    for (auto& block : blocks)
    {
        SCOPED_TRACE(block.name);
        resetAll();
        auto env = startPitNode();
        fill(*env.pit, block.corpus);
        if (block.setup)
        {
            block.setup(env);
        }
        startRuntime(block.runtime);
        makeClient(testSpec());
        auto opts = options(1 * MIB);
        opts.pageDeadline = block.pageDeadline;
        auto& adapter = makeAdapter(opts);

        Sunk sunk;
        const auto started = Clock::now();
        const auto result = adapter.captureAnnotations(
            INDEX, "007", "c1", CASE_PATH, started + block.window, block.sink ? block.sink : sunk.sink());
        const auto elapsed = millisSince(started);

        EXPECT_EQ(block.end, result.end) << result.reason;
        if (block.cause)
        {
            EXPECT_EQ(*block.cause, result.cause) << result.reason;
            EXPECT_FALSE(result.reason.empty());
        }
        if (block.delivered)
        {
            EXPECT_EQ(*block.delivered, sunk.values);
        }
        if (block.check)
        {
            block.check(env, elapsed);
        }
        if (block.opened)
        {
            EXPECT_TRUE(env.pit->waitDeleted("pit-1")) << "the point in time was not deleted";
        }
        else
        {
            std::this_thread::sleep_for(200ms);
            EXPECT_TRUE(env.pit->deleted().empty()) << "a DELETE without an opened point in time";
        }
    }

    {
        SCOPED_TRACE("the node marked down before the call");
        resetAll();
        auto env = startPitNode();
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        env.red->store(true);
        ASSERT_TRUE(waitFor([&] { return !adapter.isAvailable(); })) << "the client never saw the node down";
        Sunk sunk;
        const auto started = Clock::now();
        const auto result = adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, started + 3s, sunk.sink());
        EXPECT_EQ(End::Failed, result.end);
        EXPECT_EQ(ConnectorError::Cause::Unavailable, result.cause);
        EXPECT_FALSE(result.reason.empty());
        EXPECT_LT(millisSince(started), 100);
        EXPECT_EQ(0U, env.pit->openCount()) << "a request without a usable node";
    }

    {
        SCOPED_TRACE("the runtime's point-in-time slots are all taken");
        resetAll();
        auto env = startPitNode();
        startRuntime("wazuh_modules.indexer_client_max_open_pits=1\n");
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        auto held = m_client->query()->pit({INDEX}, {}, {}, Clock::now() + 3s);
        ASSERT_TRUE(held.ok()) << held.reason;
        Sunk sunk;
        const auto result = adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, Clock::now() + 3s, sunk.sink());
        EXPECT_EQ(End::Failed, result.end);
        EXPECT_EQ(ConnectorError::Cause::Unavailable, result.cause) << result.reason;
        EXPECT_FALSE(result.reason.empty());
        EXPECT_EQ(1U, env.pit->openCount()) << "the capture's open must not reach the indexer";
    }

    {
        SCOPED_TRACE("the sink throws on the 3rd hit");
        resetAll();
        auto env = startPitNode();
        fill(*env.pit, 5);
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        std::size_t calls {0};
        try
        {
            adapter.captureAnnotations(INDEX,
                                       "007",
                                       "c1",
                                       CASE_PATH,
                                       Clock::now() + 3s,
                                       [&calls](std::string_view, std::string)
                                       {
                                           if (++calls == 3)
                                           {
                                               throw std::length_error {"the sink failed"};
                                           }
                                           return true;
                                       });
            ADD_FAILURE() << "the sink's exception was swallowed";
        }
        catch (const std::length_error& error)
        {
            EXPECT_STREQ("the sink failed", error.what());
        }
        EXPECT_EQ(3U, calls);
        EXPECT_TRUE(env.pit->waitDeleted("pit-1")) << "the point in time was not released on the exception";
    }

    {
        SCOPED_TRACE("until already passed");
        resetAll();
        auto env = startPitNode();
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        Sunk sunk;
        const auto result = adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, Clock::now(), sunk.sink());
        EXPECT_EQ(End::Cut, result.end);
        EXPECT_EQ(0U, env.pit->openCount());
    }

    {
        SCOPED_TRACE("closing");
        resetAll();
        auto env = startPitNode();
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        m_closing->store(true);
        Sunk sunk;
        const auto result = adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, Clock::now() + 3s, sunk.sink());
        EXPECT_EQ(End::Failed, result.end);
        EXPECT_EQ(ConnectorError::Cause::Unavailable, result.cause);
        EXPECT_FALSE(result.reason.empty());
        EXPECT_EQ(0U, env.pit->openCount());
    }
}

/// The cutoff: a page in flight at `until`, a sink that runs past it on each kind of page ending, a denied open whose
/// retry is in flight at `until`, and an open answered after it.
TEST_F(IndexerClientSyncAdapter, CaptureCutoff)
{
    {
        SCOPED_TRACE("page 2 held across until");
        resetAll();
        auto env = startPitNode();
        fill(*env.pit, 40);
        env.pit->intercept = [](Call call, std::size_t ordinal, const nlohmann::json&, Rule& reply)
        {
            if (call == Call::Search && ordinal == 2)
            {
                reply.latency = 3000ms;
            }
        };
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        Sunk sunk;
        const auto started = Clock::now();
        const auto result = adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, started + 1s, sunk.sink());
        EXPECT_EQ(End::Cut, result.end) << result.reason;
        EXPECT_EQ(filled(1, 32), sunk.values);
        EXPECT_LT(millisSince(started), 1300) << "the cut came long after until";
        EXPECT_TRUE(env.pit->waitDeleted("pit-1"));
    }

    struct Ending
    {
        const char* name;
        std::size_t corpus;
        bool lastWithoutSort;
        std::size_t delivered;
    };
    for (const auto& ending : {Ending {"a full page with a sort token", 40, false, 32},
                               Ending {"a short last page", 5, false, 5},
                               Ending {"a full last page without sort", 32, true, 32}})
    {
        SCOPED_TRACE(ending.name);
        resetAll();
        auto env = startPitNode();
        fill(*env.pit, ending.corpus);
        if (ending.lastWithoutSort)
        {
            std::lock_guard<std::mutex> lock(env.pit->mutex);
            env.pit->live[31]["sort"] = nullptr;
        }
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        std::size_t calls {0};
        const auto until = Clock::now() + 500ms;
        const auto result = adapter.captureAnnotations(INDEX,
                                                       "007",
                                                       "c1",
                                                       CASE_PATH,
                                                       until,
                                                       [&calls, until](std::string_view, std::string)
                                                       {
                                                           if (++calls == 1)
                                                           {
                                                               std::this_thread::sleep_until(until + 100ms);
                                                           }
                                                           return true;
                                                       });
        EXPECT_EQ(End::Cut, result.end) << result.reason;
        EXPECT_EQ(ending.delivered, calls) << "every hit of the page is handed over before the cut";
        std::this_thread::sleep_for(200ms);
        EXPECT_EQ(1U, env.pit->searchCount()) << "a request after the cutoff";
        EXPECT_TRUE(env.pit->waitDeleted("pit-1"));
    }

    {
        SCOPED_TRACE("the sink runs past until and then stops the read");
        resetAll();
        auto env = startPitNode();
        fill(*env.pit, 40);
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        std::size_t calls {0};
        const auto until = Clock::now() + 500ms;
        const auto result = adapter.captureAnnotations(INDEX,
                                                       "007",
                                                       "c1",
                                                       CASE_PATH,
                                                       until,
                                                       [&calls, until](std::string_view, std::string)
                                                       {
                                                           if (++calls == 2)
                                                           {
                                                               std::this_thread::sleep_until(until + 100ms);
                                                               return false;
                                                           }
                                                           return true;
                                                       });
        EXPECT_EQ(End::Stopped, result.end) << "the sink's stop wins over the clock";
        EXPECT_EQ(2U, calls);
        EXPECT_EQ(1U, env.pit->searchCount());
        EXPECT_TRUE(env.pit->waitDeleted("pit-1"));
    }

    {
        SCOPED_TRACE("open denied, every later open held across until: the denial is the answer");
        resetAll();
        auto env = startPitNode();
        env.pit->intercept = [](Call call, std::size_t ordinal, const nlohmann::json&, Rule& reply)
        {
            if (call == Call::Open && ordinal == 1)
            {
                reply.status = 403;
                reply.body = "{}";
            }
            else if (call == Call::Open)
            {
                reply.latency = 3000ms;
            }
        };
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        Sunk sunk;
        const auto result = adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, Clock::now() + 1s, sunk.sink());
        EXPECT_EQ(End::Failed, result.end) << "a denied open is never a cut";
        EXPECT_EQ(ConnectorError::Cause::RetryExhausted, result.cause);
        EXPECT_FALSE(result.reason.empty());
        EXPECT_TRUE(sunk.values.empty());
        EXPECT_EQ(1U, env.pit->openCount()) << "a denied open is not sent again";
        EXPECT_EQ(0U, env.pit->searchCount());
    }

    {
        SCOPED_TRACE("open answered after until");
        resetAll();
        auto env = startPitNode();
        env.pit->intercept = [](Call call, std::size_t, const nlohmann::json&, Rule& reply)
        {
            if (call == Call::Open)
            {
                reply.latency = 900ms;
            }
        };
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(1 * MIB));
        Sunk sunk;
        const auto result =
            adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, Clock::now() + 500ms, sunk.sink());
        EXPECT_EQ(End::Cut, result.end) << result.reason;
        std::this_thread::sleep_for(800ms); // The open is answered meanwhile; the library learns no id.
        EXPECT_EQ(0U, env.pit->searchCount());
        EXPECT_TRUE(env.pit->deleted().empty()) << "the abandoned open has no id to delete";
    }
}

/// The clean's barrier: a committed chunk whose `_bulk` is held and an open chunk behind it are both answered before
/// it returns; a release after `until`, or none, fails it Unavailable. The capture runs no barrier of its own.
TEST_F(IndexerClientSyncAdapter, SettlePendingWritesBeforeACapture)
{
    const auto bulkRequests = [](const Node& node)
    {
        std::vector<Clock::time_point> at;
        for (const auto& request : node.fake->requests())
        {
            if (request.path.find("_bulk") != std::string::npos)
            {
                at.push_back(request.receivedAt);
            }
        }
        return at;
    };
    // s1 committed and held on the wire, s2 open behind it (one 1000-byte upsert per chunk).
    const auto stageTwo = [](Adapter& adapter)
    {
        stage(adapter, "s1", document('a', 1000));
        adapter.endSession();
        stage(adapter, "s2", document('b', 1000));
        adapter.endSession();
    };

    {
        // The barrier alone answers "settled" when nothing is pending, whatever the clock says: the deadline check
        // after it is what refuses a budget that is already spent.
        SCOPED_TRACE("nothing pending, the deadline already passed");
        resetAll();
        auto env = startPitNode();
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(5000));
        try
        {
            adapter.settlePendingWrites(Clock::now() - 1ms);
            ADD_FAILURE() << "a spent budget must not count as settled in time";
        }
        catch (const ConnectorError& e)
        {
            EXPECT_EQ(e.cause(), ConnectorError::Cause::Unavailable);
        }
        EXPECT_NO_THROW(adapter.settlePendingWrites(Clock::now() + 5s));
    }

    {
        SCOPED_TRACE("closing, with nothing pending");
        resetAll();
        auto env = startPitNode();
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(5000));
        m_closing->store(true);
        try
        {
            adapter.settlePendingWrites(Clock::now() + 5s);
            ADD_FAILURE() << "a closing module settled the clean's writes";
        }
        catch (const ConnectorError& e)
        {
            EXPECT_EQ(ConnectorError::Cause::Unavailable, e.cause());
        }
    }

    {
        SCOPED_TRACE("both replies held, released one by one before until");
        resetAll();
        auto env = startPitNode();
        env.bulkGates->hold(1);
        env.bulkGates->hold(2);
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(5000));
        stageTwo(adapter);
        ASSERT_TRUE(env.bulkGates->waitHeld(1)) << "s1 never reached the indexer";

        std::atomic<bool> returned {false};
        std::optional<ConnectorError> error;
        std::thread settler {[&]
                             {
                                 try
                                 {
                                     adapter.settlePendingWrites(Clock::now() + 10s);
                                 }
                                 catch (const ConnectorError& e)
                                 {
                                     error = e;
                                 }
                                 returned.store(true);
                             }};
        const JoinOnExit joined {settler, [&] { env.bulkGates->releaseAll(); }};

        std::this_thread::sleep_for(300ms);
        EXPECT_FALSE(returned.load()) << "it returned while s1 was held";
        env.bulkGates->release(1);
        ASSERT_TRUE(env.bulkGates->waitHeld(2)) << "s2 was not sent once s1 was answered";
        std::this_thread::sleep_for(300ms);
        EXPECT_FALSE(returned.load()) << "it returned while s2 was held";
        env.bulkGates->release(2);
        EXPECT_TRUE(waitFor([&] { return returned.load(); })) << "it did not return once both were answered";
        settler.join();

        EXPECT_FALSE(error.has_value()) << (error ? error->what() : "");
        ASSERT_EQ(2U, bulkRequests(env.node).size());
        const auto outcomes = adapter.flushSessions(2);
        ASSERT_EQ(2U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        EXPECT_TRUE(outcomes[1].ok) << outcomes[1].reason;
    }

    {
        SCOPED_TRACE("released after until");
        resetAll();
        auto env = startPitNode();
        env.node.bulk->push(BulkScript::items().held());
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(5000));
        stageTwo(adapter);
        ASSERT_TRUE(waitFor([&] { return env.node.fake->heldNow() == 1; }));
        const auto until = Clock::now() + 500ms;
        std::thread releaser {[&]
                              {
                                  std::this_thread::sleep_until(until + 200ms);
                                  env.node.fake->releaseHeld();
                              }};
        const JoinOnExit joined {releaser};
        std::optional<ConnectorError::Cause> cause;
        try
        {
            adapter.settlePendingWrites(until);
        }
        catch (const ConnectorError& e)
        {
            cause = e.cause();
        }
        releaser.join();
        ASSERT_TRUE(cause.has_value()) << "a write settled after until counted as in time";
        EXPECT_EQ(ConnectorError::Cause::Unavailable, *cause);
    }

    {
        SCOPED_TRACE("never answered");
        resetAll();
        auto env = startPitNode();
        env.node.bulk->push(BulkScript::items().held());
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(5000));
        stageTwo(adapter);
        ASSERT_TRUE(waitFor([&] { return env.node.fake->heldNow() == 1; }));
        const auto started = Clock::now();
        std::optional<ConnectorError::Cause> cause;
        try
        {
            adapter.settlePendingWrites(started + 600ms);
        }
        catch (const ConnectorError& e)
        {
            cause = e.cause();
        }
        const auto elapsed = millisSince(started);
        ASSERT_TRUE(cause.has_value());
        EXPECT_EQ(ConnectorError::Cause::Unavailable, *cause);
        EXPECT_GE(elapsed, 550);
        EXPECT_LT(elapsed, 600 + 500) << "it outlived its until";
    }

    {
        SCOPED_TRACE("the capture runs no barrier");
        resetAll();
        auto env = startPitNode();
        fill(*env.pit, 3);
        env.node.bulk->push(BulkScript::items().held());
        startRuntime();
        makeClient(testSpec());
        auto& adapter = makeAdapter(options(5000));
        stageTwo(adapter);
        ASSERT_TRUE(waitFor([&] { return env.node.fake->heldNow() == 1; }));
        Sunk sunk;
        const auto result = adapter.captureAnnotations(INDEX, "007", "c1", CASE_PATH, Clock::now() + 3s, sunk.sink());
        EXPECT_EQ(End::Complete, result.end) << result.reason;
        EXPECT_EQ(filled(1, 3), sunk.values);
        EXPECT_EQ(1U, env.node.fake->heldNow()) << "s1 is still held";
        EXPECT_EQ(1U, bulkRequests(env.node).size()) << "the open chunk was sent";
        EXPECT_TRUE(env.pit->waitDeleted("pit-1"));
    }
}

/// A SessionProcessor with a real CaseStash on the real adapter: the clean settles the adapter's writes before its
/// capture, and a delete held past the clean's deadline fails it at that deadline with the captured values published.
TEST_F(IndexerClientSyncAdapter, CleanThroughTheRealAdapter)
{
    constexpr auto CLUSTER {"test-cluster"};
    const auto prepare = [](const std::string& body)
    {
        auto result = invsync::sync::validateFullSession(body, "001", CLUSTER);
        auto* session = std::get_if<invsync::sync::ValidatedSession>(&result);
        if (session == nullptr)
        {
            throw std::runtime_error {"test session failed validation"};
        }
        return std::move(*session);
    };
    const auto body = invsync::test::buildCleansSession(invsync::test::SessionSpec {}, {INDEX});
    auto opts = options(1 * MIB);
    // A 4 s clean: its captures stop at 2 s, which leaves the near-cap page below a wide margin.
    opts.budgets.stateful = 4000ms;
    opts.budgets.statefulRetry = 1500ms;

    {
        SCOPED_TRACE("a held write is settled before the capture");
        resetAll();
        auto env = startPitNode();
        fill(*env.pit, 2);
        env.node.bulk->push(BulkScript::items().held());
        startRuntime(std::string {"wazuh_modules.indexer_client_max_response_bytes=64000\n"});
        makeClient(testSpec());
        auto& adapter = makeAdapter(opts);
        auto stash = std::make_shared<invsync::sync::CaseStash>();
        const invsync::sync::SessionProcessor processor {CLUSTER, nullptr, 0, stash};
        const auto session = prepare(body);

        stage(adapter, "K", document('a'));
        adapter.endSession();
        invsync::sync::ProcessOutcome outcome;
        std::thread clean {[&] { outcome = processor.executeImmediate(session, adapter); }};
        const JoinOnExit joined {clean, [&] { env.node.fake->releaseHeld(); }};
        ASSERT_TRUE(waitFor([&] { return env.node.fake->heldNow() == 1; })) << "the write never reached the indexer";
        std::this_thread::sleep_for(300ms);
        EXPECT_EQ(0U, env.pit->openCount()) << "a capture opened while a write was on the wire";
        const auto releasedAt = Clock::now();
        env.node.fake->releaseHeld();
        clean.join();

        EXPECT_EQ(200, outcome.status) << outcome.body;
        ASSERT_EQ(1U, env.pit->openCount());
        for (const auto& request : env.node.fake->requests())
        {
            if (request.path.find("point_in_time") != std::string::npos && request.method == "POST")
            {
                EXPECT_GE(request.receivedAt, releasedAt) << "the capture overtook the held write";
            }
        }
        EXPECT_TRUE(stash->find("001", INDEX, "d1").has_value());
        EXPECT_TRUE(env.pit->waitDeleted("pit-1"));
    }

    {
        SCOPED_TRACE("the delete held past the clean's deadline");
        resetAll();
        auto env = startPitNode(DBQ_OK, 6000ms);
        // Values that bring the single page just under the query cap (64000 / 8 bytes).
        std::vector<std::pair<std::string, nlohmann::json>> scripted;
        {
            std::lock_guard<std::mutex> lock(env.pit->mutex);
            for (int k = 1; k <= 6; ++k)
            {
                scripted.emplace_back("big-" + std::to_string(k),
                                      nlohmann::json(std::string(1050, static_cast<char>('a' + k))));
                env.pit->live.push_back(caseHit(scripted.back().first, scripted.back().second));
            }
        }
        auto cleanStart = std::make_shared<std::atomic<Clock::rep>>(0);
        auto pageBytes = std::make_shared<std::atomic<std::size_t>>(0);
        auto pageReleasedAt = std::make_shared<std::atomic<Clock::rep>>(0);
        env.pit->intercept =
            [cleanStart, pageBytes, pageReleasedAt](Call call, std::size_t, const nlohmann::json&, Rule& reply)
        {
            if (call == Call::Search)
            {
                pageBytes->store(reply.body.size());
                // Held into the late slice of the 2 s capture window (half of the 4 s budget): released with 400 ms
                // left, inside the last quarter and still 300 ms or more before the capture instant.
                std::this_thread::sleep_until(Clock::time_point {Clock::duration {cleanStart->load()}} + 1600ms);
                pageReleasedAt->store(Clock::now().time_since_epoch().count());
            }
        };
        startRuntime(std::string {"wazuh_modules.indexer_client_max_response_bytes=64000\n"});
        makeClient(testSpec());
        auto& adapter = makeAdapter(opts);
        auto stash = std::make_shared<invsync::sync::CaseStash>();
        const invsync::sync::SessionProcessor processor {CLUSTER, nullptr, 0, stash};
        const auto session = prepare(body);

        const auto started = Clock::now();
        cleanStart->store(started.time_since_epoch().count());
        std::optional<ConnectorError::Cause> cause;
        try
        {
            processor.executeImmediate(session, adapter);
        }
        catch (const ConnectorError& e)
        {
            cause = e.cause();
        }
        const auto elapsed = millisSince(started);

        const auto captureInstant = started + 2000ms;
        const Clock::time_point releasedAt {Clock::duration {pageReleasedAt->load()}};
        EXPECT_GE(releasedAt, captureInstant - 500ms) << "the page was not released in the window's last quarter";
        EXPECT_LE(releasedAt, captureInstant - 300ms) << "the page was released too close to the capture instant";
        EXPECT_GT(pageBytes->load(), 7000U) << "the page is not near the query cap";
        EXPECT_LT(pageBytes->load(), 8000U) << "the page is over the query cap";
        EXPECT_EQ(1U, env.node.fake->hits(env.node.dbqRule)) << "the delete never reached the indexer";
        ASSERT_TRUE(cause.has_value()) << "the held delete did not fail the clean";
        EXPECT_EQ(ConnectorError::Cause::Unavailable, *cause);
        EXPECT_GE(elapsed, 3900);
        EXPECT_LT(elapsed, 4400) << "the delete outlived the clean's deadline";
        for (const auto& [id, value] : scripted)
        {
            const auto found = stash->find("001", INDEX, id);
            ASSERT_TRUE(found.has_value()) << id << " was not published";
            EXPECT_EQ(value, nlohmann::json::parse(found->value)) << id;
        }
        EXPECT_TRUE(env.pit->waitDeleted("pit-1"));
    }
}

// ---- The annotation kept across a clean, given back by the write that creates the document ------------------------

namespace
{
    using invsync::sync::CaseStash;
    using invsync::test::LogRecorder;

    constexpr auto AGENT_001 {"001"};
    constexpr auto AGENT_002 {"002"};
    constexpr auto OTHER_INDEX {"wazuh-states-inventory-system"};
    constexpr auto KEPT {R"({"status":"open","note":"kept"})"};
    constexpr auto RESTORE_WARNING {"not carried by the upsert of their document"};
    /// Log::LOGLEVEL_WARNING: loggerHelper.h is private to the module's library.
    constexpr int LEVEL_WARNING {2};

    /// Frozen copies of the library's create sources (IC src/write/encoding.hpp PRESERVE_CREATE_SOURCE and
    /// PRESERVE_CREATE_VERSIONED_SOURCE), copied, never included, as the preserving ones above.
    constexpr auto PRESERVE_CREATE_SOURCE {
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "ctx._source = new HashMap(params.doc); "
        "if (ctx.op == 'create') { for (int j = 0; j < params.paths.size(); ++j) "
        "{ kept.add([params.paths[j], params.create[j]]); } } "
        "for (def k : kept) { def p = k[0]; def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); }"};
    constexpr auto PRESERVE_CREATE_VERSIONED_SOURCE {
        "def t = ctx._source?.state; def v = t instanceof Map ? t.document_version : null; "
        "if (!(v instanceof Number) || v <= params.doc_version) { "
        "def kept = []; for (def p : params.paths) { def cur = ctx._source; int last = p.size() - 1; "
        "for (int i = 0; i < last && cur instanceof Map; ++i) { cur = cur.get(p[i]); } "
        "if (cur instanceof Map && cur.containsKey(p[last])) { kept.add([p, cur.get(p[last])]); } } "
        "def o = new HashMap(params.doc); "
        "if (ctx.op == 'create') { for (int j = 0; j < params.paths.size(); ++j) "
        "{ kept.add([params.paths[j], params.create[j]]); } } "
        "for (def k : kept) { def p = k[0]; def cur = o; int last = p.size() - 1; "
        "for (int i = 0; i < last; ++i) { def next = cur.get(p[i]); "
        "next = next instanceof Map ? new HashMap(next) : new HashMap(); cur.put(p[i], next); cur = next; } "
        "cur.put(p[last], k[1]); } "
        "if (params.skip == true && ctx.op != 'create' && ctx._source.equals(o)) { ctx.op = 'none' } "
        "else { ctx._source = o } "
        "} else { ctx.op = 'none' }"};

    /// The source line of an upsert carrying `value` as its create value: the create source of its kind and
    /// `"create":[<value>]` right after the paths, before the document.
    std::string restoringSource(const std::string& doc, const std::string& value, const std::string& version = {})
    {
        return std::string {R"({"script":{"source":")"} +
               (version.empty() ? PRESERVE_CREATE_SOURCE : PRESERVE_CREATE_VERSIONED_SOURCE) +
               R"(","lang":"painless","params":{)" + (version.empty() ? "" : R"("doc_version":)" + version + ",") +
               R"("paths":[["wazuh","case"]],"create":[)" + value + R"(],"doc":)" + doc +
               R"(}},"upsert":{},"scripted_upsert":true})";
    }

    std::string restoringLines(const std::string& id,
                               const std::string& doc,
                               const std::string& value,
                               const std::string& version = {})
    {
        return std::string {R"({"update":{"_index":")"} + INDEX + R"(","_id":")" + id + R"(","retry_on_conflict":5}})" +
               "\n" + restoringSource(doc, value, version) + "\n";
    }

    /// Today's plain fallback of an unversioned upsert.
    std::string plainIndexLines(const std::string& id, const std::string& doc)
    {
        return std::string(R"({"index":{"_index":")") + INDEX + R"(","_id":")" + id + R"("}})" + "\n" + doc + "\n";
    }

    /// A stash on a clock the test moves, a metrics registry, and the options that hand both to an adapter.
    struct RestoreKit
    {
        std::shared_ptr<std::atomic<Clock::rep>> ticks {
            std::make_shared<std::atomic<Clock::rep>>(Clock::duration {std::chrono::hours {1000}}.count())};
        std::shared_ptr<CaseStash> stash {std::make_shared<CaseStash>(
            CaseStash::Limits {}, [ticks = ticks] { return CaseStash::TimePoint {Clock::duration {ticks->load()}}; })};
        std::shared_ptr<wazuh::metrics::Manager> metrics {std::make_shared<wazuh::metrics::Manager>()};

        void seed(const std::string& agentId,
                  const std::string& index,
                  const std::string& id,
                  const std::string& value = KEPT) const
        {
            auto walk = stash->beginCapture(agentId, index);
            ASSERT_EQ(CaseStash::AddResult::Kept, walk.add(id, value));
            stash->publish(std::move(walk));
        }

        void advance(Clock::duration by) const
        {
            ticks->fetch_add(by.count());
        }

        bool kept(const std::string& id, const std::string& agentId = AGENT_001, const std::string& index = INDEX) const
        {
            return stash->find(agentId, index, id).has_value();
        }

        std::uint64_t counter(const char* name) const
        {
            return metrics->getOrCreateCounter(name)->get();
        }

        std::uint64_t applied() const
        {
            return counter(invsync::metrics::CASE_STASH_RESTORES_APPLIED);
        }

        std::uint64_t settled() const
        {
            return counter(invsync::metrics::CASE_STASH_RESTORES_SETTLED);
        }

        std::uint64_t skipped() const
        {
            return counter(invsync::metrics::CASE_STASH_RESTORES_SKIPPED);
        }

        AdapterOptions with(AdapterOptions base, std::chrono::milliseconds warnInterval = 60000ms) const
        {
            base.caseStash = stash;
            base.metrics = metrics;
            base.restoreWarnInterval = warnInterval;
            return base;
        }
    };

    /// The module's log sink is assigned once per process, by the first inventory_sync_server_start(): one start and
    /// stop on fakes makes sure this suite sees what the adapter logs, whatever ran before it.
    void installAdapterLogRecorder()
    {
        static std::once_flag once;
        std::call_once(once,
                       []
                       {
                           invsync::test::installAlwaysAvailableFakeIndexers();
                           inventory_sync_server_config_t config {};
                           std::snprintf(config.cluster_name, sizeof(config.cluster_name), "%s", "test-cluster");
                           const auto path = "/tmp/isadapter_" + std::to_string(::getpid()) + ".sock";
                           std::snprintf(config.socket_path, sizeof(config.socket_path), "%s", path.c_str());
                           config.io_threads = 1;
                           config.drain_timeout = 1;
                           config.sync_workers = 1;
                           if (inventory_sync_server_start(invsync::test::testLogCallback, &config) == 0)
                           {
                               LogRecorder::waitForMessageContaining("listening on");
                               inventory_sync_server_stop();
                           }
                           invsync::test::resetIndexerConnectorFactoriesToProduction();
                       });
    }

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

    std::vector<std::string> restoreWarnings()
    {
        std::vector<std::string> lines;
        for (const auto& [level, line] : LogRecorder::messagesContaining(RESTORE_WARNING))
        {
            EXPECT_EQ(LEVEL_WARNING, level) << line;
            lines.push_back(line);
        }
        return lines;
    }
} // namespace

/// The `_bulk` line pair of a restoring upsert is the library's create-value form with the kept value; with no
/// matching entry (none, or only of another agent, index or `_id`) it is bulkIndex()'s line byte for byte.
TEST_F(IndexerClientSyncAdapter, RestoringUpsertCarriesTheCreateValue)
{
    const RestoreKit kit;
    auto node = startNode();
    auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB)));
    const std::string doc {R"({"package":{"name":"vim"},"state":{"document_version":7}})"};
    kit.seed(AGENT_001, INDEX, "p");
    kit.seed(AGENT_001, INDEX, "v", R"("second")");

    adapter.bulkIndexRestoring("p", INDEX, doc, "", AGENT_001);
    adapter.bulkIndexRestoring("v", INDEX, doc, "7", AGENT_001);
    adapter.endSession();
    auto outcomes = adapter.flushSessions(1);
    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    auto bodies = bulkBodies(*node.fake);
    ASSERT_EQ(1U, bodies.size());
    EXPECT_EQ(restoringLines("p", doc, KEPT) + restoringLines("v", doc, R"("second")", "7"), bodies[0]);

    // The choice for unchanged documents rides the restoring call too, for a versioned upsert only.
    kit.seed(AGENT_001, INDEX, "s");
    kit.seed(AGENT_001, INDEX, "u");
    adapter.bulkIndexRestoring("s", INDEX, doc, "7", AGENT_001, UnchangedDocument::Skip);
    adapter.bulkIndexRestoring("u", INDEX, doc, "", AGENT_001, UnchangedDocument::Skip);
    adapter.endSession();
    ASSERT_TRUE(adapter.flushSessions(1).at(0).ok);
    bodies = bulkBodies(*node.fake);
    ASSERT_EQ(2U, bodies.size());
    auto skipping = restoringLines("s", doc, KEPT, "7");
    const std::string version {R"("doc_version":7)"};
    ASSERT_NE(std::string::npos, skipping.find(version));
    skipping.insert(skipping.find(version) + version.size(), R"(,"skip":true)");
    EXPECT_EQ(skipping + restoringLines("u", doc, KEPT), bodies[1]);

    // n1: no entry; n2: another agent's; n3: another index's; n4: the same agent and index, another _id.
    kit.seed(AGENT_002, INDEX, "n2");
    kit.seed(AGENT_001, OTHER_INDEX, "n3");
    kit.seed(AGENT_001, INDEX, "n4-other");
    const std::vector<std::string> ids {"n1", "n2", "n3", "n4"};
    for (const auto& id : ids)
    {
        adapter.bulkIndexRestoring(id, INDEX, doc, "", AGENT_001);
    }
    adapter.endSession();
    outcomes = adapter.flushSessions(1);
    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    for (const auto& id : ids)
    {
        adapter.bulkIndex(id, INDEX, doc);
    }
    adapter.endSession();
    outcomes = adapter.flushSessions(1);
    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;

    bodies = bulkBodies(*node.fake);
    ASSERT_EQ(4U, bodies.size());
    EXPECT_EQ(bodies[3], bodies[2]) << "a restoring upsert without a matching entry is not bulkIndex()'s";
    std::string expected;
    for (const auto& id : ids)
    {
        expected += preservingLines(id, doc);
    }
    EXPECT_EQ(expected, bodies[2]);
    EXPECT_TRUE(kit.kept("n2", AGENT_002));
    EXPECT_TRUE(kit.kept("n3", AGENT_001, OTHER_INDEX));
    EXPECT_TRUE(kit.kept("n4-other"));
}

/// Each kept value staged with an upsert is settled from its own item's result: created (applied), updated or noop
/// (settled), a 413 of the item or of the request, and a 400 of the item in which the indexer names a field of the
/// annotation as the one it refuses (skipped) drop the entry; any other result keeps it, a permanent one included: an
/// index that does not exist, a denial, another field refused, and a reason that only quotes the path (in the
/// document's id, in the rejected value, in a field name), is cut before its end, or is as long as a reason is kept
/// (it may be cut). The sessions get today's outcomes
/// for the same results. Mutants: a refused annotation keeps its entry (every resend would carry it again, and fail
/// again, until the entry expires); any permanent failure drops the entry; the path found anywhere in the reason
/// drops the entry; the status not looked at.
TEST_F(IndexerClientSyncAdapter, RestoreSettledFromItemResults)
{
    const auto doc = document('r');
    struct Expected
    {
        bool ok;
        ConnectorError::Cause cause;
        std::uint64_t applied;
        std::uint64_t settled;
        std::uint64_t skipped;
        bool kept;
    };
    const auto runOne = [&](const char* name, BulkScript script, const Expected& expected, bool resend)
    {
        SCOPED_TRACE(name);
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(std::move(script));
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB)));
        kit.seed(AGENT_001, INDEX, "K");

        adapter.bulkIndexRestoring("K", INDEX, doc, "", AGENT_001);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_EQ(expected.ok, outcomes[0].ok) << outcomes[0].reason;
        if (!expected.ok)
        {
            EXPECT_EQ(expected.cause, outcomes[0].cause) << outcomes[0].reason;
        }
        EXPECT_EQ(expected.kept, kit.kept("K"));
        EXPECT_EQ(expected.applied, kit.applied());
        EXPECT_EQ(expected.settled, kit.settled());
        EXPECT_EQ(expected.skipped, kit.skipped());
        auto bodies = bulkBodies(*node.fake);
        ASSERT_FALSE(bodies.empty());
        EXPECT_EQ(restoringLines("K", doc, KEPT), bodies[0]);

        if (resend)
        {
            adapter.bulkIndexRestoring("K", INDEX, doc, "", AGENT_001);
            adapter.endSession();
            const auto again = adapter.flushSessions(1);
            ASSERT_EQ(1U, again.size());
            EXPECT_TRUE(again[0].ok) << again[0].reason;
            bodies = bulkBodies(*node.fake);
            EXPECT_EQ(preservingLines("K", doc), bodies.back()) << "the resend still carries the value";
        }
    };
    using S = ConnectorError::Cause;
    runOne("created", BulkScript::items({{0, BulkItem::ok(201, "created")}}), {true, S::Other, 1, 0, 0, false}, false);
    runOne("updated", BulkScript::items({{0, BulkItem::ok(200, "updated")}}), {true, S::Other, 0, 1, 0, false}, false);
    runOne("noop", BulkScript::items({{0, BulkItem::ok(200, "noop")}}), {true, S::Other, 0, 1, 0, false}, false);
    runOne("item 413",
           BulkScript::items({{0, BulkItem::failed(413, "too_large", "the document is too large")}}),
           {false, S::DocumentRejected, 0, 0, 1, false},
           true);
    runOne("request 413 of a single op", BulkScript::tooLarge(), {false, S::DocumentRejected, 0, 0, 1, false}, true);
    const auto rejected = [](const char* type, std::string reason)
    {
        return BulkScript::items({{0, BulkItem::failed(400, type, std::move(reason))}});
    };
    const Expected dropped {false, S::DocumentRejected, 0, 0, 1, false};
    const Expected stillKept {false, S::DocumentRejected, 0, 0, 0, true};
    runOne("a field of the annotation the mapping cannot parse",
           rejected("mapper_parsing_exception",
                    "failed to parse field [wazuh.case.created_at] of type [date] in document with id 'K'. Preview of "
                    "field's value: 'yesterday'"),
           dropped,
           true);
    runOne("the annotation itself cannot be parsed",
           rejected("mapper_parsing_exception", "failed to parse field [wazuh.case] of type [object]"),
           dropped,
           true);
    runOne("a field of the annotation the strict mapping does not define",
           rejected("strict_dynamic_mapping_exception",
                    "mapping set to strict, dynamic introduction of [note] within [wazuh.case] is not allowed"),
           dropped,
           true);
    runOne("a field deeper in the annotation the strict mapping does not define",
           rejected("strict_dynamic_mapping_exception",
                    "mapping set to strict, dynamic introduction of [pinned] within [wazuh.case.comments] is not "
                    "allowed"),
           dropped,
           true);
    // What follows names the annotation somewhere, but not as the field the indexer refuses: all of them keep it.
    runOne("another field rejected",
           rejected("mapper_parsing_exception", "failed to parse field [file.size] of type [long]"),
           stillKept,
           false);
    runOne("another field, whose rejected value quotes the path",
           rejected("mapper_parsing_exception",
                    "failed to parse field [file.size] of type [long] in document with id 'K'. Preview of field's "
                    "value: 'failed to parse field [wazuh.case]'"),
           stillKept,
           false);
    runOne("another field, in a document whose id quotes the path",
           rejected("mapper_parsing_exception",
                    "failed to parse field [file.size] of type [long] in document with id 'wazuh.case'. Preview of "
                    "field's value: 'x'"),
           stillKept,
           false);
    runOne("a field whose name only starts like the path",
           rejected("mapper_parsing_exception", "failed to parse field [wazuh.cases.total] of type [long]"),
           stillKept,
           false);
    runOne("a field that holds the path further down",
           rejected("mapper_parsing_exception", "failed to parse field [file.wazuh.case] of type [keyword]"),
           stillKept,
           false);
    runOne("a strict refusal under another parent, whose field name quotes the path",
           rejected("strict_dynamic_mapping_exception",
                    "mapping set to strict, dynamic introduction of [a] within [wazuh.case] within [file] is not "
                    "allowed"),
           stillKept,
           false);
    runOne("a strict refusal of the annotation cut before its end",
           rejected("strict_dynamic_mapping_exception",
                    "mapping set to strict, dynamic introduction of [note] within [wazuh.case"),
           stillKept,
           false);
    {
        // A strict refusal under another parent whose field name is long enough for the cut at the length the
        // library keeps to fall right after a text that reads like the annotation's message.
        const std::string head {"mapping set to strict, dynamic introduction of ["};
        const std::string forged {"] within [wazuh.case] is not allowed"};
        const std::string cut =
            head + std::string(indexer_client::OpResult::MAX_REASON - head.size() - forged.size(), 'a') + forged;
        ASSERT_EQ(indexer_client::OpResult::MAX_REASON, cut.size());
        runOne("a strict refusal cut where it reads like the annotation's",
               rejected("strict_dynamic_mapping_exception", cut + "] within [file] is not allowed"),
               stillKept,
               false);
    }
    runOne("another wording that names the path",
           rejected("illegal_argument_exception", "object mapping for [wazuh.case] tried to parse field as object"),
           stillKept,
           false);
    runOne("the index does not exist",
           BulkScript::items({{0, BulkItem::failed(404, "index_not_found_exception", "no such index")}}),
           stillKept,
           false);
    runOne("a denial worded like a refused field of the annotation",
           BulkScript::items(
               {{0, BulkItem::failed(403, "security_exception", "failed to parse field [wazuh.case.status]")}}),
           stillKept,
           false);
    {
        // Every attempt answers 500 for the item: retried until the bucket's attempts run out.
        SCOPED_TRACE("item 500 until the retries are exhausted");
        resetAll();
        const RestoreKit kit;
        auto node = startNode(BulkScript::all(BulkItem::failed(500, "internal_server_error")));
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB)));
        kit.seed(AGENT_001, INDEX, "K");
        adapter.bulkIndexRestoring("K", INDEX, doc, "", AGENT_001);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_FALSE(outcomes[0].ok);
        EXPECT_EQ(S::RetryExhausted, outcomes[0].cause) << outcomes[0].reason;
        EXPECT_GT(sourcesOf(node, "K").size(), 1U) << "the item was never retried";
        EXPECT_TRUE(kit.kept("K"));
        EXPECT_EQ(0U, kit.applied() + kit.settled() + kit.skipped());
    }

    {
        // Restoring A, plain B (no entry), restoring C and D in one chunk: created, created, a permanent failure,
        // updated. Each record settles its own position.
        SCOPED_TRACE("mixed chunk");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")},
                                           {1, BulkItem::ok(201, "created")},
                                           {2, BulkItem::failed(400, "mapper_parsing_exception", "bad field")},
                                           {3, BulkItem::ok(200, "updated")}}));
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB)));
        kit.seed(AGENT_001, INDEX, "A");
        kit.seed(AGENT_001, INDEX, "C");
        kit.seed(AGENT_001, INDEX, "D");
        for (const auto* id : {"A", "B", "C", "D"})
        {
            adapter.bulkIndexRestoring(id, INDEX, doc, "", AGENT_001);
            adapter.endSession();
        }
        const auto outcomes = adapter.flushSessions(4);
        ASSERT_EQ(4U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        EXPECT_TRUE(outcomes[1].ok) << outcomes[1].reason;
        EXPECT_FALSE(outcomes[2].ok);
        EXPECT_EQ(S::DocumentRejected, outcomes[2].cause) << outcomes[2].reason;
        EXPECT_TRUE(outcomes[3].ok) << outcomes[3].reason;
        const auto bodies = bulkBodies(*node.fake);
        ASSERT_EQ(1U, bodies.size());
        EXPECT_EQ(restoringLines("A", doc, KEPT) + preservingLines("B", doc) + restoringLines("C", doc, KEPT) +
                      restoringLines("D", doc, KEPT),
                  bodies[0]);
        EXPECT_FALSE(kit.kept("A"));
        EXPECT_TRUE(kit.kept("C")) << "a permanent failure that does not name the annotation keeps the entry";
        EXPECT_FALSE(kit.kept("D"));
        EXPECT_EQ(1U, kit.applied());
        EXPECT_EQ(1U, kit.settled());
        EXPECT_EQ(0U, kit.skipped());
    }

    {
        // The 409 parks the upsert in the retry lane past the batch: the batch cancels it there and the library
        // resolves its item Dropped (cancelled), which settles nothing.
        SCOPED_TRACE("an item of a cancelled chunk");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::conflict()}}));
        auto spec = testSpec();
        spec.retry.base = 1000ms;
        spec.retry.cap = 1000ms;
        spec.retry.jitter = 0;
        auto opts = options(1 * MIB);
        opts.budgets.stateful = 300ms;
        opts.budgets.statefulRetry = 300ms;
        auto& adapter = startAll(spec, kit.with(opts));
        kit.seed(AGENT_001, INDEX, "K");
        adapter.bulkIndexRestoring("K", INDEX, doc, "", AGENT_001);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_FALSE(outcomes[0].ok);
        EXPECT_EQ(S::Unavailable, outcomes[0].cause) << outcomes[0].reason;
        EXPECT_TRUE(waitFor(
            [&]
            {
                return m_client->metrics().buckets.front().dropped[static_cast<std::size_t>(
                           indexer_client::DropCause::Cancelled)] == 1;
            }))
            << "the parked upsert was never cancelled";
        EXPECT_EQ(invsync::indexer::AbandonedWrite::Settled, adapter.settleAbandoned());
        EXPECT_TRUE(kit.kept("K"));
        EXPECT_EQ(0U, kit.applied() + kit.settled() + kit.skipped());
    }
}

/// The settlement follows the chunk, not the batch: a chunk read after its batch was discarded still settles, a ready
/// ticket at discard() is read for its records, a chunk never read settles nothing, and a late result never drops an
/// entry recaptured meanwhile.
TEST_F(IndexerClientSyncAdapter, RestoreSettlementSurvivesTheBatch)
{
    // K is committed by the add of J (it would pass the 8000-byte cap) and its reply is held.
    const auto stageAndCommit = [this](Adapter& adapter, const Node& node)
    {
        adapter.bulkIndexRestoring("K", INDEX, document('A', 1000), "", AGENT_001);
        stage(adapter, "J", document('J', 6000));
        adapter.endSession();
        return waitFor([&] { return !node.bulk->received().empty(); });
    };

    {
        SCOPED_TRACE("discarded, then settled by settleAbandoned()");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}).held());
        auto& adapter = startAll(testSpec(), kit.with(options(8000)));
        kit.seed(AGENT_001, INDEX, "K");
        ASSERT_TRUE(stageAndCommit(adapter, node)) << "the chunk of K was never committed";
        adapter.discard();
        EXPECT_TRUE(kit.kept("K"));
        node.fake->releaseHeld();
        EXPECT_EQ(invsync::indexer::AbandonedWrite::Settled, adapter.settleAbandoned());
        EXPECT_FALSE(kit.kept("K"));
        EXPECT_EQ(1U, kit.applied());
    }

    {
        SCOPED_TRACE("a ready ticket at discard()");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}).held());
        auto& adapter = startAll(testSpec(), kit.with(options(8000)));
        kit.seed(AGENT_001, INDEX, "K");
        ASSERT_TRUE(stageAndCommit(adapter, node)) << "the chunk of K was never committed";
        node.fake->releaseHeld();
        ASSERT_TRUE(waitFor([&] { return adapter.pendingReadyForTests(); })) << "the reply never resolved the chunk";
        EXPECT_TRUE(kit.kept("K")) << "nothing read the ready ticket yet";
        adapter.discard();
        EXPECT_FALSE(kit.kept("K"));
        EXPECT_EQ(1U, kit.applied());

        stage(adapter, "Z", document('Z'));
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << "the next batch did not start clean: " << outcomes[0].reason;
    }

    {
        SCOPED_TRACE("discarded unresolved, never read");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}).held());
        auto& adapter = startAll(testSpec(), kit.with(options(8000)));
        kit.seed(AGENT_001, INDEX, "K");
        ASSERT_TRUE(stageAndCommit(adapter, node)) << "the chunk of K was never committed";
        adapter.discard();
        EXPECT_TRUE(kit.kept("K"));
        EXPECT_EQ(0U, kit.applied() + kit.settled() + kit.skipped());
        m_adapters.clear();
        EXPECT_TRUE(kit.kept("K")) << "an adapter destroyed with its chunk unread settled it";
        node.fake->releaseHeld();
        std::this_thread::sleep_for(100ms);
        EXPECT_TRUE(kit.kept("K"));
        EXPECT_EQ(0U, kit.applied() + kit.settled() + kit.skipped());
    }

    {
        SCOPED_TRACE("a late created after a recapture");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}).held());
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB)));
        kit.seed(AGENT_001, INDEX, "K");
        adapter.bulkIndexRestoring("K", INDEX, document('A'), "", AGENT_001);
        adapter.endSession();
        auto flushed = std::async(std::launch::async, [&adapter] { return adapter.flushSessions(1); });
        ASSERT_TRUE(waitFor([&] { return node.fake->heldNow() == 1; })) << "the write never reached the indexer";
        kit.seed(AGENT_001, INDEX, "K", R"("recaptured")");
        node.fake->releaseHeld();
        const auto outcomes = flushed.get();
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        const auto found = kit.stash->find(AGENT_001, INDEX, "K");
        ASSERT_TRUE(found.has_value()) << "a late result dropped a newer capture";
        EXPECT_EQ(R"("recaptured")", found->value);
        EXPECT_EQ(1U, kit.applied()) << "the item still created its document with the value it carried";
    }

    {
        // The batch's deadline abandons the chunk while its reply is held (expire()); the late `created` is read by
        // settleAbandoned() and still settles the record the chunk kept.
        SCOPED_TRACE("abandoned by the deadline, settled late");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}).held());
        auto opts = options(1 * MIB);
        opts.budgets.stateful = 500ms;
        opts.budgets.statefulRetry = 300ms;
        auto& adapter = startAll(testSpec(), kit.with(opts));
        kit.seed(AGENT_001, INDEX, "K");
        adapter.bulkIndexRestoring("K", INDEX, document('A'), "", AGENT_001);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_FALSE(outcomes[0].ok);
        EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[0].cause) << outcomes[0].reason;
        EXPECT_TRUE(adapter.holdsAbandonedWrite());
        EXPECT_TRUE(kit.kept("K"));
        EXPECT_EQ(0U, kit.applied());
        node.fake->releaseHeld();
        EXPECT_EQ(invsync::indexer::AbandonedWrite::Settled, adapter.settleAbandoned());
        EXPECT_FALSE(kit.kept("K"));
        EXPECT_EQ(1U, kit.applied());
    }
}

/// The stash is read after the same-key wait: what changed during the wait decides what the second upsert carries;
/// an entry that expires once the add was accepted is still carried and settled.
TEST_F(IndexerClientSyncAdapter, RestoreLookupIsTheExpiryPoint)
{
    const auto first = document('1');
    const auto second = document('2');
    const auto duringTheWait = [&](const char* name, const std::function<void(const RestoreKit&)>& change)
    {
        SCOPED_TRACE(name);
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items().held());
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB)));
        kit.seed(AGENT_001, INDEX, "K");

        // The first upsert of K stays in the open chunk; the second stage of K commits it and waits for it.
        stage(adapter, "K", first);
        adapter.endSession();
        std::thread secondStage {[&]
                                 {
                                     adapter.bulkIndexRestoring("K", INDEX, second, "", AGENT_001);
                                     adapter.endSession();
                                 }};
        const JoinOnExit joined {secondStage, [&] { node.fake->releaseHeld(); }};
        EXPECT_TRUE(waitFor([&] { return node.fake->heldNow() == 1; })) << "the second stage never entered its wait";
        change(kit);
        node.fake->releaseHeld();
        secondStage.join();
        const auto outcomes = adapter.flushSessions(2);
        EXPECT_EQ(2U, outcomes.size());
        return bulkBodies(*node.fake);
    };

    auto bodies = duringTheWait("expired", [](const RestoreKit& kit) { kit.advance(std::chrono::hours {1}); });
    ASSERT_EQ(2U, bodies.size());
    EXPECT_EQ(preservingLines("K", second), bodies[1]);

    bodies = duringTheWait("dropped", [](const RestoreKit& kit) { kit.stash->drop(AGENT_001, INDEX, "K"); });
    ASSERT_EQ(2U, bodies.size());
    EXPECT_EQ(preservingLines("K", second), bodies[1]);

    bodies = duringTheWait("recaptured", [](const RestoreKit& kit) { kit.seed(AGENT_001, INDEX, "K", R"("new")"); });
    ASSERT_EQ(2U, bodies.size());
    EXPECT_EQ(restoringLines("K", second, R"("new")"), bodies[1]);

    {
        SCOPED_TRACE("expired after the add was accepted");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}));
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB)));
        kit.seed(AGENT_001, INDEX, "K");
        adapter.bulkIndexRestoring("K", INDEX, first, "", AGENT_001);
        adapter.endSession();
        kit.advance(std::chrono::hours {2});
        ASSERT_FALSE(kit.kept("K"));
        ASSERT_EQ(1U, kit.stash->stats().entries) << "expired, not evicted";
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        bodies = bulkBodies(*node.fake);
        ASSERT_EQ(1U, bodies.size());
        EXPECT_EQ(restoringLines("K", first, KEPT), bodies[0]);
        EXPECT_EQ(0U, kit.stash->stats().entries) << "the result's dropIf erases the expired entry";
        EXPECT_EQ(0U, kit.stash->stats().expired);
        EXPECT_EQ(1U, kit.applied());
    }
}

/// An op that does not fit with its value is staged without it, through today's add path; the entry is given up once
/// that add returned. Any other refusal is today's, and keeps the entry.
TEST_F(IndexerClientSyncAdapter, RestoreFallsBackWithoutTheValueOnSize)
{
    installAdapterLogRecorder();
    const auto doc = document('b', 4000);
    const auto runAtCap = [&](const std::string& version, std::size_t maxBytes, const RestoreKit& kit)
    {
        auto spec = testSpec();
        spec.bulk.maxBytes = maxBytes;
        auto node = startNode();
        auto& adapter = startAll(spec, kit.with(options(1 * MIB)));
        kit.seed(AGENT_001, INDEX, "b");
        adapter.bulkIndexRestoring("b", INDEX, doc, version, AGENT_001);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        EXPECT_EQ(1U, outcomes.size());
        return std::make_pair(outcomes.empty() ? SessionOutcome {} : outcomes.front(), bulkBodies(*node.fake));
    };

    for (const std::string version : {"", "7"})
    {
        SCOPED_TRACE(version.empty() ? "unversioned" : "versioned");
        const auto expectedLines = restoringLines("b", doc, KEPT, version);
        {
            SCOPED_TRACE("the exact wire size, probed");
            resetAll();
            const RestoreKit kit;
            auto node = startNode();
            startRuntime();
            makeClient(testSpec());
            auto& probe = makeAdapter(kit.with(options(1 * MIB)));
            kit.seed(AGENT_001, INDEX, "b");
            probe.bulkIndexRestoring("b", INDEX, doc, version, AGENT_001);
            probe.endSession();
            const auto probed = probe.flushSessions(1);
            ASSERT_TRUE(probed.size() == 1 && probed[0].ok);
            const auto bodies = bulkBodies(*node.fake);
            ASSERT_EQ(1U, bodies.size());
            ASSERT_EQ(expectedLines.size(), bodies[0].size()) << "the probe is not the op's NDJSON";
        }
        {
            SCOPED_TRACE("exact fit");
            resetAll();
            const RestoreKit kit;
            const auto [outcome, bodies] = runAtCap(version, expectedLines.size(), kit);
            EXPECT_TRUE(outcome.ok) << outcome.reason;
            ASSERT_EQ(1U, bodies.size());
            EXPECT_EQ(expectedLines, bodies[0]);
            EXPECT_EQ(0U, kit.skipped());
        }
        {
            SCOPED_TRACE("one byte over");
            resetAll();
            LogRecorder::clear();
            const RestoreKit kit;
            const auto [outcome, bodies] = runAtCap(version, expectedLines.size() - 1, kit);
            EXPECT_TRUE(outcome.ok) << outcome.reason;
            ASSERT_EQ(1U, bodies.size());
            EXPECT_EQ(preservingLines("b", doc, version), bodies[0]) << "sent with its value or not scripted";
            EXPECT_FALSE(kit.kept("b"));
            EXPECT_EQ(1U, kit.skipped());
            EXPECT_EQ(0U, kit.applied() + kit.settled());
            EXPECT_EQ(0U, preservingFallbacks());
            const auto warnings = restoreWarnings();
            ASSERT_EQ(1U, warnings.size());
            EXPECT_NE(std::string::npos,
                      warnings[0].find(
                          "1 kept wazuh.case annotation(s) not carried by the upsert of their document "
                          "since the last warning: the document does not fit with its annotation, or the indexer "
                          "refused it naming a field of the annotation (first: index "
                          "'wazuh-states-inventory-packages', _id 'b')."))
                << warnings[0];
        }
    }

    {
        SCOPED_TRACE("unversioned: without the value it fits only as a plain index");
        resetAll();
        const RestoreKit kit;
        const auto [outcome, bodies] = runAtCap({}, preservingLines("b", doc).size() - 1, kit);
        EXPECT_TRUE(outcome.ok) << outcome.reason;
        ASSERT_EQ(1U, bodies.size());
        EXPECT_EQ(plainIndexLines("b", doc), bodies[0]);
        EXPECT_EQ(1U, preservingFallbacks());
        EXPECT_FALSE(kit.kept("b"));
        EXPECT_EQ(1U, kit.skipped());
    }

    {
        SCOPED_TRACE("versioned: refused without the value too");
        resetAll();
        const RestoreKit kit;
        const auto [outcome, bodies] = runAtCap("7", preservingLines("b", doc, "7").size() - 1, kit);
        EXPECT_FALSE(outcome.ok);
        EXPECT_EQ(ConnectorError::Cause::DocumentRejected, outcome.cause) << outcome.reason;
        EXPECT_TRUE(bodies.empty());
        EXPECT_FALSE(kit.kept("b"));
        EXPECT_EQ(1U, kit.skipped());
    }

    {
        // Two 22000-byte upserts do not fit one group of a 48 KiB quota (each one does): the second is refused
        // GroupTooLarge, the first is committed and the second is added again, with its value, to a fresh group.
        SCOPED_TRACE("GroupTooLarge, then a fresh group");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items());
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}));
        auto spec = testSpec();
        spec.quotaBytes = 48 * 1024;
        spec.bulk.maxBytes = 30 * 1024;
        auto& adapter = startAll(spec, kit.with(options(1 * MIB)));
        kit.seed(AGENT_001, INDEX, "B");
        const auto big = document('g', 22000);
        stage(adapter, "A", big);
        adapter.bulkIndexRestoring("B", INDEX, big, "", AGENT_001);
        EXPECT_EQ(1U, rejected(indexer_client::RejectCause::GroupTooLarge)) << "no GroupTooLarge was produced";
        EXPECT_TRUE(kit.kept("B")) << "the entry is kept until the result";
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        const auto bodies = bulkBodies(*node.fake);
        ASSERT_EQ(2U, bodies.size());
        EXPECT_EQ(preservingLines("A", big), bodies[0]);
        EXPECT_EQ(restoringLines("B", big, KEPT), bodies[1]);
        EXPECT_FALSE(kit.kept("B"));
        EXPECT_EQ(1U, kit.applied());
        EXPECT_EQ(0U, kit.skipped());
    }

    {
        // The block-timeout fixture (BlockTimeoutIsUnavailable): the fifth upsert, the restoring one, blocks.
        SCOPED_TRACE("a blocked bucket");
        resetAll();
        const RestoreKit kit;
        startNode(BulkScript::items().held());
        auto spec = testSpec();
        spec.quotaBytes = 16 * 1024;
        spec.bulk.maxBytes = 8 * 1024;
        spec.overflow.blockTimeout = 200ms;
        auto opts = options(13 * 1024);
        opts.budgets.stateful = 3000ms;
        auto& adapter = startAll(spec, kit.with(opts));
        kit.seed(AGENT_001, INDEX, "k4");
        for (int i = 0; i < 8; ++i)
        {
            const auto id = "k" + std::to_string(i);
            if (i == 4)
            {
                adapter.bulkIndexRestoring(id, INDEX, document('a', 1000), "", AGENT_001);
            }
            else
            {
                stage(adapter, id, document('a', 1000));
            }
        }
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_FALSE(outcomes[0].ok);
        EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[0].cause) << outcomes[0].reason;
        EXPECT_EQ(1U, rejected(indexer_client::RejectCause::SubmitTimeout));
        EXPECT_TRUE(kit.kept("k4"));
        EXPECT_EQ(0U, kit.applied() + kit.settled() + kit.skipped());
    }

    {
        SCOPED_TRACE("quota held by an uncommitted group");
        resetAll();
        const RestoreKit kit;
        startNode();
        auto spec = testSpec();
        spec.quotaBytes = 32 * 1024;
        spec.bulk.maxBytes = 16 * 1024;
        auto& adapter = startAll(spec, kit.with(options(1 * MIB)));
        auto writer = m_client->writer(invsync::indexer::INVENTORY_BUCKET);
        ASSERT_NE(nullptr, writer);
        // Filled until it takes no more: what is left of the quota is less than one 2000-byte occupant's charge.
        auto holder = writer->group();
        auto filled = indexer_client::Cause::None;
        for (int i = 0; i < 64 && filled == indexer_client::Cause::None; ++i)
        {
            indexer_client::Op occupant;
            occupant.index = INDEX;
            occupant.id = "occ-" + std::to_string(i);
            occupant.body = document('o', 2000);
            occupant.tag = "occ";
            filled = holder.add(std::move(occupant));
        }
        ASSERT_EQ(indexer_client::Cause::GroupTooLarge, filled);
        kit.seed(AGENT_001, INDEX, "q");
        const auto started = Clock::now();
        adapter.bulkIndexRestoring("q", INDEX, document('q', 3000), "", AGENT_001);
        EXPECT_LT(millisSince(started), 1000) << "refused at once, not after the block timeout";
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_FALSE(outcomes[0].ok);
        EXPECT_EQ(ConnectorError::Cause::Unavailable, outcomes[0].cause) << outcomes[0].reason;
        EXPECT_EQ(1U, rejected(indexer_client::RejectCause::QueueFull));
        EXPECT_TRUE(kit.kept("q"));
        EXPECT_EQ(0U, kit.applied() + kit.settled() + kit.skipped());
    }

    {
        // The restoring form is over bulk.maxBytes; the form without the value fits it but not the quota a held request
        // keeps, so its add blocks until that request is answered.
        SCOPED_TRACE("the fallback's own add blocked");
        resetAll();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items().held());
        const auto blocked = document('f', 12000);
        const auto maxBytes = restoringLines("f", blocked, KEPT).size() - 1;
        auto spec = testSpec();
        spec.bulk.maxBytes = maxBytes;
        spec.quotaBytes = 2 * maxBytes;
        spec.bulk.maxAge = 10ms; // The occupant is sent at once, and held.
        spec.overflow.blockTimeout = 5000ms;
        auto& adapter = startAll(spec, kit.with(options(1 * MIB)));
        auto writer = m_client->writer(invsync::indexer::INVENTORY_BUCKET);
        ASSERT_NE(nullptr, writer);
        indexer_client::Op occupant;
        occupant.index = INDEX;
        occupant.id = "occ";
        occupant.body = document('o', maxBytes - 400);
        occupant.body.shrink_to_fit(); // A plain write is charged its body's capacity.
        occupant.tag = "occ";
        ASSERT_TRUE(writer->post(std::move(occupant)).accepted);
        ASSERT_TRUE(waitFor([&] { return node.fake->heldNow() == 1; })) << "the occupant never reached the indexer";
        kit.seed(AGENT_001, INDEX, "f");

        const auto acceptedBefore = m_client->metrics().buckets.front().accepted;
        std::atomic<bool> returned {false};
        std::atomic<Clock::rep> returnedAt {0};
        std::thread staging {[&]
                             {
                                 adapter.bulkIndexRestoring("f", INDEX, blocked, "", AGENT_001);
                                 returnedAt.store(Clock::now().time_since_epoch().count());
                                 returned.store(true);
                             }};
        const JoinOnExit joined {staging, [&] { node.fake->releaseHeld(); }};
        // The size refusal of the restoring form is the library's own count; from then on, for as long as the quota is
        // held (500 ms here, against a 5 s block timeout), the staging call must not return, nothing more is admitted
        // or sent, and the entry stays.
        ASSERT_TRUE(waitFor([&] { return rejected(indexer_client::RejectCause::PayloadTooLarge) == 1; }))
            << "the restoring form was not refused for its size";
        const auto watchUntil = Clock::now() + 500ms;
        while (Clock::now() < watchUntil)
        {
            ASSERT_FALSE(returned.load()) << "the add without the value did not block";
            ASSERT_TRUE(kit.kept("f")) << "the entry was dropped before the fallback's add returned";
            ASSERT_EQ(0U, kit.skipped());
            std::this_thread::sleep_for(20ms);
        }
        EXPECT_EQ(acceptedBefore, m_client->metrics().buckets.front().accepted) << "an add was admitted meanwhile";
        EXPECT_EQ(1U, bulkBodies(*node.fake).size()) << "only the occupant reached the indexer";
        const auto releasedAt = Clock::now();
        node.fake->releaseHeld();
        staging.join();
        EXPECT_GE(Clock::time_point {Clock::duration {returnedAt.load()}}, releasedAt)
            << "the add returned before the quota was released";
        EXPECT_EQ(1U, rejected(indexer_client::RejectCause::PayloadTooLarge));
        EXPECT_EQ(0U, rejected(indexer_client::RejectCause::SubmitTimeout)) << "the add gave up instead of waiting";
        EXPECT_FALSE(kit.kept("f"));
        EXPECT_EQ(1U, kit.skipped());
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        const auto bodies = bulkBodies(*node.fake);
        ASSERT_FALSE(bodies.empty());
        EXPECT_EQ(preservingLines("f", blocked), bodies.back());
    }

    {
        // After a size fallback the open chunk is charged the estimate of the form that was admitted (without the
        // value): a delete whose estimate fills the cap exactly with it still shares the chunk.
        SCOPED_TRACE("the fallback's estimate is the one charged");
        resetAll();
        const RestoreKit kit;
        auto withValue = upsertOp("b", doc);
        withValue.mode.createValues = {KEPT};
        indexer_client::Op deletion;
        deletion.kind = indexer_client::Op::Kind::Delete;
        deletion.index = INDEX;
        deletion.id = "g";
        const auto withoutEstimate =
            indexer_client::estimateCharge(upsertOp("b", doc), invsync::indexer::RESULT_RESERVE_BYTES);
        const auto withEstimate = indexer_client::estimateCharge(withValue, invsync::indexer::RESULT_RESERVE_BYTES);
        const auto deleteEstimate = indexer_client::estimateCharge(deletion, invsync::indexer::RESULT_RESERVE_BYTES);
        ASSERT_GT(withEstimate, withoutEstimate);
        auto spec = testSpec();
        spec.bulk.maxBytes = restoringLines("b", doc, KEPT).size() - 1;
        auto node = startNode();
        auto& adapter = startAll(spec, kit.with(options(withoutEstimate + deleteEstimate)));
        kit.seed(AGENT_001, INDEX, "b");
        adapter.bulkIndexRestoring("b", INDEX, doc, "", AGENT_001);
        adapter.bulkDelete("g", INDEX);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        const auto requests = node.bulk->received();
        ASSERT_EQ(1U, requests.size()) << "the delete was pushed to a chunk of its own";
        EXPECT_EQ(2U, requests[0].size());
        EXPECT_EQ(1U, kit.skipped());
    }

    {
        SCOPED_TRACE("no entry, scripted form over the cap: today's plain fallback");
        resetAll();
        const RestoreKit kit;
        auto spec = testSpec();
        spec.bulk.maxBytes = preservingLines("b", doc).size() - 1;
        auto node = startNode();
        auto& adapter = startAll(spec, kit.with(options(1 * MIB)));
        adapter.bulkIndexRestoring("b", INDEX, doc, "", AGENT_001);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        const auto bodies = bulkBodies(*node.fake);
        ASSERT_EQ(1U, bodies.size());
        EXPECT_EQ(plainIndexLines("b", doc), bodies[0]);
        EXPECT_EQ(1U, preservingFallbacks());
        EXPECT_EQ(0U, kit.skipped());
    }

    // Skips found at the settlement (item 413). Each block gets its interval: one hour (nothing after the first line
    // can pass it), three seconds (passed by sleeping longer once the line was written) or zero.
    const auto skipAll = [this](const RestoreKit& kit,
                                std::chrono::milliseconds interval,
                                const std::vector<std::vector<std::string>>& flushes)
    {
        resetAll();
        LogRecorder::clear();
        auto node = startNode(BulkScript::all(BulkItem::failed(413, "too_large")));
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB), interval));
        for (const auto& ids : flushes)
        {
            for (const auto& id : ids)
            {
                kit.seed(AGENT_001, INDEX, id);
                adapter.bulkIndexRestoring(id, INDEX, document('s'), "", AGENT_001);
            }
            adapter.endSession();
            adapter.flushSessions(1);
        }
        return std::ref(adapter);
    };

    {
        SCOPED_TRACE("several skips inside one interval");
        const RestoreKit kit;
        skipAll(kit, std::chrono::hours {1}, {{"s1", "s2", "s3"}, {"s4"}});
        const auto warnings = restoreWarnings();
        ASSERT_EQ(1U, warnings.size()) << "a skip inside the interval wrote a line";
        EXPECT_NE(std::string::npos, warnings[0].find("1 kept wazuh.case annotation(s)")) << warnings[0];
        EXPECT_NE(std::string::npos, warnings[0].find("_id 's1'")) << warnings[0];
        EXPECT_EQ(4U, kit.skipped());
    }

    {
        SCOPED_TRACE("the first skip after the interval");
        const RestoreKit kit;
        Adapter& adapter = skipAll(kit, 3000ms, {{"s1", "s2", "s3"}});
        ASSERT_EQ(1U, restoreWarnings().size());
        std::this_thread::sleep_for(3100ms); // Past the interval, counted from before the flush returned.
        kit.seed(AGENT_001, INDEX, "s4");
        adapter.bulkIndexRestoring("s4", INDEX, document('s'), "", AGENT_001);
        adapter.endSession();
        adapter.flushSessions(1);
        const auto warnings = restoreWarnings();
        ASSERT_EQ(2U, warnings.size());
        EXPECT_NE(std::string::npos, warnings[1].find("3 kept wazuh.case annotation(s)")) << warnings[1];
        EXPECT_NE(std::string::npos, warnings[1].find("_id 's2'")) << warnings[1];
    }

    {
        SCOPED_TRACE("a flush with no skip writes nothing");
        resetAll();
        LogRecorder::clear();
        const RestoreKit kit;
        auto node = startNode();
        node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}));
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB), 0ms));
        kit.seed(AGENT_001, INDEX, "s5");
        adapter.bulkIndexRestoring("s5", INDEX, document('s'), "", AGENT_001);
        adapter.endSession();
        const auto outcomes = adapter.flushSessions(1);
        ASSERT_EQ(1U, outcomes.size());
        EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
        EXPECT_TRUE(restoreWarnings().empty());
        EXPECT_EQ(1U, kit.applied());
    }

    {
        // A line the log level filters out reports nothing: its skips go to the next line written.
        SCOPED_TRACE("a filtered warning keeps its count");
        struct RestoreLevel
        {
            ~RestoreLevel()
            {
                Adapter::setLogLevelForTests(0);
            }
        } restoreLevel;
        const RestoreKit kit;
        Adapter::setLogLevelForTests(3);
        Adapter& adapter = skipAll(kit, 0ms, {{"f1"}});
        EXPECT_TRUE(restoreWarnings().empty()) << "a filtered level wrote the line";
        EXPECT_EQ(1U, kit.skipped());
        Adapter::setLogLevelForTests(0);
        kit.seed(AGENT_001, INDEX, "f2");
        adapter.bulkIndexRestoring("f2", INDEX, document('s'), "", AGENT_001);
        adapter.endSession();
        adapter.flushSessions(1);
        const auto warnings = restoreWarnings();
        ASSERT_EQ(1U, warnings.size());
        EXPECT_NE(std::string::npos, warnings[0].find("2 kept wazuh.case annotation(s)")) << warnings[0];
        EXPECT_NE(std::string::npos, warnings[0].find("_id 'f1'")) << warnings[0];
    }

    {
        SCOPED_TRACE("interval zero, an _id of 300 bytes with control characters");
        resetAll();
        LogRecorder::clear();
        const RestoreKit kit;
        auto node = startNode(BulkScript::all(BulkItem::failed(413, "too_large")));
        auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB), 0ms));
        const std::string longId = std::string {"\x01\n"} + std::string(298, 'y');
        kit.seed(AGENT_001, INDEX, longId);
        kit.seed(AGENT_001, INDEX, "z2");
        adapter.bulkIndexRestoring(longId, INDEX, document('s'), "", AGENT_001);
        adapter.bulkIndexRestoring("z2", INDEX, document('s'), "", AGENT_001);
        adapter.endSession();
        adapter.flushSessions(1);
        const auto warnings = restoreWarnings();
        ASSERT_EQ(2U, warnings.size()) << "one line per skip";
        EXPECT_NE(std::string::npos, warnings[0].find("_id '\\x01\\x0a" + std::string(126, 'y') + "...'"))
            << warnings[0];
        EXPECT_EQ(std::string::npos, warnings[0].find('\n'));
        EXPECT_LT(warnings[0].size(), 600U);
        EXPECT_NE(std::string::npos, warnings[1].find("_id 'z2'")) << warnings[1];
    }
}

/// The second upsert of a key looks the stash up again once its wait is over: the first one's `created`, settled
/// during that wait, already dropped the entry.
TEST_F(IndexerClientSyncAdapter, SecondUpsertOfAKeyLooksUpAgain)
{
    const RestoreKit kit;
    auto node = startNode();
    node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}));
    auto& adapter = startAll(testSpec(), kit.with(options(1 * MIB)));
    kit.seed(AGENT_001, INDEX, "K");

    adapter.bulkIndexRestoring("K", INDEX, document('1'), "", AGENT_001);
    adapter.endSession();
    adapter.bulkIndexRestoring("K", INDEX, document('2'), "", AGENT_001);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(2);

    ASSERT_EQ(2U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    EXPECT_TRUE(outcomes[1].ok) << outcomes[1].reason;
    const auto bodies = bulkBodies(*node.fake);
    ASSERT_EQ(2U, bodies.size());
    EXPECT_EQ(restoringLines("K", document('1'), KEPT), bodies[0]);
    EXPECT_EQ(preservingLines("K", document('2')), bodies[1]);
    EXPECT_EQ(1U, kit.applied());
}

// ---- The session processor with the restoring call ------------------------------------------------------------

class SessionProcessorRestore : public IndexerClientSyncAdapter
{
protected:
    static constexpr const char* CLUSTER {"test-cluster"};

    /// The session borrows @p body's bytes: the caller keeps it alive.
    static invsync::sync::ValidatedSession prepare(const std::string& body)
    {
        auto result = invsync::sync::validateFullSession(body, AGENT_001, CLUSTER);
        auto* session = std::get_if<invsync::sync::ValidatedSession>(&result);
        if (session == nullptr)
        {
            throw std::runtime_error {"test session failed validation"};
        }
        return std::move(*session);
    }
};

// A versioned restoring upsert asked to skip unchanged documents that only fits without its create value is written
// without the value and still carries the request.
TEST_F(IndexerClientSyncAdapter, RestoreFallbackKeepsTheSkipRequest)
{
    const RestoreKit kit;
    const auto doc = document('b', 4000);
    auto withoutValue = preservingLines("b", doc, "7");
    const std::string version {R"("doc_version":7)"};
    ASSERT_NE(std::string::npos, withoutValue.find(version));
    withoutValue.insert(withoutValue.find(version) + version.size(), R"(,"skip":true)");

    auto spec = testSpec();
    spec.bulk.maxBytes = withoutValue.size();
    auto node = startNode();
    auto& adapter = startAll(spec, kit.with(options(1 * MIB)));
    kit.seed(AGENT_001, INDEX, "b");
    adapter.bulkIndexRestoring("b", INDEX, doc, "7", AGENT_001, UnchangedDocument::Skip);
    adapter.endSession();
    const auto outcomes = adapter.flushSessions(1);
    ASSERT_EQ(1U, outcomes.size());
    EXPECT_TRUE(outcomes[0].ok) << outcomes[0].reason;
    const auto bodies = bulkBodies(*node.fake);
    ASSERT_EQ(1U, bodies.size());
    EXPECT_EQ(withoutValue, bodies[0]);
    EXPECT_EQ(1U, kit.skipped());
}

/// An annotation nobody restored leaves the stash at its expiry with the next session staged, without waiting for a
/// clean: that session and the following ones use today's call again, and the gauges show an empty stash. Before the
/// expiry nothing is evicted and the restoring call is used. Mutants: no sweep when a session is staged (an expired
/// entry would keep every later upsert on the restoring call, and the gauges would report it for ever); the gauges not
/// published after the sweep.
TEST_F(SessionProcessorRestore, ExpiredAnnotationsLeaveTheStashAtTheNextSession)
{
    using invsync::test::ConnectorEvents;
    using invsync::test::FakeIndexerConnectorSync;
    auto ticks = std::make_shared<std::atomic<std::chrono::steady_clock::rep>>(0);
    CaseStash::Limits limits;
    limits.ttl = std::chrono::hours {1};
    auto stash = std::make_shared<CaseStash>(
        limits, [ticks] { return CaseStash::TimePoint {std::chrono::steady_clock::duration {ticks->load()}}; });
    auto walk = stash->beginCapture(AGENT_002, INDEX);
    ASSERT_EQ(CaseStash::AddResult::Kept, walk.add("kept-for-another-agent", KEPT));
    stash->publish(std::move(walk));

    auto metrics = std::make_shared<wazuh::metrics::Manager>();
    const invsync::sync::SessionProcessor processor {CLUSTER, metrics, 0, stash};
    const auto gauge = [&metrics](const char* name)
    {
        return metrics->getOrCreateGaugeInt(name, "", "")->get();
    };
    const auto upserts =
        invsync::test::buildSyncDataSession(invsync::test::SessionSpec {}, {invsync::test::ValueSpec {}});
    const auto restoringCalls = [&]
    {
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync", "w0"};
        const auto session = prepare(upserts);
        EXPECT_EQ(200, processor.stageBulk(session, connector).status);
        return events->restoringOps().size();
    };

    const auto ttl = std::chrono::duration_cast<std::chrono::steady_clock::duration>(limits.ttl).count();
    ticks->store(ttl - 1);
    EXPECT_EQ(1U, restoringCalls()) << "one tick before the expiry the entry is still kept";
    EXPECT_FALSE(stash->empty());
    EXPECT_EQ(0U, stash->stats().expired);

    ticks->store(ttl);
    EXPECT_EQ(0U, restoringCalls()) << "the session that finds the entry expired already uses today's call";
    EXPECT_TRUE(stash->empty());
    EXPECT_EQ(1U, stash->stats().expired);
    EXPECT_EQ(0, gauge(invsync::metrics::CASE_STASH_ENTRIES));
    EXPECT_EQ(0, gauge(invsync::metrics::CASE_STASH_BYTES));
    EXPECT_EQ(1, gauge(invsync::metrics::CASE_STASH_EXPIRED));
    EXPECT_EQ(0U, restoringCalls());
}

/// An upsert uses the restoring call, with the session's agent and today's body and version, only while the stash
/// keeps any entry; otherwise today's call. A staged delete drops its entry first.
TEST_F(SessionProcessorRestore, UpsertsUseTheRestoringCallWhileTheStashHoldsEntries)
{
    using invsync::test::ConnectorEvents;
    using invsync::test::FakeIndexerConnectorSync;
    using invsync::test::ValueSpec;
    using Ops = std::vector<std::tuple<std::string, std::string, std::string, std::string, std::string>>;
    constexpr auto DOC1 {"test-cluster_001_doc-1"};
    constexpr auto DOC3 {"test-cluster_001_doc-3"};

    ValueSpec plain;
    ValueSpec versioned;
    versioned.id = "doc-2";
    versioned.version = 7;
    const auto upserts = invsync::test::buildSyncDataSession(invsync::test::SessionSpec {}, {plain, versioned});
    const auto run = [](std::shared_ptr<CaseStash> stash, const std::string& body)
    {
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync", "w0"};
        const invsync::sync::SessionProcessor processor {CLUSTER, nullptr, 0, std::move(stash)};
        const auto session = prepare(body);
        EXPECT_EQ(200, processor.stageBulk(session, connector).status);
        return std::make_pair(events->syncOps(), events->restoringOps());
    };

    const auto [baseline, noRestoring] = run(nullptr, upserts);
    ASSERT_EQ(2U, baseline.size());
    EXPECT_TRUE(noRestoring.empty());

    {
        SCOPED_TRACE("an empty stash: today's calls");
        const auto [ops, restoring] = run(std::make_shared<CaseStash>(), upserts);
        EXPECT_EQ(baseline, ops);
        EXPECT_TRUE(restoring.empty());
    }

    {
        SCOPED_TRACE("only another agent's entry: the restoring call");
        auto stash = std::make_shared<CaseStash>();
        auto walk = stash->beginCapture(AGENT_002, INDEX);
        ASSERT_EQ(CaseStash::AddResult::Kept, walk.add(DOC1, KEPT));
        stash->publish(std::move(walk));
        const auto [ops, restoring] = run(stash, upserts);
        EXPECT_EQ(baseline, ops) << "the fake performs today's bulkIndex()";
        ASSERT_EQ(2U, restoring.size());
        for (std::size_t i = 0; i < restoring.size(); ++i)
        {
            EXPECT_EQ(std::get<1>(baseline[i]), restoring[i].id);
            EXPECT_EQ(std::get<2>(baseline[i]), restoring[i].index);
            EXPECT_EQ(std::get<3>(baseline[i]), restoring[i].data);
            EXPECT_EQ(overlaid(ValueSpec {}.data), restoring[i].data);
            EXPECT_EQ(std::get<4>(baseline[i]), restoring[i].version);
            EXPECT_EQ(AGENT_001, restoring[i].agentId);
            EXPECT_EQ("w0", restoring[i].tag);
        }
        EXPECT_EQ("", restoring[0].version);
        EXPECT_EQ("7", restoring[1].version);
        EXPECT_EQ(UnchangedDocument::Write, restoring[0].unchanged);
        EXPECT_EQ(UnchangedDocument::Write, restoring[1].unchanged);
    }

    {
        SCOPED_TRACE("the choice for unchanged documents reaches the versioned restoring call only");
        auto stash = std::make_shared<CaseStash>();
        auto walk = stash->beginCapture(AGENT_002, INDEX);
        ASSERT_EQ(CaseStash::AddResult::Kept, walk.add(DOC1, KEPT));
        stash->publish(std::move(walk));
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync", "w0"};
        const invsync::sync::SessionProcessor processor {CLUSTER, nullptr, 0, stash};
        const auto session = prepare(upserts);
        EXPECT_EQ(200, processor.stageBulk(session, connector, UnchangedDocument::Skip).status);
        const auto restoring = events->restoringOps();
        ASSERT_EQ(2U, restoring.size());
        EXPECT_EQ("", restoring[0].version);
        EXPECT_EQ(UnchangedDocument::Write, restoring[0].unchanged) << "an unversioned upsert has no such choice";
        EXPECT_EQ("7", restoring[1].version);
        EXPECT_EQ(UnchangedDocument::Skip, restoring[1].unchanged);
    }

    ValueSpec upsert3;
    upsert3.id = "doc-3";
    ValueSpec delete3;
    delete3.id = "doc-3";
    delete3.operation = invsync::test::fb::Operation_Delete;

    {
        SCOPED_TRACE("upsert then delete of an _id with its entry");
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync", "w0"};
        const RestoreKit kit;
        kit.seed(AGENT_001, INDEX, DOC3);
        const invsync::sync::SessionProcessor processor {CLUSTER, nullptr, 0, kit.stash};
        std::optional<bool> goneAtDelete;
        events->m_entryHook = [&](const std::string& op)
        {
            if (op == "bulkDelete" && !goneAtDelete)
            {
                goneAtDelete = !kit.kept(DOC3);
            }
        };
        const auto body = invsync::test::buildSyncDataSession(invsync::test::SessionSpec {}, {upsert3, delete3});
        const auto session = prepare(body);
        EXPECT_EQ(200, processor.stageBulk(session, connector).status);
        const auto restoring = events->restoringOps();
        ASSERT_EQ(1U, restoring.size());
        EXPECT_EQ(DOC3, restoring[0].id);
        EXPECT_EQ(overlaid(upsert3.data), restoring[0].data);
        ASSERT_TRUE(goneAtDelete.has_value());
        EXPECT_TRUE(*goneAtDelete) << "the entry must be gone before the delete is staged";
        const auto ops = events->syncOps();
        ASSERT_EQ(2U, ops.size());
        EXPECT_EQ("bulkIndex", std::get<0>(ops[0]));
        EXPECT_EQ("bulkDelete", std::get<0>(ops[1]));
    }

    {
        SCOPED_TRACE("delete then upsert of an _id with its entry: the stash is empty by the upsert");
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync", "w0"};
        const RestoreKit kit;
        kit.seed(AGENT_001, INDEX, DOC3);
        const invsync::sync::SessionProcessor processor {CLUSTER, nullptr, 0, kit.stash};
        const auto body = invsync::test::buildSyncDataSession(invsync::test::SessionSpec {}, {delete3, upsert3});
        const auto session = prepare(body);
        EXPECT_EQ(200, processor.stageBulk(session, connector).status);
        EXPECT_FALSE(kit.kept(DOC3));
        EXPECT_TRUE(events->restoringOps().empty()) << "an empty stash takes today's call";
        const Ops expected {{"bulkDelete", DOC3, INDEX, "", ""},
                            {"bulkIndex", DOC3, INDEX, overlaid(upsert3.data), ""}};
        EXPECT_EQ(expected, events->syncOps());
    }

    {
        SCOPED_TRACE("delete then upsert with another agent's entry present");
        auto events = std::make_shared<ConnectorEvents>();
        FakeIndexerConnectorSync connector {events, "sync", "w0"};
        const RestoreKit kit;
        kit.seed(AGENT_001, INDEX, DOC3);
        kit.seed(AGENT_002, INDEX, DOC3);
        const invsync::sync::SessionProcessor processor {CLUSTER, nullptr, 0, kit.stash};
        const auto body = invsync::test::buildSyncDataSession(invsync::test::SessionSpec {}, {delete3, upsert3});
        const auto session = prepare(body);
        EXPECT_EQ(200, processor.stageBulk(session, connector).status);
        EXPECT_FALSE(kit.kept(DOC3));
        EXPECT_TRUE(kit.kept(DOC3, AGENT_002));
        const auto restoring = events->restoringOps();
        ASSERT_EQ(1U, restoring.size());
        EXPECT_EQ(DOC3, restoring[0].id);
        EXPECT_EQ(overlaid(upsert3.data), restoring[0].data);
        EXPECT_EQ(AGENT_001, restoring[0].agentId);
    }
}

/// A restoring upsert still on the wire when a clean of its agent starts: the clean settles the write first, so the
/// `created` drops the entry before the capture, and a point in time that does not return the document yet leaves
/// nothing in the stash for it.
TEST_F(SessionProcessorRestore, RestoreCreatedThenCleanSettlesBeforeCapturing)
{
    constexpr auto DOC1 {"test-cluster_001_doc-1"};
    auto env = startPitNode();
    env.node.bulk->push(BulkScript::items({{0, BulkItem::ok(201, "created")}}).held());
    startRuntime(std::string {"wazuh_modules.indexer_client_max_response_bytes=64000\n"});
    makeClient(testSpec());
    const RestoreKit kit;
    auto opts = options(1 * MIB);
    opts.budgets.stateful = 4000ms;
    opts.budgets.statefulRetry = 1500ms;
    auto& adapter = makeAdapter(kit.with(opts));
    kit.seed(AGENT_001, INDEX, DOC1);
    std::optional<bool> keptAtOpen;
    env.pit->intercept = [&](PitFake::Call call, std::size_t, const nlohmann::json&, Rule&)
    {
        if (call == PitFake::Call::Open && !keptAtOpen)
        {
            keptAtOpen = kit.kept(DOC1);
        }
    };
    const invsync::sync::SessionProcessor processor {CLUSTER, nullptr, 0, kit.stash};

    const auto deltaBody =
        invsync::test::buildSyncDataSession(invsync::test::SessionSpec {}, {invsync::test::ValueSpec {}});
    const auto delta = prepare(deltaBody);
    EXPECT_EQ(200, processor.stageBulk(delta, adapter).status);
    adapter.endSession();
    const auto cleanBody = invsync::test::buildCleansSession(invsync::test::SessionSpec {}, {INDEX});
    const auto clean = prepare(cleanBody);
    invsync::sync::ProcessOutcome outcome;
    std::thread cleaning {[&] { outcome = processor.executeImmediate(clean, adapter); }};
    const JoinOnExit joined {cleaning, [&] { env.node.fake->releaseHeld(); }};
    ASSERT_TRUE(waitFor([&] { return env.node.fake->heldNow() == 1; })) << "the upsert never reached the indexer";
    EXPECT_TRUE(kit.kept(DOC1));
    env.node.fake->releaseHeld();
    cleaning.join();

    EXPECT_EQ(200, outcome.status) << outcome.body;
    ASSERT_TRUE(keptAtOpen.has_value()) << "the capture never opened its point in time";
    EXPECT_FALSE(*keptAtOpen) << "the created reply was not settled before the capture";
    EXPECT_EQ(1U, kit.applied());
    EXPECT_FALSE(kit.kept(DOC1)) << "the clean carried something for a document its capture did not see";
    EXPECT_EQ(0U, kit.stash->stats().entries);
    EXPECT_EQ(1U, env.node.fake->hits(env.node.dbqRule)) << "the delete was not issued";
    const auto bodies = bulkBodies(*env.node.fake);
    ASSERT_EQ(1U, bodies.size());
    EXPECT_NE(std::string::npos, bodies[0].find(R"("create":[)" + std::string {KEPT} + "]")) << bodies[0];
    EXPECT_TRUE(env.pit->waitDeleted("pit-1"));
    std::lock_guard<std::mutex> lock(env.pit->mutex);
    env.pit->intercept = {}; // It refers to this scope's locals.
}
