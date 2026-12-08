/*
 * Wazuh indexer client
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

// Against a real OpenSearch: the Painless of ReplacePreserving, its version guard, `"upsert":{}`,
// retry_on_conflict under two concurrent clients, and the per-item outcomes of a bulk.

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "openSearchSupport.hpp"
#include "write/encoding.hpp"

using namespace indexer_client;
using namespace indexer_client::opensearch;
using namespace std::chrono_literals;

namespace
{
    Op preserving(const std::string& index, const std::string& id, const nlohmann::json& doc)
    {
        Op op;
        op.kind = Op::Kind::Index;
        op.index = index;
        op.id = id;
        op.body = doc.dump();
        op.mode.kind = WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"case.status", "case.notes.a"};
        return op;
    }

    Op versioned(const std::string& index, const std::string& id, std::uint64_t version, const nlohmann::json& doc)
    {
        Op op;
        op.kind = Op::Kind::IndexVersionedScript;
        op.index = index;
        op.id = id;
        op.version = std::to_string(version);
        op.body = doc.dump();
        return op;
    }

    Op plainIndex(const std::string& index, const std::string& id, const nlohmann::json& doc)
    {
        Op op;
        op.kind = Op::Kind::Index;
        op.index = index;
        op.id = id;
        op.body = doc.dump();
        return op;
    }

    Op deleteOp(const std::string& index, const std::string& id)
    {
        Op op;
        op.kind = Op::Kind::Delete;
        op.index = index;
        op.id = id;
        return op;
    }

    const BucketMetrics& bucketOf(const ClientMetrics& metrics)
    {
        return metrics.buckets.at(0);
    }
} // namespace

class OpenSearchPreserve : public OpenSearchTest
{
protected:
    // A wide node window lets many one-document bulks of the same id be in flight at once (ConcurrentRetryOnConflict).
    std::map<std::string, std::string> runtimeOptions() const override
    {
        auto options = OpenSearchTest::runtimeOptions();
        options["node_window_max"] = "16";
        return options;
    }
};

class OpenSearchBulk : public OpenSearchTest
{
};

TEST_F(OpenSearchPreserve, ReplacePreservingKeepsNestedUserPaths)
{
    auto client = makeClient("os-preserve", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");

    // The agent's first sync creates the document (scripted_upsert runs the script on the upsert).
    const nlohmann::json first = {{"agent", {{"id", "001"}}}, {"os", {{"name", "linux"}, {"x", "only-in-v1"}}}};
    auto created = submitAndWait(*writer, preserving(m_index, "doc-1", first));
    ASSERT_EQ(created.status, Status::Ok) << toString(created.cause) << ": " << created.reason;
    EXPECT_EQ(created.outcome, ItemOutcome::Created);

    // The user adds the case fields out of band.
    const auto user = raw(
        "POST", "/" + m_index + "/_update/doc-1", R"({"doc":{"case":{"status":"open","notes":{"a":"n1","b":"n2"}}}})");
    ASSERT_EQ(user.status, 200) << user.body;

    // The agent re-syncs without os.x and with its own case.status: user wins at the preserved paths.
    const nlohmann::json second = {
        {"agent", {{"id", "001"}}}, {"os", {{"name", "linux2"}}}, {"case", {{"status", "from-agent"}}}};
    auto updated = submitAndWait(*writer, preserving(m_index, "doc-1", second));
    ASSERT_EQ(updated.status, Status::Ok) << toString(updated.cause) << ": " << updated.reason;
    EXPECT_EQ(updated.outcome, ItemOutcome::Updated);

    std::int64_t version = 0;
    const auto source = getSource(m_index, "doc-1", &version);
    ASSERT_TRUE(source.has_value());
    std::cout << "IC-BODY preserve._source=" << source->dump() << "\n";
    EXPECT_FALSE(source->at("os").contains("x")) << "a field the agent no longer sends must disappear";
    EXPECT_EQ(source->at("os").at("name"), "linux2");
    EXPECT_EQ(source->at("agent").at("id"), "001");
    ASSERT_TRUE(source->contains("case")) << source->dump();
    EXPECT_EQ(source->at("case").value("status", ""), "open") << "the stored value wins at a preserved path";
    ASSERT_TRUE(source->at("case").contains("notes")) << source->dump();
    EXPECT_EQ(source->at("case").at("notes").value("a", ""), "n1");
    EXPECT_FALSE(source->at("case").at("notes").contains("b")) << "only the preserved paths come back";
    EXPECT_EQ(version, 3);
}

TEST_F(OpenSearchPreserve, OlderVersionIsNoop)
{
    auto client = makeClient("os-noop", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");

    auto make = [&](std::uint64_t version, const std::string& data)
    {
        auto op = versioned(m_index,
                            "doc-1",
                            version,
                            {{"state", {{"document_version", version}}}, {"data", data}, {"case", {{"status", "x"}}}});
        op.mode.kind = WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"case.status"};
        return op;
    };

    auto created = submitAndWait(*writer, make(5, "v5"));
    ASSERT_EQ(created.status, Status::Ok) << created.reason;
    EXPECT_EQ(created.outcome, ItemOutcome::Created);
    std::int64_t versionBefore = 0;
    const auto before = getSource(m_index, "doc-1", &versionBefore);
    ASSERT_TRUE(before.has_value());

    auto older = submitAndWait(*writer, make(3, "v3"));
    EXPECT_EQ(older.status, Status::Ok) << older.reason;
    EXPECT_EQ(older.outcome, ItemOutcome::Noop);

    std::int64_t versionAfter = 0;
    const auto after = getSource(m_index, "doc-1", &versionAfter);
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(*after, *before) << "a noop leaves _source intact";
    EXPECT_EQ(after->at("data"), "v5");
    EXPECT_EQ(versionAfter, versionBefore);
}

TEST_F(OpenSearchPreserve, SkipUnchangedLeavesAnIdenticalDocumentUntouched)
{
    auto client = makeClient("os-skip", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");

    auto make = [&](std::uint64_t version, const std::string& data)
    {
        auto op = versioned(m_index, "doc-1", version, {{"state", {{"document_version", version}}}, {"data", data}});
        op.mode.kind = WriteMode::Kind::SkipUnchanged;
        return op;
    };
    const auto storedVersion = [&]
    {
        std::int64_t version = 0;
        EXPECT_TRUE(getSource(m_index, "doc-1", &version).has_value());
        return version;
    };

    auto created = submitAndWait(*writer, make(5, "v5"));
    ASSERT_EQ(created.status, Status::Ok) << created.reason;
    EXPECT_EQ(created.outcome, ItemOutcome::Created) << "a missing document is created, not compared";
    const auto afterCreate = storedVersion();

    auto same = submitAndWait(*writer, make(5, "v5"));
    EXPECT_EQ(same.status, Status::Ok) << same.reason;
    EXPECT_EQ(same.outcome, ItemOutcome::Noop);
    EXPECT_EQ(storedVersion(), afterCreate) << "an identical document is not stored again";

    auto changed = submitAndWait(*writer, make(5, "v5-bis"));
    EXPECT_EQ(changed.status, Status::Ok) << changed.reason;
    EXPECT_EQ(changed.outcome, ItemOutcome::Updated) << "equal versions with different content are replaced";

    auto newer = submitAndWait(*writer, make(6, "v6"));
    EXPECT_EQ(newer.outcome, ItemOutcome::Updated);

    auto older = submitAndWait(*writer, make(3, "v3"));
    EXPECT_EQ(older.outcome, ItemOutcome::Noop) << "the version guard still applies";
    std::int64_t finalVersion = 0;
    const auto source = getSource(m_index, "doc-1", &finalVersion);
    ASSERT_TRUE(source.has_value());
    EXPECT_EQ(source->at("data"), "v6");
}

// A write that preserves a path and asks to skip unchanged documents: the comparison is made with the stored value of
// the path put back, so a document the user annotated is skipped like any other, and never loses the annotation.
TEST_F(OpenSearchPreserve, PreservingSkipUnchanged)
{
    auto client = makeClient("os-keep-skip", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");

    auto make = [&](const std::string& id, std::uint64_t version, const std::string& data, bool skip = true)
    {
        auto op = versioned(m_index, id, version, {{"state", {{"document_version", version}}}, {"data", data}});
        op.mode.kind = WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"wazuh.case"};
        op.mode.skipUnchanged = skip;
        return op;
    };
    const auto stored = [&](const std::string& id, std::int64_t* version = nullptr)
    {
        auto source = getSource(m_index, id, version);
        EXPECT_TRUE(source.has_value()) << id;
        return source.value_or(nlohmann::json::object());
    };
    const auto annotate = [&](const std::string& id, const nlohmann::json& value)
    {
        const nlohmann::json body = {{"doc", {{"wazuh", {{"case", value}}}}}};
        const auto response = raw("POST", "/" + m_index + "/_update/" + id + "?refresh=true", body.dump());
        ASSERT_EQ(response.status, 200) << response.body;
    };
    const nlohmann::json annotation = {{"status", "open"}, {"tags", {"a", "b"}}};

    // A missing document is created, never compared.
    auto created = submitAndWait(*writer, make("plain", 5, "v5"));
    ASSERT_EQ(created.status, Status::Ok) << created.reason;
    EXPECT_EQ(created.outcome, ItemOutcome::Created);
    ASSERT_EQ(submitAndWait(*writer, make("noted", 5, "v5")).outcome, ItemOutcome::Created);
    annotate("noted", annotation);

    std::int64_t plainBefore = 0;
    std::int64_t notedBefore = 0;
    stored("plain", &plainBefore);
    const auto notedSource = stored("noted", &notedBefore);

    // Unchanged, without and with an annotation: nothing is stored.
    EXPECT_EQ(submitAndWait(*writer, make("plain", 5, "v5")).outcome, ItemOutcome::Noop);
    EXPECT_EQ(submitAndWait(*writer, make("noted", 5, "v5")).outcome, ItemOutcome::Noop);
    std::int64_t plainAfter = 0;
    std::int64_t notedAfter = 0;
    stored("plain", &plainAfter);
    EXPECT_EQ(stored("noted", &notedAfter), notedSource);
    EXPECT_EQ(plainAfter, plainBefore);
    EXPECT_EQ(notedAfter, notedBefore);

    // The same write without the request stores the document again.
    EXPECT_EQ(submitAndWait(*writer, make("noted", 5, "v5", false)).outcome, ItemOutcome::Updated);
    EXPECT_EQ(stored("noted").at("wazuh").at("case"), annotation);

    // Equal versions with different content, and a newer version with equal content: replaced, annotation kept.
    EXPECT_EQ(submitAndWait(*writer, make("noted", 5, "v5-bis")).outcome, ItemOutcome::Updated);
    EXPECT_EQ(stored("noted").at("data"), "v5-bis");
    EXPECT_EQ(stored("noted").at("wazuh").at("case"), annotation);
    EXPECT_EQ(submitAndWait(*writer, make("noted", 6, "v5-bis")).outcome, ItemOutcome::Updated);
    EXPECT_EQ(stored("noted").at("state").at("document_version"), 6);
    EXPECT_EQ(stored("noted").at("wazuh").at("case"), annotation);

    // The version guard still applies.
    EXPECT_EQ(submitAndWait(*writer, make("noted", 3, "v3")).outcome, ItemOutcome::Noop);
    EXPECT_EQ(stored("noted").at("data"), "v5-bis");

    // The versions compared are the documents' own, not the write's: a newer write of the same document is skipped,
    // and a field the agent no longer sends is removed by a write that is not.
    auto body = [&](const std::string& id, std::uint64_t writeVersion, nlohmann::json document)
    {
        auto op = versioned(m_index, id, writeVersion, std::move(document));
        op.mode.kind = WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"wazuh.case"};
        op.mode.skipUnchanged = true;
        return op;
    };
    const nlohmann::json full = {{"state", {{"document_version", 6}}}, {"data", "v5-bis"}};
    EXPECT_EQ(submitAndWait(*writer, body("noted", 9, full)).outcome, ItemOutcome::Noop);
    nlohmann::json wider = full;
    wider["extra"] = 1;
    EXPECT_EQ(submitAndWait(*writer, body("noted", 9, wider)).outcome, ItemOutcome::Updated);
    EXPECT_EQ(submitAndWait(*writer, body("noted", 9, full)).outcome, ItemOutcome::Updated);
    auto expected = full;
    expected["wazuh"]["case"] = annotation;
    EXPECT_EQ(stored("noted"), expected) << "the obsolete field is gone, the annotation is not";

    // Documents without a version of their own compare as equal versions.
    const nlohmann::json bare = {{"data", "x"}};
    ASSERT_EQ(submitAndWait(*writer, body("bare", 1, bare)).outcome, ItemOutcome::Created);
    EXPECT_EQ(submitAndWait(*writer, body("bare", 1, bare)).outcome, ItemOutcome::Noop);

    // An empty document on a missing id is still created.
    auto empty = submitAndWait(*writer, body("empty", 1, nlohmann::json::object()));
    EXPECT_EQ(empty.status, Status::Ok) << empty.reason;
    EXPECT_EQ(empty.outcome, ItemOutcome::Created);

    // A field the agent stops sending next to the annotation goes away with the write; the annotation stays.
    const nlohmann::json withSibling = {{"state", {{"document_version", 2}}}, {"wazuh", {{"agent", "a"}, {"old", 1}}}};
    const nlohmann::json withoutSibling = {{"state", {{"document_version", 2}}}, {"wazuh", {{"agent", "a"}}}};
    ASSERT_EQ(submitAndWait(*writer, body("sibling", 2, withSibling)).outcome, ItemOutcome::Created);
    annotate("sibling", annotation);
    EXPECT_EQ(submitAndWait(*writer, body("sibling", 2, withSibling)).outcome, ItemOutcome::Noop);
    EXPECT_EQ(submitAndWait(*writer, body("sibling", 2, withoutSibling)).outcome, ItemOutcome::Updated);
    auto replaced = withoutSibling;
    replaced["wazuh"]["case"] = annotation;
    EXPECT_EQ(stored("sibling"), replaced);
}

// A preserved path under `state` rebuilds that object when the agent sends a `state` of another shape: the write is
// applied with the kept value, never refused for the shape.
TEST_F(OpenSearchPreserve, PreservingSkipUnchangedRebuildsAStateOfAnotherShape)
{
    auto client = makeClient("os-keep-skip-shape", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    auto make = [&](nlohmann::json document)
    {
        auto op = versioned(m_index, "doc-1", 5, std::move(document));
        op.mode.kind = WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"state.note"};
        op.mode.skipUnchanged = true;
        return op;
    };

    ASSERT_EQ(submitAndWait(*writer, make({{"state", {{"document_version", 5}}}, {"data", "a"}})).outcome,
              ItemOutcome::Created);
    const nlohmann::json note = {{"doc", {{"state", {{"note", "kept"}}}}}};
    ASSERT_EQ(raw("POST", "/" + m_index + "/_update/doc-1?refresh=true", note.dump()).status, 200);

    auto written = submitAndWait(*writer, make({{"state", "scalar"}, {"data", "b"}}));
    EXPECT_EQ(written.status, Status::Ok) << written.reason;
    EXPECT_EQ(written.outcome, ItemOutcome::Updated);
    const auto source = getSource(m_index, "doc-1", nullptr);
    ASSERT_TRUE(source.has_value());
    EXPECT_EQ(*source, (nlohmann::json {{"state", {{"note", "kept"}}}, {"data", "b"}}));
}

// The empty upsert creates whatever document is sent, so a stored `state` that is not an object, or a stored version
// that is not a number, must not make the next versioned write fail: it is no version, and the write replaces it.
TEST_F(OpenSearchPreserve, PreservingWriteOverAStoredStateOfAnotherShape)
{
    auto client = makeClient("os-keep-state-shape", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    auto make = [&](nlohmann::json document, bool skip)
    {
        auto op = versioned(m_index, "doc-1", 5, std::move(document));
        op.mode.kind = WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"wazuh.case"};
        op.mode.skipUnchanged = skip;
        return op;
    };
    const std::vector<nlohmann::json> odds {{{"state", nlohmann::json::array()}, {"data", "a"}},
                                            {{"state", {{"document_version", "5"}}}, {"data", "a"}}};

    for (const auto& odd : odds)
        for (const bool skip : {false, true})
        {
            SCOPED_TRACE(odd.dump() + (skip ? " asked to skip" : " plain"));
            raw("DELETE", "/" + m_index + "/_doc/doc-1?refresh=true");
            auto created = submitAndWait(*writer, make(odd, skip));
            ASSERT_EQ(created.status, Status::Ok) << created.reason;
            EXPECT_EQ(created.outcome, ItemOutcome::Created);
            auto replay = submitAndWait(*writer, make(odd, skip));
            EXPECT_EQ(replay.status, Status::Ok) << replay.reason;
            EXPECT_EQ(replay.outcome, skip ? ItemOutcome::Noop : ItemOutcome::Updated);
            auto fixed = submitAndWait(*writer, make({{"state", {{"document_version", 5}}}, {"data", "b"}}, skip));
            EXPECT_EQ(fixed.status, Status::Ok) << fixed.reason;
            EXPECT_EQ(fixed.outcome, ItemOutcome::Updated);
            const auto source = getSource(m_index, "doc-1", nullptr);
            ASSERT_TRUE(source.has_value());
            EXPECT_EQ(source->at("data"), "b");
        }
}

// What "equal" means is the indexer's comparison of the two parsed documents, the same for a write that preserves a
// path and for Kind::SkipUnchanged: list order and the kind of number count.
TEST_F(OpenSearchPreserve, PreservingSkipUnchangedComparesLikeSkipUnchanged)
{
    auto client = makeClient("os-keep-skip-parity", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const auto run = [&](const std::string& id, bool preservingMode)
    {
        auto make = [&](nlohmann::json document)
        {
            document["state"] = {{"document_version", 4}};
            auto op = versioned(m_index, id, 4, document);
            if (preservingMode)
            {
                op.mode.kind = WriteMode::Kind::ReplacePreserving;
                op.mode.preservedPaths = {"wazuh.case"};
                op.mode.skipUnchanged = true;
            }
            else
            {
                op.mode.kind = WriteMode::Kind::SkipUnchanged;
            }
            return op;
        };
        const nlohmann::json first = {
            {"list", {1, 2, 3}}, {"nested", {{"a", {{"b", 1}}}, {"c", "x"}}}, {"big", 9007199254740993LL}, {"n", 1}};
        auto reordered = first;
        reordered["list"] = {3, 2, 1};
        auto floating = reordered;
        floating["n"] = 1.0;
        std::vector<ItemOutcome> outcomes;
        for (const auto& document : {first, first, reordered, reordered, floating, floating})
        {
            const auto result = submitAndWait(*writer, make(document));
            EXPECT_EQ(result.status, Status::Ok) << result.reason;
            outcomes.push_back(result.outcome);
        }
        return outcomes;
    };

    const auto plain = run("plain", false);
    const auto preservingOutcomes = run("preserving", true);
    EXPECT_EQ(preservingOutcomes, plain);
    ASSERT_EQ(plain.size(), 6U);
    EXPECT_EQ(plain[0], ItemOutcome::Created);
    EXPECT_EQ(plain[1], ItemOutcome::Noop) << "nested objects, a list and a large integer compare equal to themselves";
    EXPECT_EQ(plain[2], ItemOutcome::Updated) << "a reordered list is another document";
    EXPECT_EQ(plain[3], ItemOutcome::Noop);
    EXPECT_EQ(plain[5], ItemOutcome::Noop);
}

TEST_F(OpenSearchPreserve, UpsertEmptyCreatesAgentDoc)
{
    // A missing document written with `"upsert":{}`: the raw line is written by hand with the production script, the
    // library's own line (which now sends `"upsert":{}` itself) goes to another id; both must create the document sent.
    const nlohmann::json doc = {{"agent", {{"id", "002"}}}, {"os", {{"name", "windows"}}}, {"n", 7}};
    const nlohmann::json action = {{"update", {{"_index", m_index}, {"_id", "raw-empty-upsert"}}}};
    const nlohmann::json script = {
        {"script",
         {{"source", std::string(detail::write::PRESERVE_SOURCE)},
          {"lang", "painless"},
          {"params", {{"paths", nlohmann::json::array({nlohmann::json::array({"case", "status"})})}, {"doc", doc}}}}},
        {"upsert", nlohmann::json::object()},
        {"scripted_upsert", true}};
    const auto bulk = raw("POST", "/_bulk", action.dump() + "\n" + script.dump() + "\n", "application/x-ndjson");
    std::cout << "IC-BODY upsert_empty.bulk=" << bulk.body << "\n";
    ASSERT_EQ(bulk.status, 200) << bulk.body;
    const auto response = nlohmann::json::parse(bulk.body);
    EXPECT_FALSE(response.at("errors").get<bool>());
    const auto& item = response.at("items").at(0).at("update");
    EXPECT_EQ(item.at("result"), "created");
    EXPECT_EQ(item.at("status"), 201);
    const auto rawSource = getSource(m_index, "raw-empty-upsert", nullptr);
    ASSERT_TRUE(rawSource.has_value());
    EXPECT_EQ(*rawSource, doc) << "the agent's document, not {}";

    auto client = makeClient("os-upsert", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    auto op = preserving(m_index, "lib-upsert", doc);
    auto created = submitAndWait(*writer, std::move(op));
    ASSERT_EQ(created.status, Status::Ok) << created.reason;
    EXPECT_EQ(created.outcome, ItemOutcome::Created);
    const auto libSource = getSource(m_index, "lib-upsert", nullptr);
    ASSERT_TRUE(libSource.has_value());
    EXPECT_EQ(*libSource, *rawSource) << "the raw line and the library's line must create the same document";
    EXPECT_EQ(*libSource, doc);
    std::cout << MEASURE << "upsert_empty.equivalent=" << (*libSource == *rawSource ? 1 : 0) << "\n";
}

TEST_F(OpenSearchPreserve, ConcurrentRetryOnConflict)
{
    // Two clients write the same id at once (ReplacePreserving without guard, ConflictPolicy::Retry): every write must
    // apply exactly once, so _version ends at N1 + N2. The server absorbs most conflicts itself (retry_on_conflict =
    // 1), so a 409 reaches the client only now and then: the clients write rounds of ROUND writes each until one was
    // seen (at most MAX_ROUNDS); N1 and N2 are the totals written.
    constexpr int ROUND = 500;
    constexpr int MAX_ROUNDS = 10;
    auto spec = [](const std::string& name)
    {
        auto bucket = quickBucket(name);
        bucket.bulk.maxDocs = 1;
        bucket.bulk.maxAge = Duration {2};
        bucket.onConflict.kind = ConflictPolicy::Kind::Retry;
        bucket.onConflict.retryOnConflict = 1;
        bucket.retry.maxAttempts = std::nullopt;
        bucket.retry.maxDuration = Duration {120000};
        bucket.retry.base = Duration {5};
        bucket.retry.cap = Duration {100};
        return bucket;
    };
    auto first = makeClient("os-conc-1", {spec("conc")});
    auto second = makeClient("os-conc-2", {spec("conc")});
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    auto conflicts = [](const Client& client)
    {
        return bucketOf(client.metrics()).retries[static_cast<std::size_t>(RetryCause::VersionConflict)];
    };

    int n1 = 0;
    int n2 = 0;
    int rounds = 0;
    int created = 0;
    int updated = 0;
    int other = 0;
    int failed = 0;
    auto produce = [&](Client& client, int writerId, const std::atomic<bool>& go, std::vector<Ticket>& tickets)
    {
        auto writer = client.writer("conc");
        while (!go.load())
        {
            std::this_thread::yield();
        }
        for (int i = 0; i < ROUND; ++i)
        {
            auto op = preserving(m_index, "shared", {{"agent", {{"id", "003"}}}, {"writer", writerId}, {"n", i}});
            auto submit = writer->submit(std::move(op));
            ASSERT_TRUE(submit.accepted) << submit.reason;
            tickets.push_back(submit.ticket);
        }
    };
    while (rounds < MAX_ROUNDS && conflicts(*first) + conflicts(*second) == 0)
    {
        ++rounds;
        std::vector<Ticket> tickets1;
        std::vector<Ticket> tickets2;
        std::atomic<bool> go {false};
        std::thread t1(produce, std::ref(*first), 1, std::cref(go), std::ref(tickets1));
        std::thread t2(produce, std::ref(*second), 2, std::cref(go), std::ref(tickets2));
        go.store(true);
        t1.join();
        t2.join();
        ASSERT_EQ(tickets1.size(), static_cast<std::size_t>(ROUND));
        ASSERT_EQ(tickets2.size(), static_cast<std::size_t>(ROUND));
        n1 += ROUND;
        n2 += ROUND;
        for (auto* tickets : {&tickets1, &tickets2})
        {
            for (const auto& ticket : *tickets)
            {
                const auto result = ticket.wait(after(indexer_client::testing::scaled(120s)));
                ASSERT_TRUE(result.ok()) << toString(result.cause);
                if (result.value.status != Status::Ok)
                {
                    ++failed;
                    ADD_FAILURE() << toString(result.value.cause) << " " << result.value.httpStatus << " "
                                  << result.value.reason;
                    continue;
                }
                switch (result.value.outcome)
                {
                    case ItemOutcome::Created: ++created; break;
                    case ItemOutcome::Updated: ++updated; break;
                    default: ++other; break;
                }
            }
        }
    }
    std::int64_t version = 0;
    ASSERT_TRUE(getSource(m_index, "shared", &version).has_value());
    const auto conflicts1 = conflicts(*first);
    const auto conflicts2 = conflicts(*second);
    const auto bulks = bucketOf(first->metrics()).bulkRequests + bucketOf(second->metrics()).bulkRequests;
    std::cout << MEASURE << "concurrent.version=" << version << " n1=" << n1 << " n2=" << n2 << " rounds=" << rounds
              << " created=" << created << " updated=" << updated << " noop_or_other=" << other << " failed=" << failed
              << " retries.version_conflict(409 items requeued)=" << (conflicts1 + conflicts2) << " (" << conflicts1
              << "+" << conflicts2 << ") bulks=" << bulks << "\n";
    EXPECT_EQ(version, n1 + n2);
    EXPECT_EQ(created, 1);
    EXPECT_EQ(updated, n1 + n2 - 1);
    EXPECT_EQ(other, 0);
    EXPECT_EQ(failed, 0);
    // Informative only: retry_on_conflict = 1 (the library's minimum) lets the server absorb almost every
    // conflict, so whether a 409 reaches the client in MAX_ROUNDS is chance (measured: 0-2). The client's own retry of
    // a 409 is pinned by the fake's suites; here the contract is that no write is lost or duplicated.
    RecordProperty("client_visible_409", std::to_string(conflicts1 + conflicts2));
}

// ---- `wazuh.case`: the path the consumers preserve.

namespace
{
    /// Index / IndexVersionedScript (`version`) + ReplacePreserving{wazuh.case}.
    Op caseWrite(const std::string& index, const std::string& id, const nlohmann::json& doc, std::uint64_t version = 0)
    {
        Op op = version == 0 ? plainIndex(index, id, doc) : versioned(index, id, version, doc);
        op.mode.kind = WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"wazuh.case"};
        return op;
    }

    /// Stores `doc` as is (out of band, as the user's tools would), refreshed.
    void store(const std::string& index, const std::string& id, const nlohmann::json& doc)
    {
        const auto put = raw("PUT", "/" + index + "/_doc/" + id + "?refresh=true", doc.dump());
        ASSERT_TRUE(put.status == 200 || put.status == 201) << put.body;
    }

    /// `doc` with `wazuh.case` = `kept`.
    nlohmann::json withCase(nlohmann::json doc, const nlohmann::json& kept)
    {
        doc["wazuh"]["case"] = kept;
        return doc;
    }

    /// An agent document of `version` (state.document_version) carrying `data`.
    nlohmann::json agentDoc(std::uint64_t version, const std::string& data)
    {
        return {{"wazuh", {{"agent", {{"id", "001"}, {"name", "agent-" + data}}}}},
                {"package", {{"name", "openssl"}, {"data", data}}},
                {"state", {{"document_version", version}}}};
    }

    /// One write of a version guard table: the op's version, its body, and whether it must be written.
    struct GuardStep final
    {
        std::uint64_t opVersion;
        nlohmann::json body;
        bool written;
    };

    /// Runs `steps` in order on `id` (the first creates it): each result is Ok (no script error); a written step leaves
    /// `_source` = its body and `_version` + 1, a noop leaves both unchanged.
    void runGuard(IWriter& writer, const std::string& index, const std::string& id, const std::vector<GuardStep>& steps)
    {
        for (std::size_t i = 0; i < steps.size(); ++i)
        {
            SCOPED_TRACE("step " + std::to_string(i) + " op version " + std::to_string(steps[i].opVersion));
            std::int64_t before = 0;
            const auto previous = getSource(index, id, &before);
            const auto result = submitAndWait(writer, caseWrite(index, id, steps[i].body, steps[i].opVersion));
            ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
            EXPECT_EQ(result.cause, Cause::None);
            std::int64_t after = 0;
            const auto source = getSource(index, id, &after);
            ASSERT_TRUE(source.has_value());
            if (!previous)
            {
                EXPECT_EQ(result.outcome, ItemOutcome::Created);
                EXPECT_EQ(*source, steps[i].body);
                EXPECT_EQ(after, 1);
            }
            else if (steps[i].written)
            {
                EXPECT_EQ(result.outcome, ItemOutcome::Updated);
                EXPECT_EQ(*source, steps[i].body) << "the document sent";
                EXPECT_EQ(after, before + 1);
            }
            else
            {
                EXPECT_EQ(result.outcome, ItemOutcome::Noop);
                EXPECT_EQ(*source, *previous) << "a noop leaves _source intact";
                EXPECT_EQ(after, before);
            }
        }
    }
} // namespace

// A stored `wazuh.case` whose fields have random names (one of them null, others nested, an array, a number) survives a
// write that changes `wazuh.agent` and carries no `wazuh.case`, for both write kinds: `wazuh.case` identical (null
// included), `wazuh.agent` the new one, everything else the new document.
TEST_F(OpenSearchPreserve, KeepsWazuhCaseWithArbitraryFields)
{
    auto client = makeClient("os-case-fields", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const auto seed = std::random_device {}();
    std::cout << MEASURE << "case_fields.seed=" << seed << "\n";
    std::mt19937 random(seed);
    const auto name = [&]
    {
        return "f" + std::to_string(random());
    };

    for (const std::uint64_t version : {std::uint64_t {0}, std::uint64_t {7}})
    {
        const std::string id = version == 0 ? "case-plain" : "case-versioned";
        SCOPED_TRACE(id);
        nlohmann::json kept = nlohmann::json::object();
        kept[name()] = nullptr;
        kept[name()] = "open";
        kept[name()] = {{name(), {{name(), 42}}}};
        kept[name()] = nlohmann::json::array({"a", "b"});
        auto stored = withCase(agentDoc(version == 0 ? 1 : version - 1, "old"), kept);
        stored["wazuh"]["agent"]["name"] = "old-name";
        ASSERT_NO_FATAL_FAILURE(store(m_index, id, stored));

        auto incoming = agentDoc(version == 0 ? 1 : version, "new");
        incoming["wazuh"]["agent"]["name"] = "new-name";
        ASSERT_FALSE(incoming["wazuh"].contains("case"));
        const auto result = submitAndWait(*writer, caseWrite(m_index, id, incoming, version));
        ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
        EXPECT_EQ(result.outcome, ItemOutcome::Updated);

        const auto source = getSource(m_index, id, nullptr);
        ASSERT_TRUE(source.has_value());
        std::cout << "IC-BODY case_fields." << id << "._source=" << source->dump() << "\n";
        ASSERT_TRUE(source->contains("wazuh") && source->at("wazuh").contains("case")) << source->dump();
        EXPECT_EQ(source->at("wazuh").at("case"), kept) << "identical, the null field included";
        EXPECT_EQ(source->at("wazuh").at("agent"), incoming["wazuh"]["agent"]);
        EXPECT_EQ(*source, withCase(incoming, kept)) << "everything else is the new document";
    }
}

// A stored document with nested fields the new document lacks, inside `wazuh` (`wazuh.agent.extra`, `wazuh.other`) and
// outside (`package.extra.deep`, `host`): after the write, for both kinds, they are gone; only `wazuh.case` survives.
TEST_F(OpenSearchPreserve, ReplacesEverythingElseWhole)
{
    auto client = makeClient("os-case-whole", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    for (const std::uint64_t version : {std::uint64_t {0}, std::uint64_t {4}})
    {
        const std::string id = version == 0 ? "whole-plain" : "whole-versioned";
        SCOPED_TRACE(id);
        const nlohmann::json kept = {{"status", "in-progress"}, {"owner", "analyst"}};
        auto stored = withCase(agentDoc(1, "old"), kept);
        stored["wazuh"]["agent"]["extra"] = {{"nested", {{"x", 1}}}};
        stored["wazuh"]["other"] = {{"y", 2}};
        stored["package"]["extra"] = {{"deep", {{"z", 3}}}};
        stored["host"] = {{"ip", "10.0.0.1"}};
        ASSERT_NO_FATAL_FAILURE(store(m_index, id, stored));

        const auto incoming = agentDoc(version == 0 ? 2 : version, "new");
        const auto result = submitAndWait(*writer, caseWrite(m_index, id, incoming, version));
        ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
        EXPECT_EQ(result.outcome, ItemOutcome::Updated);
        const auto source = getSource(m_index, id, nullptr);
        ASSERT_TRUE(source.has_value());
        EXPECT_FALSE(source->at("wazuh").at("agent").contains("extra")) << source->dump();
        EXPECT_FALSE(source->at("wazuh").contains("other")) << source->dump();
        EXPECT_FALSE(source->at("package").contains("extra")) << source->dump();
        EXPECT_FALSE(source->contains("host")) << source->dump();
        EXPECT_EQ(*source, withCase(incoming, kept)) << "only wazuh.case survives";
    }
}

// The versioned preserving write to an `_id` that does not exist (the library's own `"upsert":{}` line) ⇒ Created,
// `_source` equal to the document sent; the plain kind likewise.
TEST_F(OpenSearchPreserve, VersionedUpsertEmptyCreatesAgentDoc)
{
    auto client = makeClient("os-case-create", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    for (const std::uint64_t version : {std::uint64_t {5}, std::uint64_t {0}})
    {
        const std::string id = version == 0 ? "create-plain" : "create-versioned";
        SCOPED_TRACE(id);
        const auto doc = agentDoc(version == 0 ? 1 : version, "created");
        const auto result = submitAndWait(*writer, caseWrite(m_index, id, doc, version));
        ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
        EXPECT_EQ(result.outcome, ItemOutcome::Created);
        EXPECT_EQ(result.httpStatus, 201);
        std::int64_t stored = 0;
        const auto source = getSource(m_index, id, &stored);
        ASSERT_TRUE(source.has_value());
        EXPECT_EQ(*source, doc) << "the document sent, not {}";
        EXPECT_EQ(stored, 1);
    }
}

// The version guard of the versioned preserving write, each case followed by an older and a newer write.
TEST_F(OpenSearchPreserve, VersionGuardLowerIsNoop)
{
    auto client = makeClient("os-guard-lower", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    runGuard(*client->writer("inventory"),
             m_index,
             "guard-lower",
             {{5, agentDoc(5, "v5"), true},
              {3, agentDoc(3, "v3"), false},
              {1, agentDoc(1, "older"), false},
              {9, agentDoc(9, "newer"), true}});
}

TEST_F(OpenSearchPreserve, VersionGuardEqualIsWritten)
{
    auto client = makeClient("os-guard-equal", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    runGuard(*client->writer("inventory"),
             m_index,
             "guard-equal",
             {{5, agentDoc(5, "v5"), true},
              {5, agentDoc(5, "v5-again"), true},
              {4, agentDoc(4, "older"), false},
              {6, agentDoc(6, "newer"), true}});
}

TEST_F(OpenSearchPreserve, VersionGuardHigherIsWritten)
{
    auto client = makeClient("os-guard-higher", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    runGuard(*client->writer("inventory"),
             m_index,
             "guard-higher",
             {{5, agentDoc(5, "v5"), true},
              {8, agentDoc(8, "v8"), true},
              {6, agentDoc(6, "older"), false},
              {9, agentDoc(9, "newer"), true}});
}

// A body without `state` clears the stored guard: the following older write is applied.
TEST_F(OpenSearchPreserve, VersionGuardAbsentStateClearsGuard)
{
    auto client = makeClient("os-guard-nostate", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto stateless = agentDoc(6, "no-state");
    stateless.erase("state");
    runGuard(*client->writer("inventory"),
             m_index,
             "guard-nostate",
             {{5, agentDoc(5, "v5"), true},
              {6, stateless, true},
              {1, agentDoc(1, "older"), true},
              {2, agentDoc(2, "newer"), true}});
}

// The body's version below the op's: the body is stored and governs, so a following write whose op version is below
// the previous op's but above the body's is applied; then a newer one.
TEST_F(OpenSearchPreserve, VersionGuardBodyBelowOp)
{
    auto client = makeClient("os-guard-below", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    runGuard(*client->writer("inventory"),
             m_index,
             "guard-below",
             {{5, agentDoc(5, "v5"), true},
              {6, agentDoc(2, "body-2"), true},
              {3, agentDoc(3, "older-than-op"), true},
              {1, agentDoc(1, "older-than-body"), false},
              {7, agentDoc(7, "newer"), true}});
}

// The body's version above the op's: the body is stored and governs, so a following write whose op version is above
// the previous op's but below the body's is a noop; a newer one is applied.
TEST_F(OpenSearchPreserve, VersionGuardBodyAboveOp)
{
    auto client = makeClient("os-guard-above", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    runGuard(*client->writer("inventory"),
             m_index,
             "guard-above",
             {{5, agentDoc(5, "v5"), true},
              {6, agentDoc(9, "body-9"), true},
              {7, agentDoc(7, "older-than-body"), false},
              {10, agentDoc(10, "newer"), true}});
}

namespace
{
    /// A one-document-per-bulk bucket with ConflictPolicy::Retry{3} and no maxAttempts.
    BucketSpec retryBucket(const std::string& name)
    {
        auto bucket = quickBucket(name);
        bucket.bulk.maxDocs = 1;
        bucket.bulk.maxAge = Duration {2};
        bucket.onConflict.kind = ConflictPolicy::Kind::Retry;
        bucket.onConflict.retryOnConflict = 3;
        bucket.retry.maxAttempts = std::nullopt;
        bucket.retry.maxDuration = Duration {120000};
        bucket.retry.base = Duration {5};
        bucket.retry.cap = Duration {100};
        return bucket;
    }

    /// The user's editor: a partial `_update` of `wazuh.case` with the server's own retry_on_conflict; the status of
    /// its answer (200 = acknowledged).
    int editCase(const std::string& index, const std::string& id, const nlohmann::json& kept)
    {
        const nlohmann::json body = {{"doc", {{"wazuh", {{"case", kept}}}}}};
        return raw("POST", "/" + index + "/_update/" + id + "?retry_on_conflict=5", body.dump()).status;
    }

    /// A thread that is stopped and joined when it goes out of scope: `stop` is set, then the thread joined, so a
    /// fatal assertion (which returns from the test body) never leaves a joinable thread behind. The body must end
    /// once `stop` is set.
    class StoppingThread final
    {
    public:
        template<typename Body>
        StoppingThread(std::atomic<bool>& stop, Body&& body)
            : m_stop(stop)
            , m_thread(std::forward<Body>(body))
        {
        }
        StoppingThread(const StoppingThread&) = delete;
        StoppingThread& operator=(const StoppingThread&) = delete;
        ~StoppingThread()
        {
            join();
        }

        void join()
        {
            m_stop.store(true);
            if (m_thread.joinable())
            {
                m_thread.join();
            }
        }

    private:
        std::atomic<bool>& m_stop;
        std::thread m_thread;
    };

    /// The steady-clock span of one request.
    struct Span final
    {
        std::chrono::steady_clock::time_point start;
        std::chrono::steady_clock::time_point end;
    };

    /// One editor request: its span and the status of its answer.
    struct Edit final
    {
        Span span;
        int status;
    };

    /// Whether the editor was in flight over the whole agent window: at least two edits acknowledged inside it (the
    /// editor sends back to back, so the second one was in flight from the first's answer on), or one edit spanning it.
    bool editorCovered(const Span& agent, const std::vector<Edit>& edits)
    {
        int inside = 0;
        for (const auto& edit : edits)
        {
            if (edit.status != 200)
            {
                continue;
            }
            if (edit.span.start <= agent.start && agent.end <= edit.span.end)
            {
                return true;
            }
            inside += agent.start <= edit.span.end && edit.span.end <= agent.end ? 1 : 0;
        }
        return inside >= 2;
    }
} // namespace

// Hard gate. In each round one agent write (versioned preserving, Retry{3}) of an `_id` and the user's editor wait on
// one barrier and are released together; the agent submits once the first edit has started. The editor sends `_update`s
// of `wazuh.case` (each a new value) back to back, at least one, until the agent's ticket has completed, so editor
// traffic is in flight during the agent's whole client-side window (submit to ticket completion), and with it during
// every bulk POST of that window. A round overlaps when at least two edits are acknowledged inside that window, or one
// edit spans it. The library does not expose when its bulk POST is dispatched, and a real node offers no hook to order
// the two updates on the server, so a server-side interleaving cannot be forced: at least one overlapping round of the
// forty is required and the count is reported, as is any client-visible 409 (which stays optional). Every agent write
// is applied (Ok, updated), an edit is acknowledged or a 409, `_version` counts the agent writes plus the acknowledged
// edits, and the final source is the agent's last document plus the editor's last acknowledged `wazuh.case`.
TEST_F(OpenSearchPreserve, ConflictAbsorbed)
{
    constexpr int ROUNDS = 40;
    auto client = makeClient("os-case-absorbed", {retryBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const std::string id = "absorbed";
    auto created = submitAndWait(*writer, caseWrite(m_index, id, agentDoc(1, "seed"), 1));
    ASSERT_EQ(created.status, Status::Ok) << created.reason;
    ASSERT_EQ(created.outcome, ItemOutcome::Created);

    nlohmann::json lastCase;
    nlohmann::json lastAgent;
    int overlapping = 0;
    std::int64_t acknowledged = 0;
    std::int64_t editorRequests = 0;
    for (int round = 0; round < ROUNDS; ++round)
    {
        SCOPED_TRACE(round);
        const auto doc = agentDoc(static_cast<std::uint64_t>(round + 2), "round-" + std::to_string(round));
        std::atomic<int> ready {0};
        std::atomic<bool> go {false};
        std::atomic<bool> stop {false};
        std::atomic<bool> agentDone {false};
        std::atomic<bool> editing {false};
        std::atomic<bool> editorDone {false};
        // Both wait for the release; a stop without it (the test body left early) ends them without a request.
        const auto released = [&]
        {
            ++ready;
            while (!go.load() && !stop.load())
            {
                std::this_thread::yield();
            }
            return go.load();
        };
        std::vector<Edit> edits;
        std::vector<nlohmann::json> sent;
        std::optional<Submit> submit;
        std::optional<Outcome<OpResult>> result;
        Span agentSpan;
        {
            StoppingThread editor(
                stop,
                [&]
                {
                    if (!released())
                    {
                        editorDone.store(true);
                        return;
                    }
                    do
                    {
                        const nlohmann::json kept = {
                            {"status", "round-" + std::to_string(round) + "-" + std::to_string(edits.size())},
                            {"by", "editor"}};
                        Edit edit {};
                        edit.span.start = std::chrono::steady_clock::now();
                        editing.store(true);
                        edit.status = editCase(m_index, id, kept);
                        edit.span.end = std::chrono::steady_clock::now();
                        edits.push_back(edit);
                        sent.push_back(kept);
                    } while (!agentDone.load() && !stop.load());
                    editorDone.store(true);
                });
            StoppingThread agent(stop,
                                 [&]
                                 {
                                     if (released())
                                     {
                                         // The editor's first request has started before the agent submit.
                                         while (!editing.load() && !stop.load())
                                         {
                                             std::this_thread::yield();
                                         }
                                         agentSpan.start = std::chrono::steady_clock::now();
                                         submit = writer->submit(
                                             caseWrite(m_index, id, doc, static_cast<std::uint64_t>(round + 2)));
                                         if (submit->accepted)
                                         {
                                             result = submit->ticket.wait(after(indexer_client::testing::scaled(60s)));
                                         }
                                         agentSpan.end = std::chrono::steady_clock::now();
                                     }
                                     agentDone.store(true);
                                 });
            while (ready.load() < 2)
            {
                std::this_thread::yield();
            }
            go.store(true); // The barrier: the first edit starts now, the agent submit right after it.
            // Leaving the scope sets `stop`: wait for both to end on their own first.
            while (!agentDone.load() || !editorDone.load())
            {
                std::this_thread::yield();
            }
        } // Both joined.
        ASSERT_TRUE(submit.has_value());
        ASSERT_TRUE(submit->accepted) << submit->reason;
        ASSERT_TRUE(result.has_value());
        ASSERT_TRUE(result->ok()) << toString(result->cause);
        EXPECT_EQ(result->value.status, Status::Ok) << toString(result->value.cause) << " " << result->value.reason;
        EXPECT_EQ(result->value.outcome, ItemOutcome::Updated) << "every agent write applied";
        ASSERT_FALSE(edits.empty()) << "at least one edit per round";
        for (std::size_t i = 0; i < edits.size(); ++i)
        {
            ASSERT_TRUE(edits[i].status == 200 || edits[i].status == 409) << "edit " << i << ": " << edits[i].status;
            if (edits[i].status == 200)
            {
                ++acknowledged;
                lastCase = sent[i];
            }
        }
        editorRequests += static_cast<std::int64_t>(edits.size());
        overlapping += editorCovered(agentSpan, edits) ? 1 : 0;
        lastAgent = doc;
    }
    ASSERT_GT(acknowledged, 0) << "no edit acknowledged";
    std::int64_t version = 0;
    const auto source = getSource(m_index, id, &version);
    ASSERT_TRUE(source.has_value());
    EXPECT_EQ(*source, withCase(lastAgent, lastCase)) << "the agent's data and the editor's last wazuh.case";
    EXPECT_EQ(version, 1 + ROUNDS + acknowledged)
        << "no write lost: the seed, every agent write, every acknowledged edit";
    const auto conflicts = bucketOf(client->metrics()).retries[static_cast<std::size_t>(RetryCause::VersionConflict)];
    std::cout << MEASURE << "conflict_absorbed.rounds=" << ROUNDS << " overlapping_rounds=" << overlapping
              << " editor_requests=" << editorRequests << " editor_acknowledged=" << acknowledged
              << " client_visible_409=" << conflicts << "\n";
    RecordProperty("overlapping_rounds", std::to_string(overlapping));
    RecordProperty("editor_requests", std::to_string(editorRequests));
    RecordProperty("editor_acknowledged", std::to_string(acknowledged));
    RecordProperty("client_visible_409", std::to_string(conflicts));
    EXPECT_GE(overlapping, 1) << "no round had editor traffic in flight over the agent's whole window";
}

// Observational. The live race: an editor loops `_update` of `wazuh.case` while the agent writes a burst of versioned
// preserving writes (Retry{3}) of the same `_id`, and a second agent with the Success policy does the same versions.
// Whether a 409 reached either client is reported, never required. Asserted: every Retry write is Ok with outcome
// updated, or noop when the other agent had already stored a newer version (the version guard; a conflict is never
// left to the caller); a Success write is Ok (a 409 kept as such); the stored `state.document_version` is the highest
// written; and `wazuh.case` is the editor's last acknowledged value.
TEST_F(OpenSearchPreserve, ConflictWitness)
{
    constexpr int WRITES = 300;
    auto retrying = makeClient("os-case-witness-retry", {retryBucket("inventory")});
    auto successSpec = retryBucket("inventory");
    successSpec.onConflict = ConflictPolicy {};
    auto succeeding = makeClient("os-case-witness-success", {successSpec});
    ASSERT_NE(retrying, nullptr);
    ASSERT_NE(succeeding, nullptr);
    const std::string id = "witness";
    ASSERT_EQ(submitAndWait(*retrying->writer("inventory"), caseWrite(m_index, id, agentDoc(1, "seed"), 1)).status,
              Status::Ok);

    std::atomic<bool> done {false};
    nlohmann::json lastCase;
    int edits = 0;
    StoppingThread editor(done,
                          [&]
                          {
                              while (!done.load())
                              {
                                  const nlohmann::json kept = {{"status", "edit-" + std::to_string(edits)}};
                                  if (editCase(m_index, id, kept) == 200)
                                  {
                                      lastCase = kept;
                                      ++edits;
                                  }
                              }
                          });
    std::vector<Ticket> retryTickets;
    std::vector<Ticket> successTickets;
    for (int i = 0; i < WRITES; ++i)
    {
        const auto version = static_cast<std::uint64_t>(i + 2);
        auto r = retrying->writer("inventory")->submit(caseWrite(m_index, id, agentDoc(version, "r"), version));
        auto s = succeeding->writer("inventory")->submit(caseWrite(m_index, id, agentDoc(version, "s"), version));
        ASSERT_TRUE(r.accepted && s.accepted) << r.reason << s.reason;
        retryTickets.push_back(r.ticket);
        successTickets.push_back(s.ticket);
    }
    int successConflicts = 0;
    int retryNoops = 0;
    for (const auto& ticket : retryTickets)
    {
        const auto result = ticket.wait(after(indexer_client::testing::scaled(120s)));
        ASSERT_TRUE(result.ok()) << toString(result.cause);
        EXPECT_EQ(result.value.status, Status::Ok) << toString(result.value.cause) << " " << result.value.reason;
        EXPECT_TRUE(result.value.outcome == ItemOutcome::Updated || result.value.outcome == ItemOutcome::Noop)
            << "outcome " << static_cast<int>(result.value.outcome);
        EXPECT_NE(result.value.httpStatus, 409) << "a Retry write never ends in a conflict";
        retryNoops += result.value.outcome == ItemOutcome::Noop ? 1 : 0;
    }
    for (const auto& ticket : successTickets)
    {
        const auto result = ticket.wait(after(indexer_client::testing::scaled(120s)));
        ASSERT_TRUE(result.ok()) << toString(result.cause);
        EXPECT_EQ(result.value.status, Status::Ok) << toString(result.value.cause) << " " << result.value.reason;
        successConflicts += result.value.httpStatus == 409 ? 1 : 0;
    }
    editor.join();
    const auto source = getSource(m_index, id, nullptr);
    ASSERT_TRUE(source.has_value());
    EXPECT_EQ(source->at("state").at("document_version"), WRITES + 1) << "the highest version written is stored";
    if (edits > 0)
    {
        EXPECT_EQ(source->at("wazuh").at("case"), lastCase) << "the editor's last acknowledged wazuh.case";
    }
    const auto retryConflicts =
        bucketOf(retrying->metrics()).retries[static_cast<std::size_t>(RetryCause::VersionConflict)];
    std::cout << MEASURE << "conflict_witness.writes=" << WRITES << " edits=" << edits << " retry_noops=" << retryNoops
              << " retry_client_visible_409=" << retryConflicts << " success_client_visible_409=" << successConflicts
              << "\n";
    RecordProperty("retry_client_visible_409", std::to_string(retryConflicts));
    RecordProperty("success_client_visible_409", std::to_string(successConflicts));
}

// ---- Values applied only when the write creates the document (WriteMode::createValues).

namespace
{
    /// caseWrite with `values` (dumped compact) as its create values, one per preserved path.
    Op caseCreate(const std::string& index,
                  const std::string& id,
                  const nlohmann::json& doc,
                  const std::vector<nlohmann::json>& values,
                  std::uint64_t version = 0)
    {
        Op op = caseWrite(index, id, doc, version);
        for (const auto& value : values)
        {
            op.mode.createValues.push_back(value.dump());
        }
        return op;
    }
} // namespace

// A write with a create value to an `_id` that does not exist, for both kinds, with an incoming document without
// `wazuh.case` and with one ⇒ Created, `_source` the document sent with the value at `wazuh.case` (over the incoming
// one).
TEST_F(OpenSearchPreserve, CreateValueOnMissingDocument)
{
    auto client = makeClient("os-create-missing", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const nlohmann::json value = {{"status", "open"}, {"notes", {{"by", "rule"}}}, {"tags", {"a", "b"}}};
    for (const std::uint64_t version : {std::uint64_t {0}, std::uint64_t {5}})
    {
        for (const bool incomingCase : {false, true})
        {
            const std::string id = std::string(version == 0 ? "create-missing-plain" : "create-missing-versioned") +
                                   (incomingCase ? "-with-case" : "");
            SCOPED_TRACE(id);
            auto doc = agentDoc(version == 0 ? 1 : version, "created");
            if (incomingCase)
            {
                doc = withCase(doc, {{"status", "from-agent"}});
            }
            const auto result = submitAndWait(*writer, caseCreate(m_index, id, doc, {value}, version));
            ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
            EXPECT_EQ(result.outcome, ItemOutcome::Created);
            std::int64_t stored = 0;
            const auto source = getSource(m_index, id, &stored);
            ASSERT_TRUE(source.has_value());
            std::cout << "IC-BODY create_missing." << id << "._source=" << source->dump() << "\n";
            EXPECT_EQ(*source, withCase(doc, value)) << "the document sent with the value at wazuh.case";
            EXPECT_EQ(stored, 1);
        }
    }
}

// For both kinds a write with a create value to an existing document never applies it: stored without `wazuh.case`
// ⇒ still without it; stored with one ⇒ the stored one kept; created with the value, the annotation then removed by
// the user and the same write replayed ⇒ not put back.
// A versioned write asked to skip unchanged documents that also carries a create value: a missing document is created
// with the value; once it exists the same write is a noop; and a value kept for an existing document that differs
// from what the document has neither lands on it nor stops the write.
TEST_F(OpenSearchPreserve, CreateValueWithSkipUnchanged)
{
    auto client = makeClient("os-create-skip", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const nlohmann::json value = {{"status", "kept"}};
    auto make = [&](const std::string& id, const nlohmann::json& doc)
    {
        auto op = caseCreate(m_index, id, doc, {value}, 5);
        op.mode.skipUnchanged = true;
        return op;
    };

    const auto doc = agentDoc(5, "same");
    auto created = submitAndWait(*writer, make("fresh", doc));
    ASSERT_EQ(created.status, Status::Ok) << created.reason;
    EXPECT_EQ(created.outcome, ItemOutcome::Created);
    std::int64_t before = 0;
    const auto source = getSource(m_index, "fresh", &before);
    ASSERT_TRUE(source.has_value());
    EXPECT_EQ(source->at("wazuh").at("case"), value);

    EXPECT_EQ(submitAndWait(*writer, make("fresh", doc)).outcome, ItemOutcome::Noop);
    std::int64_t after = 0;
    EXPECT_EQ(getSource(m_index, "fresh", &after), source);
    EXPECT_EQ(after, before);

    // An existing document without annotation, and one whose annotation is another: the value is for creates only.
    ASSERT_NO_FATAL_FAILURE(store(m_index, "bare", agentDoc(5, "old")));
    EXPECT_EQ(submitAndWait(*writer, make("bare", doc)).outcome, ItemOutcome::Updated);
    EXPECT_EQ(getSource(m_index, "bare", nullptr), std::optional<nlohmann::json>(doc));
    const nlohmann::json other = {{"status", "theirs"}};
    ASSERT_NO_FATAL_FAILURE(store(m_index, "noted", withCase(agentDoc(5, "old"), other)));
    EXPECT_EQ(submitAndWait(*writer, make("noted", doc)).outcome, ItemOutcome::Updated);
    EXPECT_EQ(getSource(m_index, "noted", nullptr), std::optional<nlohmann::json>(withCase(doc, other)));
    EXPECT_EQ(submitAndWait(*writer, make("noted", doc)).outcome, ItemOutcome::Noop);
}

// The create source reads the stored version as the base source does: a stored `state` that is not an object, or a
// stored version that is not a number, is no version, and the write replaces the document; the create value went in
// when the document was created and stays as the stored annotation.
TEST_F(OpenSearchPreserve, CreateValueOverAStoredStateOfAnotherShape)
{
    auto client = makeClient("os-create-state-shape", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const nlohmann::json value = {{"status", "kept"}};
    auto make = [&](const nlohmann::json& document, bool skip)
    {
        auto op = caseCreate(m_index, "doc-1", document, {value}, 5);
        op.mode.skipUnchanged = skip;
        return op;
    };
    const std::vector<nlohmann::json> odds {{{"state", nlohmann::json::array()}, {"data", "a"}},
                                            {{"state", {{"document_version", "5"}}}, {"data", "a"}}};

    for (const auto& odd : odds)
    {
        for (const bool skip : {false, true})
        {
            SCOPED_TRACE(odd.dump() + (skip ? " asked to skip" : " plain"));
            raw("DELETE", "/" + m_index + "/_doc/doc-1?refresh=true");
            auto created = submitAndWait(*writer, make(odd, skip));
            ASSERT_EQ(created.status, Status::Ok) << created.reason;
            EXPECT_EQ(created.outcome, ItemOutcome::Created);
            auto replay = submitAndWait(*writer, make(odd, skip));
            EXPECT_EQ(replay.status, Status::Ok) << replay.reason;
            EXPECT_EQ(replay.outcome, skip ? ItemOutcome::Noop : ItemOutcome::Updated);
            const nlohmann::json repaired = {{"state", {{"document_version", 5}}}, {"data", "b"}};
            auto fixed = submitAndWait(*writer, make(repaired, skip));
            EXPECT_EQ(fixed.status, Status::Ok) << fixed.reason;
            EXPECT_EQ(fixed.outcome, ItemOutcome::Updated);
            EXPECT_EQ(getSource(m_index, "doc-1", nullptr), std::optional<nlohmann::json>(withCase(repaired, value)));
        }
    }
}

TEST_F(OpenSearchPreserve, CreateValueIgnoredOnExistingDocument)
{
    auto client = makeClient("os-create-existing", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const nlohmann::json value = {{"status", "from-create"}};
    const nlohmann::json kept = {{"status", "in-progress"}, {"owner", "analyst"}};
    for (const std::uint64_t version : {std::uint64_t {0}, std::uint64_t {4}})
    {
        const std::string kind = version == 0 ? "plain" : "versioned";
        const auto incoming = agentDoc(version == 0 ? 2 : version, "new");
        {
            const std::string id = "existing-no-case-" + kind;
            SCOPED_TRACE(id);
            ASSERT_NO_FATAL_FAILURE(store(m_index, id, agentDoc(1, "old")));
            const auto result = submitAndWait(*writer, caseCreate(m_index, id, incoming, {value}, version));
            ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
            EXPECT_EQ(result.outcome, ItemOutcome::Updated);
            const auto source = getSource(m_index, id, nullptr);
            ASSERT_TRUE(source.has_value());
            EXPECT_EQ(*source, incoming) << "the value is absent";
        }
        {
            const std::string id = "existing-case-" + kind;
            SCOPED_TRACE(id);
            ASSERT_NO_FATAL_FAILURE(store(m_index, id, withCase(agentDoc(1, "old"), kept)));
            const auto result = submitAndWait(*writer, caseCreate(m_index, id, incoming, {value}, version));
            ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
            EXPECT_EQ(result.outcome, ItemOutcome::Updated);
            const auto source = getSource(m_index, id, nullptr);
            ASSERT_TRUE(source.has_value());
            EXPECT_EQ(*source, withCase(incoming, kept)) << "the stored wazuh.case is kept";
        }
        {
            const std::string id = "replay-" + kind;
            SCOPED_TRACE(id);
            const auto created = submitAndWait(*writer, caseCreate(m_index, id, incoming, {value}, version));
            ASSERT_EQ(created.status, Status::Ok) << toString(created.cause) << ": " << created.reason;
            ASSERT_EQ(created.outcome, ItemOutcome::Created);
            auto source = getSource(m_index, id, nullptr);
            ASSERT_TRUE(source.has_value());
            ASSERT_EQ(*source, withCase(incoming, value));
            // The user removes the annotation.
            const auto removed =
                raw("POST",
                    "/" + m_index + "/_update/" + id + "?refresh=true",
                    R"json({"script":{"source":"ctx._source.wazuh.remove('case')","lang":"painless"}})json");
            ASSERT_EQ(removed.status, 200) << removed.body;
            const auto afterRemoval = getSource(m_index, id, nullptr);
            ASSERT_TRUE(afterRemoval.has_value());
            ASSERT_EQ(*afterRemoval, incoming);
            const auto replayed = submitAndWait(*writer, caseCreate(m_index, id, incoming, {value}, version));
            ASSERT_EQ(replayed.status, Status::Ok) << toString(replayed.cause) << ": " << replayed.reason;
            EXPECT_EQ(replayed.outcome, ItemOutcome::Updated);
            source = getSource(m_index, id, nullptr);
            ASSERT_TRUE(source.has_value());
            EXPECT_EQ(*source, incoming) << "the value is not put back";
        }
    }
}

// Two preserved paths under one parent (`wazuh.case`, `wazuh.note`) with distinct values, both kinds: on a missing
// document value j lands at path j and both are present, beside the incoming `wazuh.agent`; on an existing document
// without them neither is applied.
TEST_F(OpenSearchPreserve, CreateValueTwoPathsSharedParent)
{
    auto client = makeClient("os-create-two", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const nlohmann::json first = {{"status", "open"}};
    const nlohmann::json second = "a note";
    const auto twoPaths = [&](const std::string& id, const nlohmann::json& doc, std::uint64_t version)
    {
        auto op = caseCreate(m_index, id, doc, {first, second}, version);
        op.mode.preservedPaths = {"wazuh.case", "wazuh.note"};
        return op;
    };
    for (const std::uint64_t version : {std::uint64_t {0}, std::uint64_t {3}})
    {
        const std::string kind = version == 0 ? "plain" : "versioned";
        const auto doc = agentDoc(version == 0 ? 1 : version, "two");
        {
            const std::string id = "two-missing-" + kind;
            SCOPED_TRACE(id);
            const auto result = submitAndWait(*writer, twoPaths(id, doc, version));
            ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
            EXPECT_EQ(result.outcome, ItemOutcome::Created);
            const auto source = getSource(m_index, id, nullptr);
            ASSERT_TRUE(source.has_value());
            auto expected = doc;
            expected["wazuh"]["case"] = first;
            expected["wazuh"]["note"] = second;
            EXPECT_EQ(*source, expected) << source->dump();
        }
        {
            const std::string id = "two-existing-" + kind;
            SCOPED_TRACE(id);
            ASSERT_NO_FATAL_FAILURE(store(m_index, id, agentDoc(1, "old")));
            const auto result = submitAndWait(*writer, twoPaths(id, doc, version));
            ASSERT_EQ(result.status, Status::Ok) << toString(result.cause) << ": " << result.reason;
            EXPECT_EQ(result.outcome, ItemOutcome::Updated);
            const auto source = getSource(m_index, id, nullptr);
            ASSERT_TRUE(source.has_value());
            EXPECT_EQ(*source, doc) << "none applied on the existing document";
        }
    }
}

// A versioned write with a create value and an older `doc_version` on an existing document ⇒ noop, `_source` and
// `_version` unchanged.
TEST_F(OpenSearchPreserve, CreateValueVersionGuard)
{
    auto client = makeClient("os-create-guard", {quickBucket("inventory")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("inventory");
    const std::string id = "create-guard";
    const auto created = submitAndWait(*writer, caseWrite(m_index, id, agentDoc(5, "v5"), 5));
    ASSERT_EQ(created.status, Status::Ok) << created.reason;
    ASSERT_EQ(created.outcome, ItemOutcome::Created);
    std::int64_t before = 0;
    const auto previous = getSource(m_index, id, &before);
    ASSERT_TRUE(previous.has_value());

    const auto older =
        submitAndWait(*writer, caseCreate(m_index, id, agentDoc(3, "v3"), {nlohmann::json {{"status", "x"}}}, 3));
    ASSERT_EQ(older.status, Status::Ok) << toString(older.cause) << ": " << older.reason;
    EXPECT_EQ(older.outcome, ItemOutcome::Noop);
    std::int64_t after = 0;
    const auto source = getSource(m_index, id, &after);
    ASSERT_TRUE(source.has_value());
    EXPECT_EQ(*source, *previous) << "a noop leaves _source intact";
    EXPECT_EQ(after, before);
}

// N rounds, each on a fresh `_id`, for both kinds: two clients (Retry{3}) released on one barrier write the same
// `_id` with distinct bodies and distinct create values (equal versions when versioned). Per round exactly one write
// reports Created and the other Updated; the stored `wazuh.case` is the value of the write that reported Created and
// the rest of the document is the other one's. Client-visible 409s are reported, never required: a retry inside the
// node cannot be observed from a client.
TEST_F(OpenSearchPreserve, CreateValueTwoWritersOneCreates)
{
    constexpr int ROUNDS = 20;
    auto first = makeClient("os-create-race-1", {retryBucket("inventory")});
    auto second = makeClient("os-create-race-2", {retryBucket("inventory")});
    ASSERT_NE(first, nullptr);
    ASSERT_NE(second, nullptr);
    std::array<std::shared_ptr<Client>, 2> clients {first, second};
    for (const std::uint64_t version : {std::uint64_t {0}, std::uint64_t {7}})
    {
        const std::string kind = version == 0 ? "plain" : "versioned";
        for (int round = 0; round < ROUNDS; ++round)
        {
            const std::string id = "race-" + kind + "-" + std::to_string(round);
            SCOPED_TRACE(id);
            std::array<nlohmann::json, 2> docs;
            std::array<nlohmann::json, 2> values;
            std::array<std::optional<Outcome<OpResult>>, 2> results;
            std::atomic<int> ready {0};
            std::atomic<bool> go {false};
            std::vector<std::thread> threads;
            for (std::size_t w = 0; w < 2; ++w)
            {
                docs[w] = agentDoc(version == 0 ? 1 : version, "writer-" + std::to_string(w));
                values[w] = {{"status", "writer-" + std::to_string(w)}};
                threads.emplace_back(
                    [&, w]
                    {
                        auto op = caseCreate(m_index, id, docs[w], {values[w]}, version);
                        auto writer = clients[w]->writer("inventory");
                        ++ready;
                        while (!go.load())
                        {
                            std::this_thread::yield();
                        }
                        auto submit = writer->submit(std::move(op));
                        if (submit.accepted)
                        {
                            results[w] = submit.ticket.wait(after(indexer_client::testing::scaled(60s)));
                        }
                    });
            }
            while (ready.load() < 2)
            {
                std::this_thread::yield();
            }
            go.store(true);
            for (auto& thread : threads)
            {
                thread.join();
            }
            int createdBy = -1;
            int updated = 0;
            for (std::size_t w = 0; w < 2; ++w)
            {
                ASSERT_TRUE(results[w].has_value()) << "writer " << w << " not accepted";
                ASSERT_TRUE(results[w]->ok()) << toString(results[w]->cause);
                ASSERT_EQ(results[w]->value.status, Status::Ok)
                    << toString(results[w]->value.cause) << " " << results[w]->value.reason;
                if (results[w]->value.outcome == ItemOutcome::Created)
                {
                    EXPECT_EQ(createdBy, -1) << "two writes reported Created";
                    createdBy = static_cast<int>(w);
                }
                else if (results[w]->value.outcome == ItemOutcome::Updated)
                {
                    ++updated;
                }
            }
            ASSERT_NE(createdBy, -1) << "no write reported Created";
            EXPECT_EQ(updated, 1);
            const auto source = getSource(m_index, id, nullptr);
            ASSERT_TRUE(source.has_value());
            const auto other = static_cast<std::size_t>(1 - createdBy);
            EXPECT_EQ(source->at("wazuh").at("case"), values[static_cast<std::size_t>(createdBy)])
                << "the value of the write that reported Created";
            EXPECT_EQ(*source, withCase(docs[other], values[static_cast<std::size_t>(createdBy)]))
                << "the updating write's document with the created value kept";
        }
    }
    const auto conflicts = bucketOf(first->metrics()).retries[static_cast<std::size_t>(RetryCause::VersionConflict)] +
                           bucketOf(second->metrics()).retries[static_cast<std::size_t>(RetryCause::VersionConflict)];
    std::cout << MEASURE << "create_value_race.rounds=" << 2 * ROUNDS << " client_visible_409=" << conflicts << "\n";
    RecordProperty("client_visible_409", std::to_string(conflicts));
}

TEST_F(OpenSearchBulk, ErrorsFalseOutcomes)
{
    auto client = makeClient("os-bulk", {quickBucket("events")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("events");

    ASSERT_EQ(submitAndWait(*writer, plainIndex(m_index, "upd", {{"v", 1}})).outcome, ItemOutcome::Created);
    ASSERT_EQ(submitAndWait(*writer, versioned(m_index, "noop", 5, {{"state", {{"document_version", 5}}}})).outcome,
              ItemOutcome::Created);
    const auto bulksBefore = bucketOf(client->metrics()).bulkRequests;

    // One bulk with no item error (errors:false): created, updated and noop.
    auto group = writer->group();
    ASSERT_EQ(group.add(plainIndex(m_index, "new", {{"v", 1}})), Cause::None) << group.lastAddReason();
    ASSERT_EQ(group.add(plainIndex(m_index, "upd", {{"v", 2}})), Cause::None) << group.lastAddReason();
    ASSERT_EQ(group.add(versioned(m_index, "noop", 3, {{"state", {{"document_version", 3}}}})), Cause::None)
        << group.lastAddReason();
    const auto results = group.commit().wait(after(indexer_client::testing::scaled(60s)));
    ASSERT_TRUE(results.ok()) << toString(results.cause);
    ASSERT_EQ(results.value.size(), 3U);
    const ItemOutcome expected[] = {ItemOutcome::Created, ItemOutcome::Updated, ItemOutcome::Noop};
    for (std::size_t i = 0; i < 3; ++i)
    {
        EXPECT_EQ(results.value[i].status, Status::Ok) << i << ": " << results.value[i].reason;
        EXPECT_EQ(results.value[i].cause, Cause::None) << i;
        EXPECT_EQ(results.value[i].outcome, expected[i]) << i;
    }
    EXPECT_EQ(bucketOf(client->metrics()).bulkRequests - bulksBefore, 1U) << "the three items travel in one bulk";
}

TEST_F(OpenSearchBulk, DeleteOutcomes)
{
    auto client = makeClient("os-delete", {quickBucket("events")});
    ASSERT_NE(client, nullptr);
    auto writer = client->writer("events");
    ASSERT_EQ(submitAndWait(*writer, plainIndex(m_index, "present", {{"v", 1}})).outcome, ItemOutcome::Created);

    auto group = writer->group();
    ASSERT_EQ(group.add(deleteOp(m_index, "present")), Cause::None) << group.lastAddReason();
    ASSERT_EQ(group.add(deleteOp(m_index, "absent")), Cause::None) << group.lastAddReason();
    const auto results = group.commit().wait(after(indexer_client::testing::scaled(60s)));
    ASSERT_TRUE(results.ok()) << toString(results.cause);
    ASSERT_EQ(results.value.size(), 2U);
    EXPECT_EQ(results.value[0].status, Status::Ok) << results.value[0].reason;
    EXPECT_EQ(results.value[0].outcome, ItemOutcome::Deleted);
    EXPECT_EQ(results.value[1].status, Status::Ok) << results.value[1].reason;
    EXPECT_EQ(results.value[1].outcome, ItemOutcome::NotFound);
    EXPECT_EQ(results.value[1].httpStatus, 404);
    EXPECT_FALSE(getSource(m_index, "present", nullptr).has_value());
}
