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

// The per-operation conflict policy and ReplacePreserving end to end: the
// effective policy (the op's onConflict, else the bucket's) on the wire and in the verdict of a 409 item, and the
// frozen ReplacePreserving vectors as the fake receives them. Every case runs the production sink over the real
// transport against a fake node (bulkFixture.hpp); every wait is bounded; every case ends with the charge and the
// retained ops at 0 (TearDown). The 409 of an IndexDataStream with an `_id` counted `deduplicated` on every
// resolution path, its WARN rate-limited per bucket, and the resend of such an op byte for byte.

#include <cstdint>
#include <cstdio>
#include <future>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <gmock/gmock.h>

#include "bulkFixture.hpp"
#include "logSink.hpp"
#include "testTimeScale.hpp"
#include "write/sender.hpp"

using namespace write_component;
using bulk_component::BulkItem;
using bulk_component::BulkScript;
using component::eventually;
using indexer_client::testing::scaled;
using ::testing::HasSubstr;

// The frozen vectors of writeEncoding_test.cpp (defined there, one copy for both suites).
namespace preserving_vectors
{
    std::string indexVector(bool retry);
    std::string versionedVector(bool retry);
    ic::Op op(bool versioned);
} // namespace preserving_vectors

namespace
{
    std::string id(std::uint64_t key)
    {
        char buffer[16];
        std::snprintf(buffer, sizeof(buffer), "k%07llu", static_cast<unsigned long long>(key));
        return buffer;
    }

    ic::ConflictPolicy retryPolicy(std::uint32_t n)
    {
        ic::ConflictPolicy policy;
        policy.kind = ic::ConflictPolicy::Kind::Retry;
        policy.retryOnConflict = n;
        return policy;
    }

    ic::Op versionedOp(std::string docId, std::string version = "3")
    {
        ic::Op op;
        op.kind = ic::Op::Kind::IndexVersionedScript;
        op.index = "wazuh-states-test";
        op.id = std::move(docId);
        op.body = R"({"agent":{"id":"001"}})";
        op.version = std::move(version);
        return op;
    }

    /// A bucket of `maxDocs`-op batches (no age-based batch) with a fast retry: 5 ms, capped at 20 ms, no jitter,
    /// `maxAttempts` (nullopt: unlimited), no maxDuration, and `onConflict`.
    ic::BucketSpec fastBucket(std::string name,
                              std::size_t maxDocs,
                              std::optional<std::uint32_t> maxAttempts,
                              ic::ConflictPolicy onConflict = {})
    {
        auto spec = bucketSpec(std::move(name), 4u << 20, ic::Overflow::Kind::Reject, 0, maxDocs);
        spec.retry.maxAttempts = maxAttempts;
        spec.retry.maxDuration.reset();
        spec.retry.base = ic::Duration {5};
        spec.retry.cap = ic::Duration {20};
        spec.retry.jitter = 0.0;
        spec.onConflict = onConflict;
        return spec;
    }

    std::size_t receivedWithId(const bulk_component::Node& node, const std::string& docId)
    {
        std::size_t n = 0;
        for (const auto& request : node.bulk->received())
        {
            for (const auto& op : request)
            {
                n += op.id == docId ? 1 : 0;
            }
        }
        return n;
    }

    /// The bodies of the `_bulk` requests the fake recorded (the probe's GETs left out).
    std::vector<std::string> bulkBodies(const bulk_component::Node& node)
    {
        std::vector<std::string> out;
        for (auto& request : node.fake->requests())
        {
            if (request.method == "POST")
            {
                out.push_back(std::move(request.body));
            }
        }
        return out;
    }

    bulk_component::FakeIndexerOptions recording()
    {
        bulk_component::FakeIndexerOptions options;
        options.recordBodies = true;
        return options;
    }

    /// An IndexDataStream op, with `docId` as its `_id` when not empty.
    ic::Op streamOp(std::string docId)
    {
        ic::Op op;
        op.kind = ic::Op::Kind::IndexDataStream;
        op.index = "wazuh-events-test";
        op.id = std::move(docId);
        op.body = R"({"event":{"original":"x"}})";
        return op;
    }

    /// The public counter `deduplicated` of `bucket` (Client::metrics()).
    std::uint64_t publicDeduplicated(const ic::Client& c, const std::string& bucket)
    {
        for (const auto& b : c.metrics().buckets)
        {
            if (b.bucket == bucket)
            {
                return b.deduplicated;
            }
        }
        ADD_FAILURE() << "no bucket " << bucket << " in the client's metrics";
        return 0;
    }

    std::string describe(const std::optional<ic::OpResult>& result)
    {
        if (!result)
        {
            return "no result";
        }
        const char* status = result->status == ic::Status::Ok       ? "Ok"
                             : result->status == ic::Status::Failed ? "Failed"
                                                                    : "Dropped";
        return std::string(status) + "/" + ic::toString(result->cause) + " http " + std::to_string(result->httpStatus) +
               " type '" + result->itemErrorType + "' reason '" + result->reason + "'";
    }
} // namespace

// A bucket with Success and an op with its own Retry{3}: the line carries retry_on_conflict 3, the 409 goes
// back to the lane and the second send's 200 resolves it Ok (two sends, one result). Mutant: the 409 treated with the
// bucket's policy (OpState::conflictRetry ignored).
TEST_F(BulkTest, ConflictRetryThenOk)
{
    const auto a = startNode(BulkScript::items(), "green", recording());
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, 5)});
    auto results = Results::create();
    auto op = versionedOp(id(0));
    op.onConflict = retryPolicy(3);
    ASSERT_TRUE(c->writer("b")->submit(op, results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1));

    const auto result = results->result(0);
    EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
    EXPECT_EQ(result->cause, ic::Cause::None);
    EXPECT_EQ(result->httpStatus, 200) << describe(result);
    EXPECT_EQ(result->outcome, ic::ItemOutcome::Updated) << describe(result);
    EXPECT_EQ(result->itemErrorType, "");
    EXPECT_EQ(a.bulk->answered(), 2u) << "the 409, then the 200";
    EXPECT_EQ(receivedWithId(a, id(0)), 2u);
    const auto bodies = bulkBodies(a);
    ASSERT_EQ(bodies.size(), 2u);
    const std::string line =
        R"({"update":{"_index":"wazuh-states-test","_id":")" + id(0) + R"(","retry_on_conflict":3}})";
    for (const auto& body : bodies)
    {
        EXPECT_EQ(body.substr(0, line.size()), line) << body;
    }
    EXPECT_EQ(results->count(0), 1);
    expectInvariants(stats("b"));
}

// Success keeps the 409: Ok with httpStatus 409 and the item's type after one send, for a Success bucket without
// onConflict and for an op whose own Success overrides a Retry bucket. Mutant: Success requeued like Retry.
TEST_F(BulkTest, ConflictSuccessKeeps409)
{
    const auto a = startNode(BulkScript::items(), "green", recording());
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, 5), fastBucket("r", 1, 5, retryPolicy(4))});
    auto results = Results::create();
    ASSERT_TRUE(c->writer("b")->submit(versionedOp(id(0)), results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1));
    auto overriding = versionedOp(id(1));
    overriding.onConflict = ic::ConflictPolicy {};
    ASSERT_TRUE(c->writer("r")->submit(overriding, results->callback(1)).accepted);
    ASSERT_TRUE(results->waitTotal(2));

    for (std::uint64_t k = 0; k < 2; ++k)
    {
        SCOPED_TRACE(k);
        const auto result = results->result(k);
        EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
        EXPECT_EQ(result->cause, ic::Cause::None);
        EXPECT_EQ(result->httpStatus, 409) << describe(result);
        EXPECT_EQ(result->itemErrorType, "version_conflict_engine_exception");
        EXPECT_EQ(receivedWithId(a, id(k)), 1u) << "one send";
        EXPECT_EQ(results->count(k), 1);
    }
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > 2; }, 200ms)) << "nothing sent again";
    const auto bodies = bulkBodies(a);
    ASSERT_EQ(bodies.size(), 2u);
    EXPECT_EQ(bodies[1].find("retry_on_conflict"), std::string::npos)
        << "the op's Success: the plain line, without retry_on_conflict";
    expectInvariants(stats("b"));
    expectInvariants(stats("r"));
}

// Retry with maxAttempts = 2 against a node that always answers 409 ⇒ Failed(RetryExhausted) after two sends,
// with the 409 and its type as the last error.
TEST_F(BulkTest, ConflictRetryExhausts)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, 2)});
    auto results = Results::create();
    auto op = versionedOp(id(0));
    op.onConflict = retryPolicy(2);
    ASSERT_TRUE(c->writer("b")->submit(op, results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1)) << "requests so far: " << a.bulk->answered();

    const auto result = results->result(0);
    EXPECT_EQ(result->status, ic::Status::Failed) << describe(result);
    EXPECT_EQ(result->cause, ic::Cause::RetryExhausted);
    EXPECT_EQ(result->httpStatus, 409);
    EXPECT_EQ(result->itemErrorType, "version_conflict_engine_exception");
    EXPECT_THAT(result->reason, HasSubstr(ic::toString(ic::Cause::VersionConflict))) << describe(result);
    EXPECT_EQ(a.bulk->answered(), 2u) << "maxAttempts = 2: two sends";
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > 2; }, 200ms)) << "nothing after the exhaustion";
    EXPECT_EQ(results->count(0), 1);
    EXPECT_EQ(wr::senderStats().exhausted, 1u);
    expectInvariants(stats("b"));
}

// ConflictPolicy::maxConflictRequeues against a node that always answers 409, with no RetryPolicy limit: cap 0 ⇒
// Failed(RetryExhausted) carrying the 409 after one send; cap 2 ⇒ after three sends (two 409-caused requeues).
// Mutant: the cap ignored (the op is requeued until the test's wait expires).
TEST_F(BulkTest, ConflictRequeueCapFires)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, std::nullopt)});
    auto results = Results::create();
    const std::uint32_t caps[] = {0, 2};
    std::uint64_t sends = 0;
    for (std::uint64_t k = 0; k < 2; ++k)
    {
        SCOPED_TRACE(k);
        auto op = versionedOp(id(k));
        op.onConflict = retryPolicy(1);
        op.onConflict->maxConflictRequeues = caps[k];
        ASSERT_TRUE(c->writer("b")->submit(op, results->callback(k)).accepted);
        ASSERT_TRUE(results->waitTotal(k + 1)) << "requests so far: " << a.bulk->answered();
        sends += caps[k] + 1;

        const auto result = results->result(k);
        EXPECT_EQ(result->status, ic::Status::Failed) << describe(result);
        EXPECT_EQ(result->cause, ic::Cause::RetryExhausted);
        EXPECT_EQ(result->httpStatus, 409);
        EXPECT_EQ(result->itemErrorType, "version_conflict_engine_exception");
        EXPECT_THAT(result->reason, HasSubstr(ic::toString(ic::Cause::VersionConflict))) << describe(result);
        EXPECT_EQ(receivedWithId(a, id(k)), caps[k] + 1u) << "cap " << caps[k] << ": the first send and its requeues";
        EXPECT_EQ(results->count(k), 1);
    }
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > sends; }, 200ms)) << "nothing after the cap";
    EXPECT_EQ(wr::senderStats().exhausted, 2u);
    expectInvariants(stats("b"));
}

namespace
{
    /// Index / IndexVersionedScript (version 3) + ReplacePreserving{wazuh.case}.
    ic::Op caseOp(std::string docId, bool versioned)
    {
        ic::Op op;
        op.kind = versioned ? ic::Op::Kind::IndexVersionedScript : ic::Op::Kind::Index;
        op.index = "wazuh-states-test";
        op.id = std::move(docId);
        op.body = R"({"agent":{"id":"001"},"state":{"document_version":3}})";
        op.version = versioned ? "3" : "";
        op.mode.kind = ic::WriteMode::Kind::ReplacePreserving;
        op.mode.preservedPaths = {"wazuh.case"};
        return op;
    }

    ic::ConflictPolicy capped(std::uint32_t retryOnConflict, std::optional<std::uint32_t> cap)
    {
        auto policy = retryPolicy(retryOnConflict);
        policy.maxConflictRequeues = cap;
        return policy;
    }
} // namespace

// A preserving `wazuh.case` op of each kind with Retry{3}: the node answers 409 then 200 ⇒ two sends, both carrying
// retry_on_conflict 3 on the update line with the script, result Ok (200, updated). Mutant: the 409 of a preserving op
// treated as Success.
TEST_F(BulkTest, PreservingConflictThenSuccess)
{
    const auto a = startNode(BulkScript::items(), "green", recording());
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    a.bulk->push(BulkScript::items());
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, std::nullopt)});
    auto results = Results::create();
    for (std::uint64_t k = 0; k < 2; ++k)
    {
        const bool versioned = k == 1;
        SCOPED_TRACE(versioned ? "versioned" : "index");
        auto op = caseOp(id(k), versioned);
        op.onConflict = retryPolicy(3);
        ASSERT_TRUE(c->writer("b")->submit(op, results->callback(k)).accepted);
        ASSERT_TRUE(results->waitTotal(k + 1)) << "requests so far: " << a.bulk->answered();

        const auto result = results->result(k);
        EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
        EXPECT_EQ(result->cause, ic::Cause::None);
        EXPECT_EQ(result->httpStatus, 200) << describe(result);
        EXPECT_EQ(result->outcome, ic::ItemOutcome::Updated) << describe(result);
        EXPECT_EQ(receivedWithId(a, id(k)), 2u) << "the 409, then the 200";
        EXPECT_EQ(results->count(k), 1);
    }
    const auto bodies = bulkBodies(a);
    ASSERT_EQ(bodies.size(), 4u);
    for (std::size_t i = 0; i < bodies.size(); ++i)
    {
        SCOPED_TRACE(i);
        const std::string line = R"({"update":{"_index":"wazuh-states-test","_id":")" + id(i / 2) +
                                 R"(","retry_on_conflict":3}})" + "\n" + R"({"script":{"source":")";
        EXPECT_EQ(bodies[i].substr(0, line.size()), line) << bodies[i].substr(0, 160);
        EXPECT_NE(bodies[i].find(R"("paths":[["wazuh","case"]])"), std::string::npos);
        EXPECT_NE(bodies[i].find(R"("upsert":{},"scripted_upsert":true})"), std::string::npos);
    }
    EXPECT_EQ(bodies[0], bodies[1]) << "the resend carries the same bytes";
    EXPECT_EQ(bodies[2], bodies[3]);
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > 4; }, 200ms)) << "nothing sent again";
    expectInvariants(stats("b"));
}

// A preserving `wazuh.case` op of each kind with Retry{2} and maxConflictRequeues 3, the bucket's RetryPolicy without
// maxAttempts nor maxDuration, against a node that always answers 409 ⇒ exactly 4 sends (the first and three
// 409-caused requeues), then Failed(RetryExhausted) carrying the last 409 and its type, never Ok. Mutant: the cap
// ignored (the op loops until the wait expires) or counted one short.
TEST_F(BulkTest, PreservingConflictPersists)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, std::nullopt)});
    auto results = Results::create();
    for (std::uint64_t k = 0; k < 2; ++k)
    {
        const bool versioned = k == 1;
        SCOPED_TRACE(versioned ? "versioned" : "index");
        auto op = caseOp(id(k), versioned);
        op.onConflict = capped(2, 3);
        ASSERT_TRUE(c->writer("b")->submit(op, results->callback(k)).accepted);
        ASSERT_TRUE(results->waitTotal(k + 1)) << "requests so far: " << a.bulk->answered();

        const auto result = results->result(k);
        EXPECT_EQ(result->status, ic::Status::Failed) << describe(result);
        EXPECT_EQ(result->cause, ic::Cause::RetryExhausted) << describe(result);
        EXPECT_EQ(result->httpStatus, 409);
        EXPECT_EQ(result->itemErrorType, "version_conflict_engine_exception");
        EXPECT_THAT(result->reason, HasSubstr(ic::toString(ic::Cause::VersionConflict))) << describe(result);
        EXPECT_EQ(receivedWithId(a, id(k)), 4u);
        EXPECT_EQ(results->count(k), 1);
    }
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > 8; }, 200ms)) << "nothing after the cap";
    EXPECT_EQ(wr::senderStats().exhausted, 2u);
    EXPECT_EQ(stats("b").retries[static_cast<std::size_t>(ic::RetryCause::VersionConflict)], 6u)
        << "three 409-caused requeues per op";
    expectInvariants(stats("b"));
}

// maxConflictRequeues 0, N and unset against an always-409 node (a bucket with maxAttempts 4 for the unset case, no
// limit otherwise): 0 ⇒ one send; 2 ⇒ three; unset ⇒ the bucket's RetryPolicy alone, four sends (today's behaviour);
// a cap above maxAttempts ⇒ maxAttempts wins. Every one Failed(RetryExhausted) with the 409. Mutant: unset read as 0.
TEST_F(BulkTest, ConflictRequeueCap)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("free", 1, std::nullopt), fastBucket("four", 1, 4)});
    auto results = Results::create();
    struct Case final
    {
        const char* what;
        const char* bucket;
        std::optional<std::uint32_t> cap;
        std::size_t sends;
    };
    const std::vector<Case> cases {
        {"cap 0", "free", 0, 1},
        {"cap 2", "free", 2, 3},
        {"unset, maxAttempts 4", "four", std::nullopt, 4},
        {"cap 9, maxAttempts 4", "four", 9, 4},
        {"cap 1, maxAttempts 4", "four", 1, 2},
    };
    std::size_t sends = 0;
    for (std::uint64_t k = 0; k < cases.size(); ++k)
    {
        const auto& t = cases[k];
        SCOPED_TRACE(t.what);
        auto op = caseOp(id(k), k % 2 == 1);
        op.onConflict = capped(1, t.cap);
        ASSERT_TRUE(c->writer(t.bucket)->submit(op, results->callback(k)).accepted);
        ASSERT_TRUE(results->waitTotal(k + 1)) << "requests so far: " << a.bulk->answered();
        sends += t.sends;
        const auto result = results->result(k);
        EXPECT_EQ(result->status, ic::Status::Failed) << describe(result);
        EXPECT_EQ(result->cause, ic::Cause::RetryExhausted) << describe(result);
        EXPECT_EQ(result->httpStatus, 409) << describe(result);
        EXPECT_EQ(receivedWithId(a, id(k)), t.sends);
        EXPECT_EQ(results->count(k), 1);
    }
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > sends; }, 200ms)) << "nothing after the caps";
    expectInvariants(stats("free"));
    expectInvariants(stats("four"));
}

// 429 requeues are not counted against the cap. One op with cap 1, answered 429, 409, 429, 429, 409 ⇒ five sends,
// Failed(RetryExhausted) with the last 409. Then a mixed chunk of two ops in one bulk: A (cap 0) gets 409, B gets 429
// then 200 ⇒ A fails after one send, B ends Ok after two. Mutant: every requeue counted.
TEST_F(BulkTest, ConflictRequeueCapMixed409And429)
{
    const auto a = startNode(BulkScript::items(), "green", recording());
    for (const bool conflict : {false, true, false, false, true})
    {
        a.bulk->push(BulkScript::all(conflict ? BulkItem::conflict() : BulkItem::rejected()));
    }
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("one", 1, std::nullopt), fastBucket("two", 2, std::nullopt)});
    auto results = Results::create();

    auto op = caseOp(id(0), false);
    op.onConflict = capped(1, 1);
    ASSERT_TRUE(c->writer("one")->submit(op, results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1, scaled(10s))) << "requests so far: " << a.bulk->answered();
    auto result = results->result(0);
    EXPECT_EQ(result->status, ic::Status::Failed) << describe(result);
    EXPECT_EQ(result->cause, ic::Cause::RetryExhausted) << describe(result);
    EXPECT_EQ(result->httpStatus, 409) << describe(result);
    EXPECT_EQ(receivedWithId(a, id(0)), 5u) << "two 409s and three 429s";
    const auto one = stats("one");
    EXPECT_EQ(one.retries[static_cast<std::size_t>(ic::RetryCause::VersionConflict)], 1u) << describe(one);

    a.bulk->push(BulkScript::items({{0, BulkItem::conflict()}, {1, BulkItem::rejected()}}));
    auto first = caseOp(id(1), true);
    first.onConflict = capped(1, 0);
    auto second = caseOp(id(2), false);
    second.onConflict = capped(1, 0);
    auto two = c->writer("two");
    ASSERT_TRUE(two->submit(first, results->callback(1)).accepted);
    ASSERT_TRUE(two->submit(second, results->callback(2)).accepted);
    ASSERT_TRUE(results->waitTotal(3, scaled(10s))) << "requests so far: " << a.bulk->answered();
    const auto received = a.bulk->received();
    ASSERT_EQ(received.size(), 7u);
    ASSERT_EQ(received[5].size(), 2u) << "one bulk of both";
    EXPECT_EQ(received[5][0].id, std::optional<std::string>(id(1)));
    EXPECT_EQ(received[5][1].id, std::optional<std::string>(id(2)));
    result = results->result(1);
    EXPECT_EQ(result->status, ic::Status::Failed) << describe(result);
    EXPECT_EQ(result->cause, ic::Cause::RetryExhausted) << describe(result);
    EXPECT_EQ(result->httpStatus, 409) << describe(result);
    result = results->result(2);
    EXPECT_EQ(result->status, ic::Status::Ok) << "a 429 of a cap-0 op is requeued" << describe(result);
    EXPECT_EQ(receivedWithId(a, id(1)), 1u);
    EXPECT_EQ(receivedWithId(a, id(2)), 2u);
    expectInvariants(stats("one"));
    expectInvariants(stats("two"));
}

// The cap is the effective policy's: a bucket with Retry{2} and maxConflictRequeues 1 (no maxAttempts) ⇒ an op without
// onConflict inherits it (two sends); an op with its own Retry and cap 0 overrides it (one send); an op with its own
// Retry and cap 3 (four sends); an op with its own Success ends Ok keeping the 409 after one send. Mutant: the bucket's
// cap ignored, or the op's cap ignored.
TEST_F(BulkTest, ConflictRequeueCapInheritedVsExplicit)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, std::nullopt, capped(2, 1))});
    auto results = Results::create();
    struct Case final
    {
        const char* what;
        std::optional<ic::ConflictPolicy> onConflict;
        std::size_t sends;
        ic::Status status;
    };
    const std::vector<Case> cases {
        {"inherited cap 1", std::nullopt, 2, ic::Status::Failed},
        {"explicit cap 0", capped(2, 0), 1, ic::Status::Failed},
        {"explicit cap 3", capped(2, 3), 4, ic::Status::Failed},
        {"explicit Success", ic::ConflictPolicy {}, 1, ic::Status::Ok},
    };
    std::size_t sends = 0;
    for (std::uint64_t k = 0; k < cases.size(); ++k)
    {
        const auto& t = cases[k];
        SCOPED_TRACE(t.what);
        auto op = caseOp(id(k), k % 2 == 0);
        op.onConflict = t.onConflict;
        ASSERT_TRUE(c->writer("b")->submit(op, results->callback(k)).accepted);
        ASSERT_TRUE(results->waitTotal(k + 1)) << "requests so far: " << a.bulk->answered();
        sends += t.sends;
        const auto result = results->result(k);
        EXPECT_EQ(result->status, t.status) << describe(result);
        EXPECT_EQ(result->cause, t.status == ic::Status::Ok ? ic::Cause::None : ic::Cause::RetryExhausted)
            << describe(result);
        EXPECT_EQ(result->httpStatus, 409) << describe(result);
        EXPECT_EQ(receivedWithId(a, id(k)), t.sends);
    }
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > sends; }, 200ms)) << "nothing after the caps";
    expectInvariants(stats("b"));
}

// A plain fallback item (an Index + ReplacePreserving{wazuh.case} too large as a script, admitted as a plain `index`)
// with Retry{2} and cap 1 against an always-409 node ⇒ two sends of the plain line, without retry_on_conflict, then
// Failed(RetryExhausted) with the 409: the fallback keeps the op's client-side conflict policy. Mutant: the policy
// dropped with the script.
TEST_F(BulkTest, ConflictRequeueCapFallbackItem)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()), "green", recording());
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto op = caseOp(id(0), false);
    op.body = R"({"agent":{"id":"001"},"p":")" + std::string(4000, 'x') + R"("})";
    op.onConflict = capped(2, 1);
    auto copy = op;
    const auto encoded = wr::encode(std::move(copy), *op.onConflict);
    ASSERT_TRUE(encoded.ok()) << encoded.reason;
    auto spec = fastBucket("b", 1, std::nullopt);
    spec.bulk.maxBytes = encoded.value.wire() - 1;
    auto c = client("c", {spec});
    auto results = Results::create();
    ASSERT_TRUE(c->writer("b")->submit(op, results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1)) << "requests so far: " << a.bulk->answered();
    const auto result = results->result(0);
    EXPECT_EQ(result->status, ic::Status::Failed) << describe(result);
    EXPECT_EQ(result->cause, ic::Cause::RetryExhausted) << describe(result);
    EXPECT_EQ(result->httpStatus, 409) << describe(result);
    EXPECT_EQ(stats("b").preservingFallbacks, 1u);
    const auto bodies = bulkBodies(a);
    ASSERT_EQ(bodies.size(), 2u) << "the first send and one 409-caused requeue";
    const std::string plain = R"({"index":{"_index":"wazuh-states-test","_id":")" + id(0) + "\"}}\n" + op.body + "\n";
    for (const auto& body : bodies)
    {
        EXPECT_EQ(body, plain);
    }
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > 2; }, 200ms)) << "nothing after the cap";
    expectInvariants(stats("b"));
}

// Cancellation wins over exhaustion. (a) A capped op waiting in the retry lane (cap 2, a 2 s backoff after its first
// 409) is cancelled by tag ⇒ Dropped(Cancelled), one send. (b) A cap-0 op whose 409 is held in flight is cancelled,
// then the 409 released ⇒ Dropped(Cancelled), not Failed(RetryExhausted). Mutant: the cap checked before the
// cancellation.
TEST_F(BulkTest, ConflictRequeueCapCancelled)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto slow = fastBucket("slow", 1, std::nullopt);
    slow.retry.base = ic::Duration {2000};
    slow.retry.cap = ic::Duration {2000};
    auto c = client("c", {slow});
    auto writer = c->writer("slow");
    auto results = Results::create();

    auto lane = caseOp(id(0), true);
    lane.onConflict = capped(1, 2);
    lane.tag = "agent-lane";
    ASSERT_TRUE(writer->submit(lane, results->callback(0)).accepted);
    ASSERT_TRUE(eventually(
        [&] { return stats("slow").retries[static_cast<std::size_t>(ic::RetryCause::VersionConflict)] == 1; }, 5s))
        << describe(stats("slow"));
    EXPECT_EQ(results->total(), 0u) << "waiting in the lane";
    const auto cancelled = writer->cancel("agent-lane");
    ASSERT_TRUE(cancelled.wait(now() + 5s).ok());
    ASSERT_TRUE(results->waitTotal(1, 1s));
    auto result = results->result(0);
    EXPECT_EQ(result->status, ic::Status::Dropped) << describe(result);
    EXPECT_EQ(result->cause, ic::Cause::Cancelled) << describe(result);
    EXPECT_EQ(receivedWithId(a, id(0)), 1u);

    a.bulk->push(BulkScript::all(BulkItem::conflict()).held());
    auto flight = caseOp(id(1), false);
    flight.onConflict = capped(1, 0);
    flight.tag = "agent-flight";
    ASSERT_TRUE(writer->submit(flight, results->callback(1)).accepted);
    ASSERT_TRUE(a.fake->waitHeld(1, 5s)) << "the 409 held in flight";
    const auto marked = writer->cancel("agent-flight");
    EXPECT_FALSE(marked.ready()) << "one op of the tag is in flight";
    a.fake->releaseHeld();
    ASSERT_TRUE(marked.wait(now() + 5s).ok());
    ASSERT_TRUE(results->waitTotal(2, 5s));
    result = results->result(1);
    EXPECT_EQ(result->status, ic::Status::Dropped) << describe(result);
    EXPECT_EQ(result->cause, ic::Cause::Cancelled) << "the cancellation wins over the exhaustion" << describe(result);
    EXPECT_EQ(receivedWithId(a, id(1)), 1u);
    EXPECT_EQ(stats("slow").cancelled, 2u);
    expectInvariants(stats("slow"));
}

// The cap on the Group path (the consumers' path): one group of one op per case against an always-409 node, buckets
// without maxAttempts: cap 0 ⇒ one send; cap 2 ⇒ three; inherited from the bucket's Retry{2} with cap 1 ⇒ two. The
// GroupTicket's item ends Failed(RetryExhausted) with the 409. Mutant: Group::add not applying the cap.
TEST_F(BulkTest, ConflictRequeueCapGroup)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("free", 1, std::nullopt), fastBucket("inherits", 1, std::nullopt, capped(2, 1))});
    struct Case final
    {
        const char* what;
        const char* bucket;
        std::optional<ic::ConflictPolicy> onConflict;
        std::size_t sends;
    };
    const std::vector<Case> cases {
        {"cap 0", "free", capped(1, 0), 1},
        {"cap 2", "free", capped(1, 2), 3},
        {"inherited cap 1", "inherits", std::nullopt, 2},
    };
    std::size_t sends = 0;
    for (std::uint64_t k = 0; k < cases.size(); ++k)
    {
        const auto& t = cases[k];
        SCOPED_TRACE(t.what);
        auto op = caseOp(id(k), k % 2 == 1);
        op.onConflict = t.onConflict;
        auto group = c->writer(t.bucket)->group();
        ASSERT_EQ(group.add(std::move(op)), ic::Cause::None) << group.lastAddReason();
        const auto outcome = group.commit().wait(now() + scaled(10s));
        ASSERT_TRUE(outcome.ok()) << ic::toString(outcome.cause) << "; requests so far: " << a.bulk->answered();
        ASSERT_EQ(outcome.value.size(), 1u);
        const auto& result = outcome.value[0];
        EXPECT_EQ(result.status, ic::Status::Failed) << describe(result);
        EXPECT_EQ(result.cause, ic::Cause::RetryExhausted) << describe(result);
        EXPECT_EQ(result.httpStatus, 409) << describe(result);
        EXPECT_EQ(result.itemErrorType, "version_conflict_engine_exception");
        EXPECT_EQ(receivedWithId(a, id(k)), t.sends);
        sends += t.sends;
    }
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > sends; }, 200ms)) << "nothing after the caps";
    expectInvariants(stats("free"));
    expectInvariants(stats("inherits"));
}

// The close wins over the cap. Each op's next 409 would exhaust it, and its client is destroyed on a pool thread
// (requestClose plus the immediate sweep, which closes the bucket): (a) an op with cap 1 waiting in the retry lane
// after its first 409 (a 2 s backoff) ⇒ Dropped(ClientClosed), one send; (b) a cap-0 op whose 409 is held in flight,
// released after the sweep ⇒ Dropped(ClientClosed), one send. Neither ends Failed(RetryExhausted), nothing is sent
// again. Mutant: the cap checked before the closed bucket.
TEST_F(BulkTest, ConflictRequeueCapClientClosed)
{
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto slow = fastBucket("slow", 1, std::nullopt);
    slow.retry.base = ic::Duration {2000};
    slow.retry.cap = ic::Duration {2000};
    auto results = Results::create();
    const auto destroyOnPool = [&](std::shared_ptr<std::shared_ptr<ic::Client>> owned)
    {
        auto destroyed = std::make_shared<std::promise<void>>();
        auto future = destroyed->get_future();
        ASSERT_TRUE(m_path->postToPool(
            [owned, destroyed]
            {
                owned->reset(); // ~Client on a pool thread: requestClose() plus the immediate sweep.
                destroyed->set_value();
            }));
        ASSERT_EQ(future.wait_for(scaled(3s)), std::future_status::ready);
    };
    const auto exhaustedBefore = wr::senderStats().exhausted;

    {
        SCOPED_TRACE("(a) in the retry lane");
        auto owned = std::make_shared<std::shared_ptr<ic::Client>>(client("lane", {slow}));
        auto writer = (*owned)->writer("slow"); // Keeps the bucket (and its counters) alive after the Client.
        auto op = caseOp(id(0), true);
        op.onConflict = capped(1, 1);
        ASSERT_TRUE(writer->submit(op, results->callback(0)).accepted);
        ASSERT_TRUE(eventually(
            [&]
            { return stats("slow", "lane").retries[static_cast<std::size_t>(ic::RetryCause::VersionConflict)] == 1; },
            5s))
            << describe(stats("slow", "lane"));
        EXPECT_EQ(results->total(), 0u) << "waiting in the lane, its one requeue spent";
        ASSERT_NO_FATAL_FAILURE(destroyOnPool(owned));
        ASSERT_TRUE(results->waitTotal(1, scaled(3s)));
        const auto result = results->result(0);
        EXPECT_EQ(result->status, ic::Status::Dropped) << describe(result);
        EXPECT_EQ(result->cause, ic::Cause::ClientClosed) << describe(result);
        EXPECT_EQ(receivedWithId(a, id(0)), 1u);
        expectInvariants(stats("slow", "lane"));
    }
    {
        SCOPED_TRACE("(b) the 409 in flight");
        a.bulk->push(BulkScript::all(BulkItem::conflict()).held());
        auto owned = std::make_shared<std::shared_ptr<ic::Client>>(client("flight", {slow}));
        auto writer = (*owned)->writer("slow");
        auto op = caseOp(id(1), false);
        op.onConflict = capped(1, 0);
        ASSERT_TRUE(writer->submit(op, results->callback(1)).accepted);
        ASSERT_TRUE(a.fake->waitHeld(1, 5s)) << "the 409 held in flight";
        ASSERT_NO_FATAL_FAILURE(destroyOnPool(owned));
        EXPECT_FALSE(eventually([&] { return results->total() > 1; }, 200ms)) << "resolved before its answer";
        a.fake->releaseHeld();
        ASSERT_TRUE(results->waitTotal(2, scaled(3s)));
        const auto result = results->result(1);
        EXPECT_EQ(result->status, ic::Status::Dropped) << describe(result);
        EXPECT_EQ(result->cause, ic::Cause::ClientClosed) << "the close wins over the exhaustion" << describe(result);
        EXPECT_EQ(receivedWithId(a, id(1)), 1u);
        expectInvariants(stats("slow", "flight"));
    }
    EXPECT_FALSE(eventually([&] { return a.bulk->answered() > 2; }, 200ms)) << "nothing sent again";
    EXPECT_EQ(wr::senderStats().exhausted, exhaustedBefore);
    EXPECT_EQ(results->count(0), 1);
    EXPECT_EQ(results->count(1), 1);
}

// A bucket with Retry{4} and an IndexVersionedScript without onConflict: the line carries retry_on_conflict 4;
// 409 and then 200 ⇒ Ok after two sends. Mutant: the effective policy ignores the bucket's.
TEST_F(BulkTest, BucketRetryOnWire)
{
    const auto a = startNode(BulkScript::items(), "green", recording());
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, 5, retryPolicy(4))});
    auto results = Results::create();
    ASSERT_TRUE(c->writer("b")->submit(versionedOp(id(0)), results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1));

    const auto result = results->result(0);
    EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
    EXPECT_EQ(result->httpStatus, 200) << describe(result);
    EXPECT_EQ(result->outcome, ic::ItemOutcome::Updated);
    EXPECT_EQ(a.bulk->answered(), 2u) << "the 409, then the 200";
    const auto bodies = bulkBodies(a);
    ASSERT_EQ(bodies.size(), 2u);
    const std::string line =
        R"({"update":{"_index":"wazuh-states-test","_id":")" + id(0) + R"(","retry_on_conflict":4}})";
    for (const auto& body : bodies)
    {
        EXPECT_EQ(body.substr(0, line.size()), line) << body;
    }
    expectInvariants(stats("b"));
}

// ConflictPolicy::Retry in a BucketSpec registers (1 and MAX_RETRY_ON_CONFLICT) and its writer accepts ops; 101
// is refused, naming the field. An ordered bucket with Retry registers too and writes.
TEST_F(BulkTest, BucketRetryPolicyRegisters)
{
    const auto a = startNode();
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client(
        "c",
        {fastBucket("one", 1, 5, retryPolicy(1)), fastBucket("hundred", 1, 5, retryPolicy(wr::MAX_RETRY_ON_CONFLICT))});
    ASSERT_NE(c, nullptr);
    auto results = Results::create();
    ASSERT_TRUE(c->writer("one")->submit(versionedOp(id(0)), results->callback(0)).accepted);
    ASSERT_TRUE(c->writer("hundred")->submit(versionedOp(id(1)), results->callback(1)).accepted);
    ASSERT_TRUE(results->waitTotal(2));
    EXPECT_EQ(results->countWith(ic::Status::Ok, ic::Cause::None), 2u);

    auto above = m_ref.client("above", {fastBucket("b", 1, 5, retryPolicy(wr::MAX_RETRY_ON_CONFLICT + 1))});
    EXPECT_EQ(above.cause, ic::Cause::InvalidArgument);
    EXPECT_THAT(above.reason, HasSubstr("onConflict.retryOnConflict must be <= 100")) << above.reason;
    EXPECT_EQ(m_ref.snapshot().clients, 1u) << "the refused client took no consumer name";
    // An ordered bucket with Retry registers too, and its op ends Ok.
    auto orderedSpec = fastBucket("b", 1, 5, retryPolicy(4));
    orderedSpec.ordered = true;
    auto ordered = m_ref.client("ordered", {orderedSpec});
    ASSERT_TRUE(ordered.ok()) << ic::toString(ordered.cause) << ": " << ordered.reason;
    ASSERT_TRUE(ordered.value->writer("b")->submit(versionedOp(id(2)), results->callback(2)).accepted);
    ASSERT_TRUE(results->waitTotal(3));
    EXPECT_EQ(results->countWith(ic::Status::Ok, ic::Cause::None), 3u);
    EXPECT_EQ(m_ref.snapshot().clients, 2u);
    expectInvariants(stats("one"));
    expectInvariants(stats("hundred"));
    expectInvariants(stats("b", "ordered"));
}

// The fake receives the frozen ReplacePreserving vectors (one batch, in submit order) and each op gets its
// item's outcome: updated, noop, created, and a 409 kept by Success; a second round with `errors:false` reads the
// items all the same.
TEST_F(BulkTest, PreservingOutcomes)
{
    const auto a = startNode(BulkScript::items(), "green", recording());
    a.bulk->push(BulkScript::items({{0, BulkItem::ok(200, "updated")},
                                    {1, BulkItem::ok(200, "noop")},
                                    {2, BulkItem::ok(201, "created")},
                                    {3, BulkItem::conflict()}}));
    auto quiet = BulkScript::items({{0, BulkItem::ok(200, "updated")},
                                    {1, BulkItem::ok(200, "noop")},
                                    {2, BulkItem::ok(201, "created")},
                                    {3, BulkItem::ok(200, "noop")}});
    quiet.errors = false;
    a.bulk->push(quiet);
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 4, 5)});
    auto writer = c->writer("b");

    const std::vector<bool> versioned {false, true, false, true};
    std::string expectedBody;
    for (const bool v : versioned)
    {
        expectedBody += v ? preserving_vectors::versionedVector(false) : preserving_vectors::indexVector(false);
    }
    struct Expected final
    {
        ic::ItemOutcome outcome;
        int status;
    };
    const std::vector<std::vector<Expected>> rounds {
        {{ic::ItemOutcome::Updated, 200},
         {ic::ItemOutcome::Noop, 200},
         {ic::ItemOutcome::Created, 201},
         {ic::ItemOutcome::None, 409}},
        {{ic::ItemOutcome::Updated, 200},
         {ic::ItemOutcome::Noop, 200},
         {ic::ItemOutcome::Created, 201},
         {ic::ItemOutcome::Noop, 200}},
    };
    for (std::size_t round = 0; round < rounds.size(); ++round)
    {
        SCOPED_TRACE("round " + std::to_string(round));
        auto results = Results::create();
        for (std::uint64_t k = 0; k < versioned.size(); ++k)
        {
            const auto submit = writer->submit(preserving_vectors::op(versioned[k]), results->callback(k));
            ASSERT_TRUE(submit.accepted) << ic::toString(submit.cause) << ": " << submit.reason;
        }
        ASSERT_TRUE(results->waitTotal(versioned.size()));
        for (std::uint64_t k = 0; k < versioned.size(); ++k)
        {
            SCOPED_TRACE(k);
            const auto result = results->result(k);
            ASSERT_TRUE(result.has_value());
            EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
            EXPECT_EQ(result->cause, ic::Cause::None);
            EXPECT_EQ(result->outcome, rounds[round][k].outcome) << describe(result);
            EXPECT_EQ(result->httpStatus, rounds[round][k].status) << describe(result);
            EXPECT_EQ(results->count(k), 1);
        }
        const auto bodies = bulkBodies(a);
        ASSERT_EQ(bodies.size(), round + 1) << "four ops, maxDocs 4: one batch per round";
        EXPECT_EQ(bodies[round], expectedBody) << "the frozen vectors, in submit order";
        const auto received = a.bulk->received();
        ASSERT_EQ(received.size(), round + 1);
        ASSERT_EQ(received[round].size(), versioned.size());
        for (const auto& op : received[round])
        {
            EXPECT_EQ(op.action, "update");
            EXPECT_EQ(op.index, "wazuh-states-a");
            EXPECT_EQ(op.id, std::optional<std::string>("001\"x")) << "the escaped _id, parsed back";
        }
    }
    EXPECT_EQ(a.bulk->opCount(), 8u) << "nothing sent again";
    expectInvariants(stats("b"));
}

// ---- IndexDataStream with an `_id`, its 409 deduplicated.

/// BulkTest plus the log sink, installed before the runtime starts (startOn) and removed once it is down.
class BulkLogTest : public BulkTest
{
protected:
    /// loggerHelper.h's LOGLEVEL_WARNING, as the library passes it to the log function.
    static constexpr int WARN = 2;
    /// The fixed part of the dedup WARN (bucket.cpp); the periodic summary also warns, so lines are told by this text.
    static constexpr const char* DEDUP = "the indexer already had ";

    log_component::Sink m_logs;

    void SetUp() override
    {
        BulkTest::SetUp();
        indexer_client::setLogFunction(m_logs.function());
    }

    void TearDown() override
    {
        BulkTest::TearDown();
        indexer_client::setLogFunction({}); // The runtime is down: valid again.
    }

    /// The dedup WARN lines so far.
    std::vector<log_component::Line> dedupWarns() const
    {
        std::vector<log_component::Line> out;
        for (auto& line : m_logs.atLeast(WARN, DEDUP))
        {
            if (line.level == WARN)
            {
                out.push_back(std::move(line));
            }
        }
        return out;
    }

    /// Waits (bounded) for at least one dedup WARN, then checks that no other one follows within a short window.
    std::vector<log_component::Line> settledDedupWarns(std::size_t expected)
    {
        EXPECT_TRUE(eventually([&] { return dedupWarns().size() >= expected; }, scaled(5s))) << m_logs.dump();
        EXPECT_FALSE(eventually([&] { return dedupWarns().size() > expected; }, scaled(200ms))) << m_logs.dump();
        return dedupWarns();
    }
};

namespace
{
    enum class DedupPath
    {
        Submit,
        Post,
        Group
    };
} // namespace

class BulkDedupPathTest
    : public BulkLogTest
    , public ::testing::WithParamInterface<DedupPath>
{
};

// A Success bucket; four IndexDataStream ops with an `_id` in one bulk, three answered 409
// version_conflict and one 400 mapper_parsing_exception ⇒ three Ok keeping the 409 (through submit + callback and the
// group's ticket; through post, by the counters), one Failed(ItemPermanent); `deduplicated` = 3 on every path (bucket
// stats and Client::metrics()); one dedup WARN naming the bucket and the number. Mutation check: counted only in
// settleBulk (the submit and group paths see 0).
TEST_P(BulkDedupPathTest, DataStreamIdConflictCountsDeduplicated)
{
    constexpr std::uint64_t OPS = 4;
    constexpr std::size_t PERMANENT = 3; // Position of the 400 in the bulk.
    constexpr std::size_t CREATED = 2;   // Position of a plain 201 (a 2xx of an op with `_id` must not count, on
                                         // every path).
    auto script = BulkScript::all(BulkItem::conflict());
    script.at[PERMANENT] = BulkItem::failed(400, "mapper_parsing_exception", "failed to parse field [event]");
    script.at[CREATED] = BulkItem::ok();
    const auto a = startNode();
    a.bulk->push(script);
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", OPS, 5)});
    auto writer = c->writer("b");
    auto results = Results::create();
    std::vector<std::optional<ic::OpResult>> byKey(OPS);

    switch (GetParam())
    {
        case DedupPath::Submit:
            for (std::uint64_t k = 0; k < OPS; ++k)
            {
                ASSERT_TRUE(writer->submit(streamOp(id(k)), results->callback(k)).accepted);
            }
            ASSERT_TRUE(results->waitTotal(OPS, scaled(5s))) << results->total();
            for (std::uint64_t k = 0; k < OPS; ++k)
            {
                byKey[k] = results->result(k);
            }
            break;
        case DedupPath::Post:
            for (std::uint64_t k = 0; k < OPS; ++k)
            {
                ASSERT_TRUE(writer->post(streamOp(id(k))).accepted);
            }
            break;
        case DedupPath::Group:
        {
            auto group = writer->group();
            for (std::uint64_t k = 0; k < OPS; ++k)
            {
                ASSERT_EQ(group.add(streamOp(id(k))), ic::Cause::None) << group.lastAddReason();
            }
            const auto ticket = group.commit();
            const auto outcome = ticket.wait(std::chrono::steady_clock::now() + scaled(5s));
            ASSERT_TRUE(outcome.ok()) << ic::toString(outcome.cause) << ": " << outcome.reason;
            ASSERT_EQ(outcome.value.size(), OPS);
            for (std::uint64_t k = 0; k < OPS; ++k)
            {
                byKey[k] = outcome.value[k]; // Add order.
            }
            break;
        }
    }
    ASSERT_TRUE(eventually(
        [&]
        {
            const auto s = stats("b");
            return s.resolvedOk + s.resolvedFailed == OPS;
        },
        scaled(5s)))
        << describe(stats("b"));

    const auto received = a.bulk->received();
    ASSERT_EQ(received.size(), 1u) << "one bulk of four";
    ASSERT_EQ(received[0].size(), OPS);
    for (const auto& op : received[0])
    {
        EXPECT_EQ(op.action, "create");
        ASSERT_TRUE(op.id.has_value()) << "the _id is on the wire";
    }
    const std::string permanentId = *received[0][PERMANENT].id;
    const std::string createdId = *received[0][CREATED].id;
    if (GetParam() != DedupPath::Post)
    {
        for (std::uint64_t k = 0; k < OPS; ++k)
        {
            SCOPED_TRACE(k);
            const auto& result = byKey[k];
            ASSERT_TRUE(result.has_value());
            if (id(k) == permanentId)
            {
                EXPECT_EQ(result->status, ic::Status::Failed) << describe(result);
                EXPECT_EQ(result->cause, ic::Cause::ItemPermanent) << describe(result);
                EXPECT_EQ(result->httpStatus, 400) << describe(result);
                EXPECT_EQ(result->itemErrorType, "mapper_parsing_exception");
            }
            else if (id(k) == createdId)
            {
                EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
                EXPECT_EQ(result->httpStatus, 201) << describe(result);
            }
            else
            {
                EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
                EXPECT_EQ(result->cause, ic::Cause::None);
                EXPECT_EQ(result->httpStatus, 409) << "the 409 kept" << describe(result);
                EXPECT_EQ(result->itemErrorType, "version_conflict_engine_exception");
            }
        }
    }
    const auto s = stats("b");
    EXPECT_EQ(s.resolvedOk, 3u) << describe(s);
    EXPECT_EQ(s.resolvedFailed, 1u) << describe(s);
    EXPECT_EQ(s.failed[static_cast<std::size_t>(ic::FailCause::ItemPermanent)], 1u);
    EXPECT_EQ(s.deduplicated, 2u) << "every applied 409 of an IndexDataStream with an _id, not its 201";
    EXPECT_EQ(publicDeduplicated(*c, "b"), 2u);
    EXPECT_EQ(a.bulk->answered(), 1u) << "nothing sent again";

    const auto warns = settledDedupWarns(1);
    ASSERT_EQ(warns.size(), 1u) << m_logs.dump();
    EXPECT_NE(warns.front().text.find("Indexer client bucket 'c/b': the indexer already had 2 document(s)"),
              std::string::npos)
        << warns.front().text;
    expectInvariants(s);
}

INSTANTIATE_TEST_SUITE_P(Dedup,
                         BulkDedupPathTest,
                         ::testing::Values(DedupPath::Submit, DedupPath::Post, DedupPath::Group),
                         [](const ::testing::TestParamInfo<DedupPath>& info)
                         {
                             switch (info.param)
                             {
                                 case DedupPath::Submit: return std::string("Submit");
                                 case DedupPath::Post: return std::string("Post");
                                 case DedupPath::Group: return std::string("Group");
                             }
                             return std::string("Unknown");
                         });

// Nothing else is deduplicated. In a Success bucket: a 409 version_conflict on an IndexDataStream without
// `_id` and on an Index (both Ok keeping the 409, as today) and a 409 of another type on an IndexDataStream with an
// `_id` (Failed(ItemPermanent), as today); in a Retry bucket a 409 version_conflict on an IndexDataStream with an `_id`
// (resent, then Ok 200). `deduplicated` = 0 in both buckets and no dedup WARN. Mutation check: every 409 resolved Ok
// counted, without OpState::dedupOnConflict.
TEST_F(BulkLogTest, ConflictNotDeduplicatedWithoutDataStreamId)
{
    const auto a = startNode();
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    a.bulk->push(BulkScript::all(BulkItem::failed(409, "resource_already_exists_exception", "already exists")));
    a.bulk->push(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("s", 1, 5), fastBucket("r", 1, 5, retryPolicy(3))});
    auto results = Results::create();

    // One op at a time: each takes the next scripted answer.
    ASSERT_TRUE(c->writer("s")->submit(streamOp(""), results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1, scaled(5s)));
    ASSERT_TRUE(c->writer("s")->submit(indexOp(id(1)), results->callback(1)).accepted);
    ASSERT_TRUE(results->waitTotal(2, scaled(5s)));
    ASSERT_TRUE(c->writer("s")->submit(streamOp(id(2)), results->callback(2)).accepted);
    ASSERT_TRUE(results->waitTotal(3, scaled(5s)));
    ASSERT_TRUE(c->writer("r")->submit(streamOp(id(3)), results->callback(3)).accepted);
    ASSERT_TRUE(results->waitTotal(4, scaled(5s)));

    for (std::uint64_t k = 0; k < 2; ++k)
    {
        SCOPED_TRACE(k);
        const auto result = results->result(k);
        EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
        EXPECT_EQ(result->httpStatus, 409) << describe(result);
        EXPECT_EQ(result->itemErrorType, "version_conflict_engine_exception");
    }
    const auto other = results->result(2);
    EXPECT_EQ(other->status, ic::Status::Failed) << describe(other);
    EXPECT_EQ(other->cause, ic::Cause::ItemPermanent) << describe(other);
    EXPECT_EQ(other->httpStatus, 409) << describe(other);
    EXPECT_EQ(other->itemErrorType, "resource_already_exists_exception");
    const auto retried = results->result(3);
    EXPECT_EQ(retried->status, ic::Status::Ok) << describe(retried);
    EXPECT_EQ(retried->httpStatus, 201) << "the resend's create" << describe(retried);
    EXPECT_EQ(receivedWithId(a, id(3)), 2u) << "the Retry policy resent it";
    EXPECT_EQ(a.bulk->answered(), 5u);

    EXPECT_EQ(stats("s").deduplicated, 0u) << describe(stats("s"));
    EXPECT_EQ(stats("r").deduplicated, 0u) << describe(stats("r"));
    EXPECT_EQ(publicDeduplicated(*c, "s"), 0u);
    EXPECT_EQ(publicDeduplicated(*c, "r"), 0u);
    EXPECT_FALSE(eventually([&] { return !dedupWarns().empty(); }, scaled(200ms))) << m_logs.dump();
    expectInvariants(stats("s"));
    expectInvariants(stats("r"));
}

// The resend of an IndexDataStream with an `_id` after a bulk that timed out once sent: node A
// records (applies) the bulk and never answers (request_timeout_ms 300), the op fails over to B, which answers 409
// version_conflict ⇒ Ok keeping the 409, `deduplicated` = 1, one dedup WARN; B received byte for byte the body A
// received, with the same `_id`. Mutation check: the `_id` left out of the line.
TEST_F(BulkLogTest, DataStreamIdResendIsDeduplicated)
{
    const auto a = startNode(BulkScript::items().held(), "green", recording());
    const auto b = startNode(BulkScript::all(BulkItem::conflict()), "green", recording());
    ASSERT_NO_FATAL_FAILURE(startOn({a.url(), b.url()}, std::chrono::hours(1), {{"request_timeout_ms", "300"}}));
    auto c = client("c", {fastBucket("b", 1, 5)});
    auto results = Results::create();
    ASSERT_TRUE(c->writer("b")->submit(streamOp(id(0)), results->callback(0)).accepted);
    ASSERT_TRUE(results->waitTotal(1, scaled(10s)))
        << "requests: A " << bulkBodies(a).size() << ", B " << b.bulk->answered();

    const auto result = results->result(0);
    EXPECT_EQ(result->status, ic::Status::Ok) << describe(result);
    EXPECT_EQ(result->cause, ic::Cause::None);
    EXPECT_EQ(result->httpStatus, 409) << describe(result);
    EXPECT_EQ(result->itemErrorType, "version_conflict_engine_exception");
    EXPECT_EQ(results->count(0), 1);

    const auto sentA = bulkBodies(a);
    const auto sentB = bulkBodies(b);
    ASSERT_EQ(sentA.size(), 1u) << "A got (and applied) the first send";
    ASSERT_EQ(sentB.size(), 1u) << "B got the resend";
    const std::string expected =
        R"({"create":{"_index":"wazuh-events-test","_id":")" + id(0) + "\"}}\n" + streamOp("").body + "\n";
    EXPECT_EQ(sentA[0], expected);
    EXPECT_EQ(sentB[0], sentA[0]) << "the resend carries the same bytes, the same _id";

    ASSERT_TRUE(eventually([&] { return stats("b").deduplicated == 1; }, scaled(5s))) << describe(stats("b"));
    EXPECT_EQ(publicDeduplicated(*c, "b"), 1u);
    const auto warns = settledDedupWarns(1);
    ASSERT_EQ(warns.size(), 1u) << m_logs.dump();
    EXPECT_NE(warns.front().text.find("the indexer already had 1 document(s)"), std::string::npos)
        << warns.front().text;
    a.fake->releaseHeld();
    expectInvariants(stats("b"));
}

// With the default log_summary_interval_ms (60 000 ms), three `_bulk` in a row each with a 409
// version_conflict on an IndexDataStream with an `_id`: one dedup WARN for the run and `deduplicated` = 3. The interval
// itself is pinned by the deterministic DedupWarnRateLimitedByInterval (writeLocalBatch_test.cpp). Mutation check: a
// WARN on every response.
TEST_F(BulkLogTest, DeduplicatedWarnsOnceForARun)
{
    constexpr std::uint64_t BULKS = 3;
    const auto a = startNode(BulkScript::all(BulkItem::conflict()));
    ASSERT_NO_FATAL_FAILURE(startOn({a.url()}));
    auto c = client("c", {fastBucket("b", 1, 5)});
    auto writer = c->writer("b");
    auto results = Results::create();
    for (std::uint64_t k = 0; k < BULKS; ++k)
    {
        ASSERT_TRUE(writer->submit(streamOp(id(k)), results->callback(k)).accepted);
        ASSERT_TRUE(results->waitTotal(k + 1, scaled(5s))) << k;
        EXPECT_EQ(results->result(k)->httpStatus, 409) << describe(results->result(k));
    }
    EXPECT_EQ(a.bulk->answered(), BULKS) << "one _bulk per op";
    EXPECT_EQ(results->countWith(ic::Status::Ok, ic::Cause::None), BULKS);
    ASSERT_TRUE(eventually([&] { return stats("b").deduplicated == BULKS; }, scaled(5s))) << describe(stats("b"));
    EXPECT_EQ(publicDeduplicated(*c, "b"), BULKS);

    const auto warns = settledDedupWarns(1);
    ASSERT_EQ(warns.size(), 1u) << "one WARN for the run" << m_logs.dump();
    EXPECT_NE(warns.front().text.find("the indexer already had 1 document(s)"), std::string::npos)
        << warns.front().text;
    expectInvariants(stats("b"));
}
