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

// The consumers' estimate of an op's charge (indexer_client/chunking.hpp) is never below what the
// library actually charges for it. Each op is added alone to a Group on the programmable sink, the bucket's charge
// read, and the Group abandoned. Mutants: a frame bound below the encoder's, the escaping or the reserve left out, the
// versioned document counted once.

#include <string>
#include <tuple>
#include <vector>

#include "indexer_client/chunking.hpp"
#include "writeFixture.hpp"

using namespace write_component;

namespace
{
    ic::Op makeOp(ic::Op::Kind kind, std::string id, std::size_t bodyBytes, std::string index = "wazuh-states-test")
    {
        auto op = indexOp(std::move(id), bodyBytes, std::move(index));
        op.kind = kind;
        if (kind == ic::Op::Kind::Delete)
        {
            op.body.clear();
        }
        if (kind == ic::Op::Kind::IndexVersionedScript)
        {
            op.body = R"({"agent":{"id":"001"},"package":{"name":")" + std::string(bodyBytes, 'p') + R"("}})";
            op.version = "1234567890";
        }
        return op;
    }
} // namespace

class ChunkingCharge : public WriteTest
{
};

TEST_F(ChunkingCharge, EstimateCoversRealCharge)
{
    ASSERT_NO_FATAL_FAILURE(start());
    installSink();
    auto c = client("c", {bucketSpec("b", 4u << 20, ic::Overflow::Kind::Reject)});
    auto writer = c->writer("b");
    ASSERT_NE(writer, nullptr);

    const std::string escaped = std::string("a\"b\\c") + '\x01' + '\x1f' + "d";
    std::vector<ic::Op> ops;
    for (const auto kind : {ic::Op::Kind::Index, ic::Op::Kind::Delete, ic::Op::Kind::IndexVersionedScript})
    {
        ops.push_back(makeOp(kind, "001_abc", 16));
        ops.push_back(makeOp(kind, escaped, 300));
        ops.push_back(makeOp(kind, std::string(200, '\\'), 4000, "wazuh-states-vulnerabilities-long-index-name"));
    }
    // A body with heap slack: the charge counts its capacity, not only its size.
    auto slack = makeOp(ic::Op::Kind::Index, "slack", 16);
    slack.body.reserve(64 * 1024);
    ops.push_back(std::move(slack));

    for (auto& op : ops)
    {
        const auto estimate = ic::estimateCharge(op, wr::RESULT_RESERVE);
        const auto kind = static_cast<int>(op.kind);
        const auto id = op.id;
        {
            ic::Group group(writer->group());
            ASSERT_EQ(group.add(std::move(op)), ic::Cause::None) << "kind " << kind << " id '" << id << "'";
            const auto charged = stats("b").charge;
            EXPECT_GT(charged, wr::RESULT_RESERVE) << "kind " << kind;
            EXPECT_LE(charged, estimate) << "kind " << kind << " id '" << id << "': the estimate is below the charge";
        } // Abandoned: its reservation goes back.
        EXPECT_EQ(stats("b").charge, 0u);
    }
    closeNow(*c);
}

namespace
{
    enum class Paths
    {
        Replace,   ///< No preservation: the versioned Replace write (and the plain Index).
        OneMax,    ///< One path of 8 segments of 64 characters.
        SixteenMax ///< Sixteen such paths.
    };

    enum class RetryOn
    {
        None,      ///< ConflictPolicy::Success.
        Inherited, ///< The bucket's Retry{MAX_RETRY_ON_CONFLICT}, no onConflict on the op.
        Explicit   ///< The op's own Retry{MAX_RETRY_ON_CONFLICT}.
    };

    using ChargeCase = std::tuple<ic::Op::Kind, Paths, RetryOn>;

    ic::ConflictPolicy maxRetry()
    {
        ic::ConflictPolicy policy;
        policy.kind = ic::ConflictPolicy::Kind::Retry;
        policy.retryOnConflict = wr::MAX_RETRY_ON_CONFLICT;
        return policy;
    }

    /// The longest valid path: 8 segments of 64 characters, the first one starting with `lead` (distinct paths are
    /// never a prefix of one another).
    std::string maxPath(char lead)
    {
        std::string path;
        for (int segment = 0; segment < 8; ++segment)
        {
            path += (segment == 0 ? "" : ".") + std::string(1, lead) + std::string(63, 'z');
        }
        return path;
    }
} // namespace

class ChunkingChargeScripted
    : public ChunkingCharge
    , public ::testing::WithParamInterface<ChargeCase>
{
};

// estimateCharge(op) >= the charge the group really takes for the scripted writes: Index and IndexVersionedScript ×
// (Replace, one and sixteen paths of maximum size) × (no retry, the bucket's Retry{100}, the op's Retry{100}) × bodies
// of 16 B, 4 KiB and 256 KiB, with an `_id` that needs escaping and the widest version. Mutants: the paths left out of
// the preserving bound; the document counted once for the versioned Replace.
TEST_P(ChunkingChargeScripted, ScriptedChargeNeverBelowActual)
{
    const auto [kind, paths, retry] = GetParam();
    ASSERT_NO_FATAL_FAILURE(start());
    installSink();
    auto spec = bucketSpec("b", 8u << 20, ic::Overflow::Kind::Reject);
    if (retry == RetryOn::Inherited)
    {
        spec.onConflict = maxRetry();
    }
    auto c = client("c", {spec});
    auto writer = c->writer("b");
    ASSERT_NE(writer, nullptr);

    for (const std::size_t bodyBytes : {std::size_t {16}, std::size_t {4096}, std::size_t {256 * 1024}})
    {
        SCOPED_TRACE("body " + std::to_string(bodyBytes));
        auto op = makeOp(kind, std::string("001\"x\\") + '\x01', bodyBytes, "wazuh-states-inventory-packages");
        if (kind == ic::Op::Kind::IndexVersionedScript)
        {
            op.version = "9223372036854775807";
        }
        if (paths != Paths::Replace)
        {
            op.mode.kind = ic::WriteMode::Kind::ReplacePreserving;
            for (int i = 0; i < (paths == Paths::OneMax ? 1 : 16); ++i)
            {
                op.mode.preservedPaths.push_back(maxPath(static_cast<char>('a' + i)));
            }
        }
        if (retry == RetryOn::Explicit)
        {
            op.onConflict = maxRetry();
        }
        const auto estimate = ic::estimateCharge(op, wr::RESULT_RESERVE);
        {
            ic::Group group(writer->group());
            ASSERT_EQ(group.add(std::move(op)), ic::Cause::None) << group.lastAddReason();
            const auto charged = stats("b").charge;
            EXPECT_GT(charged, wr::RESULT_RESERVE);
            EXPECT_LE(charged, estimate) << "the estimate is below the charge";
        } // Abandoned: its reservation goes back.
        EXPECT_EQ(stats("b").charge, 0u);
    }
    EXPECT_EQ(stats("b").preservingFallbacks, 0u) << "every op went as a script";
    closeNow(*c);
}

INSTANTIATE_TEST_SUITE_P(Kinds,
                         ChunkingChargeScripted,
                         ::testing::Combine(::testing::Values(ic::Op::Kind::Index, ic::Op::Kind::IndexVersionedScript),
                                            ::testing::Values(Paths::Replace, Paths::OneMax, Paths::SixteenMax),
                                            ::testing::Values(RetryOn::None, RetryOn::Inherited, RetryOn::Explicit)),
                         [](const ::testing::TestParamInfo<ChargeCase>& info)
                         {
                             const auto kind = std::get<0>(info.param);
                             const auto paths = std::get<1>(info.param);
                             const auto retry = std::get<2>(info.param);
                             std::string name = kind == ic::Op::Kind::Index ? "Index" : "Versioned";
                             name += paths == Paths::Replace  ? "_Replace"
                                     : paths == Paths::OneMax ? "_OneMaxPath"
                                                              : "_SixteenMaxPaths";
                             name += retry == RetryOn::None        ? "_NoRetry"
                                     : retry == RetryOn::Inherited ? "_InheritedRetry"
                                                                   : "_ExplicitRetry";
                             return name;
                         });

// An Index + ReplacePreserving{wazuh.case} too large as a script for bulk.maxBytes, whose body has 64 KiB of spare
// capacity, is admitted by the real group in its plain form, charged by the body's capacity: the estimate covers that
// charge. Mutant: the estimate taking only the scripted form.
TEST_F(ChunkingCharge, FallbackForcedWithSpareCapacity)
{
    auto op = makeOp(ic::Op::Kind::Index, "001_x", 4000, "wazuh-states-a");
    op.mode.kind = ic::WriteMode::Kind::ReplacePreserving;
    op.mode.preservedPaths = {"wazuh.case"};
    const auto scripted = wireSize(op);
    op.body.reserve(64 * 1024);
    const auto capacity = op.body.capacity();
    ASSERT_GE(capacity, 64u * 1024u);

    ASSERT_NO_FATAL_FAILURE(start());
    installSink();
    auto c = client("c", {bucketSpec("b", 1u << 20, ic::Overflow::Kind::Reject, scripted - 1)});
    auto writer = c->writer("b");
    ASSERT_NE(writer, nullptr);
    const auto estimate = ic::estimateCharge(op, wr::RESULT_RESERVE);
    {
        ic::Group group(writer->group());
        ASSERT_EQ(group.add(std::move(op)), ic::Cause::None) << group.lastAddReason();
        EXPECT_EQ(stats("b").preservingFallbacks, 1u) << "admitted in its plain form";
        const auto charged = stats("b").charge;
        EXPECT_GE(charged, capacity + wr::RESULT_RESERVE) << "charged by the body's capacity";
        EXPECT_LE(charged, estimate) << "the estimate is below the fallback's charge";
    }
    EXPECT_EQ(stats("b").charge, 0u);
    closeNow(*c);
}

// estimateCharge(op) >= the charge the group really takes for a ReplacePreserving op with create values: Index and
// IndexVersionedScript (with Retry{100}) × one and sixteen paths of maximum size × a short value (its framing) and a
// 4 KiB one (above the estimate's slack), with an `_id` that needs escaping and the widest version. Mutant: the values
// left out of the estimate.
TEST_F(ChunkingCharge, CreateValueNeverBelowActual)
{
    ASSERT_NO_FATAL_FAILURE(start());
    installSink();
    auto c = client("c", {bucketSpec("b", 8u << 20, ic::Overflow::Kind::Reject)});
    auto writer = c->writer("b");
    ASSERT_NE(writer, nullptr);

    const std::string longValue = "\"" + std::string(4094, 'v') + "\"";
    ASSERT_EQ(longValue.size(), 4096u);
    for (const auto kind : {ic::Op::Kind::Index, ic::Op::Kind::IndexVersionedScript})
    {
        for (const int paths : {1, 16})
        {
            for (const std::string& value : {std::string("1"), longValue})
            {
                SCOPED_TRACE(std::string(kind == ic::Op::Kind::Index ? "Index" : "Versioned") + ", " +
                             std::to_string(paths) + " paths, value of " + std::to_string(value.size()) + " B");
                auto op = makeOp(kind, std::string("001\"x\\") + '\x01', 16, "wazuh-states-inventory-packages");
                if (kind == ic::Op::Kind::IndexVersionedScript)
                {
                    op.version = "9223372036854775807";
                    op.onConflict = maxRetry();
                    op.mode.skipUnchanged = true; // The longest frame: the skip request and the create values.
                }
                op.mode.kind = ic::WriteMode::Kind::ReplacePreserving;
                for (int i = 0; i < paths; ++i)
                {
                    op.mode.preservedPaths.push_back(maxPath(static_cast<char>('a' + i)));
                    op.mode.createValues.push_back(value);
                }
                const auto estimate = ic::estimateCharge(op, wr::RESULT_RESERVE);
                {
                    ic::Group group(writer->group());
                    ASSERT_EQ(group.add(std::move(op)), ic::Cause::None) << group.lastAddReason();
                    const auto charged = stats("b").charge;
                    EXPECT_GT(charged, wr::RESULT_RESERVE);
                    EXPECT_LE(charged, estimate) << "the estimate is below the charge";
                } // Abandoned: its reservation goes back.
                EXPECT_EQ(stats("b").charge, 0u);
            }
        }
    }
    EXPECT_EQ(stats("b").preservingFallbacks, 0u) << "every op went as a script";
    closeNow(*c);
}
