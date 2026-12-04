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

// The arithmetic invsync and VD share to cut their writes into Groups (indexer_client/chunking.hpp).
// The values are the ones both consumers pinned before the extraction. That the estimate covers the library's real
// charge is the component case ChunkingCharge.EstimateCoversRealCharge.

#include <string>

#include <gtest/gtest.h>

#include "indexer_client/chunking.hpp"

using namespace indexer_client;

namespace
{
    constexpr std::size_t MIB {1024 * 1024};
    constexpr std::uint64_t RESERVE {2048};

    Op op(Op::Kind kind, std::string index, std::string id, std::string body, std::string version = {})
    {
        Op result;
        result.kind = kind;
        result.index = std::move(index);
        result.id = std::move(id);
        result.body = std::move(body);
        result.body.shrink_to_fit();
        result.version = std::move(version);
        return result;
    }
} // namespace

TEST(ChunkingTest, ChunkCapIsFourFifthsOverTwoPerLane)
{
    EXPECT_EQ(209715U, chunkCap(1 * MIB, 2));              // 0.8 * 1 MiB / (2 * 2)
    EXPECT_EQ(13421772U, chunkCap(64 * MIB, 2));           // invsync's default inventory quota, two lanes
    EXPECT_EQ(419430U, chunkCap(1 * MIB, 1));              // one lane: an open and a pending chunk
    EXPECT_EQ(chunkCap(1 * MIB, 1), chunkCap(1 * MIB, 0)); // 0 lanes counts as one
    EXPECT_EQ(1U, chunkCap(0, 4));                         // never 0
    EXPECT_EQ(1U, chunkCap(1, 1));                         // 0.4 rounds down, floored at 1
}

TEST(ChunkingTest, EscapedSizeBound)
{
    EXPECT_EQ(0U, escapedSizeBound(""));
    EXPECT_EQ(3U, escapedSizeBound("abc"));
    EXPECT_EQ(4U, escapedSizeBound("a\"b"));     // '"' takes 2
    EXPECT_EQ(4U, escapedSizeBound("a\\b"));     // '\' takes 2
    EXPECT_EQ(8U, escapedSizeBound("a\nb"));     // a control character at most 6
    EXPECT_EQ(6U, escapedSizeBound("\x1f"));     // the last control character
    EXPECT_EQ(1U, escapedSizeBound(" "));        // 0x20 is not one
    EXPECT_EQ(1U, escapedSizeBound("\x7f"));     // nor DEL
    EXPECT_EQ(2U, escapedSizeBound("\xc3\xa9")); // UTF-8 goes as is
}

TEST(ChunkingTest, EstimateChargeByKind)
{
    const auto index = op(Op::Kind::Index, "idx", "id\"1", std::string(100, 'x'));
    // frame 64 + index 3 + id 5 + reserve + body capacity + '\n'
    EXPECT_EQ(64U + 3U + 5U + RESERVE + index.body.capacity() + 1U, estimateCharge(index, RESERVE));

    const auto remove = op(Op::Kind::Delete, "idx", "id", "ignored");
    EXPECT_EQ(64U + 3U + 2U + RESERVE, estimateCharge(remove, RESERVE)) << "a delete has no body";

    const auto versioned = op(Op::Kind::IndexVersionedScript, "idx", "id", std::string(100, 'x'), "42");
    // frame 64 + index + id + reserve + script frame 512 + version + the document twice
    EXPECT_EQ(64U + 3U + 2U + RESERVE + 512U + 2U + 200U, estimateCharge(versioned, RESERVE));

    const auto autoId = op(Op::Kind::IndexAutoId, "idx", "", std::string(10, 'x'));
    EXPECT_EQ(64U + 3U + RESERVE + autoId.body.capacity() + 1U, estimateCharge(autoId, RESERVE));
}

TEST(ChunkingTest, EstimateChargeCountsTheBodysSlack)
{
    auto withSlack = op(Op::Kind::Index, "idx", "id", "{}");
    withSlack.body.reserve(4096);
    EXPECT_GE(estimateCharge(withSlack, RESERVE), 64U + 3U + 2U + RESERVE + 4096U + 1U);
}

TEST(ChunkingTest, EstimateChargeTakesTheReserveAsGiven)
{
    const auto index = op(Op::Kind::Index, "idx", "id", "{}");
    EXPECT_EQ(estimateCharge(index, 0) + 4096U, estimateCharge(index, 4096));
}

TEST(ChunkingTest, FallbackChargeCoversSpareCapacity)
{
    // A preserving Index whose body has 64 KiB of spare capacity may be admitted as a plain `index` line, charged by
    // that capacity: the estimate takes the larger of the scripted bound and that plain charge.
    auto preserving = op(Op::Kind::Index, "idx", "id", "{}");
    preserving.mode.kind = WriteMode::Kind::ReplacePreserving;
    preserving.mode.preservedPaths = {"wazuh.case"};
    preserving.body.reserve(64 * 1024);
    const std::string plainLine = R"({"index":{"_index":"idx","_id":"id"}})"
                                  "\n";
    const auto plainCharge = plainLine.size() + preserving.body.capacity() + 1U + RESERVE;
    EXPECT_GE(estimateCharge(preserving, RESERVE), plainCharge);
    // frame 64 + index 3 + id 2 + reserve + the plain form's capacity + '\n' (above the scripted bound here)
    EXPECT_EQ(64U + 3U + 2U + RESERVE + preserving.body.capacity() + 1U, estimateCharge(preserving, RESERVE));

    // The same op without spare capacity: the scripted bound (frame 1024 + the framed path + the body once) wins.
    auto tight = op(Op::Kind::Index, "idx", "id", "{}");
    tight.mode = preserving.mode;
    EXPECT_GT(estimateCharge(tight, RESERVE), 64U + 3U + 2U + RESERVE + 1024U);
}

TEST(ChunkingTest, CreateValueEstimate)
{
    // `,"create":[` + the values + a comma between two + `]`; nothing without values.
    EXPECT_EQ(0U, createValuesSize({}));
    EXPECT_EQ(11U + 7U + 1U, createValuesSize({R"({"a":1})"}));
    EXPECT_EQ(11U + 1U + 1U + 3U + 1U, createValuesSize({"1", "[2]"}));

    // Index + {wazuh.case} with one value: frame 64 + index 3 + id 2 + reserve + preserving frame 1024 + the framed
    // path (2 + 5 + 10 + 2 = 19) + the create statement 125 + the framed value (11 + 7 + 1 = 19) + the body once (2).
    auto index = op(Op::Kind::Index, "idx", "id", "{}");
    index.mode.kind = WriteMode::Kind::ReplacePreserving;
    index.mode.preservedPaths = {"wazuh.case"};
    index.mode.createValues = {R"({"a":1})"};
    EXPECT_EQ(64U + 3U + 2U + RESERVE + 1024U + 19U + 125U + 19U + 2U, estimateCharge(index, RESERVE));
    auto withoutValues = index;
    withoutValues.mode.createValues.clear();
    EXPECT_EQ(estimateCharge(withoutValues, RESERVE) + 125U + 19U, estimateCharge(index, RESERVE));

    // IndexVersionedScript (version 42) + {a, b} with two values: + version 2, paths 2 + 6 + 6 = 14, values 17.
    auto versioned = op(Op::Kind::IndexVersionedScript, "idx", "id", "{}", "42");
    versioned.mode.kind = WriteMode::Kind::ReplacePreserving;
    versioned.mode.preservedPaths = {"a", "b"};
    versioned.mode.createValues = {"1", "[2]"};
    EXPECT_EQ(64U + 3U + 2U + RESERVE + 1024U + 2U + 14U + 125U + 17U + 2U, estimateCharge(versioned, RESERVE));

    // Index keeps the larger of the scripted bound and the plain charge: a body with 64 KiB of spare capacity.
    auto slack = index;
    slack.body.reserve(64 * 1024);
    EXPECT_EQ(64U + 3U + 2U + RESERVE + slack.body.capacity() + 1U, estimateCharge(slack, RESERVE));
}
