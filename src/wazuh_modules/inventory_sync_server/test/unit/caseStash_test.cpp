/*
 * Wazuh inventory sync server module - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "sync/caseStash.hpp"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <functional>
#include <future>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

using invsync::sync::CaseStash;
using AddResult = invsync::sync::CaseStash::AddResult;

namespace
{
    constexpr auto AGENT {"001"};
    constexpr auto OTHER_AGENT {"002"};
    constexpr auto INDEX {"wazuh-states-inventory-packages"};
    constexpr auto OTHER_INDEX {"wazuh-states-inventory-system"};
    constexpr std::chrono::hours TTL {1};

    /// What the stash charges for one entry: its fixed overhead, the three key strings and the value.
    std::size_t
    chargeOf(const std::string& agentId, const std::string& index, const std::string& id, const std::string& value)
    {
        return CaseStash::ENTRY_OVERHEAD_BYTES + agentId.size() + index.size() + id.size() + value.size();
    }

    /// One visible entry: a capture of one value, published.
    void seed(CaseStash& stash,
              const std::string& agentId,
              const std::string& index,
              const std::string& id,
              const std::string& value)
    {
        auto walk = stash.beginCapture(agentId, index);
        ASSERT_EQ(AddResult::Kept, walk.add(id, value));
        stash.invalidate(walk, true);
        stash.publish(std::move(walk));
    }
} // namespace

class CaseStashTest : public ::testing::Test
{
protected:
    using TimePoint = CaseStash::TimePoint;

    /// The fake clock every stash of this suite reads; settable from the test, throwing on demand.
    CaseStash::Clock clock()
    {
        return [this]
        {
            m_clockCalls.fetch_add(1);
            if (m_throw.load())
            {
                throw std::runtime_error {"injected clock failure"};
            }
            if (m_clockHook)
            {
                return m_clockHook();
            }
            return TimePoint {std::chrono::steady_clock::duration {m_ticks.load()}};
        };
    }

    void at(const TimePoint when)
    {
        m_ticks.store(when.time_since_epoch().count());
    }

    std::unique_ptr<CaseStash> make(const std::size_t maxBytes = 64U * 1024U * 1024U,
                                    const std::size_t maxEntryBytes = 64U * 1024U)
    {
        CaseStash::Limits limits;
        limits.maxBytes = maxBytes;
        limits.maxEntryBytes = maxEntryBytes;
        limits.ttl = TTL;
        return std::make_unique<CaseStash>(limits, clock());
    }

    const TimePoint t0 {std::chrono::hours {1000}};
    std::atomic<std::chrono::steady_clock::rep> m_ticks {t0.time_since_epoch().count()};
    std::atomic<bool> m_throw {false};
    std::atomic<int> m_clockCalls {0};
    /// When set (before any other thread runs), the clock answers what it returns instead of the ticks.
    std::function<TimePoint()> m_clockHook;
};

TEST_F(CaseStashTest, WalkEntriesInvisibleUntilPublished)
{
    auto stash = make();
    auto walk = stash->beginCapture(AGENT, INDEX);
    EXPECT_EQ(AddResult::Kept, walk.add("x", "vx"));
    EXPECT_EQ(AddResult::Kept, walk.add("y", "vy"));

    EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value());
    EXPECT_FALSE(stash->find(AGENT, INDEX, "y").has_value());
    EXPECT_EQ(0U, stash->stats().entries);
    EXPECT_EQ(chargeOf(AGENT, INDEX, "x", "vx") + chargeOf(AGENT, INDEX, "y", "vy"), stash->stats().bytes)
        << "pending entries are charged at add()";

    stash->invalidate(walk, true);
    stash->publish(std::move(walk));

    const auto x = stash->find(AGENT, INDEX, "x");
    const auto y = stash->find(AGENT, INDEX, "y");
    ASSERT_TRUE(x.has_value());
    ASSERT_TRUE(y.has_value());
    EXPECT_EQ("vx", x->value);
    EXPECT_EQ("vy", y->value);
    EXPECT_NE(x->generation, y->generation);
    EXPECT_EQ(2U, stash->stats().entries);
}

TEST_F(CaseStashTest, FindDoesNotModify)
{
    auto stash = make();
    seed(*stash, AGENT, INDEX, "x", "vx");
    const auto before = stash->stats();

    const auto first = stash->find(AGENT, INDEX, "x");
    const auto second = stash->find(AGENT, INDEX, "x");
    ASSERT_TRUE(first.has_value());
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ("vx", first->value);
    EXPECT_EQ(1U, first->generation) << "the first add of a fresh stash";
    EXPECT_EQ("vx", second->value);
    EXPECT_EQ(1U, second->generation);

    const auto after = stash->stats();
    EXPECT_EQ(before.entries, after.entries);
    EXPECT_EQ(before.bytes, after.bytes);
    EXPECT_EQ(before.expired, after.expired);
}

TEST_F(CaseStashTest, GenerationGuardsTheDrop)
{
    auto stash = make();
    seed(*stash, AGENT, INDEX, "a", "old");
    const auto old = stash->find(AGENT, INDEX, "a");
    ASSERT_TRUE(old.has_value());

    seed(*stash, AGENT, INDEX, "a", "new");
    const auto current = stash->find(AGENT, INDEX, "a");
    ASSERT_TRUE(current.has_value());
    ASSERT_NE(old->generation, current->generation);
    EXPECT_EQ(chargeOf(AGENT, INDEX, "a", "new"), stash->stats().bytes);

    stash->dropIf(AGENT, INDEX, "a", old->generation);
    const auto kept = stash->find(AGENT, INDEX, "a");
    ASSERT_TRUE(kept.has_value()) << "the old generation drops nothing";
    EXPECT_EQ("new", kept->value);
    EXPECT_EQ(chargeOf(AGENT, INDEX, "a", "new"), stash->stats().bytes);

    stash->dropIf(AGENT, INDEX, "a", current->generation);
    EXPECT_FALSE(stash->find(AGENT, INDEX, "a").has_value());
    EXPECT_EQ(0U, stash->stats().entries);
    EXPECT_EQ(0U, stash->stats().bytes) << "the charge is released with the entry";
}

TEST_F(CaseStashTest, ExpiryCountsFromCapture)
{
    auto stash = make();
    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("x", "vx"));

    at(t0 + std::chrono::minutes {10});
    stash->publish(std::move(walk));

    at(t0 + TTL - std::chrono::nanoseconds {1});
    EXPECT_TRUE(stash->find(AGENT, INDEX, "x").has_value());

    at(t0 + TTL);
    EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value()) << "the ttl counts from the add, not the publish";
    EXPECT_EQ(1U, stash->stats().entries) << "an expired entry stays until evicted";
    EXPECT_EQ(0U, stash->stats().expired);

    {
        auto next = stash->beginCapture(OTHER_AGENT, OTHER_INDEX);
    }
    const auto stats = stash->stats();
    EXPECT_EQ(0U, stats.entries);
    EXPECT_EQ(1U, stats.expired);
    EXPECT_EQ(0U, stats.bytes);
}

/// The limits production runs with: one hour, 64 MiB in all, 64 KiB per value.
TEST_F(CaseStashTest, DefaultLimits)
{
    const CaseStash::Limits limits;
    EXPECT_EQ(64U * 1024U * 1024U, limits.maxBytes);
    EXPECT_EQ(64U * 1024U, limits.maxEntryBytes);

    CaseStash stash {limits, clock()};
    auto walk = stash.beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("x", "vx"));
    EXPECT_EQ(AddResult::TooLarge, walk.add("big", std::string(64U * 1024U + 1U, 'v')));
    stash.invalidate(walk, true);
    stash.publish(std::move(walk));

    at(t0 + std::chrono::hours {1} - std::chrono::nanoseconds {1});
    EXPECT_TRUE(stash.find(AGENT, INDEX, "x").has_value()) << "held until the hour";
    at(t0 + std::chrono::hours {1});
    EXPECT_FALSE(stash.find(AGENT, INDEX, "x").has_value()) << "gone at the hour";
}

TEST_F(CaseStashTest, PressuredAddReclaimsExpired)
{
    const auto old = chargeOf(AGENT, INDEX, "old", "value-of-the-old-entry");
    auto stash = make(old);
    seed(*stash, AGENT, INDEX, "old", "value-of-the-old-entry");
    ASSERT_EQ(old, stash->stats().bytes) << "the cap is full";

    at(t0 + TTL - std::chrono::nanoseconds {1});
    auto walk = stash->beginCapture(OTHER_AGENT, INDEX);
    EXPECT_EQ(0U, stash->stats().expired) << "not expired yet when the walk began";

    at(t0 + TTL);
    EXPECT_EQ(AddResult::Kept, walk.add("new", "v"));
    const auto stats = stash->stats();
    EXPECT_EQ(1U, stats.expired);
    EXPECT_EQ(chargeOf(OTHER_AGENT, INDEX, "new", "v"), stats.bytes);
    EXPECT_LE(stats.bytes, old);
    EXPECT_FALSE(walk.lossy());
}

TEST_F(CaseStashTest, CompleteWalkKeepsCarried)
{
    auto stash = make();
    seed(*stash, AGENT, INDEX, "A", "a1");
    seed(*stash, AGENT, INDEX, "B", "b1");
    seed(*stash, AGENT, OTHER_INDEX, "C", "c1");
    const auto oldA = stash->find(AGENT, INDEX, "A");
    const auto oldB = stash->find(AGENT, INDEX, "B");
    const auto oldC = stash->find(AGENT, OTHER_INDEX, "C");
    ASSERT_TRUE(oldA.has_value());
    ASSERT_TRUE(oldB.has_value());
    ASSERT_TRUE(oldC.has_value());
    const auto expectCarried = [&](const char* when)
    {
        SCOPED_TRACE(when);
        const auto b = stash->find(AGENT, INDEX, "B");
        const auto c = stash->find(AGENT, OTHER_INDEX, "C");
        ASSERT_TRUE(b.has_value()) << "an entry the walk did not see is carried";
        ASSERT_TRUE(c.has_value());
        EXPECT_EQ("b1", b->value);
        EXPECT_EQ(oldB->generation, b->generation);
        EXPECT_EQ("c1", c->value);
        EXPECT_EQ(oldC->generation, c->generation);
    };

    at(t0 + std::chrono::minutes {5});
    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("A", "a2"));
    stash->invalidate(walk, true);

    ASSERT_TRUE(stash->find(AGENT, INDEX, "A").has_value());
    EXPECT_EQ("a1", stash->find(AGENT, INDEX, "A")->value);
    expectCarried("before publish");

    stash->publish(std::move(walk));

    const auto newA = stash->find(AGENT, INDEX, "A");
    ASSERT_TRUE(newA.has_value());
    EXPECT_EQ("a2", newA->value);
    EXPECT_GT(newA->generation, oldA->generation);
    expectCarried("after publish");

    at(t0 + TTL - std::chrono::nanoseconds {1});
    EXPECT_TRUE(stash->find(AGENT, INDEX, "B").has_value());
    at(t0 + TTL);
    EXPECT_FALSE(stash->find(AGENT, INDEX, "B").has_value()) << "publish() must not refresh a carried entry";
    EXPECT_TRUE(stash->find(AGENT, INDEX, "A").has_value()) << "the new A expires from its own add";
}

TEST_F(CaseStashTest, IncompleteOrLossyWalkDropsTheIndex)
{
    enum class Mode
    {
        Incomplete,
        TooLarge,
        Full
    };

    for (const auto mode : {Mode::Incomplete, Mode::TooLarge, Mode::Full})
    {
        SCOPED_TRACE(static_cast<int>(mode));
        constexpr std::size_t MAX_ENTRY {100};
        const auto seeded = chargeOf(AGENT, INDEX, "A", "a1") + chargeOf(AGENT, INDEX, "B", "b1") +
                            chargeOf(AGENT, OTHER_INDEX, "C", "c1");
        // Room for the new A and 60 bytes more: a value of MAX_ENTRY fits the entry limit, never the total.
        auto stash = make(seeded + chargeOf(AGENT, INDEX, "A", "a2") + 60, MAX_ENTRY);
        seed(*stash, AGENT, INDEX, "A", "a1");
        seed(*stash, AGENT, INDEX, "B", "b1");
        seed(*stash, AGENT, OTHER_INDEX, "C", "c1");

        auto walk = stash->beginCapture(AGENT, INDEX);
        ASSERT_EQ(AddResult::Kept, walk.add("A", "a2"));
        if (mode == Mode::TooLarge)
        {
            ASSERT_EQ(AddResult::TooLarge, walk.add("D", std::string(MAX_ENTRY + 1, 'd')));
        }
        else if (mode == Mode::Full)
        {
            ASSERT_EQ(AddResult::Full, walk.add("D", std::string(MAX_ENTRY, 'd')));
        }
        EXPECT_EQ(mode != Mode::Incomplete, walk.lossy());

        stash->invalidate(walk, mode != Mode::Incomplete);
        EXPECT_FALSE(stash->find(AGENT, INDEX, "A").has_value());
        EXPECT_FALSE(stash->find(AGENT, INDEX, "B").has_value());
        EXPECT_TRUE(stash->find(AGENT, OTHER_INDEX, "C").has_value()) << "another index is not touched";

        stash->publish(std::move(walk));
        const auto a = stash->find(AGENT, INDEX, "A");
        ASSERT_TRUE(a.has_value());
        EXPECT_EQ("a2", a->value);
        EXPECT_FALSE(stash->find(AGENT, INDEX, "D").has_value());
        EXPECT_EQ(chargeOf(AGENT, OTHER_INDEX, "C", "c1") + chargeOf(AGENT, INDEX, "A", "a2"), stash->stats().bytes);
    }
}

TEST_F(CaseStashTest, DuplicateAddTransitions)
{
    constexpr std::size_t MAX_BYTES {300};
    constexpr std::size_t MAX_ENTRY {500};
    const std::string small {"v1"};
    const std::string smaller {"v22"};
    const std::string tooLarge(MAX_ENTRY + 1, 't');
    const std::string full(400, 'f'); // under the entry limit, over the total

    {
        SCOPED_TRACE("kept -> kept");
        auto stash = make(MAX_BYTES, MAX_ENTRY);
        auto walk = stash->beginCapture(AGENT, INDEX);
        ASSERT_EQ(AddResult::Kept, walk.add("x", small));
        ASSERT_EQ(AddResult::Kept, walk.add("x", smaller));
        EXPECT_EQ(chargeOf(AGENT, INDEX, "x", smaller), stash->stats().bytes);
        EXPECT_FALSE(walk.lossy());
        stash->publish(std::move(walk));
        ASSERT_TRUE(stash->find(AGENT, INDEX, "x").has_value());
        EXPECT_EQ(smaller, stash->find(AGENT, INDEX, "x")->value);
        EXPECT_EQ(chargeOf(AGENT, INDEX, "x", smaller), stash->stats().bytes);
    }
    {
        SCOPED_TRACE("kept -> TooLarge");
        auto stash = make(MAX_BYTES, MAX_ENTRY);
        auto walk = stash->beginCapture(AGENT, INDEX);
        ASSERT_EQ(AddResult::Kept, walk.add("x", small));
        ASSERT_EQ(AddResult::TooLarge, walk.add("x", tooLarge));
        EXPECT_EQ(0U, stash->stats().bytes);
        EXPECT_TRUE(walk.lossy());
        stash->publish(std::move(walk));
        EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value());
        EXPECT_EQ(0U, stash->stats().entries);
        EXPECT_EQ(0U, stash->stats().bytes);
    }
    {
        SCOPED_TRACE("kept -> Full");
        auto stash = make(MAX_BYTES, MAX_ENTRY);
        auto walk = stash->beginCapture(AGENT, INDEX);
        ASSERT_EQ(AddResult::Kept, walk.add("x", small));
        ASSERT_EQ(AddResult::Full, walk.add("x", full));
        EXPECT_EQ(0U, stash->stats().bytes);
        EXPECT_TRUE(walk.lossy());
        stash->publish(std::move(walk));
        EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value());
        EXPECT_EQ(0U, stash->stats().bytes);
    }
    {
        SCOPED_TRACE("Full -> kept");
        auto stash = make(MAX_BYTES, MAX_ENTRY);
        auto walk = stash->beginCapture(AGENT, INDEX);
        ASSERT_EQ(AddResult::Full, walk.add("x", full));
        EXPECT_EQ(0U, stash->stats().bytes);
        ASSERT_EQ(AddResult::Kept, walk.add("x", small));
        EXPECT_EQ(chargeOf(AGENT, INDEX, "x", small), stash->stats().bytes);
        EXPECT_TRUE(walk.lossy()) << "a later Kept does not clear the loss";
        stash->publish(std::move(walk));
        ASSERT_TRUE(stash->find(AGENT, INDEX, "x").has_value());
        EXPECT_EQ(small, stash->find(AGENT, INDEX, "x")->value);
        EXPECT_EQ(chargeOf(AGENT, INDEX, "x", small), stash->stats().bytes);
    }
}

TEST_F(CaseStashTest, ChargeAndReplacementBoundary)
{
    constexpr std::size_t MAX_ENTRY {64};
    {
        SCOPED_TRACE("the entry limit is inclusive and limits the value alone");
        auto stash = make(64U * 1024U, MAX_ENTRY);
        auto walk = stash->beginCapture(AGENT, INDEX);
        EXPECT_EQ(AddResult::Kept, walk.add("exact", std::string(MAX_ENTRY, 'e')));
        EXPECT_EQ(AddResult::TooLarge, walk.add("over", std::string(MAX_ENTRY + 1, 'o')));
        EXPECT_EQ(chargeOf(AGENT, INDEX, "exact", std::string(MAX_ENTRY, 'e')), stash->stats().bytes);
    }

    const auto x = chargeOf(AGENT, INDEX, "X", "aaaa");
    const auto y = chargeOf(AGENT, OTHER_INDEX, "Y", "bb");
    const auto keyOfX = chargeOf(AGENT, INDEX, "X", "");
    // Beside the old X there is room for a value of MAX_ENTRY - 1 exactly; without it, for MAX_ENTRY too.
    const auto cap = x + y + keyOfX + (MAX_ENTRY - 1);
    auto stash = make(cap, MAX_ENTRY);
    seed(*stash, AGENT, INDEX, "X", "aaaa");
    seed(*stash, AGENT, OTHER_INDEX, "Y", "bb");
    EXPECT_EQ(x + y, stash->stats().bytes) << "the charge is the three key strings and the value";

    auto walk = stash->beginCapture(AGENT, INDEX);
    EXPECT_EQ(AddResult::Full, walk.add("X", std::string(MAX_ENTRY, 'n')))
        << "the visible X stays charged: a replacement must fit beside it";
    EXPECT_EQ(x + y, stash->stats().bytes);
    EXPECT_EQ(AddResult::Kept, walk.add("X", std::string(MAX_ENTRY - 1, 'n'))) << "the total limit is inclusive";
    EXPECT_EQ(cap, stash->stats().bytes);

    stash->publish(std::move(walk));
    EXPECT_EQ(cap - x, stash->stats().bytes) << "publish() releases the replaced entry's charge";
    ASSERT_TRUE(stash->find(AGENT, INDEX, "X").has_value());
    EXPECT_EQ(std::string(MAX_ENTRY - 1, 'n'), stash->find(AGENT, INDEX, "X")->value);
    EXPECT_EQ(2U, stash->stats().entries);
}

TEST_F(CaseStashTest, OversizeDoesNotEndTheWalk)
{
    auto stash = make(64U * 1024U, 10);
    auto walk = stash->beginCapture(AGENT, INDEX);
    EXPECT_EQ(AddResult::TooLarge, walk.add("big", std::string(11, 'b')));
    EXPECT_EQ(AddResult::Kept, walk.add("small", "s"));
    stash->publish(std::move(walk));
    EXPECT_TRUE(stash->find(AGENT, INDEX, "small").has_value());
    EXPECT_FALSE(stash->find(AGENT, INDEX, "big").has_value());
}

TEST_F(CaseStashTest, AbandonedWalkChangesNothing)
{
    constexpr std::size_t MAX_ENTRY {16};
    auto stash = make(64U * 1024U, MAX_ENTRY);
    seed(*stash, AGENT, INDEX, "A", "a1");
    const auto a = stash->find(AGENT, INDEX, "A");
    ASSERT_TRUE(a.has_value());
    const auto charged = stash->stats().bytes;

    {
        SCOPED_TRACE("a walk moved once and destroyed without invalidate or publish");
        auto walk = stash->beginCapture(AGENT, INDEX);
        ASSERT_EQ(AddResult::Kept, walk.add("A", "a2"));
        ASSERT_EQ(AddResult::TooLarge, walk.add("B", std::string(MAX_ENTRY + 1, 'b')));
        {
            CaseStash::Walk moved {std::move(walk)};
            EXPECT_EQ(charged + chargeOf(AGENT, INDEX, "A", "a2"), stash->stats().bytes);
        }
        EXPECT_EQ(charged, stash->stats().bytes) << "the destructor released the reservation";
    }
    EXPECT_EQ(charged, stash->stats().bytes) << "and the moved-from walk released nothing more";
    const auto after = stash->find(AGENT, INDEX, "A");
    ASSERT_TRUE(after.has_value());
    EXPECT_EQ(a->value, after->value);
    EXPECT_EQ(a->generation, after->generation);
    EXPECT_EQ(1U, stash->stats().entries);

    {
        SCOPED_TRACE("a walk outliving its stash");
        auto doomed = make();
        auto walk = doomed->beginCapture(AGENT, INDEX);
        ASSERT_EQ(AddResult::Kept, walk.add("x", "v"));
        doomed.reset();
        EXPECT_EQ(AddResult::Kept, walk.add("y", "v"));
    }

    {
        SCOPED_TRACE("a throwing clock after a kept add");
        auto walk = stash->beginCapture(AGENT, OTHER_INDEX);
        ASSERT_EQ(AddResult::Kept, walk.add("k", "kept"));
        const auto before = stash->stats();

        m_throw.store(true);
        EXPECT_THROW(walk.add("k", "replacement"), std::runtime_error);
        EXPECT_THROW(walk.add("other", "v"), std::runtime_error);
        EXPECT_THROW(stash->beginCapture(OTHER_AGENT, INDEX), std::runtime_error);
        m_throw.store(false);

        EXPECT_EQ(before.bytes, stash->stats().bytes);
        EXPECT_EQ(before.entries, stash->stats().entries);
        stash->publish(std::move(walk));
        ASSERT_TRUE(stash->find(AGENT, OTHER_INDEX, "k").has_value());
        EXPECT_EQ("kept", stash->find(AGENT, OTHER_INDEX, "k")->value) << "the failed add released nothing";
        EXPECT_FALSE(stash->find(AGENT, OTHER_INDEX, "other").has_value());
    }
}

TEST_F(CaseStashTest, WalkIdentity)
{
    auto stash = make();
    auto other = make();

    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("m", "vm"));
    CaseStash::Walk moved {std::move(walk)};
    stash->publish(std::move(moved));
    ASSERT_TRUE(stash->find(AGENT, INDEX, "m").has_value()) << "the destination's entries are visible";
    const auto before = stash->stats();

    // The moved-from source and the published destination are inert.
    EXPECT_EQ(AddResult::Full, walk.add("q", "vq"));
    EXPECT_EQ(AddResult::Full, moved.add("q", "vq"));
    stash->invalidate(walk, false);
    stash->invalidate(moved, false);
    stash->publish(std::move(walk));
    stash->publish(std::move(moved));
    EXPECT_TRUE(stash->find(AGENT, INDEX, "m").has_value());
    EXPECT_FALSE(stash->find(AGENT, INDEX, "q").has_value());
    EXPECT_EQ(before.bytes, stash->stats().bytes);
    EXPECT_EQ(before.entries, stash->stats().entries);

    // Another stash's walk changes nothing here and stays usable by its owner.
    auto foreign = other->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, foreign.add("t", "vt"));
    const auto otherBefore = other->stats();
    stash->invalidate(foreign, false);
    stash->publish(std::move(foreign));
    EXPECT_TRUE(stash->find(AGENT, INDEX, "m").has_value());
    EXPECT_FALSE(stash->find(AGENT, INDEX, "t").has_value());
    EXPECT_EQ(before.bytes, stash->stats().bytes);
    EXPECT_EQ(otherBefore.bytes, other->stats().bytes);

    EXPECT_EQ(AddResult::Kept, foreign.add("t2", "vt2"));
    other->publish(std::move(foreign));
    EXPECT_TRUE(other->find(AGENT, INDEX, "t").has_value());
    EXPECT_TRUE(other->find(AGENT, INDEX, "t2").has_value());
}

TEST_F(CaseStashTest, DropScopes)
{
    constexpr auto PREFIXED_AGENT {"0010"};
    // A neighbour of the index dropIndex() erases, whose name that index prefixes.
    const std::string prefixedIndex = std::string {OTHER_INDEX} + "-2";
    auto stash = make();
    seed(*stash, AGENT, INDEX, "x", "v");
    seed(*stash, AGENT, INDEX, "y", "v");
    seed(*stash, AGENT, OTHER_INDEX, "z", "v");
    seed(*stash, AGENT, prefixedIndex, "z", "v2");
    const auto neighbour = stash->find(AGENT, prefixedIndex, "z");
    ASSERT_TRUE(neighbour.has_value());
    seed(*stash, OTHER_AGENT, INDEX, "x", "v");
    seed(*stash, OTHER_AGENT, OTHER_INDEX, "w", "v");
    seed(*stash, PREFIXED_AGENT, INDEX, "x", "v");

    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("p", "vp"));

    stash->drop(AGENT, INDEX, "x");
    EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value());
    EXPECT_TRUE(stash->find(AGENT, INDEX, "y").has_value());
    EXPECT_TRUE(stash->find(OTHER_AGENT, INDEX, "x").has_value());
    EXPECT_EQ(6U, stash->stats().entries);

    stash->dropIndex(AGENT, OTHER_INDEX);
    EXPECT_FALSE(stash->find(AGENT, OTHER_INDEX, "z").has_value());
    const auto kept = stash->find(AGENT, prefixedIndex, "z");
    ASSERT_TRUE(kept.has_value()) << "an index the name prefixes is another";
    EXPECT_EQ("v2", kept->value);
    EXPECT_EQ(neighbour->generation, kept->generation);
    EXPECT_TRUE(stash->find(AGENT, INDEX, "y").has_value());
    EXPECT_TRUE(stash->find(OTHER_AGENT, OTHER_INDEX, "w").has_value());
    EXPECT_EQ(5U, stash->stats().entries);
    EXPECT_EQ(chargeOf(AGENT, INDEX, "y", "v") + chargeOf(AGENT, prefixedIndex, "z", "v2") +
                  chargeOf(OTHER_AGENT, INDEX, "x", "v") + chargeOf(OTHER_AGENT, OTHER_INDEX, "w", "v") +
                  chargeOf(PREFIXED_AGENT, INDEX, "x", "v") + chargeOf(AGENT, INDEX, "p", "vp"),
              stash->stats().bytes)
        << "the neighbour's charge is still counted";

    stash->dropAgent(OTHER_AGENT);
    EXPECT_FALSE(stash->find(OTHER_AGENT, INDEX, "x").has_value());
    EXPECT_FALSE(stash->find(OTHER_AGENT, OTHER_INDEX, "w").has_value());
    EXPECT_TRUE(stash->find(AGENT, INDEX, "y").has_value());
    EXPECT_EQ(3U, stash->stats().entries);

    stash->dropAgent(AGENT);
    EXPECT_FALSE(stash->find(AGENT, INDEX, "y").has_value());
    EXPECT_FALSE(stash->find(AGENT, prefixedIndex, "z").has_value());
    EXPECT_TRUE(stash->find(PREFIXED_AGENT, INDEX, "x").has_value()) << "an agent the id prefixes is another";
    EXPECT_EQ(1U, stash->stats().entries);

    stash->clear();
    EXPECT_EQ(0U, stash->stats().entries);
    EXPECT_EQ(chargeOf(AGENT, INDEX, "p", "vp"), stash->stats().bytes) << "no scope touches a walk";

    stash->publish(std::move(walk));
    ASSERT_TRUE(stash->find(AGENT, INDEX, "p").has_value());
    EXPECT_EQ(chargeOf(AGENT, INDEX, "p", "vp"), stash->stats().bytes);
}

TEST_F(CaseStashTest, ClearKeepsGenerations)
{
    auto stash = make();
    seed(*stash, AGENT, INDEX, "a", "v");
    seed(*stash, AGENT, INDEX, "e", "v");
    const auto first = stash->find(AGENT, INDEX, "a")->generation;
    const auto second = stash->find(AGENT, INDEX, "e")->generation;

    at(t0 + TTL);
    {
        auto evicting = stash->beginCapture(OTHER_AGENT, INDEX);
    }
    ASSERT_EQ(2U, stash->stats().expired);

    seed(*stash, AGENT, INDEX, "b", "v");
    stash->clear();
    EXPECT_EQ(0U, stash->stats().entries);
    EXPECT_EQ(0U, stash->stats().bytes);
    EXPECT_EQ(2U, stash->stats().expired) << "clear() keeps the eviction count";

    seed(*stash, AGENT, INDEX, "a", "v");
    const auto later = stash->find(AGENT, INDEX, "a");
    ASSERT_TRUE(later.has_value());
    EXPECT_GT(later->generation, first);
    EXPECT_GT(later->generation, second) << "clear() does not reset the generation counter";
}

TEST_F(CaseStashTest, ConcurrentAddsNeverExceedTheCap)
{
    // Part 1: one slot left and two walks racing for it on one barrier.
    const auto slot = chargeOf("a01", INDEX, "id", "v");
    const auto filler = chargeOf("f00", INDEX, "fill", "x");
    const auto cap = filler + slot + (slot - 1);
    for (int round = 0; round < 200; ++round)
    {
        auto stash = make(cap);
        seed(*stash, "f00", INDEX, "fill", "x");
        auto first = stash->beginCapture("a01", INDEX);
        auto second = stash->beginCapture("a02", INDEX);

        std::atomic<int> arrived {0};
        AddResult results[2] {AddResult::TooLarge, AddResult::TooLarge};
        const auto race = [&arrived, &results](CaseStash::Walk& walk, const int index)
        {
            arrived.fetch_add(1);
            while (arrived.load() < 2)
            {
            }
            results[index] = walk.add("id", "v");
        };
        std::thread one {race, std::ref(first), 0};
        std::thread two {race, std::ref(second), 1};
        one.join();
        two.join();

        const int kept = (results[0] == AddResult::Kept ? 1 : 0) + (results[1] == AddResult::Kept ? 1 : 0);
        ASSERT_EQ(1, kept) << "round " << round;
        ASSERT_LE(stash->stats().bytes, cap) << "round " << round;
        ASSERT_EQ(filler + slot, stash->stats().bytes) << "round " << round;
    }

    // Part 2: 8 walks x 4000 small adds against a cap worth 1000 of them, sampled while they run.
    constexpr int THREADS {8};
    constexpr int ADDS {4000};
    const auto each = chargeOf("t00", INDEX, "i0000", "v");
    const auto bigCap = 1000 * each;
    auto stash = make(bigCap);

    std::vector<CaseStash::Walk> walks;
    walks.reserve(THREADS);
    for (int t = 0; t < THREADS; ++t)
    {
        char agent[8];
        std::snprintf(agent, sizeof(agent), "t%02d", t);
        walks.push_back(stash->beginCapture(agent, INDEX));
    }

    std::atomic<bool> go {false};
    std::atomic<bool> done {false};
    std::atomic<bool> overCap {false};
    std::vector<std::size_t> keptBytes(THREADS, 0);
    std::vector<std::thread> workers;
    for (int t = 0; t < THREADS; ++t)
    {
        workers.emplace_back(
            [&, t]
            {
                while (!go.load())
                {
                }
                for (int i = 0; i < ADDS; ++i)
                {
                    char id[8];
                    std::snprintf(id, sizeof(id), "i%04d", i);
                    if (walks[t].add(id, "v") == AddResult::Kept)
                    {
                        keptBytes[t] += each;
                    }
                }
            });
    }
    std::thread sampler {[&]
                         {
                             while (!done.load())
                             {
                                 if (stash->stats().bytes > bigCap)
                                 {
                                     overCap.store(true);
                                 }
                             }
                         }};
    go.store(true);
    for (auto& worker : workers)
    {
        worker.join();
    }
    done.store(true);
    sampler.join();

    EXPECT_FALSE(overCap.load()) << "a sample saw the total over the cap";
    const auto last = stash->stats();
    EXPECT_LE(last.bytes, bigCap);
    std::size_t sum {0};
    for (const auto bytes : keptBytes)
    {
        sum += bytes;
    }
    EXPECT_EQ(sum, last.bytes) << "every kept charge, and only those, is in the total";
    EXPECT_EQ(bigCap, last.bytes) << "the cap was filled exactly";
    walks.clear();
    EXPECT_EQ(0U, stash->stats().bytes);
}

TEST_F(CaseStashTest, ExpiredPendingIsNeverFound)
{
    auto stash = make();
    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("x", "vx"));
    const auto charge = chargeOf(AGENT, INDEX, "x", "vx");

    // The ttl passes while the entry is still pending: publish() makes it visible already expired.
    at(t0 + TTL);
    stash->publish(std::move(walk));
    EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value());
    auto stats = stash->stats();
    EXPECT_EQ(1U, stats.entries) << "visible, expired, not yet evicted";
    EXPECT_EQ(charge, stats.bytes);
    EXPECT_EQ(0U, stats.expired);

    at(t0 + TTL + std::chrono::minutes {1});
    EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value());
    EXPECT_EQ(charge, stash->stats().bytes);

    {
        auto evicting = stash->beginCapture(OTHER_AGENT, OTHER_INDEX);
    }
    stats = stash->stats();
    EXPECT_EQ(0U, stats.entries) << "publish() lowered the earliest expiry, so the next capture scans";
    EXPECT_EQ(0U, stats.bytes);
    EXPECT_EQ(1U, stats.expired);
}

TEST_F(CaseStashTest, GenerationsFollowTheAddOrder)
{
    auto stash = make();
    auto first = stash->beginCapture(AGENT, INDEX);
    auto second = stash->beginCapture(AGENT, OTHER_INDEX);
    ASSERT_EQ(AddResult::Kept, first.add("a", "va"));
    ASSERT_EQ(AddResult::Kept, second.add("b", "vb"));

    // Published in the reverse order of the adds.
    stash->publish(std::move(second));
    stash->publish(std::move(first));

    const auto a = stash->find(AGENT, INDEX, "a");
    const auto b = stash->find(AGENT, OTHER_INDEX, "b");
    ASSERT_TRUE(a.has_value());
    ASSERT_TRUE(b.has_value());
    EXPECT_EQ(1U, a->generation) << "generations are assigned at add(), not at publish()";
    EXPECT_EQ(2U, b->generation);
}

TEST_F(CaseStashTest, InvalidateAndPublishCallNoClock)
{
    constexpr std::size_t MAX_ENTRY {16};
    auto stash = make(64U * 1024U, MAX_ENTRY);
    seed(*stash, AGENT, INDEX, "A", "a1");
    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("B", "b1"));
    ASSERT_EQ(AddResult::TooLarge, walk.add("C", std::string(MAX_ENTRY + 1, 'c')));

    const auto calls = m_clockCalls.load();
    stash->invalidate(walk, true);
    stash->invalidate(walk, false);
    stash->publish(std::move(walk));
    EXPECT_EQ(calls, m_clockCalls.load());

    EXPECT_FALSE(stash->find(AGENT, INDEX, "A").has_value()) << "the lossy walk dropped the index";
    ASSERT_TRUE(stash->find(AGENT, INDEX, "B").has_value());
}

TEST_F(CaseStashTest, InvalidateKeepsPrefixNeighbours)
{
    const std::string index {INDEX};
    const std::string prefixedIndex = index + "-2";
    const std::string shorterIndex = index.substr(0, index.size() - 1);
    auto stash = make();
    seed(*stash, AGENT, INDEX, "x", "v");
    seed(*stash, AGENT, INDEX, "y", "v");
    seed(*stash, AGENT, prefixedIndex, "x", "v");
    seed(*stash, AGENT, shorterIndex, "x", "v");
    seed(*stash, "0010", INDEX, "x", "v");
    seed(*stash, "00", INDEX, "x", "v");

    auto walk = stash->beginCapture(AGENT, INDEX);
    stash->invalidate(walk, false);
    EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value());
    EXPECT_FALSE(stash->find(AGENT, INDEX, "y").has_value());
    EXPECT_TRUE(stash->find(AGENT, prefixedIndex, "x").has_value()) << "an index the name prefixes is another";
    EXPECT_TRUE(stash->find(AGENT, shorterIndex, "x").has_value()) << "an index that prefixes the name is another";
    EXPECT_TRUE(stash->find("0010", INDEX, "x").has_value()) << "an agent the id prefixes is another";
    EXPECT_TRUE(stash->find("00", INDEX, "x").has_value()) << "an agent that prefixes the id is another";
    EXPECT_EQ(4U, stash->stats().entries);
    stash->publish(std::move(walk));
}

TEST_F(CaseStashTest, FindNeverSeesAnEntryPublishedAfterItsClockRead)
{
    auto stash = make();
    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("x", "vx"));
    const auto expiry = t0 + TTL;

    std::mutex mutex;
    std::condition_variable cv;
    bool go {false};
    bool published {false};
    // Advances the clock past the expiry and publishes, once released.
    std::thread publisher {[&]
                           {
                               {
                                   std::unique_lock<std::mutex> lock(mutex);
                                   cv.wait(lock, [&] { return go; });
                               }
                               at(expiry);
                               stash->publish(std::move(walk));
                               {
                                   std::lock_guard<std::mutex> lock(mutex);
                                   published = true;
                               }
                               cv.notify_all();
                           }};
    const auto release = [&]
    {
        {
            std::lock_guard<std::mutex> lock(mutex);
            go = true;
        }
        cv.notify_all();
    };

    // The clock read by find(): it lets the publisher run and gives it 200 ms to finish, then answers a time
    // before the expiry. Read under the stash's lock, the publish cannot finish inside that wait.
    const auto finder = std::this_thread::get_id();
    m_clockHook = [&]
    {
        if (std::this_thread::get_id() == finder)
        {
            release();
            std::unique_lock<std::mutex> lock(mutex);
            cv.wait_for(lock, std::chrono::milliseconds {200}, [&] { return published; });
        }
        return expiry - std::chrono::nanoseconds {1};
    };
    const auto found = stash->find(AGENT, INDEX, "x");
    m_clockHook = nullptr;
    release();
    publisher.join();

    EXPECT_FALSE(found.has_value()) << "the lookup read the clock before the entry became visible";
    EXPECT_EQ(1U, stash->stats().entries) << "published, so visible";
    EXPECT_FALSE(stash->find(AGENT, INDEX, "x").has_value()) << "and already expired";
}

TEST_F(CaseStashTest, EvictionBoundSurvivesAPartialSweep)
{
    auto stash = make();
    seed(*stash, AGENT, INDEX, "first", "v1");
    const auto later = std::chrono::minutes {10};
    at(t0 + later);
    seed(*stash, AGENT, INDEX, "second", "v2");

    at(t0 + TTL);
    {
        auto sweep = stash->beginCapture(OTHER_AGENT, OTHER_INDEX);
    }
    auto stats = stash->stats();
    EXPECT_EQ(1U, stats.entries);
    EXPECT_EQ(chargeOf(AGENT, INDEX, "second", "v2"), stats.bytes);
    EXPECT_EQ(1U, stats.expired);
    EXPECT_TRUE(stash->find(AGENT, INDEX, "second").has_value());

    at(t0 + later + TTL);
    {
        auto sweep = stash->beginCapture(OTHER_AGENT, OTHER_INDEX);
    }
    stats = stash->stats();
    EXPECT_EQ(0U, stats.entries) << "the partial sweep kept the survivor's expiry as the bound";
    EXPECT_EQ(0U, stats.bytes);
    EXPECT_EQ(2U, stats.expired);
}

TEST_F(CaseStashTest, MovedLossyWalkStaysLossy)
{
    constexpr std::size_t MAX_ENTRY {16};
    auto stash = make(64U * 1024U, MAX_ENTRY);
    seed(*stash, AGENT, INDEX, "A", "a1");

    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("B", "b1"));
    ASSERT_EQ(AddResult::TooLarge, walk.add("C", std::string(MAX_ENTRY + 1, 'c')));
    CaseStash::Walk moved {std::move(walk)};
    EXPECT_TRUE(moved.lossy());

    stash->invalidate(moved, true);
    EXPECT_FALSE(stash->find(AGENT, INDEX, "A").has_value()) << "the loss moved with the walk";

    stash->publish(std::move(moved));
    const auto b = stash->find(AGENT, INDEX, "B");
    ASSERT_TRUE(b.has_value());
    EXPECT_EQ("b1", b->value);
    EXPECT_EQ(2U, b->generation) << "A took generation 1";
    EXPECT_FALSE(stash->find(AGENT, INDEX, "C").has_value());
}

TEST_F(CaseStashTest, ExpirySaturatesAtTheClockMaximum)
{
    CaseStash::Limits limits;
    limits.ttl = std::chrono::steady_clock::duration::max();
    CaseStash stash {limits, clock()};
    seed(stash, AGENT, INDEX, "x", "vx");

    at(TimePoint::max() - std::chrono::steady_clock::duration {1});
    ASSERT_TRUE(stash.find(AGENT, INDEX, "x").has_value()) << "the expiry saturates instead of wrapping";
    EXPECT_EQ("vx", stash.find(AGENT, INDEX, "x")->value);
    {
        auto sweep = stash.beginCapture(OTHER_AGENT, OTHER_INDEX);
    }
    EXPECT_EQ(1U, stash.stats().entries);
    EXPECT_EQ(0U, stash.stats().expired);

    at(TimePoint::max());
    EXPECT_FALSE(stash.find(AGENT, INDEX, "x").has_value()) << "a saturated entry expires at the clock's maximum";
}

TEST_F(CaseStashTest, NonPositiveTtlIsNeverFound)
{
    for (const auto ttl : {std::chrono::steady_clock::duration::zero(), std::chrono::steady_clock::duration {-1}})
    {
        SCOPED_TRACE(ttl.count());
        CaseStash::Limits limits;
        limits.ttl = ttl;
        CaseStash stash {limits, clock()};
        at(TimePoint::min());

        auto walk = stash.beginCapture(AGENT, INDEX);
        ASSERT_EQ(AddResult::Kept, walk.add("x", "vx"));
        stash.publish(std::move(walk));
        EXPECT_FALSE(stash.find(AGENT, INDEX, "x").has_value()) << "expires at its own add";
        EXPECT_EQ(1U, stash.stats().entries);
        EXPECT_EQ(chargeOf(AGENT, INDEX, "x", "vx"), stash.stats().bytes);

        {
            auto sweep = stash.beginCapture(OTHER_AGENT, OTHER_INDEX);
        }
        EXPECT_EQ(0U, stash.stats().entries);
        EXPECT_EQ(0U, stash.stats().bytes);
        EXPECT_EQ(1U, stash.stats().expired);
    }
}

/// The callback of publishStats() runs under the stash's lock: while it is held inside the callback, a stats() call on
/// another thread (started only once the callback is in) cannot complete; it does once the callback returns.
TEST_F(CaseStashTest, PublishStatsRunsUnderTheLock)
{
    CaseStash stash;
    auto walk = stash.beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("doc", R"({"k":1})"));
    stash.publish(std::move(walk));

    std::promise<void> inside;
    std::promise<void> release;
    auto released = release.get_future().share();
    std::promise<CaseStash::Stats> probed;
    auto probe = probed.get_future();
    CaseStash::Stats seen;
    std::thread publisher;
    std::thread prober;
    std::once_flag releasedOnce;
    const auto openAndJoin = [&]
    {
        std::call_once(releasedOnce, [&] { release.set_value(); });
        for (auto* thread : {&publisher, &prober})
        {
            if (thread->joinable())
            {
                thread->join();
            }
        }
    };
    // Releases the callback and joins both threads on every exit, a failed assertion included.
    struct OnExit
    {
        std::function<void()> run;
        ~OnExit()
        {
            run();
        }
    } const joined {openAndJoin};

    publisher = std::thread {[&]
                             {
                                 stash.publishStats(
                                     [&](const CaseStash::Stats& stats)
                                     {
                                         seen = stats;
                                         inside.set_value();
                                         released.wait();
                                     });
                             }};
    ASSERT_EQ(std::future_status::ready, inside.get_future().wait_for(std::chrono::seconds {5}))
        << "the callback never ran";

    prober = std::thread {[&] { probed.set_value(stash.stats()); }};
    EXPECT_EQ(std::future_status::timeout, probe.wait_for(std::chrono::milliseconds {200}))
        << "stats() completed while the callback held the lock";

    openAndJoin();
    ASSERT_EQ(std::future_status::ready, probe.wait_for(std::chrono::seconds {5}))
        << "stats() never completed after the callback returned";
    const auto after = probe.get();
    EXPECT_EQ(1U, seen.entries);
    EXPECT_EQ(after.bytes, seen.bytes);
    EXPECT_EQ(0U, seen.expired);
}

TEST_F(CaseStashTest, EmptyFollowsVisibleEntries)
{
    auto stash = make();
    EXPECT_TRUE(stash->empty());

    // A pending walk does not count; its publish does.
    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("x", "vx"));
    EXPECT_TRUE(stash->empty()) << "an entry held by a walk is not visible";
    stash->invalidate(walk, true);
    stash->publish(std::move(walk));
    EXPECT_FALSE(stash->empty());

    // A replacement keeps one visible entry.
    seed(*stash, AGENT, INDEX, "x", "vx2");
    EXPECT_FALSE(stash->empty());
    ASSERT_EQ(1U, stash->stats().entries);

    // drop
    stash->drop(AGENT, INDEX, "x");
    EXPECT_TRUE(stash->empty());

    // dropIf: a stale generation keeps it, the current one erases it.
    seed(*stash, AGENT, INDEX, "y", "vy");
    const auto found = stash->find(AGENT, INDEX, "y");
    ASSERT_TRUE(found.has_value());
    stash->dropIf(AGENT, INDEX, "y", found->generation + 1);
    EXPECT_FALSE(stash->empty());
    stash->dropIf(AGENT, INDEX, "y", found->generation);
    EXPECT_TRUE(stash->empty());

    // dropIndex and dropAgent
    seed(*stash, AGENT, INDEX, "a", "va");
    stash->dropIndex(AGENT, OTHER_INDEX);
    EXPECT_FALSE(stash->empty());
    stash->dropIndex(AGENT, INDEX);
    EXPECT_TRUE(stash->empty());
    seed(*stash, OTHER_AGENT, INDEX, "b", "vb");
    stash->dropAgent(AGENT);
    EXPECT_FALSE(stash->empty());
    stash->dropAgent(OTHER_AGENT);
    EXPECT_TRUE(stash->empty());

    // An invalidate that erases the last entry.
    seed(*stash, AGENT, INDEX, "c", "vc");
    {
        auto lossy = stash->beginCapture(AGENT, INDEX);
        EXPECT_FALSE(stash->empty()) << "a walk that holds nothing changes nothing";
        stash->invalidate(lossy, false);
        EXPECT_TRUE(stash->empty());
        stash->publish(std::move(lossy));
        EXPECT_TRUE(stash->empty()) << "a walk that held nothing publishes nothing";
    }

    // Expired and not yet evicted still counts; the eviction of the last entry empties it.
    seed(*stash, AGENT, INDEX, "d", "vd");
    at(t0 + TTL);
    EXPECT_FALSE(stash->find(AGENT, INDEX, "d").has_value());
    EXPECT_FALSE(stash->empty()) << "an expired entry counts until it is evicted";
    {
        auto evicting = stash->beginCapture(OTHER_AGENT, OTHER_INDEX);
        EXPECT_TRUE(stash->empty()) << "beginCapture() evicted the last entry";
        EXPECT_EQ(1U, stash->stats().expired);
    }

    // clear
    seed(*stash, AGENT, INDEX, "e", "ve");
    seed(*stash, OTHER_AGENT, INDEX, "f", "vf");
    EXPECT_FALSE(stash->empty());
    stash->clear();
    EXPECT_TRUE(stash->empty());
}

// Two walks may publish in the opposite order of their captures. The visible entries stay in the order of their
// expiries, so a sweep evicts what has expired and nothing else. Mutants: an entry published late is placed as the
// newest (the sweep stops at the entry before it and leaves it behind); the sweep takes the oldest published first.
TEST_F(CaseStashTest, EvictionFollowsExpiryWhateverThePublishOrder)
{
    auto stash = make();
    auto early = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, early.add("a", "va"));
    const auto later = std::chrono::minutes {10};
    at(t0 + later);
    auto late = stash->beginCapture(OTHER_AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, late.add("b", "vb"));
    at(t0 + 2 * later);
    ASSERT_EQ(AddResult::Kept, early.add("c", "vc"));

    stash->publish(std::move(late));
    stash->publish(std::move(early));
    ASSERT_EQ(3U, stash->stats().entries);

    at(t0 + TTL);
    EXPECT_EQ(1U, stash->evictExpired()) << "only `a` has expired";
    EXPECT_FALSE(stash->find(AGENT, INDEX, "a").has_value());
    EXPECT_TRUE(stash->find(OTHER_AGENT, INDEX, "b").has_value());
    EXPECT_TRUE(stash->find(AGENT, INDEX, "c").has_value());
    EXPECT_EQ(chargeOf(OTHER_AGENT, INDEX, "b", "vb") + chargeOf(AGENT, INDEX, "c", "vc"), stash->stats().bytes);

    at(t0 + later + TTL);
    EXPECT_EQ(1U, stash->evictExpired()) << "then `b`, published first and captured second";
    EXPECT_TRUE(stash->find(AGENT, INDEX, "c").has_value());

    at(t0 + 2 * later + TTL);
    EXPECT_EQ(1U, stash->evictExpired());
    const auto stats = stash->stats();
    EXPECT_EQ(0U, stats.entries);
    EXPECT_EQ(0U, stats.bytes);
    EXPECT_EQ(3U, stats.expired);
    EXPECT_TRUE(stash->empty());
}

// evictExpired() is the sweep a caller runs outside a capture: it reads the clock once, evicts what has expired, says
// how many and leaves the stash empty when that was all. With nothing expired it changes nothing, and a throwing
// clock leaves everything as it was. Mutants: the count not returned; the eviction not counted in `expired`; empty()
// not following the sweep.
TEST_F(CaseStashTest, EvictExpiredSweepsOutsideACapture)
{
    auto stash = make();
    EXPECT_EQ(0U, stash->evictExpired()) << "an empty stash";
    seed(*stash, AGENT, INDEX, "x", "vx");
    seed(*stash, AGENT, OTHER_INDEX, "y", "vy");

    at(t0 + TTL - std::chrono::nanoseconds {1});
    const auto calls = m_clockCalls.load();
    EXPECT_EQ(0U, stash->evictExpired()) << "one tick before the expiry";
    EXPECT_EQ(calls + 1, m_clockCalls.load()) << "one clock read";
    EXPECT_EQ(2U, stash->stats().entries);

    at(t0 + TTL);
    m_throw.store(true);
    EXPECT_THROW(stash->evictExpired(), std::runtime_error);
    m_throw.store(false);
    EXPECT_EQ(2U, stash->stats().entries) << "a throwing clock evicts nothing";
    EXPECT_FALSE(stash->empty());

    EXPECT_EQ(2U, stash->evictExpired()) << "the expiry instant is inclusive";
    const auto stats = stash->stats();
    EXPECT_EQ(0U, stats.entries);
    EXPECT_EQ(0U, stats.bytes);
    EXPECT_EQ(2U, stats.expired);
    EXPECT_TRUE(stash->empty());
    EXPECT_EQ(0U, stash->evictExpired());
}

// Every way an entry leaves the visible ones -- a drop of the oldest, of one in the middle and of the newest, a drop
// by generation, the drop of an index, a replacement by a later capture -- leaves the rest in expiry order: each later
// sweep evicts exactly what has expired. Mutants: an erased entry left linked (the sweep would follow a dead link);
// a replacement placed where the entry it replaces was.
TEST_F(CaseStashTest, DropsAndReplacementsKeepTheExpiryOrder)
{
    auto stash = make();
    const auto step = std::chrono::minutes {1};
    const std::vector<std::string> ids {"a", "b", "c", "d", "e", "f", "g"};
    for (std::size_t i = 0; i < ids.size(); ++i)
    {
        at(t0 + i * step);
        seed(*stash, AGENT, i == 5 ? OTHER_INDEX : INDEX, ids[i], "v");
    }

    stash->drop(AGENT, INDEX, "a");
    stash->drop(AGENT, INDEX, "d");
    stash->drop(AGENT, INDEX, "g");
    const auto generation = stash->find(AGENT, INDEX, "c")->generation;
    stash->dropIf(AGENT, INDEX, "c", generation + 1);
    EXPECT_TRUE(stash->find(AGENT, INDEX, "c").has_value()) << "another generation: kept";
    stash->dropIndex(AGENT, OTHER_INDEX);
    ASSERT_EQ(3U, stash->stats().entries) << "b, c and e are left";

    // `b` is captured again: its new entry is the newest of all, and the old one leaves the order.
    at(t0 + 30 * step);
    seed(*stash, AGENT, INDEX, "b", "v2");
    ASSERT_EQ(3U, stash->stats().entries);

    at(t0 + 1 * step + TTL);
    EXPECT_EQ(0U, stash->evictExpired()) << "the replaced `b` no longer expires at its first instant";
    at(t0 + 2 * step + TTL);
    EXPECT_EQ(1U, stash->evictExpired());
    EXPECT_FALSE(stash->find(AGENT, INDEX, "c").has_value());
    at(t0 + 4 * step + TTL);
    EXPECT_EQ(1U, stash->evictExpired());
    EXPECT_FALSE(stash->find(AGENT, INDEX, "e").has_value());
    EXPECT_EQ("v2", stash->find(AGENT, INDEX, "b")->value);
    at(t0 + 30 * step + TTL);
    EXPECT_EQ(1U, stash->evictExpired());
    const auto stats = stash->stats();
    EXPECT_EQ(0U, stats.entries);
    EXPECT_EQ(0U, stats.bytes);
    EXPECT_EQ(3U, stats.expired);
}

// A walk's own entries leave its order too: an id added twice keeps the later value only, and a rejected add releases
// what the walk held for the id. What is published afterwards expires in the order of the adds that were kept.
// Mutants: the replaced or rejected pending entry left linked in the walk.
TEST_F(CaseStashTest, WalkReplacementsAndRejectionsKeepItsOrder)
{
    auto stash = make(64U * 1024U * 1024U, 8);
    const auto step = std::chrono::minutes {1};
    auto walk = stash->beginCapture(AGENT, INDEX);
    ASSERT_EQ(AddResult::Kept, walk.add("a", "v"));
    at(t0 + step);
    ASSERT_EQ(AddResult::Kept, walk.add("b", "v"));
    at(t0 + 2 * step);
    ASSERT_EQ(AddResult::Kept, walk.add("c", "v"));
    at(t0 + 3 * step);
    ASSERT_EQ(AddResult::Kept, walk.add("a", "v2")) << "`a` is now the newest";
    at(t0 + 4 * step);
    ASSERT_EQ(AddResult::TooLarge, walk.add("b", std::string(9, 'x'))) << "and `b` is no longer held";
    stash->publish(std::move(walk));
    ASSERT_EQ(2U, stash->stats().entries);
    EXPECT_FALSE(stash->find(AGENT, INDEX, "b").has_value());

    at(t0 + 2 * step + TTL);
    EXPECT_EQ(1U, stash->evictExpired()) << "`c`, the oldest add that was kept";
    EXPECT_EQ("v2", stash->find(AGENT, INDEX, "a")->value);
    at(t0 + 3 * step + TTL);
    EXPECT_EQ(1U, stash->evictExpired());
    EXPECT_EQ(0U, stash->stats().bytes);
    EXPECT_TRUE(stash->empty());
}

// The same sequence of captures, publications in any order, drops and sweeps, run against a plain model of what must
// be visible: after every sweep the stash holds exactly the entries the model has not expired, and charges exactly
// their bytes. The sequence is fixed (a seeded generator).
TEST_F(CaseStashTest, RandomSequenceMatchesTheModel)
{
    struct Kept
    {
        std::string value;
        TimePoint expiry;
    };
    using ModelKey = std::tuple<std::string, std::string, std::string>;
    auto stash = make();
    std::map<ModelKey, Kept> model;
    std::mt19937 random {20261218U};
    const auto pick = [&random](const std::size_t below)
    {
        return static_cast<std::size_t>(random() % below);
    };
    const std::vector<std::string> agents {AGENT, OTHER_AGENT};
    const std::vector<std::string> indices {INDEX, OTHER_INDEX};
    auto now = t0;
    std::uint64_t evictedByModel {0};
    std::uint64_t expiredAtStart {0};

    for (int round = 0; round < 300; ++round)
    {
        // Up to three captures at once, each of its own (agent, index), filled in interleaved steps.
        struct Open
        {
            std::string agent;
            std::string index;
            CaseStash::Walk walk;
            std::map<std::string, Kept> pending;
        };
        std::vector<std::unique_ptr<Open>> open;
        for (std::size_t slot = 0; slot < 4; ++slot)
        {
            if (pick(2) == 0)
            {
                const auto& agent = agents[slot / 2];
                const auto& index = indices[slot % 2];
                open.push_back(std::unique_ptr<Open> {new Open {agent, index, stash->beginCapture(agent, index), {}}});
            }
        }
        // beginCapture() swept at `now`.
        for (auto it = model.begin(); it != model.end();)
        {
            if (it->second.expiry <= now)
            {
                ++evictedByModel;
                it = model.erase(it);
            }
            else
            {
                ++it;
            }
        }
        for (int add = 0; add < 12 && !open.empty(); ++add)
        {
            now += std::chrono::minutes {static_cast<int>(pick(4))};
            at(now);
            auto& capture = *open[pick(open.size())];
            const auto id = "id" + std::to_string(pick(9));
            const auto value = "v" + std::to_string(round) + "-" + std::to_string(add);
            ASSERT_EQ(AddResult::Kept, capture.walk.add(id, value));
            capture.pending[id] = Kept {value, now + TTL};
        }
        while (!open.empty())
        {
            const auto which = pick(open.size());
            auto& capture = *open[which];
            stash->invalidate(capture.walk, true);
            stash->publish(std::move(capture.walk));
            for (auto& [id, kept] : capture.pending)
            {
                model[ModelKey {capture.agent, capture.index, id}] = std::move(kept);
            }
            open.erase(open.begin() + static_cast<std::ptrdiff_t>(which));
        }
        if (!model.empty() && pick(3) == 0)
        {
            auto victim = model.begin();
            std::advance(victim, static_cast<std::ptrdiff_t>(pick(model.size())));
            stash->drop(std::get<0>(victim->first), std::get<1>(victim->first), std::get<2>(victim->first));
            model.erase(victim);
        }

        now += std::chrono::minutes {static_cast<int>(pick(40))};
        at(now);
        std::size_t due {0};
        for (auto it = model.begin(); it != model.end();)
        {
            if (it->second.expiry <= now)
            {
                ++due;
                it = model.erase(it);
            }
            else
            {
                ++it;
            }
        }
        evictedByModel += due;
        ASSERT_EQ(due, stash->evictExpired()) << "round " << round;

        std::size_t bytes {0};
        for (const auto& [key, kept] : model)
        {
            const auto found = stash->find(std::get<0>(key), std::get<1>(key), std::get<2>(key));
            ASSERT_TRUE(found.has_value()) << "round " << round << ", id " << std::get<2>(key);
            ASSERT_EQ(kept.value, found->value) << "round " << round;
            bytes += chargeOf(std::get<0>(key), std::get<1>(key), std::get<2>(key), kept.value);
        }
        const auto stats = stash->stats();
        ASSERT_EQ(model.size(), stats.entries) << "round " << round;
        ASSERT_EQ(bytes, stats.bytes) << "round " << round;
        ASSERT_EQ(expiredAtStart + evictedByModel, stats.expired) << "round " << round;
    }
    EXPECT_GT(evictedByModel, 100U) << "the sequence must exercise the eviction";
}

// The charge of an entry is its strings plus a fixed overhead, so the cap bounds the entries the store can hold even
// when their strings are tiny. Mutants: the overhead left out of the charge; the overhead charged on a rejected add.
TEST_F(CaseStashTest, ChargeCountsTheEntryOverhead)
{
    const std::string agent {"1"};
    const std::string index {"i"};
    const auto one = CaseStash::ENTRY_OVERHEAD_BYTES + 4;
    ASSERT_EQ(one, chargeOf(agent, index, "a", "v"));
    auto stash = make(3 * one);
    auto walk = stash->beginCapture(agent, index);
    EXPECT_EQ(AddResult::Kept, walk.add("a", "v"));
    EXPECT_EQ(AddResult::Kept, walk.add("b", "v"));
    EXPECT_EQ(AddResult::Kept, walk.add("c", "v"));
    EXPECT_EQ(3 * one, stash->stats().bytes) << "the cap is inclusive";
    EXPECT_EQ(AddResult::Full, walk.add("d", "v")) << "four bytes of text, and no room for its overhead";
    EXPECT_EQ(3 * one, stash->stats().bytes) << "a rejected add charges nothing";
    stash->publish(std::move(walk));
    EXPECT_EQ(3U, stash->stats().entries);

    // The overhead is released with its entry, once, on every way out: a drop, a replacement by a later capture, a
    // walk that is abandoned, and the removal of everything.
    EXPECT_EQ(256U, CaseStash::ENTRY_OVERHEAD_BYTES);
    stash->drop(agent, index, "a");
    EXPECT_EQ(2 * one, stash->stats().bytes);
    {
        auto again = stash->beginCapture(agent, index);
        EXPECT_EQ(AddResult::Kept, again.add("b", "w"));
        EXPECT_EQ(3 * one, stash->stats().bytes) << "the replacement is charged beside the entry it will replace";
        stash->publish(std::move(again));
    }
    EXPECT_EQ(2 * one, stash->stats().bytes) << "the replaced entry gave its charge back";
    {
        auto abandoned = stash->beginCapture(agent, index);
        EXPECT_EQ(AddResult::Kept, abandoned.add("e", "v"));
        EXPECT_EQ(3 * one, stash->stats().bytes);
    }
    EXPECT_EQ(2 * one, stash->stats().bytes) << "an abandoned walk gave its charge back";
    stash->clear();
    EXPECT_EQ(0U, stash->stats().bytes);
}
