/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "http_server/handshakeLedger.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using remoted::http::HandshakeLedger;

TEST(HandshakeLedgerTest, StartsEmpty)
{
    HandshakeLedger ledger;
    const auto s = ledger.snapshot();
    EXPECT_EQ(s.open, 0U);
    EXPECT_EQ(s.handshaking, 0U);
    EXPECT_EQ(s.timeoutsTotal, 0U);
    EXPECT_EQ(s.rejectedPerSourceTotal, 0U);
}

// The whole life of an honest connection: counted open and handshaking from the start of the
// handshake, still open once it succeeds, gone when it closes.
TEST(HandshakeLedgerTest, CountsAConnectionFromHandshakeToClose)
{
    HandshakeLedger ledger;

    auto share = ledger.beginHandshake(1, "10.0.0.1");
    ASSERT_TRUE(share);
    EXPECT_EQ(ledger.snapshot().open, 1U);
    EXPECT_EQ(ledger.snapshot().handshaking, 1U);

    share.release();
    EXPECT_EQ(ledger.snapshot().open, 1U);
    EXPECT_EQ(ledger.snapshot().handshaking, 0U);

    ledger.closed(1);
    EXPECT_EQ(ledger.snapshot().open, 0U);
    EXPECT_EQ(ledger.snapshot().handshaking, 0U);
}

// The bug the ledger replaces: RESTinio sends a closed notice for a connection whose handshake
// failed, with no accepted notice before it. A connection closed while still handshaking must
// leave both levels at zero -- never wrap -- and its share must not release anything a second time.
TEST(HandshakeLedgerTest, ClosingWhileHandshakingReleasesBothLevels)
{
    HandshakeLedger ledger;
    auto share = ledger.beginHandshake(7, "10.0.0.1");
    ASSERT_TRUE(share);

    ledger.closed(7);
    share.release();

    const auto s = ledger.snapshot();
    EXPECT_EQ(s.open, 0U);
    EXPECT_EQ(s.handshaking, 0U);
}

// Notices for connections the ledger never counted (or already uncounted) change nothing: this is
// what keeps a duplicate closed notice, or one racing reset(), from underflowing anything.
TEST(HandshakeLedgerTest, UnknownAndRepeatedNoticesAreNoOps)
{
    HandshakeLedger ledger;
    ledger.closed(42);
    EXPECT_EQ(ledger.snapshot().open, 0U);

    auto share = ledger.beginHandshake(1, "10.0.0.1");
    ASSERT_TRUE(share);
    share.release();
    share.release();
    ledger.closed(1);
    ledger.closed(1);

    const auto s = ledger.snapshot();
    EXPECT_EQ(s.open, 0U);
    EXPECT_EQ(s.handshaking, 0U);
}

TEST(HandshakeLedgerTest, PerSourceCapRefusesTheExcessOnly)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(2);

    auto first = ledger.beginHandshake(1, "10.0.0.1");
    auto second = ledger.beginHandshake(2, "10.0.0.1");
    auto third = ledger.beginHandshake(3, "10.0.0.1"); // the third from the same address
    auto other = ledger.beginHandshake(4, "10.0.0.2"); // another address is unaffected
    EXPECT_TRUE(first);
    EXPECT_TRUE(second);
    EXPECT_FALSE(third);
    EXPECT_TRUE(other);

    auto s = ledger.snapshot();
    EXPECT_EQ(s.handshaking, 3U);
    // The refused connection still holds its slot until the transport closes it.
    EXPECT_EQ(s.open, 4U);
    EXPECT_EQ(s.rejectedPerSourceTotal, 1U);

    ledger.closed(3);
    s = ledger.snapshot();
    EXPECT_EQ(s.open, 3U);
    EXPECT_EQ(s.handshaking, 3U); // the refused one was never handshaking
}

// Only connections IN THE HANDSHAKE count against the cap: once one finishes, its address may start
// another. This is what keeps a fleet behind one NAT address unaffected.
TEST(HandshakeLedgerTest, AFinishedHandshakeFreesItsShareOfTheCap)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(1);

    auto first = ledger.beginHandshake(1, "10.0.0.1");
    ASSERT_TRUE(first);
    EXPECT_FALSE(ledger.beginHandshake(2, "10.0.0.1"));

    first.release(); // established; the connection stays open
    auto third = ledger.beginHandshake(3, "10.0.0.1");
    EXPECT_TRUE(third);
    EXPECT_EQ(ledger.snapshot().open, 3U);
}

// Releasing one handshake frees one unit; the other handshakes from its source still count.
TEST(HandshakeLedgerTest, PartialReleasePreservesThePerSourceCap)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(2);

    auto first = ledger.beginHandshake(1, "10.0.0.1");
    auto second = ledger.beginHandshake(2, "10.0.0.1");
    ASSERT_TRUE(first);
    ASSERT_TRUE(second);

    first.release();

    auto replacement = ledger.beginHandshake(3, "10.0.0.1");
    ASSERT_TRUE(replacement) << "releasing one handshake must free one unit";
    auto excess = ledger.beginHandshake(4, "10.0.0.1");
    EXPECT_FALSE(excess) << "the remaining handshake must still count against the per-source cap";
    EXPECT_EQ(ledger.snapshot().handshaking, 2U);
}

TEST(HandshakeLedgerTest, ZeroDisablesTheCap)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(0);
    std::vector<HandshakeLedger::Share> shares;
    for (std::uint64_t id = 1; id <= 1000; ++id)
    {
        shares.push_back(ledger.beginHandshake(id, "10.0.0.1"));
        ASSERT_TRUE(shares.back());
    }
    EXPECT_EQ(ledger.snapshot().handshaking, 1000U);
    EXPECT_EQ(ledger.snapshot().rejectedPerSourceTotal, 0U);
}

// The peer address cannot be read once the peer is gone: such a connection is counted, but never
// refused and never charged to a source.
TEST(HandshakeLedgerTest, AnUnknownSourceIsNeverRefused)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(1);
    auto first = ledger.beginHandshake(1, "");
    auto second = ledger.beginHandshake(2, "");
    EXPECT_TRUE(first);
    EXPECT_TRUE(second);
    EXPECT_EQ(ledger.snapshot().handshaking, 2U);

    ledger.closed(1);
    ledger.closed(2);
    EXPECT_EQ(ledger.snapshot().handshaking, 0U);
}

TEST(HandshakeLedgerTest, CountsTimeouts)
{
    HandshakeLedger ledger;
    ledger.recordTimeout();
    ledger.recordTimeout();
    EXPECT_EQ(ledger.snapshot().timeoutsTotal, 2U);
}

// reset() starts a new server run: connections and per-source shares are forgotten (connection ids
// restart with the run), the cumulative totals are not, and a share taken before it releases nothing
// of the new run.
TEST(HandshakeLedgerTest, ResetForgetsConnectionsButKeepsTotals)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(1);
    auto previousRun = ledger.beginHandshake(1, "10.0.0.1");
    ASSERT_TRUE(previousRun);
    EXPECT_FALSE(ledger.beginHandshake(2, "10.0.0.1"));
    ledger.recordTimeout();

    ledger.reset();

    auto s = ledger.snapshot();
    EXPECT_EQ(s.open, 0U);
    EXPECT_EQ(s.handshaking, 0U);
    EXPECT_EQ(s.timeoutsTotal, 1U);
    EXPECT_EQ(s.rejectedPerSourceTotal, 1U);

    // The address's share went with the reset, and an id of the new run is a new connection.
    auto newRun = ledger.beginHandshake(1, "10.0.0.1");
    EXPECT_TRUE(newRun);
    EXPECT_EQ(ledger.snapshot().open, 1U);

    previousRun.release();
    s = ledger.snapshot();
    EXPECT_EQ(s.handshaking, 1U) << "a share of the previous run released a handshake of this one";
    EXPECT_FALSE(ledger.beginHandshake(3, "10.0.0.1")) << "the address must still be at its cap";
}

// Two connections in the handshake under one id -- what RESTinio's own connection factory could hand
// out -- are two handshakes: both count against their address and both give their unit back.
TEST(HandshakeLedgerTest, TwoHandshakesOnOneIdCountTwice)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(2);

    auto a = ledger.beginHandshake(57, "10.0.0.1");
    auto b = ledger.beginHandshake(57, "10.0.0.1");
    ASSERT_TRUE(a);
    ASSERT_TRUE(b);
    EXPECT_EQ(ledger.snapshot().handshaking, 2U);
    EXPECT_FALSE(ledger.beginHandshake(58, "10.0.0.1")) << "the second handshake escaped the cap";

    a.release();
    b.release();
    ledger.closed(57);
    ledger.closed(57);
    ledger.closed(58);

    const auto s = ledger.snapshot();
    EXPECT_EQ(s.open, 0U);
    EXPECT_EQ(s.handshaking, 0U);
    auto next = ledger.beginHandshake(59, "10.0.0.1");
    auto last = ledger.beginHandshake(60, "10.0.0.1");
    EXPECT_TRUE(next);
    EXPECT_TRUE(last) << "the address did not get its whole share back";
}

// The ends of two connections on one id can arrive in any order: each handshake ends (its share is
// released) and each connection closes. Whatever the order, nothing may stay counted -- a unit kept
// here is a slot its address never gets back.
TEST(HandshakeLedgerTest, EveryOrderOfTwoConnectionsOnOneIdLeavesNothingCounted)
{
    enum Event
    {
        ReleaseA,
        ReleaseB,
        Close // both connections' closed notices carry the shared id, so they are the same event
    };
    std::array<Event, 4> events {ReleaseA, ReleaseB, Close, Close};
    std::sort(events.begin(), events.end());

    int orders = 0;
    do
    {
        ++orders;
        HandshakeLedger ledger;
        ledger.setMaxPerSource(2);
        auto a = ledger.beginHandshake(57, "10.0.0.1");
        auto b = ledger.beginHandshake(57, "10.0.0.1");
        ASSERT_TRUE(a);
        ASSERT_TRUE(b);

        for (const auto event : events)
        {
            switch (event)
            {
                case ReleaseA: a.release(); break;
                case ReleaseB: b.release(); break;
                case Close: ledger.closed(57); break;
            }
        }

        const auto s = ledger.snapshot();
        EXPECT_EQ(s.open, 0U) << "order " << orders;
        EXPECT_EQ(s.handshaking, 0U) << "order " << orders;
        auto next = ledger.beginHandshake(1, "10.0.0.1");
        auto last = ledger.beginHandshake(2, "10.0.0.1");
        EXPECT_TRUE(next && last) << "order " << orders << ": the address lost part of its share";
    } while (std::next_permutation(events.begin(), events.end()));

    EXPECT_EQ(orders, 12); // every distinct order of two releases and two identical closes
}

// A handshake whose owner goes away without saying how it ended -- the I/O context destroyed with the
// handshake pending, at shutdown -- is released by the share itself.
TEST(HandshakeLedgerTest, ADroppedShareReleasesItsHandshake)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(1);
    {
        auto share = ledger.beginHandshake(1, "10.0.0.1");
        ASSERT_TRUE(share);
        EXPECT_EQ(ledger.snapshot().handshaking, 1U);
    }
    EXPECT_EQ(ledger.snapshot().handshaking, 0U);
    auto next = ledger.beginHandshake(2, "10.0.0.1");
    EXPECT_TRUE(next) << "the dropped share kept its address's slot";
}

// A share is released exactly once, wherever it was moved to.
TEST(HandshakeLedgerTest, AReleasedOrMovedShareReleasesNothingMore)
{
    HandshakeLedger ledger;
    auto kept = ledger.beginHandshake(1, "10.0.0.1");
    auto moved = ledger.beginHandshake(2, "10.0.0.1");
    ASSERT_TRUE(kept);
    ASSERT_TRUE(moved);

    {
        HandshakeLedger::Share owner {std::move(moved)};
        EXPECT_FALSE(moved); // NOLINT(bugprone-use-after-move) -- checking the moved-from state
        EXPECT_TRUE(owner);
        EXPECT_EQ(ledger.snapshot().handshaking, 2U);
    }
    EXPECT_EQ(ledger.snapshot().handshaking, 1U);

    moved.release(); // NOLINT(bugprone-use-after-move) -- a moved-from share releases nothing
    EXPECT_EQ(ledger.snapshot().handshaking, 1U);

    HandshakeLedger::Share assigned;
    assigned = std::move(kept);
    assigned.release();
    assigned.release();
    EXPECT_EQ(ledger.snapshot().handshaking, 0U);
}

// Every I/O thread calls into the ledger; the levels must come back to zero exactly.
TEST(HandshakeLedgerTest, ConcurrentLifecyclesBalance)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(0);
    constexpr int kThreads = 8;
    constexpr std::uint64_t kPerThread = 2000;

    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [&ledger, t]
            {
                const std::string source = "10.0.0." + std::to_string(t % 3);
                for (std::uint64_t i = 0; i < kPerThread; ++i)
                {
                    const auto id = static_cast<std::uint64_t>(t) * kPerThread + i;
                    auto share = ledger.beginHandshake(id, source);
                    if (i % 2 == 0)
                    {
                        share.release(); // established, then closed
                    }
                    ledger.closed(id); // odd ids: closed mid-handshake
                }
            });
    }
    for (auto& thread : threads)
    {
        thread.join();
    }

    const auto s = ledger.snapshot();
    EXPECT_EQ(s.open, 0U);
    EXPECT_EQ(s.handshaking, 0U);
}

namespace
{
    /// A clock the test moves by hand.
    struct FakeClock
    {
        std::shared_ptr<HandshakeLedger::TimePoint> now {
            std::make_shared<HandshakeLedger::TimePoint>(HandshakeLedger::TimePoint {} + std::chrono::hours {1})};

        HandshakeLedger::Clock clock() const
        {
            return [now = now]
            {
                return *now;
            };
        }

        void advance(std::chrono::milliseconds by) const
        {
            *now += by;
        }
    };

    /// Records which connections were closed, in order.
    struct Closed
    {
        std::shared_ptr<std::vector<std::uint64_t>> ids {std::make_shared<std::vector<std::uint64_t>>()};

        HandshakeLedger::CloseHandle handle(std::uint64_t id) const
        {
            return [ids = ids, id]
            {
                ids->push_back(id);
            };
        }
    };

    /// admit() as the transport calls it: the handles it returns are invoked.
    HandshakeLedger::Share
    admit(HandshakeLedger& ledger, const Closed& closed, std::uint64_t id, const std::string& source)
    {
        auto admission = ledger.admit(id, source, closed.handle(id));
        for (const auto& close : admission.evicted)
        {
            close();
        }
        return std::move(admission.share);
    }

    const std::chrono::milliseconds kOldEnough {1000};
} // namespace

// At the per-source cap, the source's oldest handshake gives way to the newcomer once it has been
// there long enough.
TEST(HandshakeLedgerTest, AtThePerSourceCapAnOldHandshakeGivesWay)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxPerSource(2);

    auto first = admit(ledger, closed, 1, "10.0.0.1");
    time.advance(std::chrono::milliseconds {10});
    auto second = admit(ledger, closed, 2, "10.0.0.1");
    time.advance(kOldEnough);

    auto third = admit(ledger, closed, 3, "10.0.0.1");
    EXPECT_TRUE(third);
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {1}));

    auto s = ledger.snapshot();
    EXPECT_EQ(s.handshaking, 2U); // the one closed no longer counts against its address
    EXPECT_EQ(s.open, 3U);        // but holds its slot until its closed notice
    EXPECT_EQ(s.evictedPerSourceTotal, 1U);
    EXPECT_EQ(s.rejectedPerSourceTotal, 0U);

    // Its own share and its closed notice find nothing left to give back.
    first.release();
    ledger.closed(1);
    s = ledger.snapshot();
    EXPECT_EQ(s.handshaking, 2U);
    EXPECT_EQ(s.open, 2U);
}

// A handshake that has not been there long enough is not closed: the newcomer is refused, as before.
TEST(HandshakeLedgerTest, AtThePerSourceCapAYoungHandshakeStays)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxPerSource(2);

    auto first = admit(ledger, closed, 1, "10.0.0.1");
    auto second = admit(ledger, closed, 2, "10.0.0.1");
    time.advance(kOldEnough - std::chrono::milliseconds {1});

    auto third = admit(ledger, closed, 3, "10.0.0.1");
    EXPECT_FALSE(third);
    EXPECT_TRUE(closed.ids->empty());
    EXPECT_EQ(ledger.snapshot().rejectedPerSourceTotal, 1U);
    EXPECT_EQ(ledger.snapshot().evictedPerSourceTotal, 0U);
}

// Connections that never authenticated may hold half the ceiling; past it the oldest one that has
// been open long enough is closed.
TEST(HandshakeLedgerTest, UnauthenticatedConnectionsOverTheirShareLoseTheOldest)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxConnections(8); // share: 4

    std::vector<HandshakeLedger::Share> shares;
    for (std::uint64_t id = 1; id <= 4; ++id)
    {
        shares.push_back(admit(ledger, closed, id, "10.0.0." + std::to_string(id)));
        shares.back().release(); // established, and silent
        time.advance(std::chrono::milliseconds {10});
    }
    EXPECT_TRUE(closed.ids->empty());
    EXPECT_EQ(ledger.snapshot().unauthenticated, 4U);

    time.advance(kOldEnough);
    auto fifth = admit(ledger, closed, 5, "10.0.0.5");
    EXPECT_TRUE(fifth);
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {1}));
    EXPECT_EQ(ledger.snapshot().unauthenticated, 4U);
    EXPECT_EQ(ledger.snapshot().evictedUnauthenticatedTotal, 1U);

    // The newcomer is young: it is not the next one to go, the oldest remaining one is.
    auto sixth = admit(ledger, closed, 6, "10.0.0.6");
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {1, 2}));
}

// A connection that authenticated is never chosen, and stops counting against the share.
TEST(HandshakeLedgerTest, AnAuthenticatedConnectionIsNeverClosed)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxConnections(4); // share: 2

    for (std::uint64_t id = 1; id <= 2; ++id)
    {
        admit(ledger, closed, id, "10.0.0.1").release();
        ledger.markAuthenticated(id);
        ledger.markAuthenticated(id); // every later request repeats it
    }
    EXPECT_EQ(ledger.snapshot().unauthenticated, 0U);
    time.advance(kOldEnough);

    admit(ledger, closed, 3, "10.0.0.2").release();
    EXPECT_TRUE(closed.ids->empty()) << "nothing but agents' connections and the newcomer are open";
    time.advance(kOldEnough);

    // Every slot is taken now: the one that never authenticated goes, the agents' stay.
    auto fourth = admit(ledger, closed, 4, "10.0.0.3");
    EXPECT_TRUE(fourth);
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {3}));

    ledger.markAuthenticated(99); // unknown: a no-op
}

// With every slot taken and nothing old enough to close, nothing is closed.
TEST(HandshakeLedgerTest, AFullCeilingOfYoungConnectionsIsLeftAlone)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxConnections(4);

    std::vector<HandshakeLedger::Share> shares;
    for (std::uint64_t id = 1; id <= 4; ++id)
    {
        shares.push_back(admit(ledger, closed, id, "10.0.0.1"));
        time.advance(std::chrono::milliseconds {100});
    }
    EXPECT_TRUE(closed.ids->empty());
    EXPECT_EQ(ledger.snapshot().evictedUnauthenticatedTotal, 0U);
}

// With every slot taken no accept comes to look again: one caller is asked to, and that later look
// closes everything that has become old enough.
TEST(HandshakeLedgerTest, AFullCeilingIsLookedAtAgainLater)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxConnections(4); // share: 2

    std::vector<std::chrono::milliseconds> asked;
    for (std::uint64_t id = 1; id <= 4; ++id)
    {
        auto admission = ledger.admit(id, "10.0.0.1", closed.handle(id));
        EXPECT_TRUE(admission.evicted.empty());
        asked.push_back(admission.recheckAfter);
        admission.share.release();
        time.advance(std::chrono::milliseconds {100});
    }
    // Asked once, by the first connection that found the share exceeded (the third: 200 ms in).
    EXPECT_EQ(asked,
              (std::vector<std::chrono::milliseconds> {std::chrono::milliseconds {0},
                                                       std::chrono::milliseconds {0},
                                                       std::chrono::milliseconds {800},
                                                       std::chrono::milliseconds {0}}));

    time.advance(std::chrono::milliseconds {600}); // 1 s after the first
    auto room = ledger.makeRoom();
    for (const auto& close : room.evicted)
    {
        close();
    }
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {1}));
    // Still over the share, and the next one is 100 ms short: asked again.
    EXPECT_EQ(room.recheckAfter, HandshakeLedger::MIN_RECHECK_DELAY);

    time.advance(std::chrono::milliseconds {100});
    room = ledger.makeRoom();
    for (const auto& close : room.evicted)
    {
        close();
    }
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {1, 2}));
    EXPECT_EQ(room.recheckAfter.count(), 0); // two left, within the share, and a slot is free
    EXPECT_EQ(ledger.snapshot().evictedUnauthenticatedTotal, 2U);
}

// The connection that takes the last slot is never closed by its own accept. When every other one
// is an agent's there is nothing else to close and nobody else to ask: it is looked at once it is
// old enough, and left alone if it authenticated in the meantime.
TEST(HandshakeLedgerTest, TheConnectionTakingTheLastSlotIsLookedAtLater)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxConnections(3); // share: 1

    for (std::uint64_t id = 1; id <= 2; ++id)
    {
        auto admission = ledger.admit(id, "10.0.0.1", closed.handle(id));
        EXPECT_EQ(admission.recheckAfter.count(), 0);
        admission.share.release();
        ledger.markAuthenticated(id);
    }

    auto last = ledger.admit(3, "10.0.0.2", closed.handle(3));
    last.share.release();
    EXPECT_TRUE(last.evicted.empty());
    EXPECT_EQ(last.recheckAfter, std::chrono::milliseconds {1000});

    // Looked at too early (another caller's turn): asked again, for what is left of its second.
    time.advance(std::chrono::milliseconds {400});
    auto room = ledger.makeRoom();
    EXPECT_TRUE(room.evicted.empty());
    EXPECT_EQ(room.recheckAfter, std::chrono::milliseconds {600});

    time.advance(std::chrono::milliseconds {600});
    room = ledger.makeRoom();
    for (const auto& close : room.evicted)
    {
        close();
    }
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {3}));
    EXPECT_EQ(room.recheckAfter.count(), 0);
    EXPECT_EQ(ledger.snapshot().evictedUnauthenticatedTotal, 1U);
    ledger.closed(3);

    // The same, but the last one authenticates within its second: nothing is closed.
    auto agent = ledger.admit(4, "10.0.0.2", closed.handle(4));
    agent.share.release();
    EXPECT_EQ(agent.recheckAfter, std::chrono::milliseconds {1000});
    ledger.markAuthenticated(4);
    time.advance(std::chrono::milliseconds {1000});
    room = ledger.makeRoom();
    EXPECT_TRUE(room.evicted.empty());
    EXPECT_EQ(room.recheckAfter.count(), 0);
    EXPECT_EQ(ledger.snapshot().evictedUnauthenticatedTotal, 1U);
}

// A handshake the deadline is closing is not chosen to make room, and one already chosen is not
// counted as a timeout: every connection is counted for one cause.
TEST(HandshakeLedgerTest, ATimedOutHandshakeIsCountedOnce)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxConnections(2); // share: 1

    auto first = admit(ledger, closed, 1, "10.0.0.1");
    time.advance(kOldEnough);
    ledger.recordTimeout(1);

    auto second = admit(ledger, closed, 2, "10.0.0.2");
    EXPECT_TRUE(closed.ids->empty()) << "a connection the deadline is closing was closed again";

    time.advance(kOldEnough);
    auto third = admit(ledger, closed, 3, "10.0.0.3"); // closes 2
    ledger.recordTimeout(2);
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {2}));

    const auto s = ledger.snapshot();
    EXPECT_EQ(s.timeoutsTotal, 1U);
    EXPECT_EQ(s.evictedUnauthenticatedTotal, 1U);
}

// A connection chosen to be closed is not chosen again, and one that closed by itself is not closed.
TEST(HandshakeLedgerTest, AConnectionIsClosedAtMostOnce)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};
    ledger.setMaxConnections(4); // share: 2

    admit(ledger, closed, 1, "10.0.0.1").release();
    admit(ledger, closed, 2, "10.0.0.1").release();
    admit(ledger, closed, 3, "10.0.0.1").release(); // over the share, but nothing is old enough
    ledger.closed(2);                               // left by itself
    time.advance(kOldEnough);

    admit(ledger, closed, 4, "10.0.0.1").release();
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {1}));

    // 1 is on its way out and 2 is gone: neither is named again.
    time.advance(kOldEnough);
    admit(ledger, closed, 5, "10.0.0.1").release();
    EXPECT_EQ(*closed.ids, (std::vector<std::uint64_t> {1, 3}));

    ledger.reset();
    time.advance(kOldEnough);
    admit(ledger, closed, 6, "10.0.0.1").release();
    EXPECT_EQ(closed.ids->size(), 2U) << "a connection of the previous run was closed";
}

// One accept closes a bounded number of connections, however far over the share they are.
TEST(HandshakeLedgerTest, OneAcceptClosesABoundedNumber)
{
    FakeClock time;
    Closed closed;
    HandshakeLedger ledger {time.clock()};

    for (std::uint64_t id = 1; id <= 20; ++id)
    {
        admit(ledger, closed, id, "10.0.0.1").release();
    }
    time.advance(kOldEnough);
    ledger.setMaxConnections(4); // lowered under what is open

    admit(ledger, closed, 21, "10.0.0.1").release();
    EXPECT_EQ(closed.ids->size(), HandshakeLedger::MAX_EVICTIONS_PER_ACCEPT);
}

// Marks, closes and admissions from several threads leave nothing counted.
TEST(HandshakeLedgerTest, ConcurrentLifecyclesWithMarksBalance)
{
    HandshakeLedger ledger;
    ledger.setMaxPerSource(4);
    ledger.setMaxConnections(16);

    std::vector<std::thread> threads;
    for (std::uint64_t t = 0; t < 8; ++t)
    {
        threads.emplace_back(
            [&ledger, t]
            {
                for (std::uint64_t i = 0; i < 2000; ++i)
                {
                    const auto id = t * 1000000 + i + 1;
                    auto admission = ledger.admit(id, "10.0.0." + std::to_string(t % 3), [] {});
                    for (const auto& close : admission.evicted)
                    {
                        close();
                    }
                    admission.share.release();
                    if (i % 2 == 0)
                    {
                        ledger.markAuthenticated(id);
                    }
                    ledger.closed(id);
                }
            });
    }
    for (auto& thread : threads)
    {
        thread.join();
    }

    const auto s = ledger.snapshot();
    EXPECT_EQ(s.open, 0U);
    EXPECT_EQ(s.handshaking, 0U);
    EXPECT_EQ(s.unauthenticated, 0U);
}
