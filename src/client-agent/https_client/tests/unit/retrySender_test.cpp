/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/*
 * The retry loop uses the REAL JwtSigner plus the fake clock, so the
 * fresh-token-on-every-attempt property is proven through actually different
 * Authorization headers, not through mock bookkeeping.
 */

#include "fakeSysSeams.hpp"
#include "jwtSigner.hpp"
#include "jwtTestSupport.hpp"
#include "mockCallbackSink.hpp"
#include "mockHttpPerformer.hpp"
#include "retrySender.hpp"

#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <zstd.h>

#include <algorithm>
#include <fstream>
#include <functional>

using ::testing::_;
using ::testing::Contains;
using ::testing::Invoke;
using ::testing::Not;
using ::testing::Return;
using namespace std::chrono_literals;

namespace
{
    HttpResponse response(TransportStatus status, long code, long retryAfter = 0)
    {
        HttpResponse value;
        value.status = status;
        value.httpCode = code;
        value.retryAfterSeconds = retryAfter;
        return value;
    }

    HttpResponse authFailWithServerDate(std::time_t serverDateSeconds)
    {
        HttpResponse value = response(TransportStatus::Ok, 401);
        value.serverDateSeconds = serverDateSeconds;
        return value;
    }

    /// A 401 carrying a failure class, spelled as remoted renders it (#39064). Since only
    /// `unknown_agent` escalates to the AuthGate, a test about escalation has to say which 401 it
    /// means -- a classless 401 is deliberately not one of them.
    HttpResponse authFail(const std::string& code)
    {
        HttpResponse value = response(TransportStatus::Ok, 401);
        value.body = R"({"error":"Invalid client authentication","code":")" + code + R"("})";
        return value;
    }

    std::string writeTempFile(const std::string& name, const std::string& contents)
    {
        const std::string path = ::testing::TempDir() + name;
        std::ofstream file {path, std::ios::binary};
        file << contents;
        file.close();
        return path;
    }

    class RetrySenderTest : public ::testing::Test
    {
        protected:
            RetrySenderTest()
                : m_signer("001", m_keyProvider)
                , m_backoff(1000, 60000, m_random)
                , m_sender(m_performer, m_signer, m_clock, m_backoff, false)
            {
            }

            HttpRequestSpec makeSpec()
            {
                HttpRequestSpec spec;
                spec.target = "/stateless";
                spec.body = reinterpret_cast<const uint8_t*>("body");
                spec.bodyLength = 4;
                return spec;
            }

            ConfigKeyProvider m_keyProvider {testAgentKeyHex()};
            JwtSigner m_signer;
            FakeClock m_clock;
            ScriptedRandom m_random {{1.0}}; // Jitter always hits the window ceiling.
            Backoff m_backoff;
            MockHttpPerformer m_performer;
            FakeWaiter m_waiter;
            RetrySender m_sender;
    };
} // namespace

TEST_F(RetrySenderTest, AReplyTheAgentStoppedIsRetriedUnlessTheRequestSaysNot)
{
    auto oversized = response(TransportStatus::OtherError, 200);
    oversized.sizeLimitExceeded = true;
    EXPECT_CALL(m_performer, perform(_)).Times(3).WillRepeatedly(Return(oversized));
    m_waiter.script({true});

    auto spec = makeSpec();
    EXPECT_EQ(OutcomeClass::Unreachable, m_sender.send(spec, m_waiter, 2).outcome); // Two attempts.

    spec.retryStoppedReply = false;
    EXPECT_EQ(OutcomeClass::Unreachable, m_sender.send(spec, m_waiter, 2).outcome); // One.
}

TEST_F(RetrySenderTest, SuccessOnFirstAttemptSignsAndResetsBackoff)
{
    std::vector<std::string> seenHeaders;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        seenHeaders = spec.headers;
        return response(TransportStatus::Ok, 200);
    }));

    m_backoff.next(); // Pre-dirty the backoff to observe the reset.
    const auto result = m_sender.send(makeSpec(), m_waiter, 4);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    ASSERT_EQ(3u, seenHeaders.size());
    EXPECT_EQ(0u, seenHeaders[0].find("agent-instance: "));
    EXPECT_EQ("protocol-version: 1", seenHeaders[1]);
    EXPECT_EQ(0u, seenHeaders[2].find("Authorization: Bearer "));
    const auto bearer = decodeBearer(seenHeaders[2], testAgentKeyHex());
    ASSERT_TRUE(bearer.has_value());
    EXPECT_TRUE(bearer->signatureValid);
    EXPECT_EQ("001", bearer->claims.at("sub"));
    EXPECT_EQ(1000u, m_backoff.currentCeilingMs()); // Reset on success.
    EXPECT_TRUE(m_waiter.requestedDelays().empty());
}

TEST_F(RetrySenderTest, EveryRetryIsFreshlySigned)
{
    std::vector<std::string> authorizations;
    EXPECT_CALL(m_performer, perform(_))
    .Times(2)
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        authorizations.push_back(spec.headers.back());
        m_clock.advance(std::chrono::seconds {5}); // Time passes between attempts.
        return response(TransportStatus::Ok, 500);
    }));
    m_waiter.script({true});

    const auto result = m_sender.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ(OutcomeClass::ServerError, result.outcome); // 500: the manager answered.
    ASSERT_EQ(2u, authorizations.size());
    // Different timestamp -> different iat AND a fresh jti/signature.
    EXPECT_NE(authorizations[0], authorizations[1]);
}

TEST_F(RetrySenderTest, ServerRetryAfterWinsWhenLonger)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 503, 90)))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));
    m_waiter.script({true});

    const auto result = m_sender.send(makeSpec(), m_waiter, 4);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    ASSERT_EQ(1u, m_waiter.requestedDelays().size());
    EXPECT_EQ(90000, m_waiter.requestedDelays()[0].count()); // 90 s > 1 s window.
}

TEST_F(RetrySenderTest, BackoffWinsOverShorterRetryAfter)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 503, 0))) // Retry-After absent.
    .WillOnce(Return(response(TransportStatus::Ok, 200)));
    m_waiter.script({true});

    m_sender.send(makeSpec(), m_waiter, 4);

    ASSERT_EQ(1u, m_waiter.requestedDelays().size());
    EXPECT_EQ(1000, m_waiter.requestedDelays()[0].count()); // Jittered window ceiling.
}

TEST_F(RetrySenderTest, PermanentOutcomeNeverRetries)
{
    EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(response(TransportStatus::Ok, 400)));
    const auto result = m_sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Permanent, result.outcome);
    EXPECT_TRUE(m_waiter.requestedDelays().empty());
}

TEST_F(RetrySenderTest, PayloadTooLargeReturnsImmediately)
{
    // 413 is non-retryable in the loop; the /stateless stream splits + resends.
    EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(response(TransportStatus::Ok, 413)));
    const auto result = m_sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::PayloadTooLarge, result.outcome);
    EXPECT_TRUE(m_waiter.requestedDelays().empty());
}

TEST_F(RetrySenderTest, RepeatedAuthFailureReturnsAuthFail)
{
    // A 401 triggers one fresh-timestamp retry; a second 401 is the verdict.
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(response(TransportStatus::Ok, 401)));
    const auto result = m_sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome); // Re-enroll policy is the caller's.
    EXPECT_TRUE(m_waiter.requestedDelays().empty());   // The auth retry is immediate.
}

TEST_F(RetrySenderTest, AuthFailureRecoversWithAFreshTimestamp)
{
    // The first 401 is an edge/expired timestamp; the immediate resign succeeds.
    std::vector<std::string> authorizations;
    EXPECT_CALL(m_performer, perform(_))
    .Times(2)
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        authorizations.push_back(spec.headers.back());
        m_clock.advance(std::chrono::seconds {5}); // Clock moves before the retry.
        return response(TransportStatus::Ok, 401);
    }))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        authorizations.push_back(spec.headers.back());
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = m_sender.send(makeSpec(), m_waiter, 4);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    ASSERT_EQ(2u, authorizations.size());
    EXPECT_NE(authorizations[0], authorizations[1]); // Retry was freshly signed.
    EXPECT_TRUE(m_waiter.requestedDelays().empty()); // No backoff between the two.
}

TEST_F(RetrySenderTest, SkewedClockIsCorrectedFromServerDateAndRetrySucceeds)
{
    // Agent clock 10 h ahead of the manager (the reported Windows defect: VM
    // snapshot restore / dead CMOS / no NTP). The manager's Date header on the
    // 401 carries its real time; the one-shot retry must land on it.
    m_clock.setWall(1700036000);
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFailWithServerDate(1700000000)))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto result = m_sender.send(makeSpec(), m_waiter, 4);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_EQ(-36000, m_clock.appliedOffsetSeconds());
    EXPECT_EQ(1, m_clock.offsetApplyCount());
    EXPECT_EQ(1700000000, m_clock.wallSeconds()); // Corrected: now matches the manager.
}

TEST_F(RetrySenderTest, BehindClockIsCorrectedForwardFromServerDateAndRetrySucceeds)
{
    // Mirror of the test above with the skew direction reversed: agent clock
    // 10 h BEHIND the manager (e.g. a VM paused/suspended past its snapshot
    // time). The correction must move the clock FORWARD (positive delta) --
    // proves correctClockIfSkewed() doesn't implicitly assume "ahead", since
    // every other coverage in this file (and every live E2E run) only ever
    // exercised the agent-ahead direction.
    m_clock.setWall(1700000000);
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFailWithServerDate(1700036000)))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto result = m_sender.send(makeSpec(), m_waiter, 4);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_EQ(36000, m_clock.appliedOffsetSeconds());
    EXPECT_EQ(1, m_clock.offsetApplyCount());
    EXPECT_EQ(1700036000, m_clock.wallSeconds()); // Corrected: now matches the manager.
}

TEST_F(RetrySenderTest, SmallDateGapWithinNoiseFloorIsNotTreatedAsSkew)
{
    // A 2 s gap is plausibly RTT/Date's 1 s granularity, not real skew: the
    // agent must not perturb its own correct clock over it, and the 401 is
    // left to escalate exactly as before this fix (likely a dead key).
    m_clock.setWall(1700000000);
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFailWithServerDate(1700000002)));

    const auto result = m_sender.send(makeSpec(), m_waiter, 4);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_EQ(0, m_clock.offsetApplyCount());
}

TEST_F(RetrySenderTest, MissingServerDateNeverAppliesACorrection)
{
    // No Date captured (old manager, or a proxy stripped it): today's
    // fresh-timestamp-only retry still happens, just uncorrected -- no crash,
    // no spurious offset.
    EXPECT_CALL(m_performer, perform(_))
    .Times(2)
    .WillRepeatedly(Return(response(TransportStatus::Ok, 401))); // serverDateSeconds defaults to 0.

    const auto result = m_sender.send(makeSpec(), m_waiter, 4);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_EQ(0, m_clock.offsetApplyCount());
}

TEST_F(RetrySenderTest, CorrectedRetryStillFailingEscalatesAsKeyFailure)
{
    // Real skew corrected (the retry is on an aligned clock), but the
    // corrected retry STILL 401s: clock skew has now been ruled out, so the
    // only remaining explanation is a genuinely bad/revoked key.
    m_clock.setWall(1700036000);
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFailWithServerDate(1700000000)))
    .WillOnce(Return(authFailWithServerDate(1700000005))); // Corrected retry: still 401.

    const auto result = m_sender.send(makeSpec(), m_waiter, 4);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_EQ(1, m_clock.offsetApplyCount());        // Correction applied once (the one-shot retry).
    EXPECT_TRUE(m_waiter.requestedDelays().empty()); // AuthFail is never itself retried with a delay.
}

TEST_F(RetrySenderTest, CorrectionPersistsForSubsequentSendsAfterTheIncidentEnds)
{
    // Step 3 of the target design ("apply the correction to a second query
    // and onward"): once learned, a later, independent send() on the same
    // (shared) clock must never need to re-learn it -- proven here by a
    // second send() that never even sees a 401.
    m_clock.setWall(1700036000);
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFailWithServerDate(1700000000)))
    .WillOnce(Return(response(TransportStatus::Ok, 200)))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto first = m_sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Ok, first.outcome);
    EXPECT_EQ(1700000000, m_clock.wallSeconds());

    const auto second = m_sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Ok, second.outcome);
    EXPECT_EQ(1, m_clock.offsetApplyCount()); // Learned once; never needed to re-learn.
}

TEST_F(RetrySenderTest, SecondIndependentSkewEventConvergesOnTopOfAnExistingCorrection)
{
    // Regression test for a review-caught bug: applying a SECOND correction
    // on top of an already-corrected clock must account for the clock
    // ALREADY including the first offset -- otherwise the second correction
    // under/over-shoots by exactly the magnitude of the first one, which can
    // land the agent right back in the original loop. Uses a REAL
    // SkewCorrectedClock wrapping a fake raw clock (not FakeClock's own
    // bookkeeping) so this exercises the actual production accumulation
    // logic in sysSeams.hpp, not a re-implementation of it.
    FakeClock rawClock;
    rawClock.setWall(1700036000); // Agent's raw clock: 36000s (10h) ahead of true time 1700000000.
    SkewCorrectedClock correctedClock {rawClock};
    RetrySender sender {m_performer, m_signer, correctedClock, m_backoff, false};

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFailWithServerDate(1700000000)))
    .WillOnce(Return(response(TransportStatus::Ok, 200)))
    // A second, independent skew event: the raw clock is now only 20000s
    // ahead of a LATER true time (1700010000) -- a smaller, unrelated skew,
    // not a continuation of the first one.
    .WillOnce(Return(authFailWithServerDate(1700010000)))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto first = sender.send(makeSpec(), m_waiter, 4);
    ASSERT_EQ(OutcomeClass::Ok, first.outcome);
    ASSERT_EQ(1700000000, correctedClock.wallSeconds()); // Fully corrected after the first event.

    rawClock.setWall(1700030000); // Simulates the underlying clock drifting/jumping again.

    const auto second = sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Ok, second.outcome);
    // Must land on the manager's second reported time, not on
    // 1700000000 + 36000 = 1700036000 (what a REPLACING offset would give:
    // it would silently discard the first correction).
    EXPECT_EQ(1700010000, correctedClock.wallSeconds());
}

TEST_F(RetrySenderTest, AuthGateEscalatesOnlyAfterTheRetryAlsoFails)
{
    ::testing::NiceMock<MockCallbackSink> sink;
    AuthGate gate {sink, [] {
        }};
    RetrySender guarded {m_performer, m_signer, m_clock, m_backoff, false, nullptr, &gate};

    // First send: a 401 then a 200 on the retry -> recovered, no pause.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(response(TransportStatus::Ok, 200)))
    // Second send: two 401s -> escalate.
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")));

    guarded.send(makeSpec(), m_waiter, 1);
    EXPECT_FALSE(gate.paused()); // Retry recovered: no pause.
    guarded.send(makeSpec(), m_waiter, 1);
    EXPECT_TRUE(gate.paused()); // Retry also 401: paused.
}

/// An `unknown_agent` 401 is retried with the held credential within the gate's window before
/// the AuthGate latches. The scripted waiter advances the fake clock, so these tests never sleep;
/// with the jitter pinned to the ceiling a 7 s window waits 1, 2 and 4 s.
class RetrySenderUnknownAgentTest : public RetrySenderTest
{
    protected:
        using Delays = std::vector<std::chrono::milliseconds>;

        RetrySenderUnknownAgentTest()
            : m_gate(m_sink, std::bind(&RetrySenderUnknownAgentTest::onReenroll, this))
            , m_guarded(m_performer, m_signer, m_clock, m_backoff, false, nullptr, &m_gate, {}, bound())
        {
            m_waiter.script({true, true, true, true, true, true, true, true});
            m_waiter.bindClock(m_clock);
        }

        static std::chrono::milliseconds bound()
        {
            return 7000ms;
        }

        void onReenroll()
        {
            m_reenrollRequested++;
        }

        ::testing::NiceMock<MockCallbackSink> m_sink;
        int m_reenrollRequested {0};
        AuthGate m_gate;
        RetrySender m_guarded;
};

TEST_F(RetrySenderUnknownAgentTest, TransientUnknownAgentRecoversWithinTheBoundWithoutLatching)
{
    // The first two 401s are the immediate one-shot retry; the next two are scheduled retries; the
    // fifth request, after the last delay, is accepted.
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto result = m_guarded.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_FALSE(m_gate.paused());
    EXPECT_EQ(0, m_reenrollRequested);
    EXPECT_EQ((Delays {1000ms, 2000ms, 4000ms}), m_waiter.requestedDelays());
}

TEST_F(RetrySenderUnknownAgentTest, EveryRetryOfTheBoundIsFreshlySigned)
{
    std::vector<std::string> authorizations;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec & spec)
    {
        authorizations.push_back(spec.headers.back());
        m_clock.advance(std::chrono::seconds {1});
        return authFail("unknown_agent");
    }));

    m_guarded.send(makeSpec(), m_waiter, 2);

    // The same credential is held throughout: only the token's timestamp and jti move.
    std::sort(authorizations.begin(), authorizations.end());
    EXPECT_EQ(authorizations.end(), std::adjacent_find(authorizations.begin(), authorizations.end()));
}

TEST_F(RetrySenderUnknownAgentTest, ExhaustedBoundLatchesAndRequestsReenrollmentOnce)
{
    // One-shot retry (2 requests) + one per schedule entry (3 requests), all still unknown_agent.
    EXPECT_CALL(m_performer, perform(_)).Times(5).WillRepeatedly(Return(authFail("unknown_agent")));

    const auto result = m_guarded.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_TRUE(m_gate.paused());
    EXPECT_EQ(1, m_reenrollRequested);
    EXPECT_EQ((Delays {1000ms, 2000ms, 4000ms}), m_waiter.requestedDelays());
}

TEST_F(RetrySenderUnknownAgentTest, EachIncidentGetsTheWholeBoundAgainAfterASuccess)
{
    EXPECT_CALL(m_performer, perform(_))
    // First incident: recovers on the first scheduled retry.
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(response(TransportStatus::Ok, 200)))
    // Second incident: starts over from the first delay and recovers after the last one.
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    EXPECT_EQ(OutcomeClass::Ok, m_guarded.send(makeSpec(), m_waiter, 2).outcome);
    EXPECT_EQ(OutcomeClass::Ok, m_guarded.send(makeSpec(), m_waiter, 2).outcome);

    EXPECT_FALSE(m_gate.paused());
    EXPECT_EQ((Delays {1000ms, 1000ms, 2000ms, 4000ms}), m_waiter.requestedDelays());
}

TEST_F(RetrySenderUnknownAgentTest, ShutdownDuringTheBoundInterruptsWithoutLatching)
{
    m_waiter.script({false});
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail("unknown_agent")));

    const auto result = m_guarded.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ(OutcomeClass::Interrupted, result.outcome);
    EXPECT_FALSE(m_gate.paused());
}

TEST_F(RetrySenderUnknownAgentTest, ASingleAttemptSendStillRetriesWithinTheWindow)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto result = m_guarded.send(makeSpec(), m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_FALSE(m_gate.paused());
    EXPECT_EQ((Delays {1000ms}), m_waiter.requestedDelays());
}

TEST_F(RetrySenderUnknownAgentTest, ADrainSendNeverWaits)
{
    // The drain on the stop path sends once with a waiter that is never stopped.
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail("unknown_agent")));

    const auto result = m_guarded.send(makeSpec(), m_waiter, 1, RetrySender::Mode::Drain);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_TRUE(m_waiter.requestedDelays().empty());
    EXPECT_TRUE(m_gate.paused()); // No window open: latches as before.
}

TEST_F(RetrySenderUnknownAgentTest, ADrainSendLeavesAnOpenWindowToItsOwner)
{
    m_waiter.script({false}); // The owner is interrupted with its window still open.
    EXPECT_CALL(m_performer, perform(_)).Times(4).WillRepeatedly(Return(authFail("unknown_agent")));
    m_guarded.send(makeSpec(), m_waiter, 2);
    ASSERT_TRUE(m_gate.unknownAgentWindowOpen());

    const auto result = m_guarded.send(makeSpec(), m_waiter, 1, RetrySender::Mode::Drain);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_FALSE(m_gate.paused());
}

TEST_F(RetrySenderUnknownAgentTest, AnEarlyWakeUpDoesNotShortenTheWait)
{
    // A sync session or notify_now wakes the waiter early; the retry must still wait its step.
    class EarlyWaker final : public Waiter
    {
        public:
            explicit EarlyWaker(FakeClock& clock)
                : m_clock(clock)
            {
            }

            bool waitFor(std::chrono::milliseconds timeout) override
            {
                m_clock.advance(std::min(timeout, std::chrono::milliseconds {100}));
                return true;
            }

        private:
            FakeClock& m_clock;
    };

    EarlyWaker waker {m_clock};
    std::vector<int64_t> sentAtMs;
    EXPECT_CALL(m_performer, perform(_))
    .WillRepeatedly(Invoke(
                        [&](const HttpRequestSpec&)
    {
        sentAtMs.push_back(std::chrono::duration_cast<std::chrono::milliseconds>(
                               m_clock.steadyNow().time_since_epoch()).count());
        return authFail("unknown_agent");
    }));

    m_guarded.send(makeSpec(), waker, 2);

    // Immediate one-shot retry, then 1, 2 and 4 s apart: the window ran out at 7 s.
    EXPECT_EQ((std::vector<int64_t> {0, 0, 1000, 3000, 7000}), sentAtMs);
    EXPECT_TRUE(m_gate.paused());
}

TEST_F(RetrySenderUnknownAgentTest, ATransportErrorLeavesTheWindowOpenForTheNextSend)
{
    EXPECT_CALL(m_performer, perform(_))
    // First send: the first retry meets a 502 and returns it; the window stays open.
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(response(TransportStatus::Ok, 502)))
    // Second send rejoins the same window and runs out its remaining 6 s.
    .WillRepeatedly(Return(authFail("unknown_agent")));

    EXPECT_NE(OutcomeClass::AuthFail, m_guarded.send(makeSpec(), m_waiter, 1).outcome);
    EXPECT_TRUE(m_gate.unknownAgentWindowOpen());
    EXPECT_FALSE(m_gate.paused());

    m_guarded.send(makeSpec(), m_waiter, 1);

    EXPECT_TRUE(m_gate.paused());
    EXPECT_EQ(1, m_reenrollRequested);
    EXPECT_EQ((Delays {1000ms, 1000ms, 2000ms, 3000ms}), m_waiter.requestedDelays());
}

TEST_F(RetrySenderUnknownAgentTest, RejoiningAWindowThatAlreadyRanOutEscalatesAtOnce)
{
    m_waiter.script({false}); // Leaves the window open, as a shutdown or a 5xx would.
    EXPECT_CALL(m_performer, perform(_)).Times(4).WillRepeatedly(Return(authFail("unknown_agent")));
    m_guarded.send(makeSpec(), m_waiter, 2);
    m_clock.advance(bound());

    m_guarded.send(makeSpec(), m_waiter, 2);

    EXPECT_TRUE(m_gate.paused());
    EXPECT_EQ(1, m_reenrollRequested);
}

TEST_F(RetrySenderUnknownAgentTest, AnUnknownAgentAfterABoundWithoutOneGetsAWholeWindow)
{
    m_waiter.script({false}); // Leaves the window open, as a shutdown or a 5xx would.
    EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Return(authFail("unknown_agent")));
    m_guarded.send(makeSpec(), m_waiter, 2);
    m_clock.advance(2 * bound()); // The worker was unreachable for longer than the window.

    m_waiter.script({true, true, true, true});
    m_guarded.send(makeSpec(), m_waiter, 2);

    // The first wait is the interrupted one; then a new incident retries a whole window again.
    EXPECT_EQ((Delays {1000ms, 1000ms, 2000ms, 4000ms}), m_waiter.requestedDelays());
    EXPECT_TRUE(m_gate.paused());
    EXPECT_EQ(1, m_reenrollRequested);
}

TEST_F(RetrySenderUnknownAgentTest, StepsGrowToTheCapAndTheLastOneEndsAtTheDeadline)
{
    RetrySender longWindow {m_performer, m_signer, m_clock, m_backoff, false, nullptr, &m_gate, {}, 40000ms};
    m_waiter.script({true, true, true, true, true, true, true, true});
    EXPECT_CALL(m_performer, perform(_)).WillRepeatedly(Return(authFail("unknown_agent")));

    longWindow.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ((Delays {1000ms, 2000ms, 4000ms, 8000ms, 15000ms, 10000ms}), m_waiter.requestedDelays());
    EXPECT_TRUE(m_gate.paused());
}

TEST_F(RetrySenderUnknownAgentTest, AnUnclassified401InsideTheWindowKeepsRetrying)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("a_class_from_the_future"))) // A proxy's 401, say.
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto result = m_guarded.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_FALSE(m_gate.paused());
    EXPECT_EQ((Delays {1000ms, 2000ms}), m_waiter.requestedDelays());
}

/// Wakes once and runs `onWake` first, as another stream would while this one waits.
class WakingWaiter final : public Waiter
{
    public:
        WakingWaiter(FakeClock& clock, std::function<void()> onWake)
            : m_clock(clock)
            , m_onWake(std::move(onWake))
        {
        }

        bool waitFor(std::chrono::milliseconds timeout) override
        {
            m_waits++;
            m_onWake();
            m_clock.advance(std::min(timeout, std::chrono::milliseconds {100}));
            return true;
        }

        int m_waits {0};

    private:
        FakeClock& m_clock;
        std::function<void()> m_onWake;
};

TEST_F(RetrySenderUnknownAgentTest, AWindowClosedElsewhereEndsTheWaitWithoutAnotherRequest)
{
    WakingWaiter waiter {m_clock, [this] { m_gate.closeUnknownAgentWindow(); }};
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail("unknown_agent")));

    const auto result = m_guarded.send(makeSpec(), waiter, 2);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_EQ(1, waiter.m_waits);
    EXPECT_FALSE(m_gate.paused());
    EXPECT_EQ(0, m_reenrollRequested);
}

TEST_F(RetrySenderUnknownAgentTest, ALatchElsewhereEndsTheWaitAtTheNextWakeUp)
{
    WakingWaiter waiter {m_clock, [this] { m_gate.reportAuthFailure(); }};
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail("unknown_agent")));

    m_guarded.send(makeSpec(), waiter, 2);

    EXPECT_EQ(1, waiter.m_waits);
    EXPECT_EQ(1, m_reenrollRequested); // Fired once, by the other stream.
}

TEST_F(RetrySenderUnknownAgentTest, AnAcceptedRequestOnAnotherSenderClosesTheWindow)
{
    RetrySender sibling {m_performer, m_signer, m_clock, m_backoff, false, nullptr, &m_gate, {}, bound()};
    m_waiter.script({false});
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    m_guarded.send(makeSpec(), m_waiter, 2);
    ASSERT_TRUE(m_gate.unknownAgentWindowOpen());

    EXPECT_EQ(OutcomeClass::Ok, sibling.send(makeSpec(), m_waiter, 1).outcome);
    EXPECT_FALSE(m_gate.unknownAgentWindowOpen());
}

TEST_F(RetrySenderUnknownAgentTest, AZeroBoundLatchesAtOnce)
{
    RetrySender unbounded {m_performer, m_signer, m_clock, m_backoff, false, nullptr, &m_gate};
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail("unknown_agent")));

    unbounded.send(makeSpec(), m_waiter, 2);

    EXPECT_TRUE(m_gate.paused());
    EXPECT_TRUE(m_waiter.requestedDelays().empty());
}

TEST_F(RetrySenderUnknownAgentTest, AnotherSendersLatchEndsTheBoundEarly)
{
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail("unknown_agent")));
    m_gate.reportAuthFailure(); // A sibling stream ran its own schedule out first.

    const auto result = m_guarded.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_TRUE(m_waiter.requestedDelays().empty());
    EXPECT_EQ(1, m_reenrollRequested); // Fired once, by the sibling.
}

TEST_F(RetrySenderUnknownAgentTest, ALatchDuringAWaitEndsTheBoundWithoutAnotherRequest)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec&)
    {
        m_gate.reportAuthFailure(); // A sibling stream latches while this one is still in its bound.
        return authFail("unknown_agent");
    }));

    const auto result = m_guarded.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_EQ((Delays {1000ms, 2000ms}), m_waiter.requestedDelays());
    EXPECT_EQ(1, m_reenrollRequested); // Fired once, by the sibling.
}

TEST_F(RetrySenderUnknownAgentTest, A415DuringTheBoundDisablesCompressionAndRetriesUncompressed)
{
    CompressionGate compression;
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true, &compression, &m_gate, {}, bound()};

    const std::string plain(200, 'a'); // Long enough to actually compress.
    HttpRequestSpec spec = makeSpec();
    spec.body = reinterpret_cast<const uint8_t*>(plain.data());
    spec.bodyLength = plain.size();

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(response(TransportStatus::Ok, 415)))
    .WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto result = compressing.send(spec, m_waiter, 2);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_TRUE(compression.disabled());
    EXPECT_FALSE(m_gate.paused());
}

TEST_F(RetrySenderUnknownAgentTest, OtherAuthFailureClassesNeverEnterTheBound)
{
    for (const auto* code :
            {"stale_token",
             "invalid_signature",
             "invalid_request",
             "enrollment_key_unavailable",
             "token_unknown",
             "token_expired",
             "token_revoked"
            })
    {
        EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(authFail(code)));

        const auto result = m_guarded.send(makeSpec(), m_waiter, 2);

        EXPECT_EQ(OutcomeClass::AuthFail, result.outcome) << code;
        EXPECT_FALSE(m_gate.paused()) << code;
        EXPECT_TRUE(m_waiter.requestedDelays().empty()) << code;
        ::testing::Mock::VerifyAndClearExpectations(&m_performer);
    }
}

TEST_F(RetrySenderUnknownAgentTest, ABoundThatEndsOnAnotherClassReturnsItUnescalated)
{
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("unknown_agent")))
    .WillOnce(Return(authFail("invalid_signature")));

    // The worker synced the key but the next 401 is now a different failure: not the identity's.
    const auto result = m_guarded.send(makeSpec(), m_waiter, 2);

    EXPECT_EQ(OutcomeClass::AuthFail, result.outcome);
    EXPECT_FALSE(m_gate.paused());
}

/// #39064's whole point: a surviving 401 that is not `unknown_agent` keeps the identity. The
/// outcome still reaches the caller as AuthFail (the request did fail to authenticate, and the
/// streams keep the batch for the next tick), but nothing pauses and nothing re-enrolls.
TEST_F(RetrySenderTest, OnlyUnknownAgentEscalatesToTheAuthGate)
{
    for (const auto* code :
            {"stale_token",
             "invalid_signature",
             "invalid_request",
             "enrollment_key_unavailable",
             "token_unknown",
             "token_expired",
             "token_revoked"
            })
    {
        ::testing::NiceMock<MockCallbackSink> sink;
        bool reenrollRequested = false;
        AuthGate gate {sink, [&reenrollRequested] {
                reenrollRequested = true;
            }};
        RetrySender guarded {m_performer, m_signer, m_clock, m_backoff, false, nullptr, &gate};

        EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(authFail(code))).WillOnce(Return(authFail(code)));

        const auto result = guarded.send(makeSpec(), m_waiter, 1);
        EXPECT_EQ(OutcomeClass::AuthFail, result.outcome) << code;
        EXPECT_FALSE(gate.paused()) << code;
        EXPECT_FALSE(reenrollRequested) << code;
        ::testing::Mock::VerifyAndClearExpectations(&m_performer);
    }
}

/// The fail-safe reading (D3): a 401 the agent cannot classify -- no body, a numeric `code`, an
/// intermediary's error page -- must retry and never discard the identity. An ambiguous answer
/// must not cost an agent its key.
TEST_F(RetrySenderTest, AnUnclassifiedAuthFailureNeverReenrolls)
{
    for (const auto& body :
            {
                std::string {},
                std::string {R"({"error":"Invalid client authentication","code":401})"},
                std::string {"<html>401 Unauthorized</html>"}
            })
    {
        ::testing::NiceMock<MockCallbackSink> sink;
        bool reenrollRequested = false;
        AuthGate gate {sink, [&reenrollRequested] {
                reenrollRequested = true;
            }};
        RetrySender guarded {m_performer, m_signer, m_clock, m_backoff, false, nullptr, &gate};

        auto unclassified = response(TransportStatus::Ok, 401);
        unclassified.body = body;

        EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(unclassified)).WillOnce(Return(unclassified));

        const auto result = guarded.send(makeSpec(), m_waiter, 1);
        EXPECT_EQ(OutcomeClass::AuthFail, result.outcome) << body;
        EXPECT_FALSE(gate.paused()) << body;
        EXPECT_FALSE(reenrollRequested) << body;
        ::testing::Mock::VerifyAndClearExpectations(&m_performer);
    }
}

/// `stale_token` keeps the behaviour that already fixes the common case within one call: the
/// one-shot skew correction runs before the grace retry, exactly as it did when every 401 was
/// treated alike. The class only decides what happens to a 401 that SURVIVES that retry.
TEST_F(RetrySenderTest, StaleTokenStillGetsTheSkewCorrectedGraceRetry)
{
    ::testing::NiceMock<MockCallbackSink> sink;
    AuthGate gate {sink, [] {
        }};
    RetrySender guarded {m_performer, m_signer, m_clock, m_backoff, false, nullptr, &gate};

    m_clock.setWall(1700000000); // Agent an hour behind the manager.
    auto stale = authFail("stale_token");
    stale.serverDateSeconds = 1700003600;

    EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(stale)).WillOnce(Return(response(TransportStatus::Ok, 200)));

    const auto result = guarded.send(makeSpec(), m_waiter, 1);
    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_EQ(3600, m_clock.appliedOffsetSeconds());
    EXPECT_EQ(1700003600, m_clock.wallSeconds()); // Corrected, so the retry signed with the right time.
    EXPECT_FALSE(gate.paused());
}

TEST_F(RetrySenderTest, VersionRejectionReturnsImmediately)
{
    EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(response(TransportStatus::Ok, 409)));
    const auto result = m_sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::VersionRejected, result.outcome);
}

TEST_F(RetrySenderTest, StopDuringTheDelayInterrupts)
{
    EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(response(TransportStatus::Ok, 500)));
    // Empty script: the first waitFor answers false (stop requested).
    const auto result = m_sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Interrupted, result.outcome);
}

TEST_F(RetrySenderTest, AbortedTransferSurfacesAsInterrupted)
{
    EXPECT_CALL(m_performer, perform(_)).WillOnce(Return(response(TransportStatus::Aborted, 0)));
    const auto result = m_sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Interrupted, result.outcome);
    EXPECT_TRUE(m_waiter.requestedDelays().empty()); // Never waits after an abort.
}

TEST_F(RetrySenderTest, MaxAttemptsBoundsTheLoop)
{
    EXPECT_CALL(m_performer, perform(_)).Times(3).WillRepeatedly(Return(response(TransportStatus::Timeout, 0)));
    m_waiter.script({true, true, true});

    const auto result = m_sender.send(makeSpec(), m_waiter, 3);

    EXPECT_EQ(OutcomeClass::Unreachable, result.outcome); // Timeout: no answer at all.
    EXPECT_EQ(2u, m_waiter.requestedDelays().size());     // No delay after the last attempt.
}

TEST_F(RetrySenderTest, WaiterStopFlagIsWiredAsTheAbortFlag)
{
    const std::atomic<bool>* seenFlag = nullptr;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        seenFlag = spec.abortFlag;
        return response(TransportStatus::Ok, 200);
    }));
    m_sender.send(makeSpec(), m_waiter, 1);
    EXPECT_EQ(m_waiter.stopFlag(), seenFlag);
}

TEST_F(RetrySenderTest, UnusableCredentialsArePermanentWithoutSending)
{
    const ConfigKeyProvider badProvider {"zz"};
    const JwtSigner badSigner {"001", badProvider};
    RetrySender sender {m_performer, badSigner, m_clock, m_backoff, false};
    EXPECT_CALL(m_performer, perform(_)).Times(0);

    const auto result = sender.send(makeSpec(), m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Permanent, result.outcome);
}

TEST_F(RetrySenderTest, FileBackedSpecsGetABearerWithoutReadingTheFile)
{
    // The bearer binds identity only, so a file body is never read to mint it:
    // a missing spool file is the performer's problem, not a credential failure.
    HttpRequestSpec spec;
    spec.target = "/stateful";
    spec.bodyFilePath = "/nonexistent/hc-spool/session.bin";
    std::vector<std::string> seenHeaders;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        seenHeaders = attempt.headers;
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = m_sender.send(spec, m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    ASSERT_EQ(3u, seenHeaders.size()); // agent-instance + the auth pair.
    EXPECT_TRUE(decodeBearer(seenHeaders[2], testAgentKeyHex())->signatureValid);
}

TEST_F(RetrySenderTest, CompressionDisabledLeavesBodyAndHeadersUnchanged)
{
    // m_sender is built with compressionEnabled=false: the default, and what
    // every test above this one already exercises implicitly.
    std::vector<uint8_t> receivedBody;
    std::vector<std::string> receivedHeaders;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & spec)
    {
        receivedBody.assign(spec.body, spec.body + spec.bodyLength);
        receivedHeaders = spec.headers;
        return response(TransportStatus::Ok, 200);
    }));

    const auto spec = makeSpec();
    const auto result = m_sender.send(spec, m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_THAT(receivedHeaders, Not(Contains("Content-Encoding: zstd")));
    ASSERT_EQ(spec.bodyLength, receivedBody.size());
    EXPECT_TRUE(std::equal(receivedBody.begin(), receivedBody.end(), spec.body));
}

TEST_F(RetrySenderTest, CompressedBodyCarriesAVerifiableBearerIndependentOfTheBytes)
{
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true};

    // A longer, repetitive body: makeSpec()'s 4-byte "body" wouldn't actually
    // shrink under zstd's frame overhead.
    const std::string plain(200, 'a');
    HttpRequestSpec spec = makeSpec();
    spec.body = reinterpret_cast<const uint8_t*>(plain.data());
    spec.bodyLength = plain.size();

    std::vector<uint8_t> receivedBody;
    std::vector<std::string> receivedHeaders;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        receivedBody.assign(attempt.body, attempt.body + attempt.bodyLength);
        receivedHeaders = attempt.headers;
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = compressing.send(spec, m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_THAT(receivedHeaders, Contains("Content-Encoding: zstd"));
    EXPECT_LT(receivedBody.size(), plain.size()); // Actually shrank.

    std::vector<uint8_t> decompressed(plain.size());
    const size_t decompressedSize =
        ZSTD_decompress(decompressed.data(), decompressed.size(), receivedBody.data(), receivedBody.size());
    ASSERT_FALSE(ZSTD_isError(decompressedSize));
    ASSERT_EQ(plain.size(), decompressedSize);
    EXPECT_EQ(plain, std::string(decompressed.begin(), decompressed.end()));

    // The bearer does not cover the body (compressed or not): it is simply a
    // valid token for agent 001 minted at the fake clock's time.
    const auto bearer = decodeBearer(receivedHeaders.back(), testAgentKeyHex());
    ASSERT_TRUE(bearer.has_value());
    EXPECT_TRUE(bearer->signatureValid);
    EXPECT_EQ("001", bearer->claims.at("sub"));
    EXPECT_EQ(m_clock.wallSeconds(), bearer->claims.at("iat").get<std::time_t>());
}

TEST_F(RetrySenderTest, CompressionEnabledSkipsFileBackedBodies)
{
    // Compression on, but no precompressedBodyFilePath set (the caller's job --
    // see CompressedFileBackedAttemptRejectedWith415RetriesOnceUncompressedAndSucceeds
    // below): a file-backed body is sent exactly as-is, no Content-Encoding, and
    // the bearer is minted without touching the file.
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true};
    HttpRequestSpec spec;
    spec.target = "/stateful";
    spec.bodyFilePath = "/nonexistent/hc-spool/session.bin";
    HttpRequestSpec seenSpec;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        seenSpec = attempt;
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = compressing.send(spec, m_waiter, 4);
    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_EQ(spec.bodyFilePath, seenSpec.bodyFilePath);
    EXPECT_THAT(seenSpec.headers, Not(Contains("Content-Encoding: zstd")));
    EXPECT_TRUE(decodeBearer(seenSpec.headers.back(), testAgentKeyHex())->signatureValid);
}

TEST_F(RetrySenderTest, CompressedAttemptRejectedWith415RetriesOnceUncompressedAndSucceeds)
{
    CompressionGate gate;
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true, &gate};

    const std::string plain(200, 'a'); // Long enough to actually compress.
    HttpRequestSpec spec = makeSpec();
    spec.body = reinterpret_cast<const uint8_t*>(plain.data());
    spec.bodyLength = plain.size();

    std::vector<std::vector<std::string>> seenHeadersPerAttempt;
    EXPECT_CALL(m_performer, perform(_))
    .Times(2)
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        seenHeadersPerAttempt.push_back(attempt.headers);
        return response(TransportStatus::Ok, 415);
    }))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        seenHeadersPerAttempt.push_back(attempt.headers);
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = compressing.send(spec, m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome); // The request itself still succeeded.
    ASSERT_EQ(2u, seenHeadersPerAttempt.size());
    EXPECT_THAT(seenHeadersPerAttempt[0], Contains("Content-Encoding: zstd"));
    EXPECT_THAT(seenHeadersPerAttempt[1], Not(Contains("Content-Encoding: zstd")));
    EXPECT_TRUE(gate.disabled()); // Latched for the rest of this agent's run.
}

TEST_F(RetrySenderTest, CompressionRejectionDisablesTheSharedGateForOtherSenders)
{
    // Two independent RetrySender instances (as two different streams would
    // each own) sharing ONE gate: the first's 415 must stop the second from
    // ever trying to compress, without the second seeing a 415 itself.
    CompressionGate gate;
    RetrySender first {m_performer, m_signer, m_clock, m_backoff, true, &gate};
    RetrySender second {m_performer, m_signer, m_clock, m_backoff, true, &gate};

    const std::string plain(200, 'a');
    HttpRequestSpec spec = makeSpec();
    spec.body = reinterpret_cast<const uint8_t*>(plain.data());
    spec.bodyLength = plain.size();

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 415))) // first: rejected.
    .WillOnce(Return(response(TransportStatus::Ok, 200))) // first's retry: uncompressed, succeeds.
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        // second's only attempt: the gate is already disabled, so it never
        // even tries to compress -- no header, no wasted round trip.
        EXPECT_THAT(attempt.headers, Not(Contains("Content-Encoding: zstd")));
        return response(TransportStatus::Ok, 200);
    }));

    first.send(spec, m_waiter, 1);
    ASSERT_TRUE(gate.disabled());
    const auto result = second.send(spec, m_waiter, 1);
    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
}

TEST_F(RetrySenderTest, SecondCompressionRejectionTerminatesWithoutLooping)
{
    // No gate here: nothing disables compression between attempts, so both
    // calls try to compress -- proving the one-shot retry is bounded per
    // send() call regardless, not just because the gate happened to help.
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true};
    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(response(TransportStatus::Ok, 415)));

    const auto result = compressing.send(makeSpec(), m_waiter, 4); // maxAttempts=4, but never a 3rd call.
    EXPECT_EQ(OutcomeClass::CompressionRejected, result.outcome);
}

TEST_F(RetrySenderTest, AuthFailureFromTheCompressionRetryStillGetsItsOwnGraceRetry)
{
    // The 415's one-shot uncompressed retry can itself land a transient 401.
    // That 401 must get its own fresh-timestamp grace retry -- not skip
    // straight past it just because the compression retry already ran.
    ::testing::NiceMock<MockCallbackSink> sink;
    AuthGate authGate {sink, [] {
        }};
    CompressionGate compressionGate;
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true, &compressionGate, &authGate};

    const std::string plain(200, 'a'); // Long enough to actually compress.
    HttpRequestSpec spec = makeSpec();
    spec.body = reinterpret_cast<const uint8_t*>(plain.data());
    spec.bodyLength = plain.size();

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Return(response(TransportStatus::Ok, 415)))  // Rejected: retry uncompressed.
    .WillOnce(Return(response(TransportStatus::Ok, 401)))  // Uncompressed retry: transient 401.
    .WillOnce(Return(response(TransportStatus::Ok, 200))); // Auth grace retry: recovers.

    const auto result = compressing.send(spec, m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_FALSE(authGate.paused()); // Recovered by its own grace retry: never escalated.
}

TEST_F(RetrySenderTest, PrecompressedFileBodyIsUsedWithAFreshBearer)
{
    // /stateful's own caller (StatefulStream) compresses once, up front, and
    // hands the sibling's path/size here -- attemptOnce() must swap it in
    // (the bearer is independent of the bytes either way).
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true};

    const std::string originalPath = writeTempFile("hc_rs_original.bin", "the original body");
    const std::string compressedPath = writeTempFile("hc_rs_precompressed.bin", "zstd-ish bytes");

    HttpRequestSpec spec;
    spec.target = "/stateful";
    spec.bodyFilePath = originalPath;
    spec.bodyFileSize = 17;
    spec.precompressedBodyFilePath = compressedPath;
    spec.precompressedBodyFileSize = 14;

    std::string seenBodyFilePath;
    uint64_t seenBodyFileSize = 0;
    std::vector<std::string> seenHeaders;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        seenBodyFilePath = attempt.bodyFilePath;
        seenBodyFileSize = attempt.bodyFileSize;
        seenHeaders = attempt.headers;
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = compressing.send(spec, m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_EQ(compressedPath, seenBodyFilePath);
    EXPECT_EQ(14u, seenBodyFileSize);
    EXPECT_THAT(seenHeaders, Contains("Content-Encoding: zstd"));

    ASSERT_EQ(4u, seenHeaders.size()); // Content-Encoding + agent-instance + the auth pair.
    EXPECT_TRUE(decodeBearer(seenHeaders.back(), testAgentKeyHex())->signatureValid);
}

TEST_F(RetrySenderTest, CompressedFileBackedAttemptRejectedWith415RetriesOnceUncompressedAndSucceeds)
{
    CompressionGate gate;
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true, &gate};

    const std::string originalPath = writeTempFile("hc_rs_415_original.bin", "the original body");
    const std::string compressedPath = writeTempFile("hc_rs_415_precompressed.bin", "zstd-ish bytes");

    HttpRequestSpec spec;
    spec.target = "/stateful";
    spec.bodyFilePath = originalPath;
    spec.bodyFileSize = 17;
    spec.precompressedBodyFilePath = compressedPath;
    spec.precompressedBodyFileSize = 14;

    std::vector<std::string> firstBodyFilePathAndHeaders;
    std::vector<std::string> secondBodyFilePathAndHeaders;
    EXPECT_CALL(m_performer, perform(_))
    .Times(2)
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        firstBodyFilePathAndHeaders = attempt.headers;
        firstBodyFilePathAndHeaders.push_back(attempt.bodyFilePath);
        return response(TransportStatus::Ok, 415);
    }))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        secondBodyFilePathAndHeaders = attempt.headers;
        secondBodyFilePathAndHeaders.push_back(attempt.bodyFilePath);
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = compressing.send(spec, m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_THAT(firstBodyFilePathAndHeaders, Contains("Content-Encoding: zstd"));
    EXPECT_THAT(firstBodyFilePathAndHeaders, Contains(compressedPath));
    EXPECT_THAT(secondBodyFilePathAndHeaders, Not(Contains("Content-Encoding: zstd")));
    EXPECT_THAT(secondBodyFilePathAndHeaders, Contains(originalPath));
    EXPECT_TRUE(gate.disabled());
}

TEST_F(RetrySenderTest, SecondFileBackedCompressionRejectionTerminatesWithoutLooping)
{
    // No gate here: nothing disables compression between attempts, so both
    // calls keep trying the precompressed sibling -- proving the one-shot
    // retry is bounded per send() call for file bodies too, not just because
    // the gate happened to help.
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true};

    const std::string originalPath = writeTempFile("hc_rs_loop_original.bin", "the original body");
    const std::string compressedPath = writeTempFile("hc_rs_loop_precompressed.bin", "zstd-ish bytes");

    HttpRequestSpec spec;
    spec.target = "/stateful";
    spec.bodyFilePath = originalPath;
    spec.bodyFileSize = 17;
    spec.precompressedBodyFilePath = compressedPath;
    spec.precompressedBodyFileSize = 14;

    EXPECT_CALL(m_performer, perform(_)).Times(2).WillRepeatedly(Return(response(TransportStatus::Ok, 415)));

    const auto result = compressing.send(spec, m_waiter, 4); // maxAttempts=4, but never a 3rd call.
    EXPECT_EQ(OutcomeClass::CompressionRejected, result.outcome);
}

TEST_F(RetrySenderTest, FileBackedSenderSkipsCompressionOnceTheSharedGateIsAlreadyDisabled)
{
    // The gate is shared across every stream regardless of body shape: an
    // in-memory sender's earlier 415 must stop a file-backed sender from ever
    // trying to compress, without it seeing a 415 itself.
    CompressionGate gate;
    gate.reportRejected();
    RetrySender compressing {m_performer, m_signer, m_clock, m_backoff, true, &gate};

    const std::string originalPath = writeTempFile("hc_rs_gate_original.bin", "the original body");

    HttpRequestSpec spec;
    spec.target = "/stateful";
    spec.bodyFilePath = originalPath;
    spec.bodyFileSize = 17;
    spec.precompressedBodyFilePath = writeTempFile("hc_rs_gate_precompressed.bin", "zstd-ish bytes");
    spec.precompressedBodyFileSize = 14;

    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        EXPECT_THAT(attempt.headers, Not(Contains("Content-Encoding: zstd")));
        EXPECT_EQ(originalPath, attempt.bodyFilePath);
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = compressing.send(spec, m_waiter, 1);
    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
}

// #38492/#38491: the configured endpoint is folded into the wire target. The
// manager routes on the literal request-target (prefix included); the bearer
// token binds the agent's identity only, so the same token is valid for the
// bare and the prefixed target alike -- a prefix mismatch is a 404, never a 401.

TEST_F(RetrySenderTest, NoEndpointConfiguredLeavesTheTargetBare)
{
    // m_sender (the fixture default) is built with no serverEndpoint --
    // every other test in this file already relies on this being a no-op.
    HttpRequestSpec seenSpec;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        seenSpec = attempt;
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = m_sender.send(makeSpec(), m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    EXPECT_EQ("/stateless", seenSpec.target);
}

TEST_F(RetrySenderTest, ConfiguredEndpointIsFoldedIntoTheWireTargetOnly)
{
    RetrySender withEndpoint {m_performer, m_signer, m_clock, m_backoff, false, nullptr, nullptr, "wazuh-manager"};

    HttpRequestSpec seenSpec;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        seenSpec = attempt;
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = withEndpoint.send(makeSpec(), m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    // The wire target carries the prefix...
    ASSERT_EQ("/wazuh-manager/stateless", seenSpec.target);

    // ...and the Authorization header is a plain bearer for agent 001 that says
    // nothing about the target: verifiable with the key, no target inside it.
    const auto bearer = decodeBearer(seenSpec.headers.back(), testAgentKeyHex());
    ASSERT_TRUE(bearer.has_value());
    EXPECT_TRUE(bearer->signatureValid);
    EXPECT_EQ("001", bearer->claims.at("sub"));
    EXPECT_EQ(std::string::npos, seenSpec.headers.back().find("stateless"));
}

TEST_F(RetrySenderTest, ConfiguredEndpointComposesWithFileBackedTargets)
{
    RetrySender withEndpoint {m_performer, m_signer, m_clock, m_backoff, false, nullptr, nullptr, "wazuh-manager"};

    const std::string path = writeTempFile("hc_rs_endpoint_stateful.bin", "the body");

    HttpRequestSpec spec;
    spec.target = "/stateful";
    spec.bodyFilePath = path;
    spec.bodyFileSize = 8;

    HttpRequestSpec seenSpec;
    EXPECT_CALL(m_performer, perform(_))
    .WillOnce(Invoke(
                  [&](const HttpRequestSpec & attempt)
    {
        seenSpec = attempt;
        return response(TransportStatus::Ok, 200);
    }));

    const auto result = withEndpoint.send(spec, m_waiter, 1);

    EXPECT_EQ(OutcomeClass::Ok, result.outcome);
    ASSERT_EQ("/wazuh-manager/stateful", seenSpec.target);

    EXPECT_TRUE(decodeBearer(seenSpec.headers.back(), testAgentKeyHex())->signatureValid);
}

// A re-enrollment can swap the id between a separate agentId() read and sign(): the body built for
// 001 must be compared with the id the token names, 002 here, or it goes out and gets a 403.
TEST_F(RetrySenderTest, TheBodysIdIsComparedWithTheIdTheTokenNames)
{
    struct SwappedBeforeSigning final : ISigner
    {
        explicit SwappedBeforeSigning(const ISigner& signsAs)
            : m_signsAs(signsAs)
        {
        }

        std::optional<SignedHeaders> sign(std::time_t timestamp) const override
        {
            return m_signsAs.sign(timestamp);
        }

        std::string agentId() const override
        {
            return "001";
        }

        const ISigner& m_signsAs;
    };

    JwtSigner newIdentity("002", m_keyProvider);
    SwappedBeforeSigning signer(newIdentity);
    RetrySender sender(m_performer, signer, m_clock, m_backoff, false);
    auto spec = makeSpec();
    spec.target = "/stateful";
    spec.agentId = "001";

    EXPECT_CALL(m_performer, perform(_)).Times(0);
    EXPECT_EQ(OutcomeClass::Permanent, sender.send(spec, m_waiter, 4).outcome);
}
