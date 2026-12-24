/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <gtest/gtest.h>

#include "configRetryBackoff.hpp"
#include "fakeSysSeams.hpp"

#include <chrono>
#include <string>

using namespace std::chrono_literals;

namespace
{
    constexpr ConfigRetryBackoff::Waits WAITS {10s, 40s};

    class ConfigRetryBackoffTest : public ::testing::Test
    {
        protected:
            /// Fail, check that the hash waits exactly `wait`, and leave the clock at its end.
            void expectWaitAfterFailure(const std::string& hash, std::chrono::milliseconds wait)
            {
                m_backoff.recordFailure(hash, WAITS);
                m_clock.advance(wait - 1ms);
                EXPECT_TRUE(m_backoff.isWaiting(hash));
                m_clock.advance(1ms);
                EXPECT_FALSE(m_backoff.isWaiting(hash));
            }

            FakeClock m_clock;
            ConfigRetryBackoff m_backoff {m_clock};
    };
} // namespace

TEST_F(ConfigRetryBackoffTest, OnlyAHashThatFailedWaits)
{
    m_backoff.recordFailure("aaaa", WAITS);

    EXPECT_TRUE(m_backoff.isWaiting("aaaa"));
    EXPECT_FALSE(m_backoff.isWaiting("bbbb"));
}

TEST_F(ConfigRetryBackoffTest, TheWaitDoublesUpToItsMaximum)
{
    expectWaitAfterFailure("aaaa", 10s);
    expectWaitAfterFailure("aaaa", 20s);
    expectWaitAfterFailure("aaaa", 40s);
    expectWaitAfterFailure("aaaa", 40s);
}

TEST_F(ConfigRetryBackoffTest, AnotherHashFailingKeepsTheFirstWait)
{
    m_backoff.recordFailure("aaaa", WAITS);
    m_backoff.recordFailure("bbbb", WAITS);

    EXPECT_TRUE(m_backoff.isWaiting("aaaa"));
    EXPECT_TRUE(m_backoff.isWaiting("bbbb"));
}

TEST_F(ConfigRetryBackoffTest, TheSameFailureReportedTwiceCountsOnce)
{
    m_backoff.recordFailure("aaaa", WAITS);
    expectWaitAfterFailure("aaaa", 10s);
}

TEST_F(ConfigRetryBackoffTest, AHashThatStoppedFailingStartsOver)
{
    expectWaitAfterFailure("aaaa", 10s);
    m_clock.advance(1h);
    expectWaitAfterFailure("aaaa", 10s);
}

TEST_F(ConfigRetryBackoffTest, TheOldestFailureMakesRoomForANewOne)
{
    for (int i = 0; i <= 8; i++)
    {
        m_backoff.recordFailure(std::to_string(i), WAITS);
    }

    EXPECT_FALSE(m_backoff.isWaiting("0"));
    EXPECT_TRUE(m_backoff.isWaiting("1"));
    EXPECT_TRUE(m_backoff.isWaiting("8"));
}
