/*
 * Wazuh content manager - Unit Tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * The log lines of one wait for the CTI consumer to become ready: a failure episode warns once, on
 * its warnAfter-th failed poll, and a ready consumer after a warning logs a recovery.
 */

#include "consumerWaitLog.hpp"
#include "scopedLogCapture.hpp"

#include "gtest/gtest.h"

#include <algorithm>
#include <string>
#include <vector>

namespace
{
    using ContentManagerTestLog::LogLine;
    using ContentManagerTestLog::ScopedLogCapture;

    constexpr std::size_t POLL_SECONDS {60};
    constexpr std::size_t WARN_AFTER {3};

    const std::string WARNING_TEXT {
        "IndexerDownloader: Consumer 'c' in 'i' reports a failed status. Waiting 60s before retrying."};
    const std::string RECOVERED_TEXT {
        "IndexerDownloader: Consumer 'c' in 'i' recovered from a failed status. Starting feed download."};
    const std::string READY_TEXT {"IndexerDownloader: Consumer 'c' in index 'i' is ready. Starting feed download."};

    ConsumerWaitLog makeLog()
    {
        return ConsumerWaitLog {"c", "i", POLL_SECONDS, WARN_AFTER};
    }

    void failed(ConsumerWaitLog& log, int times)
    {
        for (int n = 0; n < times; ++n)
        {
            log.onFailed();
        }
    }

    std::size_t countLevel(const std::vector<LogLine>& lines, const int level)
    {
        return static_cast<std::size_t>(
            std::count_if(lines.begin(), lines.end(), [level](const LogLine& line) { return line.level == level; }));
    }

    std::size_t countText(const std::vector<LogLine>& lines, const std::string& fragment)
    {
        return static_cast<std::size_t>(std::count_if(lines.begin(),
                                                      lines.end(),
                                                      [&fragment](const LogLine& line)
                                                      { return line.text.find(fragment) != std::string::npos; }));
    }

    bool contains(const LogLine& line, const std::string& fragment)
    {
        return line.text.find(fragment) != std::string::npos;
    }
} // namespace

TEST(ConsumerWaitLogTest, BelowThresholdStaysAtDebug)
{
    ScopedLogCapture capture;
    auto log = makeLog();
    failed(log, 2);

    const auto lines = capture.lines();
    ASSERT_EQ(lines.size(), 2u);
    EXPECT_EQ(lines[0].level, Log::LOGLEVEL_DEBUG_VERBOSE);
    EXPECT_EQ(lines[1].level, Log::LOGLEVEL_DEBUG_VERBOSE);
    EXPECT_TRUE(contains(lines[0], "(attempt 1/3)")) << lines[0].text;
    EXPECT_TRUE(contains(lines[1], "(attempt 2/3)")) << lines[1].text;
}

TEST(ConsumerWaitLogTest, WarnsOncePerEpisode)
{
    ScopedLogCapture capture;
    auto log = makeLog();
    failed(log, 5);

    const auto lines = capture.lines();
    ASSERT_EQ(lines.size(), 5u);
    EXPECT_EQ(lines[0].level, Log::LOGLEVEL_DEBUG_VERBOSE);
    EXPECT_TRUE(contains(lines[0], "(attempt 1/3)")) << lines[0].text;
    EXPECT_EQ(lines[1].level, Log::LOGLEVEL_DEBUG_VERBOSE);
    EXPECT_TRUE(contains(lines[1], "(attempt 2/3)")) << lines[1].text;
    EXPECT_EQ(lines[2].level, Log::LOGLEVEL_WARNING);
    EXPECT_EQ(lines[2].text, WARNING_TEXT);
    EXPECT_EQ(lines[3].level, Log::LOGLEVEL_DEBUG_VERBOSE);
    EXPECT_TRUE(contains(lines[3], "still reports a failed status (4 failed polls in this episode)")) << lines[3].text;
    EXPECT_EQ(lines[4].level, Log::LOGLEVEL_DEBUG_VERBOSE);
    EXPECT_TRUE(contains(lines[4], "(5 failed polls in this episode)")) << lines[4].text;
}

TEST(ConsumerWaitLogTest, OtherStatusStartsANewEpisode)
{
    ScopedLogCapture capture;
    auto log = makeLog();
    failed(log, 3);
    log.onOtherStatus();
    failed(log, 3);

    EXPECT_EQ(countLevel(capture.lines(), Log::LOGLEVEL_WARNING), 2u);
}

TEST(ConsumerWaitLogTest, ShortEpisodesNeverWarn)
{
    ScopedLogCapture capture;
    auto log = makeLog();
    for (int episode = 0; episode < 3; ++episode)
    {
        failed(log, 2);
        log.onOtherStatus();
    }

    EXPECT_EQ(countLevel(capture.lines(), Log::LOGLEVEL_WARNING), 0u);
}

TEST(ConsumerWaitLogTest, ReadyAfterWarningLogsRecovery)
{
    ScopedLogCapture capture;
    auto log = makeLog();
    failed(log, 3);
    log.onReady();

    const auto lines = capture.lines();
    EXPECT_EQ(countLevel(lines, Log::LOGLEVEL_INFO), 1u);
    const auto info =
        std::find_if(lines.begin(), lines.end(), [](const LogLine& l) { return l.level == Log::LOGLEVEL_INFO; });
    ASSERT_NE(info, lines.end());
    EXPECT_EQ(info->text, RECOVERED_TEXT);
    EXPECT_EQ(countText(lines, "is ready"), 0u);
}

TEST(ConsumerWaitLogTest, RecoveryOutlivesTheEpisode)
{
    ScopedLogCapture capture;
    auto log = makeLog();
    failed(log, 3);
    log.onOtherStatus();
    log.onReady();

    const auto lines = capture.lines();
    EXPECT_EQ(countLevel(lines, Log::LOGLEVEL_INFO), 1u);
    EXPECT_EQ(countText(lines, "recovered from a failed status"), 1u);
    EXPECT_EQ(countText(lines, "is ready"), 0u);
}

TEST(ConsumerWaitLogTest, ReadyWithoutWarningLogsReady)
{
    {
        ScopedLogCapture capture;
        auto log = makeLog();
        log.onReady();

        const auto lines = capture.lines();
        ASSERT_EQ(lines.size(), 1u);
        EXPECT_EQ(lines[0].level, Log::LOGLEVEL_INFO);
        EXPECT_EQ(lines[0].text, READY_TEXT);
        EXPECT_EQ(countText(lines, "recovered"), 0u);
    }
    {
        ScopedLogCapture capture;
        auto log = makeLog();
        failed(log, 2);
        log.onReady();

        const auto lines = capture.lines();
        EXPECT_EQ(countLevel(lines, Log::LOGLEVEL_INFO), 1u);
        const auto info =
            std::find_if(lines.begin(), lines.end(), [](const LogLine& l) { return l.level == Log::LOGLEVEL_INFO; });
        ASSERT_NE(info, lines.end());
        EXPECT_EQ(info->text, READY_TEXT);
        EXPECT_EQ(countText(lines, "recovered"), 0u);
    }
}
