/*
 * Wazuh content manager
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _CONSUMER_WAIT_LOG_HPP
#define _CONSUMER_WAIT_LOG_HPP

#include "loggerHelper.h"
#include "sharedDefs.hpp"
#include <cstddef>
#include <string>
#include <utility>

/**
 * @brief The log lines of one wait for the CTI consumer to become ready.
 *
 * While the indexer keeps the consumer `failed`, IndexerDownloader polls it once a minute. A
 * failure episode -- consecutive reads of `failed`, ended by any other status read -- logs a
 * single warning, on its `warnAfter`-th poll: the earlier polls may only be the indexer settling
 * after a restart and stay at debug level, and the later ones would repeat a warning the operator
 * already has. A failed query does not end the episode: it says nothing about the consumer. When
 * the wait warned about a failure, the consumer becoming ready is logged as a recovery, so the
 * warning has a matching line that closes it.
 *
 * Kept apart from IndexerDownloader.hpp so it can be unit-tested: that class reads the consumer
 * status through IndexerConnectorSync by concrete type, so nothing inside it runs without a live
 * indexer.
 */
class ConsumerWaitLog final
{
public:
    /**
     * @brief One instance per wait.
     *
     * @param consumerId Id of the consumer status document.
     * @param index Index that holds the consumer status document.
     * @param pollSeconds Seconds between two polls, as written in the lines.
     * @param warnAfter Failed poll of an episode that logs the warning.
     */
    ConsumerWaitLog(std::string consumerId, std::string index, std::size_t pollSeconds, std::size_t warnAfter)
        : m_consumerId(std::move(consumerId))
        , m_index(std::move(index))
        , m_pollSeconds(pollSeconds)
        , m_warnAfter(warnAfter)
    {
    }

    /**
     * @brief The consumer status read `failed`.
     */
    void onFailed()
    {
        ++m_failedInEpisode;
        if (m_failedInEpisode == m_warnAfter)
        {
            m_warnedInWait = true;
            logWarn(WM_CONTENTUPDATER,
                    "IndexerDownloader: Consumer '%s' in '%s' reports a failed status. Waiting %zus before retrying.",
                    m_consumerId.c_str(),
                    m_index.c_str(),
                    m_pollSeconds);
        }
        else if (m_failedInEpisode < m_warnAfter)
        {
            logDebug2(WM_CONTENTUPDATER,
                      "IndexerDownloader: Consumer '%s' in '%s' reports a failed status — waiting %zus before retrying "
                      "(attempt %zu/%zu).",
                      m_consumerId.c_str(),
                      m_index.c_str(),
                      m_pollSeconds,
                      m_failedInEpisode,
                      m_warnAfter);
        }
        else
        {
            logDebug2(
                WM_CONTENTUPDATER,
                "IndexerDownloader: Consumer '%s' in '%s' still reports a failed status (%zu failed polls in this "
                "episode). Waiting %zus before retrying.",
                m_consumerId.c_str(),
                m_index.c_str(),
                m_failedInEpisode,
                m_pollSeconds);
        }
    }

    /**
     * @brief The consumer status read something other than `failed` or `ready`: the failure episode ends.
     */
    void onOtherStatus()
    {
        m_failedInEpisode = 0;
    }

    /**
     * @brief The consumer status read `ready`: the feed download starts.
     */
    void onReady()
    {
        m_failedInEpisode = 0;
        if (m_warnedInWait)
        {
            logInfo(WM_CONTENTUPDATER,
                    "IndexerDownloader: Consumer '%s' in '%s' recovered from a failed status. Starting feed download.",
                    m_consumerId.c_str(),
                    m_index.c_str());
        }
        else
        {
            logInfo(WM_CONTENTUPDATER,
                    "IndexerDownloader: Consumer '%s' in index '%s' is ready. Starting feed download.",
                    m_consumerId.c_str(),
                    m_index.c_str());
        }
    }

private:
    std::string m_consumerId;
    std::string m_index;
    std::size_t m_pollSeconds;
    std::size_t m_warnAfter;
    std::size_t m_failedInEpisode {0};
    bool m_warnedInWait {false};
};

#endif // _CONSUMER_WAIT_LOG_HPP
