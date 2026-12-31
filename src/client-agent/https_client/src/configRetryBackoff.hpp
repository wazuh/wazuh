/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_CONFIG_RETRY_BACKOFF_HPP
#define _HC_CONFIG_RETRY_BACKOFF_HPP

#include "sysSeams.hpp"

#include <chrono>
#include <mutex>
#include <string>
#include <vector>

/**
 * @brief How long to leave a shared configuration alone after it failed.
 *
 * The manager reports the same hash on every Notify, so without a wait the
 * agent would download a failing configuration again every few seconds. Each
 * hash has its own wait, which doubles every time that hash fails again.
 * Another hash doesn't cancel it: the nodes of a cluster can report different
 * hashes in turn.
 *
 * A hash is never given up for good. On a cluster, the node that reports a hash
 * and the one that serves the download can differ, so the hash that failed may
 * not be the one that was reported.
 *
 * Guarded: the control thread records failed downloads and the dispatcher
 * thread failed applies.
 */
class ConfigRetryBackoff final
{
    public:
        struct Waits
        {
            std::chrono::milliseconds first;
            std::chrono::milliseconds max;
        };

        explicit ConfigRetryBackoff(const IClock& clock)
            : m_clock(clock)
        {
        }

        /// Start the hash's wait, twice as long as its previous one. A second
        /// report during the wait belongs to the same failure and is ignored.
        void recordFailure(const std::string& hash, const Waits& waits);

        /// Whether it is too soon to download this hash again.
        bool isWaiting(const std::string& hash) const;

    private:
        struct Failure
        {
            std::string hash;
            std::chrono::milliseconds wait;
            std::chrono::steady_clock::time_point retryAt;
        };

        void forgetOldFailures(std::chrono::steady_clock::time_point now);

        const IClock& m_clock;
        mutable std::mutex m_mutex;
        std::vector<Failure> m_failures;
};

#endif // _HC_CONFIG_RETRY_BACKOFF_HPP
