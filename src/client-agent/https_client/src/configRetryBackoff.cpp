/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "configRetryBackoff.hpp"

#include <algorithm>

namespace
{
    /// Failures remembered at once; the oldest one makes room.
    constexpr size_t MAX_FAILURES = 8;

    /// How long after its wait a hash that didn't fail again is forgotten. Longer than a
    /// download with its retries, so that a hash which keeps failing keeps its longer wait.
    constexpr std::chrono::hours FORGET_AFTER {1};
} // namespace

void ConfigRetryBackoff::recordFailure(const std::string& hash, const Waits& waits)
{
    const auto now = m_clock.steadyNow();
    std::lock_guard<std::mutex> lock(m_mutex);
    forgetOldFailures(now);

    const auto known = std::find_if(m_failures.begin(), m_failures.end(), [&hash](const Failure & failure)
    {
        return failure.hash == hash;
    });

    auto wait = waits.first;

    if (known != m_failures.end())
    {
        if (now < known->retryAt)
        {
            return;
        }

        wait = std::clamp(known->wait * 2, waits.first, waits.max);
        m_failures.erase(known);
    }

    if (m_failures.size() == MAX_FAILURES)
    {
        m_failures.erase(m_failures.begin());
    }

    m_failures.push_back({hash, wait, now + wait});
}

bool ConfigRetryBackoff::isWaiting(const std::string& hash) const
{
    const auto now = m_clock.steadyNow();
    std::lock_guard<std::mutex> lock(m_mutex);
    return std::any_of(m_failures.begin(), m_failures.end(), [&](const Failure & failure)
    {
        return failure.hash == hash && now < failure.retryAt;
    });
}

void ConfigRetryBackoff::forgetOldFailures(std::chrono::steady_clock::time_point now)
{
    m_failures.erase(std::remove_if(m_failures.begin(), m_failures.end(), [now](const Failure & failure)
    {
        return now >= failure.retryAt + FORGET_AFTER;
    }), m_failures.end());
}
