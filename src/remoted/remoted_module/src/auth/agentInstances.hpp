/*
 * Wazuh auth middleware (framework-agnostic)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include "jwt/base64Url.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <string_view>

namespace remoted::auth
{

    /// Request header a 5.0.1 or later agent sends with every request: 8 random bytes drawn when
    /// the agent process starts, as 11 canonical base64url characters. It is not part of the token:
    /// a 5.0.0 manager rejects a token with a member it does not know, and ignores a header.
    inline constexpr std::string_view kAgentInstanceHeader {"agent-instance"};
    inline constexpr std::size_t kAgentInstanceBytes = 8;

    /// The instance of a request without a usable header: a 5.0.0 agent, or a tool. Tracked like
    /// any other value, so an agent id used with and without the header alternates too.
    inline constexpr std::uint64_t kNoAgentInstance = 1;

    /// Length of the window in which the returns of one agent id are counted.
    inline constexpr std::int64_t kInstanceWindowSec = 300;

    /// Returns inside one window that mean more than one running agent. A request of a stopped
    /// agent that arrives after the first one of its successor costs two returns (its own and the
    /// successor's next request), so two restarts in one window stay below the limit.
    inline constexpr std::uint32_t kInstanceReturnLimit = 5;

    /// Minimum time between two reports of the same agent id.
    inline constexpr std::int64_t kInstanceReportIntervalSec = 300;

    /// Agent ids named in the log per kInstanceReportIntervalSec, over all agent ids. Past it the
    /// reports are counted: a proxy that drops the header on some requests makes every agent behind
    /// it look like two.
    inline constexpr std::uint32_t kInstanceReportLinesPerInterval = 50;

    /**
     * @brief The value of an `agent-instance` header as a number, read big-endian.
     *
     * @return kNoAgentInstance when the header is absent or is not the canonical base64url text of
     *         8 bytes. The header is not a credential, so a bad one is ignored, never rejected.
     */
    inline std::uint64_t parseAgentInstance(std::string_view header)
    {
        if (!jwt_profile::v1::isCanonicalBase64UrlOf(header, kAgentInstanceBytes))
        {
            return kNoAgentInstance;
        }
        std::uint64_t instance {0};
        const auto bytes = jwt_profile::v1::base64UrlDecodeCanonical(header);
        for (const unsigned char byte : *bytes)
        {
            instance = (instance << 8) | byte;
        }
        // 0 marks an empty slot.
        return instance == 0 ? kNoAgentInstance : instance;
    }

    /**
     * @brief The agent instances recently seen for one agent id.
     *
     * An agent that restarts brings an instance never seen before, and the previous one does not
     * come back. Two running agents that sign with one key alternate, so an instance that is not
     * the latest one keeps returning.
     */
    struct AgentInstances
    {
        std::array<std::uint64_t, 8> recent {}; ///< Most recent first; 0 is an empty slot.
        std::int64_t windowStartSec {0};
        std::int64_t lastReportSec {0};
        std::uint64_t lastReportedInstance {0};
        std::uint32_t returns {0};
    };

    /**
     * @brief Records the instance of one verified request.
     *
     * @param instance parseAgentInstance() of the request's header.
     * @param nowSec   Wall-clock seconds; a clock that steps back restarts the window.
     * @return true when the caller must report the agent id: kInstanceReturnLimit returns of an
     *         earlier instance happened inside kInstanceWindowSec, and the id was not reported in
     *         the last kInstanceReportIntervalSec. Consecutive reports are triggered by different
     *         instances when possible, so they name different endpoints.
     */
    inline bool recordInstance(AgentInstances& entry, std::uint64_t instance, std::int64_t nowSec) noexcept
    {
        auto& recent = entry.recent;
        if (instance == 0 || instance == recent.front())
        {
            return false;
        }

        auto it = std::find(recent.begin() + 1, recent.end(), instance);
        const bool returned = it != recent.end();
        if (!returned)
        {
            it = recent.end() - 1;
        }
        std::rotate(recent.begin(), it, it + 1);
        recent.front() = instance;

        if (!returned)
        {
            return false;
        }
        if (nowSec < entry.windowStartSec || nowSec - entry.windowStartSec > kInstanceWindowSec)
        {
            entry.windowStartSec = nowSec;
            entry.returns = 0;
        }
        if (++entry.returns < kInstanceReturnLimit)
        {
            return false;
        }
        // Stay at the limit while the window lasts: every further return is a detection, which
        // lets the report wait for an instance other than the one reported last.
        entry.returns = kInstanceReturnLimit - 1;

        const bool first = entry.lastReportSec == 0 || nowSec < entry.lastReportSec;
        const auto sinceReport = nowSec - entry.lastReportSec;
        if (!first && (sinceReport < kInstanceReportIntervalSec ||
                       (instance == entry.lastReportedInstance && sinceReport < 2 * kInstanceReportIntervalSec)))
        {
            return false;
        }
        entry.lastReportSec = nowSec;
        entry.lastReportedInstance = instance;
        return true;
    }

    /// The lines written in the current interval, over all agent ids.
    struct InstanceReportBudget
    {
        std::int64_t intervalStartSec {0};
        std::uint32_t listed {0};
        std::uint64_t unlisted {0};
    };

    /// What to write for one report.
    struct InstanceReportSlot
    {
        bool listed {false};                ///< Write the line that names the agent id.
        bool limitReached {false};          ///< First report over the limit in this interval.
        std::uint64_t unlistedPrevious {0}; ///< Reports the previous interval counted without a line.
    };

    /**
     * @brief Decides whether a report gets its own line.
     *
     * The first kInstanceReportLinesPerInterval reports of an interval do. The following ones are
     * counted, and the count is handed to the first report of a later interval.
     */
    inline InstanceReportSlot takeReportSlot(InstanceReportBudget& budget, std::int64_t nowSec) noexcept
    {
        InstanceReportSlot slot;
        if (nowSec < budget.intervalStartSec || nowSec - budget.intervalStartSec >= kInstanceReportIntervalSec)
        {
            slot.unlistedPrevious = budget.unlisted;
            budget = {nowSec, 0, 0};
        }
        if (budget.listed < kInstanceReportLinesPerInterval)
        {
            ++budget.listed;
            slot.listed = true;
        }
        else
        {
            slot.limitReached = budget.unlisted++ == 0;
        }
        return slot;
    }

} // namespace remoted::auth
