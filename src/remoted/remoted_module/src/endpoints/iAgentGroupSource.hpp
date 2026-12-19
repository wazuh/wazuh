/*
 * Wazuh remoted module - Agent group source interface
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_ENDPOINTS_I_AGENT_GROUP_SOURCE_HPP
#define _REMOTED_ENDPOINTS_I_AGENT_GROUP_SOURCE_HPP

#include <functional>
#include <optional>
#include <string>

namespace remoted::endpoints
{
    /// What a group source could establish about the agent a request came from.
    enum class GroupVerdictKind
    {
        Selector,    ///< The agent's own selector (e.g. "default", "web,db") is in `selector`.
        Deny,        ///< The source cannot vouch for the agent at all (malformed id, no source).
        Unavailable, ///< The membership could not be established now (its store did not answer).
        NoRow,       ///< The store answered that it holds no record of the agent (not synchronized yet).
        Superseded   ///< The membership changed while it was being read; what was read may predate it.
    };

    struct GroupVerdict
    {
        GroupVerdictKind kind {GroupVerdictKind::Deny};
        std::string selector;
    };

    /**
     * @brief Tells an endpoint which shared-configuration resource an authenticated agent may ask
     *        for.
     *
     * The answer is the selector /control hands that agent as `config_token`: the endpoint builds
     * the path from it and compares it with a `resource_id` only when the request carries one. Kept as an interface
     * (rather than a direct dependency on the agent registry) so the endpoint layer never sees where the groups come
     * from, and so its tests need no control-plane collaborator.
     */
    class IAgentGroupSource
    {
    public:
        virtual ~IAgentGroupSource() = default;

        /**
         * @brief Resolves the selector this agent is entitled to download.
         *
         * @param agentId Verified agent id, exactly as it reaches a handler on
         *                remoted::auth::AuthenticatedRequest (canonical, never the raw header).
         * @param done    Called exactly once with the verdict -- inline, before this returns, when
         *                the answer is at hand, or later from another thread. The caller must not
         *                hold anything `done` needs beyond what it captures.
         *
         * @note Deny means DENY, never "allow by default": an agent whose membership the source
         *       cannot establish has nothing to authorize it against. Do not "fix" a caller that
         *       refuses on Deny into falling through to the request's own claim -- that is
         *       precisely the defect this interface exists to close. Unavailable, NoRow and
         *       Superseded are not a Deny either: all three say "retry" (a missing record may not
         *       have been synchronized yet; a superseded read is re-read on the next request), and
         *       none ever authorizes -- in particular, no record is never membership of "default",
         *       and a read older than a change is never served.
         */
        virtual void resolveSelector(const std::string& agentId, std::function<void(GroupVerdict)> done) const = 0;

        /**
         * @brief The selector of the membership the source already holds for this agent, answered
         *        from memory: it never waits and never reads the membership's store on the caller's
         *        thread.
         *
         * For a caller that labels with the membership and must not be slowed down for it (the
         * event path). It is NOT an authorization: the membership may be older than a change, so a
         * caller that grants anything on it uses resolveSelector().
         *
         * @param agentId Verified agent id, as for resolveSelector().
         * @return The selector of the last established membership, or nullopt when none is held.
         *         A source may start refreshing what it holds, off the caller's thread.
         */
        virtual std::optional<std::string> knownSelector(const std::string& agentId) const
        {
            (void)agentId;
            return std::nullopt;
        }
    };
} // namespace remoted::endpoints

#endif // _REMOTED_ENDPOINTS_I_AGENT_GROUP_SOURCE_HPP
