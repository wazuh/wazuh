/*
 * Wazuh remoted module - Agent group source backed by the agent registry
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_CONTROL_REGISTRY_AGENT_GROUP_SOURCE_HPP
#define _REMOTED_CONTROL_REGISTRY_AGENT_GROUP_SOURCE_HPP

#include "agentRegistry.hpp"
#include "endpoints/iAgentGroupSource.hpp"
#include "registryLookup.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>

namespace remoted::control
{
    /**
     * @brief Answers "which selector may this agent download?" from the in-memory agent registry,
     * falling back to the local wazuh-db when the registry cannot vouch for the agent.
     *
     * A fresh entry (established less than `freshnessSec` ago -- the /control refresh interval) is
     * answered inline, before resolveSelector() returns, with no wazuh-db round trip: exactly the
     * `config_token` /control hands out. A missing, expired or invalidated entry (a node the agent
     * never sent /control to, a remoted restart, a membership a push or a "no row" answer
     * invalidated) is looked up asynchronously through RegistryLookup: a row is the answer (and is
     * cached), no row is NoRow, a failed lookup is Unavailable -- both of those retry, neither
     * authorizes.
     *
     * Lives in control/ (which owns the registry) and is consumed through
     * remoted::endpoints::IAgentGroupSource, so the dependency runs endpoints -> interface <-
     * control and never the other way, apart from the pure group helpers (groupConfigPath.hpp,
     * groupSelector.hpp).
     */
    class RegistryAgentGroupSource : public remoted::endpoints::IAgentGroupSource
    {
    public:
        /// knownSelector(): an established membership older than this is read again in the background.
        /// /control keeps the entry of an agent it serves far younger, so for such an agent
        /// knownSelector() never reads wazuh-db.
        static constexpr uint64_t kKnownRefreshSec = 60;
        /// knownSelector(): with no established membership, the background read is retried at most
        /// this often per agent.
        static constexpr uint64_t kKnownRetrySec = 1;
        /// knownSelector(): most agents whose last background read is remembered.
        static constexpr std::size_t kKnownRefreshMaxAgents = 65536;

        /// @param lookup May be null: then anything not fresh is Deny (fail closed).
        RegistryAgentGroupSource(std::shared_ptr<const AgentRegistry> registry,
                                 std::shared_ptr<RegistryLookup> lookup,
                                 uint32_t freshnessSec);

        /// @copydoc remoted::endpoints::IAgentGroupSource::resolveSelector
        ///
        /// Deny, inline, when the id is not a well-formed AgentId or no registry is held.
        void resolveSelector(const std::string& agentId,
                             std::function<void(remoted::endpoints::GroupVerdict)> done) const override;

        /// @copydoc remoted::endpoints::IAgentGroupSource::knownSelector
        ///
        /// The registry entry's membership whatever its age, as long as it was established; an
        /// invalidated or never-established one is nullopt. Costs one registry read. When the
        /// membership is missing or older than kKnownRefreshSec, one RegistryLookup is started for
        /// the agent and not waited for (at most one per kKnownRetrySec, or per kKnownRefreshSec
        /// while a membership is held): the answer is for a later call.
        std::optional<std::string> knownSelector(const std::string& agentId) const override;

    private:
        void refreshInBackground(AgentId id, uint64_t nowSec, uint64_t minIntervalSec) const;

        std::shared_ptr<const AgentRegistry> m_registry;
        std::shared_ptr<RegistryLookup> m_lookup;
        uint32_t m_freshnessSec;

        mutable std::mutex m_refreshMutex;                              ///< Guards m_lastRefreshSec.
        mutable std::unordered_map<AgentId, uint64_t> m_lastRefreshSec; ///< Last background read, per agent.
    };
} // namespace remoted::control

#endif // _REMOTED_CONTROL_REGISTRY_AGENT_GROUP_SOURCE_HPP
