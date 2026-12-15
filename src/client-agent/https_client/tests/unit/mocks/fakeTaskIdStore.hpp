/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_FAKE_TASK_ID_STORE_HPP
#define _HC_FAKE_TASK_ID_STORE_HPP

#include "taskIdStore.hpp"

#include <unordered_set>
#include <vector>

/**
 * @brief In-memory ITaskIdStore double for ControlStream tests.
 *
 * Mirrors the real durable registry's contract (checkAndRecord: Recorded once
 * per id, Duplicate thereafter) without any IPC/persistence, so tests can drive
 * "restart", "TTL expiry" or "registry not answering" scenarios explicitly via
 * forget()/forceDuplicate()/setUnavailable() rather than depending on the real
 * registry's timing.
 */
class FakeTaskIdStore final : public ITaskIdStore
{
    public:
        TaskRecordOutcome checkAndRecord(const std::string& taskId) override
        {
            m_calls.push_back(taskId);

            if (m_unavailable)
            {
                return TaskRecordOutcome::Unavailable;
            }

            if (m_forcedDuplicates.count(taskId) != 0)
            {
                return TaskRecordOutcome::Duplicate;
            }

            // Recorded only the first time.
            return m_seen.insert(taskId).second ? TaskRecordOutcome::Recorded : TaskRecordOutcome::Duplicate;
        }

        /// Simulates the registry not answering (agent-info not started yet): nothing is
        /// recorded, and nothing is reported as a duplicate either.
        void setUnavailable(bool unavailable)
        {
            m_unavailable = unavailable;
        }

        /// Simulates a restart/TTL expiry: the next checkAndRecord(taskId)
        /// reports it as new again.
        void forget(const std::string& taskId)
        {
            m_seen.erase(taskId);
        }

        /// Makes the registry report this id as already recorded even though it
        /// was never actually seen before.
        void forceDuplicate(const std::string& taskId)
        {
            m_forcedDuplicates.insert(taskId);
        }

        const std::vector<std::string>& calls() const
        {
            return m_calls;
        }

    private:
        std::unordered_set<std::string> m_seen;
        std::unordered_set<std::string> m_forcedDuplicates;
        std::vector<std::string> m_calls;
        bool m_unavailable {false};
};

#endif // _HC_FAKE_TASK_ID_STORE_HPP
