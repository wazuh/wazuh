/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_FAKE_TASK_READINESS_HPP
#define _HC_FAKE_TASK_READINESS_HPP

#include "taskReadiness.hpp"

#include <set>
#include <string>
#include <vector>

/**
 * @brief Scriptable ITaskReadiness double for ControlStream tests.
 *
 * Defaults to a consumer with nothing to wait for: every task is ready, nothing
 * blocks a configuration and the gate opens on request.
 */
class FakeTaskReadiness final : public ITaskReadiness
{
    public:
        bool mayDispatch(const std::string& taskType) override
        {
            return ready && notReadyTypes.count(taskType) == 0;
        }

        ConfigApplyBlocker configApplyBlocker() override
        {
            return blocker;
        }

        bool releaseGateForTasks(const std::string& configHash) override
        {
            releaseCalls.push_back(configHash);
            return releaseResult;
        }

        bool ready {true};
        std::set<std::string> notReadyTypes;
        ConfigApplyBlocker blocker {ConfigApplyBlocker::None};
        bool releaseResult {true};
        std::vector<std::string> releaseCalls;
};

#endif // _HC_FAKE_TASK_READINESS_HPP
