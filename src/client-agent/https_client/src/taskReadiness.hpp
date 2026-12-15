/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _HC_TASK_READINESS_HPP
#define _HC_TASK_READINESS_HPP

#include "https_client.h"

#include <string>

/// What holds a new shared configuration back (see hc_config_apply_blocker_t).
enum class ConfigApplyBlocker
{
    None,
    Tasks,
    Upgrade
};

/**
 * @brief Seam onto the consumer's view of whether /control tasks can run now.
 *
 * A task is handed to daemons the module does not own (execd, modulesd, the
 * upgrade module), and a new shared configuration restarts them. Before
 * dispatching a task, ControlStream asks whether those daemons are up and not
 * being restarted; before applying a configuration, whether dispatched work is
 * still talking to them; and when a Notify brings both tasks and a
 * configuration change while the consumer still holds its startup gate, it asks
 * the consumer to open it with the configuration on disk so the tasks run first.
 * Every call is synchronous, on the control thread.
 */
class ITaskReadiness
{
    public:
        virtual ~ITaskReadiness() = default;

        /// Whether a task of @p taskType can be recorded and dispatched now.
        virtual bool mayDispatch(const std::string& taskType) = 0;

        virtual ConfigApplyBlocker configApplyBlocker() = 0;

        /// @return true when the consumer's gate is open on return, so the configuration
        ///         announced by @p configHash can wait for the tasks.
        virtual bool releaseGateForTasks(const std::string& configHash) = 0;
};

/**
 * @brief Production ITaskReadiness: forwards to the C bridge's task_readiness,
 *        config_apply_blocker and release_gate_for_tasks callbacks.
 *
 * A null callback answers as a consumer with nothing to wait for would: every
 * task is ready, nothing blocks a configuration, and there is no gate to open.
 */
class TaskReadinessAdapter final : public ITaskReadiness
{
    public:
        explicit TaskReadinessAdapter(const hc_callbacks_t& callbacks)
            : m_readiness(callbacks.task_readiness)
            , m_blocker(callbacks.config_apply_blocker)
            , m_release(callbacks.release_gate_for_tasks)
            , m_userData(callbacks.user_data)
        {
        }

        bool mayDispatch(const std::string& taskType) override
        {
            return m_readiness == nullptr || m_readiness(taskType.c_str(), m_userData) == 1;
        }

        ConfigApplyBlocker configApplyBlocker() override
        {
            if (m_blocker == nullptr)
            {
                return ConfigApplyBlocker::None;
            }

            switch (m_blocker(m_userData))
            {
                case HC_CONFIG_APPLY_BLOCKED_BY_TASKS:
                    return ConfigApplyBlocker::Tasks;

                case HC_CONFIG_APPLY_BLOCKED_BY_UPGRADE:
                    return ConfigApplyBlocker::Upgrade;

                default:
                    return ConfigApplyBlocker::None;
            }
        }

        bool releaseGateForTasks(const std::string& configHash) override
        {
            return m_release == nullptr || m_release(configHash.c_str(), m_userData) == 1;
        }

    private:
        hc_task_readiness_fn m_readiness;
        hc_config_apply_blocker_fn m_blocker;
        hc_release_gate_for_tasks_fn m_release;
        void* m_userData;
};

#endif // _HC_TASK_READINESS_HPP
