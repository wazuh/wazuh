/*
 * Wazuh agent HTTPS client (C++ transport module)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "taskIdStoreAdapter.hpp"
#include "taskReadiness.hpp"

#include <gtest/gtest.h>

#include <string>

namespace
{
    /// What the callbacks below answer, and what they were last asked.
    struct Consumer
    {
        int answer {0};
        int calls {0};
        std::string argument;
    };

    int answerWithArgument(const char* argument, void* userData)
    {
        auto* consumer = static_cast<Consumer*>(userData);
        ++consumer->calls;
        consumer->argument = argument;
        return consumer->answer;
    }

    int answerBlocker(void* userData)
    {
        auto* consumer = static_cast<Consumer*>(userData);
        ++consumer->calls;
        return consumer->answer;
    }
} // namespace

TEST(TaskReadinessAdapterTest, WithoutCallbacksNothingHasToWait)
{
    const hc_callbacks_t callbacks {};
    TaskReadinessAdapter adapter {callbacks};

    EXPECT_TRUE(adapter.mayDispatch("agent_restart"));
    EXPECT_EQ(ConfigApplyBlocker::None, adapter.configApplyBlocker());
    EXPECT_TRUE(adapter.releaseGateForTasks("hash"));
}

TEST(TaskReadinessAdapterTest, OnlyOneMeansThatTheTaskCanRun)
{
    Consumer consumer;
    hc_callbacks_t callbacks {};
    callbacks.task_readiness = answerWithArgument;
    callbacks.user_data = &consumer;
    TaskReadinessAdapter adapter {callbacks};

    consumer.answer = 1;
    EXPECT_TRUE(adapter.mayDispatch("agent_reload"));
    EXPECT_EQ("agent_reload", consumer.argument);

    consumer.answer = 0;
    EXPECT_FALSE(adapter.mayDispatch("active_response"));
    EXPECT_EQ("active_response", consumer.argument);

    consumer.answer = -1;
    EXPECT_FALSE(adapter.mayDispatch("remote_upgrade"));
    EXPECT_EQ(3, consumer.calls);
}

TEST(TaskReadinessAdapterTest, EachBlockerIsMappedAndAnUnknownOneBlocksNothing)
{
    Consumer consumer;
    hc_callbacks_t callbacks {};
    callbacks.config_apply_blocker = answerBlocker;
    callbacks.user_data = &consumer;
    TaskReadinessAdapter adapter {callbacks};

    consumer.answer = HC_CONFIG_APPLY_BLOCKED_BY_TASKS;
    EXPECT_EQ(ConfigApplyBlocker::Tasks, adapter.configApplyBlocker());

    consumer.answer = HC_CONFIG_APPLY_BLOCKED_BY_UPGRADE;
    EXPECT_EQ(ConfigApplyBlocker::Upgrade, adapter.configApplyBlocker());

    consumer.answer = HC_CONFIG_APPLY_FREE;
    EXPECT_EQ(ConfigApplyBlocker::None, adapter.configApplyBlocker());

    consumer.answer = 99;
    EXPECT_EQ(ConfigApplyBlocker::None, adapter.configApplyBlocker());
    EXPECT_EQ(4, consumer.calls);
}

TEST(TaskReadinessAdapterTest, TheGateIsOpenOnlyWhenTheConsumerSaysSo)
{
    Consumer consumer;
    hc_callbacks_t callbacks {};
    callbacks.release_gate_for_tasks = answerWithArgument;
    callbacks.user_data = &consumer;
    TaskReadinessAdapter adapter {callbacks};

    consumer.answer = 1;
    EXPECT_TRUE(adapter.releaseGateForTasks("new-hash"));
    EXPECT_EQ("new-hash", consumer.argument);

    consumer.answer = 0;
    EXPECT_FALSE(adapter.releaseGateForTasks("new-hash"));
    EXPECT_EQ(2, consumer.calls);
}

TEST(TaskIdStoreAdapterTest, WithoutACallbackTheRegistryIsUnavailable)
{
    TaskIdStoreAdapter adapter {nullptr, nullptr};

    EXPECT_EQ(TaskRecordOutcome::Unavailable, adapter.checkAndRecord("task-1"));
}

TEST(TaskIdStoreAdapterTest, AnErrorIsNeverReportedAsADuplicate)
{
    Consumer consumer;
    TaskIdStoreAdapter adapter {answerWithArgument, &consumer};

    consumer.answer = 1;
    EXPECT_EQ(TaskRecordOutcome::Recorded, adapter.checkAndRecord("task-1"));
    EXPECT_EQ("task-1", consumer.argument);

    consumer.answer = 0;
    EXPECT_EQ(TaskRecordOutcome::Duplicate, adapter.checkAndRecord("task-1"));

    consumer.answer = -1;
    EXPECT_EQ(TaskRecordOutcome::Unavailable, adapter.checkAndRecord("task-1"));
    EXPECT_EQ(3, consumer.calls);
}
