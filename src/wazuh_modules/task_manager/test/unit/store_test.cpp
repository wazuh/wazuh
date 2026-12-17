/*
 * Wazuh task manager module
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "storage/sqliteTaskStore.hpp"
#include "storage/statements.hpp"

#include <gtest/gtest.h>

#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace task_manager;
using namespace task_manager::storage;

/*
 * These run against REAL SQLite, in memory. That is a deliberate departure from the retired cmocka
 * suite, which mocked sqlite3_step() and friends and therefore asserted on a sequence of bind and
 * step calls rather than on results -- a test that passes when the SQL is wrong. Here the schema,
 * the statements, the indexes and the transaction boundaries are all exercised for real.
 *
 * In memory there is no journal and no fsync, so a WAL that is never checkpointed looks exactly
 * like a healthy one. WalStoreTest, at the bottom of this file, is file-backed for that reason.
 */
namespace
{
    class StoreTest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            SqliteTaskStore::Options options;
            options.dbPath = DB_MEMORY;
            // Commit every write immediately, so a test never observes a batch that has not landed.
            options.groupCommitWindow = std::chrono::milliseconds {0};
            m_store = std::make_unique<SqliteTaskStore>(std::move(options));
        }

        CreateManagerTaskRequest request(const std::string& id,
                                         const std::string& type = "vd_scan",
                                         const std::optional<std::string>& agentId = std::nullopt)
        {
            CreateManagerTaskRequest req;
            req.taskId = id;
            req.taskType = type;
            req.payload = R"({"agent_id":"1"})";
            req.agentId = agentId;
            req.createTime = 1000;
            return req;
        }

        std::unique_ptr<SqliteTaskStore> m_store;
    };
} // namespace

TEST_F(StoreTest, CreateReturnsTheIdAndTheRowIsReadable)
{
    const auto outcome {m_store->createManagerTask(request("a"))};
    EXPECT_EQ(outcome.result, CreateResult::Created);
    EXPECT_EQ(outcome.taskId, "a");

    const auto row {m_store->getManagerTask("a")};
    ASSERT_TRUE(row.has_value());
    EXPECT_EQ(row->status, TaskStatus::Pending);

    // Seeded from CREATE_TIME, never left at zero: with a zero default and a claim ordered by this
    // column, every never-attempted row would sort ahead of every retried row.
    EXPECT_EQ(row->nextAttemptAt, 1000);
}

TEST_F(StoreTest, ADuplicateIdCollidesRatherThanThrowing)
{
    ASSERT_EQ(m_store->createManagerTask(request("a")).result, CreateResult::Created);

    const auto second {m_store->createManagerTask(request("a"))};
    EXPECT_EQ(second.result, CreateResult::Collided);
    EXPECT_EQ(second.taskId, "a");
}

TEST_F(StoreTest, CoalescingReturnsTheSurvivingIdNotTheRequestedOne)
{
    auto first {request("a", "vd_scan", "007")};
    first.coalesce = true;
    ASSERT_EQ(m_store->createManagerTask(first).result, CreateResult::Created);

    auto second {request("b", "vd_scan", "007")};
    second.coalesce = true;
    const auto outcome {m_store->createManagerTask(second)};

    EXPECT_EQ(outcome.result, CreateResult::Coalesced);

    // The SURVIVING id. Returning the requested one would hand the caller an id with no row behind
    // it, and a later lookup on it would find nothing.
    EXPECT_EQ(outcome.taskId, "a");
    EXPECT_FALSE(m_store->getManagerTask("b").has_value());
}

TEST_F(StoreTest, CoalescingIsPerTypeSoTwoDeletionsNeverCollapse)
{
    auto first {request("a", "agent_delete_indexer", "007")};
    first.coalesce = false;
    auto second {request("b", "agent_delete_indexer", "007")};
    second.coalesce = false;

    EXPECT_EQ(m_store->createManagerTask(first).result, CreateResult::Created);

    // Two distinct deletions of one agent are two obligations, not one.
    EXPECT_EQ(m_store->createManagerTask(second).result, CreateResult::Created);
}

TEST_F(StoreTest, TheAdmissionBoundIsExact)
{
    auto first {request("a")};
    first.maxPending = 2;
    auto second {request("b")};
    second.maxPending = 2;
    auto third {request("c")};
    third.maxPending = 2;

    EXPECT_EQ(m_store->createManagerTask(first).result, CreateResult::Created);
    EXPECT_EQ(m_store->createManagerTask(second).result, CreateResult::Created);
    EXPECT_EQ(m_store->createManagerTask(third).result, CreateResult::QueueFull);
}

TEST_F(StoreTest, ARepeatedIdCollidesEvenWhenTheTypeIsAtItsBound)
{
    auto first {request("a")};
    first.maxPending = 1;
    ASSERT_EQ(m_store->createManagerTask(first).result, CreateResult::Created);

    // The bound is reached, and the id is one already stored: the answer is the stored task, not
    // a refusal the caller would retry.
    const auto repeated {m_store->createManagerTask(first)};
    EXPECT_EQ(repeated.result, CreateResult::Collided);
    EXPECT_EQ(repeated.taskId, "a");

    auto other {request("b")};
    other.maxPending = 1;
    EXPECT_EQ(m_store->createManagerTask(other).result, CreateResult::QueueFull);
}

TEST_F(StoreTest, ClaimTakesTheEarliestEligibleRowAndSkipsFutureOnes)
{
    auto early {request("early")};
    early.nextAttemptAt = 100;
    auto late {request("late")};
    late.nextAttemptAt = 200;
    auto future {request("future")};
    future.nextAttemptAt = 9000;

    m_store->createManagerTask(late);
    m_store->createManagerTask(early);
    m_store->createManagerTask(future);

    const auto first {m_store->claim("vd_scan", "owner-1", 1000)};
    ASSERT_TRUE(first.has_value());
    EXPECT_EQ(first->taskId, "early");

    const auto second {m_store->claim("vd_scan", "owner-1", 1000)};
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(second->taskId, "late");

    // Still backing off.
    EXPECT_FALSE(m_store->claim("vd_scan", "owner-1", 1000).has_value());
}

TEST_F(StoreTest, ClaimIsExactlyOnceUnderConcurrency)
{
    constexpr int taskCount {200};
    for (int i = 0; i < taskCount; ++i)
    {
        m_store->createManagerTask(request("task-" + std::to_string(i)));
    }

    std::mutex mutex;
    std::vector<std::string> claimed;
    std::vector<std::thread> threads;

    for (int worker = 0; worker < 8; ++worker)
    {
        threads.emplace_back(
            [&, worker]
            {
                while (true)
                {
                    const auto task {m_store->claim("vd_scan", "owner-" + std::to_string(worker), 5000)};
                    if (!task.has_value())
                    {
                        break;
                    }
                    std::lock_guard lock {mutex};
                    claimed.push_back(task->taskId);
                }
            });
    }

    for (auto& thread : threads)
    {
        thread.join();
    }

    // Every row claimed, and each of them exactly once. This is the property the whole claim design
    // exists for; anything less is double execution.
    EXPECT_EQ(claimed.size(), static_cast<std::size_t>(taskCount));
    const std::set<std::string> unique {claimed.cbegin(), claimed.cend()};
    EXPECT_EQ(unique.size(), static_cast<std::size_t>(taskCount));
}

TEST_F(StoreTest, RequeueReturnsARowToPending)
{
    m_store->createManagerTask(request("a"));
    ASSERT_TRUE(m_store->claim("vd_scan", "owner-1", 1000).has_value());

    RequeueRequest requeue;
    requeue.taskId = "a";
    requeue.nextAttemptAt = 2000;
    requeue.attempts = 1;
    requeue.lastError = "boom";

    EXPECT_EQ(m_store->requeue(requeue), RequeueResult::Requeued);

    const auto row {m_store->getManagerTask("a")};
    ASSERT_TRUE(row.has_value());
    EXPECT_EQ(row->status, TaskStatus::Pending);
    EXPECT_EQ(row->attempts, 1);
    EXPECT_EQ(row->nextAttemptAt, 2000);
    EXPECT_FALSE(row->owner.has_value());
    EXPECT_FALSE(row->endTime.has_value()) << "a live row must not carry an END_TIME";
}

TEST_F(StoreTest, ACompetingPendingRowSupersedesAndInheritsTheLargerCounters)
{
    auto first {request("running", "vd_scan", "007")};
    first.coalesce = true;
    m_store->createManagerTask(first);
    ASSERT_TRUE(m_store->claim("vd_scan", "owner-1", 1000).has_value());

    auto second {request("waiting", "vd_scan", "007")};
    second.coalesce = true;
    ASSERT_EQ(m_store->createManagerTask(second).result, CreateResult::Created);

    RequeueRequest requeue;
    requeue.taskId = "running";
    requeue.taskType = "vd_scan";
    requeue.agentId = "007";
    requeue.coalesce = true;
    requeue.attempts = 5;
    requeue.deferCount = 3;
    requeue.nextAttemptAt = 2000;

    EXPECT_EQ(m_store->requeue(requeue), RequeueResult::Superseded);

    const auto superseded {m_store->getManagerTask("running")};
    ASSERT_TRUE(superseded.has_value());
    EXPECT_EQ(superseded->status, TaskStatus::Superseded);

    // The survivor takes the MAXIMUM of both rows' counters, so the budget belongs to the work
    // rather than to the row. Without it a coalescing type could never dead-letter under load:
    // every timed-out row would be superseded by a fresh one starting at zero.
    const auto survivor {m_store->getManagerTask("waiting")};
    ASSERT_TRUE(survivor.has_value());
    EXPECT_EQ(survivor->status, TaskStatus::Pending);
    EXPECT_EQ(survivor->attempts, 5);
    EXPECT_EQ(survivor->deferCount, 3);
}

TEST_F(StoreTest, SetResultRefusesSupersededBecauseNoHandlerMayChooseIt)
{
    m_store->createManagerTask(request("a"));

    EXPECT_THROW(m_store->setResult("a", TaskStatus::Superseded, 0, 0, std::nullopt, 2000), std::invalid_argument);
    EXPECT_THROW(m_store->setResult("a", TaskStatus::Pending, 0, 0, std::nullopt, 2000), std::invalid_argument);

    m_store->setResult("a", TaskStatus::Completed, 1, 0, std::nullopt, 2000);
    const auto row {m_store->getManagerTask("a")};
    ASSERT_TRUE(row.has_value());
    EXPECT_EQ(row->status, TaskStatus::Completed);
    EXPECT_EQ(row->endTime.value_or(0), 2000);
}

TEST_F(StoreTest, TheEarliestPendingAttemptDrivesTheSchedulersSleep)
{
    EXPECT_FALSE(m_store->minPendingNextAttemptAt().has_value())
        << "MIN() over an empty set is one row containing NULL, not zero rows";

    auto late {request("late")};
    late.nextAttemptAt = 5000;
    auto early {request("early")};
    early.nextAttemptAt = 3000;
    m_store->createManagerTask(late);
    m_store->createManagerTask(early);

    ASSERT_TRUE(m_store->minPendingNextAttemptAt().has_value());
    EXPECT_EQ(*m_store->minPendingNextAttemptAt(), 3000);
}

TEST_F(StoreTest, RetentionRemovesOnlyTerminalRows)
{
    m_store->createManagerTask(request("pending"));
    m_store->createManagerTask(request("done"));
    m_store->setResult("done", TaskStatus::Completed, 1, 0, std::nullopt, 1000);

    RetentionRules rules;
    rules.terminalBefore = 5000;
    const auto stats {m_store->applyRetention(rules)};

    EXPECT_EQ(stats.byAge, 1);

    // A pending manager task is NEVER expired by age -- doing so would destroy exactly the
    // long-outage work the queue exists to survive.
    EXPECT_TRUE(m_store->getManagerTask("pending").has_value());
    EXPECT_FALSE(m_store->getManagerTask("done").has_value());
}

TEST_F(StoreTest, DeadLettersOutliveOrdinaryTerminalRows)
{
    m_store->createManagerTask(request("failed"));
    m_store->createManagerTask(request("dead"));
    m_store->setResult("failed", TaskStatus::Failed, 1, 0, std::nullopt, 1000);
    m_store->setResult("dead", TaskStatus::DeadLetter, 8, 0, "gave up", 1000);

    RetentionRules rules;
    rules.terminalBefore = 5000;
    rules.deadLetterBefore = 500; // not yet due
    m_store->applyRetention(rules);

    EXPECT_FALSE(m_store->getManagerTask("failed").has_value());
    EXPECT_TRUE(m_store->getManagerTask("dead").has_value())
        << "a dead letter is the only record of work that was abandoned";
}

TEST_F(StoreTest, TheCeilingEvictsCompletedRowsBeforeDeadLetters)
{
    m_store->createManagerTask(request("dead"));
    m_store->setResult("dead", TaskStatus::DeadLetter, 8, 0, "gave up", 1000);

    for (int i = 0; i < 5; ++i)
    {
        const auto id {"done-" + std::to_string(i)};
        m_store->createManagerTask(request(id));
        m_store->setResult(id, TaskStatus::Completed, 1, 0, std::nullopt, 1000 + i);
    }

    RetentionRules rules;
    rules.maxRows = 2;
    const auto stats {m_store->applyRetention(rules)};

    EXPECT_EQ(stats.byCeiling, 4);
    EXPECT_EQ(stats.remaining, 2);

    // The ceiling must be able to evict everything eventually or it is not a ceiling, so dead
    // letters are protected by eviction ORDER rather than by exemption.
    EXPECT_TRUE(m_store->getManagerTask("dead").has_value());
}

TEST_F(StoreTest, ListingPagesOnTaskId)
{
    for (int i = 0; i < 5; ++i)
    {
        m_store->createManagerTask(request("task-" + std::to_string(i)));
    }

    const auto firstPage {m_store->listManagerTasks("vd_scan", std::nullopt, "", 2)};
    ASSERT_EQ(firstPage.size(), 2U);
    EXPECT_EQ(firstPage[0].taskId, "task-0");

    const auto secondPage {m_store->listManagerTasks("vd_scan", std::nullopt, firstPage.back().taskId, 2)};
    ASSERT_EQ(secondPage.size(), 2U);
    EXPECT_EQ(secondPage[0].taskId, "task-2");
}

TEST_F(StoreTest, OrphanedTypesAreDiscoverableAndRetirable)
{
    m_store->createManagerTask(request("a", "a_type_that_was_renamed"));

    const auto types {m_store->distinctPendingTaskTypes()};
    ASSERT_EQ(types.size(), 1U);
    EXPECT_EQ(types[0], "a_type_that_was_renamed");

    EXPECT_EQ(m_store->failPendingByType("a_type_that_was_renamed", "unknown task type", 2000), 1);

    const auto row {m_store->getManagerTask("a")};
    ASSERT_TRUE(row.has_value());
    EXPECT_EQ(row->status, TaskStatus::Failed);
    EXPECT_EQ(row->lastError.value_or(""), "unknown task type");
}

// ---- agent tasks -----------------------------------------------------------------------------

TEST_F(StoreTest, TakingPendingAgentTasksMarksThemDeliveredInOnePass)
{
    AgentTask task;
    task.taskId = "t1";
    task.agentId = "001";
    task.taskType = "agent_restart";
    task.payload = "{}";
    task.createTime = 1000;

    ASSERT_TRUE(m_store->createAgentTask(task));

    const auto first {m_store->takePendingAgentTasks("001", 10)};
    ASSERT_EQ(first.size(), 1U);
    EXPECT_EQ(first[0].taskId, "t1");

    // Marking on read is deliberate and preserved: delivery is the caller's job, and both remoted
    // pollers keep their own retry list for what they could not hand over.
    EXPECT_TRUE(m_store->takePendingAgentTasks("001", 10).empty());
}

TEST_F(StoreTest, AgentTaskCreationIsIdempotent)
{
    AgentTask task;
    task.taskId = "t1";
    task.agentId = "001";
    task.taskType = "agent_restart";
    task.payload = "{}";
    task.createTime = 1000;

    EXPECT_TRUE(m_store->createAgentTask(task));

    // Ids are deterministic, so the same logical request arriving twice is one task, not an error.
    EXPECT_TRUE(m_store->createAgentTask(task));
    EXPECT_EQ(m_store->takePendingAgentTasks("001", 10).size(), 1U);
}

TEST_F(StoreTest, BulkCreationReportsPerRowOutcomes)
{
    std::vector<AgentTask> tasks;
    for (int i = 0; i < 3; ++i)
    {
        AgentTask task;
        task.taskId = "t" + std::to_string(i);
        task.agentId = "00" + std::to_string(i);
        task.taskType = "agent_restart";
        task.payload = "{}";
        task.createTime = 1000;
        tasks.push_back(std::move(task));
    }

    const auto flags {m_store->createAgentTasks(tasks)};
    ASSERT_EQ(flags.size(), 3U);
    EXPECT_TRUE(flags[0] && flags[1] && flags[2]);
}

TEST_F(StoreTest, AgentTasksDoAgeOutWhilePendingUnlikeManagerTasks)
{
    AgentTask task;
    task.taskId = "t1";
    task.agentId = "001";
    task.taskType = "agent_restart";
    task.payload = "{}";
    task.createTime = 1000;
    m_store->createAgentTask(task);

    EXPECT_EQ(m_store->expireAgentTasks(5000, 100), 1);
    EXPECT_TRUE(m_store->takePendingAgentTasks("001", 10).empty());
}

namespace
{
    AgentTask
    agentTask(const std::string& id, const std::string& agentId, const std::string& type, const Timestamp createTime)
    {
        AgentTask task;
        task.taskId = id;
        task.agentId = agentId;
        task.taskType = type;
        task.payload = "{}";
        task.createTime = createTime;
        return task;
    }
} // namespace

TEST_F(StoreTest, OpenAgentTasksReturnsPendingAndDeliveredRowsNotBeforeTheCutoffs)
{
    const auto now {static_cast<Timestamp>(std::time(nullptr))};
    const auto notBefore {now - 100};

    // Delivered first: takePendingAgentTasks hands over every pending row of the agent.
    ASSERT_TRUE(m_store->createAgentTask(agentTask("delivered", "001", "remote_upgrade", now - 50)));
    ASSERT_EQ(m_store->takePendingAgentTasks("001", 10).size(), 1U);

    ASSERT_TRUE(m_store->createAgentTask(agentTask("pending", "001", "remote_upgrade", now - 10)));
    ASSERT_TRUE(m_store->createAgentTask(agentTask("boundary", "001", "remote_upgrade", notBefore)));

    const auto tasks {m_store->openAgentTasks("001", "remote_upgrade", notBefore, notBefore)};
    ASSERT_EQ(tasks.size(), 3U);
    EXPECT_EQ(tasks[0].taskId, "pending");
    EXPECT_EQ(tasks[1].taskId, "delivered");
    EXPECT_EQ(tasks[2].taskId, "boundary") << "the cutoff is inclusive";
}

TEST_F(StoreTest, OpenAgentTasksTimesADeliveredRowByItsDeliveryTime)
{
    ASSERT_TRUE(m_store->createAgentTask(agentTask("t1", "001", "remote_upgrade", 1000)));
    ASSERT_EQ(m_store->takePendingAgentTasks("001", 10).size(), 1U);

    // Created long before the cutoff but delivered after it: DELIVERY_TIME is the wall clock.
    const auto tasks {m_store->openAgentTasks("001", "remote_upgrade", 5000, 5000)};
    ASSERT_EQ(tasks.size(), 1U);
    EXPECT_EQ(tasks[0].taskId, "t1");
}

TEST_F(StoreTest, OpenAgentTasksAgesEachBranchByItsOwnCutoff)
{
    const auto now {static_cast<Timestamp>(std::time(nullptr))};

    ASSERT_TRUE(m_store->createAgentTask(agentTask("delivered", "001", "remote_upgrade", now - 10)));
    ASSERT_EQ(m_store->takePendingAgentTasks("001", 10).size(), 1U);
    ASSERT_TRUE(m_store->createAgentTask(agentTask("expired", "001", "remote_upgrade", now - 20)));
    ASSERT_EQ(m_store->expireAgentTasks(now - 15, 100), 1);

    // Both created inside the creation cutoff; the delivery is before the delivery cutoff.
    const auto tasks {m_store->openAgentTasks("001", "remote_upgrade", now - 100, now + 60)};
    ASSERT_EQ(tasks.size(), 1U);
    EXPECT_EQ(tasks[0].taskId, "expired") << "an expired row is aged by its creation";
}

TEST_F(StoreTest, OpenAgentTasksSkipsOtherAgentsTypesAndOlderRows)
{
    const auto now {static_cast<Timestamp>(std::time(nullptr))};
    const auto notBefore {now - 100};

    // Expired before the cutoff, before anything else is pending so the sweep touches only it.
    ASSERT_TRUE(m_store->createAgentTask(agentTask("expired", "001", "remote_upgrade", notBefore - 2)));
    ASSERT_EQ(m_store->expireAgentTasks(notBefore - 1, 100), 1);

    ASSERT_TRUE(m_store->createAgentTask(agentTask("other-agent-delivered", "002", "remote_upgrade", now - 10)));
    ASSERT_EQ(m_store->takePendingAgentTasks("002", 10).size(), 1U);
    ASSERT_TRUE(m_store->createAgentTask(agentTask("other-agent-pending", "002", "remote_upgrade", now - 10)));

    ASSERT_TRUE(m_store->createAgentTask(agentTask("other-type-delivered", "001", "agent_restart", now - 10)));
    ASSERT_EQ(m_store->takePendingAgentTasks("001", 10).size(), 1U);
    ASSERT_TRUE(m_store->createAgentTask(agentTask("other-type-pending", "001", "agent_restart", now - 10)));

    ASSERT_TRUE(m_store->createAgentTask(agentTask("older", "001", "remote_upgrade", notBefore - 1)));

    EXPECT_TRUE(m_store->openAgentTasks("001", "remote_upgrade", notBefore, notBefore).empty());
}

TEST_F(StoreTest, OpenAgentTasksChangesNoRow)
{
    ASSERT_TRUE(m_store->createAgentTask(agentTask("t1", "001", "remote_upgrade", 1000)));

    ASSERT_EQ(m_store->openAgentTasks("001", "remote_upgrade", 0, 0).size(), 1U);

    const auto pending {m_store->takePendingAgentTasks("001", 10)};
    ASSERT_EQ(pending.size(), 1U);
    EXPECT_EQ(pending[0].taskId, "t1");
}

TEST_F(StoreTest, AgentTaskCleanupIsBoundedAndPicksUpWhereItStopped)
{
    for (int i = 0; i < 5; ++i)
    {
        AgentTask task;
        task.taskId = "t" + std::to_string(i);
        task.agentId = "001";
        task.taskType = "agent_restart";
        task.payload = "{}";
        task.createTime = 1000;
        ASSERT_TRUE(m_store->createAgentTask(task));
    }

    // The scheduler repeats each call until it comes back short of the limit.
    EXPECT_EQ(m_store->expireAgentTasks(5000, 2), 2);
    EXPECT_EQ(m_store->expireAgentTasks(5000, 2), 2);
    EXPECT_EQ(m_store->expireAgentTasks(5000, 2), 1);
    EXPECT_EQ(m_store->expireAgentTasks(5000, 2), 0);

    EXPECT_EQ(m_store->deleteOldAgentTasks(5000, 2), 2);
    EXPECT_EQ(m_store->deleteOldAgentTasks(5000, 2), 2);
    EXPECT_EQ(m_store->deleteOldAgentTasks(5000, 2), 1);
    EXPECT_EQ(m_store->deleteOldAgentTasks(5000, 2), 0);
}

TEST_F(StoreTest, AgentTaskCleanupAgesEachStatusByItsOwnTime)
{
    const auto now {static_cast<Timestamp>(std::time(nullptr))};

    // Created long ago, delivered just now: DELIVERY_TIME is the wall clock.
    AgentTask delivered;
    delivered.taskId = "delivered";
    delivered.agentId = "001";
    delivered.taskType = "agent_restart";
    delivered.payload = "{}";
    delivered.createTime = 1000;
    ASSERT_TRUE(m_store->createAgentTask(delivered));
    ASSERT_EQ(m_store->takePendingAgentTasks("001", 10).size(), 1U);

    // Expired rows go by their creation.
    AgentTask old {delivered};
    old.taskId = "old";
    old.agentId = "002";
    ASSERT_TRUE(m_store->createAgentTask(old));

    AgentTask expired {delivered};
    expired.taskId = "expired";
    expired.agentId = "003";
    expired.createTime = now - 20;
    ASSERT_TRUE(m_store->createAgentTask(expired));
    ASSERT_EQ(m_store->expireAgentTasks(now - 10, 100), 2);

    // Pending rows are never deleted, however old.
    AgentTask stillPending {old};
    stillPending.taskId = "still-pending";
    ASSERT_TRUE(m_store->createAgentTask(stillPending));

    // Before every delivery and after the expired row's creation: only the old expired row goes.
    EXPECT_EQ(m_store->deleteOldAgentTasks(now - 60, 100), 1) << "the old expired row";
    EXPECT_EQ(m_store->deleteOldAgentTasks(now - 15, 100), 1) << "the expired row, by its creation";
    EXPECT_EQ(m_store->deleteOldAgentTasks(now - 15, 100), 0) << "the delivery is newer than the cutoff";
    EXPECT_EQ(m_store->deleteOldAgentTasks(now + 60, 100), 1) << "the delivered row, by its delivery";
    EXPECT_EQ(m_store->deleteOldAgentTasks(now + 60, 100), 0) << "a pending row is never deleted";
    EXPECT_EQ(m_store->takePendingAgentTasks("002", 10).size(), 1U);
}

// ---- schedules -------------------------------------------------------------------------------

TEST_F(StoreTest, TheUpsertReportsThePreviousRowSoAReEnableIsDetectable)
{
    EXPECT_FALSE(m_store->upsertSchedule("s1", 100, false).has_value());

    const auto previous {m_store->upsertSchedule("s1", 200, true)};
    ASSERT_TRUE(previous.has_value());
    EXPECT_EQ(previous->nextRunAt, 100);

    // The persisted ENABLED is the ONLY way to detect a disabled-to-enabled transition, and that
    // transition can straddle a restart.
    EXPECT_FALSE(previous->enabled);
}

TEST_F(StoreTest, OnlyEnabledSchedulesComeBackAsDue)
{
    m_store->upsertSchedule("enabled", 100, true);
    m_store->upsertSchedule("disabled", 100, false);

    const auto due {m_store->dueSchedules(1000)};
    ASSERT_EQ(due.size(), 1U);
    EXPECT_EQ(due[0].scheduleId, "enabled");
}

TEST_F(StoreTest, ANonTerminalInstanceSuppressesTheNextRun)
{
    auto req {request("run-1", "agent_delete_old")};
    req.scheduleId = "agent_delete_old";
    req.scheduledRunAt = 1000;
    m_store->createManagerTask(req);

    EXPECT_TRUE(m_store->scheduleHasActiveRun("agent_delete_old"));

    m_store->setResult("run-1", TaskStatus::Completed, 1, 0, std::nullopt, 2000);
    EXPECT_FALSE(m_store->scheduleHasActiveRun("agent_delete_old"));
}

// ---- WAL -------------------------------------------------------------------------------------

/*
 * These are the only tests here that need a FILE, because WAL is the thing under test and an
 * in-memory database has no journal at all -- which is exactly why the in-memory suite above could
 * not have caught this: every read that stopped on its first row left its statement mid-scan, that
 * cursor is an open read snapshot, and a snapshot blocks every checkpoint. On a real manager the
 * -wal file grew ~5 MB/h for the life of the process while tasks.db was never written to.
 */
namespace
{
    class WalStoreTest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            std::string pattern {"/tmp/wazuh_tasks_wal_test_XXXXXX"};
            ASSERT_NE(::mkdtemp(pattern.data()), nullptr);
            m_dir = pattern;
            m_dbPath = m_dir + "/tasks.db";

            SqliteTaskStore::Options options;
            options.dbPath = m_dbPath;
            // Commit every write immediately: a batch left open is a second way to pin the WAL,
            // and keeping it out of the picture is what leaves the cursors as the only variable.
            options.groupCommitWindow = std::chrono::milliseconds {0};
            m_store = std::make_unique<SqliteTaskStore>(std::move(options));
        }

        void TearDown() override
        {
            m_store.reset();
            if (!m_dir.empty())
            {
                static_cast<void>(std::system(("rm -rf '" + m_dir + "'").c_str()));
            }
        }

        std::int64_t walBytes() const
        {
            return fileBytes(m_dbPath + "-wal");
        }

        std::int64_t dbBytes() const
        {
            return fileBytes(m_dbPath);
        }

        static std::int64_t fileBytes(const std::string& path)
        {
            struct stat info {};
            if (::stat(path.c_str(), &info) != 0)
            {
                return 0;
            }
            return static_cast<std::int64_t>(info.st_size);
        }

        /// @brief One scheduler pass in miniature: a write, then the read that closes the pass and
        ///        used to leave the snapshot behind.
        void schedulerPass(const Timestamp nextRunAt)
        {
            m_store->setScheduleNextRun("s1", nextRunAt);
            static_cast<void>(m_store->minPendingNextAttemptAt());
            static_cast<void>(m_store->minScheduleNextRun());
        }

        std::string m_dir;
        std::string m_dbPath;
        std::unique_ptr<SqliteTaskStore> m_store;
    };
} // namespace

TEST_F(WalStoreTest, AReadThatStopsOnItsFirstRowDoesNotPinTheWal)
{
    CreateManagerTaskRequest req;
    req.taskId = "a";
    req.taskType = "vd_scan";
    req.payload = "{}";
    req.createTime = 1000;
    req.scheduleId = "s1";
    req.scheduledRunAt = 1000;
    ASSERT_EQ(m_store->createManagerTask(req).result, CreateResult::Created);
    m_store->upsertSchedule("s1", 5000, true);

    // Every one of these returns as soon as it has its row, which is where the cursors leaked.
    ASSERT_TRUE(m_store->getManagerTask("a").has_value());
    ASSERT_TRUE(m_store->minPendingNextAttemptAt().has_value());
    ASSERT_TRUE(m_store->minScheduleNextRun().has_value());
    ASSERT_TRUE(m_store->scheduleHasActiveRun("s1"));
    ASSERT_EQ(m_store->countManagerTasks("vd_scan", TaskStatus::Pending), 1);

    const auto stats {m_store->checkpointWal()};
    EXPECT_FALSE(stats.busy);

    // The checkpoint truncates, so one that really ran leaves nothing behind. Before the fix it
    // came back busy and the file stayed at whatever the writes had grown it to.
    EXPECT_EQ(walBytes(), 0);
}

TEST_F(WalStoreTest, TheWalStaysBoundedAcrossManySchedulerPasses)
{
    m_store->upsertSchedule("s1", 5000, true);

    constexpr int PASSES {600};
    // The scheduler's retention cadence, in passes rather than in minutes.
    constexpr int CHECKPOINT_EVERY {30};
    constexpr std::int64_t BOUND_BYTES {1024 * 1024};

    std::int64_t peak {0};
    for (int i = 0; i < PASSES; ++i)
    {
        schedulerPass(5000 + i);

        if ((i + 1) % CHECKPOINT_EVERY == 0)
        {
            ASSERT_FALSE(m_store->checkpointWal().busy) << "pinned at pass " << i;
        }
        peak = std::max(peak, walBytes());
    }

    // The point of the assertion is that the ceiling is a function of the checkpoint interval and
    // NOT of uptime: with the snapshot leaking, the file grew with every pass and nothing here --
    // not the automatic checkpoint, not the explicit one -- could move a page out of it.
    EXPECT_LT(peak, BOUND_BYTES) << "WAL peaked at " << peak << " bytes over " << PASSES << " passes";
}

// ---- query plans -----------------------------------------------------------------------------

namespace
{
    /// @brief The details of EXPLAIN QUERY PLAN for one statement, one string per plan row.
    ///        Raw API: the wrapper's step() refuses to run a statement with unbound parameters,
    ///        and a plan needs none.
    std::vector<std::string> queryPlan(sqlite3* db, const std::string& sql)
    {
        sqlite3_stmt* raw {nullptr};
        const std::string explain {"EXPLAIN QUERY PLAN " + sql};
        if (sqlite3_prepare_v2(db, explain.c_str(), -1, &raw, nullptr) != SQLITE_OK)
        {
            throw std::runtime_error(sqlite3_errmsg(db));
        }
        std::vector<std::string> rows;
        while (sqlite3_step(raw) == SQLITE_ROW)
        {
            rows.emplace_back(reinterpret_cast<const char*>(sqlite3_column_text(raw, 3)));
        }
        sqlite3_finalize(raw);
        return rows;
    }

    std::string joined(const std::vector<std::string>& rows)
    {
        std::string out;
        for (const auto& row : rows)
        {
            out += row + "; ";
        }
        return out;
    }

    bool mentions(const std::vector<std::string>& rows, const std::string& text)
    {
        return std::any_of(
            rows.begin(), rows.end(), [&](const auto& row) { return row.find(text) != std::string::npos; });
    }

    bool scansTasks(const std::vector<std::string>& rows)
    {
        return std::any_of(rows.begin(), rows.end(), [](const auto& row) { return row.rfind("SCAN TASKS", 0) == 0; });
    }
} // namespace

/*
 * The cleanup pass holds the store mutex for each statement it runs, so each one must read about
 * the rows it changes and no more. With an index on STATUS alone, deleting delivered rows read
 * every delivered row -- a day of Active Response -- and remoted's task polls timed out behind it.
 * The plan is checked as the module runs it (no statistics) and after ANALYZE, which is when the
 * old schema fell back to a full scan. The pending poll is checked too: an index that leads on
 * STATUS and sorts by CREATE_TIME is a tempting plan for it, and would read every agent's rows.
 */
TEST_F(WalStoreTest, AgentTaskStatementsSeekTheirIndexesWithAndWithoutStatistics)
{
    constexpr int ROWS {2000};
    std::vector<AgentTask> tasks;
    tasks.reserve(ROWS);
    for (int i = 0; i < ROWS; ++i)
    {
        AgentTask task;
        task.taskId = "t" + std::to_string(i);
        task.agentId = "00" + std::to_string(i % 20);
        task.taskType = "active_response";
        task.payload = "{}";
        task.createTime = 1000 + i;
        tasks.push_back(std::move(task));
    }
    ASSERT_EQ(m_store->createAgentTasks(tasks).size(), static_cast<std::size_t>(ROWS));
    for (int agent = 0; agent < 20; ++agent)
    {
        // Most rows delivered, as in steady state; the rest left pending.
        static_cast<void>(m_store->takePendingAgentTasks("00" + std::to_string(agent), 90));
    }
    ASSERT_FALSE(m_store->checkpointWal().busy);

    sqlite3* raw {nullptr};
    ASSERT_EQ(SQLITE_OK, sqlite3_open_v2(m_dbPath.c_str(), &raw, SQLITE_OPEN_READWRITE, nullptr));
    const std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> db {raw, &sqlite3_close_v2};

    const auto sqlOf {[](const Stmt id) { return std::string {STATEMENT_SQL[static_cast<std::size_t>(id)]}; }};

    for (const bool analyzed : {false, true})
    {
        if (analyzed)
        {
            ASSERT_EQ(SQLITE_OK, sqlite3_exec(db.get(), "ANALYZE;", nullptr, nullptr, nullptr));
        }

        const auto expire {queryPlan(db.get(), sqlOf(Stmt::AgentTaskExpire))};
        EXPECT_FALSE(scansTasks(expire)) << analyzed << ": " << joined(expire);
        EXPECT_TRUE(mentions(expire, "idx_status_create (STATUS=? AND CREATE_TIME<?)"))
            << analyzed << ": " << joined(expire);

        const auto remove {queryPlan(db.get(), sqlOf(Stmt::AgentTaskDeleteOld))};
        EXPECT_FALSE(scansTasks(remove)) << analyzed << ": " << joined(remove);
        EXPECT_TRUE(mentions(remove, "idx_status_create (STATUS=? AND CREATE_TIME<?)"))
            << analyzed << ": " << joined(remove);
        EXPECT_TRUE(mentions(remove, "idx_status_delivery (STATUS=? AND DELIVERY_TIME<?)"))
            << analyzed << ": " << joined(remove);

        const auto poll {queryPlan(db.get(), sqlOf(Stmt::AgentTaskGetPending))};
        EXPECT_FALSE(scansTasks(poll)) << analyzed << ": " << joined(poll);
        EXPECT_TRUE(mentions(poll, "idx_agent_status (AGENT_ID=? AND STATUS=?)")) << analyzed << ": " << joined(poll);
    }
}

// ---- compaction ------------------------------------------------------------------------------

/*
 * Compaction replaced a daily VACUUM, which rebuilt the whole database in the process heap -- a day
 * of Active Response, hundreds of MB -- and held the store for the seconds it took. These are
 * file-backed for the same reason as the WAL tests: an in-memory database has no file to shrink.
 */
TEST_F(WalStoreTest, AFreshDatabaseCompactsIncrementally)
{
    // auto_vacuum only takes on a database with no tables yet, and SQLite ignores it silently once
    // the WAL pragma has written the header. A wrong pragma order shows up here and nowhere else:
    // read the mode back through a second connection (2 is INCREMENTAL).
    SQLite3Wrapper::Connection reader {m_dbPath};
    SQLite3Wrapper::Statement mode {reader, "PRAGMA auto_vacuum;"};
    ASSERT_EQ(SQLITE_ROW, mode.step());
    EXPECT_EQ(2, mode.value<std::int32_t>(0));
}

TEST_F(WalStoreTest, CompactionShrinksTheFileAfterRowsAreDeleted)
{
    constexpr int ROWS {2000};
    const std::string payload(4000, 'x');

    std::vector<AgentTask> tasks;
    tasks.reserve(ROWS);
    for (int i = 0; i < ROWS; ++i)
    {
        AgentTask task;
        task.taskId = "t" + std::to_string(i);
        task.agentId = "001";
        task.taskType = "agent_restart";
        task.payload = payload;
        task.createTime = 1000;
        tasks.push_back(std::move(task));
    }
    ASSERT_EQ(m_store->createAgentTasks(tasks).size(), static_cast<std::size_t>(ROWS));

    // A day of retention in one go: every row expires, then goes.
    ASSERT_EQ(m_store->expireAgentTasks(5000, ROWS), ROWS);
    ASSERT_EQ(m_store->deleteOldAgentTasks(5000, ROWS), ROWS);
    ASSERT_FALSE(m_store->checkpointWal().busy);
    const auto full {dbBytes()};

    CompactStats stats;
    int steps {0};
    do
    {
        stats = m_store->compactStep(256);
        ASSERT_LT(++steps, 1000) << "compaction is not making progress";
    } while (stats.freePages >= 256);

    // More than one step: a single step must stay bounded, which is the point of the design.
    EXPECT_GT(steps, 1);

    ASSERT_FALSE(m_store->checkpointWal().busy);
    // ~8 MB of payload deleted; what is left is the schema and at most one step of slack.
    EXPECT_LT(dbBytes(), full / 4) << "file went from " << full << " to " << dbBytes() << " bytes";

    // The store is still usable after compaction moved pages under its prepared statements.
    AgentTask task;
    task.taskId = "after";
    task.agentId = "001";
    task.taskType = "agent_restart";
    task.payload = "{}";
    task.createTime = 6000;
    ASSERT_TRUE(m_store->createAgentTask(task));
    EXPECT_EQ(m_store->takePendingAgentTasks("001", 10).size(), 1U);
}
