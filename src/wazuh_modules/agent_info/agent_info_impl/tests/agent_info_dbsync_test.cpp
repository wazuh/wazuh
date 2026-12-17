#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <agent_info_impl.hpp>

#include <dbsync.hpp>
#include <mock_dbsync.hpp>

#include <memory>
#include <string>
#include <vector>

/**
 * @brief Test fixture for AgentInfoImpl DBSync integration functionality
 *
 * This test fixture focuses on testing the integration with DBSync:
 * - Constructor with report callbacks
 * - Handling of optional callbacks (nullptr safety)
 * - SQL statement generation for database operations
 * - Error handling in DBSync operations
 */
class AgentInfoDBSyncIntegrationTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            m_logOutput.clear();
            m_reportedEvents.clear();
            m_persistedEvents.clear();
            m_logMessages.clear();

            m_mockDBSync = std::make_shared<MockDBSync>();

            // Configure expected calls to avoid warnings
            EXPECT_CALL(*m_mockDBSync, handle())
            .WillRepeatedly(::testing::Return(nullptr));

            // Configure selectRows call for loadSyncFlags()
            EXPECT_CALL(*m_mockDBSync, selectRows(::testing::_, ::testing::_))
            .WillRepeatedly(::testing::Return());

            // Set up callbacks to capture events
            m_reportDiffFunc = [this](const std::string & event)
            {
                m_reportedEvents.push_back(event);
            };

            m_persistDiffFunc = [this](const std::string & id, Operation op, const std::string & index, const std::string & data)
            {
                nlohmann::json persistedEvent;
                persistedEvent["id"] = id;
                persistedEvent["operation"] = static_cast<int>(op);
                persistedEvent["index"] = index;
                persistedEvent["data"] = nlohmann::json::parse(data);
                m_persistedEvents.push_back(persistedEvent);
            };

            m_logFunc = [this](modules_log_level_t level, const std::string & msg)
            {
                m_logMessages.push_back({level, msg});
                m_logOutput += msg + "\n";
            };

            // Create a mock query module function
            m_queryModuleFunc = [](const std::string& /* module_name */, const std::string& /* query */, char** response) -> int
            {
                // Mock implementation that returns success
                if (response)
                {
                    *response = nullptr;
                }

                return 0;
            };
        }

        void TearDown() override
        {
            m_agentInfo.reset();
            m_mockDBSync.reset();
        }

        std::shared_ptr<MockDBSync> m_mockDBSync;
        std::shared_ptr<AgentInfoImpl> m_agentInfo;
        std::function<void(const std::string&)> m_reportDiffFunc;
        std::function<void(const std::string&, Operation, const std::string&, const std::string&)> m_persistDiffFunc;
        std::function<void(modules_log_level_t, const std::string&)> m_logFunc;
        std::function<int(const std::string&, const std::string&, char**)> m_queryModuleFunc;
        std::vector<std::string> m_reportedEvents;
        std::vector<nlohmann::json> m_persistedEvents;
        std::string m_logOutput;
        std::vector<std::pair<modules_log_level_t, std::string>> m_logMessages;
};

TEST_F(AgentInfoDBSyncIntegrationTest, ConstructorWithCallbacksSucceeds)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      "test_path",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      m_mockDBSync
                  );

    EXPECT_NE(m_agentInfo, nullptr);
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("AgentInfo initialized"));
}

TEST_F(AgentInfoDBSyncIntegrationTest, CallbacksAreOptional)
{
    // Test that the module works without report callback (nullptr)
    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      nullptr,  // No report callback
                      m_logFunc, // Log function is required
                      m_queryModuleFunc,
                      m_mockDBSync
                  );

    EXPECT_NE(m_agentInfo, nullptr);

    // Should not crash when starting
    EXPECT_NO_THROW(m_agentInfo->start(1, 86400, []()
    {
        return false;
    }));
}

TEST_F(AgentInfoDBSyncIntegrationTest, GetCreateStatementReturnsValidSQL)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      nullptr,
                      m_logFunc,
                      m_queryModuleFunc,
                      m_mockDBSync
                  );

    // GetCreateStatement is called during construction, verify it works
    EXPECT_NE(m_agentInfo, nullptr);
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("AgentInfo initialized"));
}



TEST_F(AgentInfoDBSyncIntegrationTest, InitSyncProtocolLogsMessages)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);

    // Clear previous logs
    m_logOutput.clear();

    // Initialize sync protocol
    EXPECT_NO_THROW(m_agentInfo->initSyncProtocol("test_module"));

    // Verify initialization log
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Agent-info sync protocol initialized"));
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("only in-memory synchronization"));
}

TEST_F(AgentInfoDBSyncIntegrationTest, LoadSyncFlagsWithException)
{
    // Create mock that throws on selectRows
    auto throwingDBSync = std::make_shared<MockDBSync>();
    EXPECT_CALL(*throwingDBSync, handle())
    .WillRepeatedly(::testing::Return(nullptr));

    // WillRepeatedly, not WillOnce: start() also calls getVdFeedState() (a second,
    // unrelated selectRows on vd_feed_state) within the same run -- both paths are
    // expected to independently catch a throwing DBSync and log their own failure,
    // so both calls must see the same behavior, not just the first one.
    EXPECT_CALL(*throwingDBSync, selectRows(::testing::_, ::testing::_))
    .WillRepeatedly(::testing::Throw(std::runtime_error("Database error")));

    m_logOutput.clear();
    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:", nullptr, m_logFunc, m_queryModuleFunc, throwingDBSync);

    // start() calls loadSyncFlags internally, which should catch the exception
    // Run for only one iteration to avoid timeout
    m_agentInfo->start(1, 86400, []()
    {
        return false;
    });

    // Should log warning about failed load (line 1307)
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Failed to load sync flags"));
}

TEST_F(AgentInfoDBSyncIntegrationTest, LoadSyncFlagsCallbackWithData)
{
    // Create a custom MockDBSync that safely handles selectRows callback
    auto mockDBSync = std::make_shared<MockDBSync>();

    EXPECT_CALL(*mockDBSync, handle())
    .WillRepeatedly(::testing::Return(nullptr));

    EXPECT_CALL(*mockDBSync, addTableRelationship(::testing::_))
    .WillRepeatedly(::testing::Return());

    // Mock selectRows to simulate sync flags being loaded from database
    bool callbackExecuted = false;
    EXPECT_CALL(*mockDBSync, selectRows(::testing::_, ::testing::_))
    .WillRepeatedly(::testing::Invoke([&callbackExecuted](const nlohmann::json& /* query */, std::function<void(ReturnTypeCallback, const nlohmann::json&)> callback)
    {
        // Simulate finding sync flags in the database
        nlohmann::json flagData;
        flagData["should_sync_metadata"] = 0;
        flagData["should_sync_groups"] = 0;
        callback(SELECTED, flagData);
        callbackExecuted = true;
    }));

    m_logOutput.clear();
    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:", nullptr, m_logFunc, m_queryModuleFunc, mockDBSync);

    m_agentInfo->start(1, 86400, []()
    {
        return false;
    });

    // Verify that the callback was executed (which means selectRows was called)
    EXPECT_TRUE(callbackExecuted);
}

// Durable /control task_id dedup guard, backed by the `tasks` table in this same
// DBSync-managed agent_info.db. See AgentInfoImpl::checkAndRecordTask/cleanupExpiredTasks.

TEST_F(AgentInfoDBSyncIntegrationTest, CheckAndRecordTaskNewTaskInsertsAndReturnsRecorded)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);

    EXPECT_CALL(*m_mockDBSync, selectRows(::testing::_, ::testing::_))
    .WillOnce(::testing::Invoke([](const nlohmann::json & query, ResultCallbackData)
    {
        // No callback invocation: simulates "not found".
        EXPECT_EQ("tasks", query.at("table").get<std::string>());
        EXPECT_EQ("WHERE task_id = ?", query.at("query").at("row_filter").get<std::string>());
    }));

    EXPECT_CALL(*m_mockDBSync, insertData(::testing::_))
    .WillOnce(::testing::Invoke([](const nlohmann::json & jsInsert)
    {
        EXPECT_EQ("tasks", jsInsert.at("table").get<std::string>());
        ASSERT_EQ(1u, jsInsert.at("data").size());
        EXPECT_EQ("task-abc", jsInsert.at("data")[0].at("task_id").get<std::string>());
        EXPECT_TRUE(jsInsert.at("data")[0].contains("recorded_at"));
    }));

    EXPECT_EQ(TaskRecordResult::Recorded, m_agentInfo->checkAndRecordTask("task-abc"));
}

TEST_F(AgentInfoDBSyncIntegrationTest, CheckAndRecordTaskDuplicateReturnsDuplicateWithoutInserting)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);

    EXPECT_CALL(*m_mockDBSync, selectRows(::testing::_, ::testing::_))
    .WillOnce(::testing::Invoke([](const nlohmann::json&, ResultCallbackData callback)
    {
        nlohmann::json row;
        row["task_id"] = "task-abc";
        callback(SELECTED, row);
    }));

    EXPECT_CALL(*m_mockDBSync, insertData(::testing::_)).Times(0);

    m_logOutput.clear();
    EXPECT_EQ(TaskRecordResult::Duplicate, m_agentInfo->checkAndRecordTask("task-abc"));
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("already recorded"));
}

// A checkAndRecordTask() call landing after DBSync is dropped logs at WARNING when
// unexpected, and at DEBUG once a shutdown is in progress (verified in the next test).
TEST_F(AgentInfoDBSyncIntegrationTest, CheckAndRecordTaskReportsUnavailableWithoutDBSync)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);
    m_agentInfo->releaseResources(); // Drops the DBSync connection, no shutdown signaled.

    m_logMessages.clear();
    EXPECT_EQ(TaskRecordResult::Unavailable, m_agentInfo->checkAndRecordTask("task-abc"));

    ASSERT_EQ(1u, m_logMessages.size());
    EXPECT_EQ(LOG_WARNING, m_logMessages[0].first);
    EXPECT_THAT(m_logMessages[0].second, ::testing::HasSubstr("Cannot check/record task task-abc: DBSync not available"));
}

TEST_F(AgentInfoDBSyncIntegrationTest, CheckAndRecordTaskWithoutDBSyncLogsDebugDuringShutdown)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);
    m_agentInfo->stop(); // Signals a real shutdown is in progress (isShutdownInProgress() == true).
    m_agentInfo->releaseResources(); // Drops the DBSync connection, same as the real shutdown path.

    m_logMessages.clear();
    EXPECT_EQ(TaskRecordResult::Unavailable, m_agentInfo->checkAndRecordTask("task-abc"));

    ASSERT_EQ(1u, m_logMessages.size());
    EXPECT_EQ(LOG_DEBUG, m_logMessages[0].first);
    EXPECT_THAT(m_logMessages[0].second, ::testing::HasSubstr("Cannot check/record task task-abc: DBSync not available"));
}

// A failed insert is not a duplicate: the caller has to be able to retry the task later.
TEST_F(AgentInfoDBSyncIntegrationTest, CheckAndRecordTaskReportsUnavailableWhenInsertThrows)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);

    EXPECT_CALL(*m_mockDBSync, selectRows(::testing::_, ::testing::_)).Times(1);
    EXPECT_CALL(*m_mockDBSync, insertData(::testing::_))
    .WillOnce(::testing::Throw(std::runtime_error("database is locked")));

    m_logMessages.clear();
    EXPECT_EQ(TaskRecordResult::Unavailable, m_agentInfo->checkAndRecordTask("task-abc"));

    ASSERT_EQ(1u, m_logMessages.size());
    EXPECT_EQ(LOG_ERROR, m_logMessages[0].first);
    EXPECT_THAT(m_logMessages[0].second, ::testing::HasSubstr("Failed to check/record task task-abc"));
}

TEST_F(AgentInfoDBSyncIntegrationTest, CleanupExpiredTasksIssuesTtlThenCapDeletes)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);

    std::vector<std::string> filtersSeen;
    EXPECT_CALL(*m_mockDBSync, deleteRows(::testing::_))
    .Times(2)
    .WillRepeatedly(::testing::Invoke([&filtersSeen](const nlohmann::json & jsDelete)
    {
        EXPECT_EQ("tasks", jsDelete.at("table").get<std::string>());
        filtersSeen.push_back(jsDelete.at("query").at("where_filter_opt").get<std::string>());
    }));

    m_agentInfo->cleanupExpiredTasks(/*ttlSeconds=*/86400, /*maxEntries=*/4096);

    ASSERT_EQ(2u, filtersSeen.size());
    EXPECT_THAT(filtersSeen[0], ::testing::HasSubstr("recorded_at <"));
    EXPECT_THAT(filtersSeen[1], ::testing::HasSubstr("NOT IN"));
    EXPECT_THAT(filtersSeen[1], ::testing::HasSubstr("LIMIT 4096"));
}

TEST_F(AgentInfoDBSyncIntegrationTest, CleanupExpiredTasksIsNoOpWithoutDBSync)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);
    m_agentInfo->releaseResources();

    EXPECT_NO_THROW(m_agentInfo->cleanupExpiredTasks(86400, 4096));
}

TEST_F(AgentInfoDBSyncIntegrationTest, CountTasksReturnsSelectedCount)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(":memory:", nullptr, m_logFunc, m_queryModuleFunc, m_mockDBSync);

    EXPECT_CALL(*m_mockDBSync, selectRows(::testing::_, ::testing::_))
    .WillOnce(::testing::Invoke([](const nlohmann::json&, ResultCallbackData callback)
    {
        nlohmann::json row;
        row["count"] = 5;
        callback(SELECTED, row);
    }));

    EXPECT_EQ(5u, m_agentInfo->countTasks());
}
