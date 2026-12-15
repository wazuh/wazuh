#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <agent_info_impl.hpp>

#include <mock_file_io_utils.hpp>
#include <mock_filesystem_wrapper.hpp>
#include <mock_sysinfo.hpp>

#include <chrono>
#include <filesystem>
#include <memory>
#include <string>
#include <thread>
#include <vector>

/**
 * @brief Test fixture for AgentInfoImpl integration with real DBSync
 *
 * This test fixture focuses on testing the integration with a real DBSync instance:
 * - End-to-end testing with actual DBSync operations
 * - Testing updateChanges() method with real database
 * - Verifying event generation from actual database operations
 * - Integration testing of the complete workflow from metadata population to event reporting
 * - Using in-memory database to avoid file I/O dependencies
 */
class AgentInfoRealDBSyncTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            m_logOutput.clear();
            m_reportedEvents.clear();

            m_reportDiffFunc = [this](const std::string & event)
            {
                m_reportedEvents.push_back(nlohmann::json::parse(event));
            };

            m_logFunc = [this](modules_log_level_t /* level */, const std::string & msg)
            {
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

            m_mockFileSystem = std::make_shared<MockFileSystemWrapper>();
            m_mockFileIO = std::make_shared<MockFileIOUtils>();
            m_mockSysInfo = std::make_shared<MockSysInfo>();
        }

        void TearDown() override
        {
            m_agentInfo.reset();
            m_mockFileSystem.reset();
            m_mockFileIO.reset();
            m_mockSysInfo.reset();
        }

        std::shared_ptr<AgentInfoImpl> m_agentInfo;
        std::shared_ptr<MockFileSystemWrapper> m_mockFileSystem;
        std::shared_ptr<MockFileIOUtils> m_mockFileIO;
        std::shared_ptr<MockSysInfo> m_mockSysInfo;
        std::function<void(const std::string&)> m_reportDiffFunc;
        std::function<void(modules_log_level_t, const std::string&)> m_logFunc;
        std::function<int(const std::string&, const std::string&, char**)> m_queryModuleFunc;
        std::vector<nlohmann::json> m_reportedEvents;
        std::string m_logOutput;
};

TEST_F(AgentInfoRealDBSyncTest, StartWithRealDBSyncTriggersEvents)
{
    // Setup mocks to provide data
    EXPECT_CALL(*m_mockFileSystem, exists(::testing::_))
    .WillRepeatedly(::testing::Return(true));

    EXPECT_CALL(*m_mockFileIO, readLineByLine(::testing::_, ::testing::_))
    .WillRepeatedly(::testing::Invoke([](const std::filesystem::path & path, const std::function<bool(const std::string&)>& callback)
    {
        // Check which file is being read and provide appropriate content
        std::string pathStr = path.string();

        if (pathStr.find("client.keys") != std::string::npos)
        {
            callback("456 real-dbsync-test 10.0.0.1 key");
        }
        else if (pathStr.find("merged.mg") != std::string::npos)
        {
            callback("#group: dbsync-test-group");
        }

        // For any other files, just return without calling callback (simulating empty file)
    }));

    nlohmann::json osData =
    {
        {"os_name", "TestOS"},
        {"architecture", "test64"},
        {"os_type", "linux"},
        {"os_platform", "ubuntu"},
        {"os_version", "22.04"},
        {"hostname", "test-agent-host"}
    };
    EXPECT_CALL(*m_mockSysInfo, os()).WillOnce(::testing::Return(osData));

    // Create agent info with real DBSync (using in-memory database)
    // This will trigger updateChanges internally through start()
    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr,  // Use real DBSync
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem
                  );

    m_agentInfo->start(1, 86400, []()
    {
        return false;
    });

    // Verify events were reported (updateChanges was called internally)
    EXPECT_GE(m_reportedEvents.size(), static_cast<size_t>(1));

    // Find the agent_metadata event
    bool foundMetadataEvent = false;

    for (const auto& event : m_reportedEvents)
    {
        if (event["type"] == "agent_metadata")
        {
            foundMetadataEvent = true;
            EXPECT_EQ(event["module"], "agent_info");
            EXPECT_EQ(event["data"]["agent"]["id"], "456");
            break;
        }
    }

    EXPECT_TRUE(foundMetadataEvent);
}

// Durable /control task_id dedup guard against a real (in-memory) SQLite database --
// no mocking of selectRows/insertData/deleteRows, exercising the actual `tasks` table schema
// and SQL this same agent_info.db now shares with agent_metadata/agent_groups.

TEST_F(AgentInfoRealDBSyncTest, CheckAndRecordTaskDedupsAgainstRealDatabase)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:", m_reportDiffFunc, m_logFunc, m_queryModuleFunc, nullptr);

    EXPECT_EQ(TaskRecordResult::Recorded, m_agentInfo->checkAndRecordTask("real-db-task-1"));
    EXPECT_EQ(TaskRecordResult::Duplicate, m_agentInfo->checkAndRecordTask("real-db-task-1"));

    // A distinct task_id is unaffected by the first one already being recorded.
    EXPECT_EQ(TaskRecordResult::Recorded, m_agentInfo->checkAndRecordTask("real-db-task-2"));
    EXPECT_EQ(2u, m_agentInfo->countTasks());
}

TEST_F(AgentInfoRealDBSyncTest, CleanupExpiredTasksAllowsATaskIdToBeAcceptedAgainAfterItsTtl)
{
    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:", m_reportDiffFunc, m_logFunc, m_queryModuleFunc, nullptr);

    EXPECT_EQ(TaskRecordResult::Recorded, m_agentInfo->checkAndRecordTask("ttl-task"));
    EXPECT_EQ(TaskRecordResult::Duplicate, m_agentInfo->checkAndRecordTask("ttl-task")); // still a duplicate before the TTL elapses

    std::this_thread::sleep_for(std::chrono::seconds(2));
    m_agentInfo->cleanupExpiredTasks(/*ttlSeconds=*/1, /*maxEntries=*/4096);

    EXPECT_EQ(0u, m_agentInfo->countTasks());
    EXPECT_EQ(TaskRecordResult::Recorded, m_agentInfo->checkAndRecordTask("ttl-task")); // treated as new again post-expiry
}
