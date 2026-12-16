#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <agent_info_impl.hpp>

#include <mock_file_io_utils.hpp>
#include <mock_filesystem_wrapper.hpp>
#include <mock_sysinfo.hpp>

#include <atomic>
#include <cstring>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

void mock_set_agent_groups(const std::string& groups);
extern "C" const char* agent_info_get_agent_groups(void);

/**
 * @brief Tests for the live handshake re-query mechanism (#37543).
 *
 * agent-info previously read cluster_name/agent_groups from a cache
 * populated once at module startup, so a manager-side cluster_name change was never
 * picked up until the whole agent process restarted. These tests verify that
 * populateAgentMetadata() now re-queries a fresh handshake on every cycle via the
 * injected handshake callback, falls back to the cached values on failure, and that
 * the fallback (no-callback) behavior used by the other test suites is unaffected.
 * The agent groups come from the same live query, with merged.mg only as fallback.
 */
class AgentInfoHandshakeTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            m_logOutput.clear();
            m_reportedEvents.clear();

            m_reportDiffFunc = [this](const std::string & event)
            {
                m_reportedEvents.push_back(event);
            };

            m_logFunc = [this](modules_log_level_t /* level */, const std::string & msg)
            {
                m_logOutput += msg + "\n";
            };

            m_queryModuleFunc = [](const std::string& /* module_name */, const std::string& /* query */, char** response) -> int
            {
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
            mock_set_agent_groups("");
            m_agentInfo.reset();
            m_mockFileSystem.reset();
            m_mockFileIO.reset();
            m_mockSysInfo.reset();
        }

        void setupDefaultMocks()
        {
            EXPECT_CALL(*m_mockFileSystem, exists(::testing::_))
            .WillRepeatedly(::testing::Return(true));

            EXPECT_CALL(*m_mockFileIO, readLineByLine(::testing::_, ::testing::_))
            .WillRepeatedly(::testing::Invoke([](const std::filesystem::path & path, const std::function<bool(const std::string&)>& callback)
            {
                std::string pathStr = path.string();

                if (pathStr.find("client.keys") != std::string::npos)
                {
                    callback("001 test-agent 10.0.0.1 key");
                }
                else if (pathStr.find("merged.mg") != std::string::npos)
                {
                    callback("#test-group");
                }
            }));
        }

        /// Run start() for a single iteration
        void runSingleIteration()
        {
            m_agentInfo->start(1, 86400, []()
            {
                return false;
            });
        }

        /// Copies `value` into the buffer, matching wm_agent_info_query_agentd_handshake's contract.
        static void writeField(char* dest, size_t destSize, const std::string& value)
        {
            std::strncpy(dest, value.c_str(), destSize - 1);
            dest[destSize - 1] = '\0';
        }

        std::shared_ptr<AgentInfoImpl> m_agentInfo;
        std::shared_ptr<MockFileSystemWrapper> m_mockFileSystem;
        std::shared_ptr<MockFileIOUtils> m_mockFileIO;
        std::shared_ptr<MockSysInfo> m_mockSysInfo;
        std::function<void(const std::string&)> m_reportDiffFunc;
        std::function<void(modules_log_level_t, const std::string&)> m_logFunc;
        std::function<int(const std::string&, const std::string&, char**)> m_queryModuleFunc;
        std::vector<std::string> m_reportedEvents;
        std::string m_logOutput;
};

TEST_F(AgentInfoHandshakeTest, LiveHandshakeQuery_PicksUpClusterNameChange)
{
    setupDefaultMocks();

    nlohmann::json osData =
    {
        {"os_name", "TestOS"}, {"architecture", "x86_64"}, {"os_type", "linux"},
        {"os_platform", "ubuntu"}, {"os_version", "22.04"}, {"hostname", "test-host"}
    };

    EXPECT_CALL(*m_mockSysInfo, os())
    .WillOnce(::testing::Return(osData))
    .WillOnce(::testing::Return(osData));

    // First cycle reports "initial_cluster", second cycle reports "renamed_cluster" —
    // simulating the manager renaming its cluster and the agent reconnecting in between.
    int callCount = 0;
    handshake_query_callback_t handshakeFunc =
        [&callCount](char* clusterName, size_t clusterNameSize,
                     char* agentGroups, size_t agentGroupsSize) -> bool
    {
        ++callCount;
        writeField(clusterName, clusterNameSize, callCount == 1 ? "initial_cluster" : "renamed_cluster");
        writeField(agentGroups, agentGroupsSize, "");
        return true;
    };

    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr, // Real DBSync
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem,
                      handshakeFunc
                  );

    // First run: initial insert with cluster_name = "initial_cluster"
    runSingleIteration();
    m_logOutput.clear();

    // Second run: live query now returns "renamed_cluster" — should be detected as a
    // cluster_name change, routing to the groups sync flag (not metadata)
    runSingleIteration();

    EXPECT_EQ(callCount, 2);
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Set sync flag for agent_groups to 1"));
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("Set sync flag for agent_metadata to 1")));
}

TEST_F(AgentInfoHandshakeTest, LiveHandshakeQueryFailure_KeepsLastKnownValue)
{
    setupDefaultMocks();

    nlohmann::json osData =
    {
        {"os_name", "TestOS"}, {"architecture", "x86_64"}, {"os_type", "linux"},
        {"os_platform", "ubuntu"}, {"os_version", "22.04"}, {"hostname", "test-host"}
    };

    EXPECT_CALL(*m_mockSysInfo, os())
    .WillOnce(::testing::Return(osData))
    .WillOnce(::testing::Return(osData));

    // First cycle succeeds with "stable_cluster"; second cycle fails the live query
    // (e.g. agentd transiently unreachable) — cluster_name must not blank out.
    int callCount = 0;
    handshake_query_callback_t handshakeFunc =
        [&callCount](char* clusterName, size_t clusterNameSize,
                     char* agentGroups, size_t agentGroupsSize) -> bool
    {
        ++callCount;

        if (callCount == 1)
        {
            writeField(clusterName, clusterNameSize, "stable_cluster");
            writeField(agentGroups, agentGroupsSize, "");
            return true;
        }

        return false;
    };

    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr,
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem,
                      handshakeFunc
                  );

    runSingleIteration();
    m_logOutput.clear();

    // Live query fails on the second cycle: no cluster_name change should
    // be detected (falls back to the cached getter, which the mock keeps at defaults).
    runSingleIteration();

    EXPECT_EQ(callCount, 2);
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Live handshake query failed, falling back to last known values"));
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("Set sync flag for agent_groups to 1")));
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("Set sync flag for agent_metadata to 1")));
}

TEST_F(AgentInfoHandshakeTest, LiveHandshakeGroups_TrackChangesWithoutReconnect)
{
    // agentd refreshes its group list on every manager Notify, so a membership change
    // must show up on the next cycle and take precedence over merged.mg.
    setupDefaultMocks();

    nlohmann::json osData =
    {
        {"os_name", "TestOS"}, {"architecture", "x86_64"}, {"os_type", "linux"},
        {"os_platform", "ubuntu"}, {"os_version", "22.04"}, {"hostname", "test-host"}
    };

    EXPECT_CALL(*m_mockSysInfo, os())
    .WillOnce(::testing::Return(osData))
    .WillOnce(::testing::Return(osData));

    int callCount = 0;
    handshake_query_callback_t handshakeFunc =
        [&callCount](char* clusterName, size_t clusterNameSize,
                     char* agentGroups, size_t agentGroupsSize) -> bool
    {
        ++callCount;
        writeField(clusterName, clusterNameSize, "wazuh");
        writeField(agentGroups, agentGroupsSize, callCount == 1 ? "live-group-1" : "live-group-1,live-group-2");
        return true;
    };

    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr, // Real DBSync
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem,
                      handshakeFunc
                  );

    runSingleIteration();
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("live-group-1")));
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Agent groups populated successfully: 1 groups"));

    m_reportedEvents.clear();
    m_logOutput.clear();

    runSingleIteration();
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("live-group-2")));
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Agent groups populated successfully: 2 groups"));
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Set sync flag for agent_groups to 1"));

    // merged.mg ("#test-group") must not be used while agentd reports groups
    for (const auto& event : m_reportedEvents)
    {
        EXPECT_THAT(event, ::testing::Not(::testing::HasSubstr("test-group")));
    }
}

TEST_F(AgentInfoHandshakeTest, SingleHexNamedGroup_IsTakenFromAgentd)
{
    // A single group named like a hash: merged.mg's "#deadbeef" header is read as a
    // multigroup hash and yields no groups, the live list must be used instead.
    EXPECT_CALL(*m_mockFileSystem, exists(::testing::_))
    .WillRepeatedly(::testing::Return(true));

    EXPECT_CALL(*m_mockFileIO, readLineByLine(::testing::_, ::testing::_))
    .WillRepeatedly(::testing::Invoke([](const std::filesystem::path & path, const std::function<bool(const std::string&)>& callback)
    {
        const std::string pathStr = path.string();

        if (pathStr.find("client.keys") != std::string::npos)
        {
            callback("001 test-agent 10.0.0.1 key");
        }
        else if (pathStr.find("merged.mg") != std::string::npos)
        {
            callback("#deadbeef");
        }
    }));

    nlohmann::json osData =
    {
        {"os_name", "TestOS"}, {"architecture", "x86_64"}, {"os_type", "linux"},
        {"os_platform", "ubuntu"}, {"os_version", "22.04"}, {"hostname", "test-host"}
    };

    EXPECT_CALL(*m_mockSysInfo, os())
    .WillOnce(::testing::Return(osData))
    .WillOnce(::testing::Return(osData));

    // Cycle 1 succeeds, cycle 2 fails: the last known groups must be kept, not
    // replaced by merged.mg's empty result.
    int callCount = 0;
    handshake_query_callback_t handshakeFunc =
        [&callCount](char* clusterName, size_t clusterNameSize,
                     char* agentGroups, size_t agentGroupsSize) -> bool
    {
        ++callCount;

        if (callCount == 1)
        {
            writeField(clusterName, clusterNameSize, "wazuh");
            writeField(agentGroups, agentGroupsSize, "deadbeef");
            return true;
        }

        return false;
    };

    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr, // Real DBSync
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem,
                      handshakeFunc
                  );

    runSingleIteration();
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("deadbeef")));
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Agent groups populated successfully: 1 groups"));
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("Agent groups cleared")));

    m_logOutput.clear();

    runSingleIteration();
    EXPECT_EQ(callCount, 2);
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Live handshake query failed"));
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Agent groups populated successfully: 1 groups"));
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("Agent groups cleared")));
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("Set sync flag for agent_groups to 1")));
}

TEST_F(AgentInfoHandshakeTest, EmptyLiveGroups_FallBackToMergedMg)
{
    // agentd with no group list yet: merged.mg stays the source
    setupDefaultMocks();

    nlohmann::json osData =
    {
        {"os_name", "TestOS"}, {"architecture", "x86_64"}, {"os_type", "linux"},
        {"os_platform", "ubuntu"}, {"os_version", "22.04"}, {"hostname", "test-host"}
    };

    EXPECT_CALL(*m_mockSysInfo, os()).WillOnce(::testing::Return(osData));

    handshake_query_callback_t handshakeFunc =
        [](char* clusterName, size_t clusterNameSize,
           char* agentGroups, size_t agentGroupsSize) -> bool
    {
        writeField(clusterName, clusterNameSize, "wazuh");
        writeField(agentGroups, agentGroupsSize, "");
        return true;
    };

    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr, // Real DBSync
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem,
                      handshakeFunc
                  );

    runSingleIteration();
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("test-group")));
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("groups from agentd")));
}

TEST_F(AgentInfoHandshakeTest, StartupGroupsCache_UsedOnceBeforeFirstLiveQuery)
{
    // Until a live query succeeds, the startup cache provides the groups for one cycle
    // and is then cleared, so the next cycle falls back to merged.mg.
    setupDefaultMocks();
    mock_set_agent_groups("startup-a,startup-b");

    nlohmann::json osData =
    {
        {"os_name", "TestOS"}, {"architecture", "x86_64"}, {"os_type", "linux"},
        {"os_platform", "ubuntu"}, {"os_version", "22.04"}, {"hostname", "test-host"}
    };

    EXPECT_CALL(*m_mockSysInfo, os())
    .WillOnce(::testing::Return(osData))
    .WillOnce(::testing::Return(osData));

    int callCount = 0;
    handshake_query_callback_t handshakeFunc =
        [&callCount](char*, size_t, char*, size_t) -> bool
    {
        ++callCount;
        return false;
    };

    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr, // Real DBSync
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem,
                      handshakeFunc
                  );

    runSingleIteration();
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Using 2 groups from manager handshake"));
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("startup-a")));
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("startup-b")));
    EXPECT_STREQ(agent_info_get_agent_groups(), "");

    m_reportedEvents.clear();
    m_logOutput.clear();

    runSingleIteration();
    EXPECT_EQ(callCount, 2);
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("groups from manager handshake")));
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("test-group")));
}

TEST_F(AgentInfoHandshakeTest, StartupGroupsCache_NotReusedAfterLiveQuerySucceeded)
{
    // The startup cache is only a bridge until the first live query: once agentd has
    // answered, an empty live list must not bring the stale startup groups back.
    setupDefaultMocks();
    mock_set_agent_groups("startup-group");

    nlohmann::json osData =
    {
        {"os_name", "TestOS"}, {"architecture", "x86_64"}, {"os_type", "linux"},
        {"os_platform", "ubuntu"}, {"os_version", "22.04"}, {"hostname", "test-host"}
    };

    EXPECT_CALL(*m_mockSysInfo, os())
    .WillOnce(::testing::Return(osData))
    .WillOnce(::testing::Return(osData));

    int callCount = 0;
    handshake_query_callback_t handshakeFunc =
        [&callCount](char* clusterName, size_t clusterNameSize,
                     char* agentGroups, size_t agentGroupsSize) -> bool
    {
        ++callCount;
        writeField(clusterName, clusterNameSize, "wazuh");
        writeField(agentGroups, agentGroupsSize, callCount == 1 ? "live-group" : "");
        return true;
    };

    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr, // Real DBSync
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem,
                      handshakeFunc
                  );

    runSingleIteration();
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("live-group")));

    m_reportedEvents.clear();
    m_logOutput.clear();

    // Empty live list: merged.mg ("#test-group") is the fallback, not the startup cache
    runSingleIteration();
    EXPECT_THAT(m_reportedEvents, ::testing::Contains(::testing::HasSubstr("test-group")));
    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("groups from manager handshake")));

    for (const auto& event : m_reportedEvents)
    {
        EXPECT_THAT(event, ::testing::Not(::testing::HasSubstr("startup-group")));
    }
}

TEST_F(AgentInfoHandshakeTest, NoHandshakeCallback_FallsBackToCachedGetters)
{
    // Regression guard: constructing AgentInfoImpl without the 9th argument (as every
    // pre-existing test does) must behave exactly as before — no live query attempted.
    setupDefaultMocks();

    nlohmann::json osData =
    {
        {"os_name", "TestOS"}, {"architecture", "x86_64"}, {"os_type", "linux"},
        {"os_platform", "ubuntu"}, {"os_version", "22.04"}, {"hostname", "test-host"}
    };

    EXPECT_CALL(*m_mockSysInfo, os()).WillOnce(::testing::Return(osData));

    m_agentInfo = std::make_shared<AgentInfoImpl>(
                      ":memory:",
                      m_reportDiffFunc,
                      m_logFunc,
                      m_queryModuleFunc,
                      nullptr,
                      m_mockSysInfo,
                      m_mockFileIO,
                      m_mockFileSystem
                  );

    runSingleIteration();

    EXPECT_THAT(m_logOutput, ::testing::Not(::testing::HasSubstr("Live handshake query failed")));
    EXPECT_THAT(m_logOutput, ::testing::HasSubstr("Agent metadata populated successfully"));
}
