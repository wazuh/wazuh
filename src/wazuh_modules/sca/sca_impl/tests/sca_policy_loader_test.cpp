#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <sca_policy.hpp>
#include <sca_policy_loader.hpp>
#include <sca_policy_loader_mock.hpp>
#include <sca_policy_parser.hpp>
#include <sca_recovery_utils.hpp>

#include "logging_helper.hpp"

#include <dbsync.hpp>
#include <mock_dbsync.hpp>
#include <mock_filesystem_wrapper.hpp>

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <map>
#include <memory>
#include <set>
#include <string>
#include <vector>

class ScaPolicyLoaderTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            // Set up the logging callback to avoid "Log callback not set" errors
            LoggingHelper::setLogCallback([](const modules_log_level_t, const char*)
            {
                // noop
            });

            mockFileSystem = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();
            mockDBSync = std::make_shared<testing::NiceMock<MockDBSync>>();
        }

        std::shared_ptr<MockFileSystemWrapper> mockFileSystem;
        std::shared_ptr<MockDBSync> mockDBSync;
};

TEST_F(ScaPolicyLoaderTest, ConstructionNoPolicies)
{
    auto fsMock = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();
    const SCAPolicyLoader loader({}, fsMock);
    SUCCEED();
}

TEST_F(ScaPolicyLoaderTest, ConstructionSomePolicies)
{
    auto fsMock = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();

    std::vector<sca::PolicyData> policies { {"dummy/path/1", true, false},
        {"dummy/path/2", true, false},
        {"dummy/path/3", true, false},
        {"dummy/path/4", false, false}};

    const SCAPolicyLoader loader(policies, fsMock);
    SUCCEED();
}

TEST_F(ScaPolicyLoaderTest, LoadPoliciesSkipsDisabledPolicies)
{
    std::vector<sca::PolicyData> policies =
    {
        {"policy1.yaml", false, false},  // Disabled
        {"policy2.yaml", true, false}    // Enabled
    };

    EXPECT_CALL(*mockFileSystem, exists(testing::_))
    .WillOnce(testing::Return(true))  // Only check enabled policy
    .WillOnce(testing::Return(true));

    SCAPolicyLoader loader(policies, mockFileSystem, mockDBSync);

    auto mockYamlToJson = [](const std::string&) -> nlohmann::json { return nlohmann::json{}; };
    auto loadedPolicies = loader.LoadPolicies(30, true, [](auto, auto) {}, mockYamlToJson);
    EXPECT_LE(loadedPolicies.size(), 1);  // Should only load enabled policy
}

TEST_F(ScaPolicyLoaderTest, LoadPoliciesNoPolicies)
{
    auto fsMock = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();
    auto dbSync = std::make_shared<MockDBSync>();

    const SCAPolicyLoader loader({}, fsMock, dbSync);
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json { return nlohmann::json{}; };
    ASSERT_EQ(loader.LoadPolicies(30, true, [](auto, auto)
    {
        return;
    }, mockYamlToJson).size(), 0);
}

TEST_F(ScaPolicyLoaderTest, LoadPoliciesSomePolicies)
{
    auto fsMock = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();
    MockFileSystemWrapper* m_rawFsMock = fsMock.get();

    EXPECT_CALL(*m_rawFsMock, exists(::testing::_))
    .Times(::testing::AnyNumber())
    .WillRepeatedly([](const std::filesystem::path&)
    {
        return true;
    });

    auto dbSync = std::make_shared<MockDBSync>();

    std::vector<sca::PolicyData> policies { {"dummy/path/1", true, false},
        {"dummy/path/2", true, false},
        {"dummy/path/3", true, false},
        {"dummy/path/4", false, false}};

    const SCAPolicyLoader loader(policies, fsMock, dbSync);
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json { return nlohmann::json{}; };
    ASSERT_EQ(loader.LoadPolicies(30, true, [](auto, auto)
    {
        return;
    }, mockYamlToJson).size(), 0);
}

TEST_F(ScaPolicyLoaderTest, DuplicatePolicyIsSkippedWithoutAGenericParseFailureWarning)
{
    static std::vector<std::string> warnings;
    warnings.clear();
    LoggingHelper::setLogCallback([](const modules_log_level_t level, const char* log)
    {
        if (level == LOG_WARNING)
        {
            warnings.emplace_back(log);
        }
    });

    std::vector<sca::PolicyData> policies {{"first.yml", true, false}, {"second.yml", true, false}};
    ON_CALL(*mockFileSystem, exists(::testing::_)).WillByDefault(::testing::Return(true));
    const SCAPolicyLoader loader(policies, mockFileSystem, mockDBSync);

    auto yamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({"policy": {"id": "same"}, "checks": []})");
    };

    EXPECT_EQ(loader.LoadPolicies(30, true, [](auto, auto) {}, yamlToJson).size(), 1);
    // The policies hold no checks, so the loader also reports nothing to synchronize.
    EXPECT_THAT(warnings, ::testing::ElementsAre(::testing::HasSubstr("Duplicate policy id 'same'"),
                                                 ::testing::HasSubstr("No policies and checks found to synchronize")));
}

TEST_F(ScaPolicyLoaderTest, UnparsablePolicyKeepsTheGenericParseFailureWarning)
{
    static std::vector<std::string> warnings;
    warnings.clear();
    LoggingHelper::setLogCallback([](const modules_log_level_t level, const char* log)
    {
        if (level == LOG_WARNING)
        {
            warnings.emplace_back(log);
        }
    });

    std::vector<sca::PolicyData> policies {{"broken.yml", true, false}};
    ON_CALL(*mockFileSystem, exists(::testing::_)).WillByDefault(::testing::Return(true));
    const SCAPolicyLoader loader(policies, mockFileSystem, mockDBSync);

    auto yamlToJson = [](const std::string&) -> nlohmann::json { return nlohmann::json {{"checks", nlohmann::json::array()}}; };

    EXPECT_EQ(loader.LoadPolicies(30, true, [](auto, auto) {}, yamlToJson).size(), 0);
    EXPECT_THAT(warnings, ::testing::ElementsAre(::testing::HasSubstr("Failed to parse policy from"),
                                                 ::testing::HasSubstr("No policies and checks found to synchronize")));
}

TEST_F(ScaPolicyLoaderTest, SyncPoliciesAndReportDeltaBadData)
{
    auto fsMock = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();
    auto dbSync = std::make_shared<MockDBSync>();

    MockFileSystemWrapper* m_rawFsMock = fsMock.get();

    EXPECT_CALL(*m_rawFsMock, exists(::testing::_))
    .Times(::testing::AnyNumber())
    .WillRepeatedly([](const std::filesystem::path&)
    {
        return true;
    });

    const std::string yml = R"(
      novariables:
        $var1: /etc
        $var11: /usr
      nopolicy:
        id: policy1
      nochecks:
        - id: check1
          name: "title"
          condition: "all"
          rules:
            - 'f: $var1/passwd exists'
            - 'f: $var11/shared exists'
      )";

    // create a yaml to json function for the parser
    auto yamlToJsonFunc = [yml](const std::string&) -> nlohmann::json
    {
        // For test purposes, manually convert the YAML structure to JSON
        // This is a simplified conversion for the specific test content
        nlohmann::json result;

        if (yml.find("novariables:") != std::string::npos)
        {
            // Handle malformed YAML case
            result["novariables"] = {{"$var1", "/etc"}, {"$var11", "/usr"}};
            result["nopolicy"] = {{"id", "policy1"}};
            result["nochecks"] = nlohmann::json::array(
            {
                {   {"id", "check1"}, {"title", "title"}, {"condition", "all"},
                    {"rules", {"f: $var1/passwd exists", "f: $var11/shared exists"}}
                }
            });
        }
        else if (yml.find("variables:") != std::string::npos)
        {
            // Handle well-formed YAML case
            result["variables"] = {{"$var1", "/etc"}, {"$var11", "/usr"}};
            result["policy"] = {{"id", "policy1"}};
            result["checks"] = nlohmann::json::array(
            {
                {   {"id", "check1"}, {"title", "title"}, {"condition", "all"},
                    {"rules", {"f: $var1/passwd exists", "f: $var11/shared exists"}}
                }
            });

            if (yml.find("check2") != std::string::npos)
            {
                result["checks"].push_back({{"id", "check2"}, {"title", "title2"}, {"condition", "any"},
                    {"rules", {"f: $var1/passwd2 exists", "f: $var11/shared2 exists"}}});
            }
        }

        return result;
    };
    const std::filesystem::path path("dummy.yaml");
    PolicyParser parser(path, 30, false, yamlToJsonFunc);

    // parse this policy and get a real policy object
    nlohmann::json jasonData;
    const auto policyOpt = parser.ParsePolicy(jasonData);
    ASSERT_FALSE(policyOpt);

    const SCAPolicyLoader loader({}, fsMock, dbSync);

    loader.SyncPoliciesAndReportDelta(jasonData, [](auto, auto)
    {
        return;
    });
    SUCCEED();
}


TEST_F(ScaPolicyLoaderTest, SyncPoliciesAndReportDeltaNoDBSyncObject)
{
    auto fsMock = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();
    auto dbSync = std::make_shared<MockDBSync>();

    MockFileSystemWrapper* m_rawFsMock = fsMock.get();

    EXPECT_CALL(*m_rawFsMock, exists(::testing::_))
    .Times(::testing::AnyNumber())
    .WillRepeatedly([](const std::filesystem::path&)
    {
        return true;
    });

    const std::string yml = R"(
      variables:
        $var1: /etc
        $var11: /usr
      policy:
        id: policy1
      checks:
        - id: check1
          name: "title"
          condition: "all"
          rules:
            - 'f: $var1/passwd exists'
            - 'f: $var11/shared exists'
        - id: check2
          name: "title2"
          condition: "any"
          rules:
            - 'f: $var1/passwd2 exists'
            - 'f: $var11/shared2 exists'
      )";

    // create a yaml to json function for the parser
    auto yamlToJsonFunc = [yml](const std::string&) -> nlohmann::json
    {
        // For test purposes, manually convert the YAML structure to JSON
        // This is a simplified conversion for the specific test content
        nlohmann::json result;

        if (yml.find("novariables:") != std::string::npos)
        {
            // Handle malformed YAML case
            result["novariables"] = {{"$var1", "/etc"}, {"$var11", "/usr"}};
            result["nopolicy"] = {{"id", "policy1"}};
            result["nochecks"] = nlohmann::json::array(
            {
                {   {"id", "check1"}, {"title", "title"}, {"condition", "all"},
                    {"rules", {"f: $var1/passwd exists", "f: $var11/shared exists"}}
                }
            });
        }
        else if (yml.find("variables:") != std::string::npos)
        {
            // Handle well-formed YAML case
            result["variables"] = {{"$var1", "/etc"}, {"$var11", "/usr"}};
            result["policy"] = {{"id", "policy1"}};
            result["checks"] = nlohmann::json::array(
            {
                {   {"id", "check1"}, {"title", "title"}, {"condition", "all"},
                    {"rules", {"f: $var1/passwd exists", "f: $var11/shared exists"}}
                }
            });

            if (yml.find("check2") != std::string::npos)
            {
                result["checks"].push_back({{"id", "check2"}, {"title", "title2"}, {"condition", "any"},
                    {"rules", {"f: $var1/passwd2 exists", "f: $var11/shared2 exists"}}});
            }
        }

        return result;
    };
    const std::filesystem::path path("dummy.yaml");
    PolicyParser parser(path, 30, false, yamlToJsonFunc);

    // parse this policy and get a real policy object
    nlohmann::json jasonData;
    const auto policyOpt = parser.ParsePolicy(jasonData);
    ASSERT_TRUE(policyOpt);

    const SCAPolicyLoader loader({}, fsMock, nullptr);

    loader.SyncPoliciesAndReportDelta(jasonData, [](auto, auto)
    {
        return;
    });
    SUCCEED();
}


TEST_F(ScaPolicyLoaderTest, SyncPoliciesAndReportDelta)
{
    auto fsMock = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();
    auto dbSync = std::make_shared<MockDBSync>();

    MockFileSystemWrapper* rawFsMock = fsMock.get();
    MockDBSync* rawDbSyncMock = dbSync.get();

    EXPECT_CALL(*rawFsMock, exists(::testing::_))
    .Times(::testing::AnyNumber())
    .WillRepeatedly([](const std::filesystem::path&)
    {
        return true;
    });

    EXPECT_CALL(*rawDbSyncMock, handle())
    .Times(::testing::AnyNumber())
    .WillRepeatedly([]()-> void*
    {
        return nullptr;
    });


    const std::string yml = R"(
      variables:
        $var1: /etc
        $var11: /usr
      policy:
        id: policy1
      checks:
        - id: check1
          name: "title"
          condition: "all"
          rules:
            - 'f: $var1/passwd exists'
            - 'f: $var11/shared exists'
      )";

    // create a yaml to json function for the parser
    auto yamlToJsonFunc = [yml](const std::string&) -> nlohmann::json
    {
        // For test purposes, manually convert the YAML structure to JSON
        // This is a simplified conversion for the specific test content
        nlohmann::json result;

        if (yml.find("novariables:") != std::string::npos)
        {
            // Handle malformed YAML case
            result["novariables"] = {{"$var1", "/etc"}, {"$var11", "/usr"}};
            result["nopolicy"] = {{"id", "policy1"}};
            result["nochecks"] = nlohmann::json::array(
            {
                {   {"id", "check1"}, {"title", "title"}, {"condition", "all"},
                    {"rules", {"f: $var1/passwd exists", "f: $var11/shared exists"}}
                }
            });
        }
        else if (yml.find("variables:") != std::string::npos)
        {
            // Handle well-formed YAML case
            result["variables"] = {{"$var1", "/etc"}, {"$var11", "/usr"}};
            result["policy"] = {{"id", "policy1"}};
            result["checks"] = nlohmann::json::array(
            {
                {   {"id", "check1"}, {"title", "title"}, {"condition", "all"},
                    {"rules", {"f: $var1/passwd exists", "f: $var11/shared exists"}}
                }
            });

            if (yml.find("check2") != std::string::npos)
            {
                result["checks"].push_back({{"id", "check2"}, {"title", "title2"}, {"condition", "any"},
                    {"rules", {"f: $var1/passwd2 exists", "f: $var11/shared2 exists"}}});
            }
        }

        return result;
    };
    const std::filesystem::path path("dummy.yaml");
    PolicyParser parser(path, 30, false, yamlToJsonFunc);

    // parse this policy and get a real policy object
    nlohmann::json jasonData;
    const auto policyOpt = parser.ParsePolicy(jasonData);
    ASSERT_TRUE(policyOpt);

    const SCAPolicyLoader loader({}, fsMock, dbSync);

    loader.SyncPoliciesAndReportDelta(jasonData, [](auto, auto)
    {
        return;
    });
    SUCCEED();
}

TEST_F(ScaPolicyLoaderTest, NormalizeData_EmptyInput)
{
    ScaPolicyLoaderMock policyLoader;
    nlohmann::json input = nlohmann::json::array();
    auto result = policyLoader.NormalizeData(input);

    EXPECT_TRUE(result.is_array());
    EXPECT_TRUE(result.empty());
}

TEST_F(ScaPolicyLoaderTest, NormalizeData_NoTransformationsNeeded)
{
    ScaPolicyLoaderMock policyLoader;

    nlohmann::json input =
    {
        {
            {"id", "test1"},
            {"name", "Test Name"},
            {"refs", "reference1,reference2"},
            {"description", "Test description"}
        },
        {
            {"id", "test2"},
            {"name", "Test Name 2"},
            {"refs", "reference3"},
            {"other_field", "value"}
        }
    };

    auto result = policyLoader.NormalizeData(input);

    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 2);

    // Should remain unchanged
    EXPECT_EQ(result[0]["id"], "test1");
    EXPECT_EQ(result[0]["name"], "Test Name");
    EXPECT_EQ(result[0]["refs"], "reference1,reference2");
    EXPECT_EQ(result[1]["id"], "test2");
    EXPECT_EQ(result[1]["name"], "Test Name 2");
}

TEST_F(ScaPolicyLoaderTest, NormalizeDataWithChecksum_PolicyTable_NoChecksum)
{
    ScaPolicyLoaderMock policyLoader;

    nlohmann::json input =
    {
        {
            {"id", "policy1"},
            {"title", "Test Policy"},
            {"references", "ref1,ref2"},
            {"description", "Test description"}
        }
    };

    auto result = policyLoader.NormalizeDataWithChecksum(input, SCA_POLICY_TABLE_NAME);

    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 1);

    // Should have transformations but no checksum
    EXPECT_FALSE(result[0].contains("title"));
    EXPECT_FALSE(result[0].contains("references"));
    EXPECT_TRUE(result[0].contains("name"));
    EXPECT_TRUE(result[0].contains("refs"));
    EXPECT_FALSE(result[0].contains("checksum"));
    EXPECT_EQ(result[0]["name"], "Test Policy");
    EXPECT_EQ(result[0]["refs"], "\"ref1,ref2\"");
}

// Regression guard for the serialisation contract between the writer and the readers.
// NormalizeData dumps "refs" and "rules" into the TEXT columns; whatever reads those columns back
// must return the original list. Testing either side alone is what let the two drift apart, so this
// runs a real policy and a real check through the writer and then through the reader.
TEST_F(ScaPolicyLoaderTest, NormalizeDataRoundTripsRefsAndRules)
{
    const nlohmann::json policyReferences = nlohmann::json::array({"https://www.cisecurity.org/cis-benchmarks/"});
    const nlohmann::json checkReferences = nlohmann::json::array(
    {
        "https://www.freedesktop.org/wiki/Software/systemd/APIFileSystems/",
        "https://www.freedesktop.org/software/systemd/man/systemd-fstab-generator.html"
    });
    const nlohmann::json checkRules = nlohmann::json::array(
    {
        "c:modprobe -n -v squashfs -> r:install /bin/false|Module squashfs not found",
        "not c:lsmod -> r:squashfs",
        "d:/etc/modprobe.d -> r:.*\\.conf -> r:blacklist\\t*\\s*squashfs"
    });

    ScaPolicyLoaderMock policyLoader;

    nlohmann::json policies = {{{"id", "cis_amazon_linux_2023"}, {"references", policyReferences}}};
    nlohmann::json checks = {{{"id", "31002"}, {"references", checkReferences}, {"rules", checkRules}}};

    auto storedPolicy = policyLoader.NormalizeData(policies)[0];
    auto storedCheck = policyLoader.NormalizeData(checks)[0];

    // The columns hold serialised arrays, not comma-separated text.
    ASSERT_TRUE(storedPolicy["refs"].is_string());
    ASSERT_TRUE(storedCheck["refs"].is_string());
    ASSERT_TRUE(storedCheck["rules"].is_string());

    sca::recovery::normalizePolicyForStateful(storedPolicy);
    sca::recovery::normalizeCheckForStateful(storedCheck);

    EXPECT_EQ(storedPolicy["references"], policyReferences);
    EXPECT_EQ(storedCheck["references"], checkReferences);
    EXPECT_EQ(storedCheck["rules"], checkRules);

    // No element carries a bracket or a quote from the array it was serialised into.
    const std::vector<nlohmann::json> decodedFields
    {
        storedPolicy["references"], storedCheck["references"], storedCheck["rules"]
    };

    for (const auto& field : decodedFields)
    {
        for (const auto& element : field)
        {
            const auto value = element.get<std::string>();
            // front() and back() below are undefined on an empty string, and the decoder preserves
            // an empty element of a stored array rather than dropping it.
            ASSERT_FALSE(value.empty());
            EXPECT_EQ(value.find('"'), std::string::npos) << value;
            EXPECT_NE(value.front(), '[');
            EXPECT_NE(value.back(), ']');
        }
    }
}

TEST_F(ScaPolicyLoaderTest, NormalizeDataWithChecksum_CheckTable_AddsChecksum)
{
    ScaPolicyLoaderMock policyLoader;

    nlohmann::json input =
    {
        {
            {"id", "check1"},
            {"title", "Test Check"},
            {"references", "ref1"},
            {"policy_id", "policy1"},
            {"description", "Test check description"}
        }
    };

    auto result = policyLoader.NormalizeDataWithChecksum(input, SCA_CHECK_TABLE_NAME);

    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 1);

    // Should have transformations AND checksum
    EXPECT_FALSE(result[0].contains("title"));
    EXPECT_FALSE(result[0].contains("references"));
    EXPECT_TRUE(result[0].contains("name"));
    EXPECT_TRUE(result[0].contains("refs"));
    EXPECT_TRUE(result[0].contains("checksum"));
    EXPECT_EQ(result[0]["name"], "Test Check");
    EXPECT_EQ(result[0]["refs"], "\"ref1\"");

    EXPECT_TRUE(result[0]["checksum"].is_string());
    EXPECT_FALSE(result[0]["checksum"].get<std::string>().empty());
}

TEST_F(ScaPolicyLoaderTest, NormalizeDataWithChecksum_EmptyCheckTable)
{
    ScaPolicyLoaderMock policyLoader;
    nlohmann::json input = nlohmann::json::array();
    auto result = policyLoader.NormalizeDataWithChecksum(input, SCA_CHECK_TABLE_NAME);

    EXPECT_TRUE(result.is_array());
    EXPECT_TRUE(result.empty());
}

TEST_F(ScaPolicyLoaderTest, NormalizeDataWithChecksum_EmptyPolicyTable)
{
    ScaPolicyLoaderMock policyLoader;
    nlohmann::json input = nlohmann::json::array();

    auto result = policyLoader.NormalizeDataWithChecksum(input, SCA_POLICY_TABLE_NAME);

    EXPECT_TRUE(result.is_array());
    EXPECT_TRUE(result.empty());
}

TEST_F(ScaPolicyLoaderTest, UpdateCheckResult_NullDBSync)
{
    ScaPolicyLoaderMock nullLoader;

    nlohmann::json check =
    {
        {"id", "check1"},
        {"result", "passed"}
    };

    // Should not crash and should log error
    EXPECT_NO_THROW(
    {
        nullLoader.UpdateCheckResult(check);
    });
}


TEST_F(ScaPolicyLoaderTest, UpdateCheckResult_ValidCheck)
{
    ScaPolicyLoaderMock nullLoader(mockDBSync);
    nlohmann::json check =
    {
        {"id", "check1"},
        {"policy_id", "policy1"},
        {"name", "Test Check"},
        {"result", "passed"},
        {"description", "Test description"}
    };

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([](const nlohmann::json&,
                 const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        callback(INSERTED, nlohmann::json::object());
    });

    EXPECT_NO_THROW(
    {
        nullLoader.UpdateCheckResult(check);
    });
}

// These tests use a real database: the rows are deleted by DBSync when the transaction closes, which a mock hides.
class ScaPolicyLoaderDatabaseTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            LoggingHelper::setLogCallback([this](const modules_log_level_t level, const char* log)
            {
                if (level == LOG_WARNING)
                {
                    m_warnings.emplace_back(log);
                }
            });

            m_fileSystem = std::make_shared<testing::NiceMock<MockFileSystemWrapper>>();
            ON_CALL(*m_fileSystem, exists(testing::_)).WillByDefault([this](const std::filesystem::path & path)
            {
                return m_files.count(path.string()) != 0;
            });

            const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
            const auto path = std::filesystem::temp_directory_path() / ("sca_policy_loader_test_" + std::to_string(now));
            m_dBSync = std::make_shared<DBSync>(HostType::AGENT,
                                                DbEngineType::SQLITE3,
                                                path.string(),
                                                "CREATE TABLE IF NOT EXISTS sca_policy (id TEXT PRIMARY KEY, name TEXT,"
                                                "file TEXT, description TEXT, refs TEXT);"
                                                "CREATE TABLE IF NOT EXISTS sca_check (checksum TEXT NOT NULL,"
                                                "id TEXT PRIMARY KEY, policy_id TEXT REFERENCES sca_policy(id), name TEXT,"
                                                "description TEXT, rationale TEXT, remediation TEXT, refs TEXT,"
                                                "result TEXT DEFAULT 'Not run', reason TEXT, condition TEXT,"
                                                "compliance TEXT, mitre TEXT, rules TEXT, regex_type TEXT DEFAULT 'pcre2',"
                                                "version INTEGER NOT NULL DEFAULT 1, sync INTEGER NOT NULL DEFAULT 0);",
                                                DbManagement::PERSISTENT);
        }

        void TearDown() override
        {
            LoggingHelper::setLogCallback([](const modules_log_level_t, const char*) {});
            m_dBSync->closeAndDeleteDatabase();
        }

        static nlohmann::json MakePolicy(const std::string& id, const std::vector<std::string>& checkIds)
        {
            nlohmann::json document;
            document["policy"]["id"] = id;
            document["policy"]["name"] = "Policy " + id;
            document["checks"] = nlohmann::json::array();

            for (const auto& checkId : checkIds)
            {
                nlohmann::json check;
                check["id"] = checkId;
                check["title"] = "Check " + checkId;
                check["condition"] = "all";
                check["rules"] = nlohmann::json::array({"f:/etc/passwd"});
                document["checks"].push_back(check);
            }

            return document;
        }

        // Each call uses a new loader, as each scan does, so nothing is remembered between scans or restarts.
        void Load(const std::vector<sca::PolicyData>& policies)
        {
            m_warnings.clear();
            m_policyEvents.clear();
            m_checkEvents.clear();

            const SCAPolicyLoader loader(policies, m_fileSystem, m_dBSync);
            loader.LoadPolicies(
                30,
                true,
                [this](auto policyEvents, auto checkEvents)
            {
                for (const auto& [id, event] : policyEvents)
                {
                    m_policyEvents[id] = event.at("result").template get<int>();
                }

                for (const auto& [id, event] : checkEvents)
                {
                    m_checkEvents[id] = event.at("result").template get<int>();
                }
            },
            [this](const std::string & path)
            {
                return m_files.at(path);
            });
        }

        void SetScanData(const std::string& checkId)
        {
            nlohmann::json row = Rows("sca_check").at(checkId);
            row.erase("rowid");
            row["result"] = "Passed";
            row["reason"] = "Evaluated";
            row["sync"] = 1;
            auto query = SyncRowQuery::builder().table("sca_check").data(row).build();
            m_dBSync->syncRow(query.query(), [](ReturnTypeCallback, const nlohmann::json&) {});
        }

        std::map<std::string, nlohmann::json> Rows(const std::string& table)
        {
            std::map<std::string, nlohmann::json> rows;
            auto query = SelectQuery::builder().table(table).columnList({"rowid", "*"}).build();
            m_dBSync->selectRows(query.query(),
                                 [&rows](ReturnTypeCallback result, const nlohmann::json & row)
            {
                if (result == SELECTED)
                {
                    rows[row.at("id").get<std::string>()] = row;
                }
            });
            return rows;
        }

        std::set<std::string> Ids(const std::string& table)
        {
            std::set<std::string> ids;

            for (const auto& [id, row] : Rows(table))
            {
                ids.insert(id);
            }

            return ids;
        }

        bool WarnedAboutKeptPolicies(const std::string& ids) const
        {
            return std::any_of(m_warnings.begin(), m_warnings.end(), [&ids](const std::string & warning)
            {
                return warning.find("missing from this scan are kept: " + ids + ".") != std::string::npos;
            });
        }

        using StringSet = std::set<std::string>;
        using Events = std::map<std::string, int>;

        const sca::PolicyData m_policyA {"a.yml", true, false};
        const sca::PolicyData m_policyB {"b.yml", true, false};
        const nlohmann::json m_brokenFile = nlohmann::json::object();

        std::map<std::string, nlohmann::json> m_files {{"a.yml", MakePolicy("A", {"a1", "a2"})},
            {"b.yml", MakePolicy("B", {"b1", "b2"})}};
        std::shared_ptr<testing::NiceMock<MockFileSystemWrapper>> m_fileSystem;
        std::shared_ptr<IDBSync> m_dBSync;
        std::vector<std::string> m_warnings;
        Events m_policyEvents;
        Events m_checkEvents;
};

TEST_F(ScaPolicyLoaderDatabaseTest, PolicyThatFailsToParseKeepsItsResults)
{
    Load({m_policyA, m_policyB});
    SetScanData("b1");
    const auto policies = Rows("sca_policy");
    const auto checks = Rows("sca_check");
    ASSERT_EQ(checks.at("b1").at("result"), "Passed");

    const auto validFile = m_files["b.yml"];
    m_files["b.yml"] = m_brokenFile;
    Load({m_policyA, m_policyB});

    EXPECT_EQ(Rows("sca_policy"), policies);
    EXPECT_EQ(Rows("sca_check"), checks);
    EXPECT_TRUE(m_policyEvents.empty());
    EXPECT_TRUE(m_checkEvents.empty());
    EXPECT_TRUE(WarnedAboutKeptPolicies("'B'"));

    // Once the file loads again nothing is created again
    m_files["b.yml"] = validFile;
    Load({m_policyA, m_policyB});

    EXPECT_EQ(Rows("sca_policy"), policies);
    EXPECT_EQ(Rows("sca_check"), checks);
    EXPECT_TRUE(m_policyEvents.empty());
    EXPECT_TRUE(m_checkEvents.empty());
    EXPECT_TRUE(m_warnings.empty());
}

TEST_F(ScaPolicyLoaderDatabaseTest, PolicyWhoseFileIsMissingKeepsItsResults)
{
    Load({m_policyA, m_policyB});
    SetScanData("b1");
    const auto policies = Rows("sca_policy");
    const auto checks = Rows("sca_check");

    m_files.erase("b.yml");
    Load({m_policyA, m_policyB});

    EXPECT_EQ(Rows("sca_policy"), policies);
    EXPECT_EQ(Rows("sca_check"), checks);
    EXPECT_TRUE(m_policyEvents.empty());
    EXPECT_TRUE(m_checkEvents.empty());
}

TEST_F(ScaPolicyLoaderDatabaseTest, PolicyWithoutIdDoesNotDeleteTheOtherPolicies)
{
    Load({m_policyA, m_policyB});
    const auto checks = Rows("sca_check");

    m_files["a.yml"]["policy"].erase("id");
    Load({m_policyA, m_policyB});

    EXPECT_EQ(Ids("sca_policy"), (StringSet {"A", "B"}));
    EXPECT_EQ(Rows("sca_check"), checks);
    EXPECT_TRUE(m_checkEvents.empty());
}

TEST_F(ScaPolicyLoaderDatabaseTest, PoliciesWithAnInvalidIdKeepTheirResults)
{
    const sca::PolicyData policyC {"c.yml", true, false};
    m_files["c.yml"] = MakePolicy("C", {"c1"});
    Load({m_policyA, m_policyB, policyC});
    const auto policies = Rows("sca_policy");
    const auto checks = Rows("sca_check");

    const std::vector<std::pair<nlohmann::json, nlohmann::json>> invalidIds {{nullptr, nullptr}, {"", ""}, {1001, 1002}};

    for (const auto& [idOfB, idOfC] : invalidIds)
    {
        SCOPED_TRACE(idOfB.dump());
        m_files["b.yml"]["policy"]["id"] = idOfB;
        m_files["c.yml"]["policy"]["id"] = idOfC;
        Load({m_policyA, m_policyB, policyC});

        EXPECT_EQ(Rows("sca_policy"), policies);
        EXPECT_EQ(Rows("sca_check"), checks);
        EXPECT_TRUE(m_policyEvents.empty());
        EXPECT_TRUE(m_checkEvents.empty());
        EXPECT_TRUE(WarnedAboutKeptPolicies("'B', 'C'"));
    }
}

TEST_F(ScaPolicyLoaderDatabaseTest, PolicyRemovedFromTheConfigurationIsDeleted)
{
    Load({m_policyA, m_policyB});
    Load({m_policyA});

    EXPECT_EQ(Ids("sca_policy"), (StringSet {"A"}));
    EXPECT_EQ(Ids("sca_check"), (StringSet {"a1", "a2"}));
    EXPECT_EQ(m_policyEvents, (Events {{"B", DELETED}}));
    EXPECT_EQ(m_checkEvents, (Events {{"b1", DELETED}, {"b2", DELETED}}));
    EXPECT_TRUE(m_warnings.empty());
}

TEST_F(ScaPolicyLoaderDatabaseTest, DisabledPolicyIsDeletedEvenIfItsFileIsMissing)
{
    Load({m_policyA, m_policyB});
    m_files.erase("b.yml");
    Load({m_policyA, {"b.yml", false, false}});

    EXPECT_EQ(Ids("sca_policy"), (StringSet {"A"}));
    EXPECT_EQ(m_checkEvents, (Events {{"b1", DELETED}, {"b2", DELETED}}));
}

TEST_F(ScaPolicyLoaderDatabaseTest, RemovedPolicyIsDeletedOnceEveryPolicyLoads)
{
    const sca::PolicyData policyC {"c.yml", true, false};
    m_files["c.yml"] = MakePolicy("C", {"c1"});
    Load({m_policyA, m_policyB, policyC});

    const auto validFile = m_files["b.yml"];
    m_files["b.yml"] = m_brokenFile;
    Load({m_policyA, m_policyB});

    EXPECT_EQ(Ids("sca_policy"), (StringSet {"A", "B", "C"}));
    EXPECT_TRUE(m_checkEvents.empty());

    m_files["b.yml"] = validFile;
    Load({m_policyA, m_policyB});

    EXPECT_EQ(Ids("sca_policy"), (StringSet {"A", "B"}));
    EXPECT_EQ(m_policyEvents, (Events {{"C", DELETED}}));
    EXPECT_EQ(m_checkEvents, (Events {{"c1", DELETED}}));
}

TEST_F(ScaPolicyLoaderDatabaseTest, ChangesOfTheLoadedPolicyApplyWhileAnotherFails)
{
    Load({m_policyA, m_policyB});
    m_files["a.yml"] = MakePolicy("A", {"a2", "a3"});
    m_files["b.yml"] = m_brokenFile;
    Load({m_policyA, m_policyB});

    EXPECT_EQ(Ids("sca_check"), (StringSet {"a2", "a3", "b1", "b2"}));
    EXPECT_EQ(m_checkEvents, (Events {{"a1", DELETED}, {"a3", INSERTED}}));
}

TEST_F(ScaPolicyLoaderDatabaseTest, CheckTakenByALoadedPolicyIsNotRestoredToTheFailedOne)
{
    Load({m_policyA, m_policyB});
    m_files["a.yml"] = MakePolicy("A", {"a1", "a2", "b1"});
    m_files["b.yml"] = m_brokenFile;
    Load({m_policyA, m_policyB});

    const auto checks = Rows("sca_check");
    ASSERT_EQ(checks.size(), 4u);
    EXPECT_EQ(checks.at("b1").at("policy_id"), "A");
    EXPECT_EQ(checks.at("b2").at("policy_id"), "B");
    EXPECT_EQ(m_checkEvents, (Events {{"b1", MODIFIED}}));
}

TEST_F(ScaPolicyLoaderDatabaseTest, DuplicatePolicyFileIsNotALoadFailure)
{
    const sca::PolicyData copyOfA {"copy.yml", true, false};
    m_files["copy.yml"] = m_files["a.yml"];
    Load({m_policyA, m_policyB});
    Load({m_policyA, copyOfA});

    EXPECT_EQ(Ids("sca_policy"), (StringSet {"A"}));
    EXPECT_EQ(m_policyEvents, (Events {{"B", DELETED}}));
}

// Under Wine, an exception thrown through the mock ends the test binary.
#ifndef WIN32
TEST_F(ScaPolicyLoaderTest, NothingIsSynchronizedWhenTheStoredPoliciesCannotBeRead)
{
    ON_CALL(*mockFileSystem, exists(testing::_)).WillByDefault([](const std::filesystem::path & path)
    {
        return path != "missing.yml";
    });
    EXPECT_CALL(*mockDBSync, selectRows(testing::_, testing::_))
    .WillOnce(testing::Throw(std::runtime_error("database is locked")));
    EXPECT_CALL(*mockDBSync, handle()).Times(0);

    bool eventsCreated = false;
    const SCAPolicyLoader loader({{"good.yml", true, false}, {"missing.yml", true, false}}, mockFileSystem, mockDBSync);
    const auto policies = loader.LoadPolicies(30, true, [&eventsCreated](auto, auto)
    {
        eventsCreated = true;
    }, [](const std::string&)
    {
        return nlohmann::json::parse(
                   R"({"policy": {"id": "good"}, "checks": [{"id": "1", "condition": "all", "rules": ["f:/etc/passwd"]}]})");
    });

    EXPECT_EQ(policies.size(), 1u);
    EXPECT_FALSE(eventsCreated);
}
#endif
