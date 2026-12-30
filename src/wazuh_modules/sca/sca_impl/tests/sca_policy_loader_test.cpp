#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <dbsync.hpp>
#include <sca_checksum.hpp>
#include <sca_policy.hpp>
#include <sca_policy_loader.hpp>
#include <sca_policy_loader_mock.hpp>
#include <sca_policy_parser.hpp>
#include <sca_recovery_utils.hpp>

#include "logging_helper.hpp"

#include <mock_dbsync.hpp>
#include <mock_filesystem_wrapper.hpp>

#include <memory>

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

TEST_F(ScaPolicyLoaderTest, NormalizeDataWithChecksum_AbsentMetadataIsSentEmpty)
{
    ScaPolicyLoaderMock policyLoader;
    const nlohmann::json check = {{"id", "check1"}, {"policy_id", "policy1"}, {"name", "Check"}, {"mitre", ""}, {"references", nullptr}};

    const auto result = policyLoader.NormalizeDataWithChecksum(nlohmann::json::array({check}), SCA_CHECK_TABLE_NAME);

    for (const auto* column : {"description", "rationale", "remediation", "refs", "compliance", "mitre"})
    {
        ASSERT_TRUE(result[0].contains(column)) << column;
        EXPECT_EQ(result[0][column], "") << column;
    }

    // Same checksum as a row without those columns, so an upgrade does not change the stored checks.
    EXPECT_EQ(result[0]["checksum"], sca::calculateChecksum({{"id", "check1"}, {"policy_id", "policy1"}, {"name", "Check"}}));
}

// Against a real database: what is stored for a column that the new row does not carry depends on DBSync.
TEST_F(ScaPolicyLoaderTest, MetadataRemovedFromACheckIsCleared)
{
    const auto dbSync = std::make_shared<DBSync>(
                            HostType::AGENT, DbEngineType::SQLITE3, ":memory:",
                            "CREATE TABLE sca_policy (id TEXT PRIMARY KEY, name TEXT, file TEXT, description TEXT, refs TEXT);"
                            "CREATE TABLE sca_check (checksum TEXT NOT NULL, id TEXT PRIMARY KEY, policy_id TEXT, name TEXT, "
                            "description TEXT, rationale TEXT, remediation TEXT, refs TEXT, result TEXT DEFAULT 'Not run', "
                            "reason TEXT, condition TEXT, compliance TEXT, mitre TEXT, rules TEXT, "
                            "regex_type TEXT DEFAULT 'pcre2', version INTEGER NOT NULL DEFAULT 1, sync INTEGER NOT NULL DEFAULT 0);");
    const SCAPolicyLoader loader({}, mockFileSystem, dbSync);

    size_t changedChecks = 0;
    const auto load = [&](const nlohmann::json & check)
    {
        loader.SyncPoliciesAndReportDelta({{"policies", {{{"id", "policy1"}}}}, {"checks", {check}}},
                                          [&changedChecks](auto, auto checks)
        {
            changedChecks = checks.size();
        });
    };
    const auto stored = [&dbSync]()
    {
        nlohmann::json row;
        dbSync->selectRows(SelectQuery::builder().table("sca_check").columnList({"compliance", "mitre", "checksum"}).build().query(),
                           [&row](ReturnTypeCallback type, const nlohmann::json & data)
        {
            if (type == SELECTED)
            {
                row = data;
            }
        });
        return row;
    };

    const nlohmann::json bare = {{"id", "check1"}, {"policy_id", "policy1"}, {"name", "Check"}, {"condition", "all"}};
    auto full = bare;
    full["compliance"] = {{"pci_dss", {"2.2"}}};
    full["mitre"] = {{"tactic", {{"id", {"TA0005"}}}}};

    load(full);
    EXPECT_EQ(changedChecks, 1u);
    const auto before = stored();
    EXPECT_EQ(before["compliance"], full["compliance"].dump());
    EXPECT_EQ(before["mitre"], full["mitre"].dump());

    load(bare);
    EXPECT_EQ(changedChecks, 1u);
    const auto after = stored();
    EXPECT_EQ(after["compliance"], "");
    EXPECT_EQ(after["mitre"], "");
    EXPECT_NE(after["checksum"], before["checksum"]);

    // Keys left without a value in the policy file are the same as absent ones.
    auto valueless = bare;
    valueless["compliance"] = nullptr;
    valueless["mitre"] = ""; // What the YAML reader gives for "mitre:"
    load(valueless);
    EXPECT_EQ(changedChecks, 0u);

    // The empty columns are not reported as a change at every scan.
    load(bare);
    EXPECT_EQ(changedChecks, 0u);
}

TEST_F(ScaPolicyLoaderTest, RuleErrorIsLoggedAsAnErrorOnlyWhenItIsNew)
{
    EXPECT_CALL(*mockFileSystem, exists(::testing::_)).WillRepeatedly(::testing::Return(true));

    int errors = 0;
    LoggingHelper::setLogCallback([&errors](const modules_log_level_t level, const char* log)
    {
        errors += level == LOG_ERROR && std::string(log).find("Failed to parse rule of check 'check1'") == 0;
    });

    std::string rule = "x:/bad";
    const auto yamlToJson = [&rule](const std::string&) -> nlohmann::json
    {
        return {{"policy", {{"id", "policy1"}}},
            {"checks", {{{"id", "check1"}, {"name", "Check"}, {"condition", "all"}, {"rules", {rule}}}}}};
    };

    RuleErrorsByFile ruleErrors;
    std::vector<sca::PolicyData> policies {{"policy.yml", true, false}};
    // A new loader at every scan, as the module does.
    const auto scan = [&]()
    {
        errors = 0;
        const SCAPolicyLoader loader(policies, mockFileSystem, nullptr);
        loader.LoadPolicies(30, false, [](auto, auto) {}, yamlToJson, &ruleErrors);
        return errors;
    };

    EXPECT_EQ(scan(), 1);
    EXPECT_EQ(scan(), 0);

    rule = "y:/other";
    EXPECT_EQ(scan(), 1);

    // The same file configured twice is skipped the second time, which must not forget its errors.
    policies.push_back(policies.front());
    EXPECT_EQ(scan(), 0);
    EXPECT_EQ(scan(), 0);

    // Fixed and broken again: it is a new error.
    rule = "f:/etc/hostname";
    EXPECT_EQ(scan(), 0);
    rule = "y:/other";
    EXPECT_EQ(scan(), 1);

    LoggingHelper::setLogCallback([](const modules_log_level_t, const char*) {});
}
