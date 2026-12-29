#include <gtest/gtest.h>

#include <sca_policy_parser.hpp>

#include "logging_helper.hpp"

#include <json.hpp>

#include <algorithm>
#include <filesystem>
#include <map>
#include <string>
#include <utility>
#include <vector>

using namespace testing;

class PolicyParserTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            // Set up the logging callback to avoid "Log callback not set" errors
            LoggingHelper::setLogCallback([](const modules_log_level_t /* level */, const char* /* log */)
            {
                // Mock logging callback that does nothing
            });

        }
};

// NOLINTBEGIN(bugprone-exception-escape)

TEST_F(PolicyParserTest, InvalidYamlFileDoesNotThrow)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json{}; // Empty JSON to simulate conversion failure
    };

    EXPECT_NO_THROW({ const PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson); });
}

TEST_F(PolicyParserTest, EmptyJsonDoesNotThrow)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse("{}"); // Valid empty JSON
    };

    EXPECT_NO_THROW({ const PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson); });
}

TEST_F(PolicyParserTest, ValidJsonWithoutPolicyElementsDoesNotThrow)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({"other": "data"})"); // Valid JSON without policy elements
    };

    EXPECT_NO_THROW({ const PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson); });
}

TEST_F(PolicyParserTest, ConstructorExtractsVariables)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "variables": {
                "$var1": "/etc",
                "$var11": "/usr"
            },
            "policy": {
                "id": "policy1"
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "title",
                    "condition": "all",
                    "rules": ["f: $var1/passwd exists", "f: $var11/shared exists"]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);

    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["id"], "check1");
    EXPECT_EQ(j["checks"][0]["title"], "title");
    EXPECT_EQ(j["checks"][0]["condition"], "all");
    EXPECT_EQ(j["checks"][0]["rules"][0], "f: /etc/passwd exists");
    EXPECT_EQ(j["checks"][0]["rules"][1], "f: /usr/shared exists");
    ASSERT_EQ(j["policies"].size(), 1);
    EXPECT_EQ(j["policies"][0]["id"], "policy1");
}

TEST_F(PolicyParserTest, MissingPolicyReturnsNullopt)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "checks": [
                {
                    "id": "check1",
                    "title": "Title",
                    "condition": "all",
                    "rules": ["f: /test exists"]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);
    EXPECT_FALSE(policyOpt);
}

TEST_F(PolicyParserTest, PolicyWithoutIdIsNotLoaded)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {"name": "No id"},
            "checks": [{"id": "check1", "condition": "all", "rules": ["f:/etc/passwd"]}]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, true, mockYamlToJson);
    nlohmann::json policiesAndChecks;
    policiesAndChecks["policies"] = nlohmann::json::array();
    policiesAndChecks["checks"] = nlohmann::json::array();

    EXPECT_EQ(parser.ParsePolicy(policiesAndChecks), nullptr);
    EXPECT_FALSE(parser.SkippedAsDuplicate());
    EXPECT_TRUE(policiesAndChecks["policies"].empty());
    EXPECT_TRUE(policiesAndChecks["checks"].empty());
}

TEST_F(PolicyParserTest, PolicyWithAnInvalidIdIsNotLoaded)
{
    const std::vector<nlohmann::json> invalidIds {nullptr, "", 1001, 1.5, true, nlohmann::json::array({"id"})};

    for (const auto& id : invalidIds)
    {
        SCOPED_TRACE(id.dump());

        auto mockYamlToJson = [&id](const std::string&) -> nlohmann::json
        {
            auto document = nlohmann::json::parse(R"({
                "policy": {"name": "Invalid id"},
                "checks": [{"id": "check1", "condition": "all", "rules": ["f:/etc/passwd"]}]
            })");
            document["policy"]["id"] = id;
            return document;
        };

        PolicyParser parser("dummy.yaml", 30, true, mockYamlToJson);
        nlohmann::json policiesAndChecks;
        policiesAndChecks["policies"] = nlohmann::json::array();
        policiesAndChecks["checks"] = nlohmann::json::array();

        EXPECT_EQ(parser.ParsePolicy(policiesAndChecks), nullptr);
        EXPECT_FALSE(parser.SkippedAsDuplicate());
        EXPECT_TRUE(policiesAndChecks["policies"].empty());
        EXPECT_TRUE(policiesAndChecks["checks"].empty());
    }
}

TEST_F(PolicyParserTest, MissingChecksReturnsNullopt)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "policy_id"
            },
            "requirements": {
                "title": "title",
                "condition": "all",
                "rules": ["f: /etc/passwd exists"]
            }
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);
    EXPECT_FALSE(policyOpt);
}

TEST_F(PolicyParserTest, ValidPolicyWithRequirementsAndChecks)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "policy_id",
                "name": "Test Policy"
            },
            "requirements": {
                "title": "System Requirements",
                "condition": "all",
                "rules": ["f: /etc/passwd exists"]
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "File Check",
                    "condition": "any",
                    "rules": ["f: /tmp/test exists"]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    EXPECT_EQ(j["policies"].size(), 1);
    EXPECT_EQ(j["policies"][0]["id"], "policy_id");
    EXPECT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["id"], "check1");
}

TEST_F(PolicyParserTest, InvalidConditionInRequirementsHandledGracefully)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "policy_id"
            },
            "requirements": {
                "title": "title",
                "condition": "invalid_condition",
                "rules": ["f: /etc/passwd exists"]
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "Title",
                    "condition": "all",
                    "rules": ["f: /test exists"]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);
    EXPECT_FALSE(policyOpt); // Should fail due to invalid condition
}

TEST_F(PolicyParserTest, InvalidConditionInChecksHandledGracefully)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "policy_id"
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "Title",
                    "condition": "invalid_condition",
                    "rules": ["f: /test exists"]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    // Should succeed but skip the invalid check
    ASSERT_TRUE(policyOpt);
    EXPECT_EQ(j["policies"].size(), 1);
    // The check with invalid condition should be skipped, so checks array should be empty
    EXPECT_EQ(j["checks"].size(), 0);
}

namespace
{
    // Collects the ERROR lines the parser logs, to check what an operator would see.
    std::vector<std::string>& ErrorLogs()
    {
        static std::vector<std::string> logs;
        return logs;
    }

    void CaptureErrorLogs()
    {
        ErrorLogs().clear();
        LoggingHelper::setLogCallback([](const modules_log_level_t level, const char* log)
        {
            if (level == LOG_ERROR)
            {
                ErrorLogs().emplace_back(log);
            }
        });
    }

    nlohmann::json PolicyWithChecks(const std::string& checksJson)
    {
        return nlohmann::json::parse(R"({"policy": {"id": "policy_id"}, "checks": )" + checksJson + "}");
    }
} // namespace

TEST_F(PolicyParserTest, CheckWithoutConditionIsSkippedAndNamed)
{
    CaptureErrorLogs();

    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return PolicyWithChecks(R"([
            {"id": 3000, "title": "Valid", "condition": "all", "rules": ["f: /test exists"]},
            {"id": 3001, "title": "No condition", "rules": ["f: /test exists"]},
            {"id": 3002, "title": "Valid too", "condition": "any", "rules": ["f: /test exists"]}
        ])");
    };

    PolicyParser parser("/var/ossec/etc/custom_policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    // The policy is kept with the valid checks only
    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 2);
    EXPECT_EQ(j["checks"][0]["id"], "3000");
    EXPECT_EQ(j["checks"][1]["id"], "3002");

    ASSERT_EQ(ErrorLogs().size(), 1);
    EXPECT_EQ(ErrorLogs()[0],
              "Failed to parse check '3001' of policy file '/var/ossec/etc/custom_policy.yml'. Skipping it. "
              "Error: Missing or invalid condition");
}

TEST_F(PolicyParserTest, CheckWithNonStringConditionIsSkipped)
{
    CaptureErrorLogs();

    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return PolicyWithChecks(R"([
            {"id": "check1", "title": "List condition", "condition": ["all"], "rules": ["f: /test exists"]}
        ])");
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    EXPECT_EQ(j["checks"].size(), 0);
    ASSERT_EQ(ErrorLogs().size(), 1);
    EXPECT_NE(ErrorLogs()[0].find("check 'check1' of policy file 'policy.yml'"), std::string::npos);
}

TEST_F(PolicyParserTest, CheckWithoutIdIsSkipped)
{
    CaptureErrorLogs();

    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return PolicyWithChecks(R"([
            {"title": "No id", "condition": "all", "rules": ["f: /test exists"]},
            {"id": {"nested": 1}, "title": "Object id", "condition": "all", "rules": ["f: /test exists"]},
            {"id": "check3", "title": "Valid", "condition": "all", "rules": ["f: /test exists"]}
        ])");
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["id"], "check3");

    ASSERT_EQ(ErrorLogs().size(), 2);

    for (const auto& log : ErrorLogs())
    {
        EXPECT_EQ(log,
                  "Failed to parse check without a valid id of policy file 'policy.yml'. Skipping it. "
                  "Error: Missing or invalid id");
    }
}

TEST_F(PolicyParserTest, RequirementsRulesWithoutConditionRejectPolicy)
{
    CaptureErrorLogs();

    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {"id": "policy_id"},
            "requirements": {"title": "title", "rules": ["f: /etc/passwd exists"]},
            "checks": [{"id": "check1", "title": "Title", "condition": "all", "rules": ["f: /test exists"]}]
        })");
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    EXPECT_FALSE(policyOpt);
    // A rejected policy is not scanned, so nothing of it is stored either.
    EXPECT_TRUE(j["policies"].empty());
    EXPECT_TRUE(j["checks"].empty());
    ASSERT_EQ(ErrorLogs().size(), 1);
    EXPECT_EQ(ErrorLogs()[0],
              "Failed to parse the requirements of policy file 'policy.yml'. Error: Missing or invalid condition");
}

TEST_F(PolicyParserTest, InvalidRequirementsConditionRejectsPolicyAndStoresNothing)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {"id": "policy_id"},
            "requirements": {"title": "title", "condition": "foo", "rules": ["f: /etc/passwd exists"]},
            "checks": [{"id": "check1", "title": "Title", "condition": "all", "rules": ["f: /test exists"]}]
        })");
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    EXPECT_FALSE(policyOpt);
    EXPECT_TRUE(j["policies"].empty());
    EXPECT_TRUE(j["checks"].empty());
}

TEST_F(PolicyParserTest, NumericCheckIdMustBeAnInteger)
{
    CaptureErrorLogs();

    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return PolicyWithChecks(R"([
            {"id": 3001, "title": "Integer", "condition": "all", "rules": ["f: /test exists"]},
            {"id": 3001.5, "title": "Fractional", "condition": "all", "rules": ["f: /test exists"]},
            {"id": 4294967296, "title": "Beyond 32 bits", "condition": "all", "rules": ["f: /test exists"]},
            {"id": -7, "title": "Negative", "condition": "all", "rules": ["f: /test exists"]}
        ])");
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 3);
    EXPECT_EQ(j["checks"][0]["id"], "3001");
    EXPECT_EQ(j["checks"][1]["id"], "4294967296");
    EXPECT_EQ(j["checks"][2]["id"], "-7");

    ASSERT_EQ(ErrorLogs().size(), 1);
    EXPECT_EQ(ErrorLogs()[0],
              "Failed to parse check without a valid id of policy file 'policy.yml'. Skipping it. "
              "Error: Missing or invalid id");
}

TEST_F(PolicyParserTest, RequirementsWithoutRulesNeedNoCondition)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {"id": "policy_id"},
            "requirements": {"title": "title"},
            "checks": [{"id": "check1", "title": "Title", "condition": "all", "rules": ["f: /test exists"]}]
        })");
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    EXPECT_EQ(j["checks"].size(), 1);
    ASSERT_EQ(j["policies"].size(), 1);
    EXPECT_EQ(j["policies"][0]["id"], "policy_id");
}

TEST_F(PolicyParserTest, InvalidRuleIsHandledGracefully)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "policy_id"
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "Title",
                    "condition": "any",
                    "rules": ["invalid_rule", "f: /valid/file exists"]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 1);
    // The rule that cannot be evaluated is stored with the others, not left out
    EXPECT_EQ(j["checks"][0]["rules"], nlohmann::json::parse(R"(["invalid_rule", "f: /valid/file exists"])"));
}

TEST_F(PolicyParserTest, RuleThatCannotBeEvaluatedIsLoggedWithItsCheckAndPolicyFile)
{
    std::vector<std::pair<modules_log_level_t, std::string>> logs;
    LoggingHelper::setLogCallback([&logs](const modules_log_level_t level, const char* log)
    {
        logs.emplace_back(level, log);
    });

    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {"id": "policy_id"},
            "requirements": {"condition": "all", "rules": ["y:/bad"]},
            "checks": [{"id": "check1", "title": "Title", "condition": "all", "rules": ["x:/bad", "f:/etc/hostname"]}]
        })");
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policy = parser.ParsePolicy(j);
    LoggingHelper::setLogCallback([](const modules_log_level_t /* level */, const char* /* log */) {});

    ASSERT_TRUE(policy);
    EXPECT_EQ(j["requirements"]["rules"], nlohmann::json::parse(R"(["y:/bad"])"));
    EXPECT_EQ(j["checks"][0]["rules"], nlohmann::json::parse(R"(["x:/bad", "f:/etc/hostname"])"));

    const auto logged = [&logs](const std::string & text)
    {
        return std::count_if(logs.begin(), logs.end(), [&text](const auto & log)
        {
            return log.first == LOG_ERROR && log.second == text;
        });
    };

    EXPECT_EQ(logged("Failed to parse rule of the requirements in policy file 'policy.yml': Rule 'y:/bad' has a "
                     "missing or unknown type. It is kept, and reported as not evaluable."), 1);
    EXPECT_EQ(logged("Failed to parse rule of check 'check1' in policy file 'policy.yml': Rule 'x:/bad' has a "
                     "missing or unknown type. It is kept, and reported as not evaluable."), 1);
}

TEST_F(PolicyParserTest, NonStringRuleIsKeptAndNotEvaluable)
{
    std::vector<std::string> errors;
    LoggingHelper::setLogCallback([&errors](const modules_log_level_t level, const char* log)
    {
        if (level == LOG_ERROR)
        {
            errors.emplace_back(log);
        }
    });

    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {"id": "policy_id"},
            "checks": [{"id": "check1", "title": "Title", "condition": "all", "rules": [{"f": "/etc/passwd"}]}]
        })");
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policy = parser.ParsePolicy(j);
    LoggingHelper::setLogCallback([](const modules_log_level_t /* level */, const char* /* log */) {});

    ASSERT_TRUE(policy);
    EXPECT_EQ(j["checks"][0]["rules"], nlohmann::json::parse(R"(["{\"f\":\"/etc/passwd\"}"])"));
    ASSERT_EQ(errors.size(), 1U);
    EXPECT_NE(errors[0].find("Rule {\"f\":\"/etc/passwd\"} is not a string"), std::string::npos);

    std::vector<CheckResult> reported;
    policy->Run([&reported](const CheckResult & result)
    {
        reported.push_back(result);
    });

    ASSERT_EQ(reported.size(), 1U);
    EXPECT_EQ(reported[0].result, "Not applicable");
    EXPECT_EQ(reported[0].reason, "Rule {\"f\":\"/etc/passwd\"} is not a string");
}

TEST_F(PolicyParserTest, CheckWithARuleThatCannotBeEvaluatedDoesNotPassOnItsOtherRules)
{
    // The other rule is found on any system: before, the check was evaluated over it alone and passed
    const auto existingDir = std::filesystem::temp_directory_path().string();

    auto mockYamlToJson = [&existingDir](const std::string&) -> nlohmann::json
    {
        nlohmann::json document;
        document["policy"]["id"] = "policy_id";
        document["checks"] = nlohmann::json::array();
        document["checks"].push_back({{"id", "check_all"}, {"title", "All"}, {"condition", "all"},
            {"rules", {"x:/cannot/be/evaluated", "d:" + existingDir}}});
        document["checks"].push_back({{"id", "check_any"}, {"title", "Any"}, {"condition", "any"},
            {"rules", {"x:/cannot/be/evaluated", "d:" + existingDir}}});
        document["checks"].push_back({{"id", "check_none"}, {"title", "None"}, {"condition", "none"},
            {"rules", {"x:/cannot/be/evaluated", "not d:" + existingDir}}});
        return document;
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policy = parser.ParsePolicy(j);

    ASSERT_TRUE(policy);

    std::map<std::string, CheckResult> reported;
    policy->Run([&reported](const CheckResult & result)
    {
        reported.emplace(result.checkId, result);
    });

    ASSERT_EQ(reported.size(), 3U);
    EXPECT_EQ(reported.at("check_all").result, "Not applicable");
    EXPECT_EQ(reported.at("check_all").reason, "Rule 'x:/cannot/be/evaluated' has a missing or unknown type");
    // A rule that settles the result on its own still does
    EXPECT_EQ(reported.at("check_any").result, "Passed");
    EXPECT_EQ(reported.at("check_none").result, "Not applicable");
}

TEST_F(PolicyParserTest, RequirementsWithARuleThatCannotBeEvaluatedSkipThePolicy)
{
    const auto existingDir = std::filesystem::temp_directory_path().string();

    auto mockYamlToJson = [&existingDir](const std::string&) -> nlohmann::json
    {
        nlohmann::json document;
        document["policy"]["id"] = "policy_id";
        document["requirements"] = {{"title", "Requirements"}, {"condition", "all"}, {"rules", {"x:/cannot/be/evaluated"}}};
        document["checks"] = nlohmann::json::array();
        document["checks"].push_back({{"id", "check1"}, {"title", "Check"}, {"condition", "all"},
            {"rules", {"d:" + existingDir}}});
        return document;
    };

    PolicyParser parser("policy.yml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policy = parser.ParsePolicy(j);

    ASSERT_TRUE(policy);

    std::vector<CheckResult> reported;
    policy->Run([&reported](const CheckResult & result)
    {
        reported.push_back(result);
    });

    // Before, the requirements were left with no rules and the policy ran as if they were met
    ASSERT_EQ(reported.size(), 1U);
    EXPECT_EQ(reported[0].result, "Not applicable");
    EXPECT_EQ(reported[0].reason, "Policy requirements not met");
}

TEST_F(PolicyParserTest, MultipleChecksWithValidConditions)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "multi_check_policy"
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "First Check",
                    "condition": "all",
                    "rules": ["f: /etc/passwd exists"]
                },
                {
                    "id": "check2",
                    "title": "Second Check",
                    "condition": "any",
                    "rules": ["f: /tmp/test exists"]
                },
                {
                    "id": "check3",
                    "title": "Third Check",
                    "condition": "none",
                    "rules": ["f: /nonexistent exists"]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    EXPECT_EQ(j["policies"].size(), 1);
    EXPECT_EQ(j["checks"].size(), 3);
    EXPECT_EQ(j["checks"][0]["condition"], "all");
    EXPECT_EQ(j["checks"][1]["condition"], "any");
    EXPECT_EQ(j["checks"][2]["condition"], "none");
}

TEST_F(PolicyParserTest, VariableReplacementInRules)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "variables": {
                "$PATH": "/usr/bin",
                "$USER": "root"
            },
            "policy": {
                "id": "var_test_policy"
            },
            "checks": [
                {
                    "id": "var_check",
                    "title": "Variable Test",
                    "condition": "all",
                    "rules": ["f: $PATH/ls exists", "f: /home/$USER exists"]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 1);
    // Variables should be replaced in the rules
    const auto& rules = j["checks"][0]["rules"];
    EXPECT_GT(rules.size(), 0);
}

TEST_F(PolicyParserTest, ComplianceValidation_ValidKeysKeptInvalidKeysRemoved)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "compliance_test_policy"
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "Compliance Check",
                    "condition": "all",
                    "rules": ["f: /etc/passwd exists"],
                    "compliance": {
                        "pci_dss": ["6.2", "11.3"],
                        "gdpr": ["32"],
                        "invalid_key": ["value"],
                        "another_bad_key": ["value2"]
                    }
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 1);

    const auto& compliance = j["checks"][0]["compliance"];
    EXPECT_TRUE(compliance.is_object());
    EXPECT_TRUE(compliance.contains("pci_dss"));
    EXPECT_TRUE(compliance.contains("gdpr"));
    EXPECT_FALSE(compliance.contains("invalid_key"));
    EXPECT_FALSE(compliance.contains("another_bad_key"));
    EXPECT_EQ(compliance["pci_dss"], nlohmann::json({"6.2", "11.3"}));
    EXPECT_EQ(compliance["gdpr"], nlohmann::json({"32"}));
}

TEST_F(PolicyParserTest, ComplianceValidation_AllValidKeys)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "all_valid_policy"
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "All Valid Keys",
                    "condition": "all",
                    "rules": ["f: /etc/passwd exists"],
                    "compliance": {
                        "cmmc": ["v1"],
                        "fedramp": ["v2"],
                        "gdpr": ["v3"],
                        "hipaa": ["v4"],
                        "iso_27001": ["v5"],
                        "nis2": ["v6"],
                        "nist_800_171": ["v7"],
                        "nist_800_53": ["v8"],
                        "pci_dss": ["v9"],
                        "tsc": ["v10"]
                    }
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 1);

    const auto& compliance = j["checks"][0]["compliance"];
    EXPECT_TRUE(compliance.is_object());
    EXPECT_EQ(compliance.size(), 10);
}

TEST_F(PolicyParserTest, ComplianceValidation_NonObjectComplianceRemoved)
{
    auto mockYamlToJson = [](const std::string&) -> nlohmann::json
    {
        return nlohmann::json::parse(R"({
            "policy": {
                "id": "array_compliance_policy"
            },
            "checks": [
                {
                    "id": "check1",
                    "title": "Array Compliance",
                    "condition": "all",
                    "rules": ["f: /etc/passwd exists"],
                    "compliance": [{"pci_dss_3.2.1": ["7.1"]}]
                }
            ]
        })");
    };

    PolicyParser parser("dummy.yaml", 30, false, mockYamlToJson);
    nlohmann::json j;
    const auto policyOpt = parser.ParsePolicy(j);

    ASSERT_TRUE(policyOpt);
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_FALSE(j["checks"][0].contains("compliance"));
}

namespace
{
    std::vector<std::string>& WarningLogs()
    {
        static std::vector<std::string> logs;
        return logs;
    }

    void CaptureWarningLogs()
    {
        WarningLogs().clear();
        LoggingHelper::setLogCallback([](const modules_log_level_t level, const char* log)
        {
            if (level == LOG_WARNING)
            {
                WarningLogs().emplace_back(log);
            }
        });
    }

    YamlToJsonFunc PolicyDocument(const std::string& json)
    {
        return [json](const std::string&) -> nlohmann::json
        {
            return nlohmann::json::parse(json);
        };
    }
} // namespace

TEST_F(PolicyParserTest, CheckIdAlreadyUsedByAnotherPolicyIsSkipped)
{
    CaptureWarningLogs();

    nlohmann::json j;

    PolicyParser first("/etc/sca/first.yml", 30, false, PolicyDocument(R"({
        "policy": {"id": "first"},
        "checks": [{"id": 990001, "title": "First", "condition": "all", "rules": ["f:/etc/passwd"]}]
    })"));
    ASSERT_TRUE(first.ParsePolicy(j));

    PolicyParser second("/etc/sca/second.yml", 30, false, PolicyDocument(R"({
        "policy": {"id": "second"},
        "checks": [
            {"id": "990001", "title": "Duplicate", "condition": "all", "rules": ["f:/etc/group"]},
            {"id": 990002, "title": "Second", "condition": "all", "rules": ["f:/etc/group"]}
        ]
    })"));
    const auto secondPolicy = second.ParsePolicy(j);

    ASSERT_TRUE(secondPolicy);
    ASSERT_EQ(j["policies"].size(), 2);
    ASSERT_EQ(j["checks"].size(), 2);
    EXPECT_EQ(j["checks"][0]["id"], "990001");
    EXPECT_EQ(j["checks"][0]["policy_id"], "first");
    EXPECT_EQ(j["checks"][0]["title"], "First");
    EXPECT_EQ(j["checks"][1]["id"], "990002");
    EXPECT_EQ(j["checks"][1]["policy_id"], "second");

    ASSERT_EQ(WarningLogs().size(), 1);
    EXPECT_EQ(WarningLogs()[0],
              "Duplicate check id '990001': already used by policy 'first'. Skipping it in policy 'second' "
              "(policy file '/etc/sca/second.yml').");
}

TEST_F(PolicyParserTest, CheckIdRepeatedInTheSamePolicyKeepsTheFirst)
{
    CaptureWarningLogs();

    PolicyParser parser("policy.yml", 30, false, PolicyDocument(R"({
        "policy": {"id": "policy_id"},
        "checks": [
            {"id": "check1", "title": "First", "condition": "all", "rules": ["f:/etc/passwd"]},
            {"id": "check1", "title": "Again", "condition": "all", "rules": ["f:/etc/group"]}
        ]
    })"));
    nlohmann::json j;

    ASSERT_TRUE(parser.ParsePolicy(j));
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["title"], "First");

    ASSERT_EQ(WarningLogs().size(), 1);
    EXPECT_EQ(WarningLogs()[0],
              "Duplicate check id 'check1': already used by policy 'policy_id'. Skipping it in policy 'policy_id' "
              "(policy file 'policy.yml').");
}

TEST_F(PolicyParserTest, CheckRejectedForAnotherReasonDoesNotReserveItsId)
{
    CaptureWarningLogs();

    PolicyParser parser("policy.yml", 30, false, PolicyDocument(R"({
        "policy": {"id": "policy_id"},
        "checks": [
            {"id": "check1", "title": "No condition", "rules": ["f:/etc/passwd"]},
            {"id": "check1", "title": "Valid", "condition": "all", "rules": ["f:/etc/group"]}
        ]
    })"));
    nlohmann::json j;

    ASSERT_TRUE(parser.ParsePolicy(j));
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["title"], "Valid");
    EXPECT_TRUE(WarningLogs().empty());
}

TEST_F(PolicyParserTest, PolicyIdAlreadyLoadedSkipsThePolicyFile)
{
    CaptureWarningLogs();

    nlohmann::json j;

    PolicyParser first("/etc/sca/first.yml", 30, false, PolicyDocument(R"({
        "policy": {"id": "same"},
        "checks": [{"id": "1", "title": "First", "condition": "all", "rules": ["f:/etc/passwd"]}]
    })"));
    ASSERT_TRUE(first.ParsePolicy(j));

    PolicyParser second("/etc/sca/second.yml", 30, false, PolicyDocument(R"({
        "policy": {"id": "same"},
        "checks": [{"id": "2", "title": "Second", "condition": "all", "rules": ["f:/etc/group"]}]
    })"));
    EXPECT_FALSE(second.ParsePolicy(j));
    EXPECT_TRUE(second.SkippedAsDuplicate());
    EXPECT_FALSE(first.SkippedAsDuplicate());

    EXPECT_EQ(j["policies"].size(), 1);
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["id"], "1");

    ASSERT_EQ(WarningLogs().size(), 1);
    EXPECT_EQ(WarningLogs()[0],
              "Duplicate policy id 'same': already used by another policy file. Skipping policy file "
              "'/etc/sca/second.yml'.");
}

TEST_F(PolicyParserTest, ListVariableKeepsItsElementsInTheRule)
{
    PolicyParser parser("policy.yml", 30, false, PolicyDocument(R"({
        "variables": {"$list": "/etc/passwd,/etc/group"},
        "policy": {"id": "policy_id"},
        "checks": [{"id": "check1", "title": "List", "condition": "all", "rules": ["f:$list -> r:^root"]}]
    })"));
    nlohmann::json j;

    ASSERT_TRUE(parser.ParsePolicy(j));
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["rules"][0], "f:/etc/passwd,/etc/group -> r:^root");
}

TEST_F(PolicyParserTest, VariableWithEmptyNameAndEmptyValueIsIgnored)
{
    CaptureWarningLogs();

    PolicyParser parser("/etc/sca/empty_var.yml", 30, false, PolicyDocument(R"({
        "variables": {"": "", "$dir": "/etc"},
        "policy": {"id": "empty_name_empty_value"},
        "checks": [{"id": "check1", "title": "Empty name", "condition": "all", "rules": ["f:$dir/passwd"]}]
    })"));
    nlohmann::json j;

    ASSERT_TRUE(parser.ParsePolicy(j));
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["title"], "Empty name");
    EXPECT_EQ(j["checks"][0]["rules"][0], "f:/etc/passwd");

    ASSERT_EQ(WarningLogs().size(), 1);
    EXPECT_EQ(WarningLogs()[0], "Ignoring a variable with an empty name (policy file '/etc/sca/empty_var.yml').");
}

TEST_F(PolicyParserTest, VariableWithEmptyNameAndNonEmptyValueIsIgnored)
{
    CaptureWarningLogs();

    PolicyParser parser("/etc/sca/empty_var.yml", 30, false, PolicyDocument(R"({
        "variables": {"": "x", "$dir": "/etc"},
        "policy": {"id": "empty_name_value"},
        "checks": [{"id": "check1", "title": "Empty name", "condition": "all", "rules": ["f:$dir/passwd"]}]
    })"));
    nlohmann::json j;

    ASSERT_TRUE(parser.ParsePolicy(j));
    ASSERT_EQ(j["checks"].size(), 1);
    EXPECT_EQ(j["checks"][0]["title"], "Empty name");
    EXPECT_EQ(j["checks"][0]["rules"][0], "f:/etc/passwd");

    ASSERT_EQ(WarningLogs().size(), 1);
    EXPECT_EQ(WarningLogs()[0], "Ignoring a variable with an empty name (policy file '/etc/sca/empty_var.yml').");
}

// NOLINTEND(bugprone-exception-escape)
