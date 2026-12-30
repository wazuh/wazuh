#include <gmock/gmock.h>
#include <gtest/gtest.h>

#include <sca_event_handler.hpp>
#include <sca_sync_manager.hpp>

#include "mocks/sca_event_handler_mock.hpp"
#include "logging_helper.hpp"
#include "schemaValidator.hpp"

using namespace sca_event_handler;

class SCAEventHandlerTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            // Set up the logging callback to avoid "Log callback not set" errors
            LoggingHelper::setLogCallback([](const modules_log_level_t /* level */, const char* /* log */)
            {
                // Mock logging callback that does nothing
            });

            mockDBSync = std::make_shared<MockDBSync>();
            handler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync);
        }

        void TearDown() override
        {
            // Reset schema validator factory after each test
            SchemaValidator::SchemaValidatorFactory::getInstance().reset();
        }

        std::shared_ptr<MockDBSync> mockDBSync;
        std::unique_ptr<sca_event_handler::SCAEventHandlerMock> handler;
};

TEST_F(SCAEventHandlerTest, ProcessEvents_ModifiedPolicyOnly)
{
    EXPECT_CALL(*handler, GetChecksForPolicy("cis_win11_enterprise_21H2"))
    .WillOnce(testing::Return(nlohmann::json::array(
    {
        {{"id", "26000"}, {"name", "Check 26000"}, {"policy_id", "cis_win11_enterprise_21H2"}},
        {{"id", "26001"}, {"name", "Check 26001"}, {"policy_id", "cis_win11_enterprise_21H2"}}})));

    const std::unordered_map<std::string, nlohmann::json> modifiedPolicies = {{"cis_win11_enterprise_21H2",
            {   {
                    "data",
                    {   {"id", "cis_win11_enterprise_21H2"},
                        {"name", "CIS Policy"},
                        {"file", "cis.yml"},
                        {"description", "desc"},
                        {"refs", "https://example.com"}
                    }
                },
                {"result", 1}
            }
        }
    };

    const std::unordered_map<std::string, nlohmann::json> modifiedChecks;

    const auto events = handler->ProcessEvents(modifiedPolicies, modifiedChecks);

    ASSERT_EQ(events.size(), 2);

    for (const auto& event : events)
    {
        EXPECT_EQ(event["collector"], "policy");
        EXPECT_EQ(event["policy"]["id"], "cis_win11_enterprise_21H2");
        EXPECT_TRUE(event.contains("check"));
    }
}

TEST_F(SCAEventHandlerTest, ProcessEvents_ModifiedCheckOnly)
{
    EXPECT_CALL(*handler, GetPolicyById("cis_policy_3"))
    .Times(2)
    .WillRepeatedly(
    testing::Return(nlohmann::json({{"id", "cis_policy_3"},
        {"name", "Custom Windows Hardening Policy"},
        {"file", "custom_windows_policy.yml"},
        {"description", "Custom internal hardening guidelines for Windows"},
        {"refs", "https://internal.docs/policies/windows"}})));

    const std::unordered_map<std::string, nlohmann::json> modifiedPolicies;

    const std::unordered_map<std::string, nlohmann::json> modifiedChecks =
    {
        {
            "3003",
            {   {"data", {{"new", {{"id", "3003"}, {"policy_id", "cis_policy_3"}, {"name", "Standalone Check"}}}}},
                {"result", MODIFIED}
            }
        },
        {
            "3004",
            {{"data", {{"id", "3004"}, {"policy_id", "cis_policy_3"}, {"name", "Another Check"}}}, {"result", DELETED}}
        }
    };

    const auto events = handler->ProcessEvents(modifiedPolicies, modifiedChecks);

    auto check3003Event = std::find_if(events.begin(),
                                       events.end(),
                                       [](const auto & evt)
    {
        return evt["check"].contains("new") && evt["check"]["new"]["id"] == "3003";
    });

    ASSERT_NE(check3003Event, events.end());
    EXPECT_EQ((*check3003Event)["collector"], "check");
    EXPECT_EQ((*check3003Event)["policy"]["id"], "cis_policy_3");
    EXPECT_EQ((*check3003Event)["result"], MODIFIED);

    auto check3004Event =
        std::find_if(events.begin(),
                     events.end(),
                     [](const auto & evt)
    {
        return evt["check"].contains("id") && evt["check"]["id"] == "3004";
    });

    ASSERT_NE(check3004Event, events.end());
    EXPECT_EQ((*check3004Event)["collector"], "check");
    EXPECT_EQ((*check3004Event)["policy"]["id"], "cis_policy_3");
    EXPECT_EQ((*check3004Event)["result"], DELETED);
}

TEST_F(SCAEventHandlerTest, ProcessEvents_ModifiedCheckAndPolicy)
{
    EXPECT_CALL(*handler, GetChecksForPolicy("cis_win11_enterprise_21H2"))
    .WillOnce(testing::Return(nlohmann::json::array(
    {
        {{"id", "26000"}, {"name", "Check 26000"}, {"policy_id", "cis_win11_enterprise_21H2"}},
        {{"id", "26001"}, {"name", "Check 26001"}, {"policy_id", "cis_win11_enterprise_21H2"}}})));

    const std::unordered_map<std::string, nlohmann::json> modifiedPolicies =
    {
        {
            "cis_win11_enterprise_21H2",
            {   {
                    "data",
                    {   {"id", "cis_win11_enterprise_21H2"},
                        {"name", "CIS Microsoft Windows 11 Enterprise Benchmark v1.0.0"},
                        {"file", "cis_win11_enterprise.yml"},
                        {"description", "This document provides prescriptive guidance for Windows 11 Enterprise"},
                        {"refs", "https://www.cisecurity.org/cis-benchmarks/"}
                    }
                },
                {"result", 1}
            }
        }
    };

    const std::unordered_map<std::string, nlohmann::json> modifiedChecks =
    {
        {
            "26001",
            {{"data", {{"new", {{"policy_id", "cis_win11_enterprise_21H2"}}}, {"id", "26001"}}}, {"result", MODIFIED}}
        }
    };

    const auto events = handler->ProcessEvents(modifiedPolicies, modifiedChecks);

    ASSERT_EQ(events.size(), 2);

    int policyCount = 0, checkCount = 0;

    for (const auto& event : events)
    {
        if (event["collector"] == "policy")
        {
            policyCount++;
        }

        if (event["collector"] == "check")
        {
            checkCount++;
        }
    }

    EXPECT_EQ(policyCount, 1);
    EXPECT_EQ(checkCount, 1);
}

TEST_F(SCAEventHandlerTest, ProcessEvents_NoThrowException)
{
    EXPECT_CALL(*handler, GetChecksForPolicy("cis_win11_enterprise_21H2"))
    .WillOnce(testing::Return(nlohmann::json::array(
    {
        {{"num", "26000"}, {"name", "Check 26000"}, {"policy_id", "cis_win11_enterprise_21H2"}},
        {{"num", "26001"}, {"name", "Check 26001"}, {"policy_id", "cis_win11_enterprise_21H2"}}})));

    const std::unordered_map<std::string, nlohmann::json> modifiedPolicies =
    {
        {"cis_win11_enterprise_21H2", {{"data", {/* policy fields */}}, {"result", 0}}}
    };

    const std::unordered_map<std::string, nlohmann::json> modifiedChecks;

    nlohmann::json result;
    EXPECT_NO_THROW({ result = handler->ProcessEvents(modifiedPolicies, modifiedChecks); });
    EXPECT_TRUE(result.empty());
}

TEST_F(SCAEventHandlerTest, GetPolicyById)
{
    const std::string expectedId = "pol1";
    const nlohmann::json expectedQuery =
    {
        {"table", "sca_policy"},
        {
            "query",
            {{"column_list", {"id", "name", "description", "file", "refs"}}, {"row_filter", "WHERE id = 'pol1'"}}
        }
    };
    const nlohmann::json mockResult = {{"id", "pol1"},
        {"name", "Policy Name"},
        {"description", "Some Description"},
        {"file", "policy.yml"},
        {"refs", "ref-123"}
    };

    EXPECT_CALL(*mockDBSync, selectRows(expectedQuery, testing::_))
    .WillOnce([&](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& cb)
    {
        cb(SELECTED, mockResult);
    });

    const auto result = handler->GetPolicyById(expectedId);

    EXPECT_EQ(result, mockResult);
}

TEST_F(SCAEventHandlerTest, GetChecksForPolicy)
{
    const std::string policyId = "polX";

    const nlohmann::json expectedQuery = {{"table", "sca_check"},
        {
            "query",
            {   {
                    "column_list",
                    {
                        "checksum",
                        "id",
                        "policy_id",
                        "name",
                        "description",
                        "rationale",
                        "remediation",
                        "refs",
                        "result",
                        "reason",
                        "condition",
                        "compliance",
                        "mitre",
                        "rules",
                        "version"
                    }
                },
                {"row_filter", "WHERE policy_id = 'polX'"}
            }
        }
    };

    const nlohmann::json check1 = {{"id", "chk1"}, {"policy_id", "polX"}, {"name", "Check 1"}};
    const nlohmann::json check2 = {{"id", "chk2"}, {"policy_id", "polX"}, {"name", "Check 2"}};

    EXPECT_CALL(*mockDBSync, selectRows(expectedQuery, testing::_))
    .WillOnce(
        [&](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& cb)
    {
        cb(SELECTED, check1);
        cb(SELECTED, check2);
    });

    const auto result = handler->GetChecksForPolicy(policyId);

    ASSERT_EQ(result.size(), 2);
    EXPECT_EQ(result[0], check1);
    EXPECT_EQ(result[1], check2);
}

TEST_F(SCAEventHandlerTest, ProcessStateful_ValidInput1)
{
    const nlohmann::json input = {{"check",
            {   {
                    "new",
                    {   {"checksum", "abc123"},
                        {"id", "chk1"},
                        {"name", "Ensure firewall is active"},
                        {"description", "Verifies that the firewall is running"},
                        {"rationale", "Security best practices"},
                        {"status", "passed"},
                        {"condition", "all"},
                        {"compliance", {{"pci_dss", {"7.1"}}, {"gdpr", {"32"}}}},
                        {"remediation", "Enable the firewall service"},
                        {"refs", "Ref1, Ref2"},
                        {"rules", {"Rule1", "Rule2"}}
                    }
                }
            }
        },
        {
            "policy",
            {   {
                    "new",
                    {   {"id", "pol1"},
                        {"name", "CIS Ubuntu Benchmark"},
                        {"rationale", "SMBv1 is outdated and insecure."},
                        {"description", "Disable SMBv1"},
                        {"refs", "RefA, RefB"},
                        {"file", "policy_file.yml"}
                    }
                }
            }
        },
        {"result", 0}
    };

    const auto result = handler->ProcessStateful(input);
    const auto& output = std::get<0>(result);
    const auto& operation = std::get<1>(result);

    // Validate the operation type
    EXPECT_EQ(operation, MODIFIED);

    EXPECT_EQ(output["checksum"]["hash"]["sha1"], "abc123");
    EXPECT_EQ(output["check"]["id"], "chk1");
    EXPECT_EQ(output["check"]["name"], "Ensure firewall is active");
    EXPECT_EQ(output["check"]["description"], "Verifies that the firewall is running");
    EXPECT_EQ(output["check"]["rationale"], "Security best practices");
    EXPECT_EQ(output["check"]["status"], "passed");
    EXPECT_EQ(output["check"]["condition"], "all");
    EXPECT_TRUE(output["check"].contains("compliance"));
    EXPECT_TRUE(output["check"].contains("remediation"));
    EXPECT_TRUE(output["check"].contains("references"));
    EXPECT_TRUE(output["check"].contains("rules"));

    EXPECT_EQ(output["policy"]["id"], "pol1");
    EXPECT_EQ(output["policy"]["name"], "CIS Ubuntu Benchmark");
    EXPECT_EQ(output["policy"]["rationale"], "SMBv1 is outdated and insecure.");
    EXPECT_TRUE(output["policy"].contains("description"));
    EXPECT_TRUE(output["policy"].contains("references"));
    EXPECT_TRUE(output["policy"].contains("file"));
}

TEST_F(SCAEventHandlerTest, ProcessStateful_ValidInput2)
{
    const nlohmann::json input = {{"check",
            {   {"checksum", "abc123"},
                {"id", "chk1"},
                {"name", "Ensure firewall is active"},
                {"description", "Verifies that the firewall is running"},
                {"rationale", "Security best practices"},
                {"status", "passed"},
                {"condition", "all"},
                {"compliance", {{"pci_dss", {"7.1"}}, {"gdpr", {"32"}}}},
                {"remediation", "Enable the firewall service"},
                {"refs", "Ref1, Ref2"},
                {"rules", {"Rule1", "Rule2"}}
            }
        },
        {
            "policy",
            {   {"id", "pol1"},
                {"name", "CIS Ubuntu Benchmark"},
                {"rationale", "SMBv1 is outdated and insecure."},
                {"description", "Disable SMBv1"},
                {"refs", "RefA, RefB"},
                {"file", "policy_file.yml"}
            }
        },
        {"result", 2}
    };

    const auto result = handler->ProcessStateful(input);
    const auto& output = std::get<0>(result);
    const auto& operation = std::get<1>(result);

    // Validate the operation type
    EXPECT_EQ(operation, INSERTED);

    EXPECT_EQ(output["checksum"]["hash"]["sha1"], "abc123");
    EXPECT_EQ(output["check"]["id"], "chk1");
    EXPECT_EQ(output["check"]["name"], "Ensure firewall is active");
    EXPECT_EQ(output["check"]["description"], "Verifies that the firewall is running");
    EXPECT_EQ(output["check"]["rationale"], "Security best practices");
    EXPECT_EQ(output["check"]["status"], "passed");
    EXPECT_TRUE(output["check"].contains("condition"));
    EXPECT_TRUE(output["check"].contains("compliance"));
    EXPECT_TRUE(output["check"].contains("remediation"));
    EXPECT_TRUE(output["check"].contains("references"));
    EXPECT_TRUE(output["check"].contains("rules"));
    EXPECT_EQ(output["policy"]["id"], "pol1");
    EXPECT_EQ(output["policy"]["name"], "CIS Ubuntu Benchmark");
    EXPECT_EQ(output["policy"]["rationale"], "SMBv1 is outdated and insecure.");
    EXPECT_TRUE(output["policy"].contains("description"));
    EXPECT_TRUE(output["policy"].contains("references"));
    EXPECT_TRUE(output["policy"].contains("file"));
}

TEST_F(SCAEventHandlerTest, ProcessStateful_WithVersion)
{
    const nlohmann::json input = {{"check",
            {   {"checksum", "version_test_123"},
                {"id", "chk_version"},
                {"name", "Version tracking test check"},
                {"description", "This check validates version tracking"},
                {"rationale", "Ensures version is properly tracked"},
                {"status", "passed"},
                {"condition", "all"},
                {"compliance", {{"pci_dss", {"7.1"}}}},
                {"remediation", "No remediation needed"},
                {"refs", "Ref1, Ref2"},
                {"rules", {"Rule1"}},
                {"version", 5}
            }
        },
        {
            "policy",
            {   {"id", "pol_version"},
                {"name", "Version Policy Test"},
                {"rationale", "Testing version field"},
                {"description", "Policy for version test"},
                {"refs", "RefA"},
                {"file", "version_policy.yml"}
            }
        },
        {"result", 0}
    };

    const auto result = handler->ProcessStateful(input);
    const auto& output = std::get<0>(result);
    const auto& operation = std::get<1>(result);

    // Validate the operation type
    EXPECT_EQ(operation, MODIFIED);

    // Verify checksum structure
    EXPECT_EQ(output["checksum"]["hash"]["sha1"], "version_test_123");

    // Verify check fields
    EXPECT_EQ(output["check"]["id"], "chk_version");
    EXPECT_EQ(output["check"]["name"], "Version tracking test check");
    EXPECT_EQ(output["check"]["description"], "This check validates version tracking");
    EXPECT_EQ(output["check"]["rationale"], "Ensures version is properly tracked");
    EXPECT_EQ(output["check"]["status"], "passed");
    EXPECT_EQ(output["check"]["condition"], "all");
    EXPECT_TRUE(output["check"].contains("compliance"));
    EXPECT_TRUE(output["check"].contains("remediation"));
    EXPECT_TRUE(output["check"].contains("references"));
    EXPECT_TRUE(output["check"].contains("rules"));

    // Verify policy fields
    EXPECT_EQ(output["policy"]["id"], "pol_version");
    EXPECT_EQ(output["policy"]["name"], "Version Policy Test");
    EXPECT_EQ(output["policy"]["rationale"], "Testing version field");
    EXPECT_TRUE(output["policy"].contains("description"));
    EXPECT_TRUE(output["policy"].contains("references"));
    EXPECT_TRUE(output["policy"].contains("file"));

    // Verify state contains modified_at
    EXPECT_TRUE(output["state"].contains("modified_at"));

    // Verify version is in state, not in check
    EXPECT_TRUE(output["state"].contains("document_version"));
    EXPECT_EQ(output["state"]["document_version"], 5);
    EXPECT_FALSE(output["check"].contains("version"));
}

TEST_F(SCAEventHandlerTest, ProcessStateful_InvalidInput1)
{
    const nlohmann::json input = {{"result", "invalid_result"}};

    const auto result = handler->ProcessStateful(input);
    const auto& output = std::get<0>(result);
    const auto& operation = std::get<1>(result);

    // Validate the operation type for error cases
    EXPECT_EQ(operation, SELECTED);

    EXPECT_TRUE(output.empty());
}

TEST_F(SCAEventHandlerTest, ProcessStateful_InvalidInput2)
{
    const nlohmann::json input = {{"check",
            {   {"checksum", "abc123"},
                {"id", "chk1"},
                {"name", "Ensure firewall is active"},
                {"description", "Verifies that the firewall is running"},
                {"rationale", "Security best practices"},
                {"status", "passed"}
            }
        }
    };

    const auto result = handler->ProcessStateful(input);
    const auto& output = std::get<0>(result);
    const auto& operation = std::get<1>(result);

    // Validate the operation type for error cases
    EXPECT_EQ(operation, SELECTED);

    EXPECT_TRUE(output.empty());
}

TEST_F(SCAEventHandlerTest, ProcessStateless_ValidInput1)
{
    // Input data with shorter, placeholder values
    const nlohmann::json input = {{"check",
            {   {
                    "new",
                    {   {"checksum", "abc123"},
                        {"id", "chk1"},
                        {"result", "passed"},
                        {"compliance", {{"pci_dss", {"2.2"}}, {"tsc", {"CC6"}}}},
                        {"condition", "all"},
                        {"description", "Description of cramfs filesystem."},
                        {"rationale", "Disable unneeded filesystem types to reduce attack surface."},
                        {"refs", "Ref1, Ref2, https://example.com/reference"},
                        {"remediation", "Create CIS.conf and add: install cramfs /bin/true."},
                        {"rules", {"Rule1", "Rule2"}},
                        {"name", "Disable cramfs filesystems."}
                    }
                },
                {"old", {{"id", "chk1"}, {"result", "failed"}}}
            }
        },
        {
            "policy",
            {   {
                    "new",
                    {   {"id", "pol1"},
                        {"description", "Ensure firewall is active"},
                        {"refs", "Ref1, Ref2, https://example.com/reference"},
                        {"name", "CIS Ubuntu Benchmark"},
                        {"file", "CIS_Ubuntu_Benchmark.yml"}
                    }
                },
                {"old", {{"id", "pol1"}, {"description", "Ensure firewall is running"}}}
            }
        },
        {"collector", "check"},
        {"result", 0}
    };

    // Call to your function
    const nlohmann::json output = handler->ProcessStateless(input);

    EXPECT_EQ(output["collector"], "check");
    EXPECT_EQ(output["module"], "sca");

    const auto data = output["data"];
    ASSERT_TRUE(data["check"].contains("checksum"));
    ASSERT_TRUE(data["check"].contains("id"));
    ASSERT_TRUE(data["check"].contains("result"));
    ASSERT_TRUE(data["check"].contains("previous"));
    ASSERT_TRUE(data["check"]["previous"].contains("result"));
    ASSERT_TRUE(data["check"].contains("compliance"));
    ASSERT_TRUE(data["check"].contains("condition"));
    ASSERT_TRUE(data["check"].contains("description"));
    ASSERT_TRUE(data["check"].contains("rationale"));
    ASSERT_TRUE(data["check"].contains("references"));
    ASSERT_TRUE(data["check"].contains("remediation"));
    ASSERT_TRUE(data["check"].contains("rules"));
    ASSERT_TRUE(data["check"].contains("name"));
    ASSERT_TRUE(data["policy"].contains("id"));
    ASSERT_TRUE(data["policy"].contains("description"));
    ASSERT_TRUE(data["policy"].contains("previous"));
    ASSERT_TRUE(data["policy"]["previous"].contains("description"));
    ASSERT_TRUE(data["policy"].contains("name"));
    ASSERT_TRUE(data["policy"].contains("file"));
    ASSERT_TRUE(data["event"].contains("changed_fields"));
    ASSERT_EQ(data["event"]["changed_fields"].size(), 2);
    ASSERT_TRUE(data["event"].contains("created"));
    ASSERT_TRUE(data["event"].contains("type"));
}

TEST_F(SCAEventHandlerTest, ProcessStateless_ValidInput2)
{
    const nlohmann::json input =
    {
        {
            "check",
            {
                {
                    "new",
                    {   {"checksum", "abc123"},
                        {"id", "chk1"},
                        {"result", "failed"},
                        {"compliance", {{"pci_dss", {"1.1"}}, {"gdpr", {"32"}}}},
                        {"condition", "any"},
                        {"description", "Short check description"},
                        {"rationale", "Minimize risk"},
                        {"refs", "RefA, RefB"},
                        {"remediation", "Do something secure"},
                        {"rules", {"RuleA", "RuleB"}},
                        {"name", "Check some condition"}
                    }
                },
                {
                    "old",
                    {   {"result", "passed"}
                    }
                }
            }
        },
        {
            "policy",
            {   {"id", "pol1"},
                {"description", "Ensure firewall is running"},
                {"refs", "Ref1, Ref2"},
                {"name", "Basic Security Policy"},
                {"file", "basic_policy.yml"}
            }
        },
        {"collector", "check"},
        {"result", 0}
    };

    const nlohmann::json output = handler->ProcessStateless(input);

    EXPECT_EQ(output["collector"], "check");
    EXPECT_EQ(output["module"], "sca");

    const auto data = output["data"];

    ASSERT_TRUE(data["check"].contains("id"));
    EXPECT_EQ(data["check"]["id"], "chk1");
    ASSERT_TRUE(data["check"].contains("result"));
    EXPECT_EQ(data["check"]["result"], "failed");
    ASSERT_TRUE(data["check"].contains("compliance"));
    ASSERT_TRUE(data["check"].contains("condition"));
    ASSERT_TRUE(data["check"].contains("description"));
    ASSERT_TRUE(data["check"].contains("rationale"));
    ASSERT_TRUE(data["check"].contains("references"));
    ASSERT_TRUE(data["check"].contains("remediation"));
    ASSERT_TRUE(data["check"].contains("rules"));
    ASSERT_TRUE(data["check"].contains("name"));
    ASSERT_TRUE(data["policy"].contains("id"));
    EXPECT_EQ(data["policy"]["id"], "pol1");
    ASSERT_TRUE(data["policy"].contains("description"));
    EXPECT_EQ(data["policy"]["description"], "Ensure firewall is running");
    ASSERT_TRUE(data["policy"].contains("name"));
    ASSERT_TRUE(data["policy"].contains("file"));
    ASSERT_TRUE(data["policy"].contains("references"));
    ASSERT_TRUE(data["event"].contains("changed_fields"));
    ASSERT_GE(data["event"]["changed_fields"].size(), 0);
}

TEST_F(SCAEventHandlerTest, ProcessStateless_NormalizesMitreAndKeepsCheckFields)
{
    const nlohmann::json input = { {"check",
            {   {"id", "chk2"},
                {"result", "passed"},
                {"refs", "RefA, RefB"},
                {"mitre", R"({"tactic":{"id":["TA0005","TA0006"],"name":["Stealth","Credential Access"]},"technique":{"id":["T1548"],"name":["Abuse Elevation Control Mechanism"]},"subtechnique":{"id":["T1548.001"],"name":["Setuid and Setgid"]}})"}
            }
        },
        {
            "policy",
            {   {"id", "pol2"},
                {"description", "Some policy"},
                {"name", "Policy name"},
                {"file", "policy.yml"}
            }
        },
        {"collector", "check"},
        {"result", 2}
    };

    const nlohmann::json output = handler->ProcessStateless(input);

    ASSERT_EQ(output["module"], "sca");
    ASSERT_TRUE(output["data"].contains("check"));

    const auto check = output["data"]["check"];
    ASSERT_TRUE(check.contains("result"));
    EXPECT_EQ(check["result"], "passed");
    ASSERT_TRUE(check.contains("references"));
    EXPECT_EQ(check["references"], nlohmann::json::array({"RefA", "RefB"}));
    ASSERT_TRUE(check.contains("mitre"));
    EXPECT_EQ(check["mitre"]["tactic"]["id"], nlohmann::json::array({"TA0005", "TA0006"}));
    EXPECT_EQ(check["mitre"]["tactic"]["name"], nlohmann::json::array({"Stealth", "Credential Access"}));
    EXPECT_EQ(check["mitre"]["technique"]["id"], nlohmann::json::array({"T1548"}));
    EXPECT_EQ(check["mitre"]["technique"]["name"], nlohmann::json::array({"Abuse Elevation Control Mechanism"}));
    EXPECT_EQ(check["mitre"]["subtechnique"]["id"], nlohmann::json::array({"T1548.001"}));
    EXPECT_EQ(check["mitre"]["subtechnique"]["name"], nlohmann::json::array({"Setuid and Setgid"}));
}

TEST_F(SCAEventHandlerTest, ProcessStateless_InvalidInput)
{
    const nlohmann::json input = {{"policy", {{"new", {{"id", "pol1"}}}}}};

    const nlohmann::json output = handler->ProcessStateless(input);

    EXPECT_TRUE(output.empty());
}

TEST_F(SCAEventHandlerTest, ProcessStateless_NormalizesTitleInChangedFields)
{
    const nlohmann::json input = {{"check",
            {   {"new", {{"id", "chk1"}, {"title", "New check title"}, {"result", "passed"}}},
                {"old", {{"id", "chk1"}, {"title", "Old check title"}, {"result", "failed"}}}
            }
        },
        {
            "policy",
            {   {"new", {{"id", "pol1"}, {"title", "New policy title"}, {"file", "policy.yml"}}},
                {"old", {{"id", "pol1"}, {"title", "Old policy title"}}}
            }
        },
        {"collector", "check"},
        {"result", 0}
    }
    ;

    const nlohmann::json output = handler->ProcessStateless(input);

    ASSERT_TRUE(output.contains("data"));
    ASSERT_TRUE(output["data"].contains("event"));
    ASSERT_TRUE(output["data"]["event"].contains("changed_fields"));

    const auto changedFields = output["data"]["event"]["changed_fields"];
    EXPECT_NE(std::find(changedFields.begin(), changedFields.end(), "check.name"), changedFields.end());
    EXPECT_NE(std::find(changedFields.begin(), changedFields.end(), "policy.name"), changedFields.end());
    EXPECT_EQ(std::find(changedFields.begin(), changedFields.end(), "check.title"), changedFields.end());
    EXPECT_EQ(std::find(changedFields.begin(), changedFields.end(), "policy.title"), changedFields.end());

    ASSERT_TRUE(output["data"].contains("check"));
    ASSERT_TRUE(output["data"]["check"].contains("name"));
    EXPECT_EQ(output["data"]["check"]["name"], "New check title");

    ASSERT_TRUE(output["data"].contains("policy"));
    ASSERT_TRUE(output["data"]["policy"].contains("name"));
    EXPECT_EQ(output["data"]["policy"]["name"], "New policy title");
}

TEST_F(SCAEventHandlerTest, CalculateHashId_ReturnsValidHash)
{
    const nlohmann::json data = {{"check", {{"id", "chk1"}}}, {"policy", {{"id", "pol1"}}}};

    const std::string hash = handler->CalculateHashId(data);
    EXPECT_FALSE(hash.empty());
}

TEST_F(SCAEventHandlerTest, CalculateHashId_MissingFields_Throws)
{
    const nlohmann::json data = {{"check", {}}, {"policy", {}}};

    EXPECT_THROW(handler->CalculateHashId(data), nlohmann::json::type_error);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_TrimmedValues)
{
    const std::string input = " a, b ,c ";
    const nlohmann::json expected = {"a", "b", "c"};

    EXPECT_EQ(handler->StringToJsonArray(input), expected);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_NoSpaces)
{
    const std::string input = "one,two,three";
    const nlohmann::json expected = {"one", "two", "three"};

    EXPECT_EQ(handler->StringToJsonArray(input), expected);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_EmptyValuesIgnored)
{
    const std::string input = "a,,b,";
    const nlohmann::json expected = {"a", "b"};

    EXPECT_EQ(handler->StringToJsonArray(input), expected);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_EmptyString)
{
    const std::string input;
    const nlohmann::json expected = nlohmann::json::array();

    EXPECT_EQ(handler->StringToJsonArray(input), expected);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_SingleValueWithSpaces)
{
    const std::string input = "   word   ";
    const nlohmann::json expected = {"word"};

    EXPECT_EQ(handler->StringToJsonArray(input), expected);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_ValuesWithTabs)
{
    const std::string input = "\tone\t,\ttwo\t";
    const nlohmann::json expected = {"one", "two"};

    EXPECT_EQ(handler->StringToJsonArray(input), expected);
}

// The "refs" and "rules" columns are written by SCAPolicyLoader::NormalizeData through
// nlohmann::json::dump(), so the decoder has to parse them back rather than split them on commas.
TEST_F(SCAEventHandlerTest, StringToJsonArray_SerialisedJsonArray)
{
    const std::string input =
        R"(["https://www.freedesktop.org/wiki/Software/systemd/APIFileSystems/","https://www.freedesktop.org/software/systemd/man/systemd-fstab-generator.html"])";
    const nlohmann::json expected =
    {
        "https://www.freedesktop.org/wiki/Software/systemd/APIFileSystems/",
        "https://www.freedesktop.org/software/systemd/man/systemd-fstab-generator.html"
    };

    EXPECT_EQ(handler->StringToJsonArray(input), expected);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_SerialisedJsonArraySingleElement)
{
    const std::string input = R"(["http://tldp.org/HOWTO/LVM-HOWTO/"])";
    const nlohmann::json expected = {"http://tldp.org/HOWTO/LVM-HOWTO/"};

    EXPECT_EQ(handler->StringToJsonArray(input), expected);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_SerialisedJsonArrayKeepsBackslashes)
{
    const nlohmann::json rules = nlohmann::json::array(
    {
        "d:/etc/modprobe.d -> r:.*\\.conf -> r:blacklist\\t*\\s*squashfs"
    });

    EXPECT_EQ(handler->StringToJsonArray(rules.dump()), rules);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_SerialisedJsonArrayKeepsCommasInsideElements)
{
    const nlohmann::json rules = nlohmann::json::array(
    {
        "f:/etc/security/limits.conf -> r:^\\s*\\*\\s+hard\\s+core\\s+0, tail",
        "c:sysctl fs.suid_dumpable -> r:0"
    });

    EXPECT_EQ(handler->StringToJsonArray(rules.dump()), rules);
}

TEST_F(SCAEventHandlerTest, StringToJsonArray_SerialisedJsonArrayEmpty)
{
    EXPECT_EQ(handler->StringToJsonArray("[]"), nlohmann::json::array());
}

// A scalar field round-trips as a JSON string, so its content is still read as a list.
TEST_F(SCAEventHandlerTest, StringToJsonArray_SerialisedJsonString)
{
    const nlohmann::json expected = {"ref1", "ref2"};

    EXPECT_EQ(handler->StringToJsonArray(nlohmann::json("ref1,ref2").dump()), expected);
}

// json::parse reports a number it cannot represent as out_of_range rather than parse_error. The
// comma split this replaced could not throw for any input, so nothing may escape the decoder.
TEST_F(SCAEventHandlerTest, StringToJsonArray_NumberOverflowFallsBackInsteadOfThrowing)
{
    const nlohmann::json expected = {"1e999"};

    EXPECT_NO_THROW(handler->StringToJsonArray("1e999"));
    EXPECT_EQ(handler->StringToJsonArray("1e999"), expected);
    EXPECT_NO_THROW(handler->StringToJsonArray("[1e999]"));
}

TEST_F(SCAEventHandlerTest, NormalizeCheck_SerialisedRefsAndRules)
{
    const nlohmann::json references = nlohmann::json::array(
    {
        "https://www.freedesktop.org/wiki/Software/systemd/APIFileSystems/",
        "https://www.freedesktop.org/software/systemd/man/systemd-fstab-generator.html"
    });
    const nlohmann::json rules = nlohmann::json::array(
    {
        "c:modprobe -n -v squashfs -> r:install /bin/false|Module squashfs not found",
        "d:/etc/modprobe.d -> r:.*\\.conf -> r:blacklist\\t*\\s*squashfs"
    });

    nlohmann::json check = {{"id", "31002"}, {"refs", references.dump()}, {"rules", rules.dump()}};

    handler->NormalizeCheck(check);

    EXPECT_EQ(check["references"], references);
    EXPECT_EQ(check["rules"], rules);
}

TEST_F(SCAEventHandlerTest, NormalizePolicy_SerialisedRefs)
{
    const nlohmann::json references = nlohmann::json::array({"https://www.cisecurity.org/cis-benchmarks/"});

    nlohmann::json policy = {{"id", "cis_amazon_linux_2023"}, {"refs", references.dump()}};

    handler->NormalizePolicy(policy);

    EXPECT_EQ(policy["references"], references);
}

TEST_F(SCAEventHandlerTest, NormalizeCheck)
{
    nlohmann::json check = {{"id", "1234"},
        {"refs", "ref1, ref2"},
        {"compliance", R"({"pci_dss":["7.1","7.2"]})"},
        {"rules", "rule1, rule2"},
        {"policy_id", "my_policy"}
    };

    handler->NormalizeCheck(check);

    ASSERT_FALSE(check.contains("refs"));
    ASSERT_FALSE(check.contains("policy_id"));
    ASSERT_TRUE(check.contains("references"));
    ASSERT_TRUE(check.contains("compliance"));
    ASSERT_TRUE(check.contains("rules"));

    EXPECT_EQ(check["references"], nlohmann::json::array({"ref1", "ref2"}));
    EXPECT_TRUE(check["compliance"].is_object());
    EXPECT_EQ(check["compliance"]["pci_dss"], nlohmann::json({"7.1", "7.2"}));
    EXPECT_EQ(check["rules"], nlohmann::json::array({"rule1", "rule2"}));
}

TEST_F(SCAEventHandlerTest, NormalizeCheck_InvalidComplianceJson)
{
    nlohmann::json check = {{"id", "1234"},
        {"compliance", "not valid json"},
        {"rules", "rule1"}
    };

    handler->NormalizeCheck(check);

    EXPECT_FALSE(check.contains("compliance"));
    ASSERT_TRUE(check.contains("rules"));
}

TEST_F(SCAEventHandlerTest, NormalizeCheck_MitreObjectSubfieldsPreserved)
{
    nlohmann::json check = {{"id", "1234"},
        {
            "mitre",
            {   {"tactic", {{"id", {"TA0005", "TA0006"}}, {"name", {"Stealth", "Credential Access"}}}},
                {"technique", {{"id", {"T1548"}}, {"name", {"Abuse Elevation Control Mechanism"}}}},
                {"subtechnique", {{"id", {"T1548.001"}}, {"name", {"Setuid and Setgid"}}}}
            }
        }
    };

    handler->NormalizeCheck(check);

    ASSERT_TRUE(check.contains("mitre"));
    EXPECT_EQ(check["mitre"]["tactic"]["id"], nlohmann::json::array({"TA0005", "TA0006"}));
    EXPECT_EQ(check["mitre"]["tactic"]["name"], nlohmann::json::array({"Stealth", "Credential Access"}));
    EXPECT_EQ(check["mitre"]["technique"]["id"], nlohmann::json::array({"T1548"}));
    EXPECT_EQ(check["mitre"]["technique"]["name"], nlohmann::json::array({"Abuse Elevation Control Mechanism"}));
    EXPECT_EQ(check["mitre"]["subtechnique"]["id"], nlohmann::json::array({"T1548.001"}));
    EXPECT_EQ(check["mitre"]["subtechnique"]["name"], nlohmann::json::array({"Setuid and Setgid"}));
}

TEST_F(SCAEventHandlerTest, NormalizeCheck_MitreDropsInvalidSubfields)
{
    nlohmann::json check = {{"id", "1234"},
        {
            "mitre",
            {   {"tactic", "TA0005"},
                {"technique", {{"id", {"T1548"}}, {"name", {"Abuse Elevation Control Mechanism"}}}}
            }
        }
    };

    handler->NormalizeCheck(check);

    ASSERT_TRUE(check.contains("mitre"));
    EXPECT_FALSE(check["mitre"].contains("tactic"));
    ASSERT_TRUE(check["mitre"].contains("technique"));
    EXPECT_EQ(check["mitre"]["technique"]["id"], nlohmann::json::array({"T1548"}));
}

TEST_F(SCAEventHandlerTest, NormalizeCheck_DropsEmptyMetadata)
{
    nlohmann::json check = {{"name", "Check"}, {"description", ""}, {"rationale", ""}, {"remediation", ""},
        {"refs", ""}, {"compliance", ""}, {"mitre", ""}
    };

    handler->NormalizeCheck(check);

    EXPECT_EQ(check, nlohmann::json({{"name", "Check"}}));
}

TEST_F(SCAEventHandlerTest, NormalizeCheck_TitleToName)
{
    nlohmann::json check = {{"id", "1234"}, {"title", "Legacy check title"}};

    handler->NormalizeCheck(check);

    ASSERT_FALSE(check.contains("title"));
    ASSERT_TRUE(check.contains("name"));
    EXPECT_EQ(check["name"], "Legacy check title");
}

TEST_F(SCAEventHandlerTest, NormalizeCheck_NameHasPriorityOverTitle)
{
    nlohmann::json check = {{"id", "1234"}, {"name", "Canonical name"}, {"title", "Legacy check title"}};

    handler->NormalizeCheck(check);

    ASSERT_FALSE(check.contains("title"));
    ASSERT_TRUE(check.contains("name"));
    EXPECT_EQ(check["name"], "Canonical name");
}

TEST_F(SCAEventHandlerTest, NormalizePolicy)
{
    nlohmann::json policy =
    {
        {"id", "cis_001"}, {"name", "CIS Policy"}, {"refs", "https://cis.org, https://example.com"}
    };

    handler->NormalizePolicy(policy);

    ASSERT_FALSE(policy.contains("refs"));
    ASSERT_TRUE(policy.contains("references"));
    EXPECT_EQ(policy["references"], nlohmann::json::array({"https://cis.org", "https://example.com"}));
}

TEST_F(SCAEventHandlerTest, NormalizePolicy_TitleToName)
{
    nlohmann::json policy = {{"id", "cis_001"}, {"title", "Legacy policy title"}};

    handler->NormalizePolicy(policy);

    ASSERT_FALSE(policy.contains("title"));
    ASSERT_TRUE(policy.contains("name"));
    EXPECT_EQ(policy["name"], "Legacy policy title");
}

TEST_F(SCAEventHandlerTest, NormalizePolicy_NameHasPriorityOverTitle)
{
    nlohmann::json policy = {{"id", "cis_001"}, {"name", "Canonical policy name"}, {"title", "Legacy policy title"}};

    handler->NormalizePolicy(policy);

    ASSERT_FALSE(policy.contains("title"));
    ASSERT_TRUE(policy.contains("name"));
    EXPECT_EQ(policy["name"], "Canonical policy name");
}


TEST_F(SCAEventHandlerTest, ReportPoliciesDelta_EmptyInput)
{
    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    SCAEventHandler realHandler(mockDBSync, mockPushStateless, mockPushStateful);

    std::unordered_map<std::string, nlohmann::json> emptyPolicies;
    std::unordered_map<std::string, nlohmann::json> emptyChecks;

    EXPECT_NO_THROW(
    {
        realHandler.ReportPoliciesDelta(emptyPolicies, emptyChecks);
    });

    // No messages should be pushed for empty input
    EXPECT_EQ(statefulMessages.size(), 0);
    EXPECT_EQ(statelessMessages.size(), 0);
}

TEST_F(SCAEventHandlerTest, ReportPoliciesDelta_ValidInput)
{
    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    EXPECT_CALL(*newHandler, GetChecksForPolicy("policy1"))
    .WillOnce(testing::Return(nlohmann::json::array(
    {
        {{"id", "check1"}, {"name", "Check 1"}, {"policy_id", "policy1"}},
        {{"id", "check2"}, {"name", "Check 2"}, {"policy_id", "policy1"}}
    })));

    EXPECT_CALL(*newHandler, GetPolicyById("policy2"))
    .WillOnce(testing::Return(nlohmann::json(
    {
        {"id", "policy2"},
        {"name", "Policy 2"},
        {"description", "Test Policy 2"},
        {"file", "policy2.yml"},
        {"refs", "https://example.com"}
    })));

    std::unordered_map<std::string, nlohmann::json> modifiedPolicies =
    {
        {
            "policy1", {
                {
                    "data", {
                        {"id", "policy1"},
                        {"name", "Test Policy 1"},
                        {"description", "Description 1"},
                        {"file", "policy1.yml"},
                        {"refs", "https://test.com"}
                    }
                },
                {"result", MODIFIED}
            }
        }
    };

    std::unordered_map<std::string, nlohmann::json> modifiedChecks =
    {
        {
            "check3", {
                {
                    "data", {
                        {
                            "new", {
                                {"id", "check3"},
                                {"policy_id", "policy2"},
                                {"name", "Check 3"},
                                {"result", "passed"}
                            }
                        },
                        {
                            "old", {
                                {"id", "check3"},
                                {"name", "Check 3 old name"},
                                {"result", "failed"}
                            }
                        }
                    }
                },
                {"result", MODIFIED}
            }
        }
    };

    EXPECT_NO_THROW(
    {
        newHandler->ReportPoliciesDelta(modifiedPolicies, modifiedChecks);
    });

    EXPECT_GT(statefulMessages.size(), 0);
    EXPECT_GT(statelessMessages.size(), 0);

    for (const auto& message : statefulMessages)
    {
        nlohmann::json parsedMessage = nlohmann::json::parse(message);
        EXPECT_TRUE(parsedMessage.contains("check"));
        EXPECT_TRUE(parsedMessage.contains("policy"));
        EXPECT_TRUE(parsedMessage.contains("checksum"));
    }

    for (const auto& message : statelessMessages)
    {
        nlohmann::json parsedMessage = nlohmann::json::parse(message);
        EXPECT_TRUE(parsedMessage.contains("data"));
        EXPECT_EQ(parsedMessage["module"], "sca");
        EXPECT_TRUE(parsedMessage["data"].contains("check"));
        EXPECT_TRUE(parsedMessage["data"].contains("policy"));
        EXPECT_TRUE(parsedMessage["data"].contains("event"));
    }
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_ValidInput)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "passed";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"result", "failed"},
                    {"name", "Test Check"}
                }
            },
            {
                "new", {
                    {"id", "test_check"},
                    {"result", checkResult},
                    {"name", "Test Check"}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"},
        {"description", "Test Check Description"},
        {"result", "failed"}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    EXPECT_NO_THROW(
    {
        newHandler->ReportCheckResult(policyId, checkId, checkResult);
    });

    EXPECT_EQ(statefulMessages.size(), 1);
    EXPECT_EQ(statelessMessages.size(), 1);

    if (statefulMessages.size() > 0)
    {
        nlohmann::json statefulMessage = nlohmann::json::parse(statefulMessages[0]);
        EXPECT_TRUE(statefulMessage.contains("check"));
        EXPECT_TRUE(statefulMessage.contains("policy"));
        EXPECT_TRUE(statefulMessage.contains("checksum"));
        EXPECT_EQ(statefulMessage["check"]["result"], checkResult);
        EXPECT_EQ(statefulMessage["policy"]["id"], policyId);
    }

    if (statelessMessages.size() > 0)
    {
        nlohmann::json statelessMessage = nlohmann::json::parse(statelessMessages[0]);
        EXPECT_EQ(statelessMessage["module"], "sca");
        EXPECT_TRUE(statelessMessage["data"].contains("check"));
        EXPECT_TRUE(statelessMessage["data"].contains("policy"));
        EXPECT_TRUE(statelessMessage["data"].contains("event"));
        EXPECT_EQ(statelessMessage["data"]["check"]["result"], checkResult);
    }
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_DoesNotSendVersionInSyncPayload)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Failed";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult](const nlohmann::json & query,
                            const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        ASSERT_TRUE(query.contains("data"));
        ASSERT_FALSE(query["data"].empty());
        EXPECT_FALSE(query["data"][0].contains("version"));

        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"result", "Passed"},
                    {"version", 7}
                }
            },
            {
                "new", {
                    {"id", "test_check"},
                    {"result", checkResult},
                    {"version", 8}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          nullptr,
                          nullptr,
                          false,
                          false);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"},
        {"description", "Test Check Description"},
        {"result", "Passed"},
        {"version", 7}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    newHandler->ReportCheckResult(policyId, checkId, checkResult);
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_SuppressesFirstScanNotRunTransitions)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Not applicable";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"result", "Not run"}
                }
            },
            {
                "new", {
                    {"id", "test_check"},
                    {"result", checkResult}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          mockPushStateful,
                          false);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"},
        {"description", "Test Check Description"},
        {"result", "Not run"}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    newHandler->ReportCheckResult(policyId, checkId, checkResult, "Policy requirements not met");

    EXPECT_TRUE(statefulMessages.empty());
    EXPECT_TRUE(statelessMessages.empty());
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_EmitsRealResultTransitions)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Failed";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"result", "Passed"}
                }
            },
            {
                "new", {
                    {"id", "test_check"},
                    {"result", checkResult}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          mockPushStateful);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"},
        {"description", "Test Check Description"},
        {"result", "Passed"}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    newHandler->ReportCheckResult(policyId, checkId, checkResult);

    EXPECT_EQ(statefulMessages.size(), 1U);
    ASSERT_EQ(statelessMessages.size(), 1U);

    const nlohmann::json statelessMessage = nlohmann::json::parse(statelessMessages[0]);
    EXPECT_EQ(statelessMessage["data"]["event"]["changed_fields"], nlohmann::json::array({"check.result"}));
    EXPECT_EQ(statelessMessage["data"]["check"]["result"], checkResult);
    EXPECT_EQ(statelessMessage["data"]["check"]["previous"]["result"], "Passed");
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_SuppressesMetadataOnlyChangeWhenResultIsNotRun)
{
    // Reported bug: agent restarts, only check name changes, result stays "Not run" in DB.
    // The delta has checksum/name/version in old but NO result (result didn't change).
    // No stateless event should be emitted because "Not run" is not a valid observable state.
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Not run";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"checksum", "old_checksum"},
                    {"name", "old name"},
                    {"version", 1}
                }
            },
            {
                "new", {
                    {"id", "test_check"},
                    {"checksum", "new_checksum"},
                    {"name", "new name"},
                    {"version", 2},
                    {"result", checkResult}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          mockPushStateful,
                          false);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "old name"},
        {"description", "Test Check Description"},
        {"result", checkResult}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    newHandler->ReportCheckResult(policyId, checkId, checkResult);

    EXPECT_TRUE(statelessMessages.empty());
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_SuppressesTransitionToNotRun)
{
    // A valid previous result ("Failed") transitions to "Not run" — the check couldn't
    // execute this cycle. "Not run" is not an observable state, so no stateless event.
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Not run";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"result", "Failed"}
                }
            },
            {
                "new", {
                    {"id", "test_check"},
                    {"result", checkResult}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          mockPushStateful,
                          false);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"},
        {"description", "Test Check Description"},
        {"result", "Failed"}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    newHandler->ReportCheckResult(policyId, checkId, checkResult);

    EXPECT_TRUE(statelessMessages.empty());
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_SuppressesMetadataOnlyChangeWithValidResult)
{
    // Checksum/name change but result stays "Failed" (same valid result, no state transition).
    // No stateless event should be emitted; only a stateful update is appropriate.
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Failed";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"checksum", "old_checksum"},
                    {"name", "old name"}
                }
            },
            {
                "new", {
                    {"id", "test_check"},
                    {"checksum", "new_checksum"},
                    {"name", "new name"},
                    {"result", checkResult}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          mockPushStateful);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "old name"},
        {"description", "Test Check Description"},
        {"result", checkResult}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    newHandler->ReportCheckResult(policyId, checkId, checkResult);

    EXPECT_TRUE(statelessMessages.empty());
}

TEST_F(SCAEventHandlerTest, ProcessStateless_SuppressesInsertedCheckWithNotRunResult)
{
    // A newly inserted check always has result="Not run" (DB default set by sca_policy_loader).
    // No stateless event should be emitted — "Not run" is not a real observable state
    // regardless of the operation type (INSERTED, MODIFIED, DELETED).
    std::vector<std::string> statelessMessages;

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          nullptr,
                          false);

    const nlohmann::json event =
    {
        {"collector", "check"},
        {"result", INSERTED},
        {
            "check", {
                {"id", "test_check"},
                {"policy_id", "test_policy"},
                {"name", "Test Check"},
                {"result", "Not run"}
            }
        },
        {
            "policy", {
                {"id", "test_policy"},
                {"name", "Test Policy"},
                {"description", "Test Description"},
                {"file", "test.yml"}
            }
        }
    };

    const auto result = newHandler->ProcessStateless(event);

    EXPECT_TRUE(result.empty());
    EXPECT_TRUE(statelessMessages.empty());
}

TEST_F(SCAEventHandlerTest, ReportPoliciesDelta_BeforeFirstSyncSkipsValidationDeletion)
{
    auto& validatorFactory = SchemaValidator::SchemaValidatorFactory::getInstance();

    try
    {
        validatorFactory.initialize();
    }
    catch (const std::exception& e)
    {
        GTEST_SKIP() << "Schemas not available for validation test: " << e.what();
    }

    if (!validatorFactory.isInitialized() || !validatorFactory.getValidator("wazuh-states-sca"))
    {
        GTEST_SKIP() << "SCA schema validator not available";
    }

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          mockPushStateful,
                          false,
                          false);

    const std::unordered_map<std::string, nlohmann::json> modifiedPolicies;
    const std::unordered_map<std::string, nlohmann::json> modifiedChecks =
    {
        {
            "test_check",
            {
                {
                    "data",
                    {
                        {
                            "new",
                            {
                                {"id", "test_check"},
                                {"policy_id", "test_policy"},
                                {"result", "Not run"}
                            }
                        }
                    }
                },
                {"result", MODIFIED}
            }
        }
    };

    EXPECT_CALL(*newHandler, GetPolicyById("test_policy"))
    .WillOnce(testing::Return(nlohmann::json({{"id", "test_policy"}})));

    EXPECT_CALL(*mockDBSync, handle())
    .Times(0);
    EXPECT_CALL(*mockDBSync, deleteRows(testing::_))
    .Times(0);

    EXPECT_NO_THROW(newHandler->ReportPoliciesDelta(modifiedPolicies, modifiedChecks));

    EXPECT_TRUE(statefulMessages.empty());
    EXPECT_TRUE(statelessMessages.empty());
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_BeforeFirstSyncSkipsValidationDeletion)
{
    auto& validatorFactory = SchemaValidator::SchemaValidatorFactory::getInstance();

    try
    {
        validatorFactory.initialize();
    }
    catch (const std::exception& e)
    {
        GTEST_SKIP() << "Schemas not available for validation test: " << e.what();
    }

    if (!validatorFactory.isInitialized() || !validatorFactory.getValidator("wazuh-states-sca"))
    {
        GTEST_SKIP() << "SCA schema validator not available";
    }

    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Failed";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkId, policyId, checkResult](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", checkId},
                    {"policy_id", policyId},
                    {"result", "Passed"}
                }
            },
            {
                "new", {
                    {"id", checkId},
                    {"policy_id", policyId},
                    {"result", checkResult}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          mockPushStateful,
                          false);

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(nlohmann::json({{"id", policyId}})));

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(nlohmann::json(
    {
        {"id", checkId},
        {"policy_id", policyId}
    })));

    EXPECT_CALL(*mockDBSync, handle())
    .Times(0);
    EXPECT_CALL(*mockDBSync, deleteRows(testing::_))
    .Times(0);

    EXPECT_NO_THROW(newHandler->ReportCheckResult(policyId, checkId, checkResult));

    EXPECT_TRUE(statefulMessages.empty());
    EXPECT_EQ(statelessMessages.size(), 1U);
}

TEST_F(SCAEventHandlerTest, GetPolicyCheckById_ValidId)
{
    const std::string checkId = "check123";
    auto mockResult = std::make_shared<nlohmann::json>(nlohmann::json::object(
    {
        {"id", checkId},
        {"name", "Test Check"},
        {"result", "passed"}
    }));

    EXPECT_CALL(*mockDBSync, selectRows(testing::_, testing::_))
    .WillOnce([mockResult](const nlohmann::json&,
                           const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& cb)
    {
        cb(SELECTED, *mockResult);
    });

    const auto result = handler->GetPolicyCheckByIdTester(checkId);
    EXPECT_FALSE(result.empty());
    EXPECT_EQ(result["id"], checkId);
}

TEST_F(SCAEventHandlerTest, GetPolicyCheckById_NonexistentId)
{
    const std::string checkId = "nonexistent";

    EXPECT_CALL(*mockDBSync, selectRows(testing::_, testing::_))
    .WillOnce([](const nlohmann::json&,
                 const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& cb)
    {
        // Return empty result
        cb(SELECTED, nlohmann::json::object());
    });

    const auto result = handler->GetPolicyCheckByIdTester(checkId);
    EXPECT_TRUE(result.empty());
}


TEST_F(SCAEventHandlerTest, GetPolicyCheckById_NullDBSync)
{
    SCAEventHandlerMock nullHandler(nullptr);

    const auto result = nullHandler.GetPolicyCheckByIdTester("any-id");
    EXPECT_TRUE(result.empty());
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_CheckNotFoundInDB_SkipsReport)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "nonexistent_check";
    const std::string checkResult = "passed";

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(nlohmann::json(
    {
        {"id", policyId},
        {"name", "Test Policy"}
    })));

    // Return empty JSON to simulate check not found
    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(nlohmann::json::object()));

    // syncRow should NOT be called since check doesn't exist
    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .Times(0);

    EXPECT_NO_THROW(
    {
        newHandler->ReportCheckResult(policyId, checkId, checkResult);
    });

    // No messages should be pushed since check was not found
    EXPECT_EQ(statefulMessages.size(), 0);
    EXPECT_EQ(statelessMessages.size(), 0);
}

TEST_F(SCAEventHandlerTest, ReportPoliciesDelta_ValidationFailure_ExecutesBatchDeleteWithTransaction)
{
    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    EXPECT_CALL(*newHandler, GetChecksForPolicy("policy1"))
    .WillOnce(testing::Return(nlohmann::json::array(
    {
        {
            {"id", "check1"},
            {"name", "Check 1"},
            {"policy_id", "policy1"},
            {"result", "passed"}
        },
        {
            {"id", "check2"},
            {"name", "Check 2"},
            {"policy_id", "policy1"},
            {"result", "failed"}
        }
    })));

    std::unordered_map<std::string, nlohmann::json> modifiedPolicies =
    {
        {
            "policy1", {
                {
                    "data", {
                        {"id", "policy1"},
                        {"name", "Test Policy 1"},
                        {"description", "Description 1"},
                        {"file", "policy1.yml"},
                        {"refs", "https://test.com"}
                    }
                },
                {"result", MODIFIED}
            }
        }
    };

    std::unordered_map<std::string, nlohmann::json> modifiedChecks;

    // Simulate that check1 and check2 failed validation and need to be deleted
    std::vector<nlohmann::json> forcedFailedChecks =
    {
        {
            {"id", "check1"},
            {"policy_id", "policy1"}
        },
        {
            {"id", "check2"},
            {"policy_id", "policy1"}
        }
    };

    // Mock DBSync handle for transaction
    DBSYNC_HANDLE mockHandle = reinterpret_cast<DBSYNC_HANDLE>(0x12345678);
    EXPECT_CALL(*mockDBSync, handle())
    .WillOnce(testing::Return(mockHandle));

    // Expect deleteRows to be called for each failed check
    EXPECT_CALL(*mockDBSync, deleteRows(testing::_))
    .Times(2);

    EXPECT_NO_THROW(
    {
        newHandler->ReportPoliciesDeltaWithForcedFailures(modifiedPolicies, modifiedChecks, forcedFailedChecks);
    });

    // Stateful and stateless messages should still be pushed for valid events
    EXPECT_GT(statefulMessages.size(), 0);
}

TEST_F(SCAEventHandlerTest, ReportPoliciesDelta_EmptyFailedChecks_NoDeleteCalls)
{
    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    EXPECT_CALL(*newHandler, GetChecksForPolicy("policy1"))
    .WillOnce(testing::Return(nlohmann::json::array(
    {
        {
            {"id", "check1"},
            {"name", "Check 1"},
            {"policy_id", "policy1"},
            {"result", "passed"}
        }
    })));

    std::unordered_map<std::string, nlohmann::json> modifiedPolicies =
    {
        {
            "policy1", {
                {
                    "data", {
                        {"id", "policy1"},
                        {"name", "Test Policy 1"},
                        {"description", "Description 1"},
                        {"file", "policy1.yml"},
                        {"refs", "https://test.com"}
                    }
                },
                {"result", MODIFIED}
            }
        }
    };

    std::unordered_map<std::string, nlohmann::json> modifiedChecks;

    // Empty failed checks - no deletions should occur
    std::vector<nlohmann::json> forcedFailedChecks;

    // handle() should NOT be called since no deletions needed
    EXPECT_CALL(*mockDBSync, handle())
    .Times(0);

    // deleteRows should NOT be called
    EXPECT_CALL(*mockDBSync, deleteRows(testing::_))
    .Times(0);

    EXPECT_NO_THROW(
    {
        newHandler->ReportPoliciesDeltaWithForcedFailures(modifiedPolicies, modifiedChecks, forcedFailedChecks);
    });

    // Stateful and stateless messages should still be pushed
    EXPECT_GT(statefulMessages.size(), 0);
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_ValidationFailure_ExecutesBatchDeleteWithTransaction)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "passed";

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    nlohmann::json mockCheckData =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"},
        {"checksum", "test_checksum"}
    };

    // Mock DBSync handle for transaction
    DBSYNC_HANDLE mockHandle = reinterpret_cast<DBSYNC_HANDLE>(0x12345678);
    EXPECT_CALL(*mockDBSync, handle())
    .WillOnce(testing::Return(mockHandle));

    // Expect deleteRows to be called once for the failed check
    EXPECT_CALL(*mockDBSync, deleteRows(testing::_))
    .Times(1);

    EXPECT_NO_THROW(
    {
        newHandler->ReportCheckResultWithForcedFailures(policyId, checkId, checkResult, mockCheckData, true);
    });
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_NoValidationFailure_NoDeleteCalls)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "passed";

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    nlohmann::json mockCheckData =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"}
    };

    // handle() should NOT be called since validation passed
    EXPECT_CALL(*mockDBSync, handle())
    .Times(0);

    // deleteRows should NOT be called
    EXPECT_CALL(*mockDBSync, deleteRows(testing::_))
    .Times(0);

    EXPECT_NO_THROW(
    {
        // Pass false for simulateValidationFailure - validation succeeds
        newHandler->ReportCheckResultWithForcedFailures(policyId, checkId, checkResult, mockCheckData, false);
    });
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_NullDBSync_LogsErrorAndReturnsEarly)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "passed";

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    // Create handler with nullptr for DBSync
    SCAEventHandler nullHandler(nullptr, mockPushStateless, mockPushStateful);

    // This should return early without attempting any DB operations
    EXPECT_NO_THROW(
    {
        nullHandler.ReportCheckResult(policyId, checkId, checkResult);
    });

    // No messages should be pushed since the function returns early
    EXPECT_EQ(statefulMessages.size(), 0);
    EXPECT_EQ(statelessMessages.size(), 0);
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_WithReasonAndNotApplicable_SetsReasonField)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Not applicable";
    const std::string reason = "Check dependencies not met";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult, reason](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        // Return data that includes the reason field in the "new" section
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"result", "passed"},
                    {"name", "Test Check"}
                }
            },
            {
                "new", {
                    {"id", "test_check"},
                    {"result", checkResult},
                    {"reason", reason},
                    {"name", "Test Check"}
                }
            }
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"},
        {"description", "Test Check Description"},
        {"result", "passed"}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    EXPECT_NO_THROW(
    {
        newHandler->ReportCheckResult(policyId, checkId, checkResult, reason);
    });

    // Verify messages were sent
    EXPECT_EQ(statefulMessages.size(), 1);
    EXPECT_EQ(statelessMessages.size(), 1);

    // Verify the reason field was included in the stateful message
    if (statefulMessages.size() > 0)
    {
        nlohmann::json statefulMessage = nlohmann::json::parse(statefulMessages[0]);
        EXPECT_TRUE(statefulMessage.contains("check"));
        EXPECT_TRUE(statefulMessage["check"].contains("reason"));
        EXPECT_EQ(statefulMessage["check"]["reason"], reason);
    }
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_KeepsReasonOnAnyResult)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Failed";
    const std::string reason = "Invalid pattern 'r:^SELINUX=' for file '/etc/selinux/config'";

    nlohmann::json capturedQuery;

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([&capturedQuery, checkResult, reason](const nlohmann::json & query,
                                                    const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        capturedQuery = query;

        nlohmann::json returnData =
        {
            {"old", {{"id", "test_check"}, {"result", "Passed"}}},
            {"new", {{"id", "test_check"}, {"result", checkResult}, {"reason", reason}}}
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(nlohmann::json {{"id", policyId}, {"name", "Test Policy"}}));

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(nlohmann::json {{"id", checkId}, {"policy_id", policyId}, {"result", "Passed"}}));

    newHandler->ReportCheckResult(policyId, checkId, checkResult, reason);

    // The reason reaches the database even though the result is not "Not applicable".
    ASSERT_TRUE(capturedQuery.contains("data"));
    ASSERT_FALSE(capturedQuery["data"].empty());
    EXPECT_EQ(capturedQuery["data"][0]["reason"], reason);

    ASSERT_EQ(statefulMessages.size(), 1U);
    const auto statefulMessage = nlohmann::json::parse(statefulMessages[0]);
    EXPECT_EQ(statefulMessage["check"]["reason"], reason);
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_TruncatesAnOversizedReason)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Not applicable";
    const std::string reason(2000, 'x');

    nlohmann::json capturedQuery;

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([&capturedQuery](const nlohmann::json & query,
                               const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        capturedQuery = query;
        callback(MODIFIED, nlohmann::json {{"new", {{"id", "test_check"}, {"result", "Not applicable"}}}});
    });

    auto mockPushStateful = [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) -> int
    {
        return 0;
    };

    auto mockPushStateless = [](const std::string&) -> int
    {
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(nlohmann::json {{"id", policyId}, {"name", "Test Policy"}}));

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(nlohmann::json {{"id", checkId}, {"policy_id", policyId}, {"result", "Passed"}}));

    newHandler->ReportCheckResult(policyId, checkId, checkResult, reason);

    ASSERT_TRUE(capturedQuery.contains("data"));
    ASSERT_FALSE(capturedQuery["data"].empty());
    const auto storedReason = capturedQuery["data"][0]["reason"].get<std::string>();
    EXPECT_EQ(storedReason.size(), 1024U);
    EXPECT_EQ(storedReason.substr(storedReason.size() - 12), "\n[truncated]");
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_DoesNotPublishAnEmptyReason)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Passed";

    nlohmann::json capturedQuery;

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([&capturedQuery](const nlohmann::json & query,
                               const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        capturedQuery = query;

        nlohmann::json returnData =
        {
            {"old", {{"id", "test_check"}, {"result", "Not applicable"}, {"reason", ""}}},
            {"new", {{"id", "test_check"}, {"result", "Passed"}, {"reason", ""}}}
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [](const std::string&) -> int
    {
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(nlohmann::json {{"id", policyId}, {"name", "Test Policy"}}));

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(nlohmann::json {{"id", checkId}, {"policy_id", policyId}, {"result", "Not applicable"}}));

    newHandler->ReportCheckResult(policyId, checkId, checkResult);

    // The column is written empty, which is what clears the reason a previous scan left behind.
    ASSERT_TRUE(capturedQuery.contains("data"));
    ASSERT_FALSE(capturedQuery["data"].empty());
    EXPECT_EQ(capturedQuery["data"][0]["reason"], "");

    ASSERT_EQ(statefulMessages.size(), 1U);
    const auto statefulMessage = nlohmann::json::parse(statefulMessages[0]);
    EXPECT_FALSE(statefulMessage["check"].contains("reason"));
    EXPECT_FALSE(statefulMessage["check"].value("previous", nlohmann::json::object()).contains("reason"));
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_SanitizesAReasonQuotingAnUndecodablePath)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "Not applicable";
    const std::string reason = "Path '/tmp/\xff\xfe' does not exist";

    nlohmann::json capturedQuery;

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([&capturedQuery](const nlohmann::json & query,
                               const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        capturedQuery = query;
        callback(MODIFIED, nlohmann::json
        {
            {"new", {{"id", "test_check"}, {"result", "Not applicable"}, {"reason", query["data"][0]["reason"]}}}
        });
    });

    std::vector<std::string> statefulMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [](const std::string&) -> int
    {
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(nlohmann::json {{"id", policyId}, {"name", "Test Policy"}}));

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(nlohmann::json {{"id", checkId}, {"policy_id", policyId}, {"result", "Passed"}}));

    // A raw path byte reaching json::dump() throws type_error.316, and nothing in the scan loop
    // catches it, so the sanitising happens before the value is stored.
    EXPECT_NO_THROW(newHandler->ReportCheckResult(policyId, checkId, checkResult, reason));

    ASSERT_TRUE(capturedQuery.contains("data"));
    ASSERT_FALSE(capturedQuery["data"].empty());
    EXPECT_EQ(capturedQuery["data"][0]["reason"], "Path '/tmp/\?\?' does not exist");
    ASSERT_EQ(statefulMessages.size(), 1U);
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_RowDataWithoutNew_UsesRowDataDirectly)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string checkResult = "passed";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([checkResult](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        // Simulate rowData wrapped with "old" so the stateless path has a real delta to report.
        nlohmann::json returnData =
        {
            {
                "old", {
                    {"id", "test_check"},
                    {"result", "failed"}
                }
            },
            {"id", "test_check"},
            {"result", checkResult},
            {"name", "Test Check"},
            {"checksum", "abc123"}
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;
    std::vector<std::string> statelessMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(mockDBSync, mockPushStateless, mockPushStateful);

    const nlohmann::json mockPolicy =
    {
        {"id", policyId},
        {"name", "Test Policy"},
        {"description", "Test Description"},
        {"file", "test.yml"},
        {"refs", "https://example.com"}
    };

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(mockPolicy));

    const nlohmann::json mockCheck =
    {
        {"id", checkId},
        {"policy_id", policyId},
        {"name", "Test Check"},
        {"description", "Test Check Description"},
        {"result", "failed"}
    };

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(mockCheck));

    EXPECT_NO_THROW(
    {
        newHandler->ReportCheckResult(policyId, checkId, checkResult);
    });

    // Verify messages were sent
    EXPECT_EQ(statefulMessages.size(), 1);
    EXPECT_EQ(statelessMessages.size(), 1);

    // Verify the stateful message contains the check data
    if (statefulMessages.size() > 0)
    {
        nlohmann::json statefulMessage = nlohmann::json::parse(statefulMessages[0]);
        EXPECT_TRUE(statefulMessage.contains("check"));
        EXPECT_EQ(statefulMessage["check"]["id"], checkId);
        EXPECT_EQ(statefulMessage["check"]["result"], checkResult);
    }
}

TEST_F(SCAEventHandlerTest, ValidateAndHandleStatefulMessage_EmptyEvent)
{
    // Test with empty stateful event - should return false immediately
    nlohmann::json emptyEvent;
    nlohmann::json checkData = {{"id", "test_check"}};
    std::vector<nlohmann::json> failedChecks;

    bool result = handler->ValidateAndHandleStatefulMessage(emptyEvent, "test context", checkData, &failedChecks);

    // Should return true for empty event without processing
    EXPECT_FALSE(result);
    EXPECT_TRUE(failedChecks.empty());
}

TEST_F(SCAEventHandlerTest, ValidateAndHandleStatefulMessage_ValidatorNotInitialized)
{
    // Test when validator factory is not initialized - should return true (skip validation)
    nlohmann::json statefulEvent =
    {
        {"check", {{"id", "test_check"}, {"name", "Test Check"}}},
        {"policy", {{"id", "test_policy"}}},
        {"state", {{"modified_at", "2024-01-01T00:00:00Z"}}}
    };
    nlohmann::json checkData = {{"id", "test_check"}};
    std::vector<nlohmann::json> failedChecks;

    // Validator is not initialized by default in tests
    bool result = handler->ValidateAndHandleStatefulMessage(statefulEvent, "test context", checkData, &failedChecks);

    // Should return true when validator is not initialized (validation skipped)
    EXPECT_TRUE(result);
    EXPECT_TRUE(failedChecks.empty());
}

TEST_F(SCAEventHandlerTest, ValidateAndHandleStatefulMessage_ValidationFailure)
{
    // Initialize the schema validator factory with embedded schemas
    auto& validatorFactory = SchemaValidator::SchemaValidatorFactory::getInstance();

    try
    {
        validatorFactory.initialize();
    }
    catch (const std::exception& e)
    {
        // If schemas are not available, skip this test
        GTEST_SKIP() << "Schemas not available for validation test: " << e.what();
    }

    // Create an invalid stateful event (missing required fields to trigger validation failure)
    nlohmann::json invalidStatefulEvent =
    {
        {"check", {{"id", "test_check"}}},  // Missing required fields like "name"
        {"policy", {{"id", "test_policy"}}},  // Missing required fields
        {"state", {{"modified_at", "invalid_date_format"}}}  // Invalid date format
    };

    nlohmann::json checkData = {{"id", "test_check"}, {"policy_id", "test_policy"}};
    std::vector<nlohmann::json> failedChecks;

    // Call ValidateAndHandleStatefulMessage - should fail validation
    bool result = handler->ValidateAndHandleStatefulMessage(invalidStatefulEvent, "test context", checkData, &failedChecks);

    // If validator is properly initialized and schema is available, validation should fail
    // The method should return false and add check to failedChecks
    if (validatorFactory.isInitialized())
    {
        auto validator = validatorFactory.getValidator("wazuh-states-sca");

        if (validator)
        {
            // Validator exists, so validation should have been attempted
            // Result depends on schema strictness - either validation passed or failed
            // If failed, check should be in failedChecks
            if (!result)
            {
                EXPECT_FALSE(failedChecks.empty());
            }
        }
        else
        {
            // No validator for this index: restrictive behaviour, should return false
            EXPECT_FALSE(result);
        }
    }
    else
    {
        // Validator not initialized, should return true (skip validation)
        EXPECT_TRUE(result);
    }
}

TEST_F(SCAEventHandlerTest, ValidateAndHandleStatefulMessage_ValidComplianceAndMitre)
{
    auto& validatorFactory = SchemaValidator::SchemaValidatorFactory::getInstance();

    try
    {
        validatorFactory.initialize();
    }
    catch (const std::exception& e)
    {
        GTEST_SKIP() << "Schemas not available for validation test: " << e.what();
    }

    if (!validatorFactory.isInitialized() || !validatorFactory.getValidator("wazuh-states-sca"))
    {
        GTEST_SKIP() << "SCA schema validator not available";
    }

    nlohmann::json validEvent =
    {
        {
            "check",
            {   {"id", "check001"},
                {"name", "Ensure SSH is configured"},
                {"result", "passed"},
                {"condition", "all"},
                {"compliance", {{"pci_dss", {"7.1", "7.2"}}, {"nist_800_53", {"CM.6"}}}},
                {
                    "mitre",
                    {   {"tactic", {{"id", {"TA0005"}}, {"name", {"Stealth"}}}},
                        {"technique", {{"id", {"T1548"}}, {"name", {"Abuse Elevation Control Mechanism"}}}}
                    }
                },
                {"rules", {"f:/etc/ssh/sshd_config -> r:PermitRootLogin no"}}
            }
        },
        {"policy", {{"id", "unix_audit"}, {"name", "Unix Audit"}, {"file", "unix_audit.yml"}}},
        {"state", {{"modified_at", "2025-01-01T00:00:00Z"}}},
        {"checksum", {{"hash", {{"sha1", "abc123def456abc123def456abc123def456abc1"}}}}}
    };

    nlohmann::json checkData = {{"id", "check001"}, {"policy_id", "unix_audit"}};
    std::vector<nlohmann::json> failedChecks;

    bool result = handler->ValidateAndHandleStatefulMessage(validEvent, "test context", checkData, &failedChecks);

    EXPECT_TRUE(result);
    EXPECT_TRUE(failedChecks.empty());
}

TEST_F(SCAEventHandlerTest, ValidateAndHandleStatefulMessage_MitreAttackInComplianceIsRejected)
{
    auto& validatorFactory = SchemaValidator::SchemaValidatorFactory::getInstance();

    try
    {
        validatorFactory.initialize();
    }
    catch (const std::exception& e)
    {
        GTEST_SKIP() << "Schemas not available for validation test: " << e.what();
    }

    if (!validatorFactory.isInitialized() || !validatorFactory.getValidator("wazuh-states-sca"))
    {
        GTEST_SKIP() << "SCA schema validator not available";
    }

    // Old format: mitre stored inside compliance as mitre_attack — not a valid key in new schema
    nlohmann::json invalidEvent =
    {
        {
            "check",
            {   {"id", "check001"},
                {"name", "Ensure SSH is configured"},
                {"result", "passed"},
                {"condition", "all"},
                {"compliance", {{"mitre_attack", {{"tactic", {"TA0005"}}}}}}
            }
        },
        {"policy", {{"id", "unix_audit"}, {"name", "Unix Audit"}, {"file", "unix_audit.yml"}}},
        {"state", {{"modified_at", "2025-01-01T00:00:00Z"}}},
        {"checksum", {{"hash", {{"sha1", "abc123def456abc123def456abc123def456abc1"}}}}}
    };

    nlohmann::json checkData = {{"id", "check001"}, {"policy_id", "unix_audit"}};
    std::vector<nlohmann::json> failedChecks;

    bool result = handler->ValidateAndHandleStatefulMessage(invalidEvent, "test context", checkData, &failedChecks);

    EXPECT_FALSE(result);
    EXPECT_FALSE(failedChecks.empty());
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_StoresAndPublishesTheRulesOfAFailedCheck)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string reason = "Rules not satisfied (condition 'all'):\n"
                               "f:/etc/ssh/sshd_config -> r:^\\s*PermitRootLogin\\s+no\n"
                               "c:sshd -T -> r:^\\s*maxauthtries\\s+[1-4]";

    nlohmann::json capturedQuery;

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([&capturedQuery, reason](const nlohmann::json & query,
                                       const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        capturedQuery = query;

        nlohmann::json returnData =
        {
            {"old", {{"id", "test_check"}, {"result", "Passed"}, {"reason", ""}}},
            {"new", {{"id", "test_check"}, {"result", "Failed"}, {"reason", reason}}}
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statefulMessages;

    auto mockPushStateful = [&statefulMessages](const std::string&, Operation_t, const std::string&, const std::string & message, uint64_t) -> int
    {
        statefulMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync, [](const std::string&) -> int { return 0; }, mockPushStateful);

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(nlohmann::json {{"id", policyId}, {"name", "Test Policy"}}));

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(nlohmann::json {{"id", checkId}, {"policy_id", policyId}, {"result", "Passed"}, {"reason", ""}}));

    newHandler->ReportCheckResult(policyId, checkId, "Failed", reason);

    ASSERT_TRUE(capturedQuery.contains("data"));
    ASSERT_FALSE(capturedQuery["data"].empty());
    EXPECT_EQ(capturedQuery["data"][0]["result"], "Failed");
    EXPECT_EQ(capturedQuery["data"][0]["reason"], reason);

    ASSERT_EQ(statefulMessages.size(), 1U);
    const auto statefulMessage = nlohmann::json::parse(statefulMessages[0]);
    EXPECT_EQ(statefulMessage["check"]["result"], "Failed");
    EXPECT_EQ(statefulMessage["check"]["reason"], reason);
}

TEST_F(SCAEventHandlerTest, ReportCheckResult_PassedToFailedEventCarriesTheFailingRules)
{
    const std::string policyId = "test_policy";
    const std::string checkId = "test_check";
    const std::string reason = "Rules satisfied (condition 'none'):\n"
                               "p:telnetd";

    EXPECT_CALL(*mockDBSync, syncRow(testing::_, testing::_))
    .WillOnce([reason](const nlohmann::json&, const std::function<void(ReturnTypeCallback, const nlohmann::json&)>& callback)
    {
        nlohmann::json returnData =
        {
            {"old", {{"id", "test_check"}, {"result", "Passed"}, {"reason", ""}}},
            {"new", {{"id", "test_check"}, {"result", "Failed"}, {"reason", reason}}}
        };
        callback(MODIFIED, returnData);
    });

    std::vector<std::string> statelessMessages;

    auto mockPushStateless = [&statelessMessages](const std::string & message) -> int
    {
        statelessMessages.push_back(message);
        return 0;
    };

    auto newHandler = std::make_unique<sca_event_handler::SCAEventHandlerMock>(
                          mockDBSync,
                          mockPushStateless,
                          [](const std::string&, Operation_t, const std::string&, const std::string&, uint64_t) -> int { return 0; });

    EXPECT_CALL(*newHandler, GetPolicyById(policyId))
    .WillOnce(testing::Return(nlohmann::json {{"id", policyId}, {"name", "Test Policy"}}));

    EXPECT_CALL(*newHandler, GetPolicyCheckById(checkId))
    .WillOnce(testing::Return(nlohmann::json {{"id", checkId}, {"policy_id", policyId}, {"result", "Passed"}, {"reason", ""}}));

    newHandler->ReportCheckResult(policyId, checkId, "Failed", reason);

    ASSERT_EQ(statelessMessages.size(), 1U);
    const auto statelessMessage = nlohmann::json::parse(statelessMessages[0]);
    EXPECT_EQ(statelessMessage["data"]["check"]["result"], "Failed");
    EXPECT_EQ(statelessMessage["data"]["check"]["reason"], reason);
    EXPECT_EQ(statelessMessage["data"]["check"]["previous"]["result"], "Passed");
    EXPECT_FALSE(statelessMessage["data"]["check"]["previous"].contains("reason"));
    EXPECT_EQ(statelessMessage["data"]["event"]["changed_fields"], nlohmann::json::array({"check.result"}));
}

// Under a sync limit, a check is promoted to the place of each rejected one and sent, so its sync flag has to be
// stored too: the table checksum counts only the checks with it.
// A promoted check that is rejected too is discarded like the others.
TEST_F(SCAEventHandlerTest, DiscardRejectedChecks_StoresTheSyncFlagOfThePromotedChecks)
{
    auto& validatorFactory = SchemaValidator::SchemaValidatorFactory::getInstance();

    if (!validatorFactory.isInitialized())
    {
        validatorFactory.initialize();
    }

    ASSERT_TRUE(validatorFactory.getValidator("wazuh-states-sca"));

    const auto database = std::make_shared<DBSync>(
                              HostType::AGENT, DbEngineType::SQLITE3, ":memory:",
                              "CREATE TABLE sca_policy (id TEXT PRIMARY KEY, name TEXT, file TEXT, description TEXT, refs TEXT);"
                              "CREATE TABLE sca_check (checksum TEXT NOT NULL, id TEXT PRIMARY KEY, policy_id TEXT, name TEXT, "
                              "description TEXT, rationale TEXT, remediation TEXT, refs TEXT, result TEXT DEFAULT 'Not run', "
                              "reason TEXT, condition TEXT, compliance TEXT, mitre TEXT, rules TEXT, "
                              "regex_type TEXT DEFAULT 'pcre2', version INTEGER NOT NULL DEFAULT 1, sync INTEGER NOT NULL DEFAULT 0);");
    const auto insert = [&database](const std::string & table, const nlohmann::json & row)
    {
        database->syncRow(SyncRowQuery::builder().table(table).data(row).build().query(), [](ReturnTypeCallback, const nlohmann::json&) {});
    };

    insert("sca_policy", {{"id", "policy1"}, {"name", "Policy"}});

    for (const auto* id :
            {"valid", "rejected1", "rejected2", "spare1", "spare2", "spare3"
            })
    {
        insert("sca_check", {{"id", id}, {"policy_id", "policy1"}, {"name", "Check"}, {"checksum", id}, {"result", "passed"},
            {"condition", "all"}, {"compliance", std::string(id) == "spare1" ? R"({"pci_dss":{"not":"a list"}})" : ""}
        });
    }

    const auto syncManager = std::make_shared<SCASyncManager>(database);
    syncManager->updateSyncLimit(3);
    syncManager->initialize();
    ASSERT_EQ(database->getConcatenatedChecksums("sca_check", "WHERE sync = 1"), "rejected1rejected2valid");

    std::vector<std::string> sent;
    const SCAEventHandler realHandler(database, nullptr, [&sent](const std::string&, Operation_t, const std::string&, const std::string & data, uint64_t)
    {
        sent.push_back(nlohmann::json::parse(data)["check"]["id"]);
        return 0;
    }, syncManager);

    realHandler.DiscardRejectedChecks({{{"id", "rejected1"}, {"policy_id", "policy1"}}, {{"id", "rejected2"}, {"policy_id", "policy1"}}});

    EXPECT_EQ(sent, (std::vector<std::string> {"spare2", "spare3"}));
    EXPECT_EQ(database->getConcatenatedChecksums("sca_check", "WHERE sync = 1"), "spare2spare3valid");
    EXPECT_EQ(database->getConcatenatedChecksums("sca_check", "WHERE id LIKE 'rejected%' OR id = 'spare1'"), "");
}

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
