/*
 * Wazuh SCA
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <gtest/gtest.h>
#include <gmock/gmock.h>

#include <sca_recovery_utils.hpp>
#include <mock_dbsync.hpp>

class SCARecoveryUtilsTest : public ::testing::Test
{
    protected:
        void SetUp() override {}
        void TearDown() override {}
};

// Tests for escapeSqlString
TEST_F(SCARecoveryUtilsTest, EscapeSqlStringNoQuotes)
{
    auto result = sca::recovery::escapeSqlString("normal_string");
    EXPECT_EQ(result, "normal_string");
}

TEST_F(SCARecoveryUtilsTest, EscapeSqlStringSingleQuote)
{
    auto result = sca::recovery::escapeSqlString("test'value");
    EXPECT_EQ(result, "test''value");
}

TEST_F(SCARecoveryUtilsTest, EscapeSqlStringMultipleQuotes)
{
    auto result = sca::recovery::escapeSqlString("test'value'with'quotes");
    EXPECT_EQ(result, "test''value''with''quotes");
}

TEST_F(SCARecoveryUtilsTest, EscapeSqlStringEmptyString)
{
    auto result = sca::recovery::escapeSqlString("");
    EXPECT_EQ(result, "");
}

TEST_F(SCARecoveryUtilsTest, EscapeSqlStringOnlyQuote)
{
    auto result = sca::recovery::escapeSqlString("'");
    EXPECT_EQ(result, "''");
}

// The recovery path reads the same dumped columns as the delta path, so it decodes them the same way.
TEST_F(SCARecoveryUtilsTest, StringToJsonArraySerialisedJsonArray)
{
    const nlohmann::json references = nlohmann::json::array(
    {
        "https://www.freedesktop.org/wiki/Software/systemd/APIFileSystems/",
        "https://www.freedesktop.org/software/systemd/man/systemd-fstab-generator.html"
    });

    EXPECT_EQ(sca::recovery::stringToJsonArray(references.dump()), references);
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArraySerialisedJsonArrayKeepsBackslashesAndCommas)
{
    const nlohmann::json rules = nlohmann::json::array(
    {
        "d:/etc/modprobe.d -> r:.*\\.conf -> r:blacklist\\t*\\s*squashfs",
        "f:/etc/security/limits.conf -> r:^\\s*\\*\\s+hard\\s+core\\s+0, tail"
    });

    EXPECT_EQ(sca::recovery::stringToJsonArray(rules.dump()), rules);
}

// A row the decoder cannot parse must not abort the caller: synchronizeDatabaseSnapshot() builds
// these messages after notifyDataClean() has already emptied the index, and its only handler wraps
// the whole loop, so an escaping exception would leave wazuh-states-sca empty for the cycle.
TEST_F(SCARecoveryUtilsTest, StringToJsonArrayNumberOverflowFallsBackInsteadOfThrowing)
{
    EXPECT_NO_THROW(sca::recovery::stringToJsonArray("1e999"));
    EXPECT_EQ(sca::recovery::stringToJsonArray("1e999"), nlohmann::json::array({"1e999"}));

    nlohmann::json check = {{"id", "31006"}, {"refs", "1e999"}, {"rules", "[1e999]"}};

    EXPECT_NO_THROW(sca::recovery::normalizeCheckForStateful(check));
}

TEST_F(SCARecoveryUtilsTest, NormalizeCheckForStatefulSerialisedRefsAndRules)
{
    const nlohmann::json references = nlohmann::json::array({"http://tldp.org/HOWTO/LVM-HOWTO/"});
    const nlohmann::json rules = nlohmann::json::array({"c:findmnt -kn /tmp -> r:\\s*/tmp\\s"});

    nlohmann::json check = {{"id", "31006"}, {"refs", references.dump()}, {"rules", rules.dump()}};

    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_EQ(check["references"], references);
    EXPECT_EQ(check["rules"], rules);
}

TEST_F(SCARecoveryUtilsTest, NormalizePolicyForStatefulSerialisedRefs)
{
    const nlohmann::json references = nlohmann::json::array({"https://www.cisecurity.org/cis-benchmarks/"});

    nlohmann::json policy = {{"id", "cis_amazon_linux_2023"}, {"refs", references.dump()}};

    sca::recovery::normalizePolicyForStateful(policy);

    EXPECT_EQ(policy["references"], references);
}

// Tests for stringToJsonArray
TEST_F(SCARecoveryUtilsTest, StringToJsonArrayEmptyString)
{
    auto result = sca::recovery::stringToJsonArray("");
    EXPECT_TRUE(result.is_array());
    EXPECT_TRUE(result.empty());
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArraySingleValue)
{
    auto result = sca::recovery::stringToJsonArray("value1");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 1);
    EXPECT_EQ(result[0], "value1");
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArrayMultipleValues)
{
    auto result = sca::recovery::stringToJsonArray("value1,value2,value3");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 3);
    EXPECT_EQ(result[0], "value1");
    EXPECT_EQ(result[1], "value2");
    EXPECT_EQ(result[2], "value3");
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArrayWithSpaces)
{
    auto result = sca::recovery::stringToJsonArray("  value1  , value2 ,  value3  ");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 3);
    EXPECT_EQ(result[0], "value1");
    EXPECT_EQ(result[1], "value2");
    EXPECT_EQ(result[2], "value3");
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArrayWithEmptyTokens)
{
    auto result = sca::recovery::stringToJsonArray("value1,,value3");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 2);
    EXPECT_EQ(result[0], "value1");
    EXPECT_EQ(result[1], "value3");
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArrayWithNewlines)
{
    auto result = sca::recovery::stringToJsonArray("value1\n,value2\n,value3");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 3);
    EXPECT_EQ(result[0], "value1");
    EXPECT_EQ(result[1], "value2");
    EXPECT_EQ(result[2], "value3");
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArrayWithCarriageReturns)
{
    auto result = sca::recovery::stringToJsonArray("value1\r,value2\r,value3\r");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 3);
    EXPECT_EQ(result[0], "value1");
    EXPECT_EQ(result[1], "value2");
    EXPECT_EQ(result[2], "value3");
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArrayWithMixedWhitespace)
{
    auto result = sca::recovery::stringToJsonArray(" \t\n\rvalue1\r\n\t ,  \nvalue2\v\f  , value3  ");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 3);
    EXPECT_EQ(result[0], "value1");
    EXPECT_EQ(result[1], "value2");
    EXPECT_EQ(result[2], "value3");
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArrayWithOnlyWhitespaceTokens)
{
    auto result = sca::recovery::stringToJsonArray("value1, \t\n\r ,value2");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 2);
    EXPECT_EQ(result[0], "value1");
    EXPECT_EQ(result[1], "value2");
}

TEST_F(SCARecoveryUtilsTest, StringToJsonArrayWithCRLF)
{
    // Windows-style line endings
    auto result = sca::recovery::stringToJsonArray("value1\r\n,value2\r\n,value3");
    EXPECT_TRUE(result.is_array());
    EXPECT_EQ(result.size(), 3);
    EXPECT_EQ(result[0], "value1");
    EXPECT_EQ(result[1], "value2");
    EXPECT_EQ(result[2], "value3");
}

// Tests for normalizeCheckForStateful
TEST_F(SCARecoveryUtilsTest, NormalizeCheckConvertRefs)
{
    nlohmann::json check = {{"refs", "ref1,ref2"}, {"id", "123"}};
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_FALSE(check.contains("refs"));
    EXPECT_TRUE(check.contains("references"));
    EXPECT_EQ(check["references"].size(), 2);
    EXPECT_EQ(check["references"][0], "ref1");
    EXPECT_EQ(check["references"][1], "ref2");
}

TEST_F(SCARecoveryUtilsTest, NormalizeCheckConvertCompliance)
{
    nlohmann::json check = {{"compliance", R"({"pci_dss":["7.1"]})"}, {"id", "123"}};
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_TRUE(check.contains("compliance"));
    EXPECT_TRUE(check["compliance"].is_object());
    EXPECT_EQ(check["compliance"]["pci_dss"], nlohmann::json({"7.1"}));
}

TEST_F(SCARecoveryUtilsTest, NormalizeCheckInvalidComplianceJson)
{
    nlohmann::json check = {{"compliance", "not valid json"}, {"id", "123"}};
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_FALSE(check.contains("compliance"));
}

TEST_F(SCARecoveryUtilsTest, NormalizeCheckConvertMitre)
{
    nlohmann::json check = {{"mitre", R"({"tactic":{"id":["TA0005"],"name":["Stealth"]},"technique":{"id":["T1548"],"name":["Abuse Elevation Control Mechanism"]},"subtechnique":{"id":["T1548.001"],"name":["Setuid and Setgid"]}})"}, {"id", "123"}};
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_TRUE(check.contains("mitre"));
    EXPECT_TRUE(check["mitre"].is_object());
    EXPECT_EQ(check["mitre"]["tactic"]["id"], nlohmann::json({"TA0005"}));
    EXPECT_EQ(check["mitre"]["tactic"]["name"], nlohmann::json({"Stealth"}));
    EXPECT_EQ(check["mitre"]["technique"]["id"], nlohmann::json({"T1548"}));
    EXPECT_EQ(check["mitre"]["technique"]["name"], nlohmann::json({"Abuse Elevation Control Mechanism"}));
    EXPECT_EQ(check["mitre"]["subtechnique"]["id"], nlohmann::json({"T1548.001"}));
    EXPECT_EQ(check["mitre"]["subtechnique"]["name"], nlohmann::json({"Setuid and Setgid"}));
}

TEST_F(SCARecoveryUtilsTest, NormalizeCheckInvalidMitreJson)
{
    nlohmann::json check = {{"mitre", "not valid json"}, {"id", "123"}};
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_FALSE(check.contains("mitre"));
}

TEST_F(SCARecoveryUtilsTest, NormalizeCheckConvertRules)
{
    nlohmann::json check = {{"rules", "rule1,rule2,rule3"}, {"id", "123"}};
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_TRUE(check.contains("rules"));
    EXPECT_EQ(check["rules"].size(), 3);
}

TEST_F(SCARecoveryUtilsTest, NormalizeCheckRemovePolicyId)
{
    nlohmann::json check = {{"policy_id", "policy1"}, {"id", "123"}};
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_FALSE(check.contains("policy_id"));
}

TEST_F(SCARecoveryUtilsTest, NormalizeCheckAllTransformations)
{
    nlohmann::json check =
    {
        {"refs", "ref1,ref2"},
        {"compliance", R"({"pci_dss":["7.1"]})"},
        {"mitre", R"({"tactic":{"id":["TA0005"],"name":["Stealth"]},"technique":{"id":["T1548"],"name":["Abuse Elevation Control Mechanism"]},"subtechnique":{"id":["T1548.001"],"name":["Setuid and Setgid"]}})"},
        {"rules", "rule1"},
        {"policy_id", "policy1"},
        {"id", "123"},
        {"name", "Test Check"}
    };
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_FALSE(check.contains("refs"));
    EXPECT_TRUE(check.contains("references"));
    EXPECT_FALSE(check.contains("policy_id"));
    EXPECT_TRUE(check.contains("id"));
    EXPECT_TRUE(check.contains("name"));
    EXPECT_TRUE(check["compliance"].is_object());
    EXPECT_TRUE(check["mitre"].is_object());
}

// Tests for normalizePolicyForStateful
TEST_F(SCARecoveryUtilsTest, NormalizePolicyConvertRefs)
{
    nlohmann::json policy = {{"refs", "ref1,ref2"}, {"id", "policy1"}};
    sca::recovery::normalizePolicyForStateful(policy);

    EXPECT_FALSE(policy.contains("refs"));
    EXPECT_TRUE(policy.contains("references"));
    EXPECT_EQ(policy["references"].size(), 2);
}

TEST_F(SCARecoveryUtilsTest, NormalizePolicyNoRefs)
{
    nlohmann::json policy = {{"id", "policy1"}, {"name", "Test Policy"}};
    sca::recovery::normalizePolicyForStateful(policy);

    EXPECT_FALSE(policy.contains("refs"));
    EXPECT_FALSE(policy.contains("references"));
    EXPECT_TRUE(policy.contains("id"));
    EXPECT_TRUE(policy.contains("name"));
}

// Tests for getPolicyById
TEST_F(SCARecoveryUtilsTest, GetPolicyByIdNullDbSync)
{
    auto result = sca::recovery::getPolicyById("policy1", nullptr);
    EXPECT_TRUE(result.empty());
}

TEST_F(SCARecoveryUtilsTest, GetPolicyByIdFound)
{
    auto mockDBSync = std::make_shared<MockDBSync>();

    EXPECT_CALL(*mockDBSync, selectRows(::testing::_, ::testing::_))
    .WillOnce(::testing::Invoke([](const nlohmann::json& /* query */,
                                   std::function<void(ReturnTypeCallback, const nlohmann::json&)> callback)
    {
        nlohmann::json policy =
        {
            {"id", "policy1"},
            {"name", "Test Policy"},
            {"description", "A test policy"},
            {"file", "/path/to/policy.yml"},
            {"refs", "ref1"}
        };
        callback(SELECTED, policy);
    }));

    auto result = sca::recovery::getPolicyById("policy1", mockDBSync);

    EXPECT_FALSE(result.empty());
    EXPECT_EQ(result["id"], "policy1");
    EXPECT_EQ(result["name"], "Test Policy");
}

TEST_F(SCARecoveryUtilsTest, GetPolicyByIdNotFound)
{
    auto mockDBSync = std::make_shared<MockDBSync>();

    EXPECT_CALL(*mockDBSync, selectRows(::testing::_, ::testing::_))
    .WillOnce(::testing::Return());

    auto result = sca::recovery::getPolicyById("nonexistent", mockDBSync);
    EXPECT_TRUE(result.empty());
}

// Tests for buildStatefulMessage
TEST_F(SCARecoveryUtilsTest, BuildStatefulMessageBasic)
{
    nlohmann::json check =
    {
        {"id", "check1"},
        {"checksum", "abc123"},
        {"version", 5},
        {"name", "Test Check"}
    };
    nlohmann::json policy =
    {
        {"id", "policy1"},
        {"name", "Test Policy"}
    };

    auto result = sca::recovery::buildStatefulMessage(check, policy);

    // Verify structure
    EXPECT_TRUE(result.contains("checksum"));
    EXPECT_TRUE(result.contains("check"));
    EXPECT_TRUE(result.contains("policy"));
    EXPECT_TRUE(result.contains("state"));

    // Verify checksum restructuring
    EXPECT_TRUE(result["checksum"].contains("hash"));
    EXPECT_TRUE(result["checksum"]["hash"].contains("sha1"));
    EXPECT_EQ(result["checksum"]["hash"]["sha1"], "abc123");

    // Verify state
    EXPECT_TRUE(result["state"].contains("modified_at"));
    EXPECT_TRUE(result["state"].contains("document_version"));
    EXPECT_EQ(result["state"]["document_version"], 5);

    // Verify check doesn't have checksum or version anymore
    EXPECT_FALSE(result["check"].contains("checksum"));
    EXPECT_FALSE(result["check"].contains("version"));
}

TEST_F(SCARecoveryUtilsTest, BuildStatefulMessageWithNormalization)
{
    nlohmann::json check =
    {
        {"id", "check1"},
        {"checksum", "abc123"},
        {"version", 1},
        {"refs", "ref1,ref2"},
        {"compliance", R"({"pci_dss":["7.1"]})"},
        {"mitre", R"({"tactic":{"id":["TA0005"],"name":["Stealth"]},"technique":{"id":["T1548"],"name":["Abuse Elevation Control Mechanism"]}})"},
        {"rules", "rule1"},
        {"policy_id", "policy1"}
    };
    nlohmann::json policy =
    {
        {"id", "policy1"},
        {"refs", "policy_ref1"}
    };

    auto result = sca::recovery::buildStatefulMessage(check, policy);

    // Verify check normalization
    EXPECT_FALSE(result["check"].contains("refs"));
    EXPECT_TRUE(result["check"].contains("references"));
    EXPECT_FALSE(result["check"].contains("policy_id"));
    EXPECT_TRUE(result["check"]["mitre"].is_object());
    EXPECT_EQ(result["check"]["mitre"]["tactic"]["id"], nlohmann::json({"TA0005"}));
    EXPECT_EQ(result["check"]["mitre"]["tactic"]["name"], nlohmann::json({"Stealth"}));
    EXPECT_EQ(result["check"]["mitre"]["technique"]["id"], nlohmann::json({"T1548"}));
    EXPECT_EQ(result["check"]["mitre"]["technique"]["name"], nlohmann::json({"Abuse Elevation Control Mechanism"}));

    // Verify policy normalization
    EXPECT_FALSE(result["policy"].contains("refs"));
    EXPECT_TRUE(result["policy"].contains("references"));
}

TEST_F(SCARecoveryUtilsTest, BuildStatefulMessageEmptyChecksum)
{
    nlohmann::json check =
    {
        {"id", "check1"},
        {"checksum", ""},
        {"version", 1}
    };
    nlohmann::json policy = {{"id", "policy1"}};

    auto result = sca::recovery::buildStatefulMessage(check, policy);

    // Empty checksum should result in empty checksum object
    EXPECT_TRUE(result["checksum"].empty());
}

TEST_F(SCARecoveryUtilsTest, BuildStatefulMessageNoVersion)
{
    nlohmann::json check =
    {
        {"id", "check1"},
        {"checksum", "abc123"}
    };
    nlohmann::json policy = {{"id", "policy1"}};

    auto result = sca::recovery::buildStatefulMessage(check, policy);

    // State should still have modified_at but no document_version
    EXPECT_TRUE(result["state"].contains("modified_at"));
    EXPECT_FALSE(result["state"].contains("document_version"));
}

TEST_F(SCARecoveryUtilsTest, BuildStatefulMessageDropsAnEmptyReason)
{
    nlohmann::json check =
    {
        {"id", "check1"},
        {"checksum", "abc123"},
        {"result", "Passed"},
        {"reason", ""},
        {"version", 1}
    };
    nlohmann::json policy = {{"id", "policy1"}};

    auto result = sca::recovery::buildStatefulMessage(check, policy);

    EXPECT_FALSE(result["check"].contains("reason"));
}

TEST_F(SCARecoveryUtilsTest, BuildStatefulMessageKeepsAPopulatedReason)
{
    const std::string reason = "Path '/etc/modprobe.d/' does not exist";

    nlohmann::json check =
    {
        {"id", "check1"},
        {"checksum", "abc123"},
        {"result", "Not applicable"},
        {"reason", reason},
        {"version", 1}
    };
    nlohmann::json policy = {{"id", "policy1"}};

    auto result = sca::recovery::buildStatefulMessage(check, policy);

    EXPECT_EQ(result["check"]["reason"], reason);
}

TEST_F(SCARecoveryUtilsTest, BuildStatefulMessageSanitizesAnUndecodableReason)
{
    nlohmann::json check =
    {
        {"id", "check1"},
        {"checksum", "abc123"},
        {"result", "Not applicable"},
        {"reason", "Path '/tmp/\xff\xfe' does not exist"},
        {"version", 1}
    };
    nlohmann::json policy = {{"id", "policy1"}};

    auto result = sca::recovery::buildStatefulMessage(check, policy);

    EXPECT_EQ(result["check"]["reason"], "Path '/tmp/\?\?' does not exist");
    EXPECT_NO_THROW(result.dump());
}

TEST_F(SCARecoveryUtilsTest, BuildStatefulMessageCapsAnOversizedReason)
{
    nlohmann::json check =
    {
        {"id", "check1"},
        {"checksum", "abc123"},
        {"result", "Not applicable"},
        {"reason", std::string(2000, 'x')},
        {"version", 1}
    };
    nlohmann::json policy = {{"id", "policy1"}};

    auto result = sca::recovery::buildStatefulMessage(check, policy);

    const auto reason = result["check"]["reason"].get<std::string>();
    EXPECT_EQ(reason.size(), 1024U);
    EXPECT_EQ(reason.substr(reason.size() - 12), "\n[truncated]");
}

// A mitre key that is not an object is dropped, as in the delta events: the index schema rejects the whole
// check otherwise.
TEST_F(SCARecoveryUtilsTest, NormalizeCheckDropsNonObjectMitreKeys)
{
    nlohmann::json check = {{"mitre", R"({"tactic":["TA0005"],"technique":{"id":["T1548"],"name":"not a list"}})"}};
    sca::recovery::normalizeCheckForStateful(check);

    ASSERT_TRUE(check.contains("mitre"));
    EXPECT_EQ(check["mitre"], nlohmann::json::parse(R"({"technique":{"id":["T1548"]}})"));

    check = {{"mitre", R"({"tactic":["TA0005"]})"}};
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_FALSE(check.contains("mitre"));
}

// Metadata that the policy file does not have is stored empty, and is left out of the message.
TEST_F(SCARecoveryUtilsTest, NormalizeCheckDropsEmptyMetadata)
{
    nlohmann::json check = {{"id", "1"}, {"description", ""}, {"rationale", ""}, {"remediation", ""}, {"refs", ""},
        {"compliance", ""}, {"mitre", ""}
    };
    sca::recovery::normalizeCheckForStateful(check);

    EXPECT_EQ(check, nlohmann::json({{"id", "1"}}));
}
