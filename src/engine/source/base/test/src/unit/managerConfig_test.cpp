// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

#include <unistd.h>

#include <base/managerConfig.hpp>

namespace fs = std::filesystem;

namespace
{
const std::string VALID_YAML = "cluster:\n"
                               "  name: \"wazuh-yml\"\n"
                               "  node_name: \"node07\"\n"
                               "  key: \"0123456789abcdef0123456789abcdef\"\n"
                               "indexer:\n"
                               "  hosts:\n"
                               "    - \"https://10.0.0.1:9200\"\n"
                               "  ssl:\n"
                               "    certificate: \"etc/certs/indexer.pem\"\n"
                               "    key: \"etc/certs/indexer-key.pem\"\n";

class ManagerConfigTest : public ::testing::Test
{
protected:
    fs::path m_home;
    // The real file lives in the fixed /etc/wazuh-manager: tests pass their own to load()/validate().
    fs::path m_file;

    void SetUp() override
    {
        m_home = fs::temp_directory_path() / ("base_managerConfig_test_" + std::to_string(::getpid()));
        m_file = m_home / "wazuh-manager.yml";
        fs::remove_all(m_home);
        fs::create_directories(m_home);
        base::managerConfig::reset();
    }

    void TearDown() override
    {
        base::managerConfig::reset();
        fs::remove_all(m_home);
    }

    void writeConfig(const std::string& text) const
    {
        std::ofstream file(m_file);
        file << text;
    }
};
} // namespace

TEST_F(ManagerConfigTest, DefaultFileIsInTheFixedConfigurationDirectory)
{
    EXPECT_EQ(base::managerConfig::filePath(), fs::path("/etc/wazuh-manager/wazuh-manager.yml"));
}

TEST_F(ManagerConfigTest, NotLoadedIsEmpty)
{
    EXPECT_FALSE(base::managerConfig::isLoaded());
    EXPECT_TRUE(base::managerConfig::sectionJson("indexer").empty());

    const auto [clusterName, nodeName] = base::managerConfig::clusterNames();
    EXPECT_TRUE(clusterName.empty());
    EXPECT_TRUE(nodeName.empty());
}

TEST_F(ManagerConfigTest, LoadsSectionsFromHome)
{
    writeConfig(VALID_YAML);

    // The certificate files do not exist: a normal start does not require them (only -t does).
    ASSERT_NO_THROW(base::managerConfig::load(m_home, m_file));
    EXPECT_TRUE(base::managerConfig::isLoaded());

    const auto indexer = base::managerConfig::sectionJson("indexer");
    EXPECT_NE(indexer.find("\"hosts\":[\"https://10.0.0.1:9200\"]"), std::string::npos) << indexer;
    EXPECT_NE(indexer.find("\"certificate\":\"etc/certs/indexer.pem\""), std::string::npos) << indexer;

    const auto [clusterName, nodeName] = base::managerConfig::clusterNames();
    EXPECT_EQ(clusterName, "wazuh-yml");
    EXPECT_EQ(nodeName, "node07");

    // Sections the schema defines are always present (defaults applied); unknown ones are not.
    EXPECT_NE(base::managerConfig::sectionJson("logging").find("\"log_format\""), std::string::npos);
    EXPECT_TRUE(base::managerConfig::sectionJson("no-such-section").empty());
}

TEST_F(ManagerConfigTest, ValidateReportsPointer)
{
    writeConfig(VALID_YAML + "vulnerability-detection:\n  pageSize: 0\n");

    auto error = base::managerConfig::validate(m_home, m_file);
    ASSERT_TRUE(error.has_value());
    EXPECT_EQ(error->rfind("/vulnerability-detection/pageSize", 0), 0u) << *error;

    // Valid document, but -t also requires the referenced certificate files to exist (the first one
    // checked is the remoted HTTPS certificate). Named relative here, so it resolves against the home
    // instead of the build host's real /etc/wazuh-manager/certs the schema default points at.
    writeConfig(VALID_YAML
                + "remote:\n  https:\n    certificate: \"etc/certs/remoted.pem\"\n"
                  "    key: \"etc/certs/remoted-key.pem\"\n");
    error = base::managerConfig::validate(m_home, m_file);
    ASSERT_TRUE(error.has_value());
    EXPECT_NE(error->find("file not found"), std::string::npos) << *error;
    EXPECT_NE(error->find((m_home / "etc/certs/remoted.pem").string()), std::string::npos) << *error;
    EXPECT_EQ(error->rfind("/remote/https/certificate", 0), 0u) << *error;

    // load() succeeds on the same document and validate() does not touch what is loaded.
    ASSERT_NO_THROW(base::managerConfig::load(m_home, m_file));
    EXPECT_TRUE(base::managerConfig::isLoaded());
}

TEST_F(ManagerConfigTest, LoadMissingFileThrows)
{
    EXPECT_THROW(base::managerConfig::load(m_home, m_file), std::runtime_error);
    EXPECT_FALSE(base::managerConfig::isLoaded());

    const auto error = base::managerConfig::validate(m_home, m_file);
    ASSERT_TRUE(error.has_value());
}

TEST_F(ManagerConfigTest, LogFormatDefault)
{
    // No logging section: the schema default ["plain"] applies
    writeConfig(VALID_YAML);
    ASSERT_NO_THROW(base::managerConfig::load(m_home, m_file));

    const auto format = base::managerConfig::logFormat();
    EXPECT_TRUE(format.plain);
    EXPECT_FALSE(format.json);
}

TEST_F(ManagerConfigTest, LogFormatJsonOnly)
{
    writeConfig(VALID_YAML + "logging:\n  log_format: [\"json\"]\n");
    ASSERT_NO_THROW(base::managerConfig::load(m_home, m_file));

    const auto format = base::managerConfig::logFormat();
    EXPECT_FALSE(format.plain);
    EXPECT_TRUE(format.json);
}

TEST_F(ManagerConfigTest, LogFormatBoth)
{
    writeConfig(VALID_YAML + "logging:\n  log_format: [\"json\", \"plain\"]\n");
    ASSERT_NO_THROW(base::managerConfig::load(m_home, m_file));

    const auto format = base::managerConfig::logFormat();
    EXPECT_TRUE(format.plain);
    EXPECT_TRUE(format.json);
}

TEST_F(ManagerConfigTest, LogFormatInvalid)
{
    // The schema only accepts plain/json: an unknown format makes load() fail, and without a document the
    // default {plain} is answered.
    writeConfig(VALID_YAML + "logging:\n  log_format: [\"syslog\"]\n");
    EXPECT_THROW(base::managerConfig::load(m_home, m_file), std::runtime_error);

    const auto format = base::managerConfig::logFormat();
    EXPECT_TRUE(format.plain);
    EXPECT_FALSE(format.json);
}

TEST_F(ManagerConfigTest, LogFormatNoSection)
{
    // Nothing loaded (standalone mode): no document, no section
    ASSERT_FALSE(base::managerConfig::isLoaded());

    const auto format = base::managerConfig::logFormat();
    EXPECT_TRUE(format.plain);
    EXPECT_FALSE(format.json);
}
