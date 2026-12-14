/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "gtest/gtest.h"
#include "packages/packageLinuxDataRetriever.h"
#include <filesystem>
#include <fstream>

class SysInfoPackageLinuxParserDebTest : public ::testing::Test
{
    protected:
        std::filesystem::path m_root;

        void SetUp() override
        {
            m_root = std::filesystem::temp_directory_path() /
                     ("sysInfoPackageLinuxParserDeb_" + std::string(::testing::UnitTest::GetInstance()->current_test_info()->name()));
            std::filesystem::remove_all(m_root);
            std::filesystem::create_directories(m_root / "info");
        }

        void TearDown() override
        {
            std::filesystem::remove_all(m_root);
        }

        void writeFile(const std::filesystem::path& path, const std::string& content = "")
        {
            std::filesystem::create_directories(path.parent_path());
            std::ofstream {path} << content;
        }
};

TEST_F(SysInfoPackageLinuxParserDebTest, pythonPackagesFromListFiles)
{
    const auto site {(m_root / "site").string()};

    writeFile(site + "/dir.dist-info/METADATA");
    writeFile(site + "/dir.egg-info/PKG-INFO");
    writeFile(site + "/file.egg-info");
    writeFile(site + "/file.dist-info");
    std::filesystem::create_directories(site + "/missing.dist-info");
    std::filesystem::create_directories(site + "/missing.egg-info");
    writeFile(site + "/upper.DIST-INFO/METADATA");
    writeFile(site + "/partial.dist-infox/METADATA");
    writeFile(site + "/module.py");

    const auto lines
    {
        site + "/dir.dist-info\n" +
        site + "/dir.dist-info\n" +
        site + "/dir.dist-info/METADATA\n" +
        site + "/dir.egg-info\n" +
        site + "/file.egg-info\n" +
        site + "/file.dist-info\r\n" +
        site + "/missing.dist-info\n" +
        site + "/missing.egg-info\n" +
        site + "/absent.egg-info\n" +
        site + "/upper.DIST-INFO\n" +
        site + "/partial.dist-infox\n" +
        site + "/module.py\n"
    };
    const auto info {m_root / "info"};

    writeFile(info / "python3-foo.list", lines);
    writeFile(info / "python3-bar.list", site + "/dir.dist-info\n");
    writeFile(info / "python.list", site + "/file.dist-info\n");

    const auto skipped {site + "/skipped.dist-info"};
    writeFile(skipped + "/METADATA");

    writeFile(info / "libfoo.list", skipped + "\n");
    writeFile(info / "Python3-foo.list", skipped + "\n");
    writeFile(info / "python3-foo.LIST", skipped + "\n");
    writeFile(info / "python3-foo.list.bak", skipped + "\n");
    writeFile(info / "python3-foo.lis", skipped + "\n");
    writeFile(info / "python3\n.list", skipped + "\n");
    writeFile(info / "python3-foo.list\r", skipped + "\n");
    writeFile(info / "python3-dir.list" / "file", skipped + "\n");

    std::unordered_set<std::string> pythonPackages {"/existing/METADATA"};
    getDpkgPythonPackages(info.string(), pythonPackages);

    const std::unordered_set<std::string> expected
    {
        "/existing/METADATA",
        site + "/dir.dist-info/METADATA",
        site + "/dir.egg-info/PKG-INFO",
        site + "/file.egg-info",
        site + "/file.dist-info"
    };
    EXPECT_EQ(pythonPackages, expected);
}

TEST_F(SysInfoPackageLinuxParserDebTest, missingInfoDirectory)
{
    std::unordered_set<std::string> pythonPackages;
    getDpkgPythonPackages((m_root / "absent").string(), pythonPackages);
    EXPECT_TRUE(pythonPackages.empty());
}
