/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "safe_file_reader.hpp"
#include "gtest/gtest.h"
#include "windows_owner_helper.hpp"
#include <filesystem>
#include <fstream>

namespace
{
    class SafeFileReaderWindowsTest : public ::testing::Test
    {
        protected:
            std::filesystem::path m_dir;
            std::string m_file;

            void SetUp() override
            {
                m_dir = std::filesystem::temp_directory_path() / "wazuh_safe_file_reader_test";
                std::filesystem::remove_all(m_dir);
                std::filesystem::create_directories(m_dir);
                m_file = (m_dir / "manifest.json").string();
                std::ofstream(m_file, std::ios::binary) << R"({"name":"test"})";
            }

            void TearDown() override
            {
                std::filesystem::remove_all(m_dir);
            }

            static browser_extensions::ProfileOwner owner(const std::string& sid)
            {
                browser_extensions::ProfileOwner profileOwner;
                profileOwner.sid = sid;
                return profileOwner;
            }
    };
}

TEST_F(SafeFileReaderWindowsTest, ReadsFileOwnedByTheProfileAccount)
{
    std::string content;
    EXPECT_TRUE(browser_extensions::readRegularFile(m_file, content, owner(fixtureOwnerSid(m_file))));
    EXPECT_EQ(content, R"({"name":"test"})");
}

TEST_F(SafeFileReaderWindowsTest, DoesNotReadFileOwnedByAnotherAccount)
{
    std::string content {"previous"};
    EXPECT_FALSE(browser_extensions::readRegularFile(m_file, content, owner(OTHER_ACCOUNT_SID)));
    EXPECT_TRUE(content.empty());
}

TEST_F(SafeFileReaderWindowsTest, DoesNotReadWithoutProfileAccount)
{
    std::string content;
    EXPECT_FALSE(browser_extensions::readRegularFile(m_file, content, owner("")));
}

TEST_F(SafeFileReaderWindowsTest, AdministratorMembershipOnlyCountsForAdministratorsOwnedFiles)
{
    int lookups {0};
    auto profileOwner = owner(OTHER_ACCOUNT_SID);
    profileOwner.administrator = [&lookups]()
    {
        ++lookups;
        return true;
    };

    // The membership is looked up only when the file is owned by the Administrators group
    const bool administratorsOwned {fixtureOwnerSid(m_file) == "S-1-5-32-544"};
    std::string content;
    EXPECT_EQ(browser_extensions::readRegularFile(m_file, content, profileOwner), administratorsOwned);
    EXPECT_EQ(lookups, administratorsOwned ? 1 : 0);

    // An own file needs no lookup
    profileOwner.sid = fixtureOwnerSid(m_file);
    lookups = 0;
    EXPECT_TRUE(browser_extensions::readRegularFile(m_file, content, profileOwner));
    EXPECT_EQ(lookups, 0);
}

TEST_F(SafeFileReaderWindowsTest, DoesNotReadDirectory)
{
    std::string content;
    EXPECT_FALSE(browser_extensions::readRegularFile(m_dir.string(), content, owner(fixtureOwnerSid(m_dir.string()))));
}

TEST_F(SafeFileReaderWindowsTest, DoesNotReadFileOverTheSizeLimit)
{
    const auto big {(m_dir / "big.json").string()};
    std::ofstream(big, std::ios::binary) << std::string(browser_extensions::MAX_PROFILE_FILE_SIZE + 1, 'x');

    std::string content;
    EXPECT_FALSE(browser_extensions::readRegularFile(big, content, owner(fixtureOwnerSid(big))));
    EXPECT_TRUE(content.empty());
}

TEST_F(SafeFileReaderWindowsTest, DoesNotFollowFileLink)
{
    const auto link {(m_dir / "link.json").string()};

    // 0x2 is SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE, honored where developer mode is on
    if (!CreateSymbolicLinkA(link.c_str(), m_file.c_str(), 0x2) ||
            (GetFileAttributesA(link.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
    {
        GTEST_SKIP() << "File links cannot be created here";
    }

    // Make sure the link resolves to the file here, so refusing it is due to the check
    std::string viaLink;

    if (!(std::ifstream(link, std::ios::binary) >> viaLink) || viaLink != R"({"name":"test"})")
    {
        GTEST_SKIP() << "File links are not followed here";
    }

    std::string content;
    EXPECT_FALSE(browser_extensions::readRegularFile(link, content, owner(fixtureOwnerSid(link))));
    EXPECT_TRUE(content.empty());
}

TEST_F(SafeFileReaderWindowsTest, LinkedDirectoryIsNotPlain)
{
    const auto target {m_dir / "target"};
    const auto link {(m_dir / "linked").string()};
    std::filesystem::create_directories(target);
    EXPECT_TRUE(browser_extensions::isPlainDirectory(target.string()));

    if (!CreateSymbolicLinkA(link.c_str(), target.string().c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY | 0x2) ||
            (GetFileAttributesA(link.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
    {
        GTEST_SKIP() << "Directory links cannot be created here";
    }

    EXPECT_FALSE(browser_extensions::isPlainDirectory(link));
    std::filesystem::remove(link);
}
