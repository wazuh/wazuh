/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "sysInfoPackagesPacman_test.hpp"

using testing::_;
using testing::Return;
using testing::Throw;

namespace
{
    // A desc file as pacman writes it: a %KEY% line, its values, an empty line.
    std::string desc(const std::vector<std::pair<std::string, std::vector<std::string>>>& sections)
    {
        std::string text;

        for (const auto& [key, values] : sections)
        {
            text += "%" + key + "%\n";

            for (const auto& value : values)
            {
                text += value + "\n";
            }

            text += "\n";
        }

        return text;
    }

    const auto BASH
    {
        desc({{"NAME", {"bash"}},
            {"VERSION", {"5.3.20-1"}},
            {"BASE", {"bash"}},
            {"DESC", {"The GNU Bourne Again shell"}},
            {"URL", {"https://www.gnu.org/software/bash/bash.html"}},
            {"ARCH", {"x86_64"}},
            {"BUILDDATE", {"1790000000"}},
            {"INSTALLDATE", {"1790118920"}},
            {"PACKAGER", {"Someone <someone@example.org>"}},
            {"SIZE", {"10055840"}},
            {"REASON", {"1"}},
            {"LICENSE", {"GPL-3.0-or-later"}},
            {"VALIDATION", {"pgp"}},
            {"DEPENDS", {"readline", "glibc", "ncurses"}}})
    };

    std::string minimal(const std::string& name, const std::string& version)
    {
        return desc({{"NAME", {name}}, {"VERSION", {version}}, {"ARCH", {"any"}}});
    }
}

TEST_F(PacmanTest, fullDescGivesEveryField)
{
    givenDatabase({{"bash-5.3.20-1", BASH}});

    const auto found = packages();

    ASSERT_EQ(1u, found.size());
    const nlohmann::json expected
    {
        {"name", "bash"},
        {"version_", "5.3.20-1"},
        {"architecture", "x86_64"},
        {"type", "pacman"},
        {"vendor", "Arch Linux"},
        {"installed", "2026-09-22T23:15:20.000Z"},
        {"size", 10055840},
        {"description", "The GNU Bourne Again shell"},
        {"category", UNKNOWN_VALUE},
        {"source", UNKNOWN_VALUE},
        {"path", UNKNOWN_VALUE},
        {"priority", UNKNOWN_VALUE},
        {"multiarch", UNKNOWN_VALUE}
    };
    EXPECT_EQ(expected, found.at(0));
    EXPECT_TRUE(found.at(0).at("size").is_number_integer());
}

TEST_F(PacmanTest, groupsAreJoinedWithComma)
{
    givenDatabase({{"xorg-server-21.1.20-1", desc({{"NAME", {"xorg-server"}}, {"VERSION", {"21.1.20-1"}}, {"GROUPS", {"base-devel", "xorg"}}})}});

    const auto found = packages();

    ASSERT_EQ(1u, found.size());
    EXPECT_EQ("base-devel,xorg", found.at(0).at("category"));
}

TEST_F(PacmanTest, missingInstallDateAndSize)
{
    givenDatabase({{"a-1-1", minimal("a", "1-1")},
        {"b-1-1", desc({{"NAME", {"b"}}, {"VERSION", {"1-1"}}, {"INSTALLDATE", {"x"}}, {"SIZE", {"y"}}})}});

    const auto found = packages();

    ASSERT_EQ(2u, found.size());

    for (const auto& package : found)
    {
        EXPECT_EQ(UNKNOWN_VALUE, package.at("installed").get<std::string>()) << package.at("name");
        EXPECT_EQ(0, package.at("size")) << package.at("name");
        EXPECT_EQ(UNKNOWN_VALUE, package.at("description").get<std::string>()) << package.at("name");
    }
}

TEST_F(PacmanTest, epochIsKeptInTheVersion)
{
    givenDatabase({{"a-1:2.3-4", minimal("a", "1:2.3-4")}});

    const auto found = packages();

    ASSERT_EQ(1u, found.size());
    EXPECT_EQ("1:2.3-4", found.at(0).at("version_"));
}

TEST_F(PacmanTest, descWithoutNameOrVersionIsSkipped)
{
    givenDatabase({{"no-name-1-1", desc({{"VERSION", {"1-1"}}})},
        {"no-version-1-1", desc({{"NAME", {"no-version"}}})}});

    EXPECT_TRUE(packages().empty());
}

TEST_F(PacmanTest, onlyPackageFoldersWithARegularDescAreRead)
{
    givenDatabase({{"ALPM_DB_VERSION", ""}, {"a-1-1", minimal("a", "1-1")}, {"b-1-1", minimal("b", "1-1")}, {"c-1-1", minimal("c", "1-1")}});
    EXPECT_CALL(*mockFileSystem, is_directory(m_localDb / "ALPM_DB_VERSION")).WillRepeatedly(Return(false));
    EXPECT_CALL(*mockFileSystem, is_regular_file(m_localDb / "b-1-1" / "desc")).WillRepeatedly(Return(false));
    EXPECT_CALL(*mockFileSystem, is_regular_file(m_localDb / "c-1-1" / "desc")).WillRepeatedly(Return(false));

    const auto found = packages();

    ASSERT_EQ(1u, found.size());
    EXPECT_EQ("a", found.at(0).at("name"));
}

TEST_F(PacmanTest, aBadEntryDoesNotStopTheOthers)
{
    givenDatabase({{"a-1-1", minimal("a", "1-1")}, {"b-1-1", minimal("b", "1-1")}, {"c-1-1", minimal("c", "1-1")}});
    EXPECT_CALL(*mockFileIO, readLineByLine(m_localDb / "b-1-1" / "desc", _)).WillRepeatedly(Throw(std::runtime_error("unreadable")));

    const auto found = packages();

    ASSERT_EQ(2u, found.size());
    EXPECT_EQ("a", found.at(0).at("name"));
    EXPECT_EQ("c", found.at(1).at("name"));
}

TEST_F(PacmanTest, anUnreadableDatabaseReportsNothing)
{
    EXPECT_CALL(*mockFileSystem, list_directory(m_localDb)).WillRepeatedly(Throw(std::runtime_error("no access")));

    std::vector<nlohmann::json> found;
    EXPECT_NO_THROW(pacman->getPackages(m_localDb, [&found](nlohmann::json & package)
    {
        found.push_back(package);
    }));
    EXPECT_TRUE(found.empty());
}
