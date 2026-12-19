/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _PACMAN_TEST_HPP
#define _PACMAN_TEST_HPP

#include "gtest/gtest.h"
#include "gmock/gmock.h"
#include "packagesPacman.hpp"
#include "json.hpp"
#include <filesystem>
#include <map>
#include <sstream>
#include <ifile_io_utils.hpp>
#include <ifilesystem_wrapper.hpp>
#include <mock_filesystem_wrapper.hpp>

class MockPacmanFileIO : public IFileIOUtils
{
    public:
        MOCK_METHOD(void, readLineByLine, (const std::filesystem::path& filePath, const std::function<bool(const std::string&)>& callback), (const, override));
        MOCK_METHOD(std::string, getFileContent, (const std::string& filePath), (const, override));
        MOCK_METHOD(std::vector<char>, getBinaryContent, (const std::string& filePath), (const, override));
        MOCK_METHOD(RegularFileStatus, getRegularFileContent, (const std::filesystem::path& filePath, bool followSymlinks, std::string& content), (const, override));
        MOCK_METHOD(RegularFileStatus, readRegularFileLineByLine, (const std::filesystem::path& filePath, bool followSymlinks, const std::function<bool(const std::string&)>& callback), (const, override));
};

class PacmanTest : public ::testing::Test
{
    protected:
        const std::filesystem::path m_localDb {"/var/lib/pacman/local"};
        MockFileSystemWrapper* mockFileSystem; // Raw pointer - pacman will own it
        MockPacmanFileIO* mockFileIO; // Raw pointer - pacman will own it
        std::unique_ptr<Pacman> pacman;

        void SetUp() override
        {
            mockFileSystem = new MockFileSystemWrapper();
            mockFileIO = new MockPacmanFileIO();
            pacman = std::make_unique<Pacman>(std::unique_ptr<MockPacmanFileIO>(mockFileIO), std::unique_ptr<IFileSystemWrapper>(mockFileSystem));
        }

        void TearDown() override
        {
            pacman.reset();
        }

        // The database holds one folder per entry, each with a regular "desc" file of the given text.
        void givenDatabase(const std::map<std::string, std::string>& descs)
        {
            std::vector<std::filesystem::path> entries;

            for (const auto& [folder, text] : descs)
            {
                entries.push_back(m_localDb / folder);
            }

            EXPECT_CALL(*mockFileSystem, list_directory(m_localDb)).WillRepeatedly(testing::Return(entries));
            EXPECT_CALL(*mockFileSystem, is_directory(testing::_)).WillRepeatedly(testing::Return(true));
            EXPECT_CALL(*mockFileSystem, is_regular_file(testing::_)).WillRepeatedly(testing::Return(true));
            EXPECT_CALL(*mockFileIO, readLineByLine(testing::_, testing::_))
            .WillRepeatedly([descs](const std::filesystem::path & path, const std::function<bool(const std::string&)>& callback)
            {
                std::istringstream in {descs.at(path.parent_path().filename().string())};
                std::string line;

                while (std::getline(in, line) && callback(line))
                {
                }
            });
        }

        std::vector<nlohmann::json> packages()
        {
            std::vector<nlohmann::json> found;
            pacman->getPackages(m_localDb, [&found](nlohmann::json & package)
            {
                found.push_back(package);
            });
            return found;
        }
};

#endif // _PACMAN_TEST_HPP
