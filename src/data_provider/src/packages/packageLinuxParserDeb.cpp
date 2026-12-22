/*
 * Wazuh SYSINFO
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "json.hpp"
#include "sharedDefs.h"
#include "packageLinuxParserHelper.h"
#include <array>
#include <fstream>
#include <functional>
#include <iostream>
#include <string>
#include <unordered_set>

#include <filesystem_wrapper.hpp>
#include <filesystem>
#include <utility>
#include <vector>

void getDpkgInfo(const std::string& fileName, const std::function<void(nlohmann::json&)>& callback)
{
    std::fstream file{fileName, std::ios_base::in};

    if (file.is_open())
    {
        while (file.good())
        {
            std::string line;
            std::vector<std::string> data;

            do
            {
                std::getline(file, line);

                if (line.front() == ' ') //additional info
                {
                    data.back() = data.back() + line + "\n";
                }
                else
                {
                    data.push_back(line + "\n");
                }
            }
            while (!line.empty()); //end of package item info

            auto packageInfo = PackageLinuxHelper::parseDpkg(data);

            if (!packageInfo.empty())
            {
                callback(packageInfo);
            }
        }
    }
}

void getDpkgPythonPackages(std::unordered_set<std::string>& pythonPackages)
{
    constexpr auto PYTHON_INFO_FILES = std::array {std::make_pair(".egg-info", "/PKG-INFO"),
                                                   std::make_pair(".dist-info", "/METADATA")};
    const file_system::FileSystemWrapper fileSystemWrapper;

    try
    {
        for (const auto& entry : fileSystemWrapper.list_directory(DPKG_INFO_PATH))
        {
            const auto fileName {entry.filename().string()};

            if (Utils::startsWith(fileName, "python") && Utils::endsWith(fileName, ".list") &&
                    fileSystemWrapper.is_regular_file(entry))
            {
                std::ifstream file(entry);
                std::string line;

                while (std::getline(file, line))
                {
                    for (const auto& [suffix, extraFile] : PYTHON_INFO_FILES)
                    {
                        if (Utils::endsWith(line, suffix))
                        {
                            if (fileSystemWrapper.is_regular_file(line))
                            {
                                pythonPackages.insert(line);
                            }
                            else if (auto metadataPath = line + extraFile; fileSystemWrapper.exists(metadataPath))
                            {
                                pythonPackages.insert(std::move(metadataPath));
                            }
                        }
                    }
                }

                file.close();
            }
        }
    }
    catch (const std::filesystem::filesystem_error& ex)
    {
        std::cerr << "Filesystem error: " << ex.what() << std::endl;
    }
}
