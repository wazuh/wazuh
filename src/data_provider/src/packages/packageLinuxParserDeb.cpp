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
#include "cmdHelper.h"
#include <array>
#include <functional>
#include <iostream>
#include <map>
#include <sstream>
#include <string>
#include <unordered_set>

#include <filesystem_wrapper.hpp>
#include <filesystem>
#include <utility>
#include <vector>

// Runs dpkg-query, whose output is stable, unlike the files in dpkg's database.
static std::istringstream dpkgQuery(const std::string& arguments)
{
    return std::istringstream {Utils::exec(std::string {DPKG_QUERY_PATH} + " " + arguments + " 2>/dev/null")};
}

// Install time of each package, as "name:architecture" -> seconds since the epoch.
static std::map<std::string, std::string> dpkgInstallTimes(const std::string& options)
{
    std::map<std::string, std::string> times;
    auto output {dpkgQuery(options + "--show --showformat='${Package}:${Architecture} ${db-fsys:Last-Modified}\\n'")};
    std::string line;

    while (std::getline(output, line))
    {
        const auto separator {line.find(' ')};

        if (separator != std::string::npos)
        {
            times[line.substr(0, separator)] = line.substr(separator + 1);
        }
    }

    return times;
}

void getDpkgInfo(const std::function<void(nlohmann::json&)>& callback, const std::string& adminDir)
{
    const auto options {adminDir.empty() ? std::string {} : "--admindir='" + adminDir + "' "};
    const auto installTimes {dpkgInstallTimes(options)};

    // One paragraph per package, separated by empty lines.
    auto output {dpkgQuery(options + "--status")};

    while (output.good())
    {
        std::string line;
        std::vector<std::string> data;

        do
        {
            std::getline(output, line);

            if (!line.empty() && line.front() == ' ') //additional info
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
            const auto time {installTimes.find(packageInfo.at("name").get<std::string>() + ":" +
                                               packageInfo.at("architecture").get<std::string>())};

            if (time != installTimes.end())
            {
                packageInfo["installed"] = PackageLinuxHelper::dpkgInstallTime(time->second);
            }

            callback(packageInfo);
        }
    }
}

void getDpkgPythonPackages(std::unordered_set<std::string>& pythonPackages)
{
    static const auto PYTHON_INFO_FILES = std::array {std::make_pair(std::string {".egg-info"}, "/PKG-INFO"),
                                                      std::make_pair(std::string {".dist-info"}, "/METADATA")};
    const file_system::FileSystemWrapper fileSystemWrapper;

    // Each line is "package[, package...]: /path".
    auto output {dpkgQuery("--search '*.egg-info' '*.dist-info'")};
    std::string line;

    try
    {
        while (std::getline(output, line))
        {
            const auto separator {line.find(": /")};

            if (separator == std::string::npos)
            {
                continue;
            }

            // Only packages whose name starts with "python".
            const auto packages {", " + line.substr(0, separator)};

            if (packages.find(", python") == std::string::npos)
            {
                continue;
            }

            const auto path {line.substr(separator + 2)};

            for (const auto& [suffix, extraFile] : PYTHON_INFO_FILES)
            {
                if (!Utils::endsWith(path, suffix))
                {
                    continue;
                }

                if (fileSystemWrapper.is_regular_file(path))
                {
                    pythonPackages.insert(path);
                }
                else if (fileSystemWrapper.exists(path + extraFile))
                {
                    pythonPackages.insert(path + extraFile);
                }
            }
        }
    }
    catch (const std::filesystem::filesystem_error& ex)
    {
        std::cerr << "Filesystem error: " << ex.what() << std::endl;
    }
}
