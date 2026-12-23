/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "packageLinuxDataRetriever.h"
#include "sharedDefs.h"
#include "packageLinuxRpmParserHelper.h"
#include "packageLinuxRpmParserHelperLegacy.h"
#include "stringHelper.h"
#include "rpmlib.h"
#include "rpmDbRowReader.h"

#include <filesystem_wrapper.hpp>

// The packages file of each database format. The Berkeley DB one decides first, as it always has; the SQLite one
// (rpmdb.sqlite) needs no check: it is what is left when neither of these exists.
constexpr auto RPM_DATABASE {"/var/lib/rpm/Packages"};
constexpr auto RPM_NDB_DATABASE {"/var/lib/rpm/Packages.db"};

void getRpmInfo(std::function<void(nlohmann::json&)> callback)
{

    const auto rpmDefaultQuery
    {
        [](std::function<void(nlohmann::json&)> cb)
        {
            const auto rawRpmPackagesInfo{ UtilsWrapperLinux::exec("rpm -qa --qf '%{name}\t%{arch}\t%{summary}\t%{size}\t%{epoch}\t%{release}\t%{version}\t%{vendor}\t%{installtime}\t%{group}\t\n'") };

            if (!rawRpmPackagesInfo.empty())
            {
                const auto rows { Utils::split(rawRpmPackagesInfo, '\n') };

                for (const auto& row : rows)
                {
                    auto package = PackageLinuxHelper::parseRpm(row);

                    if (!package.empty())
                    {
                        cb(package);
                    }
                }
            }
        }
    };

    const auto berkeleyDatabase { UtilsWrapperLinux::existsRegular(RPM_DATABASE) };

    if (!berkeleyDatabase && UtilsWrapperLinux::existsRegular(RPM_NDB_DATABASE))
    {
        // NDB database – get the packages from librpm.
        try
        {
            RpmPackageManager rpm{std::make_shared<RpmLib>()};

            for (const auto& p : rpm)
            {
                auto packageJson = PackageLinuxHelper::parseRpm(p);

                if (!packageJson.empty())
                {
                    callback(packageJson);
                }
            }
        }
        catch (...)
        {
            rpmDefaultQuery(callback);
        }
    }
    else
    {
        try
        {
            // Berkeley DB or SQLite database – get the packages from librpm, as rows of the legacy parser. They are
            // delivered once the whole database has been read: if the read fails halfway, none of them is.
            std::vector<std::string> rows;
            {
                RpmDbRowReader db {std::make_shared<RpmLib>(), berkeleyDatabase};

                for (auto row = db.getNext(); !row.empty(); row = db.getNext())
                {
                    rows.push_back(std::move(row));
                }
            }

            for (const auto& row : rows)
            {
                auto package = PackageLinuxHelper::parseRpm(row);

                if (!package.empty())
                {
                    callback(package);
                }
            }
        }
        catch (...)
        {
            rpmDefaultQuery(callback);
        }
    }
}

void getRpmPythonPackages(std::unordered_set<std::string>& pythonPackages)
{
    std::vector<std::string> pythonFiles;

    const auto rpmPythonDefaultQuery
    {
        [](std::vector<std::string>& pFiles)
        {
            const auto rawPythonPackagesList
            {
                UtilsWrapperLinux::exec(
                    "rpm -qa | grep -E 'python.*' | xargs -I {} rpm -ql {} | grep -E '\\.egg-info$|\\.dist-info$'")};

            if (!rawPythonPackagesList.empty())
            {
                const auto rows {Utils::split(rawPythonPackagesList, '\n')};

                for (const auto& row : rows)
                {
                    pFiles.push_back(row);
                }
            }
        }
    };

    const auto filterPythonFiles
    {
        [&pythonPackages](const std::vector<std::string>& pFiles)
        {
            const auto PYTHON_INFO_FILES = std::array
            {
                std::make_pair(std::regex(R"(^.*\.egg-info$)"), "/PKG-INFO"),
                std::make_pair(std::regex(R"(^.*\.dist-info$)"), "/METADATA")};

            for (const auto& file : pFiles)
            {
                std::smatch match;
                const file_system::FileSystemWrapper fileSystemWrapper;

                for (const auto& [pattern, extraFile] : PYTHON_INFO_FILES)
                {
                    if (std::regex_search(file, match, pattern))
                    {
                        std::string baseInfoPath = match.str(0);

                        if (fileSystemWrapper.is_regular_file(baseInfoPath))
                        {
                            pythonPackages.insert(std::move(baseInfoPath));
                        }
                        else
                        {
                            std::string fullPath = baseInfoPath + extraFile;

                            if (fileSystemWrapper.exists(fullPath))
                            {
                                pythonPackages.insert(std::move(fullPath));
                            }
                        }
                    }
                }
            }
        }
    };

    const auto berkeleyDatabase { UtilsWrapperLinux::existsRegular(RPM_DATABASE) };

    if (!berkeleyDatabase && UtilsWrapperLinux::existsRegular(RPM_NDB_DATABASE))
    {
        // NDB database – get Python package files from librpm.
        try
        {
            RpmPackageManager rpm {std::make_shared<RpmLib>()};

            for (const auto& p : rpm)
            {
                if (!p.files.empty())
                {
                    for (const auto& file : p.files)
                    {
                        pythonFiles.push_back(file);
                    }
                }
            }
        }
        catch (...)
        {
            rpmPythonDefaultQuery(pythonFiles);
        }
    }
    else
    {
        try
        {
            RpmDbRowReader db {std::make_shared<RpmLib>(), berkeleyDatabase};

            // Berkeley DB or SQLite database – get Python package files from librpm.
            while (db.getNextPythonFiles(pythonFiles));
        }
        catch (...)
        {
            // What a failed read listed is not kept.
            pythonFiles.clear();
            rpmPythonDefaultQuery(pythonFiles);
        }
    }

    if (!pythonFiles.empty())
    {
        filterPythonFiles(pythonFiles);
    }
}
