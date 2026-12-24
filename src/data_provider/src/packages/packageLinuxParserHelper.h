/*
 * Wazuh SYSINFO
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _PACKAGE_LINUX_PARSER_HELPER_H
#define _PACKAGE_LINUX_PARSER_HELPER_H

#include "sharedDefs.h"
#include "stringHelper.h"
#include "json.hpp"
#include "timeHelper.h"
#include "sharedDefs.h"

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"

#include <filesystem>
#include <sstream>
#include <sys/stat.h>

// Parse helpers for standard Linux packaging systems (rpm, dpkg, ...)
namespace PackageLinuxHelper
{

    static nlohmann::json parseDpkg(const std::vector<std::string>& entries)
    {
        std::map<std::string, std::string> info;
        nlohmann::json ret;

        for (const auto& entry : entries)
        {
            const auto pos{entry.find(":")};

            if (pos != std::string::npos)
            {
                const auto key{Utils::trim(entry.substr(0, pos))};
                const auto value{Utils::trim(entry.substr(pos + 1), " \n")};
                info[key] = value;
            }
        }

        /*
           According to dpkg documentation, the status of the package consists in three fields separated by spaces:
           'SELECTION_STATE FLAG PACKAGE_STATE'.

           SELECTION_STATE: the desired action to take by the package manager. It could be 'install', 'hold',
                            'deinstall', 'purge', or 'unknown'.
           FLAG: indicates if the package requires a reinstall or if no issues were found. It could be 'ok',
                 or 'reinstreq'.
           PACKAGE_STATE: this is the real status of package at this moment. It could be 'not-installed',
                          'config-files', 'half-installed', 'unpacked', 'half-configured', 'triggers-awaited',
                          'triggers-pending', or 'installed'.

           We'll collect packages in any selection state, with 'ok' FLAG and 'installed' PACKAGE_STATE.
         */
        if (!info.empty() && info.at("Status").find("ok installed") != std::string::npos)
        {
            const auto value
            {
                [&info](const std::string & key, const std::string& defaultValue = UNKNOWN_VALUE)
                {
                    const auto it {info.find(key)};
                    return it != info.end() ? it->second : defaultValue;
                }
            };
            const auto size {info.find("Installed-Size")};

            ret["name"]         = info.at("Package");
            ret["priority"]     = value("Priority");
            ret["category"]     = value("Section");
            ret["size"]         = size != info.end() ? stoll(size->second) * 1024 : 0;
            ret["multiarch"]    = value("Multi-Arch", "");
            ret["architecture"] = value("Architecture");
            ret["source"]       = value("Source");
            ret["version_"]     = value("Version");
            ret["type"]         = "deb";
            ret["path"]         = UNKNOWN_VALUE;
            ret["vendor"]       = value("Maintainer");
            ret["installed"]    = UNKNOWN_VALUE;
            ret["description"]  = Utils::substrOnFirstOccurrence(value("Description"), "\n");
        }

        return ret;
    }

    // 9999-12-31T23:59:59Z, the last time an ISO 8601 date can hold
    static constexpr int64_t MAX_ISO8601_EPOCH {253402300799};

    // dpkg keeps no install time. Its <pkg>.list (or <pkg>:<arch>.list for Multi-Arch: same) file is
    // rewritten when the package is unpacked, so its mtime is the last install or upgrade.
    static std::string dpkgInstallTime(const std::string& infoDir, const std::string& name, const std::string& architecture)
    {
        if (name.empty() || name.find('/') != std::string::npos || name.front() == '.')
        {
            return UNKNOWN_VALUE;
        }

        std::vector<std::string> candidates;

        if (!architecture.empty() && architecture != UNKNOWN_VALUE && architecture.find('/') == std::string::npos)
        {
            candidates.push_back((std::filesystem::path {infoDir} / (name + ":" + architecture + ".list")).string());
        }

        candidates.push_back((std::filesystem::path {infoDir} / (name + ".list")).string());

        for (const auto& path : candidates)
        {
            struct stat st {};

            if (::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_mtime > 0 && st.st_mtime <= MAX_ISO8601_EPOCH)
            {
                const auto installed {Utils::rawTimestampToISO8601(std::string_view {std::to_string(st.st_mtime)})};
                return installed.empty() ? UNKNOWN_VALUE : installed;
            }
        }

        return UNKNOWN_VALUE;
    }

    static nlohmann::json parseSnap(const nlohmann::json& info)
    {
        nlohmann::json ret;

        std::string name;
        std::string version;
        std::string vendor       { UNKNOWN_VALUE };
        std::string install_time { UNKNOWN_VALUE };
        std::string description  { UNKNOWN_VALUE };
        int64_t     size         { 0 };
        bool        hasName      { false };
        bool        hasVersion   { false };

        if (info.contains("name"))
        {
            name = info.at("name");

            if (name.length())
            {
                hasName = true;
            }
        }

        if (info.contains("version"))
        {
            version = info.at("version");

            if (version.length())
            {
                hasVersion = true;
            }
        }

        if (!(hasVersion && hasName))
        {
            ret.clear();
            return ret;
        }

        if (info.contains("publisher"))
        {
            auto& publisher = info.at("publisher");

            if (publisher.contains("display-name"))
            {
                vendor = publisher.at("display-name");
            }
        }

        if (info.contains("install-date"))
        {
            struct std::tm tm = {};
            std::istringstream iss(info.at("install-date").get<std::string>());
            iss >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%S");

            if (!iss.fail())
            {
                // timegm converts tm to UTC epoch (not affected by local timezone)
                time_t epoch = timegm(&tm);

                if (epoch >= 0)
                {
                    install_time = std::to_string(static_cast<uint32_t>(epoch));
                }
            }
        }

        if (info.contains("summary"))
        {
            description = info.at("summary");
        }

        if (info.contains("installed-size"))
        {
            auto& data = info.at("installed-size");

            if (data.is_number())
            {
                size = data.get<int64_t>();
            }
            else if (data.is_string())
            {
                const auto& stringData = data.get_ref<const std::string&>();

                if (stringData.length())
                {
                    try
                    {
                        size = std::stoll( stringData );
                    }
                    catch (const std::exception& e)
                    {
                        size = 0;
                    }
                }
            }
        }

        ret["name"]             = name;
        ret["path"]             = "/snap/" + name;
        ret["version_"]         = version;
        ret["vendor"]           = vendor;
        ret["installed"]        = install_time == UNKNOWN_VALUE ? UNKNOWN_VALUE : Utils::rawTimestampToISO8601(static_cast<uint32_t>(std::stoll(install_time)));
        ret["description"]      = description;
        ret["size"]             = size;
        ret["source"]           = "snapcraft";
        ret["type"]             = "snap";

        ret["priority"]         = UNKNOWN_VALUE;
        ret["multiarch"]        = UNKNOWN_VALUE;
        ret["architecture"]     = UNKNOWN_VALUE;
        ret["category"]         = UNKNOWN_VALUE;

        return ret;
    }


};

#pragma GCC diagnostic pop

#endif // _PACKAGE_LINUX_PARSER_HELPER_H
