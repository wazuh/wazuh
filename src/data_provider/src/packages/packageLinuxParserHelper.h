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

#include <algorithm>
#include <filesystem>
#include <functional>
#include <istream>
#include <limits>
#include <sstream>
#include <sys/stat.h>

// Parse helpers for standard Linux packaging systems (rpm, dpkg, ...)
namespace PackageLinuxHelper
{

    // Reads a non-negative integer that takes the whole string.
    static bool parseNonNegative(const std::string& value, int64_t& result)
    {
        try
        {
            std::size_t end {0};
            const auto number {std::stoll(value, &end)};

            if (end != value.size() || number < 0)
            {
                return false;
            }

            result = number;
            return true;
        }
        catch (const std::exception&)
        {
            return false;
        }
    }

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
        const auto status {info.find("Status")};
        const auto package {info.find("Package")};

        // A stanza without Status or a package name is malformed: skip it, not the whole file.
        if (status != info.end() && package != info.end() && !package->second.empty() &&
                status->second.find("ok installed") != std::string::npos)
        {
            const auto value
            {
                [&info](const std::string & key, const std::string& defaultValue = UNKNOWN_VALUE)
                {
                    const auto it {info.find(key)};
                    return it != info.end() ? it->second : defaultValue;
                }
            };
            const auto installedSize {info.find("Installed-Size")};
            int64_t kibibytes {0};
            int64_t size {0};

            // A size that is not a whole number of KiB or overflows in bytes is malformed, keep 0.
            if (installedSize != info.end() && parseNonNegative(installedSize->second, kibibytes) &&
                    kibibytes <= std::numeric_limits<int64_t>::max() / 1024)
            {
                size = kibibytes * 1024;
            }

            ret["name"]         = package->second;
            ret["priority"]     = value("Priority");
            ret["category"]     = value("Section");
            ret["size"]         = size;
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

        // Fields of an unexpected type are treated as missing.
        if (info.contains("name") && info.at("name").is_string())
        {
            name = info.at("name");

            if (name.length())
            {
                hasName = true;
            }
        }

        if (info.contains("version") && info.at("version").is_string())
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

            if (publisher.contains("display-name") && publisher.at("display-name").is_string())
            {
                vendor = publisher.at("display-name");
            }
        }

        if (info.contains("install-date") && info.at("install-date").is_string())
        {
            struct std::tm tm = {};
            std::istringstream iss(info.at("install-date").get<std::string>());
            iss >> std::get_time(&tm, "%Y-%m-%dT%H:%M:%S");

            // An unparsable date stays unknown instead of converting a partly filled tm.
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

        if (info.contains("summary") && info.at("summary").is_string())
        {
            description = info.at("summary");
        }

        if (info.contains("installed-size"))
        {
            auto& data = info.at("installed-size");

            // Only a whole non-negative number that fits in int64_t is a size; anything else keeps 0.
            if (data.is_number_unsigned())
            {
                const auto value {data.get<uint64_t>()};

                if (value <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max()))
                {
                    size = static_cast<int64_t>(value);
                }
            }
            else if (data.is_number_integer())
            {
                size = std::max<int64_t>(data.get<int64_t>(), 0);
            }
            else if (data.is_string())
            {
                int64_t value {0};

                if (parseNonNegative(data.get_ref<const std::string&>(), value))
                {
                    size = value;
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

    // Reads a dpkg status file stanza by stanza (stanzas end with an empty line).
    static void parseDpkgStatus(std::istream& stream, const std::function<void(nlohmann::json&)>& callback)
    {
        while (stream.good())
        {
            std::string line;
            std::vector<std::string> data;

            do
            {
                // A failed read keeps the last line, so end the stanza or it loops forever.
                if (!std::getline(stream, line))
                {
                    line.clear();
                }

                if (!line.empty() && line.front() == ' ') //additional info
                {
                    // A continuation line with no field before it is dropped.
                    if (!data.empty())
                    {
                        data.back() = data.back() + line + "\n";
                    }
                }
                else
                {
                    data.push_back(line + "\n");
                }
            }
            while (!line.empty()); //end of package item info

            auto packageInfo = parseDpkg(data);

            if (!packageInfo.empty())
            {
                callback(packageInfo);
            }
        }
    }

    // Parses the snapd /v2/snaps reply. Returns false if it holds no list of snaps.
    static bool parseSnapFeed(const std::string& reply, const std::function<void(nlohmann::json&)>& callback)
    {
        const auto feed = nlohmann::json::parse(reply, nullptr, false);

        if (feed.is_discarded() || !feed.is_object() || !feed.contains("result") || !feed.at("result").is_array())
        {
            return false;
        }

        for (const auto& entry : feed.at("result"))
        {
            // parseSnap returns an empty mapping for an entry without a valid name and version.
            auto mapping = parseSnap(entry);

            if (!mapping.empty())
            {
                callback(mapping);
            }
        }

        return true;
    }

};

#pragma GCC diagnostic pop

#endif // _PACKAGE_LINUX_PARSER_HELPER_H
