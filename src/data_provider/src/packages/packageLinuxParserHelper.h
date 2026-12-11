/*
 * Wazuh SYSINFO
 * Copyright (C) 2015, Wazuh Inc.
 * January 28, 2021.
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

#include <functional>
#include <istream>
#include <limits>
#include <sstream>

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
        const auto status {info.find("Status")};
        const auto package {info.find("Package")};

        // A stanza without Status or a package name is malformed: skip it, not the whole file.
        if (status != info.end() && package != info.end() && !package->second.empty() &&
                status->second.find("ok installed") != std::string::npos)
        {
            ret["name"] = package->second;

            std::string priority {UNKNOWN_VALUE};
            std::string groups {UNKNOWN_VALUE};
            // The multiarch field won't have a default value
            std::string multiarch;
            std::string architecture {UNKNOWN_VALUE};
            std::string source {UNKNOWN_VALUE};
            std::string version {UNKNOWN_VALUE};
            std::string vendor {UNKNOWN_VALUE};
            std::string description {UNKNOWN_VALUE};
            int64_t size { 0 };

            auto it{info.find("Priority")};

            if (it != info.end())
            {
                priority = it->second;
            }

            it = info.find("Section");

            if (it != info.end())
            {
                groups = it->second;
            }

            it = info.find("Installed-Size");

            if (it != info.end())
            {
                try
                {
                    const auto kibibytes {std::stoll(it->second)};

                    // A size that is negative or overflows in bytes is malformed, keep 0.
                    if (kibibytes >= 0 && kibibytes <= std::numeric_limits<long long>::max() / 1024)
                    {
                        size = kibibytes * 1024;
                    }
                }
                catch (const std::exception&)
                {
                    size = 0;
                }
            }

            it = info.find("Multi-Arch");

            if (it != info.end())
            {
                multiarch = it->second;
            }

            it = info.find("Architecture");

            if (it != info.end())
            {
                architecture = it->second;
            }

            it = info.find("Source");

            if (it != info.end())
            {
                source = it->second;
            }

            it = info.find("Version");

            if (it != info.end())
            {
                version = it->second;
            }

            it = info.find("Maintainer");

            if (it != info.end())
            {
                vendor = it->second;
            }

            it = info.find("Description");

            if (it != info.end())
            {
                description = Utils::substrOnFirstOccurrence(it->second, "\n");
            }

            ret["priority"]     = priority;
            ret["groups"]       = groups;
            ret["size"]         = size;
            ret["multiarch"]    = multiarch;
            ret["architecture"] = architecture;
            ret["source"]       = source;
            ret["version"]      = version;
            ret["format"]       = "deb";
            ret["location"]     = UNKNOWN_VALUE;
            ret["vendor"]       = vendor;
            ret["install_time"] = UNKNOWN_VALUE;
            ret["description"]  = description;
            ret["location"]     = UNKNOWN_VALUE;
        }

        return ret;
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

            // An unparsable date stays unknown instead of printing a partly filled tm.
            if (!iss.fail())
            {
                std::ostringstream oss;
                oss << std::put_time(&tm, "%Y/%m/%d %H:%M:%S");
                install_time = oss.str();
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
        ret["location"]         = "/snap/" + name;
        ret["version"]          = version;
        ret["vendor"]           = vendor;
        ret["install_time"]     = install_time;
        ret["description"]      = description;
        ret["size"]             = size;
        ret["source"]           = "snapcraft";
        ret["format"]           = "snap";

        ret["priority"]         = UNKNOWN_VALUE;
        ret["multiarch"]        = UNKNOWN_VALUE;
        ret["architecture"]     = UNKNOWN_VALUE;
        ret["groups"]           = UNKNOWN_VALUE;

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
            nlohmann::json mapping;

            try
            {
                mapping = parseSnap(entry);
            }
            catch (const std::exception&)
            {
                // A snap with a field of an unexpected type is skipped, not the rest.
                continue;
            }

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
