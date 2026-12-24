/*
 * Wazuh SYSINFO
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _PACKAGE_LINUX_APK_HPP
#define _PACKAGE_LINUX_APK_HPP

#include <cstdlib>
#include <fstream>
#include <functional>
#include <string>
#include "json.hpp"
#include "sharedDefs.h"

constexpr auto APK_DB_PATH {"/lib/apk/db/installed"};

/**
 * @brief Reads apk's installed database: one "K:value" per line, one blank line after each package.
 * @param input    Stream over the database
 * @param callback Callback to be called for every package
 */
inline void parseApkDb(std::istream& input, const std::function<void(nlohmann::json&)>& callback)
{
    const auto empty = []()
    {
        return nlohmann::json
        {
            {"name", ""}, {"priority", UNKNOWN_VALUE}, {"category", UNKNOWN_VALUE}, {"size", 0},
            {"multiarch", ""}, {"architecture", UNKNOWN_VALUE}, {"source", UNKNOWN_VALUE},
            {"version_", UNKNOWN_VALUE}, {"type", "apk"}, {"path", UNKNOWN_VALUE},
            {"vendor", UNKNOWN_VALUE}, {"description", UNKNOWN_VALUE}
        };
    };
    auto package = empty();
    const auto flush = [&]()
    {
        if (!package["name"].get_ref<const std::string&>().empty())
        {
            callback(package);
        }

        package = empty();
    };
    std::string line;

    while (std::getline(input, line))
    {
        if (line.empty())
        {
            flush();
        }
        else if (line.size() > 2 && line[1] == ':')
        {
            const auto value = line.substr(2);

            switch (line[0])
            {
                case 'P': package["name"] = value; break;

                case 'V': package["version_"] = value; break;

                case 'A': package["architecture"] = value; break;

                case 'I': package["size"] = std::strtoll(value.c_str(), nullptr, 10); break;

                case 'T': package["description"] = value; break;

                case 'm': package["vendor"] = value; break;

                case 'o': package["source"] = value; break;

                default: break;
            }
        }
    }

    flush();
}

inline void getApkInfo(const std::function<void(nlohmann::json&)>& callback)
{
    std::ifstream db {APK_DB_PATH};

    if (db.is_open())
    {
        parseApkDb(db, callback);
    }
}

#endif // _PACKAGE_LINUX_APK_HPP
