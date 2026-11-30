/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include "filesystemHelper.h"
#include <string>
#include <vector>

#ifdef _WIN32
#include "browser_windows_encoding.hpp"
#include <filesystem>
#include <system_error>
#include <stdexcept>
#endif

namespace browser_extensions
{
    inline bool existsDir(const std::string& path)
    {
#ifdef _WIN32
        const auto wide = utf8ToWide(path);
        if (!wide || wide->empty())
        {
            return false;
        }
        std::error_code error;
        return std::filesystem::is_directory(std::filesystem::path(*wide), error);
#else
        return Utils::existsDir(path);
#endif
    }

    inline bool existsRegular(const std::string& path)
    {
#ifdef _WIN32
        const auto wide = utf8ToWide(path);
        if (!wide || wide->empty())
        {
            return false;
        }
        std::error_code error;
        return std::filesystem::is_regular_file(std::filesystem::path(*wide), error);
#else
        return Utils::existsRegular(path);
#endif
    }

    inline std::vector<std::string> enumerateDir(const std::string& path)
    {
#ifdef _WIN32
        std::vector<std::string> entries;
        const auto wide = utf8ToWide(path);
        if (!wide || wide->empty())
        {
            return entries;
        }

        std::error_code error;
        const std::filesystem::directory_iterator end;
        std::filesystem::directory_iterator it(std::filesystem::path(*wide), error);
        if (error == std::errc::no_such_file_or_directory)
        {
            return entries;
        }
        for (; !error && it != end; it.increment(error))
        {
            if (const auto name = wideToUtf8(it->path().filename().native()))
            {
                entries.push_back(*name);
            }
            else
            {
                throw std::runtime_error("Invalid Unicode browser directory name");
            }
        }
        if (error)
        {
            throw std::runtime_error("Incomplete browser directory enumeration");
        }
        return entries;
#else
        return Utils::enumerateDir(path);
#endif
    }

    inline bool isAbsolutePath(const std::string& path)
    {
#ifdef _WIN32
        // Preserve the existing drive/UNC classification without applying
        // isalpha() to a potentially negative UTF-8 byte.
        return path.size() >= 2 &&
               ((((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) && path[1] == ':') ||
                (path[0] == '\\' && path[1] == '\\'));
#else
        return Utils::isAbsolutePath(path);
#endif
    }
}
