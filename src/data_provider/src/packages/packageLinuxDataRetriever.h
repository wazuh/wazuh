/*
 * Wazuh SYSINFO
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _PACKAGE_LINUX_DATA_RETRIEVER_H
#define _PACKAGE_LINUX_DATA_RETRIEVER_H

#include <array>
#include <memory>
#include <unordered_set>
#include <filesystem_wrapper.hpp>
#include "json.hpp"
#include "sharedDefs.h"
#include "stringHelper.h"
#include "utilsWrapperLinux.hpp"

/**
 * @brief Adds the metadata file of a Python package installed by a system package manager
 * @param path Path to a .egg-info or .dist-info file or directory, other paths are ignored
 * @param pythonPackages Set to be filled with the metadata file path, if it exists
 */
inline void addPythonMetadataPath(const std::string& path, std::unordered_set<std::string>& pythonPackages)
{
    static const auto PYTHON_INFO_FILES = std::array {std::make_pair(".egg-info", "/PKG-INFO"),
                                                      std::make_pair(".dist-info", "/METADATA")};

    if (path.find_first_of("\r\n") != std::string::npos)
    {
        return;
    }

    for (const auto& [suffix, metadataFile] : PYTHON_INFO_FILES)
    {
        if (Utils::endsWith(path, suffix))
        {
            const file_system::FileSystemWrapper fileSystemWrapper;

            if (fileSystemWrapper.is_regular_file(path))
            {
                pythonPackages.insert(path);
            }
            else if (auto metadataPath = path + metadataFile; fileSystemWrapper.exists(metadataPath))
            {
                pythonPackages.insert(std::move(metadataPath));
            }

            return;
        }
    }
}

/**
 * @brief Fills a JSON object with all available rpm-related information
 * @param callback Callback to be called for every single element being found
 */
void getRpmInfo(std::function<void(nlohmann::json&)> callback);

/**
 * @brief Get all python packages installed by rpm
 * @param pythonPackages Set to be filled with all python packages found
 */
void getRpmPythonPackages(std::unordered_set<std::string>& pythonPackages);

/**
 * @brief Fills a JSON object with all available dpkg-related information
 * @param libPath  Path to dpkg's database directory
 * @param callback Callback to be called for every single element being found
 */
void getDpkgInfo(const std::string& libPath, const std::function<void(nlohmann::json&)>& callback);

/**
 * @brief Get all python packages installed by dpkg
 * @param infoPath       Path to dpkg's info directory
 * @param pythonPackages Set to be filled with all python packages found
 */
void getDpkgPythonPackages(const std::string& infoPath, std::unordered_set<std::string>& pythonPackages);

/**
 * @brief Fills a JSON object with all available snap-related information
 * @param callback Callback to be called for every single element being found
 */
void getSnapInfo(std::function<void(nlohmann::json&)> callback);

// Extract package information in fully compatible Linux systems
class FactoryPackagesCreator final
{
    public:
        static void getPackages(const std::function<void(nlohmann::json&)>& callback)
        {
            const file_system::FileSystemWrapper fs;

            if (fs.is_directory(DPKG_PATH))
            {
                getDpkgInfo(DPKG_STATUS_PATH, callback);
            }

            if (fs.is_directory(RPM_PATH))
            {
                getRpmInfo(callback);
            }

            if (fs.is_directory(SNAP_PATH))
            {
                getSnapInfo(callback);
            }
        }

        static void getPythonPackages(std::unordered_set<std::string>& pythonPackages)
        {
            const file_system::FileSystemWrapper fs;

            if (fs.is_directory(DPKG_PATH))
            {
                getDpkgPythonPackages(DPKG_INFO_PATH, pythonPackages);
            }

            if (fs.is_directory(RPM_PATH))
            {
                getRpmPythonPackages(pythonPackages);
            }
        }
};

#endif // _PACKAGE_LINUX_DATA_RETRIEVER_H
