/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "windowsHelper.h"
#include "ie_explorer.hpp"
#include "browser_windows_encoding.hpp"
#include <iostream>
#include <string>
#include <algorithm>
#include <vector>

std::string IEExtensionsProvider::getValueFromHKey(HKEY hKey)
{
    // Only the value name is needed. The wide API reports WCHAR counts.
    std::vector<wchar_t> valueName(16384);
    DWORD valueNameSize = static_cast<DWORD>(valueName.size());
    const LONG result = m_ieExtensionsWrapper->RegEnumValueWWrapper(
                            hKey, 0, valueName.data(), &valueNameSize, nullptr,
                            nullptr, nullptr, nullptr);

    if (result == ERROR_SUCCESS)
    {
        if (valueNameSize < valueName.size())
        {
            if (const auto name = browser_extensions::wideToUtf8(std::wstring_view(valueName.data(), valueNameSize)))
            {
                return *name;
            }
        }
        m_scanStatus.markIncomplete();
        return "";
    }
    if (result != ERROR_SUCCESS && result != ERROR_NO_MORE_ITEMS)
    {
        std::cerr << "Failed to enumerate values. Error: " << result << std::endl;
    }
    return "";
}

std::string IEExtensionsProvider::getDefaultValueFromHKey(HKEY hKey)
{
    constexpr DWORD MAX_VALUE_DATA = 1048576; // Byte limit for registry data.
    std::vector<wchar_t> data(MAX_VALUE_DATA / sizeof(wchar_t));
    DWORD dataSize = MAX_VALUE_DATA;
    DWORD valueType = 0;

    const LONG result = m_ieExtensionsWrapper->RegQueryValueExWWrapper(
                            hKey, L"", nullptr, &valueType, reinterpret_cast<LPBYTE>(data.data()), &dataSize);

    if (result == ERROR_SUCCESS && valueType == REG_SZ)
    {
        if (const auto value = browser_extensions::registryString(data.data(), dataSize, MAX_VALUE_DATA))
        {
            return *value;
        }
        m_scanStatus.markIncomplete();
    }
    return "";
}

HKEY IEExtensionsProvider::getHKeyFromKeyString(HKEY hive, const std::string& key)
{
    const auto wide = browser_extensions::utf8ToWide(key);
    if (!wide)
    {
        m_scanStatus.markIncomplete();
        return nullptr;
    }

    HKEY hKey = nullptr;
    if (m_ieExtensionsWrapper->RegOpenKeyExWWrapper(hive, wide->c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS)
    {
        return hKey;
    }
    return nullptr;
}

std::string IEExtensionsProvider::getSubKeyNameFromHKey(HKEY hKey)
{
    std::vector<wchar_t> keyName(256); // Windows registry key name limit plus NUL.
    DWORD keyNameSize = static_cast<DWORD>(keyName.size());
    FILETIME lastWriteTime {};
    const LONG result = m_ieExtensionsWrapper->RegEnumKeyExWWrapper(
                            hKey, 0, keyName.data(), &keyNameSize, nullptr,
                            nullptr, nullptr, &lastWriteTime);

    if (result == ERROR_SUCCESS)
    {
        if (keyNameSize < keyName.size())
        {
            if (const auto name = browser_extensions::wideToUtf8(std::wstring_view(keyName.data(), keyNameSize)))
            {
                return *name;
            }
        }
        m_scanStatus.markIncomplete();
        return "";
    }
    if (result != ERROR_SUCCESS && result != ERROR_NO_MORE_ITEMS)
    {
        std::cerr << "Failed to enumerate subkeys. Error: " << result << std::endl;
    }
    return "";
}

std::string IEExtensionsProvider::HKeyToString(HKEY hKey)
{
    if (HKEY_TO_STRING_MAP.find(hKey) != HKEY_TO_STRING_MAP.end())
    {
        return HKEY_TO_STRING_MAP.at(hKey);
    }

    return "UNKNOWN_HKEY";
}


void IEExtensionsProvider::getRegistryPathsFromKeys(HKEY hive, const std::vector<std::string>& clsidKeys, std::vector<std::string>& regPaths)
{
    for (const auto& subKey : clsidKeys)
    {
        HKEY hKey = getHKeyFromKeyString(hive, subKey);

        // Open the registry key
        if (hKey != nullptr)
        {
            std::string clsid;
            std::string subKeyName = getSubKeyNameFromHKey(hKey);

            if (subKeyName == "")
            {
                clsid = getValueFromHKey(hKey);
            }
            else
            {
                clsid = subKeyName;
            }

            m_ieExtensionsWrapper->RegCloseKeyWrapper(hKey);
            if (clsid.empty())
            {
                continue;
            }

            std::string registryPath = HKeyToString(hive) + SEPARATOR + subKey + SEPARATOR + clsid;

            if (std::find(regPaths.begin(), regPaths.end(), registryPath) == regPaths.end())
            {
                regPaths.push_back(registryPath);  // Insert only if not already present
            }

        }
    }
}

std::vector<std::string> IEExtensionsProvider::listSubKeys(HKEY hive)
{
    std::vector<std::string> subKeys;
    std::vector<wchar_t> subKey(256);
    FILETIME ft {};

    for (DWORD index = 0; ; ++index)
    {
        DWORD subKeySize = static_cast<DWORD>(subKey.size());
        const LONG result = m_ieExtensionsWrapper->RegEnumKeyExWWrapper(
                                hive, index, subKey.data(), &subKeySize, nullptr, nullptr, nullptr, &ft);
        if (result != ERROR_SUCCESS)
        {
            break;
        }
        if (subKeySize < subKey.size())
        {
            if (const auto name = browser_extensions::wideToUtf8(std::wstring_view(subKey.data(), subKeySize)))
            {
                if (!name->empty())
                {
                    subKeys.push_back(*name);
                    continue;
                }
            }
        }
        m_scanStatus.markIncomplete();
    }
    return subKeys;
}

std::vector<std::string> IEExtensionsProvider::expandUserKey(const std::string& key)
{
    std::vector<std::string> expandedKeys;
    const auto subKeys = listSubKeys(HKEY_USERS);
    expandedKeys.reserve(subKeys.size());

    for (const auto& prefix : subKeys)
    {
        expandedKeys.emplace_back(prefix + SEPARATOR + key);
    }

    return expandedKeys;
}

std::vector<std::string> IEExtensionsProvider::expandUserKeys(const std::vector<std::string>& keys)
{
    std::vector<std::string> expandedKeys;

    for (const auto& key : keys)
    {
        std::vector<std::string> result = expandUserKey(key);
        expandedKeys.insert(expandedKeys.end(), result.begin(), result.end());
    }

    return expandedKeys;
}

std::vector<std::string> IEExtensionsProvider::getRegistryPaths()
{
    std::vector<std::string> regPaths;
    std::vector<std::string> expandedUserKeys = expandUserKeys(CLSIDS_KEYS);

    getRegistryPathsFromKeys(HKEY_LOCAL_MACHINE, CLSIDS_KEYS, regPaths);
    getRegistryPathsFromKeys(HKEY_USERS, expandedUserKeys, regPaths);

    return regPaths;
}

void IEExtensionsProvider::getExecutablesFromKey(HKEY hive, const std::string& registryPath, std::vector<std::string>& executables)
{
    HKEY hKey = getHKeyFromKeyString(hive, registryPath);

    if (hKey != nullptr)
    {
        std::string executable = getDefaultValueFromHKey(hKey);
        m_ieExtensionsWrapper->RegCloseKeyWrapper(hKey);

        if (executable != "")
        {
            executables.emplace_back(executable);
        }
    }
}

std::string IEExtensionsProvider::extractClsid(const std::string& regPath)
{
    size_t pos = regPath.find_last_of("\\");

    if (pos == std::string::npos)
    {
        return regPath; // no backslash found, return whole string
    }

    return regPath.substr(pos + 1);
}

std::vector<std::string> IEExtensionsProvider::getExecutables(const std::string& registryPath)
{
    std::vector<std::string> executables;
    std::vector<std::string> expandedUserKeys = expandUserKey(EXECUTABLES_BASE_KEY);
    std::string clsid = extractClsid(registryPath);

    for (const auto& subKey : CLASS_EXECUTABLES_SUBKEYS)
    {
        getExecutablesFromKey(HKEY_LOCAL_MACHINE, EXECUTABLES_BASE_KEY + SEPARATOR + clsid + SEPARATOR + subKey, executables);

        for (const auto& userKey : expandedUserKeys)
        {
            getExecutablesFromKey(HKEY_USERS, userKey + SEPARATOR + clsid + SEPARATOR + subKey, executables);
        }
    }

    return executables;
}

std::string IEExtensionsProvider::GetFileVersion(const std::string& filePath)
{
    if (filePath.find_first_of("\\/") != std::string::npos && !Utils::isLocalFixedPath(filePath))
    {
        return "No version info";
    }

    const auto wFilePath = browser_extensions::utf8ToWide(filePath);
    if (!wFilePath || wFilePath->empty())
    {
        m_scanStatus.markIncomplete();
        return "No version info";
    }

    DWORD handle = 0;
    DWORD size = m_ieExtensionsWrapper->GetFileVersionInfoSizeWWrapper(wFilePath->c_str(), &handle);

    if (size == 0)
    {
        return "No version info";
    }

    std::vector<BYTE> buffer(size);

    if (!m_ieExtensionsWrapper->GetFileVersionInfoWWrapper(wFilePath->c_str(), handle, size, buffer.data()))
    {
        return "Failed to get version info";
    }

    VS_FIXEDFILEINFO* fileInfo = nullptr;
    UINT len = 0;

    if (!m_ieExtensionsWrapper->VerQueryValueWWrapper(buffer.data(), L"\\", reinterpret_cast<LPVOID*>(&fileInfo), &len))
    {
        return "Failed to query version value";
    }

    if (fileInfo)
    {
        DWORD major = HIWORD(fileInfo->dwFileVersionMS);
        DWORD minor = LOWORD(fileInfo->dwFileVersionMS);
        DWORD build = HIWORD(fileInfo->dwFileVersionLS);
        DWORD revision = LOWORD(fileInfo->dwFileVersionLS);

        const size_t MAX_VERSION_STR = 64;
        std::vector<char> verStr(MAX_VERSION_STR);
        sprintf_s(verStr.data(), verStr.size(), "%u.%u.%u.%u", major, minor, build, revision);
        return std::string(verStr.data());
    }

    return "Unknown version";
}

std::string IEExtensionsProvider::getExecutableName(const std::string& registryPath)
{
    std::string clsid = extractClsid(registryPath);
    std::string keyPath = "CLSID" + SEPARATOR + clsid;
    HKEY hKey = getHKeyFromKeyString(HKEY_CLASSES_ROOT, keyPath);
    std::string execName = ""; // Default value

    if (hKey != nullptr)
    {
        execName = getDefaultValueFromHKey(hKey);
        m_ieExtensionsWrapper->RegCloseKeyWrapper(hKey);
    }

    return execName;
}

IEExtensionsProvider::IEExtensionsProvider(std::shared_ptr<IIEExtensionsWrapper> ieExtensionsWrapper) : m_ieExtensionsWrapper(std::move(ieExtensionsWrapper)) {}

IEExtensionsProvider::IEExtensionsProvider() : m_ieExtensionsWrapper(std::make_shared<IEExtensionsWrapper>()) {}

bool IEExtensionsProvider::isValidPath(const std::string& path)
{
    if (path.empty() ||
            path.find("..") != std::string::npos ||
            path.find("//") != std::string::npos ||
            path.length() > MAX_PATH_LENGTH)
    {
        return false;
    }

    return true;
}

nlohmann::json IEExtensionsProvider::collect()
{
    m_scanStatus = browser_extensions::InventoryScanStatus{};
    nlohmann::json jExtensions = nlohmann::json::array();
    std::vector<std::string> regPaths = getRegistryPaths();

    for (const auto& registryPath : regPaths)
    {
        std::vector<std::string> executables = getExecutables(registryPath);

        for (const auto& exec : executables)
        {
            // Validate executable path for security
            if (!isValidPath(exec))
            {
                continue;
            }

            nlohmann::json jExtension;
            jExtension["name"] = getExecutableName(registryPath);
            jExtension["path"] = exec;
            jExtension["registry_path"] = registryPath;
            jExtension["version"] = GetFileVersion(exec);
            jExtensions.push_back(jExtension);
        }
    }

    m_scanStatus.requireComplete();
    return jExtensions;
}
