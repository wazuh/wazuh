/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "services_utils_wrapper.hpp"
#include "windows_api_wrapper.hpp"

#include <algorithm>

ServicesHelper::ServicesHelper(std::shared_ptr<IWindowsApiWrapper> winapiWrapper)
    : m_winapiWrapper(std::move(winapiWrapper))
{
}

ServicesHelper::ServicesHelper()
    : m_winapiWrapper(std::make_shared<WindowsApiWrapper>())
{
}

std::optional<std::wstring> ServicesHelper::expandEnvStringW(const std::wstring& input)
{
    DWORD size = ExpandEnvironmentStringsW(input.c_str(), nullptr, 0);

    if (size == 0)
    {
        return std::nullopt;
    }

    std::wstring result(size, L'\0');

    if (ExpandEnvironmentStringsW(input.c_str(), &result[0], size) == 0)
    {
        return std::nullopt;
    }

    result.pop_back(); // Remove null terminator
    return result;
}

std::optional<std::wstring> ServicesHelper::readServiceDllFromParameters(const std::wstring& serviceName)
{
    const std::wstring subkey = L"SYSTEM\\CurrentControlSet\\Services\\" + serviceName + L"\\Parameters";
    HKEY hKey = nullptr;

    LSTATUS status = m_winapiWrapper->RegOpenKeyExWWrapper(HKEY_LOCAL_MACHINE, subkey.c_str(), 0, KEY_READ, &hKey);

    if (status != ERROR_SUCCESS)
    {
        return std::nullopt;
    }

    DWORD type = 0;
    DWORD dataSize = 0;
    status = m_winapiWrapper->RegQueryValueExWWrapper(hKey, L"ServiceDll", nullptr, &type, nullptr, &dataSize);

    if (status != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
    {
        m_winapiWrapper->RegCloseKeyWrapper(hKey);
        return std::nullopt;
    }

    constexpr DWORD MAX_SERVICE_DLL_PATH = 32768; // 32KB max path

    if (dataSize == 0 || dataSize > MAX_SERVICE_DLL_PATH)
    {
        m_winapiWrapper->RegCloseKeyWrapper(hKey);
        return std::nullopt;
    }

    // Rounded up, so an odd byte count does not land on the string's own terminator.
    std::wstring buffer((dataSize + sizeof(wchar_t) - 1) / sizeof(wchar_t), L'\0');
    DWORD bufferSize = static_cast<DWORD>(buffer.size() * sizeof(wchar_t));

    status = m_winapiWrapper->RegQueryValueExWWrapper(hKey, L"ServiceDll", nullptr, nullptr, reinterpret_cast<LPBYTE>(&buffer[0]), &bufferSize);

    m_winapiWrapper->RegCloseKeyWrapper(hKey);

    if (status != ERROR_SUCCESS || bufferSize > buffer.size() * sizeof(wchar_t))
    {
        return std::nullopt;
    }

    // Keep only the whole characters returned, up to the first terminator.
    buffer.resize(bufferSize / sizeof(wchar_t));
    buffer.resize(std::min(buffer.find(L'\0'), buffer.size()));

    return buffer;
}

bool ServicesHelper::isLocalFile(const std::wstring& path)
{
    // Only fixed drives: a network, removable or optical one would be reached on every scan, and an
    // empty one can raise a "no disk" prompt.
    if (path.size() < 2 || path[1] != L':' || GetDriveTypeW((path.substr(0, 2) + L"\\").c_str()) != DRIVE_FIXED)
    {
        return false;
    }

    // The agent is a 32-bit process: without this, a System32 path is looked up in SysWOW64.
    PVOID redirection {nullptr};
    const BOOL redirectionDisabled = Wow64DisableWow64FsRedirection(&redirection);
    const DWORD attributes = GetFileAttributesW(path.c_str());

    if (redirectionDisabled)
    {
        Wow64RevertWow64FsRedirection(redirection);
    }

    return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
}
