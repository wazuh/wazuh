/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include "iie_extensions_wrapper.hpp"

class IEExtensionsWrapper : public IIEExtensionsWrapper
{
    public:
        LSTATUS RegCloseKeyWrapper(HKEY hKey)
        {
            return RegCloseKey(hKey);
        }

        LSTATUS RegEnumValueWWrapper(
            HKEY    hKey,
            DWORD   dwIndex,
            LPWSTR   lpValueName,
            LPDWORD lpcchValueName,
            LPDWORD lpReserved,
            LPDWORD lpType,
            LPBYTE  lpData,
            LPDWORD lpcbData
        ) override
        {
            return RegEnumValueW(hKey, dwIndex, lpValueName, lpcchValueName,
                                 lpReserved, lpType, lpData, lpcbData);
        }

        LSTATUS RegQueryValueExWWrapper(
            HKEY    hKey,
            LPCWSTR  lpValueName,
            LPDWORD lpReserved,
            LPDWORD lpType,
            LPBYTE  lpData,
            LPDWORD lpcbData
        ) override
        {
            return RegQueryValueExW(hKey, lpValueName, lpReserved, lpType, lpData, lpcbData);
        }

        LSTATUS RegOpenKeyExWWrapper(
            HKEY   hKey,
            LPCWSTR lpSubKey,
            DWORD  ulOptions,
            REGSAM samDesired,
            PHKEY  phkResult
        ) override
        {
            return RegOpenKeyExW(hKey, lpSubKey, ulOptions, samDesired, phkResult);
        }

        LSTATUS RegEnumKeyExWWrapper(
            HKEY      hKey,
            DWORD     dwIndex,
            LPWSTR     lpName,
            LPDWORD   lpcchName,
            LPDWORD   lpReserved,
            LPWSTR     lpClass,
            LPDWORD   lpcchClass,
            PFILETIME lpftLastWriteTime
        ) override
        {
            return RegEnumKeyExW(hKey, dwIndex, lpName, lpcchName, lpReserved, lpClass, lpcchClass, lpftLastWriteTime);
        }

        DWORD GetFileVersionInfoSizeWWrapper(
            LPCWSTR lptstrFilename,
            LPDWORD lpdwHandle
        ) override
        {
            return ::GetFileVersionInfoSizeW(lptstrFilename, lpdwHandle);
        }

        BOOL GetFileVersionInfoWWrapper(
            LPCWSTR lptstrFilename,
            DWORD   dwHandle,
            DWORD   dwLen,
            LPVOID  lpData
        ) override
        {
            return ::GetFileVersionInfoW(lptstrFilename, dwHandle, dwLen, lpData);
        }

        BOOL VerQueryValueWWrapper(
            LPCVOID pBlock,
            LPCWSTR lpSubBlock,
            LPVOID*  lplpBuffer,
            PUINT   puLen
        ) override
        {
            return ::VerQueryValueW(pBlock, lpSubBlock, lplpBuffer, puLen);
        }
};
