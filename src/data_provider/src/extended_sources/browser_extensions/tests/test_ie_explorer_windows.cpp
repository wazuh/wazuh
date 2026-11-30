/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "iie_extensions_wrapper.hpp"
#include "gtest/gtest.h"
#include "gmock/gmock.h"
#include "filesystemHelper.h"
#include "ie_explorer.hpp"
#include <algorithm>
#include <cstring>
#include <cwchar>

class MockIEExtensionsWrapper : public IIEExtensionsWrapper
{
    public:
        MOCK_METHOD(LSTATUS, RegCloseKeyWrapper, (HKEY hKey), (override));

        MOCK_METHOD(LSTATUS, RegEnumValueWWrapper,
                    (HKEY hKey, DWORD dwIndex, LPWSTR lpValueName, LPDWORD lpcchValueName,
                     LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData),
                    (override));

        MOCK_METHOD(LSTATUS, RegQueryValueExWWrapper,
                    (HKEY hKey, LPCWSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType,
                     LPBYTE lpData, LPDWORD lpcbData),
                    (override));

        MOCK_METHOD(LSTATUS, RegOpenKeyExWWrapper,
                    (HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions, REGSAM samDesired,
                     PHKEY phkResult),
                    (override));

        MOCK_METHOD(LSTATUS, RegEnumKeyExWWrapper,
                    (HKEY hKey, DWORD dwIndex, LPWSTR lpName, LPDWORD lpcchName,
                     LPDWORD lpReserved, LPWSTR lpClass, LPDWORD lpcchClass,
                     PFILETIME lpftLastWriteTime),
                    (override));

        MOCK_METHOD(DWORD, GetFileVersionInfoSizeWWrapper,
                    (LPCWSTR lptstrFilename, LPDWORD lpdwHandle),
                    (override));

        MOCK_METHOD(BOOL, GetFileVersionInfoWWrapper,
                    (LPCWSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData),
                    (override));

        MOCK_METHOD(BOOL, VerQueryValueWWrapper,
                    (LPCVOID pBlock, LPCWSTR lpSubBlock, LPVOID* lplpBuffer, PUINT puLen),
                    (override));
};

void setupWrapper(std::shared_ptr<MockIEExtensionsWrapper>& ieExtensionsWrapper, bool malformedName = false)
{
    EXPECT_CALL(*ieExtensionsWrapper,
                RegEnumKeyExWWrapper(::testing::_, ::testing::_, ::testing::_, ::testing::_,
                                     ::testing::_, ::testing::_, ::testing::_, ::testing::_))
    .WillRepeatedly([](HKEY hKey, DWORD dwIndex, wchar_t* lpName, DWORD * lpcchName,
                       LPDWORD, LPWSTR, LPDWORD, PFILETIME)
    {
        if (hKey == HKEY_USERS)
        {
            const wchar_t* names[] =
            {
                L"S-1-5-19",
                L"S-1-5-20",
                L"S-1-5-21-873499442-690455868-1617690636-1001"
            };

            if (dwIndex < 3)
            {
                size_t len = wcslen(names[dwIndex]);
                memcpy(lpName, names[dwIndex], len * sizeof(wchar_t));
                lpName[len] = L'\0';
                *lpcchName = static_cast<DWORD>(len);
                return ERROR_SUCCESS;
            }

            return ERROR_NO_MORE_ITEMS;
        }
        else if (hKey == (HKEY)0x128)
        {
            const wchar_t* name = L"{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}";

            if (dwIndex == 0)
            {
                size_t len = wcslen(name);
                memcpy(lpName, name, len * sizeof(wchar_t));
                lpName[len] = L'\0';
                *lpcchName = static_cast<DWORD>(len);
                return ERROR_SUCCESS;
            }

            return ERROR_NO_MORE_ITEMS;
        }
        else if (hKey == (HKEY)0x130)
        {
            const wchar_t* name = L"";

            if (dwIndex == 0)
            {
                size_t len = wcslen(name);
                memcpy(lpName, name, len * sizeof(wchar_t));
                lpName[len] = L'\0';
                *lpcchName = static_cast<DWORD>(len);
                return ERROR_SUCCESS;
            }

            return ERROR_NO_MORE_ITEMS;
        }

        // Catch-all for any other hKey to suppress warnings
        if (lpcchName && lpName)
        {
            lpName[0] = L'\0';
            *lpcchName = 0;
        }

        return ERROR_NO_MORE_ITEMS;
    });


    EXPECT_CALL(*ieExtensionsWrapper, RegOpenKeyExWWrapper(::testing::_, ::testing::_, 0, KEY_READ, ::testing::_))
    .WillRepeatedly([](HKEY, LPCWSTR lpSubKey, DWORD, REGSAM,
                       PHKEY phkResult)
    {

        if (wcscmp(lpSubKey, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects") == 0)
        {
            *phkResult = reinterpret_cast<HKEY>(0x128);
            return ERROR_SUCCESS;
        }
        else if (wcscmp(lpSubKey, L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects") == 0)
        {
            *phkResult = reinterpret_cast<HKEY>(0x128);
            return ERROR_SUCCESS;
        }
        else if (wcscmp(lpSubKey, L"S-1-5-21-873499442-690455868-1617690636-1001\\SOFTWARE\\Microsoft\\Internet Explorer\\URLSearchHooks") == 0)
        {
            *phkResult = reinterpret_cast<HKEY>(0x130);
            return ERROR_SUCCESS;
        }
        else if (wcscmp(lpSubKey, L"SOFTWARE\\Classes\\CLSID\\{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}\\InProcServer32") == 0)
        {
            *phkResult = reinterpret_cast<HKEY>(0x132);
            return ERROR_SUCCESS;
        }
        else if (wcscmp(lpSubKey, L"SOFTWARE\\Classes\\CLSID\\{CFBFAE00-17A6-11D0-99CB-00C04FD64497}\\InProcServer32") == 0)
        {
            *phkResult = reinterpret_cast<HKEY>(0x134);
            return ERROR_SUCCESS;
        }
        else if (wcscmp(lpSubKey, L"CLSID\\{1FD49718-1D00-4B19-AF5F-070AF6D5D54C}") == 0)
        {
            *phkResult = reinterpret_cast<HKEY>(0x136);
            return ERROR_SUCCESS;
        }
        else if (wcscmp(lpSubKey, L"CLSID\\{CFBFAE00-17A6-11D0-99CB-00C04FD64497}") == 0)
        {
            *phkResult = reinterpret_cast<HKEY>(0x138);
            return ERROR_SUCCESS;
        }

        // Catch-all for any other keys
        if (phkResult)
        {
            *phkResult = nullptr;
        }

        return ERROR_NO_MORE_ITEMS;
    });

    EXPECT_CALL(*ieExtensionsWrapper,
                RegEnumValueWWrapper(::testing::_, 0, ::testing::_, ::testing::_,
                                     ::testing::_, ::testing::_, ::testing::_, ::testing::_))
    .WillRepeatedly([](HKEY hKey, DWORD dwIndex, LPWSTR lpValueName, LPDWORD lpcchValueName,
                       LPDWORD, LPDWORD, LPBYTE, LPDWORD)
    {
        if (hKey == (HKEY)0x130 && dwIndex == 0)
        {
            const wchar_t* guid = L"{CFBFAE00-17A6-11D0-99CB-00C04FD64497}";
            size_t len = wcslen(guid);

            memcpy(lpValueName, guid, len * sizeof(wchar_t));
            lpValueName[len] = L'\0';                // null terminate

            if (lpcchValueName)
            {
                *lpcchValueName = static_cast<DWORD>(len);
            }

            return ERROR_SUCCESS;
        }

        return ERROR_NO_MORE_ITEMS;  // default if not matching
    });

    EXPECT_CALL(*ieExtensionsWrapper,
                RegQueryValueExWWrapper(::testing::_, ::testing::StrEq(L""), ::testing::_, ::testing::_, ::testing::_, ::testing::_))
    .WillRepeatedly([malformedName](HKEY hKey, LPCWSTR lpValueName, LPDWORD,
                       LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
    {
        if (wcscmp(lpValueName, L"") != 0)
        {
            return ERROR_FILE_NOT_FOUND;  // not querying default value
        }

        const wchar_t* value = nullptr;

        if (hKey == (HKEY)0x132)
        {
            value = L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\139.0.3405.111\\BHO\\\u0422\u0435\u0441\u0442.dll";
        }
        else if (hKey == (HKEY)0x134)
        {
            value = L"C:\\Windows\\SysWOW64\\ieframe.dll";
        }
        else if (hKey == (HKEY)0x136)
        {
            value = malformedName ? L"\xD800" : L"IEToEdge \u4E2D";
        }
        else if (hKey == (HKEY)0x138)
        {
            value = L"Microsoft Url Search Hook";
        }
        else
        {
            return ERROR_FILE_NOT_FOUND;  // no value for other keys
        }

        size_t len = wcslen(value) + 1;  // include null terminator

        if (lpType)
        {
            *lpType = REG_SZ;
        }

        if (lpcbData)
        {
            *lpcbData = static_cast<DWORD>(len * sizeof(wchar_t));
        }

        if (lpData)
        {
            memcpy(lpData, value, len * sizeof(wchar_t));
        }

        return ERROR_SUCCESS;
    });

    EXPECT_CALL(*ieExtensionsWrapper,
                GetFileVersionInfoSizeWWrapper(::testing::_, ::testing::_))
    .WillOnce([](LPCWSTR filename, LPDWORD lpdwHandle) -> DWORD
    {
        EXPECT_STREQ(filename, L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\139.0.3405.111\\BHO\\\u0422\u0435\u0441\u0442.dll");
        if (lpdwHandle) *lpdwHandle = 0;
        return 2132;
    })
    .WillOnce([](LPCWSTR filename, LPDWORD lpdwHandle) -> DWORD
    {
        EXPECT_STREQ(filename, L"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\139.0.3405.111\\BHO\\\u0422\u0435\u0441\u0442.dll");
        if (lpdwHandle) *lpdwHandle = 0;
        return 2132;
    })
    .WillOnce([](LPCWSTR, LPDWORD lpdwHandle) -> DWORD
    {
        if (lpdwHandle) *lpdwHandle = 0;
        return 1844;
    });

    EXPECT_CALL(*ieExtensionsWrapper,
                GetFileVersionInfoWWrapper(::testing::_, ::testing::_, ::testing::_, ::testing::_))
    .WillOnce([](LPCWSTR, DWORD, DWORD dwLen, LPVOID lpData) -> BOOL
    {
        const char data[] =
        "☺ FileDescription     IEToEdge BHO     > ☼ ☺ FileVersion     139.0.3405.119 "
        "F‼ ☺ InternalName   ie_to_edge_bho_dll "
        "É6 ☺ LegalCopyright   Copyright Microsoft Corporation. All rights reserved. "
        "N‼ ☺ OriginalFilename   ie_to_edge_bho. "
        "☺ ProductName     IEToEdge BHO     "
        "B☼ ☺ ProductVersion   139.0.3405.119";
        memcpy(lpData, data, std::min<DWORD>(dwLen, sizeof(data)));
        return TRUE;
    })
    .WillOnce([](LPCWSTR, DWORD, DWORD dwLen, LPVOID lpData) -> BOOL
    {
        const char data[] =
        "☺ FileDescription     IEToEdge BHO     > ☼ ☺ FileVersion     139.0.3405.119 "
        "F‼ ☺ InternalName   ie_to_edge_bho_dll "
        "É6 ☺ LegalCopyright   Copyright Microsoft Corporation. All rights reserved. "
        "N‼ ☺ OriginalFilename   ie_to_edge_bho. "
        "☺ ProductName     IEToEdge BHO     "
        "B☼ ☺ ProductVersion   139.0.3405.119";
        memcpy(lpData, data, std::min<DWORD>(dwLen, sizeof(data)));
        return TRUE;
    })
    .WillOnce([](LPCWSTR, DWORD, DWORD dwLen, LPVOID lpData) -> BOOL
    {
        const char data[] =
        "ÿ♥4   VS_VERSION_INFO     "
        "☺ StringFileInfo "
        "☺ 040904B0 "
        "CompanyName     Microsoft Corporation "
        "FileDescription     Internet Browser "
        "FileVersion     11.00.26100.1742 (WinBuild.160101.0800) "
        "InternalName   IEFRAME.DLL "
        "LegalCopyright   Microsoft Corporation. All rights reserved. "
        "OriginalFilename   IEFRAME.DLL.MUI "
        "ProductName     Internet Explorer "
        "ProductVersion   11.00.26100.1742";
        memcpy(lpData, data, std::min<DWORD>(dwLen, sizeof(data)));
        return TRUE;
    });

    EXPECT_CALL(*ieExtensionsWrapper,
                VerQueryValueWWrapper(::testing::_, ::testing::_, ::testing::_, ::testing::_))
    .WillOnce([](const void*, LPCWSTR, LPVOID * lplpBuffer, PUINT puLen)
    {
        static VS_FIXEDFILEINFO fixedFileInfo {};
        fixedFileInfo.dwFileVersionMS = (139 << 16) | 0;
        fixedFileInfo.dwFileVersionLS = (3405 << 16) | 119;
        *lplpBuffer = &fixedFileInfo;
        *puLen = sizeof(fixedFileInfo);
        return TRUE;
    })
    .WillOnce([](const void*, LPCWSTR, LPVOID * lplpBuffer, PUINT puLen)
    {
        static VS_FIXEDFILEINFO fixedFileInfo {};
        fixedFileInfo.dwFileVersionMS = (139 << 16) | 0;
        fixedFileInfo.dwFileVersionLS = (3405 << 16) | 119;
        *lplpBuffer = &fixedFileInfo;
        *puLen = sizeof(fixedFileInfo);
        return TRUE;
    })
    .WillOnce([](const void*, LPCWSTR, LPVOID * lplpBuffer, PUINT puLen)
    {
        static VS_FIXEDFILEINFO fixedFileInfo {};
        fixedFileInfo.dwFileVersionMS = (11 << 16) | 0;
        fixedFileInfo.dwFileVersionLS = (26100 << 16) | 1742;
        *lplpBuffer = &fixedFileInfo;
        *puLen = sizeof(fixedFileInfo);
        return TRUE;
    });

    // Mock registry key closing
    EXPECT_CALL(*ieExtensionsWrapper, RegCloseKeyWrapper(::testing::_))
    .WillRepeatedly(::testing::Return(ERROR_SUCCESS));
}

TEST(IEExplorerTests, NumberOfExtensions)
{
    auto ieExtensionsWrapper = std::make_shared<MockIEExtensionsWrapper>();

    setupWrapper(ieExtensionsWrapper);

    IEExtensionsProvider ieExtensionsProvider(ieExtensionsWrapper);
    nlohmann::json extensionsJson = ieExtensionsProvider.collect();
    ASSERT_EQ(extensionsJson.size(), static_cast<size_t>(3));
    EXPECT_EQ(extensionsJson[0]["name"], u8"IEToEdge \u4E2D");
    EXPECT_EQ(extensionsJson[0]["path"], u8"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\139.0.3405.111\\BHO\\\u0422\u0435\u0441\u0442.dll");
    EXPECT_NO_THROW(extensionsJson.dump());
}

TEST(IEExplorerTests, NetworkExecutablePathIsNotOpened)
{
    auto ieExtensionsWrapper = std::make_shared<MockIEExtensionsWrapper>();
    const auto bhoKey {reinterpret_cast<HKEY>(0x200)};
    const auto serverKey {reinterpret_cast<HKEY>(0x202)};

    EXPECT_CALL(*ieExtensionsWrapper, RegOpenKeyExWWrapper(::testing::_, ::testing::_, 0, KEY_READ, ::testing::_))
    .WillRepeatedly([&](HKEY hive, LPCWSTR lpSubKey, DWORD, REGSAM, PHKEY phkResult)
    {
        if (hive == HKEY_LOCAL_MACHINE && wcscmp(lpSubKey, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Browser Helper Objects") == 0)
        {
            *phkResult = bhoKey;
            return ERROR_SUCCESS;
        }

        if (hive == HKEY_LOCAL_MACHINE && wcscmp(lpSubKey, L"SOFTWARE\\Classes\\CLSID\\{6873AAAA-0000-4000-8000-000000006873}\\InProcServer32") == 0)
        {
            *phkResult = serverKey;
            return ERROR_SUCCESS;
        }

        return ERROR_FILE_NOT_FOUND;
    });

    EXPECT_CALL(*ieExtensionsWrapper, RegEnumKeyExWWrapper(::testing::_, ::testing::_, ::testing::_, ::testing::_,
                                                           ::testing::_, ::testing::_, ::testing::_, ::testing::_))
    .WillRepeatedly([&](HKEY hKey, DWORD dwIndex, wchar_t* lpName, DWORD * lpcchName, LPDWORD, LPWSTR, LPDWORD, PFILETIME)
    {
        if (hKey == bhoKey && dwIndex == 0)
        {
            wcscpy(lpName, L"{6873AAAA-0000-4000-8000-000000006873}");
            *lpcchName = static_cast<DWORD>(wcslen(lpName));
            return ERROR_SUCCESS;
        }

        return ERROR_NO_MORE_ITEMS;
    });

    EXPECT_CALL(*ieExtensionsWrapper, RegQueryValueExWWrapper(::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_, ::testing::_))
    .WillRepeatedly([&](HKEY hKey, LPCWSTR, LPDWORD, LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData)
    {
        if (hKey != serverKey)
        {
            return ERROR_FILE_NOT_FOUND;
        }

        const wchar_t value[] = L"\\\\10.0.0.5\\share\\bho.dll";

        if (lpType) *lpType = REG_SZ;

        if (lpcbData) *lpcbData = sizeof(value);

        if (lpData) memcpy(lpData, value, sizeof(value));

        return ERROR_SUCCESS;
    });

    EXPECT_CALL(*ieExtensionsWrapper, RegCloseKeyWrapper(::testing::_)).WillRepeatedly(::testing::Return(ERROR_SUCCESS));
    EXPECT_CALL(*ieExtensionsWrapper, GetFileVersionInfoSizeWWrapper(::testing::_, ::testing::_)).Times(0);

    IEExtensionsProvider ieExtensionsProvider(ieExtensionsWrapper);
    nlohmann::json extensionsJson = ieExtensionsProvider.collect();

    ASSERT_EQ(extensionsJson.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensionsJson[0]["path"], "\\\\10.0.0.5\\share\\bho.dll");
    EXPECT_EQ(extensionsJson[0]["version"], "No version info");
}


TEST(IEExplorerTests, MalformedNameDoesNotDiscardOtherExtensions)
{
    auto wrapper = std::make_shared<MockIEExtensionsWrapper>();
    setupWrapper(wrapper, true);
    IEExtensionsProvider provider(wrapper);
    const auto extensions = provider.collect();

    ASSERT_EQ(extensions.size(), static_cast<size_t>(3));
    EXPECT_EQ(extensions[0]["name"], "");
    EXPECT_EQ(extensions[2]["name"], "Microsoft Url Search Hook");
    EXPECT_NO_THROW(extensions.dump());
}
