/*
 * Wazuh shared modules utils
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */
#ifdef WIN32
#include "registryHelper_test.h"
#include "registryHelper.h"

constexpr auto CENTRAL_PROCESSOR_REGISTRY {"HARDWARE\\DESCRIPTION\\System\\CentralProcessor"};
constexpr auto CENTRAL_PROCESSOR_REGISTRY_0 {"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0"};

void RegistryUtilsTest::SetUp() {};

void RegistryUtilsTest::TearDown() {};

TEST_F(RegistryUtilsTest, RegistryString)
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0);
    const auto result {reg.string("ProcessorNameString")};
    EXPECT_FALSE(result.empty());
}

TEST_F(RegistryUtilsTest, RegistryStringNoThrow)
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0);
    std::string value;
    const auto result {reg.string("SomeWrongValue", value)};
    EXPECT_TRUE(value.empty());
    EXPECT_FALSE(result);
}

constexpr auto STRING_TEST_SUBKEY {"WazuhTestString"};
constexpr auto PACKAGE_NAME {"Security Update for Microsoft PowerPoint 2010 (KB4504702) 64-Bit Edition"};
constexpr auto PACKAGE_NAME_W {L"Security Update for Microsoft PowerPoint 2010 (KB4504702) 64-Bit Edition"};

// Writes raw value data under HKCU\WazuhTestString, bypassing any size fix-up.
static ::testing::AssertionResult setRawValue(const wchar_t* name, const DWORD type, const void* data, const DWORD size)
{
    HKEY handler;
    auto result {RegCreateKeyEx(HKEY_CURRENT_USER,
                                STRING_TEST_SUBKEY,
                                0,
                                nullptr,
                                REG_OPTION_NON_VOLATILE,
                                KEY_ALL_ACCESS,
                                nullptr,
                                &handler,
                                nullptr)};

    if (ERROR_SUCCESS != result)
    {
        return ::testing::AssertionFailure() << "RegCreateKeyEx failed: " << result;
    }

    result = RegSetValueExW(handler, name, 0, type, reinterpret_cast<const BYTE*>(data), size);
    RegCloseKey(handler);

    if (ERROR_SUCCESS != result)
    {
        return ::testing::AssertionFailure() << "RegSetValueExW failed: " << result;
    }

    return ::testing::AssertionSuccess();
}

class RegistryStringTest : public ::testing::Test
{
protected:
    void TearDown() override
    {
        RegDeleteTree(HKEY_CURRENT_USER, STRING_TEST_SUBKEY);
    }
};

TEST_F(RegistryStringTest, WellFormedString)
{
    ASSERT_TRUE(setRawValue(
        L"Name", REG_SZ, PACKAGE_NAME_W, static_cast<DWORD>((wcslen(PACKAGE_NAME_W) + 1) * sizeof(wchar_t))));

    EXPECT_EQ(PACKAGE_NAME, Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name"));
}

TEST_F(RegistryStringTest, StringWithoutTerminator)
{
    ASSERT_TRUE(
        setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, static_cast<DWORD>(wcslen(PACKAGE_NAME_W) * sizeof(wchar_t))));

    EXPECT_EQ(PACKAGE_NAME, Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name"));
}

TEST_F(RegistryStringTest, StringWithOddByteCount)
{
    // Half of the terminator is stored: the ANSI API returns the characters without any terminator.
    ASSERT_TRUE(
        setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, static_cast<DWORD>(wcslen(PACKAGE_NAME_W) * sizeof(wchar_t) + 1)));

    EXPECT_EQ(PACKAGE_NAME, Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name"));
}

TEST_F(RegistryStringTest, ExpandStringWithOddByteCount)
{
    ASSERT_TRUE(setRawValue(
        L"Path", REG_EXPAND_SZ, L"C:\\Wazuh", static_cast<DWORD>(wcslen(L"C:\\Wazuh") * sizeof(wchar_t) + 1)));

    EXPECT_EQ("C:\\Wazuh", Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Path"));
}

TEST_F(RegistryStringTest, StringTooShortForOneCharacter)
{
    ASSERT_TRUE(setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, 1));

    std::string value {"untouched"};
    EXPECT_TRUE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name", value));
    EXPECT_EQ("", value);
}

TEST_F(RegistryStringTest, EmptyStringWithoutData)
{
    ASSERT_TRUE(setRawValue(L"Name", REG_SZ, nullptr, 0));

    std::string value {"untouched"};
    EXPECT_TRUE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name", value));
    EXPECT_EQ("", value);
}

TEST_F(RegistryStringTest, MultiStringReturnsFirstString)
{
    constexpr wchar_t data[] {L"first\0second\0"};
    ASSERT_TRUE(setRawValue(L"Multi", REG_MULTI_SZ, data, sizeof(data)));

    EXPECT_EQ("first", Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Multi"));
}

TEST_F(RegistryStringTest, BinaryValueIsNotAString)
{
    ASSERT_TRUE(setRawValue(L"Name", REG_BINARY, PACKAGE_NAME, static_cast<DWORD>(strlen(PACKAGE_NAME))));

    const Utils::Registry reg(HKEY_CURRENT_USER, STRING_TEST_SUBKEY);

    // std::system_error (a failed read) is also a std::runtime_error: only the type refusal passes.
    try
    {
        reg.string("Name");
        ADD_FAILURE() << "A REG_BINARY value was read as a string";
    }
    catch (const std::system_error& e)
    {
        ADD_FAILURE() << "The read failed instead of refusing the type: " << e.what();
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string::npos, std::string {e.what()}.find("is not a string"));
    }

    std::string value {"untouched"};
    EXPECT_FALSE(reg.string("Name", value));
    EXPECT_EQ("untouched", value);
}

TEST_F(RegistryStringTest, EmptyBinaryValueIsNotAString)
{
    ASSERT_TRUE(setRawValue(L"Name", REG_BINARY, nullptr, 0));

    std::string value {"untouched"};
    EXPECT_FALSE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Name", value));
    EXPECT_EQ("untouched", value);
}

TEST_F(RegistryStringTest, DwordValueIsNotAString)
{
    const DWORD data {0x41414141};
    ASSERT_TRUE(setRawValue(L"Version", REG_DWORD, &data, sizeof(data)));

    std::string value {"untouched"};
    EXPECT_FALSE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).string("Version", value));
    EXPECT_EQ("untouched", value);
}

TEST_F(RegistryStringTest, QwordShorterThanEightBytes)
{
    constexpr ULONGLONG data {0x0000000000414141};
    ASSERT_TRUE(setRawValue(L"InstallTime", REG_QWORD, &data, 3));

    ULONGLONG value {0x1122334455667788};
    EXPECT_FALSE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).qword("InstallTime", value));
    EXPECT_EQ(0x1122334455667788u, value);
}

TEST_F(RegistryStringTest, QwordWithEightBytes)
{
    constexpr ULONGLONG data {0x01D9A1B2C3D4E5F6};
    ASSERT_TRUE(setRawValue(L"InstallTime", REG_QWORD, &data, sizeof(data)));

    ULONGLONG value {0};
    EXPECT_TRUE(Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).qword("InstallTime", value));
    EXPECT_EQ(data, value);
}

TEST_F(RegistryStringTest, GetValueStringWithOddByteCount)
{
    ASSERT_TRUE(
        setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, static_cast<DWORD>(wcslen(PACKAGE_NAME_W) * sizeof(wchar_t) + 1)));

    EXPECT_EQ(PACKAGE_NAME, Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).getValue("Name"));
}

TEST_F(RegistryStringTest, GetValueExpandStringWithoutTerminator)
{
    ASSERT_TRUE(
        setRawValue(L"Path", REG_EXPAND_SZ, L"C:\\Wazuh", static_cast<DWORD>(wcslen(L"C:\\Wazuh") * sizeof(wchar_t))));

    EXPECT_EQ("C:\\Wazuh", Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).getValue("Path"));
}

TEST_F(RegistryStringTest, GetValueStringTooShortForOneCharacter)
{
    ASSERT_TRUE(setRawValue(L"Name", REG_SZ, PACKAGE_NAME_W, 1));

    EXPECT_EQ("", Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).getValue("Name"));
}

TEST_F(RegistryStringTest, GetValueEmptyString)
{
    ASSERT_TRUE(setRawValue(L"Name", REG_SZ, nullptr, 0));

    EXPECT_EQ("", Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).getValue("Name"));
}

TEST_F(RegistryStringTest, GetValueMultiString)
{
    constexpr wchar_t data[] {L"first\0second\0"};
    ASSERT_TRUE(setRawValue(L"Multi", REG_MULTI_SZ, data, sizeof(data)));

    EXPECT_EQ("first second", Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).getValue("Multi"));
}

TEST_F(RegistryStringTest, GetValueDwordWithFourBytes)
{
    const DWORD data {0x41414141};
    ASSERT_TRUE(setRawValue(L"Number", REG_DWORD, &data, sizeof(data)));

    EXPECT_EQ(std::to_string(data), Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).getValue("Number"));
}

// The size is refused, not the read: std::system_error would also be a std::runtime_error.
static ::testing::AssertionResult getValueIsRefused(const std::string& valueName)
{
    try
    {
        const auto value {Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).getValue(valueName)};
        return ::testing::AssertionFailure() << "Read as \"" << value << "\"";
    }
    catch (const std::system_error& e)
    {
        return ::testing::AssertionFailure() << "The read failed: " << e.what();
    }
    catch (const std::runtime_error&)
    {
        return ::testing::AssertionSuccess();
    }
}

TEST_F(RegistryStringTest, GetValueDwordShorterThanFourBytes)
{
    const DWORD data {0x00004141};
    ASSERT_TRUE(setRawValue(L"Number", REG_DWORD, &data, 2));

    EXPECT_TRUE(getValueIsRefused("Number"));
}

TEST_F(RegistryStringTest, GetValueEmptyDword)
{
    ASSERT_TRUE(setRawValue(L"Number", REG_DWORD, nullptr, 0));

    EXPECT_TRUE(getValueIsRefused("Number"));
}

TEST_F(RegistryStringTest, GetValueQwordWithEightBytes)
{
    constexpr ULONGLONG data {0x01D9A1B2C3D4E5F6};
    ASSERT_TRUE(setRawValue(L"InstallTime", REG_QWORD, &data, sizeof(data)));

    EXPECT_EQ(std::to_string(data), Utils::Registry(HKEY_CURRENT_USER, STRING_TEST_SUBKEY).getValue("InstallTime"));
}

TEST_F(RegistryStringTest, GetValueQwordShorterThanEightBytes)
{
    constexpr ULONGLONG data {0x0000000000414141};
    ASSERT_TRUE(setRawValue(L"InstallTime", REG_QWORD, &data, 3));

    EXPECT_TRUE(getValueIsRefused("InstallTime"));
}

TEST_F(RegistryStringTest, GetValueBinaryIsRefused)
{
    ASSERT_TRUE(setRawValue(L"Name", REG_BINARY, PACKAGE_NAME, static_cast<DWORD>(strlen(PACKAGE_NAME))));

    EXPECT_TRUE(getValueIsRefused("Name"));
}

TEST_F(RegistryStringTest, DwordWithFourBytes)
{
    const DWORD data {0x41414141};
    ASSERT_TRUE(setRawValue(L"Number", REG_DWORD, &data, sizeof(data)));

    const Utils::Registry reg(HKEY_CURRENT_USER, STRING_TEST_SUBKEY);
    DWORD value {0};
    EXPECT_TRUE(reg.dword("Number", value));
    EXPECT_EQ(data, value);
    EXPECT_EQ(data, reg.dword("Number"));
}

TEST_F(RegistryStringTest, DwordShorterThanFourBytes)
{
    const DWORD data {0x00004141};
    ASSERT_TRUE(setRawValue(L"Number", REG_DWORD, &data, 2));

    const Utils::Registry reg(HKEY_CURRENT_USER, STRING_TEST_SUBKEY);
    DWORD value {0x11223344};
    EXPECT_FALSE(reg.dword("Number", value));
    EXPECT_EQ(0x11223344u, value);
    EXPECT_THROW(reg.dword("Number"), std::runtime_error);
}

TEST_F(RegistryStringTest, BinaryValueIsNotADword)
{
    const DWORD data {0x41414141};
    ASSERT_TRUE(setRawValue(L"Number", REG_BINARY, &data, sizeof(data)));

    const Utils::Registry reg(HKEY_CURRENT_USER, STRING_TEST_SUBKEY);
    DWORD value {0x11223344};
    EXPECT_FALSE(reg.dword("Number", value));
    EXPECT_EQ(0x11223344u, value);

    try
    {
        reg.dword("Number");
        ADD_FAILURE() << "A REG_BINARY value was read as a DWORD";
    }
    catch (const std::system_error& e)
    {
        ADD_FAILURE() << "The read failed instead of refusing the type: " << e.what();
    }
    catch (const std::runtime_error& e)
    {
        EXPECT_NE(std::string::npos, std::string {e.what()}.find("is not a DWORD"));
    }
}

TEST_F(RegistryUtilsTest, RegistryDWORD)
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0);
    const auto result {reg.dword("~MHz")};
    EXPECT_NE(0u, result);
}

TEST_F(RegistryUtilsTest, RegistryDWORDNoThrow)
{
    DWORD value {0};
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0);
    const auto result {reg.dword("SomeWrongValue", value)};
    EXPECT_FALSE(result);
}

TEST_F(RegistryUtilsTest, RegistryDWORDRejectsAStringValue)
{
    // A REG_SZ of three characters fits the DWORD buffer, so without a type check its bytes
    // are returned as a number: "123" reads back as 3355185. The value must be rejected and
    // the caller's variable left untouched.
    HKEY handler;
    const LPCTSTR subkey {TEXT("WazuhTest")};
    LPCTSTR value {TEXT("Test")};
    const char data[] {"123"};
    DWORD valueRead {0xABCD};

    auto result {RegCreateKeyEx(
        HKEY_CURRENT_USER, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr)};
    EXPECT_EQ(ERROR_SUCCESS, result);

    result = RegSetValueEx(handler, value, 0, REG_SZ, reinterpret_cast<const BYTE*>(data), sizeof(data));
    EXPECT_EQ(ERROR_SUCCESS, result);

    Utils::Registry reg(HKEY_CURRENT_USER, subkey);
    EXPECT_FALSE(reg.dword(value, valueRead));
    EXPECT_EQ(0xABCD, valueRead);

    RegDeleteKeyEx(HKEY_CURRENT_USER, subkey, KEY_WOW64_64KEY, 0);
    RegCloseKey(handler);
}

TEST_F(RegistryUtilsTest, RegistryDWORDReadsARealDword)
{
    HKEY handler;
    const LPCTSTR subkey {TEXT("WazuhTest")};
    LPCTSTR value {TEXT("Test")};
    DWORD data {153600};
    DWORD valueRead {0};

    auto result {RegCreateKeyEx(
        HKEY_CURRENT_USER, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr)};
    EXPECT_EQ(ERROR_SUCCESS, result);

    result = RegSetValueEx(handler, value, 0, REG_DWORD, reinterpret_cast<LPBYTE>(&data), sizeof(DWORD));
    EXPECT_EQ(ERROR_SUCCESS, result);

    Utils::Registry reg(HKEY_CURRENT_USER, subkey);
    EXPECT_TRUE(reg.dword(value, valueRead));
    EXPECT_EQ(data, valueRead);

    RegDeleteKeyEx(HKEY_CURRENT_USER, subkey, KEY_WOW64_64KEY, 0);
    RegCloseKey(handler);
}

TEST_F(RegistryUtilsTest, RegistryQWORD)
{
    HKEY handler;
    const LPCTSTR subkey {TEXT("WazuhTest")};
    LPCTSTR value {TEXT("Test")};
    ULONGLONG data {0xF00000000000000};
    ULONGLONG valueRead {0};

    auto result {RegCreateKeyEx(
        HKEY_CURRENT_USER, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr)};
    EXPECT_EQ(ERROR_SUCCESS, result);

    result = RegSetValueEx(handler, value, 0, REG_QWORD, reinterpret_cast<LPBYTE>(&data), sizeof(ULONGLONG));
    EXPECT_EQ(ERROR_SUCCESS, result);

    Utils::Registry reg(HKEY_CURRENT_USER, subkey);
    result = reg.qword(value, valueRead);
    EXPECT_TRUE(result);
    EXPECT_EQ(data, valueRead);

    RegDeleteKeyEx(HKEY_CURRENT_USER, subkey, KEY_WOW64_64KEY, 0);
    RegCloseKey(handler);
}

TEST_F(RegistryUtilsTest, RegistryQWORDNoThrow)
{
    HKEY handler;
    const LPCTSTR subkey {TEXT("WazuhTest")};
    LPCTSTR value {TEXT("Test")};
    DWORD data {1};
    ULONGLONG valueRead {0};

    auto result {RegCreateKeyEx(
        HKEY_CURRENT_USER, subkey, 0, nullptr, REG_OPTION_NON_VOLATILE, KEY_ALL_ACCESS, nullptr, &handler, nullptr)};
    EXPECT_EQ(ERROR_SUCCESS, result);

    result = RegSetValueEx(handler, value, 0, REG_DWORD, reinterpret_cast<LPBYTE>(&data), sizeof(ULONGLONG));
    EXPECT_EQ(ERROR_SUCCESS, result);

    Utils::Registry reg(HKEY_CURRENT_USER, subkey);
    result = reg.qword(value, valueRead);
    EXPECT_FALSE(result);
    EXPECT_EQ(0u, valueRead);

    RegDeleteKeyEx(HKEY_CURRENT_USER, subkey, KEY_WOW64_64KEY, 0);
    RegCloseKey(handler);
}

TEST_F(RegistryUtilsTest, RegistryEnumerate)
{
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY, KEY_ENUMERATE_SUB_KEYS | KEY_READ);
    const auto result {reg.enumerate()};
    EXPECT_NE(0u, result.size());
}

TEST_F(RegistryUtilsTest, RegistryEnumerateNoThrow)
{
    std::vector<std::string> values;
    Utils::Registry reg(HKEY_LOCAL_MACHINE, CENTRAL_PROCESSOR_REGISTRY_0, KEY_ENUMERATE_SUB_KEYS | KEY_READ);
    reg.enumerate(values);
    EXPECT_EQ(0u, values.size());
}

TEST_F(RegistryUtilsTest, KeyExistsWithExplicitView)
{
    EXPECT_TRUE(Utils::Registry::KeyExists("HKEY_LOCAL_MACHINE", CENTRAL_PROCESSOR_REGISTRY_0));
    EXPECT_TRUE(
        Utils::Registry::KeyExists("HKEY_LOCAL_MACHINE", CENTRAL_PROCESSOR_REGISTRY_0, KEY_READ | KEY_WOW64_64KEY));
    EXPECT_TRUE(
        Utils::Registry::KeyExists("HKEY_LOCAL_MACHINE", CENTRAL_PROCESSOR_REGISTRY_0, KEY_READ | KEY_WOW64_32KEY));
    EXPECT_FALSE(Utils::Registry::KeyExists(
        "HKEY_LOCAL_MACHINE", "SOFTWARE\\WazuhNonExistentKeyForTest", KEY_READ | KEY_WOW64_64KEY));
}

TEST_F(RegistryUtilsTest, ExpandRegistryPathSkipsKeysNamedWithWildcards)
{
    HKEY handler;
    ASSERT_EQ(ERROR_SUCCESS,
              RegCreateKeyEx(HKEY_CURRENT_USER,
                             TEXT("WazuhTestExpand\\*\\InstallPath"),
                             0,
                             nullptr,
                             REG_OPTION_NON_VOLATILE,
                             KEY_ALL_ACCESS,
                             nullptr,
                             &handler,
                             nullptr));
    RegCloseKey(handler);
    ASSERT_EQ(ERROR_SUCCESS,
              RegCreateKeyEx(HKEY_CURRENT_USER,
                             TEXT("WazuhTestExpand\\3.12\\InstallPath"),
                             0,
                             nullptr,
                             REG_OPTION_NON_VOLATILE,
                             KEY_ALL_ACCESS,
                             nullptr,
                             &handler,
                             nullptr));
    RegCloseKey(handler);

    std::vector<std::string> keys;
    Utils::expandRegistryPath(HKEY_CURRENT_USER, "WazuhTestExpand\\*\\InstallPath", keys);

    EXPECT_EQ(std::vector<std::string> {"WazuhTestExpand\\3.12\\InstallPath"}, keys);

    RegDeleteTree(HKEY_CURRENT_USER, TEXT("WazuhTestExpand"));
}

#endif
