/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */


#include <set>
#include <stdio.h>
#include <cstring>
#include "packages/packagesWindowsParserHelper.h"
#include "osinfo/sysOsInfoWin.h"
#include "sysInfoWin_test.h"
#include <sddl.h>
#include <iostream>


void SysInfoWinTest::SetUp() {};
void SysInfoWinTest::TearDown() {};

TEST_F(SysInfoWinTest, test_estimated_size_to_bytes)
{
    // A published value of 0. The caller also stores 0 when an installer publishes nothing,
    // and either way that 0 is reported as null when the document is built.
    EXPECT_EQ(0, PackageWindowsHelper::estimatedSizeToBytes(0));

    // The registry publishes KiB; the field is in bytes, as it is for Debian packages.
    EXPECT_EQ(1024, PackageWindowsHelper::estimatedSizeToBytes(1));
    EXPECT_EQ(1048576, PackageWindowsHelper::estimatedSizeToBytes(1024));
    EXPECT_EQ(157286400, PackageWindowsHelper::estimatedSizeToBytes(153600));
}

TEST_F(SysInfoWinTest, test_estimated_size_does_not_overflow)
{
    // EstimatedSize is a REG_DWORD, so the widest value it can carry is 0xFFFFFFFF KiB.
    // Multiplying in 32 bits would wrap; the result has to stay positive and exact.
    const int64_t widest { PackageWindowsHelper::estimatedSizeToBytes(0xFFFFFFFF) };
    EXPECT_EQ(4398046510080LL, widest);
    EXPECT_GT(widest, 0);

    // 4 GiB exactly, where an unsigned 32-bit multiply wraps to 0. A signed one would
    // already have overflowed at half of it.
    EXPECT_EQ(4294967296LL, PackageWindowsHelper::estimatedSizeToBytes(4194304));
    EXPECT_EQ(2147483648LL, PackageWindowsHelper::estimatedSizeToBytes(2097152));
}

TEST_F(SysInfoWinTest, InstallTimeIsTheKeyModificationTimeInUTC)
{
    // UTC+9 and UTC-8, without DST rules, so the expected values do not depend on the C runtime
    const char* const timezones[] {"JST-9", "PST8"};

    for (const auto* tz : timezones)
    {
        const ScopedTimezone timezone { tz };

        // No InstallDate: the key's last write time, not shifted by the host offset
        EXPECT_EQ("2026-10-23T18:02:28.000Z", PackageWindowsHelper::getInstallTime("", "2026/10/23 18:02:28")) << tz;
    }

    // InstallDate is the key's local date, which differs from its UTC date
    {
        const ScopedTimezone timezone { "JST-9" };
        // 2026/10/23 18:02:28 UTC is 2026/10/24 03:02:28 in UTC+9
        EXPECT_EQ("2026-10-23T18:02:28.000Z", PackageWindowsHelper::getInstallTime("20261024", "2026/10/23 18:02:28"));
    }
    {
        const ScopedTimezone timezone { "PST8" };
        // 2026/10/24 03:02:28 UTC is 2026/10/23 19:02:28 in UTC-8
        EXPECT_EQ("2026-10-24T03:02:28.000Z", PackageWindowsHelper::getInstallTime("20261023", "2026/10/24 03:02:28"));
    }

    // Installed while the host was in another time zone: InstallDate is the key's UTC date, not its local date
    {
        const ScopedTimezone timezone { "JST-9" };
        EXPECT_EQ("2026-10-26T17:44:00.000Z", PackageWindowsHelper::getInstallTime("20261026", "2026/10/26 17:44:00"));
    }
}

TEST_F(SysInfoWinTest, InstallTimeFromAnEarlierInstallDateIsItsLocalMidnightInUTC)
{
    const ScopedTimezone timezone { "JST-9" };

    EXPECT_EQ("2026-10-19T15:00:00.000Z", PackageWindowsHelper::getInstallTime("20261020", "2026/10/23 18:02:28"));
}

TEST_F(SysInfoWinTest, InstallTimeWithAnInvalidInstallDateIsTheKeyModificationTime)
{
    const ScopedTimezone timezone { "JST-9" };

    const char* const installDates[] {"00000000", "19691231", "20261301", "20261000", "2026102", "2026102a"};

    for (const auto* installDate : installDates)
    {
        EXPECT_EQ("2026-10-23T18:02:28.000Z", PackageWindowsHelper::getInstallTime(installDate, "2026/10/23 18:02:28")) << installDate;
    }
}

TEST_F(SysInfoWinTest, test_extract_HFValue_7618)
{
    // Invalid cases
    EXPECT_EQ("", PackageWindowsHelper::extractHFValue("KB"));
    EXPECT_EQ("", PackageWindowsHelper::extractHFValue("KBAAAAAA"));
    EXPECT_EQ("", PackageWindowsHelper::extractHFValue("AABBEEKB25A34111"));
    // Valid cases
    EXPECT_EQ("KB976902", PackageWindowsHelper::extractHFValue("KB976902\\KB976932\\SUPPORT\\SSU\\SAND\\5A42A8EB"));
    EXPECT_EQ("KB976932", PackageWindowsHelper::extractHFValue("KB976932\\SAND\\87C8A3D4"));
    EXPECT_EQ("KB2534111", PackageWindowsHelper::extractHFValue("KB2534111.MSU\\8847D77D"));
    EXPECT_EQ("KB2534111", PackageWindowsHelper::extractHFValue("KBKBKBKBKB2534111"));
    EXPECT_EQ("KB2534111", PackageWindowsHelper::extractHFValue("KB2534111"));
}

TEST_F(SysInfoWinTest, testHF_Valids_Format)
{
    std::set<std::string> ret;
    constexpr auto KB_FORMAT_REGEX_OK { "(KB+[0-9]{6,})"};
    constexpr auto KB_ONLY_FORMAT_REGEX { "(KB)"};
    constexpr auto KB_NO_NUMBERS_FORMAT_REGEX { "(KB+[a-z])"};
    constexpr auto KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX { "(KB+[0-9]{6,}+[aA-zZ])"};
    PackageWindowsHelper::addCbsAppliedHotfixes(PackageWindowsHelper::getCbsHotfixStates(HKEY_LOCAL_MACHINE, PackageWindowsHelper::WIN_REG_HOTFIX), ret);

    for (const auto& hf : ret)
    {
        EXPECT_TRUE(std::regex_match(hf, std::regex(KB_FORMAT_REGEX_OK)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_ONLY_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_NO_NUMBERS_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX)));
    }
}

TEST_F(SysInfoWinTest, testHF_NT_Valids_Format)
{
    std::set<std::string> ret;
    constexpr auto KB_FORMAT_REGEX_OK { "(KB+[0-9]{6,})"};
    constexpr auto KB_ONLY_FORMAT_REGEX { "(KB)"};
    constexpr auto KB_NO_NUMBERS_FORMAT_REGEX { "(KB+[a-z])"};
    constexpr auto KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX { "(KB+[0-9]{6,}+[aA-zZ])"};
    PackageWindowsHelper::getHotFixFromRegNT(HKEY_LOCAL_MACHINE, PackageWindowsHelper::VISTA_REG_HOTFIX, ret);

    for (const auto& hf : ret)
    {
        EXPECT_TRUE(std::regex_match(hf, std::regex(KB_FORMAT_REGEX_OK)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_ONLY_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_NO_NUMBERS_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX)));
    }
}

TEST_F(SysInfoWinTest, testHF_WOW_Valids_Format)
{
    std::set<std::string> ret;
    constexpr auto KB_FORMAT_REGEX_OK { "(KB+[0-9]{6,})"};
    constexpr auto KB_ONLY_FORMAT_REGEX { "(KB)"};
    constexpr auto KB_NO_NUMBERS_FORMAT_REGEX { "(KB+[a-z])"};
    constexpr auto KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX { "(KB+[0-9]{6,}+[aA-zZ])"};
    PackageWindowsHelper::getHotFixFromRegWOW(HKEY_LOCAL_MACHINE, PackageWindowsHelper::WIN_REG_WOW_HOTFIX, ret);

    for (const auto& hf : ret)
    {
        EXPECT_TRUE(std::regex_match(hf, std::regex(KB_FORMAT_REGEX_OK)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_ONLY_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_NO_NUMBERS_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX)));
    }
}

TEST_F(SysInfoWinTest, testHF_PRODUCT_Valids_Format)
{
    std::set<std::string> ret;
    constexpr auto KB_FORMAT_REGEX_OK { "(KB+[0-9]{6,})"};
    constexpr auto KB_ONLY_FORMAT_REGEX { "(KB)"};
    constexpr auto KB_NO_NUMBERS_FORMAT_REGEX { "(KB+[a-z])"};
    constexpr auto KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX { "(KB+[0-9]{6,}+[aA-zZ])"};
    PackageWindowsHelper::getHotFixFromRegProduct(HKEY_LOCAL_MACHINE, PackageWindowsHelper::WIN_REG_PRODUCT_HOTFIX, ret);

    for (const auto& hf : ret)
    {
        EXPECT_TRUE(std::regex_match(hf, std::regex(KB_FORMAT_REGEX_OK)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_ONLY_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_NO_NUMBERS_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX)));
    }
}

//  Test: Windows Management Instrumentation (WMI) to retrieve installed hotfixes
TEST_F(SysInfoWinTest, WmiLocatorCreationFailure)
{
    MockComHelper mockHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockHelper, CreateWmiLocator(::testing::_))
    .WillOnce(testing::Return(E_FAIL));

    EXPECT_THROW(QueryWMIHotFixes(hotfixSet, mockHelper), std::runtime_error);
}

TEST_F(SysInfoWinTest, WmiConnectToWmiServerFailure)
{
    MockComHelper mockComHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockComHelper, CreateWmiLocator(testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, ConnectToWmiServer(testing::_, testing::_, testing::_))
    .WillOnce(testing::Return(E_FAIL));

    EXPECT_THROW(QueryWMIHotFixes(hotfixSet, mockComHelper), std::runtime_error);
}

TEST_F(SysInfoWinTest, WmiSetProxyBlanket)
{
    MockComHelper mockComHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockComHelper, CreateWmiLocator(testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, ConnectToWmiServer(testing::_, testing::_, testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, SetProxyBlanket(testing::_))
    .WillOnce(testing::Return(E_FAIL));

    EXPECT_THROW(QueryWMIHotFixes(hotfixSet, mockComHelper), std::runtime_error);
}

TEST_F(SysInfoWinTest, WmiExecuteQuery)
{
    MockComHelper mockComHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockComHelper, CreateWmiLocator(testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, ConnectToWmiServer(testing::_, testing::_, testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, SetProxyBlanket(testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, ExecuteWmiQuery(testing::_, testing::_))
    .WillOnce(testing::Return(E_FAIL));

    EXPECT_THROW(QueryWMIHotFixes(hotfixSet, mockComHelper), std::runtime_error);
}

// Regression test for issue #38370: a Winmgmt that never signals end-of-enumeration
// (previously: Next(WBEM_INFINITE, ...) blocking the syscollector worker thread forever)
// must make QueryWMIHotFixes give up and throw once the overall ceiling is exceeded,
// not hang. Tiny timeouts keep this test fast instead of waiting on the multi-second
// production defaults.
TEST_F(SysInfoWinTest, WmiHotfixEnumerationTimeoutThrows)
{
    MockComHelper mockComHelper;
    MockEnumWbemClassObject mockEnum;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockComHelper, CreateWmiLocator(testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, ConnectToWmiServer(testing::_, testing::_, testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, SetProxyBlanket(testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, ExecuteWmiQuery(testing::_, testing::_))
    .WillOnce(testing::DoAll(
                  testing::SetArgReferee<1>(&mockEnum),
                  testing::Return(S_OK)));

    // Every call times out with no object ready -- never signals completion
    // (uReturn == 0 with a non-timeout HRESULT), so the only way out is the new
    // cumulative-elapsed-time ceiling.
    EXPECT_CALL(mockEnum, Next(testing::_, testing::_, testing::_, testing::_))
    .WillRepeatedly(testing::Return(WBEM_S_TIMEDOUT));

    EXPECT_THROW(QueryWMIHotFixesBounded(hotfixSet, mockComHelper, /*perCallTimeoutMs*/ 1, /*overallTimeoutMs*/ 5,
                                         WMI_CONNECT_MAX_WAIT_MS),
                 std::runtime_error);
}

// Regression test: a hard COM failure from Next() (e.g. a dropped remote WMI transport
// mid-enumeration) must make QueryWMIHotFixes give up and throw immediately, not fall
// through to the uReturn==0 check with stale state from a prior iteration.
TEST_F(SysInfoWinTest, WmiHotfixEnumerationNextFailureThrows)
{
    MockComHelper mockComHelper;
    MockEnumWbemClassObject mockEnum;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockComHelper, CreateWmiLocator(testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, ConnectToWmiServer(testing::_, testing::_, testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, SetProxyBlanket(testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockComHelper, ExecuteWmiQuery(testing::_, testing::_))
    .WillOnce(testing::DoAll(
                  testing::SetArgReferee<1>(&mockEnum),
                  testing::Return(S_OK)));

    EXPECT_CALL(mockEnum, Next(testing::_, testing::_, testing::_, testing::_))
    .WillOnce(testing::Return(WBEM_E_TRANSPORT_FAILURE));

    EXPECT_THROW(QueryWMIHotFixes(hotfixSet, mockComHelper), std::runtime_error);
}

TEST_F(SysInfoWinTest, WmiPopulatesWMIHotfixSetCorrectly)
{
    std::set<std::string> hotfixSet;
    ComHelper comHelper;

    HRESULT hres = CoInitializeEx(0, COINIT_MULTITHREADED);
    EXPECT_TRUE(SUCCEEDED(hres)) << "COM Initialization failed with HRESULT: " << std::hex << hres;

    QueryWMIHotFixes(hotfixSet, comHelper);

    constexpr auto KB_NO_NUMBERS_FORMAT_REGEX { "(KB+[a-z])"};
    constexpr auto KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX { "(KB+[0-9]{6,}+[aA-zZ])"};

    for (const auto& hf : hotfixSet)
    {
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_NO_NUMBERS_FORMAT_REGEX)));
        EXPECT_FALSE(std::regex_match(hf, std::regex(KB_WITH_NUMBERS_AND_LETTERS_FORMAT_REGEX)));
    }

    CoUninitialize();
}

// Test: Windows Update Agent (WUA) for installed update history,
TEST_F(SysInfoWinTest, WuaLocatorCreationFailure)
{
    MockComHelper mockHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockHelper, CreateUpdateSearcher(::testing::_))
    .WillOnce(testing::Return(E_FAIL));

    EXPECT_THROW(QueryWUHotFixes(hotfixSet, mockHelper), std::runtime_error);
}

TEST_F(SysInfoWinTest, WuaGetTotalHistoryCount)
{
    MockComHelper mockHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockHelper, CreateUpdateSearcher(::testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockHelper, GetTotalHistoryCount(::testing::_, ::testing::_))
    .WillOnce(testing::Return(E_FAIL));

    EXPECT_THROW(QueryWUHotFixes(hotfixSet, mockHelper), std::runtime_error);
}

TEST_F(SysInfoWinTest, WuaQueryHistory)
{
    MockComHelper mockHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockHelper, CreateUpdateSearcher(::testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockHelper, GetTotalHistoryCount(::testing::_, ::testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockHelper, QueryHistory(::testing::_, ::testing::_, ::testing::_))
    .WillOnce(testing::Return(E_FAIL));

    EXPECT_THROW(QueryWUHotFixes(hotfixSet, mockHelper), std::runtime_error);
}

TEST_F(SysInfoWinTest, GetHistoryTest)
{
    MockComHelper mockHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockHelper, CreateUpdateSearcher(::testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockHelper, GetTotalHistoryCount(::testing::_, ::testing::_))
    .WillOnce(testing::Return(S_OK));

    EXPECT_CALL(mockHelper, QueryHistory(::testing::_, ::testing::_, ::testing::_))
    .WillOnce(testing::Return(S_OK));

    long count = 4;
    EXPECT_CALL(mockHelper, GetCount(testing::_, testing::_))
    .WillOnce(testing::DoAll(testing::SetArgReferee<1>(count), testing::Return(S_OK)));

    for (int i = 0 ; i < count; i++)
    {

        EXPECT_CALL(mockHelper, GetItem(testing::_, i, testing::_))
        .WillOnce(testing::Return(S_OK));

        // Simulate getting the title
        EXPECT_CALL(mockHelper, GetTitle(testing::_, testing::_))
        .WillRepeatedly(testing::Invoke([](IUpdateHistoryEntry*, BSTR & title) -> HRESULT
        {
            title = SysAllocString(L"Security Update KB123456");
            return S_OK;
        }));
    }

    EXPECT_CALL(mockHelper, GetResultCode(testing::_, testing::_))
    .WillRepeatedly(testing::DoAll(testing::SetArgReferee<1>(orcSucceeded), testing::Return(S_OK)));
    EXPECT_CALL(mockHelper, GetOperation(testing::_, testing::_))
    .WillRepeatedly(testing::DoAll(testing::SetArgReferee<1>(uoInstallation), testing::Return(S_OK)));
    EXPECT_CALL(mockHelper, GetDate(testing::_, testing::_))
    .WillRepeatedly(testing::DoAll(testing::SetArgReferee<1>(DATE{1}), testing::Return(S_OK)));
    EXPECT_CALL(mockHelper, GetUpdateID(testing::_, testing::_)).WillRepeatedly(testing::Return(E_FAIL));

    QueryWUHotFixes(hotfixSet, mockHelper);

    EXPECT_EQ(hotfixSet.size(), static_cast<unsigned int>(1));
    EXPECT_EQ(*hotfixSet.begin(), "KB123456");
}

namespace
{
    struct FakeHistoryEntry
    {
        const wchar_t* title;
        UpdateOperation operation;
        OperationResultCode resultCode;
        DATE date;
        HRESULT getterResult {S_OK};
        const wchar_t* updateId {nullptr};
        bool throws {false};
    };

    // Serves the entries through the mock. The entry pointers stay null, so the getters
    // read the entry of the last GetItem call.
    std::set<std::string> queryFakeHistory(const std::vector<FakeHistoryEntry>& entries, const WindowsBuild& osBuild = {})
    {
        MockComHelper mockHelper;
        std::set<std::string> hotfixSet;
        LONG current {0};

        EXPECT_CALL(mockHelper, CreateUpdateSearcher(testing::_)).WillOnce(testing::Return(S_OK));
        EXPECT_CALL(mockHelper, GetTotalHistoryCount(testing::_, testing::_)).WillOnce(testing::Return(S_OK));
        EXPECT_CALL(mockHelper, QueryHistory(testing::_, testing::_, testing::_)).WillOnce(testing::Return(S_OK));
        EXPECT_CALL(mockHelper, GetCount(testing::_, testing::_))
        .WillOnce(testing::DoAll(testing::SetArgReferee<1>(static_cast<LONG>(entries.size())), testing::Return(S_OK)));
        EXPECT_CALL(mockHelper, GetItem(testing::_, testing::_, testing::_))
        .WillRepeatedly(testing::Invoke([&current](IUpdateHistoryEntryCollection*, LONG index, IUpdateHistoryEntry**)
        {
            current = index;
            return S_OK;
        }));
        EXPECT_CALL(mockHelper, GetTitle(testing::_, testing::_))
        .WillRepeatedly(testing::Invoke([&](IUpdateHistoryEntry*, BSTR & title)
        {
            title = SysAllocString(entries[current].title);
            return S_OK;
        }));
        EXPECT_CALL(mockHelper, GetResultCode(testing::_, testing::_))
        .WillRepeatedly(testing::Invoke([&](IUpdateHistoryEntry*, OperationResultCode & resultCode)
        {
            resultCode = entries[current].resultCode;
            return entries[current].getterResult;
        }));
        EXPECT_CALL(mockHelper, GetOperation(testing::_, testing::_))
        .WillRepeatedly(testing::Invoke([&](IUpdateHistoryEntry*, UpdateOperation & operation)
        {
            operation = entries[current].operation;
            return S_OK;
        }));
        EXPECT_CALL(mockHelper, GetDate(testing::_, testing::_))
        .WillRepeatedly(testing::Invoke([&](IUpdateHistoryEntry*, DATE & date)
        {
            if (entries[current].throws)
            {
                throw std::runtime_error("unreadable entry");
            }

            date = entries[current].date;
            return S_OK;
        }));
        EXPECT_CALL(mockHelper, GetUpdateID(testing::_, testing::_))
        .WillRepeatedly(testing::Invoke([&](IUpdateHistoryEntry*, BSTR & updateId)
        {
            updateId = entries[current].updateId ? SysAllocString(entries[current].updateId) : NULL;
            return entries[current].updateId ? S_OK : E_FAIL;
        }));

        QueryWUHotFixes(hotfixSet, mockHelper, osBuild);
        return hotfixSet;
    }
}

TEST_F(SysInfoWinTest, WuaHistoryFailedAndAbortedInstallsAreNotHotfixes)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Security Intelligence Update - KB2267602", uoInstallation, orcFailed, 3},
        {L"Cumulative Update KB5000001", uoInstallation, orcAborted, 2},
        {L"Cumulative Update KB5000002", uoInstallation, orcInProgress, 1},
        {L"Cumulative Update KB5000003", uoInstallation, orcNotStarted, 1},
    });

    EXPECT_TRUE(hotfixes.empty());
}

TEST_F(SysInfoWinTest, WuaHistorySuccessfulInstallsAreHotfixes)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1},
        {L"Cumulative Update KB5000002", uoInstallation, orcSucceededWithErrors, 1},
    });

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5000001", "KB5000002"}));
}

TEST_F(SysInfoWinTest, WuaHistoryFailedRetryKeepsTheEarlierSuccessfulInstall)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoInstallation, orcFailed, 2},
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1},
    });

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5000001"}));
}

TEST_F(SysInfoWinTest, WuaHistoryLatestUninstallRemovesTheHotfix)
{
    // Listed oldest first, so the result does not depend on the history order.
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1},
        {L"Cumulative Update KB5000001", uoUninstallation, orcSucceeded, 2},
    });

    EXPECT_TRUE(hotfixes.empty());
}

TEST_F(SysInfoWinTest, WuaHistoryFailedUninstallKeepsTheHotfix)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoUninstallation, orcFailed, 2},
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1},
    });

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5000001"}));
}

TEST_F(SysInfoWinTest, WuaHistoryReinstallAfterUninstallIsAHotfix)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 3},
        {L"Cumulative Update KB5000001", uoUninstallation, orcSucceeded, 2},
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1},
    });

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5000001"}));
}

TEST_F(SysInfoWinTest, WuaHistoryEntryWithUnreadableResultIsSkipped)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1, E_FAIL},
        {L"Cumulative Update KB5000002", uoInstallation, orcSucceeded, 1},
    });

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5000002"}));
}

TEST_F(SysInfoWinTest, WuaHistoryUninstallOfOneUpdateKeepsAnotherUpdateWithTheSameKb)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Update for .NET Framework 3.5 (KB5000001)", uoInstallation, orcSucceeded, 1, S_OK, L"id-a"},
        {L"Update for .NET Framework 4.8 (KB5000001)", uoInstallation, orcSucceeded, 2, S_OK, L"id-b"},
        {L"Update for .NET Framework 4.8 (KB5000001)", uoUninstallation, orcSucceeded, 3, S_OK, L"id-b"},
    });

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5000001"}));
}

TEST_F(SysInfoWinTest, WuaHistoryUninstallOfTheOnlyUpdateRemovesTheKb)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1, S_OK, L"id-a"},
        {L"Cumulative Update KB5000001", uoUninstallation, orcSucceeded, 2, S_OK, L"id-a"},
    });

    EXPECT_TRUE(hotfixes.empty());
}

TEST_F(SysInfoWinTest, WuaHistoryUninstallWinsOnTheSameDate)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoUninstallation, orcSucceeded, 1, S_OK, L"id-a"},
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1, S_OK, L"id-a"},
    });

    EXPECT_TRUE(hotfixes.empty());
}

TEST_F(SysInfoWinTest, WuaHistoryUninstallWithoutUpdateIdRemovesEveryUpdateOfTheKb)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1, S_OK, L"id-a"},
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 2, S_OK, L"id-b"},
        {L"Cumulative Update KB5000001", uoUninstallation, orcSucceeded, 3},
        {L"Cumulative Update KB5000002", uoInstallation, orcSucceeded, 1, S_OK, L"id-c"},
        {L"Cumulative Update KB5000002", uoUninstallation, orcSucceeded, 1},
    });

    EXPECT_TRUE(hotfixes.empty());
}

TEST_F(SysInfoWinTest, WuaHistoryEntryWithoutUpdateIdOnlyOverridesEarlierOperations)
{
    const auto hotfixes = queryFakeHistory(
    {
        // Uninstall without an UpdateID, then a later reinstall with one.
        {L"Cumulative Update KB5000001", uoUninstallation, orcSucceeded, 1},
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 2, S_OK, L"id-a"},
        // Install without an UpdateID, then a later uninstall with one.
        {L"Cumulative Update KB5000002", uoInstallation, orcSucceeded, 1},
        {L"Cumulative Update KB5000002", uoUninstallation, orcSucceeded, 2, S_OK, L"id-b"},
        // Reinstall without an UpdateID after the uninstall with one.
        {L"Cumulative Update KB5000003", uoInstallation, orcSucceeded, 1, S_OK, L"id-c"},
        {L"Cumulative Update KB5000003", uoUninstallation, orcSucceeded, 2, S_OK, L"id-c"},
        {L"Cumulative Update KB5000003", uoInstallation, orcSucceeded, 3},
    });

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5000001", "KB5000003"}));
}

TEST_F(SysInfoWinTest, WuaHistoryEntryThatThrowsIsSkipped)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"Cumulative Update KB5000001", uoInstallation, orcSucceeded, 1, S_OK, L"id-a"},
        {L"Cumulative Update KB5000002", uoInstallation, orcSucceeded, 2, S_OK, L"id-b", true},
        {L"Cumulative Update KB5000003", uoInstallation, orcSucceeded, 3, S_OK, L"id-c"},
    });

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5000001", "KB5000003"}));
}

TEST_F(SysInfoWinTest, WuaHistoryInstallNewerThanTheRunningBuildIsNotAHotfix)
{
    const auto hotfixes = queryFakeHistory(
    {
        {L"2026-11 Security Update (KB5132061) (26300.9974)", uoInstallation, orcSucceeded, 2},
        {L"2026-10 Security Update (KB5129195) (26300.9457)", uoInstallation, orcSucceeded, 1},
    }, {26300, 9457});

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB5129195"}));
}

TEST_F(SysInfoWinTest, WuaHistoryInstallBuildIsOnlyComparedWithTheSameBuild)
{
    const std::vector<FakeHistoryEntry> entries
    {
        {L"2026-11 Security Update (KB5132061) (26300.9974)", uoInstallation, orcSucceeded, 1},
        {L"2026-11 Cumulative Update (KB5131090)", uoInstallation, orcSucceeded, 1},
    };

    EXPECT_EQ(queryFakeHistory(entries, {26300, 9974}), (std::set<std::string> {"KB5131090", "KB5132061"}));
    EXPECT_EQ(queryFakeHistory(entries, {26100, 1}), (std::set<std::string> {"KB5131090", "KB5132061"}));
    EXPECT_EQ(queryFakeHistory(entries), (std::set<std::string> {"KB5131090", "KB5132061"}));
}

TEST_F(SysInfoWinTest, WuaHistoryItemFailureIsSkipped)
{
    MockComHelper mockHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockHelper, CreateUpdateSearcher(testing::_)).WillOnce(testing::Return(S_OK));
    EXPECT_CALL(mockHelper, GetTotalHistoryCount(testing::_, testing::_)).WillOnce(testing::Return(S_OK));
    EXPECT_CALL(mockHelper, QueryHistory(testing::_, testing::_, testing::_)).WillOnce(testing::Return(S_OK));
    EXPECT_CALL(mockHelper, GetCount(testing::_, testing::_))
    .WillOnce(testing::DoAll(testing::SetArgReferee<1>(LONG{2}), testing::Return(S_OK)));
    EXPECT_CALL(mockHelper, GetItem(testing::_, testing::_, testing::_)).WillRepeatedly(testing::Return(E_FAIL));
    EXPECT_CALL(mockHelper, GetTitle(testing::_, testing::_)).Times(0);

    QueryWUHotFixes(hotfixSet, mockHelper);

    EXPECT_TRUE(hotfixSet.empty());
}

TEST_F(SysInfoWinTest, CbsOnlyInstalledPackageStatesAreHotfixes)
{
    EXPECT_TRUE(PackageWindowsHelper::isCbsPackageInstalled(0x50));  // Superseded
    EXPECT_TRUE(PackageWindowsHelper::isCbsPackageInstalled(0x65));  // Partially installed
    EXPECT_TRUE(PackageWindowsHelper::isCbsPackageInstalled(0x70));  // Installed
    EXPECT_TRUE(PackageWindowsHelper::isCbsPackageInstalled(0x80));  // Permanent

    EXPECT_FALSE(PackageWindowsHelper::isCbsPackageInstalled(0x00)); // Absent
    EXPECT_FALSE(PackageWindowsHelper::isCbsPackageInstalled(0x05)); // Uninstall pending
    EXPECT_FALSE(PackageWindowsHelper::isCbsPackageInstalled(0x20)); // Resolved
    EXPECT_FALSE(PackageWindowsHelper::isCbsPackageInstalled(0x40)); // Staged
    EXPECT_FALSE(PackageWindowsHelper::isCbsPackageInstalled(0x60)); // Install pending
    EXPECT_FALSE(PackageWindowsHelper::isCbsPackageInstalled(0xFFFFFFE0)); // Install failed
}

namespace
{
    struct FakeCbsPackage
    {
        bool hasState;
        DWORD state;
        bool hasLocation;
        std::string location;
        int stateReads {0};
        int locationReads {0};

        std::pair<std::string, DWORD> hotfix(const std::string& package)
        {
            const auto result = PackageWindowsHelper::getCbsPackageHotfix(package,
                                                                          [this](DWORD & value)
            {
                ++stateReads;
                value = state;
                return hasState;
            },
            [this](std::string & value)
            {
                ++locationReads;
                value = location;
                return hasLocation;
            });
            rollup = result.rollup;
            unreadable = result.unreadable;
            return {result.hotfix, result.state};
        }

        bool rollup {false};
        bool unreadable {false};
    };

    using CbsPackage = std::pair<std::string, DWORD>;
    constexpr auto CBS_KB_PACKAGE {"Package_10_for_KB5127694~31bf3856ad364e35~amd64~~10.0.10008.1"};
    constexpr auto CBS_ROLLUP_PACKAGE {"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1742.1.10"};
    constexpr auto CBS_ROLLUP_LOCATION {"\\\\?\\D:\\wd\\ctemp\\metadata\\Windows11.0-KB5043080-x64\\"};
}

TEST_F(SysInfoWinTest, CbsKbPackageReportsItsKbAndState)
{
    FakeCbsPackage package {true, 0x40, false, ""};

    EXPECT_EQ(CbsPackage("KB5127694", 0x40), package.hotfix(CBS_KB_PACKAGE));
    EXPECT_FALSE(package.rollup);
    EXPECT_EQ(0, package.locationReads);
}

TEST_F(SysInfoWinTest, CbsKbPackageWithoutCurrentStateIsUnreadable)
{
    FakeCbsPackage package {false, 0x70, false, ""};

    EXPECT_EQ(CbsPackage("KB5127694", 0), package.hotfix(CBS_KB_PACKAGE));
    EXPECT_TRUE(package.unreadable);
}

TEST_F(SysInfoWinTest, CbsRollupWithoutCurrentStateIsSkipped)
{
    FakeCbsPackage package {false, 0x70, true, CBS_ROLLUP_LOCATION};

    EXPECT_EQ(CbsPackage(), package.hotfix(CBS_ROLLUP_PACKAGE));
    EXPECT_FALSE(package.unreadable);
}

TEST_F(SysInfoWinTest, CbsRollupTakesTheKbFromItsInstallLocation)
{
    FakeCbsPackage installed {true, 0x70, true, CBS_ROLLUP_LOCATION};
    FakeCbsPackage staged {true, 0x40, true, CBS_ROLLUP_LOCATION};

    EXPECT_EQ(CbsPackage("KB5043080", 0x70), installed.hotfix(CBS_ROLLUP_PACKAGE));
    EXPECT_EQ(CbsPackage("KB5043080", 0x40), staged.hotfix(CBS_ROLLUP_PACKAGE));
    EXPECT_TRUE(staged.rollup);
}

TEST_F(SysInfoWinTest, CbsRollupWithoutInstallLocationHasNoKb)
{
    FakeCbsPackage package {true, 0x70, false, ""};

    EXPECT_EQ("", package.hotfix(CBS_ROLLUP_PACKAGE).first);
}

TEST_F(SysInfoWinTest, CbsPackagesWithoutKbOrRollupAreNotRead)
{
    FakeCbsPackage package {true, 0x70, true, CBS_ROLLUP_LOCATION};

    EXPECT_EQ(CbsPackage(), package.hotfix("Package_for_ServicingStack~31bf3856ad364e35~amd64~~26100.1.1"));
    EXPECT_EQ(CbsPackage(), package.hotfix("Microsoft-Windows-Foundation-Package~31bf3856ad364e35~amd64~~KB5127694"));
    EXPECT_EQ(0, package.stateReads);
    EXPECT_EQ(0, package.locationReads);
}

TEST_F(SysInfoWinTest, CbsKbIsAppliedWhenAnyOfItsPackagesIs)
{
    std::map<std::string, PackageWindowsHelper::CbsHotfixState> states;
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000001", 0x40, false});
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000001", 0x70, false});
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000002", 0x40, true});
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000002", 0x60, false});
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000003", 0x05, true});
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000004", 0x00, true});
    PackageWindowsHelper::addCbsPackageState(states, {"", 0x70, true});

    ASSERT_EQ(3u, states.size());
    EXPECT_TRUE(states["KB5000001"].applied);
    EXPECT_FALSE(states["KB5000001"].rollup);
    EXPECT_FALSE(states["KB5000001"].rollupApplied);
    EXPECT_FALSE(states["KB5000002"].applied);
    EXPECT_TRUE(states["KB5000002"].rollup);
    EXPECT_FALSE(states["KB5000002"].rollupApplied);
    EXPECT_TRUE(states["KB5000003"].applied);
    EXPECT_TRUE(states["KB5000003"].rollupApplied);
}

TEST_F(SysInfoWinTest, CbsRollupIsAppliedOnlyWhenOneOfItsRollupPackagesIs)
{
    std::map<std::string, PackageWindowsHelper::CbsHotfixState> states;
    // Cumulative update pending a reboot next to an installed part named after the same KB.
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000001", 0x60, true});
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000001", 0x70, false});
    // Older RollupFix superseded, newer one installed.
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000002", 0x50, true});
    PackageWindowsHelper::addCbsPackageState(states, {"KB5000002", 0x70, true});

    EXPECT_TRUE(states["KB5000001"].applied);
    EXPECT_FALSE(states["KB5000001"].rollupApplied);
    EXPECT_TRUE(states["KB5000002"].rollupApplied);
}

TEST_F(SysInfoWinTest, CbsUnappliedRollupRemovesTheKbWhateverSourceListedIt)
{
    const std::map<std::string, PackageWindowsHelper::CbsHotfixState> states
    {
        {"KB5000001", {true, true, true}},      // Cumulative update installed
        {"KB5000002", {false, true, false}},    // Cumulative update staged or pending a reboot
        {"KB5000003", {true, true, true}},      // Cumulative update uninstall pending a reboot
        {"KB5000004", {false, false, false}},   // No RollupFix and no package named after the KB
        {"KB5000005", {true, true, false}},     // Cumulative update pending next to an installed part
        {"KB5000006", {false, false, false, true}}, // Packages named after the KB, none applied
        {"KB5000007", {true, false, false, true}},  // Applied packages named after the KB next to staged ones
        {"KB5000008", {true, true, true, true}},    // Applied RollupFix next to staged packages named after the KB
        {"KB5000009", {false, true, false, true}},  // Staged RollupFix and staged packages named after the KB
        {"KB5000010", {false, false, false, true, true}}, // Staged packages named after the KB next to an unreadable one
    };
    std::set<std::string> hotfixes {"KB5000001", "KB5000002", "KB5000003", "KB5000004", "KB5000005", "KB5000006", "KB5000007",
                                    "KB5000008", "KB5000009", "KB5000010", "KB2267602"};

    PackageWindowsHelper::removeCbsUnappliedHotfixes(states, hotfixes);

    EXPECT_EQ(hotfixes, (std::set<std::string> {"KB2267602", "KB5000001", "KB5000003", "KB5000004", "KB5000007", "KB5000008", "KB5000010"}));
}

TEST_F(SysInfoWinTest, WuaGetCountFailureThrows)
{
    MockComHelper mockHelper;
    std::set<std::string> hotfixSet;

    EXPECT_CALL(mockHelper, CreateUpdateSearcher(testing::_)).WillOnce(testing::Return(S_OK));
    EXPECT_CALL(mockHelper, GetTotalHistoryCount(testing::_, testing::_)).WillOnce(testing::Return(S_OK));
    EXPECT_CALL(mockHelper, QueryHistory(testing::_, testing::_, testing::_)).WillOnce(testing::Return(S_OK));
    EXPECT_CALL(mockHelper, GetCount(testing::_, testing::_)).WillOnce(testing::Return(E_FAIL));
    EXPECT_CALL(mockHelper, GetItem(testing::_, testing::_, testing::_)).Times(0);

    EXPECT_THROW(QueryWUHotFixes(hotfixSet, mockHelper), std::runtime_error);
    EXPECT_TRUE(hotfixSet.empty());
}

namespace
{
    // Fake CBS "Packages" key under HKCU, removed when the test ends.
    class FakeCbsRegistry
    {
        public:
            static constexpr auto ROOT {"Software\\WazuhSysInfoTest\\CbsPackages"};

            FakeCbsRegistry()
            {
                RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\WazuhSysInfoTest");
            }

            ~FakeCbsRegistry()
            {
                for (const auto& package : m_denied)
                {
                    HKEY key {};

                    if (RegOpenKeyExA(HKEY_CURRENT_USER, (std::string {ROOT} + "\\" + package).c_str(), 0, WRITE_DAC, &key) == ERROR_SUCCESS)
                    {
                        setDacl(key, "D:(A;;KA;;;WD)");
                        RegCloseKey(key);
                    }
                }

                RegDeleteTreeA(HKEY_CURRENT_USER, "Software\\WazuhSysInfoTest");
            }

            void add(const std::string& package, const DWORD* state, const std::string& location = "")
            {
                HKEY key {};
                ASSERT_EQ(ERROR_SUCCESS, RegCreateKeyExA(HKEY_CURRENT_USER, (std::string {ROOT} + "\\" + package).c_str(),
                                                         0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key, nullptr));
                LONG stateResult {ERROR_SUCCESS};
                LONG locationResult {ERROR_SUCCESS};

                if (state)
                {
                    stateResult = RegSetValueExA(key, "CurrentState", 0, REG_DWORD, reinterpret_cast<const BYTE*>(state), sizeof(DWORD));
                }

                if (!location.empty())
                {
                    locationResult = RegSetValueExA(key, "InstallLocation", 0, REG_SZ, reinterpret_cast<const BYTE*>(location.c_str()),
                                                    static_cast<DWORD>(location.size() + 1));
                }

                RegCloseKey(key);
                ASSERT_EQ(ERROR_SUCCESS, stateResult) << package;
                ASSERT_EQ(ERROR_SUCCESS, locationResult) << package;
            }

            // Creates an empty key under Software\\WazuhSysInfoTest.
            void addKey(const std::string& path)
            {
                HKEY key {};
                ASSERT_EQ(ERROR_SUCCESS, RegCreateKeyExA(HKEY_CURRENT_USER, (std::string {"Software\\WazuhSysInfoTest\\"} + path).c_str(),
                                                         0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &key, nullptr));
                RegCloseKey(key);
            }

            // Denies reading the package key. Returns false where the DACL is not enforced (Wine).
            bool deny(const std::string& package)
            {
                const auto path {std::string {ROOT} + "\\" + package};
                HKEY key {};

                if (RegOpenKeyExA(HKEY_CURRENT_USER, path.c_str(), 0, WRITE_DAC, &key) != ERROR_SUCCESS)
                {
                    return false;
                }

                m_denied.push_back(package);
                setDacl(key, "D:P(D;;KA;;;WD)");
                RegCloseKey(key);

                if (RegOpenKeyExA(HKEY_CURRENT_USER, path.c_str(), 0, KEY_READ, &key) == ERROR_SUCCESS)
                {
                    RegCloseKey(key);
                    return false;
                }

                return true;
            }

            std::set<std::string> hotfixes(std::set<std::string> listed = {}) const
            {
                PackageWindowsHelper::addCbsAppliedHotfixes(PackageWindowsHelper::getCbsHotfixStates(HKEY_CURRENT_USER, ROOT), listed);
                return listed;
            }

            // The registry part of SysInfo::getHotfixes(), on top of the KBs WMI and the Windows Update history listed.
            std::set<std::string> hotfixesWithVeto(std::set<std::string> otherSources, const bool skipInboxDotNet4 = false) const
            {
                PackageWindowsHelper::HotfixRegistryKeys keys;
                keys.cbs = ROOT;
                keys.nt = "Software\\WazuhSysInfoTest\\HotFixNt";
                keys.wow = "Software\\WazuhSysInfoTest\\WowUpdates";
                keys.product = "Software\\WazuhSysInfoTest\\Products";
                PackageWindowsHelper::addRegistryHotfixes(HKEY_CURRENT_USER, keys, skipInboxDotNet4, otherSources);
                return otherSources;
            }

        private:
            static void setDacl(HKEY key, const char* sddl)
            {
                PSECURITY_DESCRIPTOR descriptor {nullptr};

                if (ConvertStringSecurityDescriptorToSecurityDescriptorA(sddl, SDDL_REVISION_1, &descriptor, nullptr))
                {
                    RegSetKeySecurity(key, DACL_SECURITY_INFORMATION, descriptor);
                    LocalFree(descriptor);
                }
            }

            std::vector<std::string> m_denied;
    };

    constexpr DWORD CBS_STAGED {0x40};
    constexpr DWORD CBS_PARTIALLY_INSTALLED {0x65};
    constexpr DWORD CBS_ABSENT {0x00};
    constexpr DWORD CBS_UNINSTALL_PENDING {0x05};
    constexpr DWORD CBS_INSTALL_PENDING {0x60};
    constexpr DWORD CBS_INSTALLED {0x70};
}

TEST_F(SysInfoWinTest, CbsRegistryReportsOnlyInstalledPackages)
{
    FakeCbsRegistry registry;
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_INSTALLED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000002~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000003~31bf3856ad364e35~amd64~~10.0.1.1", nullptr));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1.1.1", &CBS_INSTALLED,
                                         "\\\\?\\C:\\Windows\\ctemp\\metadata\\Windows11.0-KB5000004-x64\\"));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2.1.1", &CBS_STAGED,
                                         "\\\\?\\C:\\Windows\\ctemp\\metadata\\Windows11.0-KB5000005-x64\\"));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000006~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_PARTIALLY_INSTALLED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_for_ServicingStack~31bf3856ad364e35~amd64~~26100.1.1", &CBS_INSTALLED));

    EXPECT_EQ(registry.hotfixes(), (std::set<std::string> {"KB5000001", "KB5000004", "KB5000006"}));
}

TEST_F(SysInfoWinTest, CbsRegistryUnreadablePackageDoesNotStopTheOthers)
{
    FakeCbsRegistry registry;
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_INSTALLED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000002~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_INSTALLED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000003~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_INSTALLED));

    if (!registry.deny("Package_1_for_KB5000002~31bf3856ad364e35~amd64~~10.0.1.1"))
    {
        GTEST_SKIP() << "Registry key permissions are not enforced here";
    }

    EXPECT_EQ(registry.hotfixes(), (std::set<std::string> {"KB5000001", "KB5000003"}));
}

TEST_F(SysInfoWinTest, CbsRegistryVetoesKbsListedByOtherSources)
{
    FakeCbsRegistry registry;
    // Installed by Windows Update, pending a reboot.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.5870.1.20", &CBS_INSTALL_PENDING,
                                         "\\\\?\\C:\\Windows\\SoftwareDistribution\\Download\\1\\Windows10.0-KB5131090-x64.cab"));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.5622.1.23", &CBS_INSTALLED,
                                         "\\\\?\\C:\\Windows\\SoftwareDistribution\\Download\\2\\Windows10.0-KB5122882-x64.cab"));
    // Only a staged package named after the KB: nothing of it is applied.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000002~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_UNINSTALL_PENDING));
    // Optional part never installed.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000003~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_ABSENT));
    // Part of the pending cumulative update already installed: it does not keep the KB.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5131090~31bf3856ad364e35~amd64~~20348.5870.1.20", &CBS_INSTALLED));

    // WMI and the Windows Update history list all of them, plus a KB without a CBS package.
    EXPECT_EQ(registry.hotfixesWithVeto({"KB5131090", "KB5122882", "KB5000001", "KB5000002", "KB5000003", "KB2267602"}),
              (std::set<std::string> {"KB2267602", "KB5000002", "KB5000003", "KB5122882"}));
    // The update still running until the reboot is reported by CBS alone.
    EXPECT_EQ(registry.hotfixesWithVeto({}), (std::set<std::string> {"KB5000002", "KB5122882"}));
}

TEST_F(SysInfoWinTest, CbsKbWithoutAppliedPackagesIsRemoved)
{
    FakeCbsRegistry registry;
    constexpr DWORD CBS_RESOLVED {0x20};
    constexpr DWORD CBS_STAGED {0x40};
    constexpr DWORD CBS_SUPERSEDED {0x50};
    constexpr DWORD CBS_INSTALL_PENDING {0x60};
    constexpr DWORD CBS_INSTALLED {0x70};
    constexpr DWORD CBS_PARTIALLY_INSTALLED {0x65};
    constexpr DWORD CBS_PERMANENT {0x80};
    constexpr DWORD CBS_ABSENT {0x00};
    // .NET Framework update installed by wusa and waiting for a reboot: every package staged.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_for_KB5127693_GM~31bf3856ad364e35~amd64~~10.0.9363.1", &CBS_STAGED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5127693~31bf3856ad364e35~amd64~~10.0.9363.1", &CBS_STAGED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_2_for_KB5127693~31bf3856ad364e35~amd64~~10.0.9363.1", &CBS_STAGED));
    // .NET Framework update in effect: some packages installed, optional ones left staged.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5127687~31bf3856ad364e35~amd64~~10.0.4811.2", &CBS_INSTALLED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_6_for_KB5127687~31bf3856ad364e35~amd64~~10.0.4811.2", &CBS_STAGED));
    // Interrupted and install pending.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000002~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_RESOLVED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000003~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_INSTALL_PENDING));
    // Superseded parts next to staged ones: kept.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000004~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_SUPERSEDED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_2_for_KB5000004~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));

    // Other applied states next to staged packages: kept.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000005~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_PARTIALLY_INSTALLED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_2_for_KB5000005~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000006~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_PERMANENT));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_2_for_KB5000006~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));
    // Only absent packages: nothing in CBS about it, kept. Absent next to staged: removed.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000007~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_ABSENT));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000008~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_ABSENT));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_2_for_KB5000008~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));
    // Applied RollupFix next to staged packages named after the same KB: kept.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.5870.1.20", &CBS_INSTALLED,
                                         "\\\\?\\C:\\Windows\\SoftwareDistribution\\Download\\1\\Windows10.0-KB5131090-x64.cab"));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5131090~31bf3856ad364e35~amd64~~20348.5870.1.20", &CBS_STAGED));

    // WMI lists every KB, plus one without CBS packages.
    EXPECT_EQ(registry.hotfixesWithVeto({"KB5127693", "KB5127687", "KB5000002", "KB5000003", "KB5000004", "KB5000005", "KB5000006",
                                         "KB5000007", "KB5000008", "KB5131090", "KB2267602"
                                        }),
              (std::set<std::string> {"KB2267602", "KB5000004", "KB5000005", "KB5000006", "KB5000007", "KB5127687", "KB5131090"}));
}

TEST_F(SysInfoWinTest, CbsKbWithAnUnreadablePackageIsKept)
{
    FakeCbsRegistry registry;
    constexpr DWORD CBS_STAGED {0x40};
    constexpr DWORD CBS_INSTALLED {0x70};
    // The installed package cannot be read, so only staged ones are seen.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_INSTALLED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_2_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000002~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));
    // A package key without CurrentState.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_1_for_KB5000003~31bf3856ad364e35~amd64~~10.0.1.1", nullptr));
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_2_for_KB5000003~31bf3856ad364e35~amd64~~10.0.1.1", &CBS_STAGED));

    if (!registry.deny("Package_1_for_KB5000001~31bf3856ad364e35~amd64~~10.0.1.1"))
    {
        GTEST_SKIP() << "Registry key permissions are not enforced here";
    }

    EXPECT_EQ(registry.hotfixesWithVeto({"KB5000001", "KB5000002", "KB5000003"}), (std::set<std::string> {"KB5000001", "KB5000003"}));
}

TEST_F(SysInfoWinTest, CbsVetoRunsAfterEveryRegistrySource)
{
    FakeCbsRegistry registry;
    constexpr DWORD CBS_INSTALL_PENDING {0x60};
    // Cumulative update pending a reboot, also listed by the HotFix and WOW6432Node keys.
    ASSERT_NO_FATAL_FAILURE(registry.add("Package_for_RollupFix~31bf3856ad364e35~amd64~~20348.5870.1.20", &CBS_INSTALL_PENDING,
                                         "\\\\?\\C:\\Windows\\SoftwareDistribution\\Download\\1\\Windows10.0-KB5131090-x64.cab"));
    ASSERT_NO_FATAL_FAILURE(registry.addKey("HotFixNt\\KB5131090"));
    ASSERT_NO_FATAL_FAILURE(registry.addKey("HotFixNt\\KB5000001"));
    ASSERT_NO_FATAL_FAILURE(registry.addKey("WowUpdates\\Windows Server 2022\\KB5131090"));
    ASSERT_NO_FATAL_FAILURE(registry.addKey("WowUpdates\\Microsoft .NET Framework 4 Extended\\KB2600217"));

    EXPECT_EQ(registry.hotfixesWithVeto({}), (std::set<std::string> {"KB2600217", "KB5000001"}));
    EXPECT_EQ(registry.hotfixesWithVeto({}, true), (std::set<std::string> {"KB5000001"}));
}

TEST_F(SysInfoWinTest, WowUpdatesSkipInboxDotNet4Keys)
{
    FakeCbsRegistry registry;
    ASSERT_NO_FATAL_FAILURE(registry.addKey("WowUpdates\\Microsoft .NET Framework 4 Client Profile\\KB2468871"));
    ASSERT_NO_FATAL_FAILURE(registry.addKey("WowUpdates\\Microsoft .NET Framework 4 Extended\\KB2600217"));
    ASSERT_NO_FATAL_FAILURE(registry.addKey("WowUpdates\\Microsoft Visual Studio 2010\\KB2565057"));
    constexpr auto WOW_ROOT {"Software\\WazuhSysInfoTest\\WowUpdates"};

    std::set<std::string> inbox;
    PackageWindowsHelper::getHotFixFromRegWOW(HKEY_CURRENT_USER, WOW_ROOT, inbox, true);
    EXPECT_EQ(inbox, (std::set<std::string> {"KB2565057"}));

    std::set<std::string> standalone;
    PackageWindowsHelper::getHotFixFromRegWOW(HKEY_CURRENT_USER, WOW_ROOT, standalone);
    EXPECT_EQ(standalone, (std::set<std::string> {"KB2468871", "KB2565057", "KB2600217"}));
}

// Tests for parseProcessCommandLine() — the UTF-16 to UTF-8 conversion and
// argument parsing logic used by the Windows process inventory.

namespace
{
    using ProcessArgList = std::vector<std::string>;
}

// Empty input returns empty fields.
TEST_F(SysInfoWinTest, ParseCmdLineEmptyInput)
{
    const auto result = parseProcessCommandLine(L"");
    EXPECT_TRUE(result.cmd.empty());
    EXPECT_TRUE(result.args.empty());
}

// Simple executable path with no arguments.
TEST_F(SysInfoWinTest, ParseCmdLineNoArguments)
{
    const auto result = parseProcessCommandLine(L"C:\\Windows\\notepad.exe");
    EXPECT_EQ(result.cmd, "C:\\Windows\\notepad.exe");
    EXPECT_TRUE(result.args.empty());
}

// Executable with a single argument.
TEST_F(SysInfoWinTest, ParseCmdLineSingleArgument)
{
    const auto result = parseProcessCommandLine(L"app.exe --help");
    EXPECT_EQ(result.cmd, "app.exe --help");
    EXPECT_EQ(result.args, (ProcessArgList {"--help"}));
}

// Executable with multiple arguments (svchost-style).
TEST_F(SysInfoWinTest, ParseCmdLineMultipleArguments)
{
    const auto result = parseProcessCommandLine(
                            L"C:\\Windows\\system32\\svchost.exe -k netsvcs -p");
    EXPECT_EQ(result.cmd, "C:\\Windows\\system32\\svchost.exe -k netsvcs -p");
    EXPECT_EQ(result.args, (ProcessArgList {"-k", "netsvcs", "-p"}));
}

// Quoted executable path with spaces in the path.
TEST_F(SysInfoWinTest, ParseCmdLineQuotedPathWithSpaces)
{
    const auto result = parseProcessCommandLine(
                            L"\"C:\\Program Files\\My App\\app.exe\" --flag value");
    EXPECT_EQ(result.cmd, "\"C:\\Program Files\\My App\\app.exe\" --flag value");
    EXPECT_EQ(result.args, (ProcessArgList {"--flag", "value"}));
}

// Quoted argument values are unquoted by CommandLineToArgvW and stay one argument.
TEST_F(SysInfoWinTest, ParseCmdLineQuotedArguments)
{
    const auto result = parseProcessCommandLine(
                            L"app.exe --name \"hello world\" --verbose");
    EXPECT_EQ(result.cmd, "app.exe --name \"hello world\" --verbose");
    EXPECT_EQ(result.args, (ProcessArgList {"--name", "hello world", "--verbose"}));
}

// A comma inside an argument does not split it.
TEST_F(SysInfoWinTest, ParseCmdLineCommaInArgument)
{
    const auto result = parseProcessCommandLine(
                            L"powershell.exe -Command \"New-NetFirewallRule -RemoteAddress Any,48123\"");
    EXPECT_EQ(result.args, (ProcessArgList {"-Command", "New-NetFirewallRule -RemoteAddress Any,48123"}));
}

// Unicode characters in the command line are properly converted to UTF-8.
TEST_F(SysInfoWinTest, ParseCmdLineUnicodeCharacters)
{
    // L"app.exe café" — é is U+00E9
    const auto result = parseProcessCommandLine(L"app.exe caf\u00E9");
    EXPECT_EQ(result.cmd, "app.exe caf\xC3\xA9");
    EXPECT_EQ(result.args, (ProcessArgList {"caf\xC3\xA9"}));
}

// Command with many arguments preserves order.
TEST_F(SysInfoWinTest, ParseCmdLineManyArguments)
{
    const auto result = parseProcessCommandLine(L"cmd.exe /c dir /s /b /a-d");
    EXPECT_EQ(result.cmd, "cmd.exe /c dir /s /b /a-d");
    EXPECT_EQ(result.args, (ProcessArgList {"/c", "dir", "/s", "/b", "/a-d"}));
}

// Calling the function twice with the same input produces the same result.
TEST_F(SysInfoWinTest, ParseCmdLineDeterministic)
{
    const std::wstring input = L"svchost.exe -k DcomLaunch -p";
    const auto result1 = parseProcessCommandLine(input);
    const auto result2 = parseProcessCommandLine(input);
    EXPECT_EQ(result1.cmd, result2.cmd);
    EXPECT_EQ(result1.args, result2.args);
}

// Arguments are counted one by one, not by the characters of their text.
TEST_F(SysInfoWinTest, ParseCmdLineArgumentWithSpacesIsOneArgument)
{
    const auto result = parseProcessCommandLine(
                            L"\"C:\\Program Files\\App\\app.exe\" -Embedding \"C:\\Users\\Some User\\file.txt\"");
    EXPECT_EQ(result.args, (ProcessArgList {"-Embedding", "C:\\Users\\Some User\\file.txt"}));
}

// Empty quoted arguments are skipped.
TEST_F(SysInfoWinTest, ParseCmdLineEmptyArgumentsSkipped)
{
    const auto result = parseProcessCommandLine(L"cmd.exe /c start \"\" notepad.exe");
    EXPECT_EQ(result.args, (ProcessArgList {"/c", "start", "notepad.exe"}));

    const auto leading = parseProcessCommandLine(L"app.exe \"\" foo");
    EXPECT_EQ(leading.args, (ProcessArgList {"foo"}));
}

// NUL characters between the arguments are read as spaces: the command line holds no NUL and
// the arguments after the first NUL are kept.
TEST_F(SysInfoWinTest, ParseCmdLineEmbeddedNulReadAsSpace)
{
    const std::wstring input {L"C:\\Windows\\system32\\wbem\\wmiprvse.exe\0-secured\0-Embedding", 57};
    ASSERT_EQ(input.size(), 57u);

    const auto result = parseProcessCommandLine(input);
    EXPECT_EQ(result.cmd, "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding");
    EXPECT_EQ(result.cmd.find('\0'), std::string::npos);
    EXPECT_EQ(result.args, (ProcessArgList {"-secured", "-Embedding"}));

    // The NUL form and the space form give the same record, so a rescan reports no change.
    const auto spaced = parseProcessCommandLine(L"C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding");
    EXPECT_EQ(result.cmd, spaced.cmd);
    EXPECT_EQ(result.args, spaced.args);
}

// Trailing NULs and whitespace are dropped; a command line made only of them is empty.
TEST_F(SysInfoWinTest, ParseCmdLineTrailingNulDropped)
{
    const auto result = parseProcessCommandLine(std::wstring {L"app.exe -x\0\0", 12});
    EXPECT_EQ(result.cmd, "app.exe -x");
    EXPECT_EQ(result.args, (ProcessArgList {"-x"}));

    const auto onlyNul = parseProcessCommandLine(std::wstring {L"\0 \0", 3});
    EXPECT_TRUE(onlyNul.cmd.empty());
    EXPECT_TRUE(onlyNul.args.empty());
}


// Tests for buildProcessSnapshotRecord() — the record the Windows process inventory
// emits from the snapshot entry alone, with no handle on the process.

namespace
{
    PROCESSENTRY32 makeProcessEntry(const DWORD pid, const DWORD parentPid, const char* exeFile)
    {
        PROCESSENTRY32 entry{};
        entry.dwSize = sizeof(PROCESSENTRY32);
        entry.th32ProcessID = pid;
        entry.th32ParentProcessID = parentPid;
        std::strncpy(entry.szExeFile, exeFile, sizeof(entry.szExeFile) - 1);
        return entry;
    }
}

// A regular entry yields the snapshot fields and nothing that needs a handle.
TEST_F(SysInfoWinTest, BuildProcessSnapshotRecordNormalEntry)
{
    const auto record = buildProcessSnapshotRecord(makeProcessEntry(1234, 5678, "notepad.exe"));

    EXPECT_EQ(record.at("name").get<std::string>(), "notepad.exe");
    EXPECT_EQ(record.at("pid").get<std::string>(), "1234");
    EXPECT_EQ(record.at("parent_pid").get<DWORD>(), static_cast<DWORD>(5678));
    EXPECT_FALSE(record.contains("command_line"));
    EXPECT_FALSE(record.contains("args"));
    EXPECT_FALSE(record.contains("args_count"));
    EXPECT_FALSE(record.contains("stime"));
    EXPECT_FALSE(record.contains("utime"));
    EXPECT_FALSE(record.contains("start"));
}

// Pid 0 is named from the snapshot path and must not carry the self-referential parent.
TEST_F(SysInfoWinTest, BuildProcessSnapshotRecordSystemIdleProcess)
{
    const auto record = buildProcessSnapshotRecord(makeProcessEntry(0, 0, "[System Process]"));

    EXPECT_EQ(record.at("name").get<std::string>(), "System Idle Process");
    EXPECT_EQ(record.at("pid").get<std::string>(), "0");
    EXPECT_FALSE(record.contains("parent_pid"));
}

// Pid 4 is the kernel process, named from the snapshot path as well, and keeps its parent.
TEST_F(SysInfoWinTest, BuildProcessSnapshotRecordSystemProcess)
{
    const auto record = buildProcessSnapshotRecord(makeProcessEntry(4, 0, "System"));

    EXPECT_EQ(record.at("name").get<std::string>(), "System");
    EXPECT_EQ(record.at("pid").get<std::string>(), "4");
    EXPECT_EQ(record.at("parent_pid").get<DWORD>(), static_cast<DWORD>(0));
}

// szExeFile arrives in the ANSI code page and has to come out as UTF-8. Skipped where the
// active code page cannot represent the name, which would make the expectation unreachable.
TEST_F(SysInfoWinTest, BuildProcessSnapshotRecordNonAsciiName)
{
    // L"café.exe" — é is U+00E9
    char ansiName[MAX_PATH] {};
    BOOL usedDefaultChar = FALSE;
    const int converted = WideCharToMultiByte(CP_ACP, 0, L"caf\u00E9.exe", -1,
                                              ansiName, MAX_PATH, nullptr, &usedDefaultChar);

    if (0 == converted || usedDefaultChar)
    {
        GTEST_SKIP() << "The active ANSI code page cannot represent the test name.";
    }

    const auto record = buildProcessSnapshotRecord(makeProcessEntry(1111, 1, ansiName));

    EXPECT_EQ(record.at("name").get<std::string>(), "caf\xC3\xA9.exe");
}


// Tests for buildProcessRecord() — the merge of the snapshot fields with the fields that
// need a process handle, which is where the reported defect lived.

// No handle fields is the case where OpenProcess failed. Producing an empty record here is
// what removed protected processes such as lsass.exe from the inventory.
TEST_F(SysInfoWinTest, BuildProcessRecordWithoutHandleFieldsKeepsSnapshotFields)
{
    const auto record = buildProcessRecord(makeProcessEntry(660, 552, "lsass.exe"), nlohmann::json::object());

    EXPECT_FALSE(record.empty());
    EXPECT_EQ(record.at("name").get<std::string>(), "lsass.exe");
    EXPECT_EQ(record.at("pid").get<std::string>(), "660");
    EXPECT_EQ(record.at("parent_pid").get<DWORD>(), static_cast<DWORD>(552));
    EXPECT_FALSE(record.contains("start"));
    EXPECT_FALSE(record.contains("command_line"));
}

// The handle-derived fields are overlaid on the snapshot ones: both survive.
TEST_F(SysInfoWinTest, BuildProcessRecordOverlaysHandleFields)
{
    const nlohmann::json handleFields
    {
        {"start", "2026-09-11T00:00:00Z"},
        {"stime", 12},
        {"utime", 34},
        {"command_line", "C:\\Windows\\system32\\svchost.exe -k netsvcs"}
    };
    const auto record = buildProcessRecord(makeProcessEntry(1000, 660, "svchost.exe"), handleFields);

    EXPECT_EQ(record.at("name").get<std::string>(), "svchost.exe");
    EXPECT_EQ(record.at("pid").get<std::string>(), "1000");
    EXPECT_EQ(record.at("parent_pid").get<DWORD>(), static_cast<DWORD>(660));
    EXPECT_EQ(record.at("start").get<std::string>(), "2026-09-11T00:00:00Z");
    EXPECT_EQ(record.at("stime").get<int>(), 12);
    EXPECT_EQ(record.at("utime").get<int>(), 34);
    EXPECT_EQ(record.at("command_line").get<std::string>(), "C:\\Windows\\system32\\svchost.exe -k netsvcs");
}

// A default-constructed nlohmann::json is a null, not an empty object, and it is what the
// production caller hands over when no handle opened. Overlaying it must not throw.
TEST_F(SysInfoWinTest, BuildProcessRecordWithDefaultConstructedHandleFields)
{
    const auto record = buildProcessRecord(makeProcessEntry(0, 0, "[System Process]"), nlohmann::json {});

    EXPECT_EQ(record.at("name").get<std::string>(), "System Idle Process");
    EXPECT_EQ(record.at("pid").get<std::string>(), "0");
    EXPECT_FALSE(record.contains("parent_pid"));
    EXPECT_FALSE(record.contains("start"));
}

// The GetProcessTimes-failed path: a command line but no times.
TEST_F(SysInfoWinTest, BuildProcessRecordWithPartialHandleFields)
{
    const nlohmann::json partialHandleFields {{"command_line", "none"}, {"args", ""}, {"args_count", 0}};
    const auto record = buildProcessRecord(makeProcessEntry(4, 0, "System"), partialHandleFields);

    EXPECT_EQ(record.at("name").get<std::string>(), "System");
    EXPECT_EQ(record.at("command_line").get<std::string>(), "none");
    EXPECT_FALSE(record.contains("start"));
    EXPECT_FALSE(record.contains("stime"));
    EXPECT_FALSE(record.contains("utime"));
}

TEST_F(SysInfoWinTest, MachineFromProcessorArchitecture)
{
    EXPECT_EQ("x86_64", SysOsInfoProviderWindows::machineFromProcessorArchitecture("AMD64"));
    EXPECT_EQ("x86_64", SysOsInfoProviderWindows::machineFromProcessorArchitecture("IA64"));
    EXPECT_EQ("arm64", SysOsInfoProviderWindows::machineFromProcessorArchitecture("ARM64"));
    EXPECT_EQ("i686", SysOsInfoProviderWindows::machineFromProcessorArchitecture("x86"));
    EXPECT_EQ(UNKNOWN_VALUE, SysOsInfoProviderWindows::machineFromProcessorArchitecture("ARM"));
    EXPECT_EQ(UNKNOWN_VALUE, SysOsInfoProviderWindows::machineFromProcessorArchitecture("ARM64EC"));
    EXPECT_EQ(UNKNOWN_VALUE, SysOsInfoProviderWindows::machineFromProcessorArchitecture(""));
}
