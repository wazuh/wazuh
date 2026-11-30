/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "browser_windows_encoding.hpp"
#include "browser_inventory_record.hpp"
#include "browser_inventory_status.hpp"
#include "gtest/gtest.h"

using namespace browser_extensions;

TEST(BrowserEncodingTests, ExactUnicodeRoundTrip)
{
    // UTF-16 at the source, independent of the host ANSI code page. Characters
    // include Cyrillic, a Western European accent, CJK and a surrogate pair.
    const std::wstring original = L"C:\\Users\\\u0422\u0435\u0441\u0442\\\u00E9\u4E2D\U0001F600";
    const std::string expected = u8"C:\\Users\\\u0422\u0435\u0441\u0442\\\u00E9\u4E2D\U0001F600";
    const auto utf8 = wideToUtf8(original);
    ASSERT_TRUE(utf8);
    EXPECT_EQ(*utf8, expected);

    const auto wide = utf8ToWide(expected);
    ASSERT_TRUE(wide);
    EXPECT_EQ(*wide, original);
}

TEST(BrowserEncodingTests, NoAnsiGuessingForMalformedUtf8)
{
    EXPECT_FALSE(utf8ToWide(std::string("\xD2\xE5\xF1\xF2", 4))); // CP1251 bytes, not UTF-8.
    EXPECT_FALSE(utf8ToWide(std::string("\xE9", 1))); // CP1252 byte, not UTF-8.
    EXPECT_FALSE(utf8ToWide(std::string("\xC0\xAF", 2))); // Overlong UTF-8.
    EXPECT_FALSE(utf8ToWide(std::string("a\0b", 3)));
    EXPECT_FALSE(wideToUtf8(std::wstring(1, static_cast<wchar_t>(0xD800))));
    EXPECT_FALSE(wideToUtf8(std::wstring(L"a\0b", 3)));
    EXPECT_EQ(utf8ToWide("").value(), L"");
    EXPECT_EQ(wideToUtf8(L"").value(), "");
}

TEST(BrowserEncodingTests, BoundedRegistryStrings)
{
    const wchar_t terminated[] = {0x0422, 0x0435, 0};
    const wchar_t unterminated[] = {0x0422, 0x0435};
    const wchar_t embedded[] = {L'a', 0, L'b', 0};
    const wchar_t invalid[] = {0xD800, 0};
    const wchar_t empty[] = {0};

    EXPECT_EQ(registryString(terminated, sizeof(terminated), sizeof(terminated)).value(), u8"\u0422\u0435");
    EXPECT_EQ(registryString(unterminated, sizeof(unterminated), sizeof(unterminated)).value(), u8"\u0422\u0435");
    EXPECT_EQ(registryString(empty, sizeof(empty), sizeof(empty)).value(), "");
    EXPECT_FALSE(registryString(embedded, sizeof(embedded), sizeof(embedded)));
    EXPECT_FALSE(registryString(invalid, sizeof(invalid), sizeof(invalid)));
    EXPECT_FALSE(registryString(terminated, 3, sizeof(terminated)));
    EXPECT_FALSE(registryString(terminated, sizeof(terminated) + 2, sizeof(terminated)));
    EXPECT_FALSE(registryString(terminated, 0, sizeof(terminated)));
}

TEST(BrowserEncodingTests, MalformedRecordDoesNotDiscardValidUtf8)
{
    nlohmann::json records = nlohmann::json::array();
    const std::string original = u8"C:\\Users\\\u0422\u0435\u0441\u0442";

    EXPECT_TRUE(appendValidInventoryRecord(records, [&]()
    {
        return nlohmann::json {{"package_path", original}};
    }));
    EXPECT_FALSE(appendValidInventoryRecord(records, []()
    {
        return nlohmann::json {{"package_path", std::string("\xD2\xE5", 2)}};
    }));
    EXPECT_FALSE(appendValidInventoryRecord(records, []() -> nlohmann::json
    {
        return nlohmann::json(42).get<nlohmann::json::string_t>();
    }));
    EXPECT_TRUE(appendValidInventoryRecord(records, []()
    {
        return nlohmann::json {{"package_path", u8"\u4E2D"}};
    }));

    ASSERT_EQ(records.size(), 2u);
    EXPECT_EQ(records[0]["package_path"], original);
    EXPECT_EQ(records[1]["package_path"], u8"\u4E2D");
    EXPECT_NO_THROW(records.dump());
}

TEST(BrowserEncodingTests, IncompleteSnapshotRemainsBlockedAfterValidRecords)
{
    InventoryScanStatus status;
    nlohmann::json records = nlohmann::json::array();
    if (!appendValidInventoryRecord(records, []()
    {
        return nlohmann::json {{"package_path", std::string("\xD2\xE5", 2)}};
    }))
    {
        status.markIncomplete();
    }
    EXPECT_TRUE(appendValidInventoryRecord(records, []()
    {
        return nlohmann::json {{"package_path", "valid"}};
    }));
    ASSERT_EQ(records.size(), 1u);
    EXPECT_THROW(status.requireComplete(), std::runtime_error);
    EXPECT_NO_THROW(InventoryScanStatus{}.requireComplete());
}
