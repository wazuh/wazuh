/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "browser_extensions_wrapper.hpp"
#include "firefox.hpp"
#include "gtest/gtest.h"
#include "gmock/gmock.h"
#include "filesystemHelper.h"
#include <filesystem>
#include <fstream>
#include <system_error>

class MockBrowserExtensionsWrapper : public IBrowserExtensionsWrapper
{
    public:
        MOCK_METHOD(std::string, getApplicationsPath, (), (override));
        MOCK_METHOD(std::string, getHomePath, (), (override));
        MOCK_METHOD(std::string, getUserId, (std::string), (override));
};

TEST(FirefoxAddonsTests, NumberOfExtensions)
{
    auto mockAddonsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = Utils::joinPaths(Utils::getParentPath((__FILE__)), "windows");

    EXPECT_CALL(*mockAddonsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockAddonsWrapper, getUserId(::testing::StrEq("mock-user"))).WillRepeatedly(::testing::Return("123"));

    FirefoxAddonsProvider firefoxAddonsProvider(mockAddonsWrapper);
    nlohmann::json extensionsJson = firefoxAddonsProvider.collect();
    ASSERT_EQ(extensionsJson.size(), static_cast<size_t>(9));
}

TEST(FirefoxAddonsTests, CollectReturnsExpectedJson)
{
    auto mockAddonsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = Utils::joinPaths(Utils::getParentPath((__FILE__)), "windows");

    EXPECT_CALL(*mockAddonsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockAddonsWrapper, getUserId(::testing::StrEq("mock-user"))).WillRepeatedly(::testing::Return("123"));

    FirefoxAddonsProvider firefoxAddonsProvider(mockAddonsWrapper);
    nlohmann::json extensionsJson = firefoxAddonsProvider.collect();

    for (const auto& jsonElement : extensionsJson)
    {
        if (jsonElement.contains("name") && jsonElement["name"] == "Add-ons Search Detection")
        {
            EXPECT_EQ(jsonElement["active"], true);
            EXPECT_EQ(jsonElement["autoupdate"], true);
            EXPECT_EQ(jsonElement["creator"], "");
            EXPECT_EQ(jsonElement["description"], "");
            EXPECT_EQ(jsonElement["disabled"], false);
            EXPECT_EQ(jsonElement["identifier"], "addons-search-detection@mozilla.com");
            EXPECT_EQ(jsonElement["location"], "app-builtin-addons");
            EXPECT_EQ(jsonElement["name"], "Add-ons Search Detection");
            EXPECT_EQ(jsonElement["path"], "");
            EXPECT_EQ(jsonElement["source_url"], "");
            EXPECT_EQ(jsonElement["type"], "extension");
            EXPECT_EQ(jsonElement["uid"], "123");
            EXPECT_EQ(jsonElement["version"], "2.0.0");
            EXPECT_EQ(jsonElement["visible"], true);
        }
    }
}


TEST(FirefoxAddonsTests, UnicodeProfileAndAddonPathRemainUtf8)
{
    const auto root = std::filesystem::temp_directory_path() /
                      ("wazuh_firefox_unicode_" + std::to_string(GetCurrentProcessId()) + "_" +
                       std::to_string(GetTickCount64()));
    ASSERT_TRUE(std::filesystem::create_directory(root));
    struct Cleanup
    {
        std::filesystem::path path;
        ~Cleanup()
        {
            std::error_code error;
            std::filesystem::remove_all(path, error);
        }
    } cleanup {root};

    const auto home = root / "Users";
    const auto profile = home / L"\u0422\u0435\u0441\u0442" / "AppData" / "Roaming" /
                         "Mozilla" / "Firefox" / "Profiles" / L"Profile \u4E2D";
    const auto addonPath = (profile / L"\u00E9\u4E2D.xpi").u8string();
    std::filesystem::create_directories(profile);

    nlohmann::json addon = {
        {"id", "example@test.invalid"},
        {"path", addonPath},
        {"type", "extension"},
        {"version", "1.0"},
        {"defaultLocale", {{"name", u8"\u0422\u0435\u0441\u0442"}}}
    };
    nlohmann::json inventory;
    inventory["addons"] = nlohmann::json::array({addon});
    std::ofstream(profile / "extensions.json") << inventory.dump();

    auto wrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    EXPECT_CALL(*wrapper, getHomePath()).WillRepeatedly(::testing::Return(home.u8string()));
    EXPECT_CALL(*wrapper, getUserId(::testing::StrEq(u8"\u0422\u0435\u0441\u0442")))
        .WillRepeatedly(::testing::Return("123"));

    FirefoxAddonsProvider provider(wrapper);
    const auto extensions = provider.collect();
    ASSERT_EQ(extensions.size(), static_cast<size_t>(1));
    EXPECT_EQ(extensions[0]["path"], addonPath);
    EXPECT_EQ(extensions[0]["name"], u8"\u0422\u0435\u0441\u0442");
    EXPECT_EQ(extensions[0]["uid"], "123");
    EXPECT_NO_THROW(extensions.dump());
}
