/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "ibrowser_extensions_wrapper.hpp"
#include "chrome.hpp"
#include "gtest/gtest.h"
#include "gmock/gmock.h"
#include "windows_owner_helper.hpp"

#include <filesystem>
#include <fstream>

class MockBrowserExtensionsWrapper : public IBrowserExtensionsWrapper
{
    public:
        MOCK_METHOD(std::string, getApplicationsPath, (), (override));
        MOCK_METHOD(std::string, getHomePath, (), (override));
        MOCK_METHOD(std::string, getUserId, (std::string), (override));
        MOCK_METHOD(std::string, getProfileOwnerSid, (const std::string&), (override));
        MOCK_METHOD(bool, isAdministrator, (const std::string&), (override));
};

// Expects the profiles under `homePath` to belong to `sid`, a standard account
static void expectProfileOwner(MockBrowserExtensionsWrapper& wrapper, const std::string& sid)
{
    EXPECT_CALL(wrapper, getProfileOwnerSid(::testing::_)).WillRepeatedly(::testing::Return(sid));
    EXPECT_CALL(wrapper, isAdministrator(::testing::_)).WillRepeatedly(::testing::Return(false));
}

TEST(ChromeExtensionsTests, NumberOfExtensions)
{
    auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = (std::filesystem::path(__FILE__).parent_path() / "windows").string();

    EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::StrEq("mock-user"))).WillOnce(::testing::Return("123"));
    expectProfileOwner(*mockExtensionsWrapper, fixtureOwnerSid(mockHomePath));

    chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
    nlohmann::json extensionsJson = chromeExtensionsProvider.collect();
    ASSERT_EQ(extensionsJson.size(), static_cast<size_t>(5));
}

TEST(ChromeExtensionsTests, CollectReturnsExpectedJson)
{
    auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = (std::filesystem::path(__FILE__).parent_path() / "windows").string();

    EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::StrEq("mock-user"))).WillOnce(::testing::Return("123"));
    expectProfileOwner(*mockExtensionsWrapper, fixtureOwnerSid(mockHomePath));

    chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
    nlohmann::json extensionsJson = chromeExtensionsProvider.collect();

    for (const auto& jsonElement : extensionsJson)
    {
        if (jsonElement.contains("manifest_hash") && jsonElement["manifest_hash"] == "ac233e626b47562d9ae982f21deea7a8367105b4784b69d62c807b54f072e89f")
        {
            EXPECT_EQ(jsonElement["author"], "");
            EXPECT_EQ(jsonElement["browser_type"], "chrome");
            EXPECT_EQ(jsonElement["current_locale"], "");
            EXPECT_EQ(jsonElement["default_locale"], "en");
            EXPECT_EQ(jsonElement["description"], "Do more in Google Chrome with Adobe Acrobat PDF tools. View, fill, comment, sign, and try convert and compress tools.");
            EXPECT_EQ(jsonElement["from_webstore"], "1");
            EXPECT_EQ(jsonElement["identifier"], "efaidnbmnnnibpcajpcglclefindmkaj");
            EXPECT_EQ(jsonElement["install_time"], "13398894114840641");
            EXPECT_EQ(jsonElement["install_timestamp"], "2025-08-05T19:01:54.000Z");
            EXPECT_EQ(jsonElement["manifest_hash"], "ac233e626b47562d9ae982f21deea7a8367105b4784b69d62c807b54f072e89f");
            EXPECT_EQ(jsonElement["name"], "Adobe Acrobat: PDF edit, convert, sign tools");
            EXPECT_EQ(jsonElement["optional_permissions"], "history, bookmarks");
            EXPECT_EQ(jsonElement["path"], (std::filesystem::path(mockHomePath) / "mock-user" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default" / "Extensions" / "ext1" / "1.2.3").string());
            EXPECT_EQ(jsonElement["permissions"],
                      "contextMenus, tabs, downloads, nativeMessaging, webRequest, webNavigation, storage, scripting, alarms, offscreen, cookies, sidePanel");
            EXPECT_EQ(jsonElement["persistent"], "0");
            EXPECT_EQ(jsonElement["profile"], "Seu Chrome");
            EXPECT_EQ(jsonElement["profile_path"], (std::filesystem::path(mockHomePath) / "mock-user" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default").string());
            EXPECT_EQ(jsonElement["referenced"], "1");
            EXPECT_EQ(jsonElement["referenced_identifier"], "efaidnbmnnnibpcajpcglclefindmkaj");
            EXPECT_EQ(jsonElement["state"], "1");
            EXPECT_EQ(jsonElement["uid"], "123");
            EXPECT_EQ(jsonElement["update_url"], "https://clients2.google.com/service/update2/crx");
            EXPECT_EQ(jsonElement["version"], "25.7.2.1");
            break;
        }
    }
}

TEST(ChromeExtensionsTests, AbsoluteExtensionPathMustBeOnLocalFixedDrive)
{
    const auto home {std::filesystem::temp_directory_path() / "wazuh_chrome_local_path_test"};
    const auto profile {home / "mock-user" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"};
    const auto extensionDir {home / "unpacked"};
    std::filesystem::remove_all(home);
    std::filesystem::create_directories(profile);
    std::filesystem::create_directories(extensionDir);
    std::ofstream(extensionDir / "manifest.json") << R"({"name":"unpacked","version":"1.0"})";

    const auto collectWithPath = [&](const std::string & extensionPath)
    {
        nlohmann::json preferences;
        preferences["extensions"]["settings"]["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]["path"] = extensionPath;
        std::ofstream(profile / "Preferences", std::ios::trunc) << preferences.dump();

        auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
        EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(home.string()));
        EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::_)).WillRepeatedly(::testing::Return(""));
        expectProfileOwner(*mockExtensionsWrapper, fixtureOwnerSid(home.string()));

        chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
        return chromeExtensionsProvider.collect().size();
    };

    EXPECT_EQ(collectWithPath(extensionDir.string()), static_cast<size_t>(1));
    EXPECT_EQ(collectWithPath(R"(\\?\)" + extensionDir.string()), static_cast<size_t>(0));
    EXPECT_EQ(collectWithPath(R"(\\10.0.0.5\share\ext)"), static_cast<size_t>(0));

    std::filesystem::remove_all(home);
}

TEST(ChromeExtensionsTests, FilesOfAnotherAccountAreNotRead)
{
    auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = (std::filesystem::path(__FILE__).parent_path() / "windows").string();

    EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::StrEq("mock-user"))).WillOnce(::testing::Return("123"));
    expectProfileOwner(*mockExtensionsWrapper, OTHER_ACCOUNT_SID);

    chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
    EXPECT_EQ(chromeExtensionsProvider.collect().size(), static_cast<size_t>(0));
}

TEST(ChromeExtensionsTests, AdministratorsDoNotWidenTheOwnerToOtherAccounts)
{
    auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = (std::filesystem::path(__FILE__).parent_path() / "windows").string();

    EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::StrEq("mock-user"))).WillOnce(::testing::Return("123"));
    EXPECT_CALL(*mockExtensionsWrapper, getProfileOwnerSid(::testing::_)).WillRepeatedly(::testing::Return(OTHER_ACCOUNT_SID));
    EXPECT_CALL(*mockExtensionsWrapper, isAdministrator(::testing::StrEq(OTHER_ACCOUNT_SID))).WillRepeatedly(::testing::Return(true));

    // Unless the checkout is owned by the Administrators group, nothing in it belongs to the profile account
    const auto expected = fixtureOwnerSid(mockHomePath) == "S-1-5-32-544" ? static_cast<size_t>(5) : static_cast<size_t>(0);

    chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
    EXPECT_EQ(chromeExtensionsProvider.collect().size(), expected);
}

TEST(ChromeExtensionsTests, AdministratorMembershipIsNotLookedUpForOwnFiles)
{
    auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = (std::filesystem::path(__FILE__).parent_path() / "windows").string();

    EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::StrEq("mock-user"))).WillOnce(::testing::Return("123"));
    EXPECT_CALL(*mockExtensionsWrapper, getProfileOwnerSid(::testing::_)).WillRepeatedly(::testing::Return(fixtureOwnerSid(mockHomePath)));
    EXPECT_CALL(*mockExtensionsWrapper, isAdministrator(::testing::_)).Times(0);

    chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
    EXPECT_EQ(chromeExtensionsProvider.collect().size(), static_cast<size_t>(5));
}

TEST(ChromeExtensionsTests, AdministratorMembershipIsLookedUpOncePerUserHome)
{
    auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = (std::filesystem::path(__FILE__).parent_path() / "windows").string();

    EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::StrEq("mock-user"))).WillOnce(::testing::Return("123"));
    EXPECT_CALL(*mockExtensionsWrapper, getProfileOwnerSid(::testing::_)).WillRepeatedly(::testing::Return(OTHER_ACCOUNT_SID));

    // Only files owned by the Administrators group need it, and then the answer is kept for the user home
    const bool administratorsOwned {fixtureOwnerSid(mockHomePath) == "S-1-5-32-544"};

    if (administratorsOwned)
    {
        EXPECT_CALL(*mockExtensionsWrapper, isAdministrator(::testing::StrEq(OTHER_ACCOUNT_SID))).WillOnce(::testing::Return(true));
    }
    else
    {
        EXPECT_CALL(*mockExtensionsWrapper, isAdministrator(::testing::_)).Times(0);
    }

    chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
    EXPECT_EQ(chromeExtensionsProvider.collect().size(), administratorsOwned ? static_cast<size_t>(5) : static_cast<size_t>(0));
}

TEST(ChromeExtensionsTests, ProfileWithoutRegisteredAccountIsNotRead)
{
    auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
    std::string mockHomePath = (std::filesystem::path(__FILE__).parent_path() / "windows").string();

    EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(mockHomePath));
    EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::StrEq("mock-user"))).WillOnce(::testing::Return("123"));
    EXPECT_CALL(*mockExtensionsWrapper, getProfileOwnerSid(::testing::_)).WillRepeatedly(::testing::Return(""));
    EXPECT_CALL(*mockExtensionsWrapper, isAdministrator(::testing::_)).Times(0);

    chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
    EXPECT_EQ(chromeExtensionsProvider.collect().size(), static_cast<size_t>(0));
}

TEST(ChromeExtensionsTests, LinkedExtensionDirectoriesAreSkipped)
{
    const auto home {std::filesystem::temp_directory_path() / "wazuh_chrome_linked_dir_test"};
    const auto profile {home / "mock-user" / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default"};
    const auto target {home / "target"};
    std::filesystem::remove_all(home);
    std::filesystem::create_directories(profile / "Extensions");
    std::filesystem::create_directories(target / "1.0");
    std::ofstream(target / "1.0" / "manifest.json") << R"({"name":"linked","version":"1.0"})";
    std::filesystem::create_directories(profile / "Extensions" / "plain" / "1.0");
    std::ofstream(profile / "Extensions" / "plain" / "1.0" / "manifest.json") << R"({"name":"plain","version":"1.0"})";
    std::ofstream(profile / "Preferences") << "{}";
    std::ofstream(profile / "Secure Preferences") << "{}";

    const auto link {(profile / "Extensions" / "linked").string()};

    if (!CreateSymbolicLinkA(link.c_str(), target.string().c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY) ||
            (GetFileAttributesA(link.c_str()) & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
    {
        std::filesystem::remove_all(home);
        GTEST_SKIP() << "Directory links cannot be created here";
    }

    // Without the check, the walk would find the linked extension: make sure the link is followed here
    std::error_code ec;

    if (!std::filesystem::exists(profile / "Extensions" / "linked", ec) ||
            !std::filesystem::is_regular_file(profile / "Extensions" / "linked" / "1.0" / "manifest.json", ec))
    {
        std::filesystem::remove(link);
        std::filesystem::remove_all(home);
        GTEST_SKIP() << "Directory links are not followed here";
    }

    const auto collect = [&]()
    {
        auto mockExtensionsWrapper = std::make_shared<MockBrowserExtensionsWrapper>();
        EXPECT_CALL(*mockExtensionsWrapper, getHomePath()).WillRepeatedly(::testing::Return(home.string()));
        EXPECT_CALL(*mockExtensionsWrapper, getUserId(::testing::_)).WillRepeatedly(::testing::Return(""));
        expectProfileOwner(*mockExtensionsWrapper, fixtureOwnerSid(home.string()));

        chrome::ChromeExtensionsProvider chromeExtensionsProvider(mockExtensionsWrapper);
        return chromeExtensionsProvider.collect().size();
    };

    // Found by walking the Extensions directory: only the plain one
    EXPECT_EQ(collect(), static_cast<size_t>(1));

    // Referenced from Preferences with a relative path, written with backslashes as Chrome does on Windows
    nlohmann::json preferences;
    preferences["extensions"]["settings"]["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]["path"] = "linked\\1.0";
    preferences["extensions"]["settings"]["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"]["path"] = "plain\\1.0";
    std::ofstream(profile / "Preferences", std::ios::trunc) << preferences.dump();
    EXPECT_EQ(collect(), static_cast<size_t>(1));

    std::filesystem::remove(profile / "Extensions" / "linked");
    std::filesystem::remove_all(home);
}
