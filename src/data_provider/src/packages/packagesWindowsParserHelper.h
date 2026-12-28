/*
 * Wazuh SYSINFO
 * Copyright (C) 2015, Wazuh Inc.
 * February 25, 2021.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _PACKAGES_WINDOWS_PARSER_HELPER_H
#define _PACKAGES_WINDOWS_PARSER_HELPER_H

#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <regex>
#include <set>
#include <vector>
#include "json.hpp"
#include "registryHelper.h"
#include "stringHelper.h"


namespace PackageWindowsHelper
{
    constexpr auto WIN_REG_HOTFIX {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\Packages"};
    constexpr auto VISTA_REG_HOTFIX {"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\HotFix"};
    constexpr auto WIN_REG_PRODUCT_HOTFIX {"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Installer\\UserData\\S-1-5-18\\Products"};
    constexpr auto WIN_REG_WOW_HOTFIX {"SOFTWARE\\WOW6432Node\\Microsoft\\Updates"};
    constexpr auto WIN_REG_DOTNET_FRAMEWORK {"SOFTWARE\\Microsoft\\NET Framework Setup\\NDP"};

    static std::string extractHFValue(std::string input)
    {
        constexpr auto KB_FORMAT_REGEX_STR { "(KB+[0-9]{6,})"};
        static std::regex rex{KB_FORMAT_REGEX_STR};
        std::string ret;
        input = Utils::toUpperCase(input);
        std::smatch match;

        if (std::regex_search(input, match, rex))
        {
            // KB format is correct
            ret = match[1];
        }

        return ret;
    }

    // CBS CurrentState values whose payload is on the system: superseded (replaced by a newer
    // package), partially installed, installed and permanent. Staged, pending and absent packages
    // are not installed.
    constexpr DWORD CBS_STATE_ABSENT {0x00};
    constexpr DWORD CBS_STATE_UNINSTALL_PENDING {0x05};
    constexpr DWORD CBS_STATE_SUPERSEDED {0x50};
    constexpr DWORD CBS_STATE_PARTIALLY_INSTALLED {0x65};
    constexpr DWORD CBS_STATE_INSTALLED {0x70};
    constexpr DWORD CBS_STATE_PERMANENT {0x80};

    static bool isCbsPackageInstalled(const DWORD currentState)
    {
        return currentState == CBS_STATE_SUPERSEDED ||
               currentState == CBS_STATE_PARTIALLY_INSTALLED ||
               currentState == CBS_STATE_INSTALLED ||
               currentState == CBS_STATE_PERMANENT;
    }

    // True while the payload of the package runs on the system: installed, or uninstalled but
    // waiting for a reboot.
    static bool isCbsPackageApplied(const DWORD currentState)
    {
        return isCbsPackageInstalled(currentState) || currentState == CBS_STATE_UNINSTALL_PENDING;
    }

    // KB of a CBS package named after a KB, or of a RollupFix (taken from its InstallLocation).
    struct CbsPackage
    {
        std::string hotfix;
        DWORD state {0};
        bool rollup {false};
        bool unreadable {false};    // Named after a KB, but its CurrentState could not be read.
    };

    // State of the CBS packages of one KB.
    struct CbsHotfixState
    {
        bool applied {false};           // Any of its packages is applied.
        bool rollup {false};            // It has a RollupFix package.
        bool rollupApplied {false};     // Any of its RollupFix packages is applied.
        bool named {false};             // It has a package named after it.
        bool unreadable {false};        // A package named after it could not be read.
    };

    // Empty KB for other packages and for RollupFix packages without a CurrentState.
    static CbsPackage getCbsPackageHotfix(const std::string& package,
                                          const std::function<bool(DWORD&)>& readCurrentState,
                                          const std::function<bool(std::string&)>& readInstallLocation)
    {
        if (!Utils::startsWith(package, "Package_"))
        {
            return {};
        }

        auto hfValue { extractHFValue(package) };
        const bool isRollup = hfValue.empty() && package.find("RollupFix") != std::string::npos;

        if (hfValue.empty() && !isRollup)
        {
            return {};
        }

        DWORD currentState {0};

        if (!readCurrentState(currentState))
        {
            return isRollup ? CbsPackage {} :
                   CbsPackage {hfValue, 0, false, true};
        }

        if (isRollup)
        {
            std::string value;
            hfValue = readInstallLocation(value) ? extractHFValue(value) : std::string {};
        }

        return {hfValue, currentState, isRollup};
    }

    // Absent packages (optional parts never installed) say nothing about the KB, so they are skipped.
    static void addCbsPackageState(std::map<std::string, CbsHotfixState>& states, const CbsPackage& package)
    {
        if (package.unreadable)
        {
            states[package.hotfix].unreadable = true;
            return;
        }

        if (!package.hotfix.empty() && package.state != CBS_STATE_ABSENT)
        {
            auto& state {states[package.hotfix]};
            const bool applied {isCbsPackageApplied(package.state)};
            state.applied = state.applied || applied;
            state.rollup = state.rollup || package.rollup;
            state.rollupApplied = state.rollupApplied || (package.rollup && applied);
            state.named = state.named || !package.rollup;
        }
    }

    // State of every KB with a CBS package under the given key.
    static std::map<std::string, CbsHotfixState> getCbsHotfixStates(const HKEY key, const std::string& subKey)
    {
        std::map<std::string, CbsHotfixState> states;

        try
        {
            Utils::Registry root{key, subKey, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
            const auto callback
            {
                [&key, &subKey, &states](const std::string & package)
                {
                    // One unreadable package must not end the enumeration of the others.
                    try
                    {
                        std::unique_ptr<Utils::Registry> packageReg;
                        const auto openPackage
                        {
                            [&]() -> Utils::Registry&
                            {
                                if (!packageReg)
                                {
                                    packageReg = std::make_unique<Utils::Registry>(key, subKey + "\\" + package, KEY_WOW64_64KEY | KEY_READ);
                                }

                                return *packageReg;
                            }
                        };

                        addCbsPackageState(states,
                                           getCbsPackageHotfix(package,
                                                               [&](DWORD & state)
                        {
                            return openPackage().dword("CurrentState", state);
                        },
                        [&](std::string & location)
                        {
                            return openPackage().string("InstallLocation", location);
                        }));
                    }
                    catch (...)
                    {
                        // Its state is unknown, so the KB must not be removed for lack of an applied package.
                        if (const auto hotfix {extractHFValue(package)}; !hotfix.empty())
                        {
                            states[hotfix].unreadable = true;
                        }
                    }
                }
            };
            root.enumerate(callback);
        }
        catch (...)
        {
        }

        return states;
    }

    static void addCbsAppliedHotfixes(const std::map<std::string, CbsHotfixState>& states, std::set<std::string>& hotfixes)
    {
        for (const auto& [hotfix, state] : states)
        {
            if (state.applied)
            {
                hotfixes.insert(hotfix);
            }
        }
    }

    // Removes, whatever source listed them:
    // - the KBs whose cumulative update (RollupFix) is not applied: staged or failed, or installed but
    //   waiting for a reboot, since its payload does not run until then. A cumulative update applies
    //   all or nothing, so only its RollupFix packages decide.
    // - the KBs with packages named after them and none applied, such as a .NET Framework update
    //   waiting for a reboot, which leaves all its packages staged. A KB with an applied package is
    //   kept: its optional parts stay staged for good when their feature is disabled. So is a KB with
    //   a package that could not be read, since that package may be the applied one.
    static void removeCbsUnappliedHotfixes(const std::map<std::string, CbsHotfixState>& states, std::set<std::string>& hotfixes)
    {
        for (const auto& [hotfix, state] : states)
        {
            if ((state.rollup && !state.rollupApplied) || (state.named && !state.applied && !state.unreadable))
            {
                hotfixes.erase(hotfix);
            }
        }
    }

    static void getHotFixFromRegNT(const HKEY key, const std::string& subKey, std::set<std::string>& hotfixes)
    {
        try
        {
            const auto callback
            {
                [&key, &subKey, &hotfixes](const std::string & package)
                {
                    auto hfValue { extractHFValue(package) };

                    if (!hfValue.empty())
                    {
                        hotfixes.insert(std::move(hfValue));
                    }
                }
            };
            Utils::Registry root{key, subKey, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
            root.enumerate(callback);

        }
        catch (...)
        {
        }
    }

    // .NET Framework 4.0 products under WOW6432Node\Microsoft\Updates. Where .NET Framework 4.x is
    // part of the OS (Windows 8 and later), the OS image writes their KBs as already included.
    static bool isInboxDotNet4UpdatesKey(const std::string& packageKey)
    {
        return packageKey == "Microsoft .NET Framework 4 Client Profile" ||
               packageKey == "Microsoft .NET Framework 4 Extended";
    }

    static void getHotFixFromRegWOW(const HKEY key,
                                    const std::string& subKey,
                                    std::set<std::string>& hotfixes,
                                    const bool skipInboxDotNet4 = false)
    {
        try
        {
            const auto callback
            {
                [&key, &subKey, &hotfixes, skipInboxDotNet4](const std::string & packageKey)
                {
                    if (skipInboxDotNet4 && isInboxDotNet4UpdatesKey(packageKey))
                    {
                        return;
                    }

                    const auto callbackKey
                    {
                        [&key, &subKey, &packageKey, &hotfixes](const std::string & package)
                        {
                            auto hfValue { extractHFValue(package) };

                            if (!hfValue.empty())
                            {
                                hotfixes.insert(std::move(hfValue));
                            }
                        }
                    };
                    Utils::Registry packageReg{key, subKey + "\\" + packageKey, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
                    packageReg.enumerate(callbackKey);
                }
            };
            Utils::Registry root{key, subKey, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
            root.enumerate(callback);
        }
        catch (...)
        {
        }

    }

    static void getHotFixFromRegProduct(const HKEY key, const std::string& subKey, std::set<std::string>& hotfixes)
    {
        try
        {
            const auto callback
            {
                [&key, &subKey, &hotfixes](const std::string & packageKey)
                {
                    const auto callbackKey
                    {
                        [&key, &subKey, &packageKey, &hotfixes](const std::string & package)
                        {

                            if (Utils::startsWith(package, "InstallProperties"))
                            {

                                Utils::Registry packageReg{key, subKey + "\\" + packageKey + "\\" + package, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
                                std::string value;

                                if (packageReg.string("DisplayName", value))
                                {
                                    auto hfValue { extractHFValue(value) };

                                    if (!hfValue.empty())
                                    {
                                        hotfixes.insert(std::move(hfValue));
                                    }
                                }
                            }
                            else if (Utils::startsWith(package, "Patches"))
                            {
                                const auto callbackPatch
                                {
                                    [&key, &subKey, &packageKey, &package, &hotfixes](const std::string & packagePatch)
                                    {

                                        Utils::Registry packageReg{key, subKey + "\\" + packageKey + "\\" + package + "\\" + packagePatch, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
                                        std::string value;

                                        if (packageReg.string("DisplayName", value))
                                        {
                                            auto hfValue { extractHFValue(value) };

                                            if (!hfValue.empty())
                                            {
                                                hotfixes.insert(std::move(hfValue));
                                            }
                                        }
                                    }
                                };
                                Utils::Registry rootPatch{key, subKey + "\\" + packageKey + "\\" + package, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
                                rootPatch.enumerate(callbackPatch);

                            }
                        }
                    };
                    Utils::Registry rootKey{key, subKey + "\\" + packageKey, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
                    rootKey.enumerate(callbackKey);
                }
            };
            Utils::Registry root{key, subKey, KEY_WOW64_64KEY | KEY_ENUMERATE_SUB_KEYS | KEY_READ};
            root.enumerate(callback);

        }
        catch (...)
        {
        }

    }

    // Registry keys of the hotfix sources, relative to the root key.
    struct HotfixRegistryKeys
    {
        std::string cbs {WIN_REG_HOTFIX};
        std::string nt {VISTA_REG_HOTFIX};
        std::string wow {WIN_REG_WOW_HOTFIX};
        std::string product {WIN_REG_PRODUCT_HOTFIX};
    };

    // Adds the registry hotfix sources to the KBs other sources listed, then applies the CBS veto,
    // which must run after every source.
    static void addRegistryHotfixes(const HKEY key,
                                    const HotfixRegistryKeys& keys,
                                    const bool skipInboxDotNet4,
                                    std::set<std::string>& hotfixes)
    {
        const auto cbsStates {getCbsHotfixStates(key, keys.cbs)};
        addCbsAppliedHotfixes(cbsStates, hotfixes);

        getHotFixFromRegNT(key, keys.nt, hotfixes);
        getHotFixFromRegWOW(key, keys.wow, hotfixes, skipInboxDotNet4);
        getHotFixFromRegProduct(key, keys.product, hotfixes);
        removeCbsUnappliedHotfixes(cbsStates, hotfixes);
    }

    // A classic .NET Framework, which Windows does not list under the Uninstall key.
    struct DotNetFramework
    {
        std::string name;
        std::string version;
        std::string installTime;
        std::string location;
    };

    // .NET Framework version for the Release value of NDP\v4\Full, empty if it is older than 4.5.
    static std::string dotNetReleaseToVersion(const DWORD release)
    {
        // Minimum Release of each version, as documented by Microsoft.
        static const std::map<DWORD, std::string, std::greater<DWORD>> VERSIONS
        {
            {533320, "4.8.1"}, {528040, "4.8"},
            {461808, "4.7.2"}, {461308, "4.7.1"}, {460798, "4.7"},
            {394802, "4.6.2"}, {394254, "4.6.1"}, {393295, "4.6"},
            {379893, "4.5.2"}, {378675, "4.5.1"}, {378389, "4.5"}
        };
        const auto it {VERSIONS.lower_bound(release)};
        return it == VERSIONS.end() ? std::string {} :
               it->second;
    }

    // Version of an installed .NET Framework 4.x with the build of its last cumulative update, such as
    // 4.8.4803.2. The Version value of the registry (4.8.04161) does not change with these updates.
    static std::string getDotNetPatchedVersion(const HKEY key, const std::string& cbsSubKey, const std::string& version)
    {
        constexpr auto ROLLUP_PREFIX {"Package_for_DotNetRollup"};
        constexpr uint32_t FIRST_BUILD_481 {9000};
        std::string ret {version};

        try
        {
            const auto base {Utils::splitToNumbers(version, '.')};
            std::pair<uint32_t, uint32_t> last {base.at(2), 0};

            for (const auto& package : Utils::Registry{key, cbsSubKey, KEY_WOW64_64KEY | KEY_READ}.enumerate())
            {
                if (!Utils::startsWith(package, ROLLUP_PREFIX))
                {
                    continue;
                }

                try
                {
                    DWORD state {CBS_STATE_ABSENT};
                    const Utils::Registry packageReg{key, cbsSubKey + "\\" + package, KEY_WOW64_64KEY | KEY_READ};

                    // A superseded package may belong to the .NET Framework version installed before this one.
                    if (!packageReg.dword("CurrentState", state) || !isCbsPackageApplied(state) || state == CBS_STATE_SUPERSEDED)
                    {
                        continue;
                    }

                    // Package_for_DotNetRollup~<token>~<arch>~~10.0.<build>.<revision>
                    const auto numbers {Utils::splitToNumbers(package.substr(package.rfind('~') + 1), '.')};
                    const std::pair<uint32_t, uint32_t> current {numbers.at(2), numbers.at(3)};

                    if (current >= last && (current.first >= FIRST_BUILD_481) == (base[2] >= FIRST_BUILD_481))
                    {
                        last = current;
                        ret = std::to_string(base[0]) + "." + std::to_string(base[1]) + "." +
                              std::to_string(current.first) + "." + std::to_string(current.second);
                    }
                }
                catch (...)
                {
                    // One unreadable package must not hide the others.
                }
            }
        }
        catch (...)
        {
        }

        return ret;
    }

    // Installed versions of the classic .NET Framework: the 4.x one, which replaces any previous 4.x, and
    // 3.5, 3.0 and 2.0, which are installed next to it.
    static std::vector<DotNetFramework> getDotNetFrameworks(const HKEY key,
                                                            const std::string& ndpSubKey = WIN_REG_DOTNET_FRAMEWORK,
                                                            const std::string& cbsSubKey = WIN_REG_HOTFIX)
    {
        static const std::vector<std::pair<std::string, std::string>> SOURCES
        {
            {"v4\\Full", "4.0"}, {"v3.5", "3.5"}, {"v3.0", "3.0"}, {"v2.0.50727", "2.0"}
        };
        std::vector<DotNetFramework> frameworks;

        for (const auto& [source, sourceVersion] : SOURCES)
        {
            try
            {
                Utils::Registry framework{key, ndpSubKey + "\\" + source, KEY_WOW64_64KEY | KEY_READ};
                DWORD install {0};
                DWORD release {0};
                std::string version;
                std::string location;

                if (!framework.dword("Install", install) || install != 1 || !framework.string("Version", version))
                {
                    continue;
                }

                auto productVersion {sourceVersion};

                if (framework.dword("Release", release))
                {
                    if (auto releaseVersion {dotNetReleaseToVersion(release)}; !releaseVersion.empty())
                    {
                        productVersion = std::move(releaseVersion);
                        version = getDotNetPatchedVersion(key, cbsSubKey, version);
                    }
                }

                framework.string("InstallPath", location);
                frameworks.push_back({"Microsoft .NET Framework " + productVersion, version, framework.keyModificationDate(), location});
            }
            catch (...)
            {
                // This version is not installed.
            }
        }

        return frameworks;
    }

    /*
     * @brief Gets the product version published on the VERSIONINFO resource of a file.
     *
     * The resource is read as plain file data (no code from the target file is executed).
     *
     * @param[in] filePath Path of the file to read.
     *
     * @return Returns the product version, or an empty string if the file has no readable VERSIONINFO.
     */
    static std::string getProductVersion(const std::string& filePath)
    {
        std::string version;
        DWORD handle { 0 };
        const auto size { GetFileVersionInfoSizeA(filePath.c_str(), &handle) };

        if (size)
        {
            std::vector<unsigned char> buffer(size);

            if (GetFileVersionInfoA(filePath.c_str(), 0, size, buffer.data()))
            {
                struct LangCodePage
                {
                    unsigned short language;
                    unsigned short codePage;
                }* translation { nullptr };
                UINT length { 0 };

                if (VerQueryValueA(buffer.data(), "\\VarFileInfo\\Translation", reinterpret_cast<LPVOID*>(&translation), &length)
                        && translation && length >= sizeof(LangCodePage))
                {
                    char subBlock[64] {};
                    snprintf(subBlock, sizeof(subBlock), "\\StringFileInfo\\%04x%04x\\ProductVersion", translation->language, translation->codePage);
                    char* value { nullptr };
                    UINT valueLength { 0 };

                    if (VerQueryValueA(buffer.data(), subBlock, reinterpret_cast<LPVOID*>(&value), &valueLength) && value && valueLength)
                    {
                        version = Utils::trim(std::string(value, strnlen(value, valueLength)), " \t");
                    }
                }
            }
        }

        return version;
    }
};

#endif // _PACKAGES_WINDOWS_PARSER_HELPER_H
