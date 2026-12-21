/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <string>
#include "ibrowser_extensions_wrapper.hpp"
#include <windows.h>
#include <lm.h>
#include <sddl.h>
#include "stringHelper.h"

#define APP_PATH ""
#define HOME_PATH "C:\\Users"

class BrowserExtensionsWrapper : public IBrowserExtensionsWrapper
{
    public:
        std::string getApplicationsPath() override
        {
            return std::string(APP_PATH);
        }

        std::string getHomePath() override
        {
            return std::string(HOME_PATH);
        }

        std::string getUserId(std::string user) override
        {
            std::string uid = "";
            LPCSTR accountName = user.c_str();

            BYTE sidBuffer[SECURITY_MAX_SID_SIZE];
            DWORD sidSize = sizeof(sidBuffer);
            char domainName[256];
            DWORD domainNameSize = sizeof(domainName);
            SID_NAME_USE sidType;

            if (LookupAccountNameA(
                        NULL,              // System name (NULL = local computer)
                        accountName,       // Account name
                        sidBuffer,         // SID buffer
                        &sidSize,          // Size of SID buffer
                        domainName,        // Domain name buffer
                        &domainNameSize,   // Size of domain buffer
                        &sidType           // SID type
                    ))
            {
                LPSTR stringSid = nullptr;

                if (ConvertSidToStringSidA((PSID)sidBuffer, &stringSid))
                {
                    uid = Utils::split(std::string(stringSid), '-').back(); // Return the RID part of the SID
                    LocalFree(stringSid);
                }
            }

            return uid;
        }

        std::string getProfileOwnerSid(const std::string& homePath) override
        {
            HKEY profileList {nullptr};

            if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, PROFILE_LIST_KEY, 0, KEY_READ | KEY_WOW64_64KEY, &profileList) != ERROR_SUCCESS)
            {
                return "";
            }

            const std::string home {normalizePath(homePath)};
            std::string sid;
            char name[256];

            for (DWORD index = 0; sid.empty(); ++index)
            {
                DWORD nameSize = sizeof(name);
                const LONG ret = RegEnumKeyExA(profileList, index, name, &nameSize, nullptr, nullptr, nullptr, nullptr);

                // A name too long for a SID is skipped; any other error (such as the key being deleted) would
                // repeat for every index, so it ends the walk
                if (ret == ERROR_MORE_DATA)
                {
                    continue;
                }

                if (ret != ERROR_SUCCESS)
                {
                    break;
                }

                // A key with a suffix (such as ".bak") is a copy kept while a profile is repaired, not a SID
                if (std::string(name, nameSize).find('.') != std::string::npos)
                {
                    continue;
                }

                if (lstrcmpiA(normalizePath(profileImagePath(profileList, name)).c_str(), home.c_str()) == 0)
                {
                    sid.assign(name, nameSize);
                }
            }

            RegCloseKey(profileList);
            return home.empty() ? "" : sid;
        }

        bool isAdministrator(const std::string& sid) override
        {
            PSID accountSid {nullptr};

            if (!ConvertStringSidToSidA(sid.c_str(), &accountSid))
            {
                return false;
            }

            const std::wstring administrators {administratorsGroupName()};
            bool member {false};

            if (!administrators.empty())
            {
                member = isDirectMember(accountSid, administrators) || isIndirectMember(accountSid, administrators);
            }

            LocalFree(accountSid);
            return member;
        }

    private:
        static constexpr const char* PROFILE_LIST_KEY {"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList"};

        static std::string normalizePath(std::string path)
        {
            for (auto& c : path)
            {
                if (c == '/')
                {
                    c = '\\';
                }
            }

            while (path.size() > 3 && path.back() == '\\')
            {
                path.pop_back();
            }

            return path;
        }

        static std::string profileImagePath(HKEY profileList, const char* sid)
        {
            HKEY profile {nullptr};
            std::string path;

            if (RegOpenKeyExA(profileList, sid, 0, KEY_QUERY_VALUE, &profile) != ERROR_SUCCESS)
            {
                return path;
            }

            char value[MAX_PATH + 1] {};
            DWORD valueSize = MAX_PATH;
            DWORD type {0};

            if (RegQueryValueExA(profile, "ProfileImagePath", nullptr, &type, reinterpret_cast<LPBYTE>(value), &valueSize) == ERROR_SUCCESS &&
                    (type == REG_SZ || type == REG_EXPAND_SZ))
            {
                if (type == REG_EXPAND_SZ)
                {
                    char expanded[MAX_PATH + 1] {};
                    const DWORD length = ExpandEnvironmentStringsA(value, expanded, MAX_PATH);

                    if (length > 0 && length <= MAX_PATH)
                    {
                        path = expanded;
                    }
                }
                else
                {
                    path = value;
                }
            }

            RegCloseKey(profile);
            return path;
        }

        static std::wstring lookupAccount(PSID sid, bool withDomain)
        {
            wchar_t name[256] {};
            wchar_t domain[256] {};
            DWORD nameSize = 256;
            DWORD domainSize = 256;
            SID_NAME_USE use;

            if (!LookupAccountSidW(nullptr, sid, name, &nameSize, domain, &domainSize, &use))
            {
                return L"";
            }

            return withDomain && domain[0] != L'\0' ? std::wstring(domain) + L"\\" + name : std::wstring(name);
        }

        // The members of a local group are stored as SIDs in the local account database, so this needs
        // no domain controller and no name lookup: it also works for domain and Microsoft Entra ID
        // accounts added to the group by SID while their directory cannot be reached
        static bool isDirectMember(PSID accountSid, const std::wstring& group)
        {
            LPBYTE buffer {nullptr};
            DWORD read {0};
            DWORD total {0};
            bool member {false};

            if (NetLocalGroupGetMembers(nullptr, group.c_str(), 0, &buffer, MAX_PREFERRED_LENGTH, &read, &total, nullptr) ==
                    NERR_Success && buffer != nullptr)
            {
                const auto members {reinterpret_cast<LOCALGROUP_MEMBERS_INFO_0*>(buffer)};

                for (DWORD i = 0; i < read && !member; ++i)
                {
                    member = members[i].lgrmi0_sid != nullptr && EqualSid(members[i].lgrmi0_sid, accountSid);
                }
            }

            if (buffer != nullptr)
            {
                NetApiBufferFree(buffer);
            }

            return member;
        }

        // Membership through a domain group, such as Domain Admins. The domain account's groups come
        // from its domain controller, so this fails while it cannot be reached
        static bool isIndirectMember(PSID accountSid, const std::wstring& group)
        {
            const std::wstring account {lookupAccount(accountSid, true)};

            if (account.empty())
            {
                return false;
            }

            LPBYTE buffer {nullptr};
            DWORD read {0};
            DWORD total {0};
            bool member {false};

            if (NetUserGetLocalGroups(nullptr, account.c_str(), 0, LG_INCLUDE_INDIRECT, &buffer, MAX_PREFERRED_LENGTH, &read,
                                      &total) == NERR_Success && buffer != nullptr)
            {
                const auto groups {reinterpret_cast<LOCALGROUP_USERS_INFO_0*>(buffer)};

                for (DWORD i = 0; i < read && !member; ++i)
                {
                    member = groups[i].lgrui0_name != nullptr && lstrcmpiW(groups[i].lgrui0_name, group.c_str()) == 0;
                }
            }

            if (buffer != nullptr)
            {
                NetApiBufferFree(buffer);
            }

            return member;
        }

        // The group name is localized, so it is resolved from its well-known SID
        static std::wstring administratorsGroupName()
        {
            BYTE sid[SECURITY_MAX_SID_SIZE];
            DWORD sidSize = sizeof(sid);

            if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sid, &sidSize))
            {
                return L"";
            }

            return lookupAccount(sid, false);
        }
};
