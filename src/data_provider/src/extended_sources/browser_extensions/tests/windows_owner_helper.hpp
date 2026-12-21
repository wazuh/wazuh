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
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

// The fixture files must belong to the profile account, so the account reported is whoever owns the checkout
inline std::string fixtureOwnerSid(const std::string& path)
{
    std::string sid;
    const HANDLE handle = CreateFileA(path.c_str(), READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                      OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);

    if (handle == INVALID_HANDLE_VALUE)
    {
        return sid;
    }

    PSID owner {nullptr};
    PSECURITY_DESCRIPTOR descriptor {nullptr};
    LPSTR text {nullptr};

    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &descriptor) ==
            ERROR_SUCCESS && owner != nullptr && ConvertSidToStringSidA(owner, &text))
    {
        sid = text;
        LocalFree(text);
    }

    if (descriptor != nullptr)
    {
        LocalFree(descriptor);
    }

    CloseHandle(handle);
    return sid;
}

// A SID that owns none of the test files
constexpr const char* OTHER_ACCOUNT_SID {"S-1-5-21-1-2-3-4242"};
