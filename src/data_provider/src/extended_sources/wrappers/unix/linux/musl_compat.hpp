/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

/// @file
/// getpwent_r(), getgrent_r(), fgetpwent_r() and fgetgrent_r() are GNU extensions that musl does
/// not provide. These replacements keep the glibc contract used here: 0 on success, ENOENT at the
/// end, ERANGE when the buffer is too small, with the same entry returned by the next call.

#include <grp.h>
#include <pwd.h>

#ifndef __GLIBC__

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace musl_compat
{
    /// Entry read but not delivered because the caller's buffer was too small.
    inline thread_local struct passwd* pendingPasswd = nullptr;
    inline thread_local struct group* pendingGroup = nullptr;

    inline char* copyString(const char* source, char*& cursor)
    {
        if (source == nullptr)
        {
            return nullptr;
        }

        const auto size = std::strlen(source) + 1;
        auto* target = static_cast<char*>(std::memcpy(cursor, source, size));
        cursor += size;
        return target;
    }

    inline std::size_t length(const char* text)
    {
        return text == nullptr ? 0 : std::strlen(text) + 1;
    }

    inline int copyPasswd(const struct passwd& source, struct passwd* target,
                          char* buf, std::size_t buflen, struct passwd** result)
    {
        const auto needed = length(source.pw_name) + length(source.pw_passwd) + length(source.pw_gecos) +
                            length(source.pw_dir) + length(source.pw_shell);

        if (needed > buflen)
        {
            return ERANGE;
        }

        *target = source;
        target->pw_name = copyString(source.pw_name, buf);
        target->pw_passwd = copyString(source.pw_passwd, buf);
        target->pw_gecos = copyString(source.pw_gecos, buf);
        target->pw_dir = copyString(source.pw_dir, buf);
        target->pw_shell = copyString(source.pw_shell, buf);
        *result = target;
        return 0;
    }

    inline int copyGroup(const struct group& source, struct group* target,
                         char* buf, std::size_t buflen, struct group** result)
    {
        std::size_t members = 0;
        auto needed = length(source.gr_name) + length(source.gr_passwd);

        for (char** member = source.gr_mem; member != nullptr && *member != nullptr; ++member)
        {
            ++members;
            needed += length(*member);
        }

        // The member pointers go first, aligned inside the caller's buffer.
        const auto padding = (alignof(char*) - reinterpret_cast<std::uintptr_t>(buf) % alignof(char*)) % alignof(char*);
        const auto pointers = (members + 1) * sizeof(char*);

        if (padding + pointers + needed > buflen)
        {
            return ERANGE;
        }

        auto** list = reinterpret_cast<char**>(buf + padding);
        char* cursor = buf + padding + pointers;

        *target = source;
        target->gr_name = copyString(source.gr_name, cursor);
        target->gr_passwd = copyString(source.gr_passwd, cursor);

        for (std::size_t i = 0; i < members; ++i)
        {
            list[i] = copyString(source.gr_mem[i], cursor);
        }

        list[members] = nullptr;
        target->gr_mem = list;
        *result = target;
        return 0;
    }
} // namespace musl_compat

inline int getpwent_r(struct passwd* pwd, char* buf, std::size_t buflen, struct passwd** result)
{
    *result = nullptr;
    errno = 0;
    auto* entry = musl_compat::pendingPasswd != nullptr ? musl_compat::pendingPasswd : ::getpwent();

    if (entry == nullptr)
    {
        return errno != 0 ? errno : ENOENT;
    }

    const int ret = musl_compat::copyPasswd(*entry, pwd, buf, buflen, result);
    musl_compat::pendingPasswd = ret == ERANGE ? entry : nullptr;
    return ret;
}

inline int getgrent_r(struct group* grp, char* buf, std::size_t buflen, struct group** result)
{
    *result = nullptr;
    errno = 0;
    auto* entry = musl_compat::pendingGroup != nullptr ? musl_compat::pendingGroup : ::getgrent();

    if (entry == nullptr)
    {
        return errno != 0 ? errno : ENOENT;
    }

    const int ret = musl_compat::copyGroup(*entry, grp, buf, buflen, result);
    musl_compat::pendingGroup = ret == ERANGE ? entry : nullptr;
    return ret;
}

// The stream callers go back to the start of the line on ERANGE (see readFileEntry()).
inline int fgetpwent_r(FILE* stream, struct passwd* pwd, char* buf, std::size_t buflen, struct passwd** result)
{
    *result = nullptr;
    errno = 0;
    auto* entry = ::fgetpwent(stream);

    if (entry == nullptr)
    {
        return errno != 0 ? errno : ENOENT;
    }

    return musl_compat::copyPasswd(*entry, pwd, buf, buflen, result);
}

inline int fgetgrent_r(FILE* stream, struct group* grp, char* buf, std::size_t buflen, struct group** result)
{
    *result = nullptr;
    errno = 0;
    auto* entry = ::fgetgrent(stream);

    if (entry == nullptr)
    {
        return errno != 0 ? errno : ENOENT;
    }

    return musl_compat::copyGroup(*entry, grp, buf, buflen, result);
}

#endif // __GLIBC__
