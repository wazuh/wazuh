/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _BROWSER_EXTENSIONS_SAFE_FILE_READER_HPP
#define _BROWSER_EXTENSIONS_SAFE_FILE_READER_HPP

#include <cstddef>
#include <string>

#ifdef _WIN32
#include <functional>
#include <memory>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#else
#include <cerrno>
#include <cstdlib>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

// CentOS 5 (legacy rpm packages) predates O_CLOEXEC; fall back to 0 as defs.h does for the C sources.
#ifndef O_CLOEXEC
#define O_CLOEXEC 0
#endif
#endif

namespace browser_extensions
{
    // Upper bound for any file read from a user profile. Real manifests and preference files are far smaller.
    constexpr size_t MAX_PROFILE_FILE_SIZE = 16 * 1024 * 1024;

#ifdef _WIN32
    /**
     * @brief Account that must own the files read from a user profile.
     *
     * A standard user owns the files their browser writes. A browser running with a full administrator token
     * (UAC disabled, or the built-in Administrator account) writes them owned by the Administrators group
     * instead, so that owner is accepted only when the profile account is an administrator.
     */
    struct ProfileOwner
    {
        /// SID of the profile account, in string form. An empty or invalid value never matches.
        std::string sid;
        /// Tells whether the profile account is a member of the Administrators group. Called only for a file
        /// owned by that group, as the lookup can contact a domain controller. Empty means it is not a member.
        std::function<bool()> administrator;
    };

    /**
     * @brief Tells whether an open file is owned by the given profile account.
     */
    inline bool isOwnedBy(HANDLE file, const ProfileOwner& owner)
    {
        PSID profileSid {nullptr};

        if (owner.sid.empty() || !ConvertStringSidToSidA(owner.sid.c_str(), &profileSid))
        {
            return false;
        }

        PSID fileOwner {nullptr};
        PSECURITY_DESCRIPTOR descriptor {nullptr};
        bool owned {false};

        if (GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &fileOwner, nullptr, nullptr, nullptr,
                            &descriptor) == ERROR_SUCCESS && fileOwner != nullptr)
        {
            owned = EqualSid(fileOwner, profileSid) ||
                    (IsWellKnownSid(fileOwner, WinBuiltinAdministratorsSid) && owner.administrator && owner.administrator());
        }

        if (descriptor != nullptr)
        {
            LocalFree(descriptor);
        }

        LocalFree(profileSid);
        return owned;
    }
#else
    using ProfileOwner = std::string;

    /**
     * @brief Tells whether a file is owned by the given numeric user ID.
     *
     * @param st File status.
     * @param ownerUid Numeric user ID, as a decimal string. An empty or invalid value never matches.
     */
    inline bool isOwnedBy(const struct stat& st, const std::string& ownerUid)
    {
        if (ownerUid.empty() || ownerUid.find_first_not_of("0123456789") != std::string::npos)
        {
            return false;
        }

        errno = 0;
        const unsigned long long uid = std::strtoull(ownerUid.c_str(), nullptr, 10);

        return errno == 0 && static_cast<unsigned long long>(st.st_uid) == uid;
    }
#endif

    /**
     * @brief Reads a regular file from a user profile into a string.
     *
     * The final path component is not followed if it is a symbolic link (a reparse point on Windows), the
     * opened file is validated before reading (so no other file type can be read or block the caller), the
     * file must be owned by the owner of the profile and at most MAX_PROFILE_FILE_SIZE bytes are accepted.
     * The owner is checked on the opened file, so it also covers links in the directories above it and paths
     * that point outside the profile: only content written by the profile owner is reported for that profile.
     *
     * @param path File to read.
     * @param content Receives the file content on success.
     * @param owner Profile owner: numeric user ID on POSIX, account SID on Windows.
     * @return true if the file is a regular file owned by `owner`, within the size limit, and was fully read.
     */
    inline bool readRegularFile(const std::string& path, std::string& content, const ProfileOwner& owner)
    {
        content.clear();

#ifdef _WIN32
        const HANDLE file = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);

        if (file == INVALID_HANDLE_VALUE)
        {
            return false;
        }

        const std::unique_ptr<void, decltype(&CloseHandle)> fileGuard {file, &CloseHandle};

        BY_HANDLE_FILE_INFORMATION info {};

        if (GetFileType(file) != FILE_TYPE_DISK || !GetFileInformationByHandle(file, &info) ||
                (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0 ||
                info.nFileSizeHigh != 0 || info.nFileSizeLow > MAX_PROFILE_FILE_SIZE || !isOwnedBy(file, owner))
        {
            return false;
        }

        char buffer[8192];
        bool ok = true;

        while (true)
        {
            // One byte past the limit is enough to detect a file that grew after it was checked
            const size_t room = MAX_PROFILE_FILE_SIZE + 1 - content.size();
            DWORD n {0};

            if (!ReadFile(file, buffer, static_cast<DWORD>(room < sizeof(buffer) ? room : sizeof(buffer)), &n, nullptr))
            {
                ok = false;
                break;
            }

            if (n == 0)
            {
                break;
            }

            content.append(buffer, n);

            if (content.size() > MAX_PROFILE_FILE_SIZE)
            {
                ok = false;
                break;
            }
        }

        if (!ok)
        {
            content.clear();
        }

        return ok;
#else
        const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);

        if (fd < 0)
        {
            return false;
        }

        struct stat st;

        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || !isOwnedBy(st, owner) ||
                static_cast<size_t>(st.st_size) > MAX_PROFILE_FILE_SIZE)
        {
            ::close(fd);
            return false;
        }

        char buffer[8192];
        bool ok = true;

        while (true)
        {
            // One byte past the limit is enough to detect a file that grew after fstat()
            const size_t room = MAX_PROFILE_FILE_SIZE + 1 - content.size();
            const ssize_t n = ::read(fd, buffer, room < sizeof(buffer) ? room : sizeof(buffer));

            if (n < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }

                ok = false;
                break;
            }

            if (n == 0)
            {
                break;
            }

            content.append(buffer, static_cast<size_t>(n));

            if (content.size() > MAX_PROFILE_FILE_SIZE)
            {
                ok = false;
                break;
            }
        }

        ::close(fd);

        if (!ok)
        {
            content.clear();
        }

        return ok;
#endif
    }

    /**
     * @brief Returns the owner of a user home directory, to use as the profile owner when the user name of
     * the directory is not known to the system.
     *
     * @param path Home directory.
     * @return The numeric user ID as a decimal string, or an empty string if the path is not a directory, is a
     * symbolic link or belongs to root. Always empty on Windows, where the owner comes from the registered
     * profiles instead.
     */
    inline std::string homeDirectoryOwner(const std::string& path)
    {
#ifdef _WIN32
        (void)path;
        return "";
#else
        struct stat st;

        if (::lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid == 0)
        {
            return "";
        }

        return std::to_string(st.st_uid);
#endif
    }

    /**
     * @brief Tells whether a path is a directory that is not a symbolic link (on Windows, not a reparse point
     * such as a junction).
     */
    inline bool isPlainDirectory(const std::string& path)
    {
#ifdef _WIN32
        const DWORD attributes = GetFileAttributesA(path.c_str());
        return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
#else
        struct stat st;
        return ::lstat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
#endif
    }

    /**
     * @brief Tells whether every directory from `base` down to `base`/`relativePath` is a directory that is
     * not a symbolic link. `base` itself is not checked. On Windows both `/` and `\` separate components, as
     * Chrome writes relative extension paths with backslashes there.
     */
    inline bool isPlainDirectoryChain(const std::string& base, const std::string& relativePath)
    {
#ifdef _WIN32
        const char* const separators = "/\\";
#else
        const char* const separators = "/";
#endif
        std::string current = base;
        size_t start = 0;

        while (start < relativePath.size())
        {
            size_t end = relativePath.find_first_of(separators, start);

            if (end == std::string::npos)
            {
                end = relativePath.size();
            }

            if (end > start)
            {
                current += "/" + relativePath.substr(start, end - start);

                if (!isPlainDirectory(current))
                {
                    return false;
                }
            }

            start = end + 1;
        }

        return true;
    }
}

#endif // _BROWSER_EXTENSIONS_SAFE_FILE_READER_HPP
