/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "users_linux.hpp"
#include "nss_buffer.hpp"
#include "passwd_wrapper.hpp"
#include "system_wrapper.hpp"

#include <sys/types.h>
#include <cerrno>
#include <pwd.h>
#include <unistd.h>
#include <cstring>
#include <sstream>
#include <fstream>

constexpr auto PASSWD_FILE_PATH {"/etc/passwd"};

// Reserved by systemd for DynamicUser= units (man systemd.exec). nss-systemd enumerates those
// accounts although /etc/passwd does not define them, so they would otherwise look like directory
// accounts. They are local and transient, so the range is excluded from that inference.
constexpr uid_t SYSTEMD_DYNAMIC_UID_MIN = 61184;
constexpr uid_t SYSTEMD_DYNAMIC_UID_MAX = 65519;

UsersProvider::UsersProvider(
    std::shared_ptr<IPasswdWrapperLinux> passwdWrapper,
    std::shared_ptr<ISystemWrapper> sysWrapper)
    : m_passwdWrapper(std::move(passwdWrapper)),
      m_sysWrapper(std::move(sysWrapper)) {}

UsersProvider::UsersProvider()
    : m_passwdWrapper(std::make_shared<PasswdWrapperLinux>()),
      m_sysWrapper(std::make_shared<SystemWrapper>()) {}

nlohmann::json UsersProvider::collect(bool include_remote)
{
    return collectWithConstraints({}, {}, include_remote);
}

nlohmann::json UsersProvider::collectWithConstraints(const std::set<std::string>& usernames,
                                                     const std::set<uid_t>& uids,
                                                     bool include_remote)
{

    if (include_remote)
    {
        return collectRemoteUsers(usernames, uids);
    }

    return collectLocalUsers(usernames, uids);
}

UsersProvider::PasswdFile UsersProvider::openPasswdFile() const
{
    return PasswdFile {m_sysWrapper->fopen(PASSWD_FILE_PATH, "r"), [this](FILE * file)
    {
        m_sysWrapper->fclose(file);
    }};
}

std::set<std::string> UsersProvider::collectLocalUsernames()
{
    std::set<std::string> localUsernames;

    const auto passwd_file = openPasswdFile();

    if (passwd_file == nullptr)
    {
        // Nothing to compare against, so locality cannot be determined. The caller reports every
        // account as local, which is the value the whole downstream stack already defaults to.
        return localUsernames;
    }

    // A line too long for the buffer answers ERANGE and is read again with a larger one, so a long
    // GECOS does not discard the whole set (see below).
    NssBuffer buf {NSS_BUF_START_SIZE};
    struct passwd pwd;
    struct passwd* result
    {
        nullptr
    };

    // Unfiltered on purpose: classification needs every name the file defines.
    int ret;

    const auto nextUser = [&]()
    {
        ret = buf.call([&](char* data, size_t size)
        {
            return m_passwdWrapper->fgetpwent_r(passwd_file.get(), &pwd, data, size, &result);
        });
        return ret == 0 && result != nullptr;
    };

    while (nextUser())
    {
        if (result->pw_name != nullptr)
        {
            localUsernames.emplace(result->pw_name);
        }
    }

    // ENOENT means end of file; anything else means it was not read to the end, and a partial set
    // would flag every name past that point as remote. Discard it and fall back to reporting local.
    if (ret != 0 && ret != ENOENT)
    {
        localUsernames.clear();
    }

    return localUsernames;
}

nlohmann::json UsersProvider::genUserJson(const struct passwd* pwd, bool isRemote)
{
    nlohmann::json r;
    r["uid"] = pwd->pw_uid;
    r["gid"] = pwd->pw_gid;
    r["uid_signed"] = static_cast<int32_t>(pwd->pw_uid);
    r["gid_signed"] = static_cast<int32_t>(pwd->pw_gid);

    r["username"] = (pwd->pw_name != nullptr) ? pwd->pw_name : "";
    r["description"] = (pwd->pw_gecos != nullptr) ? pwd->pw_gecos : "";
    r["directory"] = (pwd->pw_dir != nullptr) ? pwd->pw_dir : "";
    r["shell"] = (pwd->pw_shell != nullptr) ? pwd->pw_shell : "";

    r["pid_with_namespace"] = "0";
    r["is_remote"] = static_cast<int>(isRemote);

    return r;
}

nlohmann::json UsersProvider::collectLocalUsers(const std::set<std::string>& usernames,
                                                const std::set<uid_t>& uids)
{
    nlohmann::json results = nlohmann::json::array();

    const auto passwd_file = openPasswdFile();

    if (passwd_file == nullptr)
    {
        return results;
    }

    NssBuffer buf {NSS_BUF_START_SIZE};
    struct passwd pwd;
    struct passwd* result
    {
        nullptr
    };

    // A line too long for the buffer answers ERANGE; it is read again with a larger one instead of
    // ending the loop, which dropped that user and every one after it.
    const auto nextUser = [&]()
    {
        return buf.call([&](char* data, size_t size)
        {
            return m_passwdWrapper->fgetpwent_r(passwd_file.get(), &pwd, data, size, &result);
        }) == 0 && result != nullptr;
    };

    while (nextUser())
    {
        if (!usernames.empty()
                && (result->pw_name == nullptr || usernames.find(result->pw_name) == usernames.end()))
        {
            continue;
        }

        if (!uids.empty() && uids.find(result->pw_uid) == uids.end())
        {
            continue;
        }

        results.push_back(genUserJson(result, false));
    }

    return results;
}

nlohmann::json UsersProvider::collectRemoteUsers(const std::set<std::string>& usernames,
                                                 const std::set<uid_t>& uids)
{
    nlohmann::json results = nlohmann::json::array();

    NssBuffer buf {NSS_BUF_START_SIZE};
    struct passwd pwd;
    struct passwd* pwd_results
    {
        nullptr
    };

    // Same as collectLocalUsers(): an entry too long for the buffer is read again with a larger one.
    // glibc does not go on to the next nsswitch source after ERANGE, so ending the loop there also
    // dropped every directory account.
    const auto nextUser = [&]()
    {
        return buf.call([&](char* data, size_t size)
        {
            return m_passwdWrapper->getpwent_r(&pwd, data, size, &pwd_results);
        }) == 0 && pwd_results != nullptr;
    };

    m_passwdWrapper->setpwent();

    while (nextUser())
    {
        if (!usernames.empty()
                && (pwd_results->pw_name == nullptr || usernames.find(pwd_results->pw_name) == usernames.end()))
        {
            continue;
        }
        else if (!uids.empty() && uids.find(pwd_results->pw_uid) == uids.end())
        {
            continue;
        }

        // Classified below, once the enumeration is closed; local until then.
        results.push_back(genUserJson(pwd_results, false));
    }

    m_passwdWrapper->endpwent();

    // After the enumeration, not before: reading first would report an account created in between as
    // remote for one scan. This way it falls outside the enumeration and appears on the next one.
    const auto localUsernames = collectLocalUsernames();

    // The files module is in every passwd nsswitch line, so the enumeration returns local accounts
    // too; an account is remote only when /etc/passwd does not define its name. Keyed by name, not
    // uid, so a directory account colliding with a local uid does not inherit that uid's answer.
    // An empty set means locality is unknown, and a nameless row cannot be looked up: both stay
    // local, which is what the rest of the stack defaults to.
    if (!localUsernames.empty())
    {
        for (auto& user : results)
        {
            const auto& username = user["username"].get_ref<const std::string&>();
            const auto uid = user["uid"].get<uid_t>();
            const auto isSystemdDynamic = uid >= SYSTEMD_DYNAMIC_UID_MIN && uid <= SYSTEMD_DYNAMIC_UID_MAX;

            user["is_remote"] = static_cast<int>(!username.empty()
                                                 && !isSystemdDynamic
                                                 && localUsernames.count(username) == 0);
        }
    }

    return results;
}
