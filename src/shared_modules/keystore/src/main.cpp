/*
 * Wazuh keystore
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "argsParser.hpp"
#include "homedirHelper.hpp"
#include "keyStore.hpp"
#include "loggerHelper.h"
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <grp.h>
#include <pwd.h>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>

namespace
{
    constexpr auto RUNTIME_USER = "wazuh-manager";
    constexpr auto RUNTIME_GROUP = "wazuh-manager";

    void dropPrivilegesIfAvailable()
    {
        if (geteuid() != 0)
        {
            return;
        }

        const auto* user = getpwnam(RUNTIME_USER);
        if (user == nullptr)
        {
            // Standalone build-tree QA environments do not install runtime accounts.
            return;
        }
        const uid_t uid = user->pw_uid;

        const auto* group = getgrnam(RUNTIME_GROUP);
        if (group == nullptr)
        {
            return;
        }
        const gid_t gid = group->gr_gid;
        if (initgroups(RUNTIME_USER, gid) != 0 || setgid(gid) != 0 || setuid(uid) != 0)
        {
            throw std::runtime_error {"Cannot drop privileges to wazuh-manager."};
        }

        if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid)
        {
            throw std::runtime_error {"Cannot verify wazuh-manager identity."};
        }

        umask(0007);
    }
} // namespace

int main(int argc, char* argv[])
{
    std::string family;
    std::string key;
    std::string value;
    std::string valuePath;

    Log::assignLogFunction(
        [](const int logLevel, const char*, const char*, const int, const char*, const char* str, va_list args)
        {
            char formattedStr[MAXLEN] = {0};
            vsnprintf(formattedStr, MAXLEN, str, args);

            if (logLevel == Log::LOGLEVEL_ERROR || logLevel == Log::LOGLEVEL_CRITICAL ||
                logLevel == Log::LOGLEVEL_WARNING)
            {
                std::cerr << formattedStr << "\n";
            }
            else
            {
                std::cout << formattedStr << "\n";
            }
        });
    Log::setModuleLogFn(LogFn {"wazuh-manager-keystore"});

    try
    {
        // Define current working directory
        std::filesystem::path home_path = Utils::findHomeDirectory();
        std::filesystem::current_path(home_path);

        CmdLineArgs args(argc, argv);

        family = args.getColumnFamily();
        key = args.getKey();
        value = args.getValue();
        valuePath = args.getValuePath();

        // Reading back is what gives a caller a definite answer to "is this credential already in
        // our own store?". The credential resolver needs exactly that to decide whether a key is
        // already resolved, and inferring it from anything else -- a config file, a shipped
        // default -- makes every restart a guess.
        if (args.isGet())
        {
            if (!value.empty() || !valuePath.empty())
            {
                throw CmdLineArgsException("-g does not take a value.");
            }

            dropPrivilegesIfAvailable();

            std::string stored;
            Keystore::get(family, key, stored, Keystore::CLI_LOCK_WAIT);

            if (stored.empty())
            {
                // Absent and empty are the same thing here, and both mean "not set". Exiting
                // non-zero rather than printing nothing is what lets a shell test it directly. Silent
                // on purpose: "not set" is an answer, not an error.
                return 1;
            }

            std::cout << stored << "\n";
            return 0;
        }

        std::string secret;
        if (value.empty() && valuePath.empty())
        {
            std::getline(std::cin, secret);

            if (secret.empty())
            {
                throw CmdLineArgsException("Error reading from stdin.");
            }
        }
        else if (!value.empty() && valuePath.empty())
        {
            secret = value;
        }
        else if (!valuePath.empty() && value.empty())
        {
            std::ifstream file(valuePath);
            if (!file.is_open())
            {
                throw CmdLineArgsException("Error opening file.");
            }

            // An empty first line is refused like an empty line on stdin: storing it would unset the key.
            if (!std::getline(file, secret) || secret.empty())
            {
                throw CmdLineArgsException("Error reading file.");
            }
        }
        else
        {
            throw CmdLineArgsException("Invalid arguments.");
        }

        dropPrivilegesIfAvailable();
        Keystore::put(family, key, secret, Keystore::CLI_LOCK_WAIT);
    }
    catch (const KeystoreLockTimeout&)
    {
        // The daemons open the keystore per operation, so a burst of their reads can keep it locked
        // longer than this command waited. Say so plainly: the RocksDB message names files, not the
        // remedy, and nothing was changed, so running it again is always safe.
        std::cerr << "The keystore is busy: other Wazuh processes kept it locked for "
                  << std::chrono::duration_cast<std::chrono::seconds>(Keystore::CLI_LOCK_WAIT).count()
                  << " s. Nothing was read or written. Run the command again.\n";
        return 1;
    }
    catch (const CmdLineArgsException& e)
    {
        std::cerr << e.what() << "\n";
        CmdLineArgs::showHelp();
        return 1;
    }
    catch (const std::exception& e)
    {
        std::cerr << e.what() << "\n";
        return 1;
    }

    return 0;
}
