/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#pragma once

#include <memory>
#include <string>
#include "filesystemHelper.h"
#include "safe_file_reader.hpp"

class IBrowserExtensionsWrapper
{
    public:
        /// Destructor
        virtual ~IBrowserExtensionsWrapper() = default;
        virtual std::string getHomePath() = 0;
        virtual std::string getApplicationsPath() = 0;
        virtual std::string getUserId(std::string user) = 0;
        /// @brief Returns the SID, in string form, of the account whose registered profile directory is
        /// `homePath`, or an empty string if no profile is registered there.
        virtual std::string getProfileOwnerSid(const std::string& homePath) = 0;
        /// @brief Tells whether the account with the given SID is a member of the Administrators group,
        /// directly or through a domain group.
        virtual bool isAdministrator(const std::string& sid) = 0;

        /// @brief Returns the account that must own the files read from the profile at `homePath`.
        browser_extensions::ProfileOwner getProfileOwner(const std::string& homePath)
        {
            browser_extensions::ProfileOwner owner;
            owner.sid = getProfileOwnerSid(homePath);

            if (!owner.sid.empty())
            {
                // Looked up once per user home, and only if one of its files is owned by the Administrators group
                auto member = std::make_shared<int>(-1);
                owner.administrator = [this, sid = owner.sid, member]()
                {
                    if (*member < 0)
                    {
                        *member = isAdministrator(sid) ? 1 : 0;
                    }

                    return *member == 1;
                };
            }

            return owner;
        }

        /// @brief Tells whether a home directory entry is an automount point not mounted yet, so it is
        /// skipped instead of mounted by looking inside it.
        virtual bool isUnmountedAutomountPoint(const std::string& path)
        {
            return Utils::isUnmountedAutomountPoint(path);
        }
};
