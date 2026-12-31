/*
 * Wazuh SYSINFO
 * Copyright (C) 2015, Wazuh Inc.
 * December 30, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _PORT_PROCESS_NAME_LINUX_H
#define _PORT_PROCESS_NAME_LINUX_H

#include <string>
#include "sharedDefs.h"

/// @brief Extracts the process name from the content of /proc/<pid>/stat.
/// The name is the second field, "(comm)". It can contain parentheses itself, and no later
/// field can, so it ends at the last ')'.
/// @param statContent Content of /proc/<pid>/stat.
/// @return The process name, or UNKNOWN_VALUE when the field is missing.
inline std::string processNameFromStat(const std::string& statContent)
{
    const auto openParenthesisPos {statContent.find('(')};
    const auto closeParenthesisPos {statContent.rfind(')')};

    if (openParenthesisPos == std::string::npos || closeParenthesisPos == std::string::npos)
    {
        return UNKNOWN_VALUE;
    }

    return statContent.substr(openParenthesisPos + 1, closeParenthesisPos - openParenthesisPos - 1);
}

#endif //_PORT_PROCESS_NAME_LINUX_H
