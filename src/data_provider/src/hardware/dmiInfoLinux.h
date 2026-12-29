/*
 * Wazuh SysInfo
 * Copyright (C) 2015, Wazuh Inc.
 * December 29, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _DMI_INFO_LINUX_H
#define _DMI_INFO_LINUX_H

#include <fstream>
#include <string>

#include "sharedDefs.h"
#include "stringHelper.h"

namespace DmiInfoLinux
{
    // Whole line, since some vendors use spaces in the serial number.
    static std::string readValue(const std::string& path)
    {
        std::ifstream file{path};
        std::string value;
        std::getline(file, value);
        value = Utils::trim(Utils::sanitizeUtf8(value), " \t\r");
        return value.empty() ? UNKNOWN_VALUE : value;
    }
}

#endif // _DMI_INFO_LINUX_H
