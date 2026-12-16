/*
 * Wazuh SysInfo
 * Copyright (C) 2015, Wazuh Inc.
 * December 16, 2026.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#ifndef _PROCESS_NAME_LINUX_H
#define _PROCESS_NAME_LINUX_H

#include <filesystem>
#include <string>

/// @brief Picks the inventory name of a Linux process.
/// @param comm Kernel process name (/proc/<pid>/comm), capped at TASK_COMM_LEN.
/// @param argv0 First element of the command line, empty when there is none.
/// @return The basename of argv0, or comm when argv0 gives no basename.
inline std::string linuxProcessName(const std::string& comm, const std::string& argv0)
{
    const std::string baseName {argv0.empty() ? std::string{} : std::filesystem::path(argv0).filename().string()};
    return baseName.empty() ? comm : baseName;
}

#endif //_PROCESS_NAME_LINUX_H
