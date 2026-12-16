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

#include <cstddef>
#include <filesystem>
#include <string>

// TASK_COMM_LEN is 16 bytes including the terminating NUL.
constexpr size_t LINUX_COMM_MAX_LENGTH {15};

/// @brief Picks the inventory name of a Linux process.
/// comm is the name of the executed file, cut by the kernel at 15 bytes. argv0 is set by
/// whoever started the process and can be anything (an interpreter, a multi-call binary,
/// a retitled process), so it only stands in for comm when comm was cut and argv0 extends it.
/// @param comm Kernel process name (/proc/<pid>/comm).
/// @param argv0 First element of the command line, empty when there is none.
/// @return The basename of argv0 when comm is a truncated prefix of it, otherwise comm.
inline std::string linuxProcessName(const std::string& comm, const std::string& argv0)
{
    if (comm.size() != LINUX_COMM_MAX_LENGTH)
    {
        return comm;
    }

    const std::string baseName {std::filesystem::path(argv0).filename().string()};
    return baseName.compare(0, comm.size(), comm) == 0 ? baseName : comm;
}

#endif //_PROCESS_NAME_LINUX_H
