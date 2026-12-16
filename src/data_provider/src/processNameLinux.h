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

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <filesystem>
#include <string>

// TASK_COMM_LEN is 16 bytes including the terminating NUL.
constexpr size_t LINUX_COMM_MAX_LENGTH {15};

/// @brief Tells whether comm names the path the process was executed through, not the program.
/// Executing through /proc/self/exe leaves comm as "exe", and executing an fd (fexecve,
/// execveat with AT_EMPTY_PATH) leaves it as the fd number on kernels before 6.14.
/// @param comm Kernel process name (/proc/<pid>/comm).
/// @return True when comm is "exe" or only digits.
inline bool isExecPathComm(const std::string& comm)
{
    const auto isDigit {[](const unsigned char c)
    {
        return std::isdigit(c) != 0;
    }};
    return comm == "exe" || (!comm.empty() && std::all_of(comm.begin(), comm.end(), isDigit));
}

/// @brief Picks the inventory name of a Linux process.
/// comm is the name of the executed file, cut by the kernel at 15 bytes. argv0 is set by
/// whoever started the process and can be anything (an interpreter, a multi-call binary,
/// a retitled process), so it only stands in for comm when comm was cut and argv0 extends it,
/// or when comm names the exec path instead of the program.
/// @param comm Kernel process name (/proc/<pid>/comm).
/// @param argv0 First element of the command line, empty when there is none.
/// @return The basename of argv0 when comm is a truncated prefix of it or an exec path name
/// and the basename isn't empty, otherwise comm.
inline std::string linuxProcessName(const std::string& comm, const std::string& argv0)
{
    const std::string baseName {std::filesystem::path(argv0).filename().string()};

    if (comm.size() == LINUX_COMM_MAX_LENGTH)
    {
        return baseName.compare(0, comm.size(), comm) == 0 ? baseName : comm;
    }

    return isExecPathComm(comm) && !baseName.empty() ? baseName : comm;
}

#endif //_PROCESS_NAME_LINUX_H
