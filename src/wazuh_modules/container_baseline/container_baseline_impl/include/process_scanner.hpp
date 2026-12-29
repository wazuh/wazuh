#pragma once

#include "container_context.hpp"

#include <sys/types.h>

#include <chrono>
#include <cstdint>
#include <string>
#include <vector>

namespace wazuh::container_baseline {

/// @brief One process baseline row. Field names mirror syscollector's
/// PROCESSES_SQL_STATEMENT (dbsync_processes) column-for-column, plus the same
/// container-context fields used throughout this module.
struct ProcessBaselineRow : ContainerScoped
{
    std::string pid;
    std::string name;         ///< The file name of argv[0], or comm without a command line.
    std::string state;        ///< The kernel's letter ("S").
    int64_t     parent_pid{0};
    int64_t     utime{0};
    int64_t     stime{0};
    std::string command_line; ///< The whole argv, space-joined.
    std::string args;         ///< The arguments after argv[0], as a JSON array.
    int64_t     args_count{0};
    std::string start;        ///< Process start time as a Unix epoch-seconds string.
};

/// @brief Build one baseline row per PID from /proc/<pid>/{stat,cmdline}.
///
/// No exec, no external tooling: this is the same class of host-side /proc read
/// container_instances already relies on for cgroup_id resolution (Angle 2 in
/// the spike). Processes that exit between the PID sweep and the
/// /proc/<pid>/stat read are silently skipped (best-effort snapshot, the same
/// race window any /proc-based enumeration has).
///
/// Scoping note: PIDs come from the caller's cgroup-based index, NOT from the
/// pid namespace, so this stays correct under hostPID/--pid=host — where the
/// pid namespace collapses to the host's but the cgroup does not.
///
/// @param container_id CRI container id, stamped onto every row.
/// @param pids Live PIDs of this container (from PidIndex::pidsFor()).
/// @param settled_only Leave out the processes younger than SetSettledProcessAge().
std::vector<ProcessBaselineRow> ScanContainerProcesses(const std::string&        container_id,
                                                        const std::vector<pid_t>& pids,
                                                        bool                      settled_only = false);

/// @brief The age a process needs for a settled-only scan to report it.
/// Applies from the next scan.
void SetSettledProcessAge(std::chrono::seconds age);

} // namespace wazuh::container_baseline
