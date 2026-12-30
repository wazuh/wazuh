/*
 * Wazuh SysCollector
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _CONTAINER_FRESHNESS_HPP
#define _CONTAINER_FRESHNESS_HPP

#include <chrono>
#include <cstdint>
#include <fstream>
#include <functional>
#include <iterator>
#include <map>
#include <optional>
#include <ratio>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

/// The locks a package manager holds while it writes its database. Readers do
/// not take them, so opening one marks the start of a write by that process.
inline const std::vector<std::string>& packageLockPaths()
{
    static const std::vector<std::string> paths
    {
        // Held for a whole apt or `dpkg -i` transaction. Not `lock`: apt's
        // dpkg runs take only that one, and a walk after each run would read
        // the transaction half done.
        "/var/lib/dpkg/lock-frontend",
        "/lib/apk/db/lock",
        "/var/lib/rpm/.rpm.lock",
        "/usr/lib/sysimage/rpm/.rpm.lock",
    };
    return paths;
}

/// Their file names, for the kernel's name filter.
inline const std::vector<std::string>& packageLockNames()
{
    static const std::vector<std::string> names {"lock", "lock-frontend", ".rpm.lock"};
    return names;
}

/// Whether an event at `path`, inside a container, is on a package lock.
/// Exact: the kernel filters on the bare name, which other files share.
[[nodiscard]] inline bool isPackageLockPath(const std::string& path)
{
    // An image where /lib links to usr/lib reports the resolved path.
    if (path == "/usr/lib/apk/db/lock")
    {
        return true;
    }

    for (const auto& lock : packageLockPaths())
    {
        if (path == lock)
        {
            return true;
        }
    }

    return false;
}

/// The files a container's users and groups are read from.
inline const std::vector<std::string>& accountFilePaths()
{
    static const std::vector<std::string> paths {"/etc/passwd", "/etc/group", "/etc/shadow"};
    return paths;
}

/// Their file names, for the kernel's name filter.
inline const std::vector<std::string>& accountFileNames()
{
    static const std::vector<std::string> names {"passwd", "group", "shadow"};
    return names;
}

/// Whether an event at `path`, inside a container, is on an account file.
/// Exact, as for the locks.
[[nodiscard]] inline bool isAccountFilePath(const std::string& path)
{
    for (const auto& file : accountFilePaths())
    {
        if (path == file)
        {
            return true;
        }
    }

    return false;
}

/// The files a container's system record is read from. /etc/os-release is
/// usually a link to the other, and events report the path it resolves to.
inline const std::vector<std::string>& osReleaseFilePaths()
{
    static const std::vector<std::string> paths {"/etc/os-release", "/usr/lib/os-release"};
    return paths;
}

/// Their file name, for the kernel's name filter.
inline const std::vector<std::string>& osReleaseFileNames()
{
    static const std::vector<std::string> names {"os-release"};
    return names;
}

/// Whether an event at `path`, inside a container, is on an os-release file.
[[nodiscard]] inline bool isOsReleaseFilePath(const std::string& path)
{
    for (const auto& file : osReleaseFilePaths())
    {
        if (path == file)
        {
            return true;
        }
    }

    return false;
}

/// The names the kernel lets through: the package locks when packages are
/// collected, the account files when users or groups are, os-release when the
/// system record is.
[[nodiscard]] inline std::vector<std::string> freshnessFileNames(bool packages, bool accounts, bool os)
{
    std::vector<std::string> names;

    if (packages)
    {
        names = packageLockNames();
    }

    if (accounts)
    {
        names.insert(names.end(), accountFileNames().begin(), accountFileNames().end());
    }

    if (os)
    {
        names.insert(names.end(), osReleaseFileNames().begin(), osReleaseFileNames().end());
    }

    return names;
}

/// The start time, in clock ticks since boot, from a /proc/<pid>/stat line;
/// nothing when the process has exited (zombie or dead) or the line does not
/// parse.
[[nodiscard]] inline std::optional<std::uint64_t> parseProcStartTime(const std::string& line)
{
    // comm is parenthesised and may hold spaces and parentheses itself.
    const auto commEnd = line.rfind(')');

    if (commEnd == std::string::npos)
    {
        return std::nullopt;
    }

    std::istringstream fields {line.substr(commEnd + 1)};
    std::string token;

    // Field 3 is the state, field 22 the start time.
    for (int field = 3; field <= 22; ++field)
    {
        if (!(fields >> token) || (field == 3 && (token == "Z" || token == "X")))
        {
            return std::nullopt;
        }
    }

    try
    {
        return std::stoull(token);
    }
    catch (const std::exception&)
    {
        return std::nullopt;
    }
}

/// A running process's start time; nothing when it is gone.
[[nodiscard]] inline std::optional<std::uint64_t> processStartTime(int pid)
{
    // The whole file: a process name may contain a newline. The read fails when
    // the process exits after the open, which a stream iterator would throw.
    std::ifstream stat {"/proc/" + std::to_string(pid) + "/stat"};
    std::string line;
    std::getline(stat, line, '\0');

    return parseProcStartTime(line);
}

/// Whether a process that started at `startTicks` is younger than an event at
/// `eventNs` (both since boot): its pid was reused after the event's process
/// exited. One tick of slack covers the start time's resolution.
[[nodiscard]] inline bool startedAfter(std::uint64_t startTicks, std::uint64_t ticksPerSecond, std::uint64_t eventNs)
{
    if (ticksPerSecond == 0)
    {
        return false;
    }

    const std::uint64_t tickNs = std::nano::den / ticksPerSecond;
    return startTicks * tickNs > eventNs + tickNs;
}

/// Containers to re-scan, each with the tables to re-read (CB_CLASS_* bits).
using ContainerTables = std::map<std::string, unsigned>;

/// Which processes hold each container's package lock, and when the container
/// is due a refresh: when one of them exits, its transaction complete. A holder
/// that never exits holds back no other transaction. A change to a watched file
/// is due a fixed wait after its first event, since every event comes before
/// its change is final. A container reported changed without an event
/// (events lost, or a container seen only after it started writing) is due at
/// once. Each due container carries the tables to re-read. Liveness is passed
/// in.
///
/// A process counts once it has run for the settle time: a health check or a
/// probe is gone before then, and was never a row. A young process waits on
/// the container's settle list until its exit removes it or the settle time
/// passes. A process change makes the container's processes due after the
/// file wait, but no sooner than the gap after the last refresh a process change
/// caused, so a server that keeps replacing its workers is walked once per gap.
///
/// A container taken for a refresh is not due again until the read gap after
/// that refresh has finished, whatever changes in it: one with large files that
/// keeps changing them would otherwise be read without pause.
class LockHolders
{
    public:
        using Clock = std::chrono::steady_clock;
        using IsAlive = std::function<bool(int pid, std::uint64_t startTime)>;
        using IsAdmitted = std::function<bool(const std::string& containerId)>;

        /// What a process record changed.
        struct ProcessNote
        {
            /// The process had run for the settle time: its own record is a
            /// process change.
            bool settled {false};
            /// The settle list was full, so the processes are due instead.
            bool full {false};
            /// A new time something becomes due, for whoever sleeps until
            /// nextDeadline().
            std::optional<Clock::time_point> due;
        };

        /// A young process whose settle time made the processes due.
        struct SettledProcess
        {
            std::string containerId;
            int         pid;
            std::string comm;
        };

        /// The tables a holder's exit refreshes, as the caller's bitmask.
        void setHolderClasses(unsigned classes)
        {
            m_holderClasses = classes;
        }

        void setFileWait(Clock::duration wait)
        {
            m_fileWait = wait;
        }

        /// Every container taken must then be passed to readFinished(). Without
        /// a gap, containers are due whatever was read before.
        void setReadGap(Clock::duration gap)
        {
            m_readGap = gap;
        }

        /// The refresh that takeDue() returned for these containers ended.
        /// True when one of them has something waiting, so whoever sleeps until
        /// nextDeadline() must wake.
        bool readFinished(const ContainerTables& containers, Clock::time_point currentTime)
        {
            bool waiting = false;

            for (const auto& container : containers)
            {
                const auto it = m_entries.find(container.first);

                if (it != m_entries.end() && it->second.reading)
                {
                    it->second.reading = false;
                    it->second.lastRead = currentTime;
                    waiting = waiting || it->second.pending != 0 || it->second.due || it->second.processesAt;
                }
            }

            return waiting;
        }

        void setProcessTimes(Clock::duration settle, Clock::duration gap)
        {
            m_processSettle = settle;
            m_processGap = gap;
        }

        /// A process started, `age` ago, or replaced its program `age` after it
        /// started. Young, it waits on the settle list; a pid already there
        /// keeps its time. Settled, its processes are due.
        ProcessNote processStarted(const std::string& containerId, int pid, Clock::duration age,
                                   const std::string& comm, Clock::time_point currentTime)
        {
            auto& entry = m_entries[containerId];

            if (age >= m_processSettle)
            {
                entry.settling.erase(pid);
                return {true, false, markProcesses(entry, currentTime)};
            }

            const auto settling = entry.settling.find(pid);

            if (settling != entry.settling.end())
            {
                settling->second.comm = comm;
                return {};
            }

            // A burst of starts reads the processes instead of growing the list,
            // once the ones left off it can have settled.
            if (entry.settling.size() >= MAX_SETTLING)
            {
                return {false, true, markProcesses(entry, currentTime + m_processSettle)};
            }

            const auto dueAt = currentTime + m_processSettle - age;
            entry.settling.emplace(pid, Settling {dueAt, comm});
            return {false, false, dueAt};
        }

        /// A process exited `age` after it started. Young, it leaves the settle
        /// list and is forgotten; settled, its processes are due.
        ProcessNote processExited(const std::string& containerId, int pid, Clock::duration age,
                                  Clock::time_point currentTime)
        {
            const auto it = m_entries.find(containerId);

            if (it != m_entries.end())
            {
                it->second.settling.erase(pid);
            }

            if (age < m_processSettle)
            {
                return {};
            }

            return {true, false, markProcesses(m_entries[containerId], currentTime)};
        }

        /// Process records were lost. The container's processes are due once
        /// the processes they would have listed can have settled.
        std::optional<Clock::time_point> processesChanged(const std::string& containerId, Clock::time_point currentTime)
        {
            return markProcesses(m_entries[containerId], currentTime + m_processSettle);
        }

        /// The young processes whose settle time made the processes due since
        /// the last call.
        std::vector<SettledProcess> takeSettled()
        {
            std::vector<SettledProcess> settled;
            settled.swap(m_settled);
            return settled;
        }

        /// A process opened one of the container's package locks. No start
        /// time means it has already exited, its transaction complete.
        void note(const std::string& containerId, int pid, std::optional<std::uint64_t> startTime)
        {
            auto& entry = m_entries[containerId];

            if (!startTime)
            {
                entry.due = true;
                return;
            }

            entry.holders.insert({pid, *startTime});
        }

        /// A watched file behind `classes` changed or is about to. Later events
        /// before the wait ends are read by the same refresh. A table not yet
        /// waiting restarts the wait, so its change gets the whole wait too;
        /// one already waiting does not, so a stream of events cannot postpone
        /// the refresh. False when nothing changed: the wait already covers
        /// these tables, so whoever waits on nextDeadline() need not wake.
        bool fileChanged(const std::string& containerId, unsigned classes, Clock::time_point currentTime)
        {
            auto& entry = m_entries[containerId];

            if (entry.changeAt && (classes & ~entry.waiting) == 0)
            {
                return false;
            }

            entry.changeAt = currentTime + m_fileWait;
            entry.waiting |= classes;
            return true;
        }

        /// Due on the next take for `classes`, whoever holds the lock.
        void markChanged(const std::string& containerId, unsigned classes)
        {
            m_entries[containerId].pending |= classes;
        }

        /// The containers to refresh now, each with the tables to re-read. One
        /// `isAdmitted` refuses is dropped: its refresh would report nothing.
        ContainerTables takeDue(const IsAlive& isAlive, const IsAdmitted& isAdmitted,
                                Clock::time_point currentTime = Clock::now())
        {
            ContainerTables due;

            for (auto it = m_entries.begin(); it != m_entries.end();)
            {
                auto& entry = it->second;
                const bool admitted = isAdmitted(it->first);

                for (auto settling = entry.settling.begin(); settling != entry.settling.end();)
                {
                    if (settling->second.dueAt <= currentTime)
                    {
                        if (markProcesses(entry, currentTime) && admitted)
                        {
                            m_settled.push_back({it->first, settling->first, settling->second.comm});
                        }

                        settling = entry.settling.erase(settling);
                    }
                    else
                    {
                        ++settling;
                    }
                }

                const bool processChange = entry.processesAt.has_value();
                const bool processesDue = processChange && *entry.processesAt <= currentTime;

                for (auto holder = entry.holders.begin(); holder != entry.holders.end();)
                {
                    if (isAlive(holder->first, holder->second))
                    {
                        ++holder;
                    }
                    else
                    {
                        entry.due = true;
                        holder = entry.holders.erase(holder);
                    }
                }

                if (entry.changeAt && *entry.changeAt <= currentTime)
                {
                    entry.changeAt.reset();
                    entry.pending |= entry.waiting;
                    entry.waiting = 0;
                }

                const bool inReadGap = entry.lastRead && currentTime - *entry.lastRead < m_readGap;

                if (admitted && (entry.reading || inReadGap))
                {
                    ++it;
                    continue;
                }

                unsigned classes = entry.pending | (entry.due ? m_holderClasses : 0u);
                entry.pending = 0;
                entry.due = false;

                // Read for a process change alone, the processes younger than
                // the settle time are left out: each one still running is on
                // the settle list, and is read if it lives that long.
                if (processesDue && (classes & PROCESSES) == 0)
                {
                    classes |= PROCESSES | SETTLED_ONLY;
                }

                // Any refresh that reads the processes serves a process change;
                // only one that serves a change starts the gap.
                if ((classes & PROCESSES) != 0)
                {
                    if (processChange && admitted)
                    {
                        entry.lastProcesses = currentTime;
                    }

                    entry.processesAt.reset();
                }

                if (classes != 0 && admitted)
                {
                    due[it->first] = classes;
                    entry.reading = m_readGap > Clock::duration::zero();
                }

                const bool inGap = entry.lastProcesses && currentTime - *entry.lastProcesses < m_processGap;

                if (entry.holders.empty() && !entry.changeAt && entry.settling.empty() && !entry.processesAt && !inGap &&
                        !entry.reading && !inReadGap)
                {
                    it = m_entries.erase(it);
                }
                else
                {
                    ++it;
                }
            }

            return due;
        }

        [[nodiscard]] bool hasHolders() const
        {
            for (const auto& entry : m_entries)
            {
                if (!entry.second.holders.empty())
                {
                    return true;
                }
            }

            return false;
        }

        /// When the earliest file wait, settle time, processes wait or read gap
        /// something waits for ends, if any. A container being read has no end
        /// yet: readFinished() tells.
        [[nodiscard]] std::optional<Clock::time_point> nextDeadline() const
        {
            std::optional<Clock::time_point> next;

            const auto consider = [&next](const std::optional<Clock::time_point>& at)
            {
                if (at && (!next || *at < *next))
                {
                    next = at;
                }
            };

            for (const auto& entry : m_entries)
            {
                consider(entry.second.changeAt);

                if (!entry.second.reading)
                {
                    const auto& lastRead = entry.second.lastRead;
                    auto processesAt = entry.second.processesAt;

                    if (processesAt && lastRead && *lastRead + m_readGap > *processesAt)
                    {
                        processesAt = *lastRead + m_readGap;
                    }

                    consider(processesAt);

                    if (lastRead && (entry.second.pending != 0 || entry.second.due))
                    {
                        consider(*lastRead + m_readGap);
                    }
                }

                for (const auto& settling : entry.second.settling)
                {
                    consider(settling.second.dueAt);
                }
            }

            return next;
        }

        void clear()
        {
            m_entries.clear();
            m_settled.clear();
        }

        /// The young processes one container keeps on its settle list.
        static constexpr std::size_t MAX_SETTLING {256};

        /// CB_CLASS_PROCESSES and CB_SCAN_SETTLED_ONLY: this header is built
        /// on every platform, and container_baseline.h only on Linux.
        static constexpr unsigned PROCESSES {1u << 0};
        static constexpr unsigned SETTLED_ONLY {1u << 31};

    private:
        struct Settling
        {
            /// When the process will have run for the settle time.
            Clock::time_point dueAt;
            std::string       comm;
        };

        struct Entry
        {
            /// Every process holding the lock, by (pid, start time).
            std::set<std::pair<int, std::uint64_t>> holders;
            /// When the changed files are read again, and their tables.
            std::optional<Clock::time_point>        changeAt;
            unsigned                                waiting {0};
            /// A transaction ended; its tables are due on the next take.
            bool                                    due {false};
            /// Tables due on the next take, whoever holds the lock.
            unsigned                                pending {0};
            /// Young processes still running, by pid.
            std::map<int, Settling>                 settling;
            /// When the processes are read again after a process change.
            std::optional<Clock::time_point>        processesAt;
            /// When a refresh last read them.
            std::optional<Clock::time_point>        lastProcesses;
            /// Taken for a refresh that has not finished.
            bool                                    reading {false};
            /// When its last refresh finished.
            std::optional<Clock::time_point>        lastRead;
        };

        /// Sets the processes due the file wait after `changedAt`, unless they
        /// already are. Returns that time when it is new.
        std::optional<Clock::time_point> markProcesses(Entry& entry, Clock::time_point changedAt) const
        {
            if (entry.processesAt)
            {
                return std::nullopt;
            }

            auto at = changedAt + m_fileWait;

            if (entry.lastProcesses && *entry.lastProcesses + m_processGap > at)
            {
                at = *entry.lastProcesses + m_processGap;
            }

            entry.processesAt = at;
            return at;
        }

        std::map<std::string, Entry> m_entries;
        std::vector<SettledProcess>  m_settled;
        unsigned                     m_holderClasses {~0u};
        Clock::duration              m_fileWait {std::chrono::seconds {2}};
        Clock::duration              m_readGap {Clock::duration::zero()};
        Clock::duration              m_processSettle {std::chrono::seconds {5}};
        Clock::duration              m_processGap {std::chrono::seconds {30}};
};

/// Adds `from` to `into`: a container named in both is re-read for both. Its
/// processes read leaves out young ones only if every merged read of them does.
inline void mergeContainerTables(ContainerTables& into, const ContainerTables& from)
{
    const auto settledOnly = [](unsigned classes)
    {
        return (classes & LockHolders::PROCESSES) == 0 || (classes & LockHolders::SETTLED_ONLY) != 0;
    };

    for (const auto& [containerId, classes] : from)
    {
        auto& merged = into[containerId];
        const bool keepSettledOnly = settledOnly(merged) && settledOnly(classes);
        merged = (merged | classes) & ~LockHolders::SETTLED_ONLY;

        if (keepSettledOnly && (merged & LockHolders::PROCESSES) != 0)
        {
            merged |= LockHolders::SETTLED_ONLY;
        }
    }
}

#endif // _CONTAINER_FRESHNESS_HPP
