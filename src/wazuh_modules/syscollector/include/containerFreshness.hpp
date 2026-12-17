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
    static const std::vector<std::string> paths {"/etc/passwd", "/etc/group"};
    return paths;
}

/// Their file names, for the kernel's name filter.
inline const std::vector<std::string>& accountFileNames()
{
    static const std::vector<std::string> names {"passwd", "group"};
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
    // The whole file: a process name may contain a newline.
    std::ifstream stat {"/proc/" + std::to_string(pid) + "/stat"};
    const std::string line {std::istreambuf_iterator<char> {stat}, std::istreambuf_iterator<char> {}};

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

/// Adds `from` to `into`: a container named in both is re-read for both.
inline void mergeContainerTables(ContainerTables& into, const ContainerTables& from)
{
    for (const auto& [containerId, classes] : from)
    {
        into[containerId] |= classes;
    }
}

/// Which processes hold each container's package lock, and when the container
/// is due a refresh: when one of them exits, its transaction complete. A holder
/// that never exits holds back no other transaction. A change to a watched file
/// is due a fixed wait after its first event, since every event comes before
/// its change is final. A container reported changed without an event
/// (events lost, or a container seen only after it started writing) is due at
/// once. Each due container carries the tables to re-read. Liveness is passed
/// in.
class LockHolders
{
    public:
        using Clock = std::chrono::steady_clock;
        using IsAlive = std::function<bool(int pid, std::uint64_t startTime)>;
        using IsAdmitted = std::function<bool(const std::string& containerId)>;

        /// The tables a holder's exit refreshes, as the caller's bitmask.
        void setHolderClasses(unsigned classes)
        {
            m_holderClasses = classes;
        }

        void setFileWait(Clock::duration wait)
        {
            m_fileWait = wait;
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

                const unsigned classes = entry.pending | (entry.due ? m_holderClasses : 0u);
                entry.pending = 0;
                entry.due = false;

                if (classes != 0 && isAdmitted(it->first))
                {
                    due[it->first] = classes;
                }

                if (entry.holders.empty() && !entry.changeAt)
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

        /// When the earliest account wait ends, if any.
        [[nodiscard]] std::optional<Clock::time_point> nextDeadline() const
        {
            std::optional<Clock::time_point> next;

            for (const auto& entry : m_entries)
            {
                const auto& changeAt = entry.second.changeAt;

                if (changeAt && (!next || *changeAt < *next))
                {
                    next = changeAt;
                }
            }

            return next;
        }

        void clear()
        {
            m_entries.clear();
        }

    private:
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
        };

        std::map<std::string, Entry> m_entries;
        unsigned                     m_holderClasses {~0u};
        Clock::duration              m_fileWait {std::chrono::seconds {2}};
};

#endif // _CONTAINER_FRESHNESS_HPP
