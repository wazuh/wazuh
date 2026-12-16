/*
 * Wazuh SysCollector
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "containerFreshness.hpp"

#include <gtest/gtest.h>

#include <set>

#include <unistd.h>

#if defined(__linux__)
#include <sys/prctl.h>
#endif

namespace
{
    const auto ADMIT_ALL = [](const std::string&)
    {
        return true;
    };

    /// Liveness by a set the test edits: a holder is alive while listed.
    struct Processes
    {
        std::set<std::pair<int, std::uint64_t>> running;

        LockHolders::IsAlive isAlive() const
        {
            return [this](int pid, std::uint64_t startTime)
            {
                return running.count({pid, startTime}) != 0;
            };
        }

        /// Starts a process and returns what /proc would say about it.
        std::uint64_t start(int pid, std::uint64_t startTime)
        {
            running.insert({pid, startTime});
            return startTime;
        }

        void exit(int pid, std::uint64_t startTime)
        {
            running.erase({pid, startTime});
        }
    };

    const std::string FILLERS = " 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21";

    // The holder classes' default: every table.
    constexpr unsigned ALL = ~0u;

    /// What takeDue() returns when `ids` are each due for `classes`.
    ContainerTables dueFor(std::initializer_list<std::string> ids, unsigned classes = ALL)
    {
        ContainerTables due;

        for (const auto& id : ids)
        {
            due[id] = classes;
        }

        return due;
    }
} // namespace

TEST(ContainerFreshnessLockPathTest, EveryPackageLockMatches)
{
    for (const auto& path : packageLockPaths())
    {
        EXPECT_TRUE(isPackageLockPath(path)) << path;
    }

    EXPECT_TRUE(isPackageLockPath("/usr/lib/apk/db/lock")) << "apk's lock on a merged /usr";
}

TEST(ContainerFreshnessLockPathTest, OtherFilesNamedLikeALockDoNot)
{
    EXPECT_FALSE(isPackageLockPath("/var/lib/dpkg/lock")) << "taken by each dpkg run apt starts";
    EXPECT_FALSE(isPackageLockPath("/var/lib/apt/lists/lock"));
    EXPECT_FALSE(isPackageLockPath("/var/cache/apt/archives/lock"));
    EXPECT_FALSE(isPackageLockPath("/var/lib/docker/overlay2/abc/diff/var/lib/dpkg/lock-frontend"));
    EXPECT_FALSE(isPackageLockPath("/var/lib/dpkg/status"));
    EXPECT_FALSE(isPackageLockPath("/var/lib/rpm/rpmdb.sqlite-wal"));
}

TEST(ContainerFreshnessLockPathTest, TheFilterNamesCoverEveryLock)
{
    const std::set<std::string> names {packageLockNames().begin(), packageLockNames().end()};

    for (const auto& path : packageLockPaths())
    {
        EXPECT_EQ(names.count(path.substr(path.rfind('/') + 1)), 1u) << path;
    }
}

TEST(ContainerFreshnessStartTimeTest, ReadsTheStartTimePastAnOddComm)
{
    // Fields 4..21 are fillers; field 22 is 98765.
    EXPECT_EQ(parseProcStartTime("42 (a) b (c)) S" + FILLERS + " 98765 0 0"), 98765u);
}

TEST(ContainerFreshnessStartTimeTest, AZombieOrAShortLineIsGone)
{
    EXPECT_FALSE(parseProcStartTime("42 (dpkg) Z" + FILLERS + " 98765 0 0"));
    EXPECT_FALSE(parseProcStartTime("42 (dpkg) X" + FILLERS + " 98765 0 0"));
    EXPECT_FALSE(parseProcStartTime("42 (dpkg) S 1 2"));
    EXPECT_FALSE(parseProcStartTime(""));
}

TEST(ContainerFreshnessStartTimeTest, ARunningProcessHasAStartTimeAndAMissingOneDoesNot)
{
#if defined(__linux__)
    const auto self = processStartTime(static_cast<int>(::getpid()));
    ASSERT_TRUE(self);
    EXPECT_EQ(processStartTime(static_cast<int>(::getpid())), self) << "stable while it runs";
    EXPECT_FALSE(processStartTime(-1));
#else
    GTEST_SKIP() << "/proc is Linux-only";
#endif
}

TEST(ContainerFreshnessStartTimeTest, AProcessNameWithANewlineKeepsItsStartTime)
{
#if defined(__linux__)
    const auto self = processStartTime(static_cast<int>(::getpid()));
    ASSERT_TRUE(self);

    char name[16] {};
    ASSERT_EQ(::prctl(PR_GET_NAME, name), 0);
    ASSERT_EQ(::prctl(PR_SET_NAME, "a\nb) c"), 0);
    const auto renamed = processStartTime(static_cast<int>(::getpid()));
    ::prctl(PR_SET_NAME, name);

    EXPECT_EQ(renamed, self);
#else
    GTEST_SKIP() << "/proc is Linux-only";
#endif
}

TEST(ContainerFreshnessStartTimeTest, AProcessStartedAfterTheEventReusedThePid)
{
    // 100 ticks per second: a tick is 10 ms.
    EXPECT_FALSE(startedAfter(100, 100, 1000000000ULL)) << "started at the event";
    EXPECT_FALSE(startedAfter(101, 100, 1000000000ULL)) << "within one tick";
    EXPECT_TRUE(startedAfter(150, 100, 1000000000ULL));
}

TEST(ContainerFreshnessLockHoldersTest, AHolderIsDueOnceWhenItExits)
{
    LockHolders holders;
    Processes processes;

    holders.note("a", 10, processes.start(10, 1));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL).empty()) << "still running";
    EXPECT_TRUE(holders.hasHolders());

    processes.exit(10, 1);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL).empty()) << "served once";
    EXPECT_FALSE(holders.hasHolders());
}

TEST(ContainerFreshnessLockHoldersTest, ChainedInstallsAreEachDueWhenTheyEnd)
{
    LockHolders holders;
    Processes processes;

    // The next install takes the lock before the first one's exit is seen.
    holders.note("a", 10, processes.start(10, 1));
    processes.exit(10, 1);
    holders.note("a", 20, processes.start(20, 2));
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}))
            << "the first install is reported while the second runs";

    processes.exit(20, 2);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}));
}

TEST(ContainerFreshnessLockHoldersTest, AHolderThatNeverExitsHoldsBackNoOtherInstall)
{
    LockHolders holders;
    Processes processes;

    // A process that opened the lock and stays, then an install beside it.
    holders.note("a", 10, processes.start(10, 1));
    holders.note("a", 20, processes.start(20, 2));
    processes.exit(20, 2);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}));
    EXPECT_TRUE(holders.hasHolders()) << "still checked while it runs";
}

TEST(ContainerFreshnessLockHoldersTest, AHolderAlreadyGoneIsDueAtOnce)
{
    LockHolders holders;
    Processes processes;

    holders.note("a", 10, std::nullopt);
    EXPECT_FALSE(holders.hasHolders());
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}));

    // Even beside a holder that never exits.
    holders.note("b", 20, processes.start(20, 1));
    holders.note("b", 21, std::nullopt);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"b"}));
}

TEST(ContainerFreshnessLockHoldersTest, ARunningPidWithAnotherStartTimeHasExited)
{
    LockHolders holders;
    Processes processes;

    holders.note("a", 10, 1);
    processes.running = {{10, 7}};
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}));
}

TEST(ContainerFreshnessLockHoldersTest, OneProcessOpeningALockSeveralTimesIsOneHolder)
{
    LockHolders holders;
    Processes processes;

    // yum opens .rpm.lock more than once in one transaction.
    const auto startTime = processes.start(10, 1);
    holders.note("a", 10, startTime);
    holders.note("a", 10, startTime);
    holders.note("a", 10, startTime);

    processes.exit(10, 1);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL).empty());
}

TEST(ContainerFreshnessLockHoldersTest, ContainersAreIndependent)
{
    LockHolders holders;
    Processes processes;

    holders.note("a", 10, processes.start(10, 1));
    holders.note("b", 20, processes.start(20, 1));

    processes.exit(10, 1);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}));
}

TEST(ContainerFreshnessLockHoldersTest, ANonAdmittedContainerIsDroppedNotRefreshed)
{
    LockHolders holders;
    Processes processes;

    holders.note("a", 10, std::nullopt);
    const auto due = holders.takeDue(processes.isAlive(), [](const std::string & id)
    {
        return id != "a";
    });

    EXPECT_TRUE(due.empty());
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL).empty()) << "dropped, not kept";
}

TEST(ContainerFreshnessLockHoldersTest, AChangedContainerIsDueAtOnceForItsTables)
{
    constexpr unsigned HOLDER = 1u << 3;
    constexpr unsigned CHANGED = 1u << 0;
    LockHolders holders;
    Processes processes;
    holders.setHolderClasses(HOLDER);

    holders.markChanged("a", CHANGED);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}, CHANGED));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL).empty()) << "once";

    // Even while a known holder still runs: its own exit is reported later.
    holders.note("b", 10, processes.start(10, 1));
    holders.markChanged("b", CHANGED);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"b"}, CHANGED));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL).empty());

    processes.exit(10, 1);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"b"}, HOLDER))
            << "the holder's exit, for its own tables only";
}

TEST(ContainerFreshnessLockHoldersTest, CausesForOneContainerAreMerged)
{
    constexpr unsigned HOLDER = 1u << 3;
    LockHolders holders;
    Processes processes;
    holders.setHolderClasses(HOLDER);

    holders.note("a", 10, processes.start(10, 1));
    holders.markChanged("a", 1u << 0);
    holders.markChanged("a", 1u << 1);
    processes.exit(10, 1);

    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL), dueFor({"a"}, (1u << 0) | (1u << 1) | HOLDER));
}

TEST(ContainerFreshnessLockHoldersTest, ClearForgetsEverything)
{
    LockHolders holders;
    Processes processes;

    holders.note("a", 10, processes.start(10, 1));
    holders.markChanged("b", ALL);
    holders.clear();

    EXPECT_FALSE(holders.hasHolders());
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL).empty());
}

namespace
{
    const LockHolders::Clock::time_point T0 {std::chrono::seconds {100}};

    LockHolders::Clock::time_point at(double seconds)
    {
        return T0 + std::chrono::duration_cast<LockHolders::Clock::duration>(std::chrono::duration<double> {seconds});
    }
} // namespace

TEST(ContainerFreshnessAccountPathTest, EveryAccountFileMatches)
{
    for (const auto& path : accountFilePaths())
    {
        EXPECT_TRUE(isAccountFilePath(path)) << path;
    }
}

TEST(ContainerFreshnessAccountPathTest, OtherFilesNamedLikeOneDoNot)
{
    EXPECT_FALSE(isAccountFilePath("/home/u/passwd"));
    EXPECT_FALSE(isAccountFilePath("/usr/bin/passwd"));
    EXPECT_FALSE(isAccountFilePath("/etc/passwd+")) << "shadow-utils' and busybox's new copy";
    EXPECT_FALSE(isAccountFilePath("/etc/group-")) << "the backup";
    EXPECT_FALSE(isAccountFilePath("/var/lib/docker/overlay2/abc/diff/etc/passwd"));
}

TEST(ContainerFreshnessAccountPathTest, TheFilterNamesCoverEveryAccountFile)
{
    const std::set<std::string> names {accountFileNames().begin(), accountFileNames().end()};

    for (const auto& path : accountFilePaths())
    {
        EXPECT_EQ(names.count(path.substr(path.rfind('/') + 1)), 1u) << path;
    }
}

TEST(ContainerFreshnessOsReleasePathTest, BothFilesMatchAndOthersNamedLikeThemDoNot)
{
    for (const auto& path : osReleaseFilePaths())
    {
        EXPECT_TRUE(isOsReleaseFilePath(path)) << path;
        EXPECT_EQ(osReleaseFileNames().front(), path.substr(path.rfind('/') + 1)) << path;
    }

    EXPECT_FALSE(isOsReleaseFilePath("/usr/lib/os-release.dpkg-new")) << "dpkg's new copy";
    EXPECT_FALSE(isOsReleaseFilePath("/etc/os-release.bak"));
    EXPECT_FALSE(isOsReleaseFilePath("/home/u/os-release"));
    EXPECT_FALSE(isOsReleaseFilePath("/var/lib/docker/overlay2/abc/diff/etc/os-release"));
}

TEST(ContainerFreshnessAccountPathTest, EachNameIsFilteredOnlyWhenItsTableIsCollected)
{
    EXPECT_EQ(freshnessFileNames(true, false, false), packageLockNames());
    EXPECT_EQ(freshnessFileNames(false, true, false), accountFileNames());
    EXPECT_EQ(freshnessFileNames(false, false, true), osReleaseFileNames());
    EXPECT_TRUE(freshnessFileNames(false, false, false).empty());

    const auto names = freshnessFileNames(true, true, true);
    const std::set<std::string> listed {names.begin(), names.end()};

    const std::vector<const std::vector<std::string>*> lists {&packageLockNames(), &accountFileNames(), &osReleaseFileNames()};

    for (const auto* list : lists)
    {
        for (const auto& name : *list)
        {
            EXPECT_EQ(listed.count(name), 1u) << name;
        }
    }
}

TEST(ContainerFreshnessAccountWaitTest, AChangeIsDueOnceItsWaitEnds)
{
    LockHolders holders;
    Processes processes;

    holders.fileChanged("a", ALL, T0);
    EXPECT_EQ(holders.nextDeadline(), at(2));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(1.9)).empty()) << "still waiting";

    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(2)), dueFor({"a"}));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(3)).empty()) << "served once";
    EXPECT_FALSE(holders.nextDeadline());
}

TEST(ContainerFreshnessAccountWaitTest, EventsInsideTheWaitAreOneRefresh)
{
    LockHolders holders;
    Processes processes;

    // useradd: the open, the rename of passwd, the rename of group.
    holders.fileChanged("a", ALL, T0);
    holders.fileChanged("a", ALL, at(0.005));
    holders.fileChanged("a", ALL, at(1.5));
    EXPECT_EQ(holders.nextDeadline(), at(2)) << "not extended";

    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(2)), dueFor({"a"}));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(4)).empty());
}

TEST(ContainerFreshnessAccountWaitTest, AnEventAfterTheWaitArmsANewOne)
{
    LockHolders holders;
    Processes processes;

    holders.fileChanged("a", ALL, T0);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(2)), dueFor({"a"}));

    holders.fileChanged("a", ALL, at(3));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(4)).empty());
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(5)), dueFor({"a"}));
}

TEST(ContainerFreshnessAccountWaitTest, AChangeDuringAnInstallIsReadWithoutWaitingForIt)
{
    constexpr unsigned HOLDER = 1u << 3;
    constexpr unsigned ACCOUNTS = 1u << 2;
    LockHolders holders;
    Processes processes;
    holders.setHolderClasses(HOLDER);

    // A package's install script adds a user while apt holds the lock: its
    // tables do not include the packages', so it is read at once.
    holders.note("a", 10, processes.start(10, 1));
    holders.fileChanged("a", ACCOUNTS, T0);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(2)), dueFor({"a"}, ACCOUNTS));
    EXPECT_TRUE(holders.hasHolders());

    processes.exit(10, 1);
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(3)), dueFor({"a"}, HOLDER));
}

TEST(ContainerFreshnessAccountWaitTest, AnInstallEndingDuringTheWaitIsReadForBoth)
{
    constexpr unsigned HOLDER = 1u << 3;
    constexpr unsigned ACCOUNTS = 1u << 2;
    LockHolders holders;
    Processes processes;
    holders.setHolderClasses(HOLDER);

    holders.note("a", 10, processes.start(10, 1));
    holders.fileChanged("a", ACCOUNTS, T0);
    processes.exit(10, 1);

    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(0.5)), dueFor({"a"}, HOLDER));
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(2)), dueFor({"a"}, ACCOUNTS));
    EXPECT_FALSE(holders.nextDeadline());
}

TEST(ContainerFreshnessAccountWaitTest, ChangesToDifferentFilesInOneWaitAreOneRefreshOfBoth)
{
    constexpr unsigned ACCOUNTS = 1u << 2;
    constexpr unsigned OS = 1u << 4;
    LockHolders holders;
    Processes processes;

    holders.fileChanged("a", ACCOUNTS, T0);
    holders.fileChanged("a", OS, at(1));
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(3)), dueFor({"a"}, ACCOUNTS | OS));

    holders.fileChanged("a", OS, at(4));
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(6)), dueFor({"a"}, OS)) << "only what changed since";
}

TEST(ContainerFreshnessAccountWaitTest, ATableJoiningAWaitGetsTheWholeWaitOnce)
{
    constexpr unsigned PORTS = 1u << 1;
    constexpr unsigned ACCOUNTS = 1u << 2;
    LockHolders holders;
    Processes processes;

    // A listener starts the wait; an in-place write of /etc/passwd begins just
    // before it ends and must not be read half done.
    EXPECT_TRUE(holders.fileChanged("a", PORTS, T0));
    EXPECT_TRUE(holders.fileChanged("a", ACCOUNTS, at(1.9)));
    EXPECT_EQ(holders.nextDeadline(), at(3.9));
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(2)).empty()) << "the write's wait has not ended";

    EXPECT_FALSE(holders.fileChanged("a", PORTS | ACCOUNTS, at(3))) << "nothing to wake for";
    EXPECT_EQ(holders.nextDeadline(), at(3.9)) << "tables already waiting do not restart it";
    EXPECT_EQ(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(3.9)), dueFor({"a"}, PORTS | ACCOUNTS));
}

TEST(ContainerFreshnessAccountWaitTest, TheNextDeadlineIsTheEarliestWait)
{
    LockHolders holders;
    holders.setFileWait(std::chrono::milliseconds {500});

    holders.fileChanged("b", ALL, at(1));
    holders.fileChanged("a", ALL, T0);

    EXPECT_EQ(holders.nextDeadline(), at(0.5));
}

TEST(ContainerFreshnessAccountWaitTest, ANonAdmittedChangeIsDropped)
{
    LockHolders holders;
    Processes processes;

    holders.fileChanged("a", ALL, T0);
    const auto due = holders.takeDue(processes.isAlive(), [](const std::string & id)
    {
        return id != "a";
    }, at(2));

    EXPECT_TRUE(due.empty());
    EXPECT_TRUE(holders.takeDue(processes.isAlive(), ADMIT_ALL, at(3)).empty()) << "dropped, not kept";
}

TEST(ContainerFreshnessAccountWaitTest, ClearForgetsTheWaits)
{
    LockHolders holders;

    holders.fileChanged("a", ALL, T0);
    holders.clear();

    EXPECT_FALSE(holders.nextDeadline());
}
