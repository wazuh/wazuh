/*
 * Wazuh SysCollector
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#if defined(__linux__)

#include "containerFreshnessPoller.hpp"

#include <gtest/gtest.h>

#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

using wazuh::container_instances_client::ContainerDelta;
using wazuh::container_instances_client::ContainerRef;
using wazuh::container_instances_client::LookupResult;
using wazuh::container_instances_client::LookupStatus;

namespace
{
    struct FakeEvent
    {
        unsigned long long cgroupId;
        std::string path;
        unsigned short flags;
        unsigned int pid {0};
        unsigned long long timestampNs {0};
    };

    struct FakeSocketEvent
    {
        unsigned long long cgroupId;
        unsigned short port;
        unsigned char opened;
        unsigned short flags {0};
    };

    struct FakeProcessEvent
    {
        unsigned long long cgroupId;
        unsigned char kind;
        unsigned int pid;
        unsigned long long ageNs;
        unsigned short flags {0};
    };

    /// What the process callback was given.
    struct ProcessCall
    {
        std::string containerId;
        unsigned kind;
        int pid;
        std::uint64_t ageNs;
        std::string comm;

        bool operator==(const ProcessCall& other) const
        {
            return containerId == other.containerId && kind == other.kind && pid == other.pid &&
                   ageNs == other.ageNs && comm == other.comm;
        }
    };

    // The engine's state. Plain functions read it, because the engine seam is
    // a table of function pointers.
    struct FakeEngineState
    {
        int abi {RT_ABI_MAJOR};
        bool openFails {false};
        // Opens asking for any of these types fail.
        unsigned int openFailsForTypes {0};
        // Polls on these handles fail.
        std::set<std::uintptr_t> failingHandles;
        bool v1 {false};
        int v1Result {0};
        bool allowFails {false};
        // How many cgroups the filter holds; negative is unbounded.
        int allowCapacity {-1};
        std::set<unsigned long long> live;
        bool dropsUnavailable {false};

        int opens {0};
        int closes {0};
        int polls {0};
        int maxPolls {3};
        std::vector<std::string> openedNames;
        std::vector<std::string> openedParents;
        int openedMode {-1};
        unsigned int openedSkip {0};
        unsigned int openedTypes {0};
        // Each handle is its open's number, from 1.
        std::map<std::uintptr_t, unsigned int> handleTypes;
        std::vector<std::uintptr_t> closedHandles;
        std::vector<int> pollTimeouts;
        std::map<std::uintptr_t, std::vector<unsigned long long>> allowedBy;
        std::vector<unsigned long long> allowed;
        std::vector<unsigned long long> denied;
        std::vector<int> modes;

        // What each poll delivers, one entry per poll.
        std::deque<std::vector<FakeEvent>> events;
        // What each poll of a listener handle delivers.
        std::deque<std::vector<FakeSocketEvent>> socketEvents;
        std::deque<std::vector<std::pair<unsigned long long, unsigned int>>> drops;
        // What each drain of a listener handle reports lost.
        std::deque<std::vector<std::pair<unsigned long long, unsigned int>>> listenerDrops;
        // What each poll of a process handle delivers.
        std::deque<std::vector<FakeProcessEvent>> processEvents;
        // What each drain of a process handle reports lost.
        std::deque<std::vector<std::pair<unsigned long long, unsigned int>>> processDrops;

        // Raises the poller's list-refresh flag during this poll, as a
        // lifecycle notification would.
        int refreshAtPoll {-1};
        std::atomic<bool>* refreshFlag {nullptr};
    };

    FakeEngineState g_engine;

    std::vector<std::string> ListOf(const char* const* list)
    {
        std::vector<std::string> out;

        for (; list != nullptr && *list != nullptr; ++list)
        {
            out.emplace_back(*list);
        }

        return out;
    }

    rt_handle_t FakeOpen(const struct rt_filter* filter)
    {
        ++g_engine.opens;
        g_engine.openedNames = ListOf(filter->name_filter);
        g_engine.openedParents = ListOf(filter->parent_dir_filter);
        g_engine.openedMode = filter->cgroup_mode;
        g_engine.openedSkip = filter->skip_mask;
        g_engine.openedTypes = filter->type_mask;

        if (g_engine.openFails || (filter->type_mask & g_engine.openFailsForTypes) != 0)
        {
            return nullptr;
        }

        const auto handle = static_cast<std::uintptr_t>(g_engine.opens);
        g_engine.handleTypes[handle] = filter->type_mask;
        return reinterpret_cast<rt_handle_t>(handle);
    }

    int FakeSocketPoll(const struct rt_sinks* sinks, void* user)
    {
        if (g_engine.socketEvents.empty())
        {
            return 0;
        }

        const auto batch = g_engine.socketEvents.front();
        g_engine.socketEvents.pop_front();

        for (const auto& fake : batch)
        {
            struct rt_socket_event event;
            std::memset(&event, 0, sizeof(event));
            event.event_type = RT_EV_SOCKET_LISTEN;
            event.cgroup_id = fake.cgroupId;
            event.family = AF_INET;
            event.protocol = IPPROTO_TCP;
            event.port = fake.port;
            event.opened = fake.opened;
            event.flags = fake.flags;
            std::strncpy(event.comm, "nginx", sizeof(event.comm) - 1);
            sinks->socket(&event, user);
        }

        return static_cast<int>(batch.size());
    }

    int FakeProcessPoll(const struct rt_sinks* sinks, void* user)
    {
        if (g_engine.processEvents.empty())
        {
            return 0;
        }

        const auto batch = g_engine.processEvents.front();
        g_engine.processEvents.pop_front();

        for (const auto& fake : batch)
        {
            struct rt_process_event event;
            std::memset(&event, 0, sizeof(event));
            event.event_type = RT_EV_PROCESS;
            event.cgroup_id = fake.cgroupId;
            event.kind = fake.kind;
            event.pid = fake.pid;
            event.age_ns = fake.ageNs;
            event.flags = fake.flags;
            std::strncpy(event.comm, "nginx", sizeof(event.comm) - 1);
            sinks->process(&event, user);
        }

        return static_cast<int>(batch.size());
    }

    int FakePoll(rt_handle_t handle, const struct rt_sinks* sinks, void* user, int timeoutMs)
    {
        ++g_engine.polls;
        g_engine.pollTimeouts.push_back(timeoutMs);

        if (g_engine.polls == g_engine.refreshAtPoll && g_engine.refreshFlag != nullptr)
        {
            g_engine.refreshFlag->store(true);
        }

        const auto id = reinterpret_cast<std::uintptr_t>(handle);

        if (g_engine.failingHandles.count(id) != 0)
        {
            return -1;
        }

        if ((g_engine.handleTypes[id] & RT_SOCKET_LISTEN_BIT) != 0)
        {
            return FakeSocketPoll(sinks, user);
        }

        if ((g_engine.handleTypes[id] & RT_PROCESS_BIT) != 0)
        {
            return FakeProcessPoll(sinks, user);
        }

        if (g_engine.events.empty())
        {
            return 0;
        }

        const auto batch = g_engine.events.front();
        g_engine.events.pop_front();
        auto event = std::make_unique<struct rt_file_event>();

        for (const auto& fake : batch)
        {
            std::memset(event.get(), 0, sizeof(*event));
            event->cgroup_id = fake.cgroupId;
            event->flags = fake.flags;
            event->pid = fake.pid;
            event->timestamp_ns = fake.timestampNs;
            std::strncpy(event->filename, fake.path.c_str(), sizeof(event->filename) - 1);
            sinks->file(event.get(), user);
        }

        return static_cast<int>(batch.size());
    }

    void FakeClose(rt_handle_t handle)
    {
        ++g_engine.closes;
        g_engine.closedHandles.push_back(reinterpret_cast<std::uintptr_t>(handle));
    }

    int FakeAllow(rt_handle_t handle, unsigned long long cgroupId)
    {
        if (g_engine.allowFails ||
                (g_engine.allowCapacity >= 0 && g_engine.live.size() >= static_cast<std::size_t>(g_engine.allowCapacity)))
        {
            return -1;
        }

        g_engine.allowed.push_back(cgroupId);
        g_engine.allowedBy[reinterpret_cast<std::uintptr_t>(handle)].push_back(cgroupId);
        g_engine.live.insert(cgroupId);
        return 0;
    }

    int FakeDeny(rt_handle_t, unsigned long long cgroupId)
    {
        g_engine.denied.push_back(cgroupId);
        g_engine.live.erase(cgroupId);
        return 0;
    }

    int FakeSetMode(rt_handle_t, int mode)
    {
        g_engine.modes.push_back(mode);
        return 0;
    }

    int FakeDrainDrops(rt_handle_t handle, rt_drop_fn cb, void* user)
    {
        if (g_engine.dropsUnavailable)
        {
            return -1;
        }

        const auto id = reinterpret_cast<std::uintptr_t>(handle);
        const auto types = g_engine.handleTypes[id];
        auto& drops = (types & RT_SOCKET_LISTEN_BIT) != 0 ? g_engine.listenerDrops
                      : (types & RT_PROCESS_BIT) != 0 ? g_engine.processDrops : g_engine.drops;

        if (drops.empty())
        {
            return 0;
        }

        const auto batch = drops.front();
        drops.pop_front();

        for (const auto& [cgroupId, count] : batch)
        {
            cb(cgroupId, count, user);
        }

        return static_cast<int>(batch.size());
    }

    int FakeAbi()
    {
        return g_engine.abi;
    }

    int FakeHostV1(rt_handle_t)
    {
        return g_engine.v1 ? 1 : 0;
    }

    int FakeSetV1(rt_handle_t, const char*, unsigned int)
    {
        return g_engine.v1Result;
    }

    int FakeUsable(rt_handle_t)
    {
        return 1;
    }

    ContainerFreshnessPoller::Engine FakeEngine()
    {
        ContainerFreshnessPoller::Engine engine;
        engine.abiMajor = FakeAbi;
        engine.open = FakeOpen;
        engine.poll = FakePoll;
        engine.close = FakeClose;
        engine.allowCgroup = FakeAllow;
        engine.denyCgroup = FakeDeny;
        engine.setCgroupMode = FakeSetMode;
        engine.drainDrops = FakeDrainDrops;
        engine.hostCgroupV1 = FakeHostV1;
        engine.setCgroupV1Subsys = FakeSetV1;
        engine.cgroupIdIsUsable = FakeUsable;
        return engine;
    }

    ContainerRef Container(const std::string& id, std::uint64_t cgroupId, std::vector<std::uint64_t> extra = {})
    {
        ContainerRef ref;
        ref.containerId = id;
        ref.cgroupId = cgroupId;
        ref.extraCgroupIds = std::move(extra);
        ref.synced = true;
        return ref;
    }

    // A whole-node list that covers every container.
    ContainerDelta FullList(std::vector<ContainerRef> containers)
    {
        ContainerDelta delta;
        delta.available = true;
        delta.deltaSupported = false;
        delta.complete = true;
        delta.containers = std::move(containers);
        return delta;
    }

    class ContainerFreshnessPollerTest : public ::testing::Test
    {
        protected:
            void SetUp() override
            {
                g_engine = {};
            }

            // Runs the poller until the fake engine has been polled maxPolls
            // times; each list request takes the next reply.
            void run()
            {
                ContainerFreshnessPoller::Config config;
                config.fileNames = {"lock", ".rpm.lock"};
                config.allFileEvents = allFileEvents;
                config.fileEvents = fileEventsOn;
                config.listenerEvents = listenerEventsOn;
                config.processEvents = processEventsOn;
                config.listInterval = std::chrono::hours {1};
                config.resolveBudget = std::chrono::seconds {5};

                ContainerFreshnessPoller::Callbacks callbacks;
                callbacks.fileEvent = [this](const std::string & id, const std::string & path, int pid,
                                             std::uint64_t timestampNs)
                {
                    if (throwOnFileEvent)
                    {
                        throw std::runtime_error("callback failure");
                    }

                    fileEvents.emplace_back(id, path);
                    fileEventProcesses.emplace_back(pid, timestampNs);
                };
                callbacks.containerChanged = [this](const std::string & id)
                {
                    changed.push_back(id);
                };
                callbacks.tablesChanged = [this](const std::string & id, unsigned classes)
                {
                    if (classes == CB_CLASS_PORTS)
                    {
                        listenerChanges.push_back(id);
                    }
                    else if (classes == CB_CLASS_PROCESSES)
                    {
                        processChanges.push_back(id);
                    }
                    else
                    {
                        ADD_FAILURE() << "unexpected tables " << classes;
                    }
                };
                callbacks.processEvent = [this](const std::string & id, unsigned kind, int pid, std::uint64_t ageNs,
                                                const std::string & comm)
                {
                    processCalls.push_back({id, kind, pid, ageNs, comm});
                };

                ContainerFreshnessPoller::Connector connector;
                connector.listSince = [this](std::uint64_t, std::uint64_t)
                {
                    ++listRequests;

                    if (lists.empty())
                    {
                        return ContainerDelta {};
                    }

                    auto reply = lists.front();
                    lists.pop_front();
                    return reply;
                };
                connector.resolve = [this](std::uint64_t cgroupId)
                {
                    LookupResult result;
                    const auto found = resolutions.find(cgroupId);

                    if (found != resolutions.end())
                    {
                        result.status = LookupStatus::resolved;
                        result.json = R"({"status":"resolved","data":{"container_id":")" + found->second + R"("}})";
                    }

                    return result;
                };
                connector.hostKeyKind = [this]()
                {
                    return keyKind;
                };
                connector.present = []()
                {
                    return false;
                };

                ContainerFreshnessPoller poller {config,
                                                 callbacks,
                                                 []()
                {
                    return g_engine.polls >= g_engine.maxPolls;
                },
                refreshRequested,
                FakeEngine(),
                connector};

                refreshRequested = false;
                g_engine.refreshFlag = &refreshRequested;
                poller.run();
            }

            std::deque<ContainerDelta> lists;
            std::map<std::uint64_t, std::string> resolutions;
            std::optional<wz_container_key_kind_t> keyKind {WZ_CONTAINER_KEY_CGROUP};
            std::atomic<bool> refreshRequested {false};
            bool throwOnFileEvent {false};
            bool allFileEvents {false};
            bool fileEventsOn {true};
            bool listenerEventsOn {false};
            bool processEventsOn {false};

            int listRequests {0};
            std::vector<std::pair<std::string, std::string>> fileEvents;
            std::vector<std::pair<int, std::uint64_t>> fileEventProcesses;
            std::vector<std::string> changed;
            std::vector<std::string> listenerChanges;
            std::vector<std::string> processChanges;
            std::vector<ProcessCall> processCalls;
    };
} // namespace

TEST_F(ContainerFreshnessPollerTest, ItOpensAnAllowlistedHandleWithTheNameListsAndNoProcessContext)
{
    g_engine.maxPolls = 1;
    run();

    EXPECT_EQ(g_engine.opens, 1);
    EXPECT_EQ(g_engine.openedMode, RT_CGROUP_MODE_ALLOWLIST);
    EXPECT_EQ(g_engine.openedSkip, RT_SKIP_PROC_CONTEXT);
    EXPECT_EQ(g_engine.openedTypes, RT_FILE_OPEN_BIT) << "a lock is taken by opening it";
    EXPECT_EQ(g_engine.openedNames, (std::vector<std::string> {"lock", ".rpm.lock"}));
    EXPECT_TRUE(g_engine.openedParents.empty());
    EXPECT_EQ(g_engine.closes, 1);
}

TEST_F(ContainerFreshnessPollerTest, AllFileEventsAlsoAskForTruncationRenameAndRemoval)
{
    g_engine.maxPolls = 1;
    allFileEvents = true;
    run();

    EXPECT_EQ(g_engine.openedTypes, RT_FILE_ALL_BITS);
}

TEST_F(ContainerFreshnessPollerTest, AnEngineThatCannotServeEndsItWithoutReportingAnything)
{
    g_engine.openFails = true;
    run();
    EXPECT_EQ(g_engine.polls, 0);
    EXPECT_EQ(listRequests, 0);

    g_engine = {};
    g_engine.abi = RT_ABI_MAJOR + 1;
    run();
    EXPECT_EQ(g_engine.opens, 0) << "a different event ABI is refused before loading anything";

    g_engine = {};
    g_engine.v1 = true;
    g_engine.v1Result = -1;
    run();
    EXPECT_EQ(g_engine.polls, 0);
    EXPECT_EQ(g_engine.closes, 1);

    g_engine = {};
    keyKind = WZ_CONTAINER_KEY_MNT_NS;
    run();
    EXPECT_EQ(g_engine.polls, 0) << "an allowlist of cgroup ids would never match a connector keying by mount namespace";
    EXPECT_EQ(g_engine.closes, 1);
    EXPECT_TRUE(fileEvents.empty());
    EXPECT_TRUE(changed.empty());
}

TEST_F(ContainerFreshnessPollerTest, TheListKeepsTheAllowlistAndReportsContainersAllowedLate)
{
    lists.push_back(FullList({Container("a", 11, {12})}));
    lists.push_back(FullList({Container("b", 21)}));
    g_engine.refreshAtPoll = 1;
    g_engine.maxPolls = 3;
    run();

    EXPECT_EQ(listRequests, 2) << "the seed, then the refresh a lifecycle notification asked for";
    EXPECT_EQ(g_engine.allowed, (std::vector<unsigned long long> {11, 12, 21})) << "every cgroup of a, then b";
    EXPECT_EQ(std::set<unsigned long long>(g_engine.denied.begin(), g_engine.denied.end()),
              (std::set<unsigned long long> {11, 12}))
            << "cgroup ids are inodes and are reused";
    EXPECT_EQ(changed, (std::vector<std::string> {"b"}))
            << "b's writes before its cgroup was allowed are lost; a was walked by the startup pass";
}

TEST_F(ContainerFreshnessPollerTest, OnlyANewPrimaryCgroupReChecksAContainer)
{
    // A unit starting inside the container adds an extra cgroup: allowed, but
    // nothing to re-check. A restart gives it a new primary cgroup: re-checked.
    lists.push_back(FullList({Container("a", 11, {12})}));
    lists.push_back(FullList({Container("a", 11, {12, 13})}));
    lists.push_back(FullList({Container("a", 14, {12, 13})}));
    g_engine.refreshAtPoll = 1;
    g_engine.maxPolls = 2;
    run();

    EXPECT_EQ(g_engine.allowed, (std::vector<unsigned long long> {11, 12, 13}));
    EXPECT_TRUE(changed.empty()) << "an extra cgroup is not a reason to walk the container";

    g_engine = {};
    lists.clear();
    lists.push_back(FullList({Container("a", 11, {12})}));
    lists.push_back(FullList({Container("a", 14, {12})}));
    g_engine.refreshAtPoll = 1;
    g_engine.maxPolls = 2;
    run();

    EXPECT_EQ(changed, (std::vector<std::string> {"a"}));
}

TEST_F(ContainerFreshnessPollerTest, EventsAreAttributedAndAnUnknownCgroupIsResolved)
{
    lists.push_back(FullList({Container("a", 11)}));
    g_engine.events.push_back({{11, "/var/lib/dpkg/lock", 0, 4242, 77}, {99, "/var/lib/dpkg/lock", 0}});
    g_engine.events.push_back({{99, "/var/lib/dpkg/lock", 0, 4343, 88}});
    resolutions[99] = "z";
    g_engine.maxPolls = 2;
    run();

    const std::vector<std::pair<std::string, std::string>> expected {{"a", "/var/lib/dpkg/lock"}, {"z", "/var/lib/dpkg/lock"}};
    EXPECT_EQ(fileEvents, expected);
    EXPECT_EQ(fileEventProcesses, (std::vector<std::pair<int, std::uint64_t>> {{4242, 77}, {4343, 88}}))
            << "each event's process and time reach the callback";
    EXPECT_EQ(changed, (std::vector<std::string> {"z"})) << "z wrote before anyone knew whose cgroup 99 was";
    EXPECT_NE(std::find(g_engine.allowed.begin(), g_engine.allowed.end(), 99ull), g_engine.allowed.end());
}

TEST_F(ContainerFreshnessPollerTest, LostEventsMarkTheirContainerOrEveryContainer)
{
    lists.push_back(FullList({Container("a", 11), Container("b", 21)}));
    g_engine.drops.push_back({{11, 3}});
    g_engine.maxPolls = 1;
    run();
    EXPECT_EQ(changed, (std::vector<std::string> {"a"}));

    g_engine = {};
    changed.clear();
    lists.push_back(FullList({Container("a", 11), Container("b", 21)}));
    g_engine.dropsUnavailable = true;
    g_engine.events.push_back({});
    g_engine.events.push_back({{11, "/var/lib/dpkg/lock", RT_F_DROPS_BEFORE}});
    g_engine.maxPolls = 2;
    run();
    EXPECT_EQ(std::set<std::string>(changed.begin(), changed.end()), (std::set<std::string> {"a", "b"}))
            << "loss no cgroup can be charged with could have been anyone's";
}

TEST_F(ContainerFreshnessPollerTest, AnUnansweredListChangesNothing)
{
    lists.push_back(FullList({Container("a", 11)}));
    lists.push_back(ContainerDelta {}); // not available
    g_engine.events.push_back({});
    g_engine.events.push_back({{11, "/var/lib/dpkg/lock", 0}});
    g_engine.refreshAtPoll = 1;
    g_engine.maxPolls = 2;
    run();
    ASSERT_EQ(listRequests, 2);

    EXPECT_TRUE(g_engine.denied.empty()) << "an unanswered query is not an empty node";
    EXPECT_EQ(fileEvents, (std::vector<std::pair<std::string, std::string>> {{"a", "/var/lib/dpkg/lock"}}));
}

TEST_F(ContainerFreshnessPollerTest, TheSeedIsTheFirstListAnswered)
{
    lists.push_back(ContainerDelta {}); // not available
    lists.push_back(FullList({Container("a", 11)}));
    g_engine.refreshAtPoll = 1;
    g_engine.maxPolls = 2;
    run();
    ASSERT_EQ(listRequests, 2);

    EXPECT_EQ(g_engine.allowed, (std::vector<unsigned long long> {11}));
    EXPECT_TRUE(changed.empty()) << "a container running before the first answer is read by the startup pass";
}

TEST_F(ContainerFreshnessPollerTest, ACallbackThatThrowsDoesNotEndTheLoop)
{
    lists.push_back(FullList({Container("a", 11)}));
    g_engine.events.push_back({{11, "/var/lib/dpkg/lock", 0}});
    g_engine.maxPolls = 3;
    throwOnFileEvent = true;
    run();

    EXPECT_EQ(g_engine.polls, 3);
    EXPECT_EQ(g_engine.closes, 1);
}

TEST_F(ContainerFreshnessPollerTest, AFullAllowlistFallsBackToEveryEvent)
{
    lists.push_back(FullList({Container("a", 11)}));
    g_engine.allowFails = true;
    g_engine.maxPolls = 1;
    run();

    EXPECT_EQ(g_engine.modes, (std::vector<int> {RT_CGROUP_MODE_ALL}));
}

TEST_F(ContainerFreshnessPollerTest, AFullAllowlistMakesRoomWithTheCgroupsThatLeft)
{
    lists.push_back(FullList({Container("a", 11)}));
    lists.push_back(FullList({Container("b", 21)}));
    g_engine.allowCapacity = 1;
    g_engine.refreshAtPoll = 1;
    g_engine.maxPolls = 2;
    run();
    ASSERT_EQ(listRequests, 2);

    EXPECT_TRUE(g_engine.modes.empty()) << "a's cgroup left before b's was added";
    EXPECT_EQ(g_engine.live, (std::set<unsigned long long> {21}));
}

TEST_F(ContainerFreshnessPollerTest, ListenerEventsComeFromASecondHandleThatSharesTheAllowlist)
{
    lists.push_back(FullList({Container("a", 11)}));
    listenerEventsOn = true;
    g_engine.maxPolls = 2;
    run();

    ASSERT_EQ(g_engine.opens, 2);
    EXPECT_EQ(g_engine.handleTypes[1], RT_FILE_OPEN_BIT);
    EXPECT_EQ(g_engine.handleTypes[2], RT_SOCKET_LISTEN_BIT);
    EXPECT_EQ(g_engine.allowedBy[1], (std::vector<unsigned long long> {11}));
    EXPECT_EQ(g_engine.allowedBy[2], (std::vector<unsigned long long> {11}));
    EXPECT_EQ(g_engine.pollTimeouts, (std::vector<int> {200, 0})) << "only the first handle waits";
    EXPECT_EQ(g_engine.closes, 2);
}

TEST_F(ContainerFreshnessPollerTest, PortsAloneOpenOnlyTheListenerHandle)
{
    fileEventsOn = false;
    listenerEventsOn = true;
    g_engine.maxPolls = 1;
    run();

    EXPECT_EQ(g_engine.opens, 1);
    EXPECT_EQ(g_engine.openedTypes, RT_SOCKET_LISTEN_BIT);
    EXPECT_TRUE(g_engine.openedNames.empty()) << "a name filter applies to file events only";
}

TEST_F(ContainerFreshnessPollerTest, AListenerEventReportsItsContainer)
{
    lists.push_back(FullList({Container("a", 11)}));
    fileEventsOn = false;
    listenerEventsOn = true;
    g_engine.socketEvents.push_back({{11, 8080, 1}, {99, 53, 1}});
    g_engine.socketEvents.push_back({{11, 8080, 0}});
    g_engine.maxPolls = 2;
    run();

    EXPECT_EQ(listenerChanges, (std::vector<std::string> {"a", "a"}));
    EXPECT_TRUE(fileEvents.empty());
    EXPECT_TRUE(changed.empty()) << "cgroup 99 resolved to no container";
}

TEST_F(ContainerFreshnessPollerTest, LostListenerEventsAskOnlyForAPortsRefresh)
{
    lists.push_back(FullList({Container("a", 11), Container("b", 21)}));
    listenerEventsOn = true;
    g_engine.listenerDrops.push_back({{11, 40}});
    g_engine.maxPolls = 2;
    run();
    EXPECT_EQ(listenerChanges, (std::vector<std::string> {"a"}));
    EXPECT_TRUE(changed.empty()) << "the listener handle carries no other table's events";

    g_engine = {};
    listenerChanges.clear();
    lists.push_back(FullList({Container("a", 11), Container("b", 21)}));
    fileEventsOn = false;
    g_engine.dropsUnavailable = true;
    g_engine.socketEvents.push_back({});
    g_engine.socketEvents.push_back({{11, 8080, 1, RT_F_DROPS_BEFORE}});
    g_engine.maxPolls = 2;
    run();
    EXPECT_EQ(std::set<std::string>(listenerChanges.begin(), listenerChanges.end()), (std::set<std::string> {"a", "b"}))
            << "loss no cgroup can be charged with could have been any container's listeners";
    EXPECT_TRUE(changed.empty());
}

TEST_F(ContainerFreshnessPollerTest, AListenerHandleThatCannotOpenLeavesFileEvents)
{
    lists.push_back(FullList({Container("a", 11)}));
    listenerEventsOn = true;
    g_engine.openFailsForTypes = RT_SOCKET_LISTEN_BIT;
    g_engine.events.push_back({{11, "/var/lib/dpkg/lock", 0}});
    g_engine.maxPolls = 1;
    run();

    EXPECT_EQ(g_engine.opens, 2);
    EXPECT_EQ(fileEvents, (std::vector<std::pair<std::string, std::string>> {{"a", "/var/lib/dpkg/lock"}}));
    EXPECT_EQ(g_engine.closes, 1);
}

TEST_F(ContainerFreshnessPollerTest, AProcessHandleThatCannotOpenLeavesFileAndListenerEvents)
{
    lists.push_back(FullList({Container("a", 11)}));
    listenerEventsOn = true;
    processEventsOn = true;
    g_engine.openFailsForTypes = RT_PROCESS_BIT;
    g_engine.events.push_back({{11, "/var/lib/dpkg/lock", 0}});
    g_engine.socketEvents.push_back({{11, 8080, 1}});
    g_engine.maxPolls = 1;
    run();

    EXPECT_EQ(g_engine.opens, 3);
    EXPECT_EQ(fileEvents, (std::vector<std::pair<std::string, std::string>> {{"a", "/var/lib/dpkg/lock"}}));
    EXPECT_EQ(listenerChanges, (std::vector<std::string> {"a"}));
    EXPECT_EQ(g_engine.closes, 2);
}

TEST_F(ContainerFreshnessPollerTest, AHandleThatKeepsFailingIsClosedAndTheOtherGoesOn)
{
    lists.push_back(FullList({Container("a", 11)}));
    listenerEventsOn = true;
    g_engine.failingHandles = {2};

    for (int i = 0; i < 12; ++i)
    {
        g_engine.events.push_back({});
    }

    g_engine.events.push_back({{11, "/var/lib/dpkg/lock", 0}});
    g_engine.maxPolls = 40;
    run();

    EXPECT_EQ(g_engine.closedHandles, (std::vector<std::uintptr_t> {2, 1}));
    EXPECT_EQ(fileEvents, (std::vector<std::pair<std::string, std::string>> {{"a", "/var/lib/dpkg/lock"}}));
}

TEST_F(ContainerFreshnessPollerTest, ProcessEventsComeFromAThirdHandleThatSharesTheAllowlist)
{
    lists.push_back(FullList({Container("a", 11)}));
    listenerEventsOn = true;
    processEventsOn = true;
    g_engine.maxPolls = 3;
    run();

    ASSERT_EQ(g_engine.opens, 3);
    EXPECT_EQ(g_engine.handleTypes[3], RT_PROCESS_BIT);
    EXPECT_EQ(g_engine.allowedBy[3], (std::vector<unsigned long long> {11}));
    EXPECT_EQ(g_engine.pollTimeouts, (std::vector<int> {200, 0, 0}));
    EXPECT_EQ(g_engine.closes, 3);
}

TEST_F(ContainerFreshnessPollerTest, AProcessEventReportsItsContainer)
{
    lists.push_back(FullList({Container("a", 11)}));
    fileEventsOn = false;
    processEventsOn = true;
    g_engine.processEvents.push_back({{11, RT_PROCESS_EXEC, 4242, 50000000ULL}, {99, RT_PROCESS_EXIT, 7, 1}});
    g_engine.processEvents.push_back({{11, RT_PROCESS_EXIT, 4242, 6000000000ULL}});
    g_engine.maxPolls = 2;
    run();

    ASSERT_EQ(g_engine.opens, 1);
    EXPECT_EQ(g_engine.openedTypes, RT_PROCESS_BIT);
    EXPECT_EQ(processCalls, (std::vector<ProcessCall> {{"a", RT_PROCESS_EXEC, 4242, 50000000ULL, "nginx"},
        {"a", RT_PROCESS_EXIT, 4242, 6000000000ULL, "nginx"}
    })) << "cgroup 99 resolved to no container";
    EXPECT_TRUE(processChanges.empty());
    EXPECT_TRUE(changed.empty());
}

TEST_F(ContainerFreshnessPollerTest, LostProcessEventsAskOnlyForAProcessesRefresh)
{
    lists.push_back(FullList({Container("a", 11), Container("b", 21)}));
    listenerEventsOn = true;
    processEventsOn = true;
    g_engine.processDrops.push_back({{11, 40}});
    g_engine.maxPolls = 3;
    run();
    EXPECT_EQ(processChanges, (std::vector<std::string> {"a"}));
    EXPECT_TRUE(listenerChanges.empty());
    EXPECT_TRUE(changed.empty()) << "the process handle carries no other table's events";

    g_engine = {};
    processChanges.clear();
    lists.push_back(FullList({Container("a", 11), Container("b", 21)}));
    fileEventsOn = false;
    listenerEventsOn = false;
    g_engine.dropsUnavailable = true;
    g_engine.processEvents.push_back({});
    g_engine.processEvents.push_back({{11, RT_PROCESS_FORK, 50, 0, RT_F_DROPS_BEFORE}});
    g_engine.maxPolls = 2;
    run();
    EXPECT_EQ(std::set<std::string>(processChanges.begin(), processChanges.end()), (std::set<std::string> {"a", "b"}))
            << "loss no cgroup can be charged with could have been any container's processes";
    EXPECT_TRUE(changed.empty());
}

TEST_F(ContainerFreshnessPollerTest, AFullAllowlistClosesTheProcessHandle)
{
    lists.push_back(FullList({Container("a", 11)}));
    processEventsOn = true;
    g_engine.allowFails = true;
    g_engine.events.push_back({});
    g_engine.events.push_back({{11, "/var/lib/dpkg/lock", 0}});
    g_engine.maxPolls = 2;
    run();

    EXPECT_EQ(g_engine.closedHandles, (std::vector<std::uintptr_t> {2, 1})) << "closed at once, not at the end";
    EXPECT_EQ(g_engine.modes, (std::vector<int> {RT_CGROUP_MODE_ALL})) << "the file handle goes unfiltered";
    EXPECT_EQ(fileEvents, (std::vector<std::pair<std::string, std::string>> {{"a", "/var/lib/dpkg/lock"}}));

    // Alone, the process handle closing ends the poller.
    g_engine = {};
    lists.push_back(FullList({Container("a", 11)}));
    fileEventsOn = false;
    g_engine.allowFails = true;
    g_engine.maxPolls = 5;
    run();

    EXPECT_EQ(g_engine.closedHandles, (std::vector<std::uintptr_t> {1}));
    EXPECT_TRUE(g_engine.modes.empty());
    EXPECT_LT(g_engine.polls, 5);
}

#endif // __linux__
