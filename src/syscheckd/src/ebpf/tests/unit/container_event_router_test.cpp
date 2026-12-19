/*
 * Wazuh Syscheckd — unit tests for the eBPF drain's routing policy
 * (#37396).
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * The load-bearing test in here is HostCgroupDropStormNeverEscalatesGlobally.
 * Every other property is a straightforward mapping; that one encodes the
 * failure mode that would make the whole consumer unusable in production, and
 * it is not visible from any single-event test.
 */

#include "container_event_router.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <string>
#include <vector>

using namespace fim_container_events;

namespace
{

    constexpr std::size_t kMaxPaths = 64;
    constexpr std::size_t kMaxContainers = 32;

    /* Everything the consumer would see, in the order it would see it. */
    std::vector<Batch> DrainBatches(ContainerEventStaging& staging)
    {
        std::vector<Batch> out;
        Batch batch;

        while (staging.nextBatch(batch, 0))
        {
            out.push_back(batch);
        }

        return out;
    }

    const Batch* FindBatch(const std::vector<Batch>& batches, const std::string& container_id)
    {
        const auto it = std::find_if(batches.begin(),
                                     batches.end(),
                                     [&container_id](const Batch & b)
        {
            return b.container_id == container_id;
        });
        return it == batches.end() ? nullptr : &*it;
    }

    struct Fixture
    {
        CgroupContainerMap map;
        ContainerEventStaging staging{kMaxPaths, kMaxContainers};
        ContainerEventRouter router{map, staging};
    };

} // namespace

TEST(ContainerEventRouterTest, AKnownContainersEventIsStagedForReconcile)
{
    Fixture f;
    f.router.applyContainerList({{10, "container-a"}});

    EXPECT_TRUE(f.router.onEvent(10, "/etc/passwd"));

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-a", batches[0].container_id);
    EXPECT_FALSE(batches[0].suspect);
    ASSERT_EQ(1u, batches[0].paths.size());
    EXPECT_EQ("/etc/passwd", batches[0].paths[0]);
    EXPECT_EQ(1u, f.router.stats().routed);
}

TEST(ContainerEventRouterTest, AHostCgroupsEventIsDiscarded)
{
    Fixture f;
    f.router.applyNotContainer(20);

    EXPECT_FALSE(f.router.onEvent(20, "/var/log/syslog"));

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(1u, f.router.stats().host_events);
}

TEST(ContainerEventRouterTest, AnUnidentifiedCgroupsEventQueuesTheCgroupAndStagesNothing)
{
    Fixture f;

    EXPECT_FALSE(f.router.onEvent(30, "/opt/app/config"));

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(1u, f.router.stats().unattributed);
    EXPECT_EQ(1u, f.map.unresolvedCount());
}

TEST(ContainerEventRouterTest, ACgroupIdentifiedAfterItsEventsIsReWalkedNotReconciled)
{
    Fixture f;

    f.router.onEvent(40, "/etc/shadow");
    f.router.onEvent(40, "/etc/hosts");

    // Those two paths were discarded unattributed and cannot be replayed, so the
    // container is escalated rather than handed an incomplete path set.
    f.router.applyContainerResolution(40, "container-late");

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-late", batches[0].container_id);
    EXPECT_TRUE(batches[0].suspect);
    EXPECT_TRUE(batches[0].paths.empty());
    EXPECT_EQ(1u, f.router.stats().late_escalations);
}

TEST(ContainerEventRouterTest, AContainerFirstSeenInAListRefreshIsAlsoEscalated)
{
    Fixture f;

    f.router.onEvent(50, "/srv/data");
    f.router.applyContainerList({{50, "container-listed-late"}, {51, "container-quiet"}});

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-listed-late", batches[0].container_id);
    EXPECT_TRUE(batches[0].suspect);
}

TEST(ContainerEventRouterTest, AKnownContainersDropsEscalateThatContainerOnly)
{
    Fixture f;
    f.router.applyContainerList({{60, "container-lossy"}, {61, "container-fine"}});

    f.router.onEvent(61, "/a/path");
    f.router.onDrops(60, 17);

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(2u, batches.size());

    const auto* lossy = FindBatch(batches, "container-lossy");
    ASSERT_NE(nullptr, lossy);
    EXPECT_TRUE(lossy->suspect);

    const auto* fine = FindBatch(batches, "container-fine");
    ASSERT_NE(nullptr, fine);
    EXPECT_FALSE(fine->suspect);
    EXPECT_EQ(1u, fine->paths.size());

    EXPECT_EQ(1u, f.router.stats().drops_routed);
    EXPECT_EQ(0u, f.router.stats().global_escalations);
}

TEST(ContainerEventRouterTest, AZeroDropCountIsNotLoss)
{
    Fixture f;
    f.router.applyContainerList({{70, "container-a"}});

    f.router.onDrops(70, 0);

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(0u, f.router.stats().drops_routed);
}

TEST(ContainerEventRouterTest, AHostCgroupsDropsAreDiscarded)
{
    Fixture f;
    f.router.applyNotContainer(80);

    f.router.onDrops(80, 900);

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(1u, f.router.stats().drops_host);
    EXPECT_EQ(0u, f.router.stats().global_escalations);
}

TEST(ContainerEventRouterTest, HostCgroupDropStormNeverEscalatesGlobally)
{
    Fixture f;
    f.router.applyContainerList({{100, "container-a"}});

    // A busy node in RT_CGROUP_MODE_ALL: the ring carries the whole host, so
    // nearly all loss belongs to host cgroups the resolver has not yet ruled on.
    // Treating "an unknown cgroup dropped something" as "re-baseline the node"
    // would re-walk every container over and over for traffic that is not even
    // in scope.
    for (std::uint64_t cgroup = 1000; cgroup < 6000; ++cgroup)
    {
        f.router.onDrops(cgroup, 42);
    }

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    EXPECT_TRUE(batches.empty());
    EXPECT_EQ(0u, f.router.stats().global_escalations);
    EXPECT_EQ(5000u, f.router.stats().drops_deferred);
}

TEST(ContainerEventRouterTest, DeferredDropsStillEscalateOnceTheCgroupTurnsOutToBeAContainer)
{
    Fixture f;

    // The loss is recorded against a cgroup nobody has identified yet...
    f.router.onDrops(110, 5);
    ASSERT_EQ(0u, f.router.stats().global_escalations);

    // ...and the moment it resolves to a container, that container is re-walked.
    // This is what makes deferring safe rather than merely quiet.
    f.router.applyContainerResolution(110, "container-was-unknown");

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-was-unknown", batches[0].container_id);
    EXPECT_TRUE(batches[0].suspect);
}

TEST(ContainerEventRouterTest, DeferredDropsFromAHostCgroupResolveToNothing)
{
    Fixture f;

    f.router.onDrops(120, 5);
    f.router.applyNotContainer(120);

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(0u, f.router.stats().global_escalations);
}

TEST(ContainerEventRouterTest, UnattributableLossEscalatesEverything)
{
    Fixture f;
    f.router.applyContainerList({{130, "container-a"}});
    f.router.onEvent(130, "/some/path");

    // The engine could not pin the loss to any cgroup at all, so nothing is
    // known about what changed.
    f.router.onUnattributedDrops();

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_FALSE(batches.empty());
    EXPECT_TRUE(batches[0].container_id.empty());
    EXPECT_TRUE(batches[0].suspect);
    EXPECT_EQ(1u, f.router.stats().global_escalations);
}

TEST(ContainerEventRouterTest, ACgroupThatCouldNotEvenBeQueuedEscalatesGloballyOnce)
{
    CgroupContainerMap map(2, 8192);
    ContainerEventStaging staging{kMaxPaths, kMaxContainers};
    ContainerEventRouter router{map, staging};

    router.onEvent(1, "/a");
    router.onEvent(2, "/b");

    // No room to file these, so nobody will ever resolve them and the per-cgroup
    // escalation path cannot fire. This is the one case that must go global.
    router.onEvent(3, "/c");
    router.onEvent(4, "/d");

    ASSERT_EQ(0u, router.stats().global_escalations);

    router.pumpUnknownOverflow();
    EXPECT_EQ(1u, router.stats().global_escalations);

    // Consume-once: a second cycle with no new overflow escalates nothing.
    router.pumpUnknownOverflow();
    EXPECT_EQ(1u, router.stats().global_escalations);
}

TEST(ContainerEventRouterTest, AQuietCycleEscalatesNothing)
{
    Fixture f;
    f.router.applyContainerList({{140, "container-a"}});
    f.router.onEvent(140, "/x");

    f.router.pumpUnknownOverflow();

    EXPECT_EQ(0u, f.router.stats().global_escalations);
}

TEST(ContainerEventRouterTest, BothHalvesOfARenameAreStagedForVerificationInsteadOfReWalking)
{
    Fixture f;
    f.router.applyContainerList({{160, "container-a"}});

    // The two events arrive in no order and neither says which side it is, so
    // both are staged the same way. The reconcile decides from the filesystem:
    // the half that is still there is upserted, the half that is not has its
    // row removed. Staging them as ordinary paths would be wrong -- the stored
    // row for /etc/passwd would be refreshed for a file that no longer exists.
    f.router.onRename(160, "/etc/passwd.bak");
    f.router.onRename(160, "/etc/passwd");

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-a", batches[0].container_id);
    EXPECT_FALSE(batches[0].suspect);
    EXPECT_TRUE(batches[0].paths.empty());
    EXPECT_EQ((std::vector<std::string>{"/etc/passwd", "/etc/passwd.bak"}), batches[0].verify);
    EXPECT_EQ(2u, f.router.stats().renames_routed);
}

TEST(ContainerEventRouterTest, ARenameWithNoUsableFilenameStillReWalksItsContainer)
{
    Fixture f;
    f.router.applyContainerList({{165, "container-a"}});

    // Nothing to verify, so the only honest action is the one every rename used
    // to take.
    f.router.onRename(165);

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_TRUE(batches[0].suspect);
    EXPECT_EQ(1u, f.router.stats().renames_routed);
}

TEST(ContainerEventRouterTest, ManyRenamesOfOnePathCoalesceIntoOneVerification)
{
    Fixture f;
    f.router.applyContainerList({{170, "container-busy"}});

    // A rotation renaming the same path a thousand times must not cost a
    // thousand reconciles; the staging map is keyed by path.
    for (int i = 0; i < 1000; ++i)
    {
        f.router.onRename(170, "/var/log/app.log");
    }

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ(1u, batches[0].verify.size());
    EXPECT_EQ(1000u, f.router.stats().renames_routed);
}

TEST(ContainerEventRouterTest, ARenameDoesNotDiscardPathsAlreadyStagedForThatContainer)
{
    Fixture f;
    f.router.applyContainerList({{180, "container-a"}});

    f.router.onEvent(180, "/etc/hosts");
    f.router.onRename(180, "/etc/passwd");

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    // One batch, so one connector call: an ordinary write settling alongside a
    // rename must not cost a second round trip.
    ASSERT_EQ(1u, batches.size());
    EXPECT_FALSE(batches[0].suspect);
    EXPECT_EQ((std::vector<std::string>{"/etc/hosts"}), batches[0].paths);
    EXPECT_EQ((std::vector<std::string>{"/etc/passwd"}), batches[0].verify);
}

TEST(ContainerEventRouterTest, AnOrdinaryEventDoesNotDowngradeAnAlreadyStagedRename)
{
    Fixture f;
    f.router.applyContainerList({{185, "container-a"}});

    // Downgrading would leave the stale row behind with nothing to correct it:
    // the rename still has to be settled, write or no write.
    f.router.onRename(185, "/etc/passwd");
    f.router.onEvent(185, "/etc/passwd");

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_TRUE(batches[0].paths.empty());
    EXPECT_EQ((std::vector<std::string>{"/etc/passwd"}), batches[0].verify);
}

TEST(ContainerEventRouterTest, AHostCgroupsRenameIsDiscarded)
{
    Fixture f;
    f.router.applyNotContainer(190);

    f.router.onRename(190, "/etc/passwd");

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(0u, f.router.stats().renames_routed);
    EXPECT_EQ(0u, f.router.stats().global_escalations);
}

TEST(ContainerEventRouterTest, AnUnknownCgroupsRenameIsFiledRatherThanStaged)
{
    Fixture f;

    f.router.onRename(195, "/etc/passwd");

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(0u, f.router.stats().renames_routed);
    EXPECT_EQ(1u, f.router.stats().unattributed);

    // Filed, so identifying the cgroup later escalates it and the re-walk finds
    // both sides of the rename.
    f.router.applyContainerList({{195, "container-late"}});
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_TRUE(batches[0].suspect);
}

/* --- kernel-side filtering --------------------------------------------------
 *
 * When the owner discards events in the kernel for any cgroup not on an
 * allowlist, the connector's list stops being a convenience and becomes the
 * only way a container is ever discovered. These cover the three ways that goes
 * wrong: not walking a container that was never delivered, walking every
 * container repeatedly, and walking the whole node at startup.
 */

TEST(ContainerEventRouterTest, UnfilteredANewlyListedContainerThatWasQuietIsNotWalked)
{
    Fixture f;

    // The default. Its events have been arriving all along and were either
    // attributed or filed as unknown, so "new to the list" implies nothing was
    // missed and a walk would be pure cost.
    f.router.applyContainerList({{200, "container-quiet"}});

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(0u, f.router.stats().discovery_escalations);
}

TEST(ContainerEventRouterTest, FilteredANewlyListedContainerIsWalkedWithoutAnyEvent)
{
    Fixture f;
    f.router.setFiltering(true);

    // The same list, and now it is the only evidence this container exists:
    // everything it did before this moment was discarded in the kernel. Not
    // walking it would leave it baselined-and-never-updated, silently.
    f.router.applyContainerList({{210, "container-new"}});

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-new", batches[0].container_id);
    EXPECT_TRUE(batches[0].suspect);
    EXPECT_TRUE(batches[0].paths.empty());
    EXPECT_EQ(1u, f.router.stats().discovery_escalations);
}

TEST(ContainerEventRouterTest, FilteredASteadyListDoesNotKeepWalkingTheSameContainers)
{
    Fixture f;
    f.router.setFiltering(true);

    f.router.applyContainerList({{220, "container-a"}, {221, "container-b"}});

    f.staging.release();
    ASSERT_EQ(2u, DrainBatches(f.staging).size());

    // The resolver re-applies the list every few seconds for the life of the
    // agent. If an unchanged list escalated, every container on the node would
    // be re-walked on every refresh — a far worse regression than the host
    // traffic the filter was added to avoid.
    f.router.applyContainerList({{220, "container-a"}, {221, "container-b"}});

    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(2u, f.router.stats().discovery_escalations);
}

TEST(ContainerEventRouterTest, FilteredTheSeedingListIsAppliedBeforeFilteringIsAnnounced)
{
    Fixture f;

    // How the drain starts: seed the map (and the kernel allowlist) with what
    // already exists, THEN turn filtering on. The other order would escalate
    // every pre-existing container at once, immediately after the baseline walk
    // that has just read all of them.
    f.router.applyContainerList({{230, "container-a"}, {231, "container-b"}});
    f.router.setFiltering(true);

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());

    // A container that appears after that point is still walked.
    f.router.applyContainerList({{230, "container-a"}, {231, "container-b"}, {232, "container-later"}});

    const auto batches = DrainBatches(f.staging);
    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-later", batches[0].container_id);
    EXPECT_TRUE(batches[0].suspect);
}

TEST(ContainerEventRouterTest, AnEventForACgroupWhoseContainerDiedIsNoLongerAttributed)
{
    Fixture f;
    f.router.applyContainerList({{150, "container-gone"}});
    ASSERT_TRUE(f.router.onEvent(150, "/before"));

    // The container is gone; its cgroup inode may already belong to something
    // else. Attributing to it would file a stranger's events under a dead id.
    f.router.applyContainerList({});

    EXPECT_FALSE(f.router.onEvent(150, "/after"));

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    ASSERT_EQ(1u, batches[0].paths.size());
    EXPECT_EQ("/before", batches[0].paths[0]);
}

/* --- delta-driven updates --------------------------------------------------
 *
 * The router applies the same escalation rule whichever way the list arrived.
 * These exist because the two paths could drift apart silently: a container
 * walked by one and not the other shows up as missing file events, not as a
 * failure.
 */

TEST(ContainerEventRouterTest, FilteredADeltaAddedContainerIsWalkedLikeAListedOne)
{
    Fixture f;
    f.router.setFiltering(true);

    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::added, 300, "container-new"}});

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-new", batches[0].container_id);
    EXPECT_TRUE(batches[0].suspect);
}

TEST(ContainerEventRouterTest, StoppedContainerDeniesCgroupWithoutEscalating)
{
    // The whole point of telling a stop from a deletion. Its cgroup must stop
    // being admitted — there is no process behind it — but it must not be
    // re-walked: nothing in it changed, and its rows stay.
    Fixture f;
    f.router.setFiltering(true);

    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::added, 310, "container-a"}});
    f.staging.release();
    ASSERT_EQ(1u, DrainBatches(f.staging).size()); // the add

    const auto delta =
        f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::changed, 0, "container-a"}});

    ASSERT_EQ(1u, delta.removed.size());
    EXPECT_EQ(310u, delta.removed.front()) << "the kernel must stop admitting a cgroup with nothing behind it";
    EXPECT_TRUE(DrainBatches(f.staging).empty()) << "a stop is not a reason to re-walk";
}

TEST(ContainerEventRouterTest, ADeltaForAContainerWhoseEventsArrivedFirstStillEscalates)
{
    Fixture f;

    f.router.onEvent(320, "/some/path"); // arrives before anyone knows whose it is
    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::added, 320, "container-late"}});

    f.staging.release();
    const auto batches = DrainBatches(f.staging);

    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-late", batches[0].container_id);
    EXPECT_TRUE(batches[0].suspect) << "its early paths were discarded, so only a walk can account for them";
}

TEST(ContainerEventRouterTest, UnfilteredADeltaAddedContainerIsNotWalked)
{
    // Same asymmetry as the whole-list path: without the kernel filter its
    // events were arriving all along, so there is nothing to make up for.
    Fixture f;

    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::added, 330, "container-quiet"}});

    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty());
    EXPECT_EQ(0u, f.router.stats().discovery_escalations);
}

/* ---------------------------------------------------------------------------
 * An init-system container occupies several cgroups: PID 1 in `init.scope` and
 * one per unit. It is FILED under a single key, chosen deterministically, so its
 * identity cannot flap -- but the kernel filter matches an event's cgroup id by
 * equality, so the others have to be admitted too or everything the container's
 * units do is discarded before any of this code sees it.
 * ------------------------------------------------------------------------- */

TEST(ContainerEventRouterTest, FilteredAnEventFromANonCanonicalCgroupIsAttributed)
{
    Fixture f;
    f.router.setFiltering(true);

    // init.scope is the canonical key; the two unit cgroups travel beside it.
    const auto delta = f.router.applyContainerList({{11, "container-init"}, {12, "container-init"},
        {13, "container-init"}});

    // All three have to reach the kernel allowlist. Checking the delta the
    // drain feeds to rt_allow_cgroup, which is the thing that decides whether
    // an event is ever delivered -- not the store's liveness set.
    std::vector<std::uint64_t> allowed;

    for (const auto& entry : delta.added)
    {
        allowed.push_back(entry.first);
    }

    std::sort(allowed.begin(), allowed.end());
    EXPECT_EQ((std::vector<std::uint64_t> {11, 12, 13}), allowed);

    // One walk for the container, not one per cgroup it occupies: a discovery
    // escalation re-walks the whole container, so three of them would be two
    // walks of the same tree and a count that no longer matches the number of
    // containers discovered.
    EXPECT_EQ(1u, f.router.stats().discovery_escalations);

    f.staging.release();
    const auto discovery = DrainBatches(f.staging);
    EXPECT_EQ(1u, discovery.size()) << "one batch for the container, not one per cgroup";

    // The event a service inside the container produces: a cgroup that is NOT
    // the one the container is filed under.
    EXPECT_TRUE(f.router.onEvent(12, "/etc/shadow"));

    f.staging.release();
    const auto batches = DrainBatches(f.staging);
    const auto* batch = FindBatch(batches, "container-init");
    ASSERT_NE(nullptr, batch) << "a unit's event must reach the consumer, attributed to its container";
    EXPECT_NE(batch->paths.end(), std::find(batch->paths.begin(), batch->paths.end(), std::string {"/etc/shadow"}));
    EXPECT_EQ(0u, f.router.stats().unattributed);
}

TEST(ContainerEventRouterTest, AllOfAContainersCgroupsAreWithdrawnWhenItGoes)
{
    Fixture f;
    f.router.setFiltering(true);
    f.router.applyContainerList({{11, "container-init"}, {12, "container-init"}, {13, "container-init"}});

    // Gone from the list entirely. Every one of its inodes has to be denied in
    // the kernel: they are reused, and one left behind would admit whatever
    // inherits it while the map no longer has an entry to attribute it to.
    const auto delta = f.router.applyContainerList({});

    std::vector<std::uint64_t> removed {delta.removed.begin(), delta.removed.end()};
    std::sort(removed.begin(), removed.end());
    EXPECT_EQ((std::vector<std::uint64_t> {11, 12, 13}), removed);

    EXPECT_FALSE(f.router.onEvent(12, "/etc/shadow")) << "a withdrawn cgroup is no longer attributed";
}

TEST(ContainerEventRouterTest, ADeltaRemovalWithdrawsEveryCgroupTheContainerHeld)
{
    Fixture f;
    f.router.setFiltering(true);

    CgroupDeltaEvent added;
    added.kind = CgroupDeltaEvent::Kind::added;
    added.container_id = "container-init";
    added.cgroup_id = 11;
    added.extra_cgroup_ids = {12, 13};
    f.router.applyContainerDelta({added});

    CgroupDeltaEvent removed;
    removed.kind = CgroupDeltaEvent::Kind::removed;
    removed.container_id = "container-init";
    removed.cgroup_id = 11;

    // The removal names one key. Before eraseByContainerIdLocked returned all
    // of them, the other two stayed in the map pointing at a container that had
    // gone, and stayed admitted in the kernel.
    const auto delta = f.router.applyContainerDelta({removed});

    std::vector<std::uint64_t> withdrawn {delta.removed.begin(), delta.removed.end()};
    std::sort(withdrawn.begin(), withdrawn.end());
    EXPECT_EQ((std::vector<std::uint64_t> {11, 12, 13}), withdrawn);
}

TEST(ContainerEventRouterTest, ADeltaDropsOnlyTheUnitCgroupsThatWentAway)
{
    Fixture f;
    f.router.setFiltering(true);

    CgroupDeltaEvent added;
    added.kind = CgroupDeltaEvent::Kind::added;
    added.container_id = "container-init";
    added.cgroup_id = 11;
    added.extra_cgroup_ids = {12, 13};
    f.router.applyContainerDelta({added});

    // A unit exited and another started: 13 is gone, 14 is new, and the
    // container itself has not moved.
    CgroupDeltaEvent changed;
    changed.kind = CgroupDeltaEvent::Kind::changed;
    changed.container_id = "container-init";
    changed.cgroup_id = 11;
    changed.extra_cgroup_ids = {12, 14};
    const auto delta = f.router.applyContainerDelta({changed});

    EXPECT_EQ((std::vector<std::uint64_t> {13}), std::vector<std::uint64_t>(delta.removed.begin(),
                                                                            delta.removed.end()));
    ASSERT_EQ(1u, delta.added.size());
    EXPECT_EQ(14u, delta.added[0].first);

    // Still attributed through the keys it kept.
    EXPECT_TRUE(f.router.onEvent(11, "/a"));
    EXPECT_TRUE(f.router.onEvent(12, "/b"));
    EXPECT_TRUE(f.router.onEvent(14, "/c"));
    EXPECT_FALSE(f.router.onEvent(13, "/d"));
}

/* --- removals --------------------------------------------------------------
 *
 * The mirror image of discovery. An addition becomes a walk; a removal becomes
 * a cleanup. The two are NOT gated the same way, and that is the point of the
 * pair of tests below.
 */

TEST(ContainerEventRouterTest, ARemovedContainerIsStagedForCleanupNotAWalk)
{
    Fixture f;
    f.router.setFiltering(true);

    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::added, 320, "container-a"}});
    f.staging.release();
    ASSERT_EQ(1u, DrainBatches(f.staging).size()); // the add

    const auto delta =
        f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::removed, 320, "container-a"}});

    EXPECT_EQ(1u, delta.removed.size()) << "the kernel must stop admitting the cgroup";

    const auto batches = DrainBatches(f.staging);
    ASSERT_EQ(1u, batches.size());
    EXPECT_EQ("container-a", batches[0].container_id);
    EXPECT_EQ(Batch::Lifecycle::containerGone, batches[0].lifecycle);
    EXPECT_FALSE(batches[0].suspect)
            << "a removal became a walk; a walk may infer deletions from absence and would return 0 anyway";

    EXPECT_EQ(1ull, f.router.stats().removals);
}

TEST(ContainerEventRouterTest, ARemovalIsStagedEvenWithoutKernelFiltering)
{
    // Filtering is turned off when a cgroup does not fit the kernel allowlist,
    // which is logged and tolerated. Discovery survives that because events
    // from an unidentified cgroup still arrive and the resolver escalates them.
    //
    // A removal has no such second route: nothing else anywhere reports that a
    // container is gone. If this were gated on filtering the way additions are,
    // such a host would quietly stop cleaning up removed containers.
    Fixture f;
    f.router.setFiltering(false);

    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::added, 330, "container-a"}});
    f.staging.release();
    DrainBatches(f.staging); // whatever discovery did or did not stage

    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::removed, 330, "container-a"}});

    const auto batches = DrainBatches(f.staging);
    ASSERT_EQ(1u, batches.size()) << "a removal was dropped because kernel filtering was off";
    EXPECT_EQ("container-a", batches[0].container_id);
    EXPECT_EQ(Batch::Lifecycle::containerGone, batches[0].lifecycle);
}

TEST(ContainerEventRouterTest, AdditionsRemainGatedOnFilteringWhileRemovalsDoNot)
{
    // States the asymmetry as one assertion, so that "make them consistent"
    // cannot look like a tidy-up. Without filtering an addition is discovered
    // through the unidentified-cgroup path instead, so escalating here as well
    // would walk it twice.
    Fixture f;
    f.router.setFiltering(false);

    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::added, 340, "container-a"}});
    f.staging.release();
    EXPECT_TRUE(DrainBatches(f.staging).empty()) << "an addition escalated with filtering off";

    f.router.applyContainerDelta({CgroupDeltaEvent {CgroupDeltaEvent::Kind::removed, 340, "container-a"}});
    EXPECT_EQ(1u, DrainBatches(f.staging).size()) << "a removal did not";
}

TEST(ContainerEventRouterTest, ASnapshotRefreshNeverStagesACleanup)
{
    // install() replaces the map wholesale, so a container missing from the new
    // snapshot has dropped out of one listing — which is not a statement that
    // it was removed. Deleting rows off that is the whole-node sweep's job, and
    // only against a list it confirmed it could obtain.
    Fixture f;
    f.router.setFiltering(true);

    f.router.applyContainerList({{350, "container-a"}, {351, "container-b"}});
    f.staging.release();
    DrainBatches(f.staging); // the two adds

    f.router.applyContainerList({{350, "container-a"}});

    for (const auto& batch : DrainBatches(f.staging))
    {
        EXPECT_NE(Batch::Lifecycle::containerGone, batch.lifecycle)
                << "absence from a snapshot was treated as a removal";
    }

    EXPECT_EQ(0ull, f.router.stats().removals);
}
