/*
 * Wazuh Syscheckd — unit tests for D15, the delete-inference ban
 * (#37396).
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * NoPathBatchMayEverAuthoriseDeletion is the reason this file exists. The rest
 * pin the mapping; that one pins the rule, across every shape of path batch
 * rather than a chosen example.
 */

#include "container_reconcile_plan.hpp"
#include "container_identity_set.hpp"

#include <gtest/gtest.h>

#include <string>
#include <vector>

using namespace fim_container_events;

namespace
{

    Batch PathBatch(const std::string& container_id, const std::vector<std::string>& paths)
    {
        Batch batch;
        batch.container_id = container_id;
        batch.paths = paths;
        batch.suspect = false;
        return batch;
    }

    Batch SuspectBatch(const std::string& container_id)
    {
        Batch batch;
        batch.container_id = container_id;
        batch.suspect = true;
        return batch;
    }

    Batch GoneBatch(const std::string& container_id)
    {
        Batch batch;
        batch.container_id = container_id;
        batch.lifecycle = Batch::Lifecycle::containerGone;
        return batch;
    }

    Batch SweepBatch()
    {
        Batch batch;
        batch.lifecycle = Batch::Lifecycle::sweepAbsent;
        return batch;
    }

    Batch RenameBatch(const std::string& container_id, const std::vector<std::string>& renamed)
    {
        Batch batch;
        batch.container_id = container_id;
        batch.verify = renamed;
        batch.suspect = false;
        return batch;
    }

} // namespace

TEST(ContainerReconcilePlanTest, APathBatchBecomesARereadOfExactlyThosePaths)
{
    const auto request = PlanFor(PathBatch("container-a", {"/etc/passwd", "/etc/hosts"}));

    EXPECT_EQ(ReconcileMode::rereadPaths, request.mode);
    EXPECT_EQ("container-a", request.container_id);
    ASSERT_EQ(2u, request.paths.size());
    EXPECT_EQ("/etc/passwd", request.paths[0]);
    EXPECT_EQ("/etc/hosts", request.paths[1]);
    EXPECT_FALSE(request.empty());
}

TEST(ContainerReconcilePlanTest, ASuspectContainerBecomesAWalkOfThatContainer)
{
    const auto request = PlanFor(SuspectBatch("container-a"));

    EXPECT_EQ(ReconcileMode::rewalkContainer, request.mode);
    EXPECT_EQ("container-a", request.container_id);
    EXPECT_TRUE(request.paths.empty());
}

TEST(ContainerReconcilePlanTest, AContainerlessSuspectBecomesAWholeNodeReBaseline)
{
    const auto request = PlanFor(SuspectBatch(""));

    EXPECT_EQ(ReconcileMode::rebaselineAll, request.mode);
    EXPECT_TRUE(request.container_id.empty());
}

TEST(ContainerReconcilePlanTest, OnlyAWalkMayAuthoriseDeletion)
{
    // A walk sees whole directories, so it can tell a deleted file from an
    // unreadable one. Nothing else can.
    EXPECT_TRUE(PlanFor(SuspectBatch("container-a")).may_detect_deletions);
    EXPECT_TRUE(PlanFor(SuspectBatch("")).may_detect_deletions);
    EXPECT_FALSE(PlanFor(PathBatch("container-a", {"/etc/passwd"})).may_detect_deletions);

    // The lifecycle modes delete too, but what they delete is STATED by the
    // connector rather than derived from a read, so they must not carry the
    // flag that lets a walk treat absent rows as deletions.
    EXPECT_FALSE(PlanFor(GoneBatch("container-a")).may_detect_deletions);
    EXPECT_FALSE(PlanFor(SweepBatch()).may_detect_deletions);
}

TEST(ContainerReconcilePlanTest, NoPathBatchMayEverAuthoriseDeletion)
{
    // D15, pinned across shapes rather than one example: a staged path that
    // resolves to nothing may mean the file was deleted, or that it was a C22
    // host-form artifact, or that the container just restarted. Two of the
    // three make a DELETE a false positive, and nothing at the point of the
    // read can tell them apart.
    const std::vector<std::vector<std::string>> shapes =
    {
        {},
        {"/etc/passwd"},
        {"/a", "/b", "/c"},
        {"/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/117/fs/tmp/x"},
        {"/proc/1/task/1/attr/apparmor/exec"},
        {""},
    };

    for (const auto& container_id :
            {
                std::string("container-a"), std::string("")
            })
    {
        for (const auto& paths : shapes)
        {
            const auto request = PlanFor(PathBatch(container_id, paths));

            EXPECT_FALSE(request.may_detect_deletions)
                    << "container='" << container_id << "' with " << paths.size() << " path(s)";
            EXPECT_EQ(ReconcileMode::rereadPaths, request.mode);
        }
    }
}

TEST(ContainerReconcilePlanTest, AnEmptyPathBatchIsANoOpAndNotPromotedToAWalk)
{
    const auto request = PlanFor(PathBatch("container-a", {}));

    // Promoting "nothing to reconcile" into a walk would quietly turn it into
    // "delete whatever I cannot find" — the inference D15 forbids, arriving
    // through a convenience.
    EXPECT_TRUE(request.empty());
    EXPECT_FALSE(request.may_detect_deletions);
    EXPECT_EQ(ReconcileMode::rereadPaths, request.mode);
}

TEST(ContainerReconcilePlanTest, AWalkIsNeverEmptyEvenWithNoPaths)
{
    // A Suspect batch carries no paths by construction; that must not read as
    // "nothing to do", or a container needing a re-walk would silently be
    // skipped.
    EXPECT_FALSE(PlanFor(SuspectBatch("container-a")).empty());
    EXPECT_FALSE(PlanFor(SuspectBatch("")).empty());
}

TEST(ContainerReconcilePlanTest, AGoneContainerBecomesASweepOfThatContainer)
{
    const auto request = PlanFor(GoneBatch("container-a"));

    EXPECT_EQ(ReconcileMode::containerGone, request.mode);
    EXPECT_EQ("container-a", request.container_id);
    EXPECT_TRUE(request.paths.empty());
    EXPECT_FALSE(request.empty()) << "a removal must not be mistaken for a no-op batch";
}

TEST(ContainerReconcilePlanTest, ASweepBatchCarriesNoContainerAndIsNotEmpty)
{
    const auto request = PlanFor(SweepBatch());

    EXPECT_EQ(ReconcileMode::sweepAbsent, request.mode);
    EXPECT_TRUE(request.container_id.empty()) << "the floor reconciles the node, not one container";
    EXPECT_TRUE(request.paths.empty());

    // empty() exists so a path batch that resolved to nothing is dropped rather
    // than performed. The floor legitimately carries no paths, so it must not
    // be swallowed by that rule.
    EXPECT_FALSE(request.empty());
}

TEST(ContainerIdentitySetTest, DetectsAnIdentityReplacementWithTheSameCardinality)
{
    const ContainerIdentitySet previous {"stopped-a", "running-b"};
    const ContainerIdentitySet current {"stopped-a", "running-c"};

    EXPECT_EQ(previous.size(), current.size());
    EXPECT_TRUE(ContainerIdentitySetChanged(previous, current));
    EXPECT_FALSE(ContainerIdentitySetChanged(current, current));
}

TEST(ContainerReconcilePlanTest, ARemovalIsNeverPromotedToAWalk)
{
    // Walking a container the connector no longer lists returns 0 and achieves
    // nothing. More importantly a walk may authorise deletion by absence, and
    // the removal path must delete only what it was told about.
    for (const auto& id :
            {
                std::string("container-a"), std::string("")
            })
    {
        const auto request = PlanFor(GoneBatch(id));
        EXPECT_NE(ReconcileMode::rewalkContainer, request.mode);
        EXPECT_NE(ReconcileMode::rebaselineAll, request.mode);
        EXPECT_FALSE(request.may_detect_deletions);
    }
}

TEST(ContainerReconcilePlanTest, ARenameBatchBecomesARereadCarryingTheVerifyPaths)
{
    const auto request = PlanFor(RenameBatch("container-a", {"/etc/passwd", "/etc/passwd.bak"}));

    // Same mode as any other path reconcile: the paths are re-read, and only the
    // ones listed here may additionally have their row removed once that re-read
    // proves them gone.
    EXPECT_EQ(ReconcileMode::rereadPaths, request.mode);
    EXPECT_EQ("container-a", request.container_id);
    EXPECT_TRUE(request.paths.empty());
    ASSERT_EQ(2u, request.verify_paths.size());
    EXPECT_EQ("/etc/passwd", request.verify_paths[0]);
    EXPECT_EQ("/etc/passwd.bak", request.verify_paths[1]);

    // may_detect_deletions governs whether a WALK may derive deletions from rows
    // it did not refresh. This is not a walk, and the rows it removes are named.
    EXPECT_FALSE(request.may_detect_deletions);
}

TEST(ContainerReconcilePlanTest, ARenameOnlyBatchIsNotEmpty)
{
    // empty() drops a path batch that resolved to nothing. A batch carrying only
    // renamed paths has real work -- including, possibly, a row to remove -- so
    // being swallowed by that rule would lose the deletion entirely.
    EXPECT_FALSE(PlanFor(RenameBatch("container-a", {"/etc/passwd"})).empty());

    Batch nothing;
    nothing.container_id = "container-a";
    EXPECT_TRUE(PlanFor(nothing).empty());
}

TEST(ContainerReconcilePlanTest, OrdinaryAndRenamedPathsTravelInOneRequest)
{
    Batch batch;
    batch.container_id = "container-a";
    batch.paths = {"/etc/hosts"};
    batch.verify = {"/etc/passwd"};

    const auto request = PlanFor(batch);

    // One request means one connector call. Splitting them would double the
    // round trips whenever a write settles alongside a rename.
    EXPECT_EQ(ReconcileMode::rereadPaths, request.mode);
    EXPECT_EQ((std::vector<std::string>{"/etc/hosts"}), request.paths);
    EXPECT_EQ((std::vector<std::string>{"/etc/passwd"}), request.verify_paths);
}

TEST(ContainerReconcilePlanTest, AnUnlinkBatchStillWinsOverEverythingElse)
{
    // The kernel STATED the removal, so it supersedes any re-read. Pinned here
    // because verify_paths must not be able to smuggle paths past that branch.
    Batch batch;
    batch.container_id = "container-a";
    batch.unlinked = {"/etc/gone"};
    batch.paths = {"/etc/hosts"};
    batch.verify = {"/etc/passwd"};

    const auto request = PlanFor(batch);

    EXPECT_EQ(ReconcileMode::deletePaths, request.mode);
    EXPECT_EQ((std::vector<std::string>{"/etc/gone"}), request.paths);
    EXPECT_TRUE(request.verify_paths.empty());
    EXPECT_FALSE(request.may_detect_deletions);
}

TEST(ContainerReconcilePlanTest, ASuspectBatchStillWinsOverRenamedPaths)
{
    Batch batch;
    batch.container_id = "container-a";
    batch.suspect = true;
    batch.verify = {"/etc/passwd"};

    const auto request = PlanFor(batch);

    EXPECT_EQ(ReconcileMode::rewalkContainer, request.mode);
    EXPECT_TRUE(request.verify_paths.empty());
}
