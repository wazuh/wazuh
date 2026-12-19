/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * The rename half of the staging buffer and the reconcile plan (#42607).
 *
 * RT_EV_FILE_RENAME emits ONE record for the source and ONE for the
 * destination, in no order, with nothing in the record saying which half it
 * is. Both arrive here and the same rule settles both: re-read the path, upsert
 * it if it is there, and remove its row only where that one pass PROVES it
 * gone. That extra permission is what separates a renamed path from an
 * ordinary changed one, so it travels in its own list -- Batch::verify, and
 * ReconcileRequest::verify_paths -- rather than as a flag on every path.
 *
 * Eight properties, each of which a plausible refactor would break:
 *
 *   1. Both halves stage into `verify`, and the plan for them STILL refuses
 *      delete detection. A rename may remove one named row it has proved
 *      absent; it may never derive removals from rows a walk did not find.
 *   2. The verification flag is sticky. An ordinary write to an already-renamed
 *      path must not downgrade it, or the stale source row is left behind with
 *      nothing to correct it.
 *   3. A rename of an already-staged path upgrades it, and is counted. This is
 *      what an atomic-write editor does -- write a temporary file, rename it
 *      over the target -- so it is the commonest rename there is.
 *   4. Ordinary paths and renamed paths settle into ONE batch. Splitting them
 *      would double the connector round trips every time a write and a rename
 *      settle together.
 *   5. An unlink supersedes a pending rename of the same path. The file is
 *      gone, so verifying its absence is work whose answer is already known.
 *   6. A re-walk supersedes pending renames: a walk sees whole directories, so
 *      it settles both halves by itself.
 *   7. A batch carrying ONLY renamed paths is not empty. Reading emptiness from
 *      `paths` alone would silently discard every rename-only batch.
 *   8. Renames are settled like ordinary paths, not served at once like
 *      unlinks. The destination of a rename may still be being written.
 *
 * Standalone, like tests/txn/, tests/alert/, tests/settle/ and tests/unlink/:
 * `make check`. ContainerEventStaging and ContainerReconcilePlan are
 * header-only, so this needs nothing built, and pid liveness is injected, so it
 * spawns no processes.
 */

#include "container_reconcile_plan.hpp"

#include <chrono>
#include <cstdio>
#include <string>
#include <vector>

using fim_container_events::Batch;
using fim_container_events::ContainerEventStaging;
using fim_container_events::PlanFor;
using fim_container_events::ReconcileMode;
using Clock = std::chrono::steady_clock;

namespace
{

    int g_failures = 0;

    void Check(bool condition, const char* what)
    {
        std::printf("  %-70s %s\n", what, condition ? "OK" : "FAIL");

        if (!condition) ++g_failures;
    }

    /// Every pid is alive, so nothing here can be released by the settle's early
    /// path -- only by a deadline, or by not being subject to the settle at all.
    fim_container_events::PidAliveFn AlwaysAlive()
    {
        return [](unsigned int)
        {
            return true;
        };
    }

    bool Contains(const std::vector<std::string>& haystack, const char* needle)
    {
        for (const auto& item : haystack)
        {
            if (item == needle) return true;
        }

        return false;
    }

    // --------------------------------------------------------------------- cases --

    void CaseBothHalvesStageForVerification()
    {
        std::printf("case 1: both halves of a rename stage as paths to verify\n");

        ContainerEventStaging staging(1024, 128, 0, AlwaysAlive());
        staging.release();

        // `mv /etc/one /etc/two`, as the two unordered records the kernel emits.
        staging.onRename("c1", "/etc/one");
        staging.onRename("c1", "/etc/two");

        Batch batch;
        Check(staging.nextBatch(batch, 0), "served");
        Check(batch.verify.size() == 2, "both halves in one batch");
        Check(Contains(batch.verify, "/etc/one") && Contains(batch.verify, "/etc/two"), "both paths");
        Check(batch.paths.empty(), "and neither as an ordinary re-read");
        Check(batch.unlinked.empty(), "nor as a stated removal");
        Check(!batch.suspect, "nor as a re-walk");

        const auto plan = PlanFor(batch);
        Check(plan.mode == ReconcileMode::rereadPaths, "planned as a re-read");
        Check(plan.container_id == "c1", "for the right container");
        Check(plan.verify_paths.size() == 2, "carrying both paths to verify");
        Check(plan.paths.empty(), "with no ordinary paths");

        // The permission a rename gains is narrow: remove ONE named row that this
        // pass proved absent. Delete DETECTION -- deriving removals from whatever
        // a walk failed to find -- stays the exclusive right of a walk.
        Check(!plan.may_detect_deletions, "and still refusing delete DETECTION");
        Check(!plan.empty(), "and it is not a no-op");

        Check(staging.stats().renamed == 2, "counted as two renamed paths");
        Check(staging.stats().staged == 2, "staged once each");
    }

    void CaseAWriteDoesNotDowngradeARename()
    {
        std::printf("case 2: an ordinary write does not clear the verification flag\n");

        ContainerEventStaging staging(1024, 128, 0, AlwaysAlive());
        staging.release();

        staging.onRename("c1", "/etc/one");
        staging.onEvent("c1", "/etc/one", 7); // the path is written again before it settles

        Batch batch;
        Check(staging.nextBatch(batch, 0), "served");

        // Downgrading it here is how the source row survives the rename: the
        // re-read would find nothing and, correctly under D15, do nothing.
        Check(batch.verify.size() == 1 && batch.verify[0] == "/etc/one", "still a path to verify");
        Check(batch.paths.empty(), "and not demoted to an ordinary re-read");

        Check(staging.stats().renamed == 1, "counted once, not once per event");
        Check(staging.stats().deduplicated == 1, "the second event deduplicated");
    }

    void CaseARenameUpgradesAStagedPath()
    {
        std::printf("case 3: a rename upgrades a path already staged by a write\n");

        ContainerEventStaging staging(1024, 128, 0, AlwaysAlive());
        staging.release();

        // What an atomic-write editor does: write the file, then rename over it.
        staging.onEvent("c1", "/etc/one", 7);
        staging.onRename("c1", "/etc/one");

        Batch batch;
        Check(staging.nextBatch(batch, 0), "served");
        Check(batch.verify.size() == 1 && batch.verify[0] == "/etc/one", "promoted to a path to verify");
        Check(batch.paths.empty(), "and no longer an ordinary re-read");

        // Counting only on first staging made the commonest rename of all
        // invisible in the statistics, because it always takes this branch.
        Check(staging.stats().renamed == 1, "counted as a rename on the upgrade");
    }

    void CaseOrdinaryAndRenamedSettleTogether()
    {
        std::printf("case 4: ordinary and renamed paths settle into one batch\n");

        ContainerEventStaging staging(1024, 128, 0, AlwaysAlive());
        staging.release();

        staging.onEvent("c1", "/etc/plain", 7);
        staging.onRename("c1", "/etc/moved");

        Batch batch;
        Check(staging.nextBatch(batch, 0), "served");
        Check(batch.paths.size() == 1 && batch.paths[0] == "/etc/plain", "the ordinary path");
        Check(batch.verify.size() == 1 && batch.verify[0] == "/etc/moved", "the renamed path");

        // One batch is one scan. Two batches would be two connector round trips
        // for the same container, in the common case of a write and a rename.
        Check(!staging.nextBatch(batch, 0), "in a single batch, not two");

        const auto plan = PlanFor(batch);
        Check(plan.mode == ReconcileMode::rereadPaths, "planned as one re-read");
    }

    void CaseUnlinkSupersedesAPendingRename()
    {
        std::printf("case 5: an unlink supersedes a pending rename of the same path\n");

        ContainerEventStaging staging(1024, 128, 0, AlwaysAlive());
        staging.release();

        staging.onRename("c1", "/etc/one");
        staging.onUnlink("c1", "/etc/one");

        Batch batch;
        Check(staging.nextBatch(batch, 0), "served");
        Check(batch.unlinked.size() == 1 && batch.unlinked[0] == "/etc/one", "as a stated removal");
        Check(batch.verify.empty(), "with the pending verification dropped");

        // Verifying the absence of a file the kernel has just said it removed is
        // work whose answer is already known.
        Check(!staging.nextBatch(batch, 0), "and nothing is left to verify");
        Check(staging.pendingContainers() == 0, "no container left pending");

        const auto plan = PlanFor(batch);
        Check(plan.mode == ReconcileMode::deletePaths, "planned as a delete");
        Check(plan.verify_paths.empty(), "carrying no paths to verify");
    }

    void CaseReWalkSupersedesRenames()
    {
        std::printf("case 6: a re-walk supersedes pending renames\n");

        ContainerEventStaging staging(1024, 128, 0, AlwaysAlive());
        staging.release();

        staging.onRename("c1", "/etc/one");
        staging.onRename("c1", "/etc/two");
        staging.onDrops("c1"); // reported loss: the container must be re-walked

        Batch batch;
        Check(staging.nextBatch(batch, 0), "served");
        Check(batch.suspect, "as a re-walk");
        Check(batch.verify.empty(), "with the verification list dropped");
        Check(batch.paths.empty(), "and no ordinary paths either");
        Check(!staging.nextBatch(batch, 0), "and nothing left pending");

        // A walk reads whole directories, so it finds the source gone and the
        // destination present without being told which path to look at.
        const auto plan = PlanFor(batch);
        Check(plan.mode == ReconcileMode::rewalkContainer, "planned as a container re-walk");
        Check(plan.may_detect_deletions, "which is the only action allowed to detect deletions");
    }

    void CaseRenameOnlyBatchIsNotEmpty()
    {
        std::printf("case 7: a batch of only renamed paths is not a no-op\n");

        Batch batch;
        batch.container_id = "c1";
        batch.verify.push_back("/etc/one");

        // Reading emptiness from `paths` alone discards every rename-only batch,
        // silently: no error, no re-walk, just a stale row that never goes.
        const auto plan = PlanFor(batch);
        Check(!plan.empty(), "not planned as empty");
        Check(plan.mode == ReconcileMode::rereadPaths, "planned as a re-read");
        Check(plan.verify_paths.size() == 1, "carrying the path to verify");
        Check(!plan.may_detect_deletions, "and never authorising delete detection");
    }

    void CaseRenamesAreSettled()
    {
        std::printf("case 8: renames are held by the settle, unlike unlinks\n");

        // A 5s settle and a pid that never exits.
        ContainerEventStaging staging(1024, 128, 5000, AlwaysAlive());
        staging.release();

        staging.onRename("c1", "/etc/one");

        const auto start = Clock::now();
        Batch batch;

        // The destination of a rename may still be being written -- an editor
        // renames its temporary file into place and keeps writing. Reading it at
        // once stores the half-written state and nothing corrects it afterwards.
        Check(!staging.nextBatch(batch, 400), "not served inside the settle delay");
        Check(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count() >= 400,
              "having actually waited");
        Check(staging.pendingContainers() == 1, "still pending");
    }

} // namespace

int main()
{
    CaseBothHalvesStageForVerification();
    CaseAWriteDoesNotDowngradeARename();
    CaseARenameUpgradesAStagedPath();
    CaseOrdinaryAndRenamedSettleTogether();
    CaseUnlinkSupersedesAPendingRename();
    CaseReWalkSupersedesRenames();
    CaseRenameOnlyBatchIsNotEmpty();
    CaseRenamesAreSettled();

    std::printf("\n%s\n", g_failures == 0 ? "ALL OK" : "FAILURES");
    return g_failures == 0 ? 0 : 1;
}
