/*
 * Wazuh Syscheckd — staging buffer between the eBPF drain and the container
 * reconcile consumer (#37396).
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Two threads meet here, and the shape of this class is dictated by three
 * measured facts rather than by taste:
 *
 * 1. The drain thread must never block. An 8 MiB ring buffer holds ~675
 *    12,416-byte records (the size before they were packed) — about 2.4 seconds of a burst measured at 8,400
 *    events/s. Anything slow on the drain path overflows the kernel ring, and
 *    every kernel-side drop escalates a container to a full re-walk. So the
 *    drain does nothing here but a hash insert under a short lock.
 *
 * 2. The consumer must not touch `file_entry` until the baseline walk has
 *    committed. A single-row upsert racing the same container's open scoped
 *    transaction silently lost 502 of 504 rows on a real node. The consumer
 *    therefore starts parked and is released only after the walk (see
 *    12-blocking-decisions.md D5).
 *
 * 3. An event can only name a `(container, path)` pair, plus the pid that
 *    triggered it. `rt_file_event` carries no mode, uid/gid, size, mtime or
 *    hash, and its `inode`/`dev` are documented as diagnostic-only, so nothing
 *    else about it is worth keeping — the reconcile re-reads the file anyway.
 *    The pid is kept for one reason only: the settle, below.
 *
 * THE SETTLE (D16, 12-blocking-decisions.md). `RT_EV_FILE_OPEN` fires on
 * open-with-write-intent, so the event PRECEDES the modification. Reconciling
 * immediately re-reads the pre-write file and stores it as if it were the new
 * state (C23); a write deferred by 8 seconds was measured as never reported at
 * all. Nothing in the provider says "the write finished", so the settle has to
 * happen here.
 *
 * A staged path is therefore held until EITHER the pid that triggered it has
 * exited — which the spike's test-plan finding #3b measured as the common case,
 * a short-lived writer already gone by the time the event is processed — OR a
 * bounded delay has elapsed. Then it is read ONCE. That costs one stat+hash
 * rather than two, needs no per-path state this map was not already keyed by,
 * and its wait is bounded, which "re-read until stable" is not. It does not
 * rescue a writer that outlives the delay; no consumer-side option can.
 *
 * A repeat event for an already-staged path updates the pid (so the liveness
 * probe asks about the most recent writer) but deliberately does NOT extend the
 * deadline: extending it on every write is how an append-heavy log file starves.
 *
 * Deliberately NOT built on fim::BoundedQueue (bounded_queue.hpp), even though
 * that exists and is the obvious transport: it is a FIFO with no de-duplication,
 * and de-duplication is the property that bounds memory here. A container
 * rewriting one file in a loop produces thousands of events and exactly one
 * unit of work; a FIFO would hold thousands of copies of the same path and fill
 * for no reason. The map *is* the buffer.
 *
 * The overflow rule is what makes this safe: **Suspect supersedes staged
 * paths.** When a container exceeds its path budget its set is discarded and it
 * is marked Suspect, meaning "re-walk this container" — a strictly stronger
 * action than the per-path reconciles it replaces. So overflow here is not a
 * loss channel, it is an upgrade, which is why it needs no in-band signal of
 * its own. Losing the same information without escalating would be a silent
 * gap; that is the mistake this rule exists to prevent.
 */

#ifndef _CONTAINER_EVENT_STAGING_HPP
#define _CONTAINER_EVENT_STAGING_HPP

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include <unistd.h>

namespace fim_container_events
{

    /* One container's pending work, handed to the consumer. */
    struct Batch
    {
        std::string container_id;

        /* Paths to re-read, empty when `suspect` is set or `unlinked` is used. */
        std::vector<std::string> paths;

        /* Paths a RENAME named. Re-read exactly like `paths`, in the SAME pass,
         * and additionally allowed to have their stored row removed -- but only
         * when the re-read PROVES the path absent. A rename emits one event for
         * the source and one for the destination, in no order and with nothing
         * saying which is which, so both arrive here and the same rule settles
         * both: the destination is found and upserted, the source is not found
         * and its row goes. Pairing the two would add nothing, because the
         * proof has to be obtained either way -- a rename can fail after its
         * event is emitted, and RENAME_EXCHANGE and same-inode renames leave
         * the source name in place.
         *
         * Carried beside `paths` rather than instead of them so one container's
         * settled work stays ONE batch and therefore one scan: splitting them
         * would double the connector round trips whenever ordinary writes and a
         * rename settle together. */
        std::vector<std::string> verify;

        /* Paths the KERNEL reported unlinked. Not a re-read: the file is gone and
         * an RT_EV_FILE_UNLINK event says so, so the stored row is reported deleted
         * and removed. A batch carries either `paths` or `unlinked`, never both, so
         * the plan for it is unambiguous. */
        std::vector<std::string> unlinked;

        /* Re-walk the whole container instead of reconciling `paths`: events were
         * lost for it (kernel ring, or this buffer's own budget), so the set of
         * changed paths is not known to be complete. */
        bool suspect{false};

        /* Reconciliation work, as opposed to the collection work above. Mutually
         * exclusive by construction, hence one enum rather than two more flags.
         *
         *   containerGone  the runtime states `container_id` no longer exists;
         *                  delete its rows and then its context.
         *   sweepAbsent    the periodic floor is due; obtain the whole-node
         *                  container list and reconcile against it. Carries no
         *                  container_id -- the list is the input. */
        enum class Lifecycle
        {
            none,
            containerGone,
            sweepAbsent
        };

        Lifecycle lifecycle{Lifecycle::none};
    };

    /* Counters for diagnostics; none of these are needed for correctness, but a
     * silently-escalating consumer is impossible to explain in the field. */
    struct StagingStats
    {
        unsigned long long staged{0};        /* (container, path) pairs accepted */
        unsigned long long deduplicated{0};  /* pairs already pending */
        unsigned long long path_overflows{0};/* containers escalated on their path budget */
        unsigned long long drop_escalations{0}; /* containers escalated on reported loss */
        unsigned long long unknown_overflows{0};/* containers that did not fit at all */
        unsigned long long settle_early{0};  /* paths released early: the writer had exited */
        unsigned long long settle_expired{0};/* paths released on the settle delay instead */
        unsigned long long unlinked{0};      /* paths the kernel reported unlinked */
        unsigned long long renamed{0};       /* staged entries that acquired the verification flag */
    };

    /* Is this pid still alive? Injected so the buffer stays testable without
     * spawning processes, and so /proc is not a hidden dependency of a header-only
     * class. The default reads /proc, which is what a real drain wants.
     *
     * Called with the buffer's mutex HELD, so it must not call back into the
     * buffer and must not block — the drain thread is waiting on that mutex. */
    using PidAliveFn = std::function<bool(unsigned int)>;

    inline bool PidIsAlive(unsigned int pid)
    {
        if (pid == 0)
        {
            return false;
        }

        char proc_path[32];
        std::snprintf(proc_path, sizeof(proc_path), "/proc/%u", pid);

        return ::access(proc_path, F_OK) == 0;
    }

    class ContainerEventStaging
    {
        public:
            using Clock = std::chrono::steady_clock;

            /* `max_paths_per_container` bounds one container's pending set before it
             * escalates to Suspect; `max_containers` bounds how many containers can
             * be pending at once. Both are budgets, not limits on correctness — see
             * the overflow rule in this file's header comment.
             *
             * `settle_delay_ms` is D16's bound (see the header comment). It defaults
             * to 0 — i.e. no settle, a path is served the moment it is staged —
             * because this class is the mechanism and the policy belongs to
             * DrainConfig, which sets a real value. A 0 delay also costs no pid
             * probe at all, since the deadline is already past. */
            explicit ContainerEventStaging(std::size_t max_paths_per_container,
                                           std::size_t max_containers,
                                           int         settle_delay_ms = 0,
                                           PidAliveFn  pid_alive = PidIsAlive)
                : m_max_paths(max_paths_per_container)
                , m_max_containers(max_containers)
                , m_settle_delay(std::chrono::milliseconds(settle_delay_ms < 0 ? 0 : settle_delay_ms))
                , m_pid_alive(std::move(pid_alive))
            {
            }

            /* --- drain thread ------------------------------------------------- */

            /* Stage one changed path, triggered by `pid` (0 when unknown, which
             * simply means the settle falls back to its delay). Never blocks on the
             * consumer, and allocates at most one string.
             *
             * `verify_absence` marks the path as one whose row may be DELETED if
             * the re-read proves it gone -- see Batch::verify. It is sticky: an
             * ordinary write to an already-staged renamed path must not downgrade
             * it, because the rename still has to be settled either way, and a
             * downgrade would leave the stale row behind with nothing to correct
             * it. */
            void onEvent(const std::string& container_id, const std::string& path, unsigned int pid = 0,
                         bool verify_absence = false)
            {
                {
                    std::lock_guard<std::mutex> lock(m_mutex);

                    if (m_suspect.count(container_id) != 0)
                    {
                        /* Already going to be re-walked; the path adds nothing. */
                        ++m_stats.deduplicated;
                        return;
                    }

                    /* A path unlinked and then written again exists once more, so
                     * the pending delete for it is wrong. The newer event wins in
                     * both directions — see onUnlink() for the other one. */
                    const auto unlinked = m_unlinked.find(container_id);

                    if (unlinked != m_unlinked.end())
                    {
                        unlinked->second.erase(path);

                        if (unlinked->second.empty())
                        {
                            m_unlinked.erase(unlinked);
                        }
                    }

                    auto it = m_pending.find(container_id);

                    if (it == m_pending.end())
                    {
                        if (m_pending.size() + m_unlinked.size() >= m_max_containers)
                        {
                            /* No room to track even the container's identity. The
                             * only honest escalation is "something changed somewhere
                             * unknown", so force a full re-baseline rather than
                             * discard the event. */
                            m_all_suspect = true;
                            ++m_stats.unknown_overflows;
                            notifyLocked();
                            return;
                        }

                        it = m_pending.insert(std::make_pair(container_id, PathStates())).first;
                    }

                    const auto staged = it->second.find(path);

                    if (staged != it->second.end())
                    {
                        /* Keep the ORIGINAL deadline — a path being written in a
                         * loop must still be served within the bound — but take the
                         * newer pid, so the liveness probe asks about the writer
                         * that is actually holding the file now. */
                        staged->second.pid = pid;

                        /* Counted here too, not only on first staging: a file
                         * written and then renamed -- what an atomic-write editor
                         * does -- takes this branch, and leaving it uncounted made
                         * the commonest rename of all invisible in the stats. */
                        if (verify_absence && !staged->second.verify)
                        {
                            staged->second.verify = true;
                            ++m_stats.renamed;
                        }

                        ++m_stats.deduplicated;
                        return;
                    }

                    if (it->second.size() >= m_max_paths)
                    {
                        /* Suspect supersedes: drop the set, keep the stronger action. */
                        m_pending.erase(it);
                        m_suspect.insert(container_id);
                        ++m_stats.path_overflows;
                        notifyLocked();
                        return;
                    }

                    it->second.emplace(path, PathState{pid, Clock::now() + m_settle_delay, verify_absence});
                    ++m_stats.staged;

                    if (verify_absence)
                    {
                        ++m_stats.renamed;
                    }
                }

                notify();
            }

            /* One half of a rename (RT_EV_FILE_RENAME), naming either the source
             * or the destination -- the record does not say which, and this does
             * not need to know. Staged exactly like an ordinary change, with the
             * verification flag set so the reconcile may remove the row if the
             * re-read proves the path gone. See Batch::verify. */
            void onRename(const std::string& container_id, const std::string& path, unsigned int pid = 0)
            {
                onEvent(container_id, path, pid, /*verify_absence=*/true);
            }

            /* The kernel reported this path UNLINKED (RT_EV_FILE_UNLINK).
             *
             * Not staged as a re-read, and not subject to the settle: the file is
             * gone, so waiting for it to settle and then failing to read it is
             * exactly the inference D15 forbids. Acting on the event is not that
             * inference — D15 is about reading a failed lookup as removal, and this
             * is the kernel STATING the removal.
             *
             * Supersedes a pending re-read of the same path, because re-reading a
             * file that has just been unlinked can only find nothing. */
            void onUnlink(const std::string& container_id, const std::string& path)
            {
                {
                    std::lock_guard<std::mutex> lock(m_mutex);

                    if (m_suspect.count(container_id) != 0)
                    {
                        /* A re-walk sees whole directories, so it finds this
                         * deletion by itself. */
                        ++m_stats.deduplicated;
                        return;
                    }

                    const auto pending = m_pending.find(container_id);

                    if (pending != m_pending.end())
                    {
                        pending->second.erase(path);

                        if (pending->second.empty())
                        {
                            m_pending.erase(pending);
                        }
                    }

                    auto it = m_unlinked.find(container_id);

                    if (it == m_unlinked.end())
                    {
                        if (m_unlinked.size() + m_pending.size() >= m_max_containers)
                        {
                            m_all_suspect = true;
                            ++m_stats.unknown_overflows;
                            notifyLocked();
                            return;
                        }

                        it = m_unlinked.insert(std::make_pair(container_id, std::set<std::string>())).first;
                    }

                    if (it->second.size() >= m_max_paths)
                    {
                        /* Same overflow rule as staged paths: Suspect supersedes,
                         * and a re-walk finds every one of these deletions. */
                        m_unlinked.erase(it);
                        m_suspect.insert(container_id);
                        ++m_stats.path_overflows;
                        notifyLocked();
                        return;
                    }

                    if (it->second.insert(path).second)
                    {
                        ++m_stats.unlinked;
                    }
                    else
                    {
                        ++m_stats.deduplicated;
                    }
                }

                notify();
            }

            /* Events were lost for this container — a kernel-side drop attributed to
             * its cgroup. The changed-path set is no longer known to be complete, so
             * the container must be re-walked. */
            void onDrops(const std::string& container_id)
            {
                {
                    std::lock_guard<std::mutex> lock(m_mutex);

                    if (m_suspect.insert(container_id).second)
                    {
                        ++m_stats.drop_escalations;
                    }

                    /* The staged paths are a subset of what changed; re-walking
                     * covers them, so keep the memory rather than the list. Same
                     * for pending unlinks: a walk finds those deletions itself. */
                    m_pending.erase(container_id);
                    m_unlinked.erase(container_id);
                }

                notify();
            }

            /* container_instances states this container no longer exists.
             *
             * Supersedes every other pending action for it, by the same "stronger
             * action wins" rule onDrops() uses above: a re-read would find nothing,
             * a re-walk returns 0 for a container the connector no longer lists,
             * and the sweep removes the very rows all of them describe. Dropping
             * them also keeps the consumer from walking a container that is gone.
             *
             * Note this does NOT clear m_suspect for the id -- it replaces it, by
             * erasing it here and queueing the sweep instead. */
            void onGone(const std::string& container_id)
            {
                if (container_id.empty())
                {
                    return;
                }

                {
                    std::lock_guard<std::mutex> lock(m_mutex);

                    m_gone.insert(container_id);
                    m_pending.erase(container_id);
                    m_unlinked.erase(container_id);
                    m_suspect.erase(container_id);

                    // Admission-only mode has no consumer, so bound removals by
                    // upgrading them to the floor that covers every absent container.
                    if (m_gone.size() > m_max_containers)
                    {
                        m_gone.clear();
                        m_sweep_absent = true;
                    }
                }

                notify();
            }

            /* The periodic reconciliation floor is due.
             *
             * Separate from onGone() because it answers a different question: that
             * one is told which container went, this one has to find out. Needed
             * because a resync carries no removal events at all, and because no
             * notification can report a container the module never learned about. */
            void requestSweep()
            {
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_sweep_absent = true;
                }

                notify();
            }

            /* Events were lost but could not be attributed to a cgroup — the
             * engine's global counter without per-cgroup accounting, or a BPF object
             * too old to attribute. Nothing is known about what changed, so every
             * container has to be treated as Suspect. */
            void onUnattributedDrops()
            {
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_all_suspect = true;
                }

                notify();
            }

            /* --- lifecycle ---------------------------------------------------- */

            /* Called once the baseline walk's transaction has committed. Until then
             * the consumer sees nothing, because a reconcile racing the walk is the
             * 502-of-504 row loss. */
            void release()
            {
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_released = true;
                }

                notify();
            }

            bool released() const
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                return m_released;
            }

            /* Wakes the consumer and makes every subsequent nextBatch() return
             * false, so the thread can exit. */
            void stop()
            {
                {
                    std::lock_guard<std::mutex> lock(m_mutex);
                    m_stopped = true;
                }

                m_cv.notify_all();
            }

            /* --- consumer thread ---------------------------------------------- */

            /* Takes one container's SETTLED work, waiting up to `timeout_ms` for
             * some to appear. Returns false on timeout or after stop().
             *
             * Suspect containers are served before path batches: a container that
             * needs re-walking is both more urgent and cheaper to hand over, and
             * serving it first frees the memory its paths would have used. A
             * re-walk is also never held back by the settle — it re-reads whole
             * directories rather than a named file, so there is no single write for
             * it to be racing.
             *
             * Work that exists but has not settled does NOT return early: the wait
             * is re-armed in short steps until either something settles or
             * `timeout_ms` runs out. Returning false with unsettled work pending
             * would spin the consumer, because its own loop calls straight back in. */
            bool nextBatch(Batch& out, int timeout_ms)
            {
                std::unique_lock<std::mutex> lock(m_mutex);

                const auto giveup = Clock::now() + std::chrono::milliseconds(timeout_ms < 0 ? 0 : timeout_ms);

                for (;;)
                {
                    if (m_stopped)
                    {
                        return false;
                    }

                    if (m_released && takeSettledLocked(out))
                    {
                        return true;
                    }

                    const auto now = Clock::now();

                    if (now >= giveup)
                    {
                        return false;
                    }

                    /* Re-check on a short cadence while anything is settling, so a
                     * writer that exits is noticed within kSettlePollMs rather than
                     * at the caller's next poll — the consumer's is 500 ms, which
                     * would throw away most of the early release's value. With
                     * nothing pending this degrades to one plain wait, because the
                     * condition variable is signalled by onEvent/onDrops/release. */
                    auto until = giveup;

                    if (m_released && !m_pending.empty())
                    {
                        /* Only staged paths settle; m_unlinked and m_suspect are
                         * always ready, so if either had work takeSettledLocked()
                         * would already have returned it. */
                        auto step = (m_settle_delay < kSettlePoll && m_settle_delay > Duration::zero())
                                    ? m_settle_delay
                                    : kSettlePoll;

                        if (now + step < until)
                        {
                            until = now + step;
                        }
                    }

                    m_cv.wait_until(lock, until);
                }
            }

            /* --- diagnostics -------------------------------------------------- */

            StagingStats stats() const
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                return m_stats;
            }

            std::size_t pendingContainers() const
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                return m_pending.size() + m_unlinked.size() + m_suspect.size();
            }

        private:
            using Duration = Clock::duration;

            /* How often the settle is re-evaluated while paths are waiting. Chosen
             * against the consumer's own 500 ms poll: the pid-exit early release is
             * worth having only if it is noticed promptly, and 50 ms of latency is
             * far below anything a FIM alert's timeliness is judged on. */
            static constexpr Duration kSettlePoll = std::chrono::milliseconds(50);

            /* Pid probes per nextBatch() call. Each is an ::access() of /proc/<pid>
             * — a VFS lookup of a couple of microseconds — but they happen under
             * the same mutex the drain takes, so the total has to stay small
             * against the drain's budget: at the measured 8,400 events/s the drain
             * wants the lock every ~119 us, and 64 probes is on the order of 200 us
             * against 2.4 s of ring capacity. Paths not probed this round are
             * probed on the next, or fall through to their deadline. */
            static constexpr std::size_t kMaxPidProbes = 64;

            struct PathState
            {
                unsigned int      pid{0};
                Clock::time_point deadline{};

                /* This path came from a rename, so the reconcile may delete its
                 * row once the re-read proves it absent. See Batch::verify. */
                bool verify{false};
            };

            using PathStates = std::map<std::string, PathState>;

            bool hasWorkLocked() const
            {
                return !m_gone.empty() || m_sweep_absent || m_all_suspect || !m_suspect.empty()
                       || !m_unlinked.empty() || !m_pending.empty();
            }

            /* True when this path may be read now: its deadline has passed (the
             * bound), or the writer that triggered it is gone (the early release).
             * `probes` is the shared per-call budget, incremented here. */
            bool isSettledLocked(const PathState& state, const Clock::time_point& now, std::size_t& probes) const
            {
                if (now >= state.deadline)
                {
                    ++m_stats.settle_expired;
                    return true;
                }

                if (state.pid == 0 || probes >= kMaxPidProbes || !m_pid_alive)
                {
                    return false;
                }

                ++probes;

                if (m_pid_alive(state.pid))
                {
                    return false;
                }

                ++m_stats.settle_early;
                return true;
            }

            /* Fills `out` with the first container that has at least one settled
             * path, taking only its settled paths and leaving the rest staged.
             * Suspect work bypasses the settle entirely. */
            bool takeSettledLocked(Batch& out)
            {
                if (!hasWorkLocked())
                {
                    return false;
                }

                out.paths.clear();
                out.verify.clear();
                out.unlinked.clear();
                out.lifecycle = Batch::Lifecycle::none;

                /* Removals first. They are the cheapest batch -- no walk, no settle
                 * -- and the only one with a latency requirement: until it is
                 * served, a container that no longer exists still holds rows and a
                 * context. Serving it ahead of a re-walk also avoids walking a
                 * container the connector has already said is gone. */
                if (!m_gone.empty())
                {
                    const auto it = m_gone.begin();
                    out.container_id = *it;
                    out.suspect = false;
                    out.lifecycle = Batch::Lifecycle::containerGone;
                    m_gone.erase(it);
                    return true;
                }

                /* The floor next, deliberately ABOVE the collection work below. A
                 * node whose m_pending never drains would otherwise starve it, and
                 * the floor is what recovers removals that no notification carried
                 * -- the case it exists for is precisely the one where something
                 * else is already going wrong. One cheap pass every few minutes
                 * cannot meaningfully delay a path reconcile. */
                if (m_sweep_absent)
                {
                    m_sweep_absent = false;
                    out.container_id.clear();
                    out.suspect = false;
                    out.lifecycle = Batch::Lifecycle::sweepAbsent;
                    return true;
                }

                if (m_all_suspect)
                {
                    /* Reported once as a container-less Suspect batch: the consumer
                     * re-walks everything it knows about. Cleared here so it is not
                     * served forever. */
                    m_all_suspect = false;
                    out.container_id.clear();
                    out.suspect = true;
                    return true;
                }

                if (!m_suspect.empty())
                {
                    const auto it = m_suspect.begin();
                    out.container_id = *it;
                    out.suspect = true;
                    m_suspect.erase(it);
                    return true;
                }

                /* Unlinks before staged paths: they carry no settle, they are the
                 * cheapest batch to hand over, and serving them first means a
                 * re-read of a path that has since been unlinked is dropped rather
                 * than performed. */
                if (!m_unlinked.empty())
                {
                    const auto it = m_unlinked.begin();
                    out.container_id = it->first;
                    out.suspect = false;
                    out.unlinked.assign(it->second.begin(), it->second.end());
                    m_unlinked.erase(it);
                    return true;
                }

                const auto now = Clock::now();
                std::size_t probes = 0;

                for (auto container = m_pending.begin(); container != m_pending.end(); ++container)
                {
                    std::vector<std::string> settled;
                    std::vector<std::string> settled_verify;

                    for (auto path = container->second.begin(); path != container->second.end();)
                    {
                        if (isSettledLocked(path->second, now, probes))
                        {
                            (path->second.verify ? settled_verify : settled).push_back(path->first);
                            path = container->second.erase(path);
                        }
                        else
                        {
                            ++path;
                        }
                    }

                    if (settled.empty() && settled_verify.empty())
                    {
                        continue;
                    }

                    out.container_id = container->first;
                    out.suspect = false;
                    out.paths = std::move(settled);
                    out.verify = std::move(settled_verify);

                    /* Anything still settling keeps the container pending, so the
                     * remainder is served in a later batch rather than dropped. */
                    if (container->second.empty())
                    {
                        m_pending.erase(container);
                    }

                    return true;
                }

                return false;
            }

            void notify()
            {
                std::lock_guard<std::mutex> lock(m_mutex);
                notifyLocked();
            }

            void notifyLocked()
            {
                if (m_released)
                {
                    m_cv.notify_one();
                }
            }

            const std::size_t m_max_paths;
            const std::size_t m_max_containers;
            const Duration    m_settle_delay;
            const PidAliveFn  m_pid_alive;

            mutable std::mutex m_mutex;
            std::condition_variable m_cv;

            std::map<std::string, PathStates> m_pending;

            /* Paths the kernel said were removed. No PathState: there is nothing to
             * settle, so these need neither a pid nor a deadline. */
            std::map<std::string, std::set<std::string>> m_unlinked;

            std::set<std::string> m_suspect;

            /* Containers the runtime states are gone, awaiting a sweep. A set, so a
             * removal repeated across a replayed delta costs one sweep rather than
             * several -- the sweep is idempotent, but doing it once is cheaper. */
            std::set<std::string> m_gone;

            bool m_all_suspect{false};

            /* The periodic floor is due. Sticky and idempotent: several requests
             * before the consumer gets to it collapse into the one pass they would
             * each have performed. */
            bool m_sweep_absent{false};

            bool m_released{false};
            bool m_stopped{false};

            mutable StagingStats m_stats;
    };

} // namespace fim_container_events

#endif /* _CONTAINER_EVENT_STAGING_HPP */
