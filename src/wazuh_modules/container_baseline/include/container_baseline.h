/*
 * Wazuh container-baseline module — C API exported by libcontainer_baseline.so
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Baseline acquisition for containerised workloads: a host-side
 * scan that seeds the initial FIM (file) and Syscollector (inventory) state for
 * a container, so the eBPF-driven change stream (#37396) has a known prior
 * state to diff against instead of only reporting activity after the fact.
 *
 * This C API is the bridge consumed by both FIM (syscheckd) and Syscollector
 * (C++, via the same extern "C" surface) — all scanning logic lives in the C++
 * impl. Rows are emitted in syscollector/FIM dbsync column format so the
 * caller can push them through its own per-container scoped DBSync
 * transaction and let the existing delta pipeline compute
 * INSERTED/MODIFIED/DELETED. This module never touches sync_protocol directly.
 *
 * IMPORTANT for callers — "no rows" is not "removed":
 *   A container that is known but momentarily has no live PID (stopped,
 *   restarting) is SKIPPED by the run functions and produces no rows. So is a
 *   container whose configured paths could not be read. Deriving
 *   deletions from absent rows therefore emits false DELETEs on container
 *   restart. Use cbaseline_list_containers() to learn what still exists, and
 *   the per-container status callback to learn which scans were incomplete.
 */

#ifndef _CONTAINER_BASELINE_H
#define _CONTAINER_BASELINE_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#  ifdef WIN_EXPORT
#    define EXPORTED __declspec(dllexport)
#  else
#    define EXPORTED __declspec(dllimport)
#  endif
#elif __GNUC__ >= 4
#  define EXPORTED __attribute__((visibility("default")))
#else
#  define EXPORTED
#endif

/* Default IPC socket path of the container_instances module. Callers that
 * don't have a config-supplied override can use this literal directly instead
 * of duplicating it. */
#define CB_DEFAULT_CONNECTOR_SOCKET_PATH "queue/sockets/container_instances"

#ifdef __cplusplus
extern "C" {
#endif

/* One `<directories tags="container">` entry to walk, translated by the caller
 * from its own config representation. */
typedef struct cb_monitored_path_t {
    const char* internal_path;     /* In-container absolute path, e.g. "/etc". */
    int         recursion_level;   /* 0 = entry only, N = N levels deep, -1 = unlimited. */
    size_t      max_files;         /* Hard cap on rows for this path; 0 = unlimited. */

    /* Files LARGER than this are not hashed at all and their hash fields are
     * left empty — the same policy host FIM applies via syscheck.file_max_size.
     * A digest is never computed over a file prefix: such a value matches no
     * other reader's and collides for any two files sharing that prefix.
     * 0 = no size limit. */
    size_t      max_hash_bytes;

    /* Which digests to compute, mirroring FIM's CHECK_MD5SUM / CHECK_SHA1SUM /
     * CHECK_SHA256SUM. All zero is treated as "all three" so an
     * un-initialised struct keeps the previous behaviour. */
    int         hash_md5;
    int         hash_sha1;
    int         hash_sha256;
} cb_monitored_path_t;

/* Invoked once per raw dbsync-format baseline row. `table` is the dbsync table
 * name ("dbsync_processes", "file_entry", ...); `row_json` is a flat object of
 * that table's columns, already stamped with container_id.
 * The caller groups rows per container per table and syncs them through
 * per-container scoped DBSync transactions. */
typedef void (*cb_dbsync_row_sink_t)(const char* container_id,
                                     const char* table,
                                     const char* row_json,
                                     void*       user_data);

/* Invoked once per scanned container, strictly BEFORE any of that container's
 * rows reach the row sink.
 *
 * `context_json` is the container's context as a JSON object -- the same
 * {"container":{...}} shape that was copied onto every row. The consumer
 * stores it once, keyed by container_id, and that container's rows reference
 * it instead of carrying it.
 *
 * RETURN 0 to accept the container, non-zero to skip it. A non-zero return
 * means the consumer could not persist the context, and the baseline then
 * emits NO rows for that container. That is what the return value is for:
 * rows whose context was never stored would describe a container nothing can
 * identify, and the DELETE they eventually produce is precisely the event the
 * context exists to keep self-contained.
 *
 * Skipping is not a failed scan of the container, it is the absence of one.
 * The caller learns of it through the status sink and must not read the
 * missing rows as deletions. */
typedef int (*cb_container_context_sink_t)(const char* container_id,
                                           const char* context_json,
                                           void*       user_data);

/* Per-container outcome, reported once per SCANNED container after all of its
 * rows have been emitted.
 *
 * A struct rather than a parameter list because D17 required the reasons a scan
 * is incomplete to be told apart, and they will keep accruing: adding a field
 * here leaves every existing consumer compiling and reading the fields it knows. */
typedef struct cb_container_status
{
    const char* container_id;

    /* != 0 means the scan is known to be incomplete, so the caller MUST NOT
     * derive deletions from absent rows for this container; upsert what arrived
     * and leave the rest alone.
     *
     * The union of `row_cap_hit`, `rootfs_unreadable` and `paths_rejected` —
     * every reason that means "we did not manage to look". Deliberately NOT
     * including `roots_missing`: a configured root that is not in the image is
     * a fact, not a failure, and because it is STATIC, folding it in here
     * suppressed delete detection for that container permanently (C24). */
    int partial;

    /* A walk stopped at its row cap. The files it did not reach do exist. */
    int row_cap_hit;

    /* A configured root could not be examined at all, or the container's rootfs
     * stopped being addressable partway through (typically its PID exited).
     * Nothing is known about what is under it. */
    int rootfs_unreadable;

    /* A supplied path failed validation and was dropped. Only reachable through
     * the single-container entry point, whose paths may come from kernel events
     * rather than from agent configuration. */
    int paths_rejected;

    /* Configured roots genuinely absent from this container's image, and roots
     * walked successfully. Together they say what any delete detection the
     * caller then performs is actually scoped to. `roots_missing` is a
     * diagnostic, never a reason to suppress — see `partial`. */
    int roots_missing;
    int roots_scanned;

    /* != 0 means the container shares the host's network namespace, so no
     * ports/interfaces/addresses/routes were attributed to it (the ones visible
     * there are the node's, not the container's). */
    int netns_host_scoped;

    /* != 0 means its network namespace could not be entered, typically for lack
     * of CAP_SYS_ADMIN — worth logging, since interface rows are then absent
     * for an environmental reason rather than a factual one. */
    int netns_unreadable;

    /* != 0 means the container's package databases could not all be read in
     * full, so the absence of package rows is not a removal. Concerns the
     * packages table only; `partial` is unaffected. */
    int packages_incomplete;

    /* != 0 with `packages_incomplete` means the gap is a property of the image
     * (a database over the size cap, a damaged one, a write-ahead log with data,
     * a read that timed out every time), not of this machine: reading again
     * finds it again. The caller may then treat the packages it has as the
     * container's baseline. 0 when the failure is the machine's and may pass. */
    int packages_gap_permanent;
} cb_container_status_t;

typedef void (*cb_container_status_sink_t)(const cb_container_status_t* status, void* user_data);

/* Invoked once per file BEFORE it is hashed, so the caller can apply its own
 * files-per-second limit. FIM passes check_max_fps(), whose token bucket is
 * process-global — so the container walk shares one budget with the host walk
 * instead of competing with it. May block. NULL = no throttling. */
typedef void (*cb_rate_limit_fn)(void);

/* Baseline every container's FIM files as raw file_entry dbsync rows. Each row
 * is a flat file_entry column set (container_id, path, hash_md5, …) ready for
 * fim_db_transaction_sync_row_json().
 *
 * `status_sink` and `rate_limit` may be NULL.
 *
 * Returns the number of containers that had at least one live, addressable PID
 * (and were therefore actually scanned). Containers known to the connector but
 * with no resolvable PID are silently skipped and are not counted. */
EXPORTED int cbaseline_run_fim_dbsync(const char*                connector_socket_path,
                                      const cb_monitored_path_t* paths,
                                      int                        path_count,
                                      cb_dbsync_row_sink_t       sink,
                                      cb_container_context_sink_t context_sink,
                                      cb_container_status_sink_t status_sink,
                                      cb_rate_limit_fn           rate_limit,
                                      void*                      user_data);

/* Baseline ONE container's FIM files, over the paths the caller supplies.
 *
 * Serves both actions an event-driven reconcile needs, differing only in what
 * is passed as `paths`:
 *   - re-walk a container: the same monitored paths as the whole-node run;
 *   - re-read specific files: one cb_monitored_path_t per file. No special mode
 *     is needed — a path naming a non-directory produces exactly one row.
 *
 * PATH VALIDATION. Unlike the whole-node entry points, whose paths come from
 * agent configuration, these may originate outside the agent — in the eBPF
 * consumer they arrive in kernel events emitted by processes running INSIDE the
 * container, so the container chooses them. Each `internal_path` must therefore
 * be lexically absolute and already canonical: no "." or ".." component, no
 * empty component (so no "//" and no trailing '/'), no embedded NUL. Paths that
 * are not are DROPPED, not normalised — rewriting "/etc/../x" into "/x" would
 * silently scan something other than what was asked for — and a drop forces the
 * scan to be reported partial, which suppresses delete detection.
 *
 * `status_sink` and `rate_limit` may be NULL, but a caller that intends to use
 * delete detection needs `status_sink`: it is the only channel reporting that a
 * scan was incomplete.
 *
 * Returns:
 *    1  the container was baselined (a live, addressable PID was found);
 *    0  nothing was baselined — unknown to the connector, no resolvable PID, or
 *       no usable path was supplied. Its stored rows MUST be kept;
 *   -1  the connector could not be reached. Its stored rows MUST be kept.
 *
 * The tri-state is the safety property, which is why this returns a status
 * rather than a count like the functions above. Those can lean on
 * cbaseline_list_containers()' own -1 to tell "stopped" from "could not ask";
 * a single-container caller has no second signal, and collapsing 0 and -1 would
 * let a momentary connector blip look exactly like "this container has no files
 * any more" — the same mass false-delete this header warns about, one container
 * at a time.
 */
EXPORTED int cbaseline_run_fim_dbsync_container(const char*                connector_socket_path,
                                                const char*                container_id,
                                                const cb_monitored_path_t* paths,
                                                int                        path_count,
                                                cb_dbsync_row_sink_t       sink,
                                                cb_container_context_sink_t context_sink,
                                                cb_container_status_sink_t status_sink,
                                                cb_rate_limit_fn           rate_limit,
                                                void*                      user_data);

/* Baseline process + network + account + package + os + interface + address +
 * route + service + hardware inventory for every container currently known to
 * the container-connector module, as raw dbsync rows.
 *
 * `status_sink` may be NULL. Same return semantics as above. */
EXPORTED int cbaseline_run_syscollector_dbsync(const char*                connector_socket_path,
                                               cb_dbsync_row_sink_t       sink,
                                               cb_container_context_sink_t context_sink,
                                               cb_container_status_sink_t status_sink,
                                               void*                      user_data);

/* The tables of a container a walk reads, as a bitmask. A table outside the
 * mask gets no rows, so the caller must not read its absence as deletions. 0, or
 * a bit this build has no name for, means all of them. */
#define CB_CLASS_PROCESSES (1u << 0) /* dbsync_processes */
#define CB_CLASS_PORTS     (1u << 1) /* dbsync_ports */
#define CB_CLASS_ACCOUNTS  (1u << 2) /* dbsync_users, dbsync_groups */
#define CB_CLASS_PACKAGES  (1u << 3) /* dbsync_packages */
#define CB_CLASS_OS        (1u << 4) /* dbsync_osinfo */
#define CB_CLASS_NETWORK   (1u << 5) /* dbsync_network_iface, _address, _protocol */
#define CB_CLASS_SERVICES  (1u << 6) /* dbsync_services */
#define CB_CLASS_HARDWARE  (1u << 7) /* dbsync_hwinfo */
#define CB_CLASS_ALL       ((1u << 8) - 1u)

/* Baseline inventory for ONLY the named containers.
 *
 * What a delta-driven caller needs: having learned that three containers
 * changed, re-scanning the other ninety-seven is exactly the cost the delta
 * exists to avoid.
 *
 * Ids the connector no longer knows are skipped silently. A container that
 * disappeared between the delta being read and this being called is an ordinary
 * race, not an error, and its removal arrives through the delta in its own right.
 *
 * `classes`, parallel to `container_ids` or NULL for all, names the tables to
 * read for each container (CB_CLASS_*). An id listed twice is read for both
 * masks. Row contiguity and one status per container are unchanged.
 *
 * Returns the number baselined, or -1 when the connector could not be reached —
 * which MUST NOT be read as "none of those containers exist any more". */
EXPORTED int cbaseline_run_syscollector_dbsync_for(const char*                connector_socket_path,
                                                   const char* const*         container_ids,
                                                   const unsigned int*        classes,
                                                   int                        container_count,
                                                   cb_dbsync_row_sink_t       sink,
                                                   cb_container_context_sink_t context_sink,
                                                   cb_container_status_sink_t status_sink,
                                                   void*                      user_data);

/* --- container lifecycle delta ------------------------------------------- *
 *
 * Lets a caller learn what CHANGED since it last looked, instead of fetching
 * every container's record and diffing. The cost it removes is per-poll and
 * proportional to the container count; the cost it adds is a cursor the caller
 * has to carry.
 */

/* What differs about a container, as a bitmask on cb_lifecycle_event_t.changed.
 *
 * An UNKNOWN BIT MUST BE TREATED AS "re-scan everything". A newer module may
 * report a class this build has no name for, and the safe reading of "something
 * changed that I do not understand" is to do the work, not to skip it. */
#define CB_CHANGED_IDENTITY (1u << 0) /* name, restart count, state, cgroup */
#define CB_CHANGED_IMAGE    (1u << 1) /* image or its digest */
#define CB_CHANGED_MOUNTS   (1u << 2)
#define CB_CHANGED_NETWORK  (1u << 3)
#define CB_CHANGED_METADATA (1u << 4) /* labels, annotations, pod identity */

/* The container's other cgroups changed: a unit started or stopped inside a
 * container running an init system.
 *
 * Nothing this module stores moves with it. The container is filed under the
 * same key and its files and packages are untouched, so a consumer that does
 * not filter events by cgroup id owes NO work for it -- and must say so
 * explicitly, because the unknown-bit rule above would otherwise re-scan every
 * data class each time a timer fired inside a container.
 *
 * It is published for the consumer that DOES filter in the kernel, which has to
 * admit the new cgroup or lose everything that unit does. */
#define CB_CHANGED_KEYS (1u << 5)

#define CB_LIFECYCLE_ADDED   0
#define CB_LIFECYCLE_CHANGED 1
#define CB_LIFECYCLE_REMOVED 2

typedef struct
{
    const char*  container_id;
    int          kind;    /* CB_LIFECYCLE_* */
    unsigned int changed; /* CB_CHANGED_* bitmask; meaningful when kind is CHANGED */
} cb_lifecycle_event_t;

typedef void (*cb_lifecycle_sink_t)(const cb_lifecycle_event_t* event, void* user_data);

/* Reads transitions after (*epoch, *seq), and updates both to the position to
 * come back with.
 *
 * Returns the number of events reported, or:
 *
 *   CB_DELTA_RESYNC       the cursor could not be served — a different module
 *                         lifetime, or a position already aged out. Every known
 *                         container is reported as ADDED, so a caller that
 *                         re-baselines what it is told about recovers by doing
 *                         what it already does. Absentees MAY then be swept.
 *   CB_DELTA_UNAVAILABLE  nothing was obtained, or this module predates deltas.
 *                         The caller MUST NOT sweep: an empty answer here is
 *                         indistinguishable from "no containers" only if the
 *                         caller lets it be, and treating it as authority
 *                         deletes every stored row on a momentary blip.
 *
 * Pass 0/0 to start from cold; that reports CB_DELTA_RESYNC with the full set,
 * which is the same shape as recovering from a gap and so needs no separate
 * handling. The cursor is advanced only after the caller has applied what it
 * was given, so a crash in between replays rather than drops. */
#define CB_DELTA_UNAVAILABLE (-1)
#define CB_DELTA_RESYNC      (-2)

EXPORTED int cbaseline_lifecycle_since(const char*         connector_socket_path,
                                       unsigned long long* epoch,
                                       unsigned long long* seq,
                                       cb_lifecycle_sink_t sink,
                                       void*               user_data);

/* Invoked once per container currently known to the container-connector
 * module, independent of whether it has a resolvable live PID right now, and
 * independent of whether the connector has an attribution key for it.
 *
 * `synced` is that container's synchronization verdict: non-zero when it may
 * report to the manager, zero when its rows must be withheld. It is 1 when the
 * connector expressed no opinion, so an agent talking to a module older than
 * the decision keeps reporting everything instead of silently going quiet.
 *
 * A container with `synced == 0` is STILL KNOWN and must still be counted as
 * existing. Leaving it out of the set passed to a stale sweep would delete its
 * stored rows, which is the opposite of withholding them — withholding keeps
 * the rows and stops offering them. */
typedef void (*cb_container_id_sink_t)(const char* container_id, int synced, void* user_data);

/* Lists every container currently known to the container-connector module
 * (queried via its IPC socket at `connector_socket_path`) — including a
 * container that is momentarily stopped (known, but no live PID), which the
 * cbaseline_run_* functions above silently skip. Callers that need to tell
 * "stopped" apart from "gone" (e.g. to decide what to keep vs. clean up in
 * their own database) MUST compare this list against the run_* functions'
 * output instead of treating "absent from a scan" as "removed".
 *
 * Returns the number of containers the connector could KEY, or -1 when it
 * could not be reached or answered malformed. cbaseline_list_containers_ex()
 * additionally reports the unkeyed ones through `sink`, and those are not
 * counted here.
 *
 * IMPORTANT: callers MUST check for -1 before using this list to authorise
 * deletions. A failed query reports zero containers, so treating the result as
 * authoritative would delete every container's stored rows whenever the
 * connector is momentarily unavailable (agent startup ordering, a connector
 * restart, a Docker daemon reload) and re-create them on the next cycle — a
 * mass false-delete followed by a mass re-insert, on exactly the signal that
 * must be reported accurately.
 */
EXPORTED int cbaseline_list_containers(const char*            connector_socket_path,
                                       cb_container_id_sink_t sink,
                                       void*                  user_data);

/* What one list reply said about its own coverage. */
typedef struct
{
    /* The keyed list covers every running container. 0 while the connector is
     * still resolving, and always 0 on failure. */
    int complete;

    /* The connector reported WHICH containers it could not key. When neither
     * pending flag below is set, 0 means one too old to, and then `complete`
     * is the only guard a caller has. */
    int unkeyed_known;

    /* The connector WILL decide admission but has not yet, so the `synced`
     * argument `sink` receives is not a decision -- it is the default that
     * stands in for one, and that default is "admitted".
     *
     * Distinct from a connector too old to decide, which also sends no
     * verdict and which this is 0 for. The two need opposite handling: against
     * the old one, reporting everything is right and permanent; against this
     * one it is right for a moment only, and recording it overwrites refusals
     * the connector is about to re-issue. A caller must leave its stored
     * admission alone while this is set.
     *
     * `complete` and `unkeyed_known` are both 0 whenever this is 1: a
     * connector that cannot yet see the whole node is not describing the whole
     * node, so the reply is no basis for deleting anything either. */
    int admission_pending;

    /* A configured source has not enumerated. This can outlive the admission
     * grace: unlike admission_pending, it does not say the verdict is missing.
     * Apply the decision for the containers this reply names, while retaining
     * the stored reporting flags of containers it does not name. Those ids are
     * unknown to this reply, not refused or removed; installing the known set
     * must preserve that distinction rather than retracting their documents.
     *
     * `complete` and `unkeyed_known` are both 0 while this is set. Absence-based
     * cleanup must still wait, even after the cap has been applied to the
     * available source. Always 0 on failure, like the other status fields. */
    int sources_pending;
} cb_list_status_t;

/* As cbaseline_list_containers(), and additionally reports the reply's coverage.
 *
 * A non-negative return says only that the connector answered. It does NOT say
 * the answer covered every container: the connector deliberately omits a
 * running container until it can key it, so "not resolved yet" and "removed"
 * are the same absence from `sink`.
 *
 * Which of the two it is comes from `out_status` and `sink` together:
 *
 *   "does this container exist?"   `sink`, which is called for every container
 *                                  the connector knows of, keyed or not. A
 *                                  caller that deletes rows on absence may act
 *                                  as soon as unkeyed_known is set -- it does
 *                                  not need the list to be complete.
 *   "may it report?"               `sink` again, in the `synced` argument, for
 *                                  the same every container.
 *
 * Conflating existence with keying is what let one permanently unkeyable
 * container block stale cleanup for as long as it ran.
 *
 * One sink for both, because admission is a question about a container id and
 * never about an attribution key: the unkeyed containers carry the connector's
 * verdict like every other container. Reporting them separately made each
 * caller supply an answer of its own, and each supplied "admitted", which let
 * the node report past containers.synced_limit for the length of every
 * container restart.
 *
 * WHICH containers the reply could key is NOT answerable through this API, and
 * no caller of it needs to be: `sink` carries an id and a verdict, never a key.
 * `complete` and `unkeyed_known` say in aggregate whether any are missing and
 * whether the connector is able to name them, which is all a stale sweep has to
 * know. A caller that needs the keys themselves -- the kernel filter -- reads
 * the records through the C++ connector client instead, where they live.
 */
EXPORTED int cbaseline_list_containers_ex(const char*            connector_socket_path,
                                          cb_container_id_sink_t sink,
                                          void*                  user_data,
                                          cb_list_status_t*      out_status);

/* --- package scan reporting ------------------------------------------------ */

typedef enum cb_log_level_t {
    CB_LOG_DEBUG   = 0,
    CB_LOG_WARNING = 1
} cb_log_level_t;

typedef void (*cb_log_fn_t)(cb_log_level_t level, const char* message);

/* Where the package scan reports what it could not read. NULL drops the
 * messages. Set before the first baseline run; the callback may be called from
 * any scan thread. */
EXPORTED void cbaseline_set_log_function(cb_log_fn_t log);

/* Tells a baseline in progress that the caller is shutting down, so a package
 * database read that is still running is cancelled instead of waited for. Set
 * back to 0 when the caller starts again. */
EXPORTED void cbaseline_set_stopping(int stopping);

#ifdef __cplusplus
}
#endif

#endif /* _CONTAINER_BASELINE_H */
