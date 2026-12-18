/* Copyright (C) Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/*
 * Legacy (< v5.0.0) remote_upgrade task delivery.
 *
 * 4.x agents only speak the legacy encrypted 1514 protocol, so they can't use the manager's
 * future HTTPS control endpoint. This poller bridges that gap for the one task type that matters
 * during a mixed-version migration: `remote_upgrade` (WPK) tasks.
 *
 * Every legacy_task_polling_interval seconds, this thread walks the set of currently-connected
 * agents; for each one confirmed to be below v5.0.0, it asks the Task Manager for its pending
 * tasks (over the existing, unmodified `queue/sockets/task-http.sock` socket) and pushes any `remote_upgrade`
 * task to the agent using the same six-step wire protocol (lock_restart / open / write / close /
 * sha1 / upgrade) the agent-side handlers in wm_agent_upgrade_com.c already understand.
 *
 * Between the WPK's `sha1` and the `upgrade` command it also pushes the manager's own CA
 * certificate, through a second open/write/close/sha1 cycle over the same channel -- so that an
 * agent upgraded to 5.x has a trust anchor for the HTTPS listener it is about to start using. See
 * legacy_task_deliver_ca(), which explains the position, the failure policy (never fails the
 * upgrade) and the configuration gate.
 *
 * `get_pending_tasks` marks everything it returns `delivered` unconditionally, for every task
 * type -- so the version check must run strictly before calling it for a given agent, or a
 * >= v5.0.0 agent's tasks would be permanently stranded.
 *
 * A push is retried up to LEGACY_TASK_MAX_PUSH_ATTEMPTS times, in-memory, for the wire-level
 * rejection classes a retry can plausibly fix (see legacy_task_push_result_t). Two classes are
 * never retried at all: anything strictly local to the manager or the task payload itself (a
 * malformed task, a missing local WPK file, an installer that already ran and reported failure)
 * since repeating the identical push changes nothing; and losing the ack on the 'upgrade' step
 * specifically, since we can't tell whether the agent already started running the installer
 * before the ack was lost -- retrying there risks a double install, which is worse than losing the
 * task. Each retryable attempt logs at `debug1`, except the last one (no more attempts left),
 * which logs at `warning` -- so a task that recovers within its attempt budget never produces log
 * noise above debug, and only a task that's about to be given up on raises its voice.
 *
 * A *rejection* (the agent answered, just not with success) and a true *no-response* (nothing came
 * back at all within response_timeout) are handled very differently, because they cost very
 * differently: a rejection is cheap to retry (the agent replied in milliseconds), so this poller
 * spends its whole in-cycle attempt budget on those. A no-response costs a full response_timeout
 * per attempt -- burning all LEGACY_TASK_MAX_PUSH_ATTEMPTS on that would block this whole poll
 * cycle's sweep of every other agent for minutes. So the very first no-response for a task cuts
 * the in-cycle loop short (see legacy_task_attempt_delivery()) and hands the task to
 * legacy_task_retry_list -- a small in-memory list this poller checks at the start of every future
 * cycle, giving the task another shot without blocking the rest of the sweep.
 *
 * Because get_pending_tasks marks a task 'delivered' purely as a side effect of reading it (see
 * above), a push that then fails would otherwise be silently lost forever: nothing else ever
 * offers that task again. legacy_task_retry_list is what keeps a no-response failure from being
 * lost this way -- everything else (a rejection that exhausted its in-cycle attempts, or a
 * permanent failure) is simply logged and dropped: this poller does not report a task's outcome
 * back to the Task Manager in any way, so `tasks.db` has no way to distinguish a task that
 * ultimately failed from one that succeeded -- both stay 'delivered'. This is a deliberate
 * trade-off: simplicity over that distinction, with the manager's own logs as the only
 * observability into a genuine failure.
 *
 * The synchronous per-step ack reuses remoted's own request/response machinery (req_create() /
 * the req_table hash / the per-node condition variable in request.c) directly, through the
 * req_send_and_wait() helper -- not a second local loopback connection to remoted's own request
 * socket, and not a second copy of that hash table.
 */

#include "shared.h"
#include "remoted.h"
#include "remoted_module.h"
#include "agent_metadata_db.h"
#include "wazuhdb_queries_op.h"
#include "version_op.h"
#include "os_net.h"
#include "legacy_task_delivery.h"
#include "http_op.h"
#include "sha1_op.h"

#include <limits.h>

#ifdef WAZUH_UNIT_TESTING
// Remove static qualifier when unit testing
#define STATIC
#else
#define STATIC static
#endif

/* Only remote_upgrade tasks are eligible for legacy delivery; active_response/agent_restart/
 * agent_reload are logged and dropped (they have no legacy delivery path at all). */
#define LEGACY_TASK_TYPE_REMOTE_UPGRADE "remote_upgrade"

/* Agents at or above this version are left alone: their pending tasks are for the manager's
 * future HTTPS control endpoint to serve, not this poller. */
#define LEGACY_TASK_MIN_HTTPS_VERSION "v5.0.0"

/* Fixed at the old default, not configurable: the agent-side 'write' handler
 * (wm_agent_upgrade_com.c, unchanged) only ever accepts one chunk's buffer per call, so this is a
 * property of the existing wire protocol, not a delivery-logic knob. */
#define LEGACY_TASK_WPK_CHUNK_SIZE 32768

/* Location on the manager filesystem where the agent_upgrade module downloads WPK files before
 * creating the task (matches upgrade_dir in the task manager's upgrade subsystem).
 * Duplicated as a plain constant here rather than pulled in from that module's header: this
 * poller only ever consumes a task's payload, it never touches task creation. */
#define LEGACY_TASK_WPK_DEFAULT_PATH "var/upgrade/"

/* --- Manager CA delivery (see legacy_task_deliver_ca()) ---------------------------------------
 *
 * A 5.0 manager is always a fresh install, so a 4.x fleet reaches 5.0 by remote upgrade. The
 * upgraded agent then speaks HTTPS on 1517 but holds no trust anchor, and cannot enrol again to
 * get one: it already has a client.keys identity, so it never sees an enrollment token. This
 * channel is the one way in. It is also a good one -- it is encrypted and integrity-protected
 * with the agent's own key, so the 4.x symmetric-key channel bootstraps the 5.0 asymmetric
 * anchor with no unauthenticated moment and no trust-on-first-use window.
 *
 * The name is the SAME at both ends: the manager reads /etc/wazuh-manager/certs/root-ca.pem and the agent's
 * installer looks for the drop-in at its own etc/certs/root-ca.pem (pkg_installer.sh's
 * DEFAULT_CA_FILE; certs\root-ca.pem on Windows). Keeping it means the agent-side step is a copy
 * rather than a rename, and a hand-staged anchor and a delivered one produce identical layouts. */
#define LEGACY_TASK_CA_FILE_NAME "root-ca.pem"

/* Fallback when remote.https.ca_certificate is unset. The C side leaves it NULL in that case --
 * the default is applied by the C++ module (httpServerConfig.cpp, DEFAULT_CA_CERTIFICATE_PATH), so
 * this poller has to apply the same one rather than read a NULL. Both come from remoted_module.h:
 * they must name the same file, or an agent bootstrapped by upgrade and one bootstrapped from
 * GET /cacerts would end up trusting different anchors. */
#define LEGACY_TASK_CA_DEFAULT_PATH REMOTED_MODULE_DEFAULT_CA_CERTIFICATE_PATH

/* Bound on how large a file this poller will read and push as a CA. A root CA PEM is 1-2 KiB and a
 * bundle of a handful still fits easily; anything at this size is not a CA file and is far more
 * likely to be a misconfiguration pointing at something else entirely. Refused rather than
 * streamed, since the cost lands on the agent's disk and on this thread's sweep of every other
 * agent. */
#define LEGACY_TASK_CA_MAX_BYTES 65536

/* In-cycle push attempts for the CA, deliberately LOWER than LEGACY_TASK_MAX_PUSH_ATTEMPTS.
 *
 * A failed WPK push loses the task -- get_pending_tasks already marked it delivered, so nothing
 * offers it again -- which is what buys that path five attempts. A failed CA push loses nothing:
 * the upgrade proceeds regardless (see the failure policy in legacy_task_deliver_ca()), and the
 * next upgrade attempt sends the CA again. Three is enough to ride out a transient hiccup without
 * spending this cycle's budget on an agent that is not answering. */
#define LEGACY_TASK_CA_MAX_ATTEMPTS 3

/* Target version at or above which the agent will speak HTTPS after the upgrade, and therefore the
 * version at or above which it needs an anchor. Below it -- a 4.13 agent being stepped up to
 * 4.14.x on its way to 5.0 -- there is nothing on the agent that would ever read the file, and
 * nothing that would clean it out of var/incoming either. */
#define LEGACY_TASK_CA_MIN_TARGET_VERSION "v5.0.0"

/* Delay before the very first poll cycle after a remoted (re)start, giving reconnecting agents
 * time to report their version before the poller starts deciding eligibility from stale/absent
 * agent metadata. */
#define LEGACY_TASK_STARTUP_DELAY_SEC 65

/* Fixed cap on in-cycle push attempts per task -- deliberately not configurable. A bounded retry
 * here only smooths over a transient wire hiccup within the few seconds a push takes; if it hasn't
 * recovered by the Nth attempt, retrying more won't help. Keep this a plain counted loop -- never a
 * wait-until-condition loop -- so it can never become unbounded.
 *
 * Only applies to *rejections* (the agent answered, just not with success) -- the very first true
 * no-response cuts this loop short instead of spending it, see legacy_task_attempt_delivery(). A
 * rejection that exhausts every attempt here is simply logged and dropped, never added to
 * legacy_task_retry_list: it already got its full budget of chances this cycle. */
#define LEGACY_TASK_MAX_PUSH_ATTEMPTS 5

/* Bounds for legacy_task_retry_list, the small in-memory list of tasks whose push got no response
 * at all and is deferred to a future poll cycle instead of blocking this one (see the file header
 * comment).
 *
 * Both deliberately mirror the Task Manager's own `max_tasks_per_poll` (100) and `task_ttl` (3600)
 * defaults, and both are duplicated rather than shared: those defaults now live inside
 * libtask_manager.so (taskManagerFacade.hpp), not in a header this daemon could include, and this
 * poller only ever consumes a task's payload -- it never touches the Task Manager's own config.
 * Keeping them equal is a judgement, not a constraint: a retry list longer than one poll's worth of
 * tasks would hold entries the next sweep re-reads anyway, and one older than the TTL would hold
 * tasks the Task Manager has already expired. */
#define LEGACY_TASK_RETRY_LIST_MAX_SIZE 100
#define LEGACY_TASK_RETRY_MAX_AGE_SEC 3600

/* How long one task's delivery to one agent may take in total, every attempt included. Each step
 * waits at most response_timeout, but a package is thousands of 'write' steps and each of them only
 * has to be answered inside that timeout: without a total, one slow agent holds this single poller
 * thread, and every other agent's upgrade, for as long as it likes. A delivery that is over it is
 * handled like an agent that stopped answering: the task goes to legacy_task_retry_list.
 *
 * Half an hour is over fifty times what a package takes on a slow link. Not a setting: a variable
 * only so the unit tests can shrink it. */
#define LEGACY_TASK_DELIVERY_MAX_SEC 1800
STATIC long legacy_task_delivery_max_sec = LEGACY_TASK_DELIVERY_MAX_SEC;

/* A WPK name as a task may carry it: a bare file name, never a path. Same rule as
 * isValidWpkFilename() in remoted_module/src/endpoints/downloadEndpoint.cpp, which serves the same
 * directory to 5.x agents -- keep the two in step. */
#define LEGACY_TASK_WPK_NAME_MAX 255
#define LEGACY_TASK_WPK_EXTENSION ".wpk"

/* The agent's own wm_agent_upgrade_com.c rejects the 'open' step with exactly this text
 * (ERROR_UPGRADES_NOT_ALLOWED) when its agent_upgrade module hasn't finished starting up yet --
 * a transient readiness race right after the agent (re)connects, not a wire/network failure or a
 * bad payload. Matched by text rather than by the wire "error" numeric code: that enum is private
 * to wm_agent_upgrade_com.c, not exposed through any shared header, so there is nothing more
 * structured to key off without introducing a new cross-module dependency for this one check.
 * Keep this in sync with error_messages[ERROR_UPGRADES_NOT_ALLOWED] there if it ever changes. */
#define LEGACY_TASK_AGENT_NOT_READY_MESSAGE "Upgrade module is disabled or not ready yet"

/* Backoff applied once, before the next push attempt, after an 'open' step either rejected
 * specifically with LEGACY_TASK_AGENT_NOT_READY_MESSAGE or answered with a malformed (non-JSON)
 * response -- both observed in practice as early-startup symptoms of the same readiness race (the
 * agent_upgrade module hasn't finished starting up yet), see legacy_task_send_step()'s
 * out_malformed doc comment. Gives the module a real chance to finish starting up instead of
 * burning all LEGACY_TASK_MAX_PUSH_ATTEMPTS back-to-back within the same second. */
#define LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC 15

/* How often the poller drains pending clear_upgrade_result replies -- deliberately much shorter
 * than legacy_task_polling_interval (whose minimum is 300s) and deliberately not configurable.
 * The full task-delivery sweep still only runs once per legacy_task_polling_interval; only the
 * lightweight ack-reply drain runs on this tighter cadence, so an agent's own ack/backoff loop
 * doesn't keep resending for the full, much longer poll interval. */
#define LEGACY_TASK_ACK_DRAIN_INTERVAL_SEC 5

/* Bound on legacy_task_ack_list. Each agent holds at most one slot (acks are deduplicated per
 * agent), so this is only reached when more distinct agents than this ack at once. An ack refused
 * for lack of room loses nothing: a 4.x agent keeps resending its ack on its own backoff until it
 * is answered, so it is simply answered on a later resend. */
#define LEGACY_TASK_ACK_LIST_MAX_SIZE 1024

/* Wait for the agent's answer to clear_upgrade_result, capped by response_timeout. Far shorter
 * than the WPK steps' response_timeout because the agent's work here is a local file delete, and
 * because every second spent waiting is a second this thread is not serving the rest of the
 * fleet. */
#define LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC 10

/* After a clear_upgrade_result that failed (no answer, or a rejection), further acks from that
 * agent are not answered for this long. Without it, an agent that acks and then never answers
 * would cost this thread one LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC every LEGACY_TASK_ACK_DRAIN_INTERVAL_SEC.
 * A 4.x agent waits 300 seconds (its upgrade_wait_start default) before resending, doubling each
 * time, so a genuine agent loses at most one resend to it. */
#define LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC 300

/* One agent awaiting, or recently sent, a clear_upgrade_result reply. `queued` is set while a
 * reply is owed; once taken by the poller it is cleared and `not_before` is the earliest moment a
 * new ack from the same agent is queued again (covering the reply in flight, then the cooldown
 * after a failed reply). A successful reply removes the entry. */
typedef struct {
    char *agent_id;
    bool queued;
    time_t not_before;
} legacy_task_ack_entry_t;

/* Outcome of offering an ack to legacy_task_ack_list. */
typedef enum {
    LEGACY_TASK_ACK_QUEUED,
    LEGACY_TASK_ACK_ALREADY_QUEUED,
    LEGACY_TASK_ACK_COOLING_DOWN,
    LEGACY_TASK_ACK_LIST_FULL
} legacy_task_ack_offer_t;

/* Agents awaiting a clear_upgrade_result reply, in arrival order, one entry per agent.
 * Decouples ack detection -- done inline on a rem_handler worker thread in secure.c, which must
 * stay fast since that fixed-size pool is what dequeues and processes every incoming secure message
 * from every connected agent -- from the reply itself, which needs a blocking round-trip to the
 * agent (req_send_and_wait). This module's own poller thread performs that wait instead, off the
 * shared pool entirely.
 *
 * Bounded three ways, so that acks an agent can send at will cannot grow memory or monopolize the
 * poller thread: one entry per agent however many acks it sends, LEGACY_TASK_ACK_LIST_MAX_SIZE
 * entries in total, and LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC between replies to an agent whose last
 * reply failed. Written by the worker pool and read by the poller, so every access holds
 * legacy_task_ack_mutex; the blocking reply itself runs with the mutex released. */
static legacy_task_ack_entry_t legacy_task_ack_list[LEGACY_TASK_ACK_LIST_MAX_SIZE];
static size_t legacy_task_ack_count = 0;
static pthread_mutex_t legacy_task_ack_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Distinguishes failures a retry can plausibly fix from ones it can't -- see each return site in
 * legacy_task_deliver_remote_upgrade() for the specific reasoning behind its classification. */
typedef enum {
    LEGACY_TASK_PUSH_SUCCESS,
    LEGACY_TASK_PUSH_RETRYABLE,
    LEGACY_TASK_PUSH_PERMANENT
} legacy_task_push_result_t;

/* One task deferred to a future poll cycle because its push got no response at all -- see the
 * file header comment and LEGACY_TASK_RETRY_LIST_MAX_SIZE/LEGACY_TASK_RETRY_MAX_AGE_SEC. Holds the
 * payload serialized to text, so retrying it needs no further Task Manager round trip -- it's
 * re-parsed with cJSON_Parse() each time it's retried. Age is counted from deferred_at, the moment
 * the push got no response, not from the task's creation: a task the Task Manager held for a long
 * time (its agent was disconnected) still gets its full retry window once it's finally read. */
typedef struct {
    char *agent_id;
    char *task_id;
    char *payload_json;
    time_t deferred_at;
    int attempts;
} legacy_task_retry_entry_t;

/* Fixed-capacity, compacted (no gaps) array of pointers -- only ever touched by this module's own
 * poller thread, so no lock is needed. LEGACY_TASK_RETRY_LIST_MAX_SIZE bounds it;
 * legacy_task_retry_list_count tracks how many of the leading slots are actually populated. */
/* Deadlines for the Task Manager round trip. Both are set EXPLICITLY because zero means different
 * things to libcurl: an unset request timeout is "never", while an unset connect timeout is its own
 * 300-second default -- either would let one unanswered poll stall this thread far past its cycle. */
#define LEGACY_TASK_CONNECT_TIMEOUT_MS 2000
#define LEGACY_TASK_REQUEST_TIMEOUT_MS 10000

static legacy_task_retry_entry_t *legacy_task_retry_list[LEGACY_TASK_RETRY_LIST_MAX_SIZE];
static size_t legacy_task_retry_list_count = 0;

STATIC bool legacy_task_agent_is_pre_v5(const char *agent_id, char **out_version) __attribute__((nonnull(1)));
STATIC char *legacy_task_manager_request(const char *route, const char *request_str) __attribute__((nonnull));
STATIC cJSON *legacy_task_get_pending(const char *agent_id) __attribute__((nonnull));
STATIC legacy_task_push_result_t legacy_task_deliver_remote_upgrade(const char *agent_id, const char *task_id, const cJSON *payload_obj, bool is_last_attempt, bool *out_no_response, const struct timespec *started) __attribute__((nonnull(1, 2, 3, 5, 6)));
STATIC legacy_task_push_result_t legacy_task_attempt_delivery(const char *agent_id, const char *task_id, const cJSON *payload_json, bool *out_no_response) __attribute__((nonnull));
STATIC bool legacy_task_send_step(const char *agent_id, const char *target, const char *rest, char **out_message, bool *out_malformed, bool *out_no_response, bool is_last_attempt, int timeout_sec) __attribute__((nonnull(1, 2, 3)));
STATIC bool legacy_task_send_upgrade_step(const char *agent_id, const char *command_name, cJSON *params, char **out_data, bool *out_malformed, bool *out_no_response, bool is_last_attempt) __attribute__((nonnull(1, 2, 3)));
STATIC bool legacy_task_ca_target_speaks_https(const char *wpk_version);
STATIC const char *legacy_task_ca_path(void);
STATIC char *legacy_task_ca_read(unsigned int *out_length) __attribute__((nonnull));
STATIC void legacy_task_ca_truncate(const char *agent_id) __attribute__((nonnull));
STATIC bool legacy_task_ca_push(const char *agent_id, const char *pem, unsigned int length, const char *expected_sha1, bool is_last_attempt, bool *out_no_response) __attribute__((nonnull(1, 2, 4, 6)));
STATIC void legacy_task_deliver_ca(const char *agent_id, const char *task_id, const char *wpk_version) __attribute__((nonnull(1, 2)));
STATIC void legacy_upgrade_poll_cycle(void);
STATIC bool legacy_task_send_clear_upgrade_result(const char *agent_id) __attribute__((nonnull));
STATIC void legacy_task_ack_remove_at(size_t index);
STATIC legacy_task_ack_offer_t legacy_task_ack_offer(const char *agent_id) __attribute__((nonnull));
STATIC char *legacy_task_ack_take_next(void);
STATIC void legacy_task_ack_settle(const char *agent_id, bool replied) __attribute__((nonnull));
STATIC void legacy_task_drain_clear_upgrade_replies(time_t deadline);
STATIC void legacy_task_retry_list_free_entry(legacy_task_retry_entry_t *entry);
STATIC void legacy_task_retry_list_remove_at(size_t index);
STATIC void legacy_task_retry_list_purge_expired(void);
STATIC bool legacy_task_retry_list_contains(const char *task_id) __attribute__((nonnull));
STATIC void legacy_task_retry_list_add(const char *agent_id, const char *task_id, const char *payload_json, time_t deferred_at) __attribute__((nonnull));
STATIC void legacy_task_retry_list_process(char **connected_agent_ids, size_t agent_count);

void legacy_task_delivery_init(void) {
    w_mutex_lock(&legacy_task_ack_mutex);
    while (legacy_task_ack_count > 0) {
        legacy_task_ack_remove_at(0);
    }
    w_mutex_unlock(&legacy_task_ack_mutex);
}

void legacy_task_delivery_teardown(void) {
    w_mutex_lock(&legacy_task_ack_mutex);
    while (legacy_task_ack_count > 0) {
        legacy_task_ack_remove_at(0);
    }
    w_mutex_unlock(&legacy_task_ack_mutex);

    while (legacy_task_retry_list_count > 0) {
        legacy_task_retry_list_remove_at(0);
    }
}

/**
 * @brief Determine whether a connected agent is confirmed to be below v5.0.0.
 *
 * Cache-first (agent_meta_map via agent_meta_snapshot_str, no socket round trip), wazuh-db
 * fallback (wdb_get_agent_info) only on a cache miss. An agent whose version cannot be
 * determined at all is treated the same as one on v5.0.0+: not eligible, left untouched for the
 * HTTPS control endpoint. This check is load-bearing and must run before legacy_task_get_pending()
 * is ever called for the agent -- see the file header comment.
 *
 * @param agent_id Agent identifier.
 * @param out_version On a positive result, set to a caller-owned copy of the resolved version
 * string (must be freed with os_free); left untouched otherwise.
 * @return true if confirmed < v5.0.0, false if unknown or >= v5.0.0.
 */
STATIC bool legacy_task_agent_is_pre_v5(const char *agent_id, char **out_version) {
    char *version = NULL;
    agent_version_check_t result = agent_meta_check_version(agent_id, LEGACY_TASK_MIN_HTTPS_VERSION, &version);

    switch (result) {
        case AGENT_VERSION_CHECK_UNKNOWN:
            mdebug1("legacy_task_delivery: agent '%s' has no known version, skipping this cycle "
                    "(leaving any pending tasks for the HTTPS control endpoint)", agent_id);
            return false;

        case AGENT_VERSION_CHECK_UNPARSEABLE:
            mdebug1("legacy_task_delivery: agent '%s' reported an unparseable version '%s', skipping", agent_id, version);
            os_free(version);
            return false;

        case AGENT_VERSION_CHECK_GE_MIN: {
            char *version_ptr = strchr(version, 'v');
            mdebug2("legacy_task_delivery: agent '%s' is on '%s' (>= %s), skipping",
                    agent_id, version_ptr ? version_ptr : version, LEGACY_TASK_MIN_HTTPS_VERSION);
            os_free(version);
            return false;
        }

        case AGENT_VERSION_CHECK_LT_MIN:
        default:
            if (out_version) {
                *out_version = version;
            } else {
                os_free(version);
            }
            return true;
    }
}

/**
 * @brief POST a pre-serialized request to the Task Manager and return its raw response.
 *
 * The Task Manager serves HTTP/1.1 over its Unix socket now, so this is a libcurl POST rather than
 * the connect/send/recv it used to be over the framed protocol. It deliberately does no JSON
 * parsing and no logging of its own -- the caller wants specific wording and severity when the
 * round trip fails; a refused connection and a timed-out response are folded into the same NULL
 * return, since the caller could not act on that distinction differently anyway.
 *
 * @param route Path on the Task Manager socket.
 * @param request_str Pre-serialized JSON request body.
 * @return Caller-owned response string on success, or NULL when the socket could not be reached,
 *         no response came back, or the answer was not a 2xx.
 */
STATIC char *legacy_task_manager_request(const char *route, const char *request_str) {
    uhttp_options_t options = {0};
    uhttp_result_t result = {0};
    uhttp_client_t *client = NULL;
    char *response = NULL;
    char url[512] = "";
    int rc = 0;

    /* An ABSOLUTE url, not the bare route: libcurl parses it before it consults the socket option,
     * and rejects a path on its own. */
    snprintf(url, sizeof(url), "%s%s", WM_TASK_MODULE_URL, route);

    options.unix_socket_path = WM_TASK_MODULE_SOCK;
    options.url = url;
    options.content_type = "application/json";
    options.connect_timeout_ms = LEGACY_TASK_CONNECT_TIMEOUT_MS;
    options.timeout_ms = LEGACY_TASK_REQUEST_TIMEOUT_MS;

    if (client = uhttp_client_new(&options), !client) {
        return NULL;
    }

    /* One buffer per call rather than a shared one: this runs on the poller thread only, but a
     * static buffer would still have to be sized for the largest fleet-wide response, and the
     * allocation is dwarfed by the round trip. */
    os_calloc(OS_MAXSTR, sizeof(char), response);
    uhttp_client_set_response_buffer(client, response, OS_MAXSTR - 1);

    rc = uhttp_post(client, request_str, strlen(request_str), &result);

    uhttp_client_free(client);

    if (rc != 0) {
        os_free(response);
        return NULL;
    }

    return response;
}

/**
 * @brief Ask the Task Manager for an agent's pending tasks.
 *
 * Read-only client of the existing, unmodified `queue/sockets/task-http.sock` socket
 * (`get_pending_tasks` action). As a side effect of the call (server-side, not something this
 * poller controls), every returned task is marked `delivered` in tasks.db regardless of task
 * type -- callers must only invoke this once the agent has been confirmed eligible (see
 * legacy_task_agent_is_pre_v5()).
 *
 * @param agent_id Agent identifier.
 * @return JSON array of pending tasks (caller must cJSON_Delete), or NULL on any failure.
 */
STATIC cJSON *legacy_task_get_pending(const char *agent_id) {
    cJSON *request = cJSON_CreateObject();
    cJSON_AddStringToObject(request, "agent_id", agent_id);
    char *request_str = cJSON_PrintUnformatted(request);
    cJSON_Delete(request);

    char *response = legacy_task_manager_request("/v1/tasks/pending", request_str);
    os_free(request_str);

    if (!response) {
        mwarn("legacy_task_delivery: could not reach the Task Manager socket '%s' for agent '%s'",
              WM_TASK_MODULE_SOCK, agent_id);
        return NULL;
    }

    cJSON *json_response = cJSON_Parse(response);
    os_free(response);

    if (!json_response) {
        mwarn("legacy_task_delivery: invalid JSON response from the Task Manager for agent '%s'", agent_id);
        return NULL;
    }

    /* No "status" member to check: a non-2xx already came back as NULL from the request helper,
     * so reaching here means the Task Manager answered successfully. */
    cJSON *tasks_json = cJSON_GetObjectItem(json_response, "tasks");
    cJSON *tasks = cJSON_IsArray(tasks_json) ? cJSON_Duplicate(tasks_json, 1) : NULL;

    cJSON_Delete(json_response);

    return tasks;
}

/**
 * @brief Send one wire-protocol step to an agent and wait for its synchronous ack.
 *
 * Builds "<target> <rest>" and hands it to req_send_and_wait(), which frames it exactly like
 * remoted's existing request/ack path (request.c) already does for AR/getconfig/getstats,
 * reusing that same req_table/condvar machinery instead of a second implementation of it.
 *
 * @param agent_id Target agent identifier.
 * @param target Local socket name the agent should forward to ("com" for execd's wcom_dispatch,
 * "upgrade" for the agent_upgrade module's wm_agent_upgrade_process_command).
 * @param rest Command text/JSON to send after target.
 * @param out_message If non-NULL and the agent returned a well-formed JSON response (success or
 * rejection): set to that response's "message" field (caller-owned, must be freed with os_free).
 * Left untouched (not set, not even to NULL) on a send/timeout failure or a malformed response --
 * callers must initialize *out_message themselves before the call.
 * @param out_malformed If non-NULL, set to true when the agent replied but the response wasn't
 * valid JSON -- observed in practice as an early-startup symptom distinct from the structured
 * LEGACY_TASK_AGENT_NOT_READY_MESSAGE rejection: the agent_upgrade module's local socket isn't
 * bound yet, so whatever answers on its behalf doesn't speak the JSON protocol at all. Left
 * untouched (not set to anything, including false) on every other outcome -- callers must
 * initialize *out_malformed themselves before the call.
 * @param out_no_response If non-NULL, set to true when the agent didn't answer at all within
 * response_timeout -- a true no-response, distinct from a fast rejection or malformed response:
 * see legacy_task_attempt_delivery() for why this matters (it cuts the in-cycle retry loop short
 * instead of spending it). Left untouched on every other outcome -- callers must initialize
 * *out_no_response themselves before the call.
 * @param is_last_attempt Whether this is the final push attempt for this task this cycle (see
 * LEGACY_TASK_MAX_PUSH_ATTEMPTS) -- controls the severity of any failure logged here: `debug1`
 * for an attempt that still has budget left to recover on its own, `warning` for the one that
 * doesn't.
 * @param timeout_sec How long to wait for the agent's answer.
 * @return true on a successful ack, false on any send/timeout/error response.
 */
STATIC bool legacy_task_send_step(const char *agent_id, const char *target, const char *rest, char **out_message, bool *out_malformed, bool *out_no_response, bool is_last_attempt, int timeout_sec) {
    size_t payload_len = strlen(target) + 1 + strlen(rest);
    char *payload;
    os_malloc(payload_len + 1, payload);
    snprintf(payload, payload_len + 1, "%s %s", target, rest);

    char *response = NULL;
    int rc = req_send_and_wait(agent_id, payload, payload_len, &response, timeout_sec);
    os_free(payload);

    if (rc != 0 || !response) {
        if (is_last_attempt) {
            mwarn("legacy_task_delivery: agent '%s': no response for step targeting '%s'", agent_id, target);
        } else {
            mdebug1("legacy_task_delivery: agent '%s': no response for step targeting '%s'", agent_id, target);
        }
        if (out_no_response) {
            *out_no_response = true;
        }
        os_free(response);
        return false;
    }

    bool ok = false;

    if (strcmp(target, "com") == 0) {
        // execd's wcom_dispatch speaks plain "ok ..."/"err ..." text, not JSON.
        ok = (strncmp(response, "ok", 2) == 0);
    } else {
        cJSON *json_resp = cJSON_Parse(response);

        if (json_resp) {
            cJSON *error_obj = cJSON_GetObjectItem(json_resp, "error");
            cJSON *message_obj = cJSON_GetObjectItem(json_resp, "message");

            if (cJSON_IsNumber(error_obj) && error_obj->valueint == 0) {
                ok = true;
                if (out_message && cJSON_IsString(message_obj)) {
                    os_strdup(message_obj->valuestring, *out_message);
                }
            } else {
                // Agent-supplied free text: escape CR/LF so it cannot forge lines in the plain-text log.
                char *reason = escape_newlines(cJSON_IsString(message_obj) ? message_obj->valuestring : "unknown error");
                if (is_last_attempt) {
                    mwarn("legacy_task_delivery: agent '%s' rejected step targeting '%s': %s", agent_id, target,
                          reason);
                } else {
                    mdebug1("legacy_task_delivery: agent '%s' rejected step targeting '%s': %s", agent_id, target,
                            reason);
                }
                os_free(reason);
                if (out_message && cJSON_IsString(message_obj)) {
                    os_strdup(message_obj->valuestring, *out_message);
                }
            }

            cJSON_Delete(json_resp);
        } else {
            if (is_last_attempt) {
                mwarn("legacy_task_delivery: agent '%s' returned a malformed response for step targeting '%s'",
                      agent_id, target);
            } else {
                mdebug1("legacy_task_delivery: agent '%s' returned a malformed response for step targeting '%s'",
                        agent_id, target);
            }
            if (out_malformed) {
                *out_malformed = true;
            }
        }
    }

    os_free(response);
    return ok;
}

/**
 * @brief Build, send and parse one "upgrade {...}" JSON command step
 * (open/write/close/sha1/upgrade).
 *
 * @param agent_id Target agent identifier.
 * @param command_name One of open/write/close/sha1/upgrade.
 * @param params Command parameters object; ownership passes in (attached to, and freed with, the
 * wrapping request object built here).
 * @param out_data If non-NULL and the step succeeds, set to the agent's "message" field
 * (caller-owned, must be freed with os_free) -- carries the sha1 or the installer exit code.
 * @param out_malformed Forwarded to legacy_task_send_step() -- see its doc comment.
 * @param out_no_response Forwarded to legacy_task_send_step() -- see its doc comment.
 * @param is_last_attempt Forwarded to legacy_task_send_step() -- see its doc comment.
 * @return true on success.
 */
STATIC bool legacy_task_send_upgrade_step(const char *agent_id, const char *command_name, cJSON *params, char **out_data, bool *out_malformed, bool *out_no_response, bool is_last_attempt) {
    cJSON *cmd = cJSON_CreateObject();
    cJSON_AddStringToObject(cmd, "command", command_name);
    cJSON_AddItemToObject(cmd, "parameters", params);
    char *cmd_str = cJSON_PrintUnformatted(cmd);

    bool ok = legacy_task_send_step(agent_id, "upgrade", cmd_str, out_data, out_malformed, out_no_response, is_last_attempt,
                                    response_timeout);

    os_free(cmd_str);
    cJSON_Delete(cmd);
    return ok;
}

/**
 * @brief Whether the version this upgrade installs will speak HTTPS, and therefore needs an anchor.
 *
 * compare_wazuh_versions() cannot answer this alone: it runs every input through atoi(), so a
 * non-version string silently becomes 0.0.0 and compares BELOW v5.0.0 -- which would skip the CA
 * for exactly the case that most needs it, the custom-WPK path, where the task carries no version
 * at all. So the shape is checked here first and anything unrecognized is treated as "assume 5.x".
 *
 * That is the same conservatism the task manager already applies to a custom upload: it runs the
 * HTTPS delivery gate against v5.0.0 unconditionally, on the grounds that a custom file's NAME
 * cannot be trusted to say what it installs.
 *
 * @param wpk_version The task payload's `wpk_version`; NULL or empty on the custom-WPK path.
 * @return true when the target is >= v5.0.0, or when it cannot be determined.
 */
STATIC bool legacy_task_ca_target_speaks_https(const char *wpk_version) {
    if (!wpk_version || !*wpk_version) {
        return true;
    }

    // "v5.0.0" or "5.0.0": one optional 'v', then a digit. Anything else is not a version string
    // this can reason about, and unknown means send.
    const char *digits = (*wpk_version == 'v' || *wpk_version == 'V') ? wpk_version + 1 : wpk_version;

    if (!isdigit((unsigned char) *digits)) {
        return true;
    }

    return compare_wazuh_versions(wpk_version, LEGACY_TASK_CA_MIN_TARGET_VERSION, true) >= 0;
}

/**
 * @brief The CA file this manager sends: `remote.https.ca_certificate`, or the built-in default.
 *
 * Split from legacy_task_ca_read() so the caller holds a value it can prove is non-NULL without
 * reasoning through an out-parameter: every failure log below names this path, and _merror()
 * carries __attribute__((nonnull)) over its variadic arguments.
 *
 * No longer feeds the read itself (issue #39319): legacy_task_ca_read() asks the C++ module for the
 * certificate instead of opening this file, and the module resolves the very same setting. What is
 * left is the operator-facing half -- naming the file the certificate came from, or should have
 * come from, in every log line below.
 *
 * @return Never NULL.
 */
STATIC const char *legacy_task_ca_path(void) {
    return (logr.https.ca_certificate != NULL && *logr.https.ca_certificate != '\0')
           ? logr.https.ca_certificate
           : LEGACY_TASK_CA_DEFAULT_PATH;
}

/**
 * @brief Get the CA certificate to send, and confirm it is something an agent could actually trust.
 *
 * Does NOT read the file (issue #39319). The bytes come from the C++ module, which hands back the
 * ONE certificate of `remote.https.ca_certificate` that what the HTTPS listener serves CHAINS to
 * (C33: a certificate that merely signs it is not one the agent's TLS could use),
 * re-serialised and with no publication block. That is the whole point: during the overlap of a CA
 * rotation the bundle on disk legitimately holds two certificates (plus the `##` block the
 * `wazuh-manager-certs` tool stamps), and the agent-side installer -- src/init/pkg_installer.sh --
 * REFUSES a `root-ca.pem` drop-in carrying more than one `-----BEGIN CERTIFICATE-----`. Sending the
 * file as it sits would therefore leave every agent upgrading during a rotation with no anchor at
 * all, which is the one outcome this feature exists to prevent.
 *
 * Rejects an answer that carries no complete PEM certificate block, exactly as the file-reading
 * version did -- defence in depth against a truncated or non-certificate payload, from a producer
 * that is not supposed to be able to emit one.
 *
 * @param out_length On success, the byte length pushed to the agent.
 * @return Caller-owned PEM (free with os_free), or NULL. Does not log: the caller wants one message
 * naming the agent as well as the file.
 */
STATIC char *legacy_task_ca_read(unsigned int *out_length) {
    // Same cap and the same one-byte-past-it buffer as when this read the file. One byte PAST the
    // cap is offered on purpose, exactly as before: a certificate that takes precisely the cap
    // cannot be told from one that is larger unless the extra byte is there to come back in. The
    // buffer carries one more byte again, for the NUL terminator the strstr() checks below need.
    char *pem;
    os_calloc(LEGACY_TASK_CA_MAX_BYTES + 2, sizeof(char), pem);

    int written = remoted_module_tls_leaf_signer_pem(pem, LEGACY_TASK_CA_MAX_BYTES + 1);

    if (written <= 0) {
        // 0: the served certificate chains to nothing in the bundle, the certificate it chains to
        // is not an installable anchor (not a CA, or outside its validity window -- issue #39319,
        // C26: a rotation's overlap is exactly where an expired re-issue of the same key still
        // signs the served leaf, and C33: another subject over the same key signs it without being
        // its issuer), there is no servable bundle, or the listener is down. -1: the
        // certificate does not even fit the offered capacity, or the module failed. Nothing to
        // deliver either way, and the caller continues the upgrade without a CA. Never a truncated
        // PEM: the export reports -1 rather than writing a prefix.
        os_free(pem);
        return NULL;
    }

    size_t length = (size_t) written;

    if (length > LEGACY_TASK_CA_MAX_BYTES) {
        // The cap itself, kept where it was: a certificate this size is not a CA, and the caller's
        // error message promises exactly this bound.
        os_free(pem);
        return NULL;
    }

    pem[length] = '\0';

    // BOTH markers, even though these bytes were serialised by OpenSSL two function calls ago. The
    // check is not about distrusting the producer: it is that these bytes are written to the agent's
    // disk and read much later by an installer that pins whatever it finds, so a certificate with no
    // END line -- the truncated anchor this whole path is careful never to leave behind -- must not
    // be able to get past here through any future change to how the PEM is produced.
    //
    // strstr() stops at the first NUL, so a payload with an embedded one fails these tests too. That
    // is correct: it is not a PEM.
    if (length == 0 || !strstr(pem, "-----BEGIN CERTIFICATE-----") ||
        !strstr(pem, "-----END CERTIFICATE-----")) {
        os_free(pem);
        return NULL;
    }

    *out_length = (unsigned int) length;

    return pem;
}

/**
 * @brief Leave a zero-byte file where a partially-written CA would otherwise sit.
 *
 * The 4.x `upgrade` command set has no delete primitive, but `open` in "wb" mode truncates -- so an
 * open/close pair with nothing between it is the cleanup. This matters: a CA cycle that failed
 * after some writes leaves a TRUNCATED PEM, and an installer that pinned one would produce an
 * agent that fails every handshake -- worse than an agent with no anchor at all, which is the very
 * outcome this feature exists to avoid.
 *
 * Best-effort by construction. If the agent is unreachable, these two steps fail too; but then the
 * partial file cannot have been written by a reachable agent either, and the agent-side reader
 * treats a file with no certificate block as absent regardless (see #39071).
 */
STATIC void legacy_task_ca_truncate(const char *agent_id) {
    cJSON *open_params = cJSON_CreateObject();
    cJSON_AddStringToObject(open_params, "mode", "wb");
    cJSON_AddStringToObject(open_params, "file", LEGACY_TASK_CA_FILE_NAME);

    // is_last_attempt=true so a failure here logs at its plain severity rather than debug: there is
    // no further attempt this is making way for.
    if (!legacy_task_send_upgrade_step(agent_id, "open", open_params, NULL, NULL, NULL, true)) {
        mdebug1("legacy_task_delivery: agent '%s': could not truncate a partial '%s' after a failed CA "
                "transfer; the agent-side installer ignores a file with no certificate block",
                agent_id, LEGACY_TASK_CA_FILE_NAME);
        return;
    }

    cJSON *close_params = cJSON_CreateObject();
    cJSON_AddStringToObject(close_params, "file", LEGACY_TASK_CA_FILE_NAME);
    (void) legacy_task_send_upgrade_step(agent_id, "close", close_params, NULL, NULL, NULL, true);
}

/**
 * @brief One open/write/close/sha1 cycle for the CA.
 *
 * Chunked with the same LEGACY_TASK_WPK_CHUNK_SIZE the WPK uses -- not because a CA needs it (a
 * root CA PEM is one chunk many times over) but because the agent-side 'write' handler accepts one
 * buffer per call whatever the payload, so the loop is a property of the wire protocol rather than
 * of the file.
 *
 * @param pem File contents to push.
 * @param length Byte length of @p pem.
 * @param expected_sha1 Digest of @p pem, compared against what the agent reports back.
 * @param is_last_attempt Controls the severity of failures logged by the steps themselves.
 * @param out_no_response Set to true when a step got no answer at all. Always set.
 * @return true when every step acked and the digests matched.
 */
STATIC bool legacy_task_ca_push(const char *agent_id, const char *pem, unsigned int length, const char *expected_sha1, bool is_last_attempt, bool *out_no_response) {
    *out_no_response = false;

    {
        cJSON *params = cJSON_CreateObject();
        cJSON_AddStringToObject(params, "mode", "wb");
        cJSON_AddStringToObject(params, "file", LEGACY_TASK_CA_FILE_NAME);

        if (!legacy_task_send_upgrade_step(agent_id, "open", params, NULL, NULL, out_no_response, is_last_attempt)) {
            return false;
        }
    }

    for (unsigned int offset = 0; offset < length; ) {
        unsigned int chunk = length - offset;

        if (chunk > LEGACY_TASK_WPK_CHUNK_SIZE) {
            chunk = LEGACY_TASK_WPK_CHUNK_SIZE;
        }

        char *base64 = encode_base64((int) chunk, pem + offset);

        if (!base64) {
            merror("legacy_task_delivery: agent '%s': base64 encoding failed writing the CA", agent_id);
            return false;
        }

        cJSON *params = cJSON_CreateObject();
        cJSON_AddStringToObject(params, "buffer", base64);
        cJSON_AddNumberToObject(params, "length", (double) chunk);
        cJSON_AddStringToObject(params, "file", LEGACY_TASK_CA_FILE_NAME);
        os_free(base64);

        if (!legacy_task_send_upgrade_step(agent_id, "write", params, NULL, NULL, out_no_response, is_last_attempt)) {
            return false;
        }

        offset += chunk;
    }

    {
        cJSON *params = cJSON_CreateObject();
        cJSON_AddStringToObject(params, "file", LEGACY_TASK_CA_FILE_NAME);

        if (!legacy_task_send_upgrade_step(agent_id, "close", params, NULL, NULL, out_no_response, is_last_attempt)) {
            return false;
        }
    }

    {
        cJSON *params = cJSON_CreateObject();
        cJSON_AddStringToObject(params, "file", LEGACY_TASK_CA_FILE_NAME);

        char *reported_sha1 = NULL;
        bool ok = legacy_task_send_upgrade_step(agent_id, "sha1", params, &reported_sha1, NULL, out_no_response, is_last_attempt);

        if (!ok) {
            os_free(reported_sha1);
            return false;
        }

        if (!reported_sha1 || strcmp(reported_sha1, expected_sha1) != 0) {
            // Agent-supplied: escape CR/LF so it cannot forge lines in the plain-text log.
            char *got = escape_newlines(reported_sha1 ? reported_sha1 : "(none)");
            if (is_last_attempt) {
                mwarn("legacy_task_delivery: agent '%s': CA sha1 mismatch after transfer (expected '%s', got '%s')",
                      agent_id, expected_sha1, got);
            } else {
                mdebug1("legacy_task_delivery: agent '%s': CA sha1 mismatch after transfer (expected '%s', got '%s')",
                        agent_id, expected_sha1, got);
            }
            os_free(got);
            os_free(reported_sha1);
            return false;
        }

        os_free(reported_sha1);
    }

    return true;
}

/**
 * @brief Push the manager's CA to a pre-v5.0.0 agent, ahead of the `upgrade` command.
 *
 * NEVER fails the upgrade. Every refusal and every failure below logs and returns; the caller sends
 * `upgrade` regardless. An agent off the air is worse than an agent without an anchor, and the
 * agent-side installer makes its own decision from what it finds on disk -- it is the only party
 * that knows the address this agent dials and whether the OS trust store already covers it.
 *
 * That also means this function's outcome is deliberately not folded into
 * legacy_task_push_result_t: a CA hiccup must never re-classify the task as RETRYABLE, which would
 * re-stream the whole WPK (tens of megabytes) to fix a two-kilobyte transfer.
 *
 * @param agent_id Target agent identifier.
 * @param task_id Task identifier, for the log lines only.
 * @param wpk_version The task payload's `wpk_version`; may be NULL.
 */
STATIC void legacy_task_deliver_ca(const char *agent_id, const char *task_id, const char *wpk_version) {
    if (!logr.legacy_ca_delivery) {
        // Before any file read and any wire step: with the option off, this push is byte-for-byte
        // what it was before CA delivery existed.
        mdebug1("legacy_task_delivery: agent '%s': CA delivery is disabled "
                "(<remote><legacy><ca_delivery>), not sending the manager CA for task '%s'",
                agent_id, task_id);
        return;
    }

    // The NULL test is repeated here rather than left to the callee, even though
    // legacy_task_ca_target_speaks_https(NULL) already returns true and this branch is therefore
    // unreachable with a NULL version. _mdebug1() carries __attribute__((nonnull)), which covers
    // its variadic arguments too, so the log below must be provably safe WITHOUT reasoning across
    // a function boundary -- for scan-build, and for the next reader.
    if (wpk_version != NULL && !legacy_task_ca_target_speaks_https(wpk_version)) {
        mdebug1("legacy_task_delivery: agent '%s': task '%s' targets '%s', below %s, so no CA is sent "
                "(nothing on that version would read it)",
                agent_id, task_id, wpk_version, LEGACY_TASK_CA_MIN_TARGET_VERSION);
        return;
    }

    const char *ca_path = legacy_task_ca_path();
    unsigned int ca_length = 0;
    char *pem = legacy_task_ca_read(&ca_length);

    if (!pem) {
        // "no certificate the manager's own certificate chains to" is in this list because, since
        // #39319, it is the case that lands HERE: the module answers 0 for a bundle the served leaf
        // cannot build a chain to, so legacy_task_ca_read() returns NULL before the explicit guard
        // below is ever consulted. Its own, more specific message would otherwise be unreachable in
        // the one situation CA-18 is about, leaving the reason unsaid. The same is true of "not a CA
        // within its validity period" (C26, C33): the module only picks an anchor the leaf CHAINS to
        // and that is ALSO a CA and currently valid, so a bundle whose only signer is an expired
        // re-issue of the same key -- exactly what a rotation's overlap can leave behind -- or one
        // holding that key under another subject answers 0 here too, with no more specific guard
        // below to say why.
        merror("legacy_task_delivery: agent '%s': the configured CA '%s' is missing, unreadable, larger "
               "than %d bytes, carries no certificate, carries no certificate that the certificate "
               "this manager serves chains to, or the one it chains to is not a CA within its "
               "validity period; continuing the upgrade without it, so the agent will come back "
               "unverified",
               agent_id, ca_path, LEGACY_TASK_CA_MAX_BYTES);
        return;
    }

    // Kept although the export above already refuses to produce a certificate the served one does
    // not chain to, so this is redundant by design (02-diseno.md §2.5): it is the guard that
    // states the rule, and it keeps stating it if the export's contract is ever loosened. Only an
    // explicit "does not chain" refuses -- unknown (-1: the listener is down, or the file was
    // unreadable at the last evaluation) proceeds, exactly as GET /cacerts does. Refusing on
    // unknown would turn one transient read failure into a fleet-wide loss of the trust bootstrap.
    if (remoted_module_tls_ca_matches_leaf() == 0) {
        merror("legacy_task_delivery: agent '%s': the certificate this manager serves on the HTTPS "
               "listener does not chain to the configured CA '%s', so it is not sent -- an agent that "
               "pinned it would fail every connection afterwards. Continuing the upgrade without it; fix "
               "the CA and the certificate so they match, then upgrade again",
               agent_id, ca_path);
        os_free(pem);
        return;
    }

    /* Over the BUFFER being pushed, not over the file on disk: hashing the path again would leave a
     * window in which a rotation between the read and the hash produces a digest for bytes the
     * agent never receives, and the sha1 step would then fail for a reason no log could explain.
     *
     * Comparable with what the agent reports: its `sha1` handler runs OS_SHA1_File(..., OS_BINARY),
     * and both are a plain SHA-1 over the raw bytes rendered as lowercase hex. */
    os_sha1 expected_sha1;
    OS_SHA1_Str(pem, (ssize_t) ca_length, expected_sha1);

    mdebug1("legacy_task_delivery: agent '%s': sending the manager CA '%s' (%u bytes, sha1 '%s') as '%s' "
            "for task '%s'", agent_id, ca_path, ca_length, expected_sha1, LEGACY_TASK_CA_FILE_NAME, task_id);

    bool delivered = false;
    bool no_response = false;
    int attempts = 0;

    while (attempts < LEGACY_TASK_CA_MAX_ATTEMPTS && !delivered) {
        attempts++;
        delivered = legacy_task_ca_push(agent_id, pem, ca_length, expected_sha1,
                                        attempts == LEGACY_TASK_CA_MAX_ATTEMPTS, &no_response);

        if (no_response) {
            // Same economics as the WPK loop: a rejection costs milliseconds, a no-response costs a
            // full response_timeout per attempt, and this thread still has every other agent to
            // sweep. One is enough to learn the agent is not answering.
            break;
        }
    }

    os_free(pem);

    if (delivered) {
        minfo("legacy_task_delivery: agent '%s': delivered the manager CA as '%s' for task '%s'; the "
              "agent can verify this manager after the upgrade", agent_id, LEGACY_TASK_CA_FILE_NAME, task_id);
        return;
    }

    // `attempts`, not the cap: a no-response breaks the loop after one try, and reporting three
    // there would send an operator looking for two retries that never happened.
    //
    // Distinct from any WPK failure, and never reported as one -- the upgrade itself is going ahead
    // on the very next step.
    mwarn("legacy_task_delivery: agent '%s': could not deliver the manager CA for task '%s' after %d "
          "attempt(s); continuing the upgrade, so the agent will come back unverified",
          agent_id, task_id, attempts);

    // Whatever bytes reached the agent must not be left where the installer would read them --
    // except when the agent stopped answering, where the truncate steps would only time out too and
    // cost this cycle another two response_timeouts it owes to every other agent in the sweep. An
    // agent that is not answering is also not about to run its installer.
    if (!no_response) {
        legacy_task_ca_truncate(agent_id);
    }
}

/**
 * @brief Run the six-step WPK push (lock_restart / open / write / close / sha1 / upgrade)
 * against one agent for one remote_upgrade task.
 *
 * Sequential, synchronous: each step must ack before the next is sent. Any step failing aborts
 * the whole push, no partial cleanup beyond logging; the caller decides whether the failure
 * classification returned warrants a retry.
 *
 * @param agent_id Target agent identifier.
 * @param task_id Task identifier -- only used for the delivering/delivered log lines, so a log-only
 * postmortem (no access to tasks.db, e.g. after delete_old's retention window) can still tell which
 * task a given push was for.
 * @param payload_obj Parsed task payload: {"wpk_file":...,"wpk_sha1":...,"installer":...}.
 * @param is_last_attempt Whether this is the final push attempt for this task this cycle -- see
 * LEGACY_TASK_MAX_PUSH_ATTEMPTS's doc comment. Only affects the severity of retryable-failure
 * logging; permanent failures always log at `error` regardless, since they're never retried.
 * @param out_no_response Set to true if any of the five *retryable* steps (lock_restart, open,
 * write, close, sha1) got no response at all -- never set for the 'upgrade' step, whose lost ack
 * is always PERMANENT (see that step's own comment) and must never be redirected to
 * legacy_task_retry_list. Left untouched (not set to anything, including false) on every other
 * outcome -- callers must initialize *out_no_response themselves before the call.
 * @return LEGACY_TASK_PUSH_SUCCESS if all six steps succeeded and the reported sha1 matched,
 * otherwise LEGACY_TASK_PUSH_RETRYABLE or LEGACY_TASK_PUSH_PERMANENT depending on the failure.
 */
/**
 * @brief Whether a task's `wpk_file` is a bare WPK file name.
 *
 * Letters, digits, '.', '_' and '-' only, ending in ".wpk", not starting with a dot and at most
 * LEGACY_TASK_WPK_NAME_MAX characters: nothing that could leave LEGACY_TASK_WPK_DEFAULT_PATH, on
 * this host or in the agent's upgrade directory, where the same name is used.
 */
STATIC bool legacy_task_valid_wpk_name(const char *name) {
    static const char allowed[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";
    const size_t extension = sizeof(LEGACY_TASK_WPK_EXTENSION) - 1;
    size_t length = name ? strlen(name) : 0;

    if (length <= extension || length > LEGACY_TASK_WPK_NAME_MAX || name[0] == '.') {
        return false;
    }

    return strspn(name, allowed) == length && strcmp(name + length - extension, LEGACY_TASK_WPK_EXTENSION) == 0;
}

/**
 * @brief Whether a delivery that began at @p start has used up legacy_task_delivery_max_sec.
 *
 * On the monotonic clock: a step of the calendar time neither ends a delivery nor extends it.
 */
STATIC bool legacy_task_delivery_overdue(const struct timespec *start) {
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long)(now.tv_sec - start->tv_sec) >= legacy_task_delivery_max_sec;
}

STATIC legacy_task_push_result_t legacy_task_deliver_remote_upgrade(const char *agent_id, const char *task_id, const cJSON *payload_obj, bool is_last_attempt, bool *out_no_response, const struct timespec *started) {
    cJSON *wpk_file_obj = cJSON_GetObjectItem(payload_obj, "wpk_file");
    cJSON *wpk_sha1_obj = cJSON_GetObjectItem(payload_obj, "wpk_sha1");
    cJSON *installer_obj = cJSON_GetObjectItem(payload_obj, "installer");
    cJSON *wpk_version_obj = cJSON_GetObjectItem(payload_obj, "wpk_version");

    if (!cJSON_IsString(wpk_file_obj) || !cJSON_IsString(wpk_sha1_obj) || !cJSON_IsString(installer_obj)) {
        merror("legacy_task_delivery: agent '%s': invalid or incomplete remote_upgrade payload, not delivered", agent_id);
        // The payload is malformed; retrying won't change what's in it.
        return LEGACY_TASK_PUSH_PERMANENT;
    }

    const char *wpk_file = wpk_file_obj->valuestring;
    const char *wpk_sha1 = wpk_sha1_obj->valuestring;
    const char *installer = installer_obj->valuestring;
    /* NOT part of the validity check above: this field is only consulted to decide whether to send
     * the manager CA, and its absence is a meaningful value there ("unknown, assume 5.x") rather
     * than a malformed payload. The task manager leaves it empty on the custom-WPK path by design,
     * and a task written before this field existed simply has none. */
    const char *wpk_version = cJSON_IsString(wpk_version_obj) ? wpk_version_obj->valuestring : NULL;

    if (!legacy_task_valid_wpk_name(wpk_file)) {
        merror("legacy_task_delivery: agent '%s': the WPK of task '%s' is not a file name ending in '%s', not delivered",
               agent_id, task_id, LEGACY_TASK_WPK_EXTENSION);
        // What the task carries does not change on a retry.
        return LEGACY_TASK_PUSH_PERMANENT;
    }

    // wpk_file is always a bare filename (both the repo-resolved and custom-WPK task-creation
    // paths in wm_agent_upgrade_commands.c only ever emit a basename), so the wire "file" field to
    // the agent and the manager's own local read both resolve it the same way, against this
    // poller's fixed default upgrade path.
    char file_path[PATH_MAX + 1];
    snprintf(file_path, sizeof(file_path), "%s%s", LEGACY_TASK_WPK_DEFAULT_PATH, wpk_file);
    const char *wpk_basename = wpk_file;

    minfo("legacy_task_delivery: delivering remote_upgrade task '%s' to agent '%s' (wpk: '%s')", task_id, agent_id, wpk_file);

    // Step 1: lock_restart (execd, plain-text protocol)
    if (!legacy_task_send_step(agent_id, "com", "lock_restart -1", NULL, NULL, out_no_response, is_last_attempt,
                               response_timeout)) {
        // debug1 while attempts remain, warning on the last one -- retryable, and either a later
        // in-cycle attempt recovers, a no-response defers it to legacy_task_retry_list for a future
        // cycle, or every in-cycle attempt is spent and this poller simply logs and drops it (see
        // the file header comment). Nothing is actually lost yet either way.
        if (is_last_attempt) {
            mwarn("legacy_task_delivery: agent '%s': 'lock_restart' step failed, aborting push", agent_id);
        } else {
            mdebug1("legacy_task_delivery: agent '%s': 'lock_restart' step failed, aborting push", agent_id);
        }
        // Nothing has been sent to the agent yet at this point; a clean retry is safe.
        return LEGACY_TASK_PUSH_RETRYABLE;
    }

    // Step 2: open
    {
        cJSON *params = cJSON_CreateObject();
        cJSON_AddStringToObject(params, "mode", "wb");
        cJSON_AddStringToObject(params, "file", wpk_basename);

        char *reject_message = NULL;
        bool malformed = false;
        bool ok = legacy_task_send_upgrade_step(agent_id, "open", params, &reject_message, &malformed, out_no_response, is_last_attempt);

        if (!ok) {
            // debug1/warning ladder -- see the lock_restart step's comment.
            if (is_last_attempt) {
                mwarn("legacy_task_delivery: agent '%s': 'open' step failed, aborting push", agent_id);
            } else {
                mdebug1("legacy_task_delivery: agent '%s': 'open' step failed, aborting push", agent_id);
            }

            bool is_not_ready = (reject_message && strcmp(reject_message, LEGACY_TASK_AGENT_NOT_READY_MESSAGE) == 0);

            if (!is_last_attempt && (is_not_ready || malformed)) {
                // A readiness race, not a wire failure -- give the agent's agent_upgrade module a
                // real chance to finish starting up before the next attempt instead of retrying
                // immediately, see LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC's doc comment. Skipped
                // on the last attempt: there is no next attempt left to back off for.
                mdebug1("legacy_task_delivery: agent '%s': 'open' %s, backing off %ds before the next attempt",
                        agent_id, is_not_ready ? "rejected as not ready yet" : "answered with a malformed response",
                        LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC);
                sleep(LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC);
            }

            os_free(reject_message);
            // Same as lock_restart: no partial state on the agent side yet.
            return LEGACY_TASK_PUSH_RETRYABLE;
        }

        os_free(reject_message);
    }

    // Step 3: write, chunked at a fixed 32KB (LEGACY_TASK_WPK_CHUNK_SIZE) -- a wire-protocol
    // property, not a config option; see the file header/macro comment.
    {
        FILE *file = wfopen(file_path, "rb");

        if (!file) {
            merror("legacy_task_delivery: agent '%s': cannot open local WPK file '%s': %s",
                   agent_id, file_path, strerror(errno));
            // A manager-local filesystem problem (missing/unreadable file on this host), not a
            // wire issue -- retrying the network push again does nothing to fix it.
            return LEGACY_TASK_PUSH_PERMANENT;
        }

        char chunk[LEGACY_TASK_WPK_CHUNK_SIZE];
        size_t bytes_read;
        bool write_ok = true;

        while ((bytes_read = fread(chunk, 1, sizeof(chunk), file)) > 0) {
            if (legacy_task_delivery_overdue(started)) {
                // The clock is the delivery's, not this attempt's: an earlier attempt that was
                // rejected after a long transfer has already spent part of it. Every step so far
                // was answered, each inside its timeout, and the package is still not through: treated as an agent that stopped answering, so the caller defers the
                // task instead of holding the other agents back.
                mwarn("legacy_task_delivery: agent '%s': the transfer of '%s' took over %ld seconds, deferring it",
                      agent_id, wpk_file, legacy_task_delivery_max_sec);
                fclose(file);
                if (out_no_response) {
                    *out_no_response = true;
                }
                return LEGACY_TASK_PUSH_RETRYABLE;
            }

            char *base64 = encode_base64((int)bytes_read, chunk);

            if (!base64) {
                // A local encoding failure (e.g. OOM), not a network condition a retry addresses.
                merror("legacy_task_delivery: agent '%s': base64 encoding failed writing '%s'", agent_id, wpk_file);
                fclose(file);
                return LEGACY_TASK_PUSH_PERMANENT;
            }

            cJSON *params = cJSON_CreateObject();
            cJSON_AddStringToObject(params, "buffer", base64);
            cJSON_AddNumberToObject(params, "length", (double)bytes_read);
            cJSON_AddStringToObject(params, "file", wpk_basename);
            os_free(base64);

            write_ok = legacy_task_send_upgrade_step(agent_id, "write", params, NULL, NULL, out_no_response, is_last_attempt);

            if (!write_ok) {
                break;
            }
        }

        fclose(file);

        if (!write_ok) {
            // debug1/warning ladder -- see the lock_restart step's comment.
            if (is_last_attempt) {
                mwarn("legacy_task_delivery: agent '%s': 'write' step failed, aborting push", agent_id);
            } else {
                mdebug1("legacy_task_delivery: agent '%s': 'write' step failed, aborting push", agent_id);
            }
            // 'open' is always called in "wb" mode, which truncates/restarts the file fresh on
            // the agent side, so a full retry from the top safely discards whatever partial
            // bytes made it through before a disconnect.
            return LEGACY_TASK_PUSH_RETRYABLE;
        }
    }

    // Step 4: close
    {
        cJSON *params = cJSON_CreateObject();
        cJSON_AddStringToObject(params, "file", wpk_basename);

        if (!legacy_task_send_upgrade_step(agent_id, "close", params, NULL, NULL, out_no_response, is_last_attempt)) {
            // debug1/warning ladder -- see the lock_restart step's comment.
            if (is_last_attempt) {
                mwarn("legacy_task_delivery: agent '%s': 'close' step failed, aborting push", agent_id);
            } else {
                mdebug1("legacy_task_delivery: agent '%s': 'close' step failed, aborting push", agent_id);
            }
            // Same reasoning as 'write': a fresh retry re-opens in "wb" mode and starts clean.
            return LEGACY_TASK_PUSH_RETRYABLE;
        }
    }

    // Step 5: sha1 -- compare the agent-reported hash against the expected one
    {
        cJSON *params = cJSON_CreateObject();
        cJSON_AddStringToObject(params, "file", wpk_basename);

        char *reported_sha1 = NULL;
        bool ok = legacy_task_send_upgrade_step(agent_id, "sha1", params, &reported_sha1, NULL, out_no_response, is_last_attempt);

        if (!ok) {
            // debug1/warning ladder -- see the lock_restart step's comment.
            if (is_last_attempt) {
                mwarn("legacy_task_delivery: agent '%s': 'sha1' step failed, aborting push", agent_id);
            } else {
                mdebug1("legacy_task_delivery: agent '%s': 'sha1' step failed, aborting push", agent_id);
            }
            os_free(reported_sha1);
            // Transient wire issue; a fresh transfer attempt is a reasonable next step.
            return LEGACY_TASK_PUSH_RETRYABLE;
        }

        if (!reported_sha1 || strcmp(reported_sha1, wpk_sha1) != 0) {
            // debug1/warning ladder -- see the lock_restart step's comment.
            // Agent-supplied: escape CR/LF so it cannot forge lines in the plain-text log.
            char *got = escape_newlines(reported_sha1 ? reported_sha1 : "(none)");
            if (is_last_attempt) {
                mwarn("legacy_task_delivery: agent '%s': sha1 mismatch after transfer (expected '%s', got '%s'), aborting",
                       agent_id, wpk_sha1, got);
            } else {
                mdebug1("legacy_task_delivery: agent '%s': sha1 mismatch after transfer (expected '%s', got '%s'), aborting",
                        agent_id, wpk_sha1, got);
            }
            os_free(got);
            os_free(reported_sha1);
            // Most likely one-off corruption in transit; a fresh transfer is likely to match.
            return LEGACY_TASK_PUSH_RETRYABLE;
        }

        os_free(reported_sha1);
    }

    // Step 5b: the manager CA.
    //
    // HERE, and not before the WPK, for two reasons. A CA failure must not re-classify the task as
    // RETRYABLE -- the caller retries the WHOLE push from lock_restart, so a two-kilobyte hiccup
    // sitting earlier in the sequence would re-stream the entire package. And the agent tracks
    // exactly one open file (a static path in wm_agent_upgrade_com.c), so going second bounds how
    // long a partially-written CA can sit on disk to the gap before the very next step.
    //
    // Its outcome is deliberately discarded: whatever happened, `upgrade` is issued below. See
    // legacy_task_deliver_ca() for why an agent off the air is worse than an unverified one.
    legacy_task_deliver_ca(agent_id, task_id, wpk_version);

    // Step 6: upgrade
    {
        cJSON *params = cJSON_CreateObject();
        cJSON_AddStringToObject(params, "file", wpk_basename);
        cJSON_AddStringToObject(params, "installer", installer);

        char *exit_status = NULL;
        // out_no_response deliberately not forwarded here (passed NULL instead): this step is
        // always PERMANENT on failure, ack lost or not, and must never be redirected to
        // legacy_task_retry_list -- see this function's own doc comment.
        bool ok = legacy_task_send_upgrade_step(agent_id, "upgrade", params, &exit_status, NULL, NULL, is_last_attempt);

        if (!ok) {
            // Always ERROR, regardless of is_last_attempt: this is classified PERMANENT below and
            // never retried, so there is no "attempts remaining" to soften the severity for.
            merror("legacy_task_delivery: agent '%s': 'upgrade' step failed", agent_id);
            os_free(exit_status);
            // Unlike the earlier steps' ack loss, we cannot tell whether the agent already
            // started running the installer before this ack was lost. Blindly retrying risks
            // triggering the installer a second time, which is worse than losing this one task.
            return LEGACY_TASK_PUSH_PERMANENT;
        }

        if (!exit_status || strncmp("0", exit_status, 1) != 0) {
            // Agent-supplied: escape CR/LF so it cannot forge lines in the plain-text log.
            char *status = escape_newlines(exit_status ? exit_status : "unknown");
            merror("legacy_task_delivery: agent '%s': installer script failed (exit status: %s)",
                   agent_id, status);
            os_free(status);
            os_free(exit_status);
            // The agent ran the installer and it affirmatively reported failure (bad package,
            // wrong arch, disk full, etc.) -- retrying the identical WPK will fail the same way.
            return LEGACY_TASK_PUSH_PERMANENT;
        }

        os_free(exit_status);
    }

    minfo("legacy_task_delivery: successfully delivered remote_upgrade task '%s' to agent '%s' (wpk: '%s')", task_id, agent_id, wpk_file);
    return LEGACY_TASK_PUSH_SUCCESS;
}

/**
 * @brief Attempt one task's delivery, spending up to LEGACY_TASK_MAX_PUSH_ATTEMPTS in-memory
 * retries on *rejections*, but breaking out the first time an attempt gets no response at all.
 *
 * A rejection is cheap to retry (the agent answered in milliseconds); a no-response costs a full
 * response_timeout per attempt, so spending the whole attempt budget on it would block this poll
 * cycle's sweep of every other agent for minutes (see the file header comment). The caller is
 * expected to add the task to legacy_task_retry_list when this returns with *out_no_response set,
 * instead of treating it the same as an exhausted-rejection RETRYABLE result.
 *
 * @param agent_id Target agent identifier.
 * @param task_id Task identifier (only used for the "giving up" log line).
 * @param payload_json Parsed task payload, forwarded to legacy_task_deliver_remote_upgrade().
 * @param out_no_response Set to true if the loop broke early due to a true no-response failure;
 * set to false otherwise. Always set (unlike the lower-level functions' out params).
 * @return The push result from the last attempt made.
 */
STATIC legacy_task_push_result_t legacy_task_attempt_delivery(const char *agent_id, const char *task_id, const cJSON *payload_json, bool *out_no_response) {
    legacy_task_push_result_t push_result = LEGACY_TASK_PUSH_RETRYABLE;
    int attempt;
    struct timespec started;

    clock_gettime(CLOCK_MONOTONIC, &started);
    *out_no_response = false;

    for (attempt = 1;
         attempt <= LEGACY_TASK_MAX_PUSH_ATTEMPTS && push_result == LEGACY_TASK_PUSH_RETRYABLE;
         attempt++) {
        bool is_last_attempt = (attempt == LEGACY_TASK_MAX_PUSH_ATTEMPTS);
        bool no_response = false;

        push_result = legacy_task_deliver_remote_upgrade(agent_id, task_id, payload_json, is_last_attempt, &no_response, &started);

        if (no_response) {
            *out_no_response = true;
            break;
        }

        if (push_result == LEGACY_TASK_PUSH_RETRYABLE && !is_last_attempt && legacy_task_delivery_overdue(&started)) {
            // The total covers every attempt: no new one starts once it is spent.
            mwarn("legacy_task_delivery: agent '%s': task '%s' took over %ld seconds, deferring it",
                  agent_id, task_id, legacy_task_delivery_max_sec);
            *out_no_response = true;
            break;
        }
    }

    if (push_result == LEGACY_TASK_PUSH_RETRYABLE && !*out_no_response) {
        // Every in-cycle attempt this poller is willing to spend on this task is now spent on
        // rejections -- this poller does not report a task's outcome anywhere (see the file
        // header comment), so this is simply the final word on it in the log.
        mwarn("legacy_task_delivery: agent '%s': task '%s' did not succeed after %d attempt(s) of "
              "rejections, giving up", agent_id, task_id, LEGACY_TASK_MAX_PUSH_ATTEMPTS);
    }

    return push_result;
}

/**
 * @brief Send `clear_upgrade_result` to an agent over the existing upgrade command channel.
 *
 * This is what stops the agent's ack retry loop
 * (wm_agent_upgrade_check_status(), agent-side, unmodified): on receipt it deletes its local
 * `upgrade_result` file and the loop exits.
 *
 * Waits at most LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC (or response_timeout, if lower) for the answer,
 * not the full response_timeout the WPK steps get -- see LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC.
 *
 * @param agent_id Target agent identifier.
 * @return true if the agent acknowledged the command.
 */
STATIC bool legacy_task_send_clear_upgrade_result(const char *agent_id) {
    int timeout_sec = response_timeout < LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC ? response_timeout
                                                                            : LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC;

    // Not part of the push-attempt retry loop -- always pass true so a failure here keeps logging
    // at its usual severity regardless of any in-progress task delivery.
    if (!legacy_task_send_step(agent_id, "upgrade", "{\"command\":\"clear_upgrade_result\",\"parameters\":{}}",
                               NULL, NULL, NULL, true, timeout_sec)) {
        mwarn("legacy_task_delivery: agent '%s': failed to deliver 'clear_upgrade_result', "
              "the agent may keep resending its upgrade acknowledgment", agent_id);
        return false;
    }

    return true;
}

/**
 * @brief Remove the entry at the given index from legacy_task_ack_list, keeping it gap-free and
 * in arrival order. Caller holds legacy_task_ack_mutex.
 *
 * @param index Index to remove; must be < legacy_task_ack_count.
 */
STATIC void legacy_task_ack_remove_at(size_t index) {
    os_free(legacy_task_ack_list[index].agent_id);

    for (size_t i = index; i + 1 < legacy_task_ack_count; i++) {
        legacy_task_ack_list[i] = legacy_task_ack_list[i + 1];
    }

    legacy_task_ack_count--;
    memset(&legacy_task_ack_list[legacy_task_ack_count], 0, sizeof(legacy_task_ack_entry_t));
}

/**
 * @brief Queue a clear_upgrade_result reply for an agent, unless one is already owed, the agent is
 * cooling down after a failed reply, or the list is full.
 *
 * Runs on a rem_handler worker thread: a linear scan of at most LEGACY_TASK_ACK_LIST_MAX_SIZE short
 * strings under the mutex, never anything that blocks.
 *
 * @param agent_id Agent identifier (copied).
 * @return What happened to the ack.
 */
STATIC legacy_task_ack_offer_t legacy_task_ack_offer(const char *agent_id) {
    legacy_task_ack_offer_t result = LEGACY_TASK_ACK_QUEUED;
    time_t now = time(0);

    w_mutex_lock(&legacy_task_ack_mutex);

    size_t i = 0;
    while (i < legacy_task_ack_count && strcmp(legacy_task_ack_list[i].agent_id, agent_id) != 0) {
        i++;
    }

    if (i < legacy_task_ack_count) {
        legacy_task_ack_entry_t *entry = &legacy_task_ack_list[i];

        if (entry->queued) {
            result = LEGACY_TASK_ACK_ALREADY_QUEUED;
        } else if (now < entry->not_before) {
            result = LEGACY_TASK_ACK_COOLING_DOWN;
        } else {
            entry->queued = true;
        }
    } else if (legacy_task_ack_count >= LEGACY_TASK_ACK_LIST_MAX_SIZE) {
        result = LEGACY_TASK_ACK_LIST_FULL;
    } else {
        legacy_task_ack_entry_t *entry = &legacy_task_ack_list[legacy_task_ack_count++];
        os_strdup(agent_id, entry->agent_id);
        entry->queued = true;
        entry->not_before = 0;
    }

    w_mutex_unlock(&legacy_task_ack_mutex);

    return result;
}

/**
 * @brief Take the oldest agent still owed a reply, marking it in flight.
 *
 * Also drops every entry whose cooldown has ended, so that slots held by agents that went quiet
 * are given back. The taken entry stays in the list, not queued, with a not_before past the end of
 * the reply's wait: an ack that arrives while the reply is in flight is not queued a second time.
 * legacy_task_ack_settle() decides what happens to it once the reply is over.
 *
 * @return Caller-owned copy of the agent ID, or NULL if no reply is owed.
 */
STATIC char *legacy_task_ack_take_next(void) {
    char *agent_id = NULL;
    time_t now = time(0);

    w_mutex_lock(&legacy_task_ack_mutex);

    for (size_t i = 0; i < legacy_task_ack_count; /* no increment: removal shifts i's slot */) {
        legacy_task_ack_entry_t *entry = &legacy_task_ack_list[i];

        if (!entry->queued && now >= entry->not_before) {
            legacy_task_ack_remove_at(i);
        } else if (entry->queued && !agent_id) {
            entry->queued = false;
            entry->not_before = now + LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC + LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC;
            os_strdup(entry->agent_id, agent_id);
            i++;
        } else {
            i++;
        }
    }

    w_mutex_unlock(&legacy_task_ack_mutex);

    return agent_id;
}

/**
 * @brief Record the outcome of a reply taken with legacy_task_ack_take_next().
 *
 * A successful reply removes the entry: the agent has deleted its result file and stops acking.
 * A failed one keeps it for LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC, during which further acks from the
 * agent are not answered.
 *
 * @param agent_id Agent the reply was sent to.
 * @param replied Whether the agent acknowledged clear_upgrade_result.
 */
STATIC void legacy_task_ack_settle(const char *agent_id, bool replied) {
    w_mutex_lock(&legacy_task_ack_mutex);

    for (size_t i = 0; i < legacy_task_ack_count; i++) {
        if (strcmp(legacy_task_ack_list[i].agent_id, agent_id) == 0) {
            if (replied) {
                legacy_task_ack_remove_at(i);
            } else {
                legacy_task_ack_list[i].not_before = time(0) + LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC;
            }
            break;
        }
    }

    w_mutex_unlock(&legacy_task_ack_mutex);
}

/**
 * @brief Free one legacy_task_retry_list entry (its owned strings and the struct itself).
 */
STATIC void legacy_task_retry_list_free_entry(legacy_task_retry_entry_t *entry) {
    if (entry) {
        os_free(entry->agent_id);
        os_free(entry->task_id);
        os_free(entry->payload_json);
        os_free(entry);
    }
}

/**
 * @brief Remove the entry at the given index from legacy_task_retry_list, freeing it and shifting
 * every later entry down by one slot to keep the array gap-free.
 *
 * @param index Index to remove; must be < legacy_task_retry_list_count.
 */
STATIC void legacy_task_retry_list_remove_at(size_t index) {
    legacy_task_retry_list_free_entry(legacy_task_retry_list[index]);

    for (size_t i = index; i + 1 < legacy_task_retry_list_count; i++) {
        legacy_task_retry_list[i] = legacy_task_retry_list[i + 1];
    }

    legacy_task_retry_list_count--;
    legacy_task_retry_list[legacy_task_retry_list_count] = NULL;
}

/**
 * @brief Discard every legacy_task_retry_list entry older than LEGACY_TASK_RETRY_MAX_AGE_SEC.
 *
 * Run once at the start of every poll cycle, before retrying anything in the list -- without
 * this, a task for an agent that never comes back ready would be retried forever.
 */
STATIC void legacy_task_retry_list_purge_expired(void) {
    time_t now = time(0);

    for (size_t i = 0; i < legacy_task_retry_list_count; /* no increment: removal shifts i's slot */) {
        if (now - legacy_task_retry_list[i]->deferred_at > LEGACY_TASK_RETRY_MAX_AGE_SEC) {
            mdebug1("legacy_task_delivery: agent '%s': task '%s' dropped from the retry list, "
                    "older than %ds", legacy_task_retry_list[i]->agent_id,
                    legacy_task_retry_list[i]->task_id, LEGACY_TASK_RETRY_MAX_AGE_SEC);
            legacy_task_retry_list_remove_at(i);
        } else {
            i++;
        }
    }
}

/**
 * @brief Check whether a task_id is already present in legacy_task_retry_list.
 */
STATIC bool legacy_task_retry_list_contains(const char *task_id) {
    for (size_t i = 0; i < legacy_task_retry_list_count; i++) {
        if (strcmp(legacy_task_retry_list[i]->task_id, task_id) == 0) {
            return true;
        }
    }

    return false;
}

/**
 * @brief Add a task to legacy_task_retry_list, to be retried on a future poll cycle.
 *
 * No-op (with a debug log) if task_id is already present -- get_pending_tasks can never return
 * the same task_id twice (it's already 'delivered' after the first read), but a reordering could
 * still hand this function the same task twice within unusual call patterns, and a silent
 * duplicate would otherwise retry it twice per cycle. If the list is already at
 * LEGACY_TASK_RETRY_LIST_MAX_SIZE, the single oldest entry (by deferred_at) is evicted first to
 * make room -- an unbounded list is worse than losing the oldest, presumably least likely to still
 * matter, entry.
 *
 * @param agent_id Agent identifier.
 * @param task_id Task identifier.
 * @param payload_json The task's payload serialized to text (copied).
 * @param deferred_at When the push got no response -- the moment this entry's retry window starts.
 */
STATIC void legacy_task_retry_list_add(const char *agent_id, const char *task_id, const char *payload_json, time_t deferred_at) {
    if (legacy_task_retry_list_contains(task_id)) {
        mdebug1("legacy_task_delivery: agent '%s': task '%s' is already in the retry list, not duplicating",
                agent_id, task_id);
        return;
    }

    if (legacy_task_retry_list_count >= LEGACY_TASK_RETRY_LIST_MAX_SIZE) {
        size_t oldest = 0;

        for (size_t i = 1; i < legacy_task_retry_list_count; i++) {
            if (legacy_task_retry_list[i]->deferred_at < legacy_task_retry_list[oldest]->deferred_at) {
                oldest = i;
            }
        }

        mwarn("legacy_task_delivery: retry list full (%d entries), dropping oldest task '%s' for "
              "agent '%s' to make room for task '%s' for agent '%s'", LEGACY_TASK_RETRY_LIST_MAX_SIZE,
              legacy_task_retry_list[oldest]->task_id, legacy_task_retry_list[oldest]->agent_id,
              task_id, agent_id);
        legacy_task_retry_list_remove_at(oldest);
    }

    legacy_task_retry_entry_t *entry;
    os_calloc(1, sizeof(legacy_task_retry_entry_t), entry);
    os_strdup(agent_id, entry->agent_id);
    os_strdup(task_id, entry->task_id);
    os_strdup(payload_json, entry->payload_json);
    entry->deferred_at = deferred_at;
    entry->attempts = 1;

    legacy_task_retry_list[legacy_task_retry_list_count++] = entry;

    mdebug1("legacy_task_delivery: agent '%s': task '%s' added to the retry list for a future poll cycle",
            agent_id, task_id);
}

/**
 * @brief Retry every legacy_task_retry_list entry whose agent is currently connected and still
 * confirmed below v5.0.0.
 *
 * Called once at the start of every poll cycle, before the normal get_pending_tasks sweep --
 * LEGACY_TASK_RETRY_LIST_MAX_SIZE bounds this to a small, cheap scan. An entry whose agent isn't
 * connected right now, or whose version no longer gates it in, is simply left in the list for a
 * later cycle to try again; only LEGACY_TASK_RETRY_MAX_AGE_SEC ever retires one.
 *
 * @param connected_agent_ids Agent IDs from this cycle's connected-agent snapshot.
 * @param agent_count Number of entries in connected_agent_ids.
 */
STATIC void legacy_task_retry_list_process(char **connected_agent_ids, size_t agent_count) {
    for (size_t i = 0; i < legacy_task_retry_list_count; /* conditional increment below */) {
        legacy_task_retry_entry_t *entry = legacy_task_retry_list[i];
        bool agent_connected = false;

        for (size_t j = 0; j < agent_count; j++) {
            if (strcmp(connected_agent_ids[j], entry->agent_id) == 0) {
                agent_connected = true;
                break;
            }
        }

        if (!agent_connected) {
            i++;
            continue;
        }

        // Re-gate on version, exactly as the normal sweep does before delivering anything: an
        // entry can sit here for up to LEGACY_TASK_RETRY_MAX_AGE_SEC, long enough for the agent to
        // reach v5.0.0 by some other route and reconnect, and a >= v5.0.0 agent must never be sent
        // legacy push steps. Left in the list rather than dropped, since this also covers an agent
        // whose version simply isn't known yet; the age bound is what eventually retires it.
        if (!legacy_task_agent_is_pre_v5(entry->agent_id, NULL)) {
            i++;
            continue;
        }

        cJSON *payload_json = cJSON_Parse(entry->payload_json);

        if (!payload_json) {
            // Can't happen in practice (this string came from a successful cJSON_Parse the first
            // time this task was seen), but a corrupted entry here must not be retried forever.
            merror("legacy_task_delivery: agent '%s': task '%s' has an unparsable payload in the "
                   "retry list, dropping it", entry->agent_id, entry->task_id);
            legacy_task_retry_list_remove_at(i);
            continue;
        }

        entry->attempts++;
        mdebug1("legacy_task_delivery: agent '%s': retrying task '%s' from the retry list (attempt %d)",
                entry->agent_id, entry->task_id, entry->attempts);

        bool no_response = false;
        legacy_task_push_result_t push_result = legacy_task_attempt_delivery(entry->agent_id, entry->task_id,
                                                                              payload_json, &no_response);
        cJSON_Delete(payload_json);

        if (no_response) {
            // Still no response; leave it in the list (attempts already incremented above) for a
            // future cycle. Don't advance i: the array didn't shift.
            i++;
        } else {
            // Success, a rejection that exhausted its in-cycle budget, or a permanent failure --
            // either way this poller is done with it (see the file header comment on why nothing
            // gets reported anywhere for any of these three outcomes).
            (void) push_result;
            legacy_task_retry_list_remove_at(i);
        }
    }
}

/**
 * @brief One full poll cycle: snapshot the connected-agent set, version-gate each one, and
 * deliver eligible remote_upgrade tasks.
 */
STATIC void legacy_upgrade_poll_cycle(void) {
    char **agent_ids = NULL;
    size_t agent_count = 0;

    key_lock_read();
    os_calloc(keys.keysize + 1, sizeof(char *), agent_ids);
    for (unsigned int i = 0; i < keys.keysize; i++) {
        if (keys.keyentries[i]->sock >= 0 && keys.keyentries[i]->id) {
            os_strdup(keys.keyentries[i]->id, agent_ids[agent_count]);
            agent_count++;
        }
    }
    key_unlock();

    mdebug2("legacy_task_delivery: checking %zu connected agent(s)", agent_count);

    legacy_task_retry_list_purge_expired();
    legacy_task_retry_list_process(agent_ids, agent_count);

    for (size_t i = 0; i < agent_count; i++) {
        const char *agent_id = agent_ids[i];
        char *version = NULL;

        if (!legacy_task_agent_is_pre_v5(agent_id, &version)) {
            continue;
        }

        mdebug2("legacy_task_delivery: agent '%s' (version '%s') is eligible, retrieving pending tasks", agent_id, version);
        os_free(version);

        cJSON *tasks = legacy_task_get_pending(agent_id);

        if (!tasks) {
            continue;
        }

        cJSON *task = NULL;
        cJSON_ArrayForEach(task, tasks) {
            cJSON *task_type_obj = cJSON_GetObjectItem(task, "task_type");
            cJSON *task_id_obj = cJSON_GetObjectItem(task, "task_id");
            cJSON *payload_obj = cJSON_GetObjectItem(task, "payload");

            const char *task_type = cJSON_IsString(task_type_obj) ? task_type_obj->valuestring : NULL;
            bool has_task_id = cJSON_IsString(task_id_obj);
            const char *task_id = has_task_id ? task_id_obj->valuestring : "unknown";

            if (!task_type || strcmp(task_type, LEGACY_TASK_TYPE_REMOTE_UPGRADE) != 0) {
                minfo("legacy_task_delivery: task type '%s' not supported for legacy agents, not delivered "
                      "(task '%s', agent '%s')", task_type ? task_type : "unknown", task_id, agent_id);
                // Never reintroduced later: a pre-v5.0.0 agent has no legacy delivery path at all
                // for any task type other than remote_upgrade (see the file header comment), so
                // retrying would hit the exact same rejection. Just logged, not added to
                // legacy_task_retry_list.
                continue;
            }

            // The Task Manager stores the payload as text but hands it back as the JSON object the
            // producer created (apiHandlers.cpp, takePendingAgentTasks), nested in the task -- not
            // as a string carrying that object.
            if (!cJSON_IsObject(payload_obj)) {
                merror("legacy_task_delivery: task '%s' for agent '%s' has an invalid payload, not delivered", task_id, agent_id);
                // The payload shape is wrong regardless of how many times it's read -- logged, not retried.
                continue;
            }

            cJSON *payload_json = cJSON_Duplicate(payload_obj, 1);

            if (!payload_json) {
                merror("legacy_task_delivery: task '%s' for agent '%s': could not copy the payload, not delivered", task_id, agent_id);
                continue;
            }

            bool no_response = false;
            legacy_task_attempt_delivery(agent_id, task_id, payload_json, &no_response);

            if (no_response) {
                if (has_task_id) {
                    char *payload_str = cJSON_PrintUnformatted(payload_json);

                    if (payload_str) {
                        legacy_task_retry_list_add(agent_id, task_id, payload_str, time(0));
                        os_free(payload_str);
                    } else {
                        merror("legacy_task_delivery: agent '%s': task '%s' got no response but its payload "
                               "could not be serialized for the retry list -- it will not be retried", agent_id, task_id);
                    }
                } else {
                    // Can't be keyed into legacy_task_retry_list without a task_id. This task is
                    // already 'delivered' in tasks.db (get_pending_tasks's own side effect) and
                    // will now never be offered again -- loud on purpose, since silently dropping
                    // it here would reopen the exact "delivered but lost forever" bug this whole
                    // poller exists to close, just for this one edge case.
                    merror("legacy_task_delivery: agent '%s': a remote_upgrade task got no response "
                           "but has no 'task_id', cannot add it to the retry list -- it will not be "
                           "retried", agent_id);
                }
            }
            // Success, a rejection that exhausted its in-cycle attempt budget (already logged
            // inside legacy_task_attempt_delivery), or a permanent failure (already logged inside
            // legacy_task_deliver_remote_upgrade): nothing further to do for any of those -- see
            // the file header comment on why this poller doesn't report a task's outcome anywhere.

            cJSON_Delete(payload_json);
        }

        cJSON_Delete(tasks);
    }

    for (size_t i = 0; i < agent_count; i++) {
        os_free(agent_ids[i]);
    }
    os_free(agent_ids);
}

bool legacy_task_process_upgrade_ack(const char *agent_id, const char *ack_json) {
    cJSON *ack = cJSON_Parse(ack_json);

    if (!ack) {
        mdebug1("legacy_task_delivery: agent '%s' sent an unparseable upgrade acknowledgment, ignoring", agent_id);
        return false;
    }

    cJSON *command_obj = cJSON_GetObjectItem(ack, "command");

    if (!cJSON_IsString(command_obj) || strcmp(command_obj->valuestring, "upgrade_update_status") != 0) {
        mdebug1("legacy_task_delivery: agent '%s' sent an upgrade acknowledgment with an unexpected "
                "'command', ignoring", agent_id);
        cJSON_Delete(ack);
        return false;
    }

    cJSON *parameters_obj = cJSON_GetObjectItem(ack, "parameters");

    if (!cJSON_IsObject(parameters_obj)) {
        mdebug1("legacy_task_delivery: agent '%s' sent an upgrade acknowledgment with a missing or "
                "invalid 'parameters', ignoring", agent_id);
        cJSON_Delete(ack);
        return false;
    }

    cJSON *error_obj = cJSON_GetObjectItem(parameters_obj, "error");

    // The explicit NULL check is redundant with cJSON_IsNumber(NULL) == false, but scan-build
    // cannot see across translation units, so without it the error_obj->valueint read below is
    // reported as a possible NULL dereference.
    if (error_obj == NULL || !cJSON_IsNumber(error_obj)) {
        mdebug1("legacy_task_delivery: agent '%s' sent an upgrade acknowledgment with a missing or "
                "invalid 'parameters.error', ignoring", agent_id);
        cJSON_Delete(ack);
        return false;
    }

    // Queue rather than reply inline: this function runs on a shared rem_handler worker-pool
    // thread (secure.c) and must not block it. legacy_task_send_clear_upgrade_result() performs a
    // synchronous round-trip to the agent -- doing that here, under a burst of acks (e.g. right
    // after a mass upgrade completes), could occupy every worker thread at once and stall all
    // other agents' traffic. The poller thread drains the list and performs the actual round-trip
    // off the shared pool instead.
    legacy_task_ack_offer_t offer = legacy_task_ack_offer(agent_id);

    if (offer != LEGACY_TASK_ACK_QUEUED) {
        // Nothing logged above debug for an ack that queues nothing: the agent decides how often
        // it acks, so anything louder would let it fill the manager's log at will.
        switch (offer) {
            case LEGACY_TASK_ACK_ALREADY_QUEUED:
                mdebug2("legacy_task_delivery: agent '%s' resent its upgrade acknowledgment, a "
                        "clear_upgrade_result reply is already pending", agent_id);
                break;
            case LEGACY_TASK_ACK_COOLING_DOWN:
                mdebug1("legacy_task_delivery: agent '%s' resent its upgrade acknowledgment, not replying "
                        "within %ds of the previous clear_upgrade_result", agent_id, LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC);
                break;
            default:
                mdebug1("legacy_task_delivery: agent '%s': too many upgrade acknowledgments pending (%d), not "
                        "replying to this one, the agent will resend it", agent_id, LEGACY_TASK_ACK_LIST_MAX_SIZE);
                break;
        }

        cJSON_Delete(ack);
        return true;
    }

    cJSON *message_obj = cJSON_GetObjectItem(parameters_obj, "message");
    // Agent-supplied free text: escape CR/LF so it cannot forge lines in the plain-text log.
    char *message = escape_newlines(cJSON_IsString(message_obj) ? message_obj->valuestring : "(no message)");

    if (error_obj->valueint == 0) {
        minfo("legacy_task_delivery: agent '%s' reported upgrade result (error %d: %s), replying with "
              "clear_upgrade_result", agent_id, error_obj->valueint, message);
    } else {
        // A non-zero error means the agent's own upgrade attempt failed (bad package, wrong arch,
        // disk full, etc.). Warning, not info: at info it disappears from any severity-filtered
        // log monitoring. Warning, not error: the delivery itself succeeded and the manager has
        // nothing left to do or fix here -- the cause and the actionable detail live in the
        // agent's own logs/upgrade.log, and a fleet-wide install problem would otherwise raise one
        // error per agent for a condition the manager can neither retry nor act on.
        mwarn("legacy_task_delivery: agent '%s' reported upgrade result (error %d: %s), replying with "
              "clear_upgrade_result", agent_id, error_obj->valueint, message);
    }

    os_free(message);
    cJSON_Delete(ack);

    return true;
}

/**
 * @brief Reply to the agents owed a clear_upgrade_result, oldest first, until none is left or the
 * deadline passes.
 *
 * Runs on this module's own poller thread, off the shared rem_handler worker pool -- see
 * legacy_task_ack_list's doc comment. The deadline is checked before every reply, so the next poll
 * cycle starts at most one LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC late however many replies are owed;
 * whatever is left stays queued for the next drain.
 *
 * @param deadline Moment after which no further reply is started.
 */
STATIC void legacy_task_drain_clear_upgrade_replies(time_t deadline) {
    char *agent_id;

    while (time(0) < deadline && (agent_id = legacy_task_ack_take_next()) != NULL) {
        bool replied = legacy_task_send_clear_upgrade_result(agent_id);
        legacy_task_ack_settle(agent_id, replied);
        os_free(agent_id);
    }
}

void *legacy_upgrade_task_delivery(void *arg) {
    (void)arg;

    minfo("legacy_task_delivery: poller thread started (startup delay %ds, poll interval %ds)",
          LEGACY_TASK_STARTUP_DELAY_SEC, legacy_task_polling_interval);

    // Startup delay: see LEGACY_TASK_STARTUP_DELAY_SEC doc comment above.
    sleep(LEGACY_TASK_STARTUP_DELAY_SEC);

    while (1) {
        legacy_upgrade_poll_cycle();

        // Time spent replying to acks counts toward the poll interval rather than extending it,
        // so however many acks are owed, the next cycle starts on schedule (see
        // legacy_task_drain_clear_upgrade_replies()).
        time_t next_cycle = time(0) + legacy_task_polling_interval;
        legacy_task_drain_clear_upgrade_replies(next_cycle);

        for (time_t now = time(0); now < next_cycle; now = time(0)) {
            sleep((next_cycle - now < LEGACY_TASK_ACK_DRAIN_INTERVAL_SEC) ? (unsigned int) (next_cycle - now)
                                                                         : LEGACY_TASK_ACK_DRAIN_INTERVAL_SEC);
            legacy_task_drain_clear_upgrade_replies(next_cycle);

#ifdef WAZUH_UNIT_TESTING
            break;
#endif
        }

#ifdef WAZUH_UNIT_TESTING
        break;
#endif
    }

    return NULL;
}
