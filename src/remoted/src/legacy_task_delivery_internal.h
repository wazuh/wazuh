/* Copyright (C) Wazuh Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

/* Constants and types private to legacy_task_delivery.c, in a header only so that its unit test
 * (unit_tests/remoted/test_legacy_task_delivery.c) asserts against the same definitions instead of
 * copies of them. Nothing else includes this file. */

#ifndef LEGACY_TASK_DELIVERY_INTERNAL_H
#define LEGACY_TASK_DELIVERY_INTERNAL_H

#include "shared.h"
#include "remoted_module.h"

/* The name is the SAME at both ends: the manager reads /etc/wazuh-manager/certs/root-ca.pem and the agent's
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

/* In-cycle push attempts for the CA, deliberately LOWER than LEGACY_TASK_MAX_PUSH_ATTEMPTS.
 *
 * A failed WPK push loses the task -- get_pending_tasks already marked it delivered, so nothing
 * offers it again -- which is what buys that path five attempts. A failed CA push loses nothing:
 * the upgrade proceeds regardless (see the failure policy in legacy_task_deliver_ca()), and the
 * next upgrade attempt sends the CA again. Three is enough to ride out a transient hiccup without
 * spending this cycle's budget on an agent that is not answering. */
#define LEGACY_TASK_CA_MAX_ATTEMPTS 3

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

/* Backoff applied once, before the next push attempt, after an 'open' step either rejected
 * specifically with LEGACY_TASK_AGENT_NOT_READY_MESSAGE or answered with a malformed (non-JSON)
 * response -- both observed in practice as early-startup symptoms of the same readiness race (the
 * agent_upgrade module hasn't finished starting up yet), see legacy_task_send_step()'s
 * out_malformed doc comment. Gives the module a real chance to finish starting up instead of
 * burning all LEGACY_TASK_MAX_PUSH_ATTEMPTS back-to-back within the same second. */
#define LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC 15

/* Bound on legacy_task_ack_list. Each agent holds at most one slot (acks are deduplicated per
 * agent), so this is only reached when more distinct agents than this ack at once. An ack refused
 * for lack of room loses nothing: a 4.x agent keeps resending its ack on its own backoff until it
 * is answered, so it is simply answered on a later resend. */
#define LEGACY_TASK_ACK_LIST_MAX_SIZE 1024

/* After a clear_upgrade_result that failed (no answer, or a rejection), further acks from that
 * agent are not answered for this long. Without it, an agent that acks and then never answers
 * would cost this thread one LEGACY_TASK_ACK_REPLY_TIMEOUT_SEC every LEGACY_TASK_ACK_DRAIN_INTERVAL_SEC.
 * A 4.x agent waits 300 seconds (its upgrade_wait_start default) before resending, doubling each
 * time, so a genuine agent loses at most one resend to it. */
#define LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC 300

/* Distinguishes failures a retry can plausibly fix from ones it can't -- see each return site in
 * legacy_task_deliver_remote_upgrade() for the specific reasoning behind its classification. */
typedef enum {
    LEGACY_TASK_PUSH_SUCCESS,
    LEGACY_TASK_PUSH_RETRYABLE,
    LEGACY_TASK_PUSH_PERMANENT
} legacy_task_push_result_t;

#ifdef WAZUH_UNIT_TESTING
/* The functions and the variable legacy_task_delivery.c exports to its unit test (they are static
 * in a production build). Declared here so the compiler checks each against its definition. */
extern long legacy_task_delivery_max_sec;

bool legacy_task_agent_is_pre_v5(const char *agent_id, char **out_version);
legacy_task_push_result_t legacy_task_deliver_remote_upgrade(const char *agent_id, const char *task_id, const cJSON *payload_obj, bool is_last_attempt, bool *out_no_response, const struct timespec *started);
legacy_task_push_result_t legacy_task_attempt_delivery(const char *agent_id, const char *task_id, const cJSON *payload_json, bool *out_no_response);
void legacy_upgrade_poll_cycle(void);
void legacy_task_drain_clear_upgrade_replies(time_t deadline);
bool legacy_task_retry_list_contains(const char *task_id);
void legacy_task_retry_list_add(const char *agent_id, const char *task_id, const char *payload_json, time_t deferred_at);
void legacy_task_retry_list_purge_expired(void);
bool legacy_task_valid_wpk_name(const char *name);
#endif /* WAZUH_UNIT_TESTING */

#endif /* LEGACY_TASK_DELIVERY_INTERNAL_H */
