/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "remoted.h"
#include "legacy_task_delivery.h"

#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/http_op_wrappers.h"
#include "../wrappers/wazuh/os_net/os_net_wrappers.h"
#include "../wrappers/wazuh/shared/wazuhdb_queries_op_wrappers.h"
#include "../wrappers/wazuh/remoted/agent_metadata_wrappers.h"
#include "../wrappers/wazuh/remoted/remoted_module_wrappers.h"
#include "../wrappers/libc/stdio_wrappers.h"

/* Prototypes of the STATIC (test-exported under WAZUH_UNIT_TESTING) functions under test,
 * declared here rather than in a header -- same convention test_remcom.c already uses.
 * legacy_task_push_result_t must be kept identical (same names/values) to the copy in
 * legacy_task_delivery.c -- it's file-local there, so there's no header to share it from. */
typedef enum {
    LEGACY_TASK_PUSH_SUCCESS,
    LEGACY_TASK_PUSH_RETRYABLE,
    LEGACY_TASK_PUSH_PERMANENT
} legacy_task_push_result_t;

bool legacy_task_agent_is_pre_v5(const char *agent_id, char **out_version);
agent_version_check_t agent_meta_check_version(const char *agent_id_str, const char *min_version, char **out_version);
legacy_task_push_result_t legacy_task_deliver_remote_upgrade(const char *agent_id, const char *task_id, const cJSON *payload_obj, bool is_last_attempt, bool *out_no_response, const struct timespec *started);

/* One attempt of a delivery that starts now. */
static legacy_task_push_result_t deliver_remote_upgrade(const char *agent_id, const char *task_id, const cJSON *payload_obj, bool is_last_attempt, bool *out_no_response) {
    struct timespec started;

    clock_gettime(CLOCK_MONOTONIC, &started);
    return legacy_task_deliver_remote_upgrade(agent_id, task_id, payload_obj, is_last_attempt, out_no_response, &started);
}
void legacy_upgrade_poll_cycle(void);
void legacy_task_drain_clear_upgrade_replies(time_t deadline);
bool legacy_task_retry_list_contains(const char *task_id);
void legacy_task_retry_list_add(const char *agent_id, const char *task_id, const char *payload_json, time_t deferred_at);
void legacy_task_retry_list_purge_expired(void);
legacy_task_push_result_t legacy_task_attempt_delivery(const char *agent_id, const char *task_id, const cJSON *payload_json, bool *out_no_response);
bool legacy_task_valid_wpk_name(const char *name);

/* The total time one delivery may take: a variable in legacy_task_delivery.c so a test can make
 * every delivery overdue (0). Must match LEGACY_TASK_DELIVERY_MAX_SEC there. */
extern long legacy_task_delivery_max_sec;
#define LEGACY_TASK_DELIVERY_MAX_SEC 1800

/* Must match the ack-reply constants in legacy_task_delivery.c. */
#define LEGACY_TASK_ACK_LIST_MAX_SIZE 1024
#define LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC 300

/* Drain with a deadline no test reaches, so every queued reply is sent. */
static void drain_acks(void) {
    legacy_task_drain_clear_upgrade_replies(time(0) + 3600);
}

/* Must match LEGACY_TASK_MAX_PUSH_ATTEMPTS in legacy_task_delivery.c. */
#define LEGACY_TASK_MAX_PUSH_ATTEMPTS 5

/* Must match the CA-delivery constants in legacy_task_delivery.c. */
#define LEGACY_TASK_CA_FILE_NAME "root-ca.pem"
#define LEGACY_TASK_CA_DEFAULT_PATH WAZUH_MANAGER_CONF_DIR "/certs/root-ca.pem"
#define LEGACY_TASK_CA_MAX_ATTEMPTS 3

/* A minimal but STRUCTURALLY VALID PEM: legacy_task_ca_read() requires both the BEGIN and the END
 * marker on whatever the module's export hands it, so a fixture missing either is rejected before
 * any wire step. ONE certificate, which is the whole contract of that export (issue #39319): the
 * agent-side installer refuses a drop-in carrying more than one. */
#define TEST_CA_PEM "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n-----END CERTIFICATE-----\n"

/* Must match LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC in legacy_task_delivery.c. */
#define LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC 15

/* Must match LEGACY_TASK_RETRY_LIST_MAX_SIZE/LEGACY_TASK_RETRY_MAX_AGE_SEC in legacy_task_delivery.c. */
#define LEGACY_TASK_RETRY_LIST_MAX_SIZE 100
#define LEGACY_TASK_RETRY_MAX_AGE_SEC 3600

/* req_send_and_wait() is exercised entirely through this local mock -- it is the one function
 * this module uses to reach an agent, so every push-step assertion goes through it. */
int __wrap_req_send_and_wait(const char *agent_id, const char *payload, size_t length, char **response, int timeout_sec) {
    check_expected(agent_id);
    check_expected(payload);
    (void) length;
    (void) timeout_sec;

    const char *mocked_response = mock_ptr_type(const char *);
    *response = mocked_response ? strdup(mocked_response) : NULL;

    return mock_type(int);
}

/* Trivial no-op mocks for the keystore rwlock -- legacy_upgrade_poll_cycle() only needs the
 * (single-threaded, unlocked in tests) keys array contents, same pattern test_secure.c uses. */
void __wrap_key_lock_read(void) { }
void __wrap_key_unlock(void) { }

static int test_setup(void **state) {
    (void) state;
    test_mode = 1;
    // Set EXPLICITLY rather than relying on `logr` being zero-initialised BSS: false is not the
    // production default, and a test suite whose baseline silently differs from what ships would
    // pass while proving nothing about the shipped path.
    logr.legacy_ca_delivery = true;
    logr.https.ca_certificate = NULL; // -> LEGACY_TASK_CA_DEFAULT_PATH
    // Fresh, empty pending-replies queue for every test: this is file-local static state in
    // legacy_task_delivery.c that would otherwise leak/persist across test invocations.
    legacy_task_delivery_teardown();
    legacy_task_delivery_init();
    return 0;
}

static int test_teardown(void **state) {
    (void) state;
    test_mode = 0;
    keys.keyentries = NULL;
    keys.keysize = 0;
    logr.legacy_ca_delivery = false;
    logr.https.ca_certificate = NULL;
    legacy_task_delivery_max_sec = LEGACY_TASK_DELIVERY_MAX_SEC;
    // Free anything a test left un-drained (checked under ASan/LeakSanitizer).
    legacy_task_delivery_teardown();
    return 0;
}

/* Always mocked as a cache miss: the shared wrapper can't inject metadata content, so version
 * scenarios below go through the wazuh-db fallback instead -- the path after resolution is
 * identical either way. */
static void expect_cache_miss(const char *agent_id) {
    expect_string(__wrap_agent_meta_snapshot_str, agent_id_str, agent_id);
    expect_any(__wrap_agent_meta_snapshot_str, out);
    will_return(__wrap_agent_meta_snapshot_str, -1);
}

static void expect_wdb_version(int agent_id_int, const char *version) {
    cJSON *agent_info = NULL;

    if (version) {
        agent_info = cJSON_CreateObject();
        cJSON *child = cJSON_CreateObject();
        cJSON_AddStringToObject(child, "version", version);
        agent_info->child = child;
    }

    expect_value(__wrap_wdb_get_agent_info, id, agent_id_int);
    will_return(__wrap_wdb_get_agent_info, agent_info);
}

static void expect_req_step(const char *response, int retcode) {
    expect_any(__wrap_req_send_and_wait, agent_id);
    expect_any(__wrap_req_send_and_wait, payload);
    will_return(__wrap_req_send_and_wait, response);
    will_return(__wrap_req_send_and_wait, retcode);
}

static cJSON *build_payload(const char *wpk_file, const char *sha1, const char *installer) {
    cJSON *payload = cJSON_CreateObject();
    cJSON_AddStringToObject(payload, "wpk_file", wpk_file);
    cJSON_AddStringToObject(payload, "wpk_sha1", sha1);
    cJSON_AddStringToObject(payload, "installer", installer);
    return payload;
}

/* Same, plus the wpk_version the CA step gates on. NULL omits the key entirely, which is what a
 * custom-WPK task looks like on the wire. */
static cJSON *build_payload_versioned(const char *wpk_file, const char *sha1, const char *installer, const char *wpk_version) {
    cJSON *payload = build_payload(wpk_file, sha1, installer);
    if (wpk_version) {
        cJSON_AddStringToObject(payload, "wpk_version", wpk_version);
    }
    return payload;
}

/* Queues the manager-side answer for the CA to deliver. Since issue #39319 legacy_task_ca_read()
 * does not open the file at all: it asks the C++ module, which resolves
 * remote.https.ca_certificate itself and hands back the ONE certificate of that bundle which signs
 * the served leaf, re-serialised. So what a test stages here is that answer -- the PEM and its
 * length -- not a file. The FILE* parameter this took for that read is gone along with it; call
 * sites no longer need a tmpfile() of their own for it.
 *
 * @param path Unused: the path is the module's business now, and is only in the log lines this
 *             manager writes. test_ca_reads_the_configured_path is where that is asserted. */
static void expect_ca_export(const char *path, const char *pem) {
    (void) path;

    will_return(__wrap_remoted_module_tls_leaf_signer_pem, pem);
    will_return(__wrap_remoted_module_tls_leaf_signer_pem, (int) strlen(pem));
}

/* The digest the agent must echo back for TEST_CA_PEM. Computed rather than hard-coded so the
 * fixture and the assertion cannot drift apart. */
static const char *test_ca_sha1(void) {
    static os_sha1 digest;
    OS_SHA1_Str(TEST_CA_PEM, (ssize_t) strlen(TEST_CA_PEM), digest);
    return digest;
}

/* Queues a complete, successful CA cycle: the export's answer, the CA-signs-leaf check, then the
 * four wire steps against LEGACY_TASK_CA_FILE_NAME. */
static void expect_ca_delivery_success(void) {
    expect_ca_export(LEGACY_TASK_CA_DEFAULT_PATH, TEST_CA_PEM);

    will_return(__wrap_remoted_module_tls_ca_matches_leaf, 1);

    expect_any(__wrap__mdebug1, formatted_msg); // "sending the manager CA ..."

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA open
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA write
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA close

    /* static: must outlive this helper -- the mock queue is consumed much later. */
    static char ca_sha1_response[128];
    snprintf(ca_sha1_response, sizeof(ca_sha1_response), "{\"error\":0,\"message\":\"%s\"}", test_ca_sha1());
    expect_req_step(ca_sha1_response, 0);                        // CA sha1

    expect_any(__wrap__minfo, formatted_msg); // "delivered the manager CA ..."
}

/* Queues a full lock_restart/open/write(single chunk)/close/sha1 + CA cycle + upgrade sequence.
 *
 * The CA steps sit between the WPK's sha1 and the upgrade command, and the mock queue is strictly
 * ordered -- so this helper is itself the ordering assertion: moving the CA cycle to either side of
 * that boundary would leave a queued response unmatched and fail every test that uses it. */
static void expect_full_successful_push(FILE *fake_file, const char *sha1) {
    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."
    expect_any(__wrap__minfo, formatted_msg); // "successfully delivered..."

    expect_req_step("ok ", 0);                                  // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // open

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // write

    expect_fread("", 0);                                        // EOF

    expect_fclose(fake_file, 0);

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // close

    /* static: the buffer must remain valid until legacy_task_deliver_remote_upgrade() actually
     * consumes it later, well after this helper has returned. */
    static char sha1_response[128];
    snprintf(sha1_response, sizeof(sha1_response), "{\"error\":0,\"message\":\"%s\"}", sha1);
    expect_req_step(sha1_response, 0);                           // sha1

    expect_ca_delivery_success();                                // step 5b

    expect_req_step("{\"error\":0,\"message\":\"0\"}", 0);       // upgrade
}

/* ---------------------------------------------------------------------- */
/* Version gate                                                            */
/* ---------------------------------------------------------------------- */

static void test_version_gate_unknown_version_skips(void **state) {
    (void) state;

    expect_cache_miss("020");
    expect_wdb_version(20, NULL);
    expect_any(__wrap__mdebug1, formatted_msg); // "has no known version, skipping..."

    char *version = NULL;
    assert_false(legacy_task_agent_is_pre_v5("020", &version));
    assert_null(version);
}

static void test_version_gate_unparseable_version_skips(void **state) {
    (void) state;

    expect_cache_miss("021");
    expect_wdb_version(21, "1.2.3");  // no 'v' char: must hit the unparseable-skip branch
    expect_any(__wrap__mdebug1, formatted_msg); // "reported an unparseable version..."

    char *version = NULL;
    assert_false(legacy_task_agent_is_pre_v5("021", &version));
    assert_null(version);
}

static void test_version_gate_5x_agent_skips(void **state) {
    (void) state;

    expect_cache_miss("022");
    expect_wdb_version(22, "Wazuh v5.0.0");
    expect_any(__wrap__mdebug2, formatted_msg); // "is on ... >= v5.0.0, skipping"

    char *version = NULL;
    assert_false(legacy_task_agent_is_pre_v5("022", &version));
    assert_null(version);
}

static void test_version_gate_legacy_agent_is_eligible(void **state) {
    (void) state;

    expect_cache_miss("023");
    expect_wdb_version(23, "Wazuh v4.14.6");

    char *version = NULL;
    assert_true(legacy_task_agent_is_pre_v5("023", &version));
    assert_non_null(version);
    assert_string_equal(version, "Wazuh v4.14.6");
    free(version);
}

/* Covers agent_meta_check_version()'s real logic (used by legacy_task_agent_is_pre_v5() above)
 * through the real function, all four outcomes. */
static void test_agent_meta_check_version_classifications(void **state) {
    (void) state;
    char *version = NULL;

    // Unknown: no cache entry, no wazuh-db info either.
    expect_cache_miss("100");
    expect_wdb_version(100, NULL);
    assert_int_equal(agent_meta_check_version("100", "v5.0.0", &version), AGENT_VERSION_CHECK_UNKNOWN);
    assert_null(version);

    // Unparseable: a version string was found but has no 'v' token.
    expect_cache_miss("101");
    expect_wdb_version(101, "4.14.6");
    assert_int_equal(agent_meta_check_version("101", "v5.0.0", &version), AGENT_VERSION_CHECK_UNPARSEABLE);
    assert_non_null(version);
    free(version);

    // >= min_version.
    expect_cache_miss("102");
    expect_wdb_version(102, "Wazuh v5.0.0");
    assert_int_equal(agent_meta_check_version("102", "v5.0.0", &version), AGENT_VERSION_CHECK_GE_MIN);
    assert_non_null(version);
    free(version);

    // < min_version.
    expect_cache_miss("103");
    expect_wdb_version(103, "Wazuh v4.14.6");
    assert_int_equal(agent_meta_check_version("103", "v5.0.0", &version), AGENT_VERSION_CHECK_LT_MIN);
    assert_non_null(version);
    free(version);
}

/* ---------------------------------------------------------------------- */
/* Six-step push                                                           */
/* ---------------------------------------------------------------------- */

static void test_deliver_success(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);
    expect_full_successful_push(fake_file, "abc123");

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("030", "t-030", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    assert_false(no_response);
    cJSON_Delete(payload);
}

static void test_deliver_write_step_chunks_large_file(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."
    expect_any(__wrap__minfo, formatted_msg); // "successfully delivered..."

    expect_req_step("ok ", 0);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);

    expect_string(__wrap_wfopen, path, "var/upgrade/big.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    // Two full 32768-byte chunks, then EOF: exactly two 'write' round trips.
    char *chunk1 = malloc(32768);
    char *chunk2 = malloc(32768);
    memset(chunk1, 'A', 32768);
    memset(chunk2, 'B', 32768);

    expect_fread(chunk1, 32768);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);

    expect_fread(chunk2, 32768);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);

    expect_fread("", 0);

    expect_fclose(fake_file, 0);

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);           // close
    expect_req_step("{\"error\":0,\"message\":\"abc123\"}", 0);      // sha1

    expect_ca_delivery_success();                                     // step 5b

    expect_req_step("{\"error\":0,\"message\":\"0\"}", 0);           // upgrade

    cJSON *payload = build_payload("big.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("031", "t-031", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    assert_false(no_response);
    cJSON_Delete(payload);

    free(chunk1);
    free(chunk2);
}

static void test_deliver_fails_on_lock_restart_no_further_steps(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."
    expect_any(__wrap__mwarn, formatted_msg); // "no response for step targeting 'com'"
    expect_any(__wrap__mwarn, formatted_msg); // "'lock_restart' step failed, aborting push"

    // Only one step is queued: if the code attempted 'open' (or any later step) after this
    // failure, __wrap_req_send_and_wait would find an empty mock queue and abort the test.
    expect_req_step(NULL, -1);

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("032", "t-032", payload, true, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    // A true no-ack: must propagate so the caller can defer this task to legacy_task_retry_list
    // instead of spending its whole in-cycle attempt budget on it.
    assert_true(no_response);
    cJSON_Delete(payload);
}

static void test_deliver_fails_on_write_step_no_retry(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_req_step(NULL, -1); // write fails: no ack
    expect_any(__wrap__mwarn, formatted_msg); // "no response for step targeting 'upgrade'"

    expect_fclose(fake_file, 0);
    expect_any(__wrap__mwarn, formatted_msg); // "'write' step failed, aborting push"

    // This call is made directly, once -- it proves this single call to
    // legacy_task_deliver_remote_upgrade() doesn't retry internally. The caller-side retry loop
    // (proven separately at the poll-cycle level) is what retries a RETRYABLE result.
    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("033", "t-033", payload, true, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    assert_true(no_response);
    cJSON_Delete(payload);

    // Only one write attempt was queued above: a second internal attempt would exhaust the mock
    // queue and fail this test with an "unexpected call" error instead of getting here.
}

static void test_deliver_fails_on_sha1_mismatch_no_upgrade_step(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);
    expect_fread("", 0);
    expect_fclose(fake_file, 0);

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);              // close
    expect_req_step("{\"error\":0,\"message\":\"deadbeef\"}", 0);       // sha1 mismatch
    expect_any(__wrap__mwarn, formatted_msg); // "sha1 mismatch after transfer..."

    // No 'upgrade' step is queued: if the code sent it anyway, the mock queue would be empty.

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("034", "t-034", payload, true, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    // A sha1 mismatch is a rejection (the agent answered), not a no-response.
    assert_false(no_response);
    cJSON_Delete(payload);
}

static void test_deliver_fails_on_open_step(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                 // lock_restart succeeds
    expect_req_step(NULL, -1);                 // open fails: no ack
    expect_any(__wrap__mwarn, formatted_msg);   // "no response for step targeting 'open'"
    expect_any(__wrap__mwarn, formatted_msg);   // "'open' step failed, aborting push"

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("035", "t-035", payload, true, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    assert_true(no_response);
    cJSON_Delete(payload);

    // No wfopen/fread call is queued: if the code proceeded to 'write' after this failure,
    // the mock queue for that step would be empty and fail the test.
}

/* An 'open' rejection carrying exactly the agent's "not ready yet" message must trigger the
 * LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC sleep before returning RETRYABLE -- a readiness race,
 * not a wire failure (see test_deliver_fails_on_open_step for the ordinary wire-failure case,
 * which must NOT sleep). is_last_attempt is passed as false: the backoff is deliberately skipped
 * on the last attempt (no next attempt left to back off for), so this must not be the last one --
 * see LEGACY_TASK_MAX_PUSH_ATTEMPTS's doc comment. This also means the step-failure logging below
 * is at debug1, not warning (the ladder only escalates to warning on the last attempt). */
static void test_deliver_open_step_not_ready_backs_off(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0); // lock_restart succeeds
    expect_req_step("{\"error\":1,\"message\":\"Upgrade module is disabled or not ready yet\"}", 0); // open rejected
    expect_any(__wrap__mdebug1, formatted_msg);  // "rejected step targeting 'open': ..."
    expect_any(__wrap__mdebug1, formatted_msg); // "'open' step failed, aborting push"

    expect_any(__wrap__mdebug1, formatted_msg); // "'open' rejected as not ready yet, backing off..."
    expect_value(__wrap_sleep, seconds, LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC);

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("036", "t-036", payload, false, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    // A structured rejection (the agent answered), not a no-response.
    assert_false(no_response);
    cJSON_Delete(payload);
}

static void test_deliver_open_step_malformed_response_backs_off(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);            // lock_restart succeeds
    expect_req_step("not json at all", 0); // open: present but malformed response
    expect_any(__wrap__mdebug1, formatted_msg);  // "returned a malformed response for step targeting 'upgrade'"
    expect_any(__wrap__mdebug1, formatted_msg); // "'open' step failed, aborting push"

    expect_any(__wrap__mdebug1, formatted_msg); // "'open' rejected as not ready yet, backing off..."
    expect_value(__wrap_sleep, seconds, LEGACY_TASK_AGENT_NOT_READY_BACKOFF_SEC);

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("036b", "t-036b", payload, false, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    // A malformed-but-present response is not a no-response: the agent did answer, just not in JSON.
    assert_false(no_response);
    cJSON_Delete(payload);
}

static void test_deliver_fails_on_close_step(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                    // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // open

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // write
    expect_fread("", 0);
    expect_fclose(fake_file, 0);

    expect_req_step(NULL, -1);                  // close fails: no ack
    expect_any(__wrap__mwarn, formatted_msg);    // "no response for step targeting 'close'"
    expect_any(__wrap__mwarn, formatted_msg);    // "'close' step failed, aborting push"

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("036", "t-036", payload, true, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    assert_true(no_response);
    cJSON_Delete(payload);

    // No 'sha1'/'upgrade' step is queued: a further attempt would exhaust the mock queue.
}

static void test_deliver_fails_on_upgrade_exit_nonzero(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                    // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // open

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // write
    expect_fread("", 0);
    expect_fclose(fake_file, 0);

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);            // close
    expect_req_step("{\"error\":0,\"message\":\"abc123\"}", 0);       // sha1, matches

    expect_ca_delivery_success();                                      // step 5b

    expect_req_step("{\"error\":0,\"message\":\"1\"}", 0);            // upgrade: non-zero exit status

    expect_any(__wrap__merror, formatted_msg); // "installer script failed (exit status: 1)"

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("037", "t-037", payload, true, &no_response), LEGACY_TASK_PUSH_PERMANENT);
    assert_false(no_response);
    cJSON_Delete(payload);
}

/* An invalid/incomplete payload (missing a required string field) is a permanent failure: the
 * payload's content won't change on a retry. Built directly via cJSON rather than build_payload()
 * so a field can be omitted. */
static void test_deliver_fails_on_invalid_payload_is_permanent(void **state) {
    (void) state;

    expect_any(__wrap__merror, formatted_msg); // "invalid or incomplete remote_upgrade payload..."

    cJSON *payload = cJSON_CreateObject();
    cJSON_AddStringToObject(payload, "wpk_file", "wazuh_agent.wpk");
    cJSON_AddStringToObject(payload, "wpk_sha1", "abc123");
    // "installer" is intentionally omitted.

    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("038", "t-038", payload, true, &no_response), LEGACY_TASK_PUSH_PERMANENT);
    assert_false(no_response);
    cJSON_Delete(payload);
}

/* The WPK of a task is a bare file name ending in ".wpk": the same name is a path component on this
 * host and on the agent. */
static void test_valid_wpk_name(void **state) {
    (void) state;

    char name_255[256];
    char name_256[257];

    memset(name_255, 'a', 251);
    memcpy(name_255 + 251, ".wpk", 5);
    memset(name_256, 'a', 252);
    memcpy(name_256 + 252, ".wpk", 5);

    assert_true(legacy_task_valid_wpk_name("wazuh_agent_v5.0.0_linux_x86_64.wpk"));
    assert_true(legacy_task_valid_wpk_name("a.wpk"));
    assert_true(legacy_task_valid_wpk_name(name_255));

    assert_false(legacy_task_valid_wpk_name(NULL));
    assert_false(legacy_task_valid_wpk_name(""));
    assert_false(legacy_task_valid_wpk_name(".wpk"));
    assert_false(legacy_task_valid_wpk_name(".hidden.wpk"));
    assert_false(legacy_task_valid_wpk_name("agent.tar"));
    assert_false(legacy_task_valid_wpk_name("agent.wpk.sh"));
    assert_false(legacy_task_valid_wpk_name("../agent.wpk"));
    assert_false(legacy_task_valid_wpk_name("dir/agent.wpk"));
    assert_false(legacy_task_valid_wpk_name("/etc/agent.wpk"));
    assert_false(legacy_task_valid_wpk_name("agent wpk.wpk"));
    assert_false(legacy_task_valid_wpk_name("agent\n.wpk"));

    assert_false(legacy_task_valid_wpk_name(name_256));
}

/* A task whose wpk_file is not such a name is not delivered and not retried: no step is sent and no
 * local file is opened (neither is queued, so either call would fail the test). */
static void test_deliver_fails_on_wpk_name_that_is_a_path_is_permanent(void **state) {
    (void) state;

    const char *names[] = {"../../etc/wazuh-manager/client.keys", "dir/agent.wpk", "agent.tar"};

    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        expect_any(__wrap__merror, formatted_msg); // "the WPK of task ... is not a file name ..."

        cJSON *payload = build_payload(names[i], "abc123", "upgrade.sh");
        bool no_response = false;
        assert_int_equal(deliver_remote_upgrade("040", "t-040", payload, true, &no_response), LEGACY_TASK_PUSH_PERMANENT);
        assert_false(no_response);
        cJSON_Delete(payload);
    }
}

/* A transfer that is over the total time allowed stops before its next chunk and is reported like
 * an agent that stopped answering, so the caller defers the task. */
static void test_deliver_overdue_transfer_is_deferred(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    legacy_task_delivery_max_sec = 0; // every delivery is overdue at its first check

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                    // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // open

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_any(__wrap__mwarn, formatted_msg); // "the transfer of ... took over 0 seconds, deferring it"
    expect_fclose(fake_file, 0);

    // No 'write' step is queued: sending the chunk would exhaust the mock queue.
    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("041", "t-041", payload, false, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    assert_true(no_response);
    cJSON_Delete(payload);
}

/* The time allowed is the delivery's: an attempt that begins when most of it is already spent stops
 * at the chunk where it runs out, with the default bound. */
static void test_deliver_later_attempt_is_held_to_the_start_of_the_delivery(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    struct timespec started;
    clock_gettime(CLOCK_MONOTONIC, &started);
    started.tv_sec -= LEGACY_TASK_DELIVERY_MAX_SEC; // an earlier attempt used all of it

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                    // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // open

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_any(__wrap__mwarn, formatted_msg); // "the transfer of ... took over 1800 seconds, deferring it"
    expect_fclose(fake_file, 0);

    // No 'write' step is queued: sending the chunk would exhaust the mock queue.
    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(legacy_task_deliver_remote_upgrade("041b", "t-041b", payload, false, &no_response, &started), LEGACY_TASK_PUSH_RETRYABLE);
    assert_true(no_response);
    cJSON_Delete(payload);
}

/* The total covers every attempt: after a rejection no new attempt starts once it is spent, and the
 * task is deferred instead of given up. */
static void test_attempt_delivery_overdue_starts_no_new_attempt(void **state) {
    (void) state;

    legacy_task_delivery_max_sec = 0;

    expect_any(__wrap__minfo, formatted_msg);  // "delivering remote_upgrade task..."
    expect_req_step("err busy", 0);            // lock_restart rejected: retryable, and answered
    expect_any(__wrap__mdebug1, formatted_msg); // "'lock_restart' step failed, aborting push"
    expect_any(__wrap__mwarn, formatted_msg);  // "task ... took over 0 seconds, deferring it"

    // One attempt only is queued: a second would exhaust the mock queue.
    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(legacy_task_attempt_delivery("042", "t-042", payload, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    assert_true(no_response);
    cJSON_Delete(payload);
}

/* A missing/unreadable local WPK file (wfopen() failure) is a manager-local filesystem problem,
 * not a wire issue -- permanent, unlike test_deliver_fails_on_open_step's *wire* 'open' step
 * failure. The wire 'open' step must succeed here so the two failure points stay unambiguous. */
static void test_deliver_fails_on_local_wpk_file_missing_is_permanent(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                    // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // open (wire step succeeds)

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, NULL); // local wfopen() fails: file missing/unreadable on this host

    expect_any(__wrap__merror, formatted_msg); // "cannot open local WPK file..."

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("039", "t-039", payload, true, &no_response), LEGACY_TASK_PUSH_PERMANENT);
    assert_false(no_response);
    cJSON_Delete(payload);

    // No 'write'/'close'/'sha1'/'upgrade' step is queued: a retry here would exhaust the mock queue.
}

/* The 'upgrade' step's ack being lost entirely (no response) is permanent, unlike every other
 * step's no-ack case: we can't tell whether the agent already started running the installer
 * before the ack was lost, so retrying risks a double install -- worse than losing the task. */
static void test_deliver_fails_on_upgrade_step_no_ack_is_permanent_not_retryable(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                    // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // open

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);       // write
    expect_fread("", 0);
    expect_fclose(fake_file, 0);

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);           // close
    expect_req_step("{\"error\":0,\"message\":\"abc123\"}", 0);      // sha1, matches

    expect_ca_delivery_success();                                     // step 5b

    expect_req_step(NULL, -1);                  // upgrade: no ack at all
    expect_any(__wrap__mwarn, formatted_msg);    // "no response for step targeting 'upgrade'"
    expect_any(__wrap__merror, formatted_msg);   // "'upgrade' step failed"

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("039b", "t-039b", payload, true, &no_response), LEGACY_TASK_PUSH_PERMANENT);
    // Critical invariant: the 'upgrade' step's lost ack must NEVER be reported as a no-response --
    // out_no_response is passed as NULL internally for this one step specifically, precisely so it
    // can never be redirected to legacy_task_retry_list (retrying risks a double install).
    assert_false(no_response);
    cJSON_Delete(payload);
}

/* ---------------------------------------------------------------------- */
/* Manager CA delivery (step 5b)                                           */
/* ---------------------------------------------------------------------- */

/* Everything up to and including the WPK's sha1 step, which every CA test needs before step 5b is
 * reached. Leaves the caller to queue whatever the CA step should see next. */
static void expect_wpk_transfer_up_to_sha1(FILE *fake_file) {
    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                  // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // open

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // write
    expect_fread("", 0);
    expect_fclose(fake_file, 0);

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // close
    expect_req_step("{\"error\":0,\"message\":\"abc123\"}", 0);  // sha1
}

/* Both terminal log lines of a push that reached and passed the 'upgrade' step. */
static void expect_upgrade_step_and_success(void) {
    expect_req_step("{\"error\":0,\"message\":\"0\"}", 0);       // upgrade
    expect_any(__wrap__minfo, formatted_msg);                    // "successfully delivered..."
}

/* THE byte-for-byte guarantee: with ca_delivery off, not one extra wire step, and not one extra
 * file read. The mock queue holds exactly the six original steps, so any additional call would
 * exhaust it and fail here. */
static void test_ca_disabled_emits_no_extra_steps(void **state) {
    (void) state;
    logr.legacy_ca_delivery = false;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_any(__wrap__mdebug1, formatted_msg); // "CA delivery is disabled ..."
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("040", "t-040", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* A 4.13 agent being stepped up to 4.14.x gets no CA: nothing on that version would read it, and
 * nothing would clean it out of var/incoming afterwards either. */
static void test_ca_skipped_when_target_below_5x(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_any(__wrap__mdebug1, formatted_msg); // "targets 'v4.14.5', below v5.0.0 ..."
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v4.14.5");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("041", "t-041", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* The custom-WPK path: the task manager leaves wpk_version empty because a custom file's name is
 * not authoritative about what it installs. Unknown must mean SEND -- compare_wazuh_versions()
 * alone would run "" through atoi(), read it as 0.0.0 and skip, which is the wrong direction. */
static void test_ca_sent_when_target_version_absent(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_delivery_success();
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh"); // no wpk_version key
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("042", "t-042", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* Same rule for a version string that is present but not a version at all. */
static void test_ca_sent_when_target_version_unparseable(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_delivery_success();
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "nightly-build");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("043", "t-043", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* An operator-set remote.https.ca_certificate is honoured over the built-in default. Since the read
 * moved into the C++ module (issue #39319) the path is no longer observable through an open(); what
 * this manager still owns is naming it, so the assertion moved to the log line -- an exact match,
 * not expect_any, or this case would no longer pin anything its name claims. */
static void test_ca_reads_the_configured_path(void **state) {
    (void) state;
    /* A writable buffer, not a string literal: logr.https.ca_certificate is a plain char* that the
     * real config reader os_strdup()s into. */
    static char configured_ca[] = "etc/certs/corporate-ca.pem";
    logr.https.ca_certificate = configured_ca;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);

    expect_ca_export("etc/certs/corporate-ca.pem", TEST_CA_PEM);
    will_return(__wrap_remoted_module_tls_ca_matches_leaf, 1);

    /* Built from the same fixture the delivery uses, so the expectation and the code cannot drift:
     * the configured path, the byte count actually pushed and the digest of those bytes. */
    static char sending_msg[512];
    snprintf(sending_msg, sizeof(sending_msg),
             "legacy_task_delivery: agent '044': sending the manager CA '%s' (%u bytes, sha1 '%s') as '%s' "
             "for task '%s'", configured_ca, (unsigned int) strlen(TEST_CA_PEM), test_ca_sha1(),
             LEGACY_TASK_CA_FILE_NAME, "t-044");
    expect_string(__wrap__mdebug1, formatted_msg, sending_msg);

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA open
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA write
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA close
    static char ca_sha1_response[128];
    snprintf(ca_sha1_response, sizeof(ca_sha1_response), "{\"error\":0,\"message\":\"%s\"}", test_ca_sha1());
    expect_req_step(ca_sha1_response, 0);                        // CA sha1
    expect_any(__wrap__minfo, formatted_msg);

    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("044", "t-044", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* No CA to deliver: logged as an error, no wire step attempted, upgrade proceeds.
 *
 * The MECHANISM changed with issue #39319 -- the export answers 0 instead of wfopen() answering
 * NULL -- and with it what "nothing to deliver" covers: a missing or unreadable bundle, one that
 * carries no certificate, AND a bundle none of whose CAs signs the certificate this manager serves.
 * That last one is why the generic merror names it too: this return is what the CA-18 case reaches,
 * before the explicit remoted_module_tls_ca_matches_leaf() guard is ever consulted. The outcome
 * being pinned here is unchanged: one error, no wire step, the upgrade goes ahead. */
static void test_ca_file_missing_continues_the_upgrade(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);

    will_return(__wrap_remoted_module_tls_leaf_signer_pem, NULL); // nothing copied
    will_return(__wrap_remoted_module_tls_leaf_signer_pem, 0);    // nothing to deliver

    expect_any(__wrap__merror, formatted_msg); // "is missing, unreadable, larger than ..."
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("045", "t-045", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* The certificate does not fit the caller's buffer: the export reports -1 rather than truncating,
 * and -1 must refuse exactly as 0 does. A truncated anchor is the one thing worse than no anchor --
 * it would be pinned by an installer that cannot tell it is incomplete -- so this pins that the
 * distinction between "too big" and "none" never becomes the difference between refusing and
 * shipping. No wire step is queued, so any delivery attempt fails this case. */
static void test_ca_export_capacity_too_small_continues_the_upgrade(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);

    will_return(__wrap_remoted_module_tls_leaf_signer_pem, NULL); // nothing copied into the buffer
    will_return(__wrap_remoted_module_tls_leaf_signer_pem, -1);   // over LEGACY_TASK_CA_MAX_BYTES

    expect_any(__wrap__merror, formatted_msg); // "is missing, unreadable, larger than ..."
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("052", "t-052", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    // The CA's own refusal must never re-classify the task: the WPK is going ahead on the next step.
    assert_false(no_response);
    cJSON_Delete(payload);
}

/* An answer that is not a certificate -- a private key, a stray blob. The real export cannot
 * produce one (it serialises a parsed X.509 object), which is exactly why this stays: the marker
 * checks in legacy_task_ca_read() are defence in depth against any future producer that could, and
 * a mock is the only way to prove they still bite. The CA-signs-leaf accessor is never reached, so
 * no mock is queued for it. */
static void test_ca_file_without_certificate_block_is_refused(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_export(LEGACY_TASK_CA_DEFAULT_PATH, "-----BEGIN PRIVATE KEY-----\nZmFrZQ==\n-----END PRIVATE KEY-----\n");

    expect_any(__wrap__merror, formatted_msg);
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("046", "t-046", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* A PEM with a BEGIN line but no END line -- what a truncation leaves behind. Refused here rather
 * than shipped, because nothing re-validates these bytes between the agent's disk and the installer
 * that pins them: an anchor with no END line is worse than no anchor at all. (GET /cacerts does not
 * look at markers at all -- it parses with PEM_read_bio_X509 since issue #39318 -- so this check is
 * this path's own, not a stricter version of that route's.) */
static void test_ca_file_truncated_pem_is_refused(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_export(LEGACY_TASK_CA_DEFAULT_PATH, "-----BEGIN CERTIFICATE-----\nZmFrZQ==\n");

    expect_any(__wrap__merror, formatted_msg);
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("047", "t-047", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* The refusal that matters most: a CA that does not sign the served leaf is NOT sent. An agent
 * that pinned it would fail every handshake afterwards -- worse than having no anchor at all. */
static void test_ca_not_sent_when_it_does_not_sign_the_leaf(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_export(LEGACY_TASK_CA_DEFAULT_PATH, TEST_CA_PEM);

    will_return(__wrap_remoted_module_tls_ca_matches_leaf, 0); // explicit mismatch

    expect_any(__wrap__merror, formatted_msg); // "does not sign the certificate this manager serves"
    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("048", "t-048", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* Unknown (-1) must PROCEED, matching GET /cacerts: refusing there would turn one transient read
 * failure, or a listener that has not evaluated yet, into a fleet-wide loss of the bootstrap. */
static void test_ca_sent_when_signing_status_is_unknown(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_export(LEGACY_TASK_CA_DEFAULT_PATH, TEST_CA_PEM);

    will_return(__wrap_remoted_module_tls_ca_matches_leaf, -1); // unknown

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA open
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA write
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // CA close
    static char ca_sha1_response[128];
    snprintf(ca_sha1_response, sizeof(ca_sha1_response), "{\"error\":0,\"message\":\"%s\"}", test_ca_sha1());
    expect_req_step(ca_sha1_response, 0);                        // CA sha1
    expect_any(__wrap__minfo, formatted_msg);

    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("049", "t-049", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

/* A digest mismatch is retried up to LEGACY_TASK_CA_MAX_ATTEMPTS, and the exhausted cycle then
 * TRUNCATES the file (open+close, nothing between) so the installer cannot pin a partial anchor.
 * The WPK is never re-sent: the file is read once and the retries are confined to the CA. */
static void test_ca_sha1_mismatch_retries_then_truncates(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_export(LEGACY_TASK_CA_DEFAULT_PATH, TEST_CA_PEM);
    will_return(__wrap_remoted_module_tls_ca_matches_leaf, 1);
    expect_any(__wrap__mdebug1, formatted_msg); // "sending the manager CA ..."

    for (int attempt = 1; attempt <= LEGACY_TASK_CA_MAX_ATTEMPTS; attempt++) {
        expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);          // open
        expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);          // write
        expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);          // close
        expect_req_step("{\"error\":0,\"message\":\"deadbeef\"}", 0);    // sha1: wrong digest
        // debug1 while attempts remain, warning on the last -- the same ladder the WPK path uses.
        if (attempt == LEGACY_TASK_CA_MAX_ATTEMPTS) {
            expect_any(__wrap__mwarn, formatted_msg);
        } else {
            expect_any(__wrap__mdebug1, formatted_msg);
        }
    }

    expect_any(__wrap__mwarn, formatted_msg); // "could not deliver the manager CA ... after 3 attempt(s)"

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // truncate: open
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // truncate: close

    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("050", "t-050", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    // The CA's own failure must never leak into the task's result -- a RETRYABLE here would make the
    // caller re-stream the whole WPK to fix a two-kilobyte transfer.
    assert_false(no_response);
    cJSON_Delete(payload);
}

/* A no-response cuts the CA loop after ONE attempt and skips the truncate: both would only time out
 * again, and this thread still owes a sweep to every other connected agent. Exactly one CA 'open'
 * is queued, so a second attempt (or a truncate) would exhaust the mock queue and fail here. */
static void test_ca_no_response_breaks_early_and_skips_truncate(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_export(LEGACY_TASK_CA_DEFAULT_PATH, TEST_CA_PEM);
    will_return(__wrap_remoted_module_tls_ca_matches_leaf, 1);
    expect_any(__wrap__mdebug1, formatted_msg); // "sending the manager CA ..."

    expect_req_step(NULL, -1);                  // CA open: no ack at all
    expect_any(__wrap__mdebug1, formatted_msg); // "no response for step targeting 'upgrade'"
    expect_any(__wrap__mwarn, formatted_msg);   // "could not deliver ... after 1 attempt(s)"

    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("051", "t-051", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    // The CA's no-response must NOT propagate: doing so would defer the task to
    // legacy_task_retry_list and re-deliver an upgrade the agent has already been told to run.
    assert_false(no_response);
    cJSON_Delete(payload);
}

/* ---------------------------------------------------------------------- */
/* Retry loop boundedness (legacy_upgrade_poll_cycle)                      */
/* ---------------------------------------------------------------------- */

static keyentry *make_key(const char *id, int sock) {
    keyentry *key;
    os_calloc(1, sizeof(keyentry), key);
    key->id = strdup(id);
    key->sock = sock;
    return key;
}

/* Builds a single-agent, single-remote_upgrade-task poll cycle scenario and lets the caller queue
 * whatever req_send_and_wait()/log expectations it needs for the push attempt(s) before invoking
 * legacy_upgrade_poll_cycle(). Returns the allocated keyentries array; *out_response is set to the
 * heap-allocated task-manager response string. Both must stay alive until after
 * legacy_upgrade_poll_cycle() runs (mock() values are dequeued lazily, not at will_return() time)
 * and are freed by free_single_task_poll_cycle(). */
static keyentry **setup_single_task_poll_cycle(const char *agent_id, int agent_id_int, const char *version,
                                                int sock_id, char **out_response) {
    keyentry **keyentries;
    os_calloc(1, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key(agent_id, sock_id);
    keys.keyentries = keyentries;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"

    expect_cache_miss(agent_id);
    expect_wdb_version(agent_id_int, version);
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    // The real wire shape: the Task Manager hands the payload back as the JSON object the producer
    // stored (see apiHandlers.cpp takePendingAgentTasks and api_test.cpp).
    cJSON *task_up = cJSON_CreateObject();
    cJSON_AddStringToObject(task_up, "task_id", "t-retry");
    cJSON_AddStringToObject(task_up, "task_type", "remote_upgrade");
    cJSON_AddItemToObject(task_up, "payload", build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh"));

    cJSON *tasks_array = cJSON_CreateArray();
    cJSON_AddItemToArray(tasks_array, task_up);

    cJSON *response_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(response_obj, "status", "ok");
    cJSON_AddItemToObject(response_obj, "tasks", tasks_array);
    char *response = cJSON_PrintUnformatted(response_obj);
    cJSON_Delete(response_obj);
    *out_response = response;

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, response);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    return keyentries;
}

static void free_single_task_poll_cycle(keyentry **keyentries, char *response) {
    os_free(response);
    os_free(keyentries[0]->id);
    os_free(keyentries[0]);
    os_free(keyentries);
}

/* A RETRYABLE first attempt -- a *rejection* (the agent answered, just not with success), not a
 * no-response -- followed by a fully successful second attempt must recover within the same cycle:
 * exactly 2 delivery attempts, no "giving up" log, and the task never touches
 * legacy_task_retry_list. A no-response, unlike a rejection, would instead cut the in-cycle loop
 * short after just one attempt (see test_poll_cycle_no_response_defers_to_retry_list_then_succeeds_next_cycle). */
static void test_poll_cycle_retry_recovers_within_same_cycle(void **state) {
    (void) state;

    char *response = NULL;
    keyentry **keyentries = setup_single_task_poll_cycle("060", 60, "Wazuh v4.14.6", 70, &response);

    // Attempt 1: lock_restart succeeds, 'open' is rejected with a generic (not "not ready") error --
    // a rejection, not a no-response.
    expect_any(__wrap__minfo, formatted_msg); // "delivering..." (attempt 1)
    expect_req_step("ok ", 0);                                    // lock_restart
    expect_req_step("{\"error\":1,\"message\":\"busy\"}", 0);     // open: rejected
    // debug1, not warning: attempt 1 of LEGACY_TASK_MAX_PUSH_ATTEMPTS still has budget left.
    expect_any(__wrap__mdebug1, formatted_msg); // "rejected step targeting 'open': busy"
    expect_any(__wrap__mdebug1, formatted_msg); // "'open' step failed..."
    // "busy" isn't LEGACY_TASK_AGENT_NOT_READY_MESSAGE, so no backoff sleep: an unexpected
    // __wrap_sleep call here would fail the test.

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);
    expect_full_successful_push(fake_file, "abc123"); // attempt 2: succeeds fully

    // No "giving up" mwarn is queued: if the code logged one after a SUCCESS, the mock string
    // wouldn't match (this uses expect_any elsewhere, so absence is enforced by exhausting exactly
    // the calls above and no more).
    legacy_upgrade_poll_cycle();

    // The url must be ABSOLUTE. libcurl parses it before it looks at CURLOPT_UNIX_SOCKET_PATH and
    // rejects a bare path with CURLE_URL_MALFORMAT and no HTTP status, which this poller cannot
    // distinguish from a task manager that is not listening -- so the poll would silently return
    // nothing for every cycle, forever.
    const uhttp_captured_options_t *sent = uhttp_wrappers_last_options();
    assert_string_equal(sent->url, "http://localhost/v1/tasks/pending");
    assert_string_equal(sent->unix_socket_path, "queue/sockets/task-http.sock");

    free_single_task_poll_cycle(keyentries, response);
}

/* Every attempt is a REJECTION (the agent answers "busy" every time, never a no-response): the
 * in-cycle loop must stop after exactly LEGACY_TASK_MAX_PUSH_ATTEMPTS attempts and log "giving up".
 * Mock queues are sized for exactly that many attempts -- one more attempt would hit an empty queue
 * and fail the test, which is the boundedness guarantee this test exists to prove. Attempts before
 * the last log at debug1; only the last one escalates to warning (see
 * LEGACY_TASK_MAX_PUSH_ATTEMPTS's doc comment). A no-response, by contrast, would cut this loop
 * short after a single attempt instead of spending the whole budget (see
 * test_poll_cycle_no_response_defers_to_retry_list_then_succeeds_next_cycle) -- this test's
 * rejection-only sequence is what proves the in-cycle budget is actually spent, not skipped. */
static void test_poll_cycle_retry_exhausts_cap_and_gives_up(void **state) {
    (void) state;

    char *response = NULL;
    keyentry **keyentries = setup_single_task_poll_cycle("061", 61, "Wazuh v4.14.6", 71, &response);

    for (int attempt = 1; attempt <= LEGACY_TASK_MAX_PUSH_ATTEMPTS; attempt++) {
        bool is_last_attempt = (attempt == LEGACY_TASK_MAX_PUSH_ATTEMPTS);
        expect_any(__wrap__minfo, formatted_msg); // "delivering..." (each attempt re-logs it)
        expect_req_step("ok ", 0);                                  // lock_restart succeeds
        expect_req_step("{\"error\":1,\"message\":\"busy\"}", 0);   // open: rejected, every attempt
        if (is_last_attempt) {
            expect_any(__wrap__mwarn, formatted_msg); // "rejected step targeting 'open': busy"
            expect_any(__wrap__mwarn, formatted_msg); // "'open' step failed..."
        } else {
            expect_any(__wrap__mdebug1, formatted_msg);
            expect_any(__wrap__mdebug1, formatted_msg); // "'open' step failed..."
        }
    }

    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '061': task 't-retry' did not succeed after 5 attempt(s) of "
        "rejections, giving up");

    // This poller does not report a task's outcome back to the Task Manager in any way (see the
    // file header comment) -- no second Task Manager round trip follows the "giving up" log.
    legacy_upgrade_poll_cycle();

    free_single_task_poll_cycle(keyentries, response);
}

/* A PERMANENT failure on the first attempt (invalid payload) must short-circuit immediately and
 * waste no retry budget: the mock queue is sized for exactly one attempt, and no "giving up" log
 * fires (that log is RETRYABLE-only). */
static void test_poll_cycle_permanent_failure_short_circuits_no_retry(void **state) {
    (void) state;

    keyentry **keyentries;
    os_calloc(1, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key("062", 72);
    keys.keyentries = keyentries;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"

    expect_cache_miss("062");
    expect_wdb_version(62, "Wazuh v4.14.6");
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    // Incomplete payload (missing "installer") -- this classifies PERMANENT (upgrade-no-ack is the
    // other PERMANENT case, but that requires a full six-step mock sequence; the incomplete-payload
    // case is the simplest one-shot PERMANENT proof).
    cJSON *bad_payload_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(bad_payload_obj, "wpk_file", "wazuh_agent.wpk");
    cJSON_AddStringToObject(bad_payload_obj, "wpk_sha1", "abc123");

    cJSON *task_up = cJSON_CreateObject();
    cJSON_AddStringToObject(task_up, "task_id", "t-bad");
    cJSON_AddStringToObject(task_up, "task_type", "remote_upgrade");
    cJSON_AddItemToObject(task_up, "payload", bad_payload_obj);

    cJSON *tasks_array = cJSON_CreateArray();
    cJSON_AddItemToArray(tasks_array, task_up);

    cJSON *response_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(response_obj, "status", "ok");
    cJSON_AddItemToObject(response_obj, "tasks", tasks_array);
    char *response = cJSON_PrintUnformatted(response_obj);
    cJSON_Delete(response_obj);

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, response);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    // Exactly one merror ("invalid or incomplete...") is queued: if the loop retried, no
    // req_send_and_wait mock exists at all for this task, so a retry attempt would abort the test
    // via an unexpected-call error long before reaching a second "invalid payload" check.
    expect_any(__wrap__merror, formatted_msg); // "invalid or incomplete remote_upgrade payload..."

    // This poller does not report a task's outcome back to the Task Manager in any way (see the
    // file header comment) -- no second Task Manager round trip follows the permanent failure.
    legacy_upgrade_poll_cycle();

    free_single_task_poll_cycle(keyentries, response);
}

/* ---------------------------------------------------------------------- */
/* Poll cycle: version-gate ordering + task-type filtering + bounded retry  */
/* ---------------------------------------------------------------------- */

/* One cycle, three connected agents:
 *  - '040' is >= v5.0.0: get_pending_tasks must never be reached for it.
 *  - '041' is < v5.0.0: its remote_upgrade task delivers, its active_response task is dropped
 *    (only 6 req_send_and_wait calls, not 12).
 *  - '042' is < v5.0.0: its remote_upgrade task's first step fails every attempt, retried up to
 *    LEGACY_TASK_MAX_PUSH_ATTEMPTS times, then given up on. */
static void test_poll_cycle_gating_filtering_and_bounded_retry(void **state) {
    (void) state;

    keyentry **keyentries;
    os_calloc(3, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key("040", 5);
    keyentries[1] = make_key("041", 6);
    keyentries[2] = make_key("042", 7);
    keys.keyentries = keyentries;
    keys.keysize = 3;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 3 connected agent(s)"

    // Agent 040: >= v5.0.0.
    expect_cache_miss("040");
    expect_wdb_version(40, "Wazuh v5.0.0");
    expect_any(__wrap__mdebug2, formatted_msg); // "is on ... >= v5.0.0, skipping"

    // Agent 041: eligible, mixed task batch.
    expect_cache_miss("041");
    expect_wdb_version(41, "Wazuh v4.14.6");
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    // Payloads are nested JSON objects, the shape the Task Manager's pending route actually answers
    // with (apiHandlers.cpp takePendingAgentTasks).
    cJSON *task_ar = cJSON_CreateObject();
    cJSON_AddStringToObject(task_ar, "task_id", "t-ar");
    cJSON_AddStringToObject(task_ar, "task_type", "active_response");
    cJSON_AddItemToObject(task_ar, "payload", cJSON_CreateObject());

    cJSON *task_up = cJSON_CreateObject();
    cJSON_AddStringToObject(task_up, "task_id", "t-up");
    cJSON_AddStringToObject(task_up, "task_type", "remote_upgrade");
    cJSON_AddItemToObject(task_up, "payload", build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh"));

    cJSON *tasks_array = cJSON_CreateArray();
    cJSON_AddItemToArray(tasks_array, task_ar);
    cJSON_AddItemToArray(tasks_array, task_up);

    cJSON *response_041_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(response_041_obj, "status", "ok");
    cJSON_AddItemToObject(response_041_obj, "tasks", tasks_array);
    char *response_041 = cJSON_PrintUnformatted(response_041_obj);
    cJSON_Delete(response_041_obj);

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, response_041);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    // The unsupported task type is simply logged and dropped -- no push attempted for it, and it's
    // never reintroduced later (a pre-v5.0.0 agent has no legacy delivery path at all for a
    // non-remote_upgrade task type, retrying would hit the exact same rejection).
    expect_any(__wrap__minfo, formatted_msg);

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);
    expect_full_successful_push(fake_file, "abc123");

    // Agent 042: eligible, one remote_upgrade task whose push fails at the first step on every attempt.
    expect_cache_miss("042");
    expect_wdb_version(42, "Wazuh v4.10.0");
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    cJSON *task_up_2 = cJSON_CreateObject();
    cJSON_AddStringToObject(task_up_2, "task_id", "t-up-2");
    cJSON_AddStringToObject(task_up_2, "task_type", "remote_upgrade");
    cJSON_AddItemToObject(task_up_2, "payload", build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh"));

    cJSON *tasks_array_2 = cJSON_CreateArray();
    cJSON_AddItemToArray(tasks_array_2, task_up_2);

    cJSON *response_042_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(response_042_obj, "status", "ok");
    cJSON_AddItemToObject(response_042_obj, "tasks", tasks_array_2);
    char *response_042 = cJSON_PrintUnformatted(response_042_obj);
    cJSON_Delete(response_042_obj);

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, response_042);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    // Every attempt is a REJECTION (agent answers "busy" at the 'open' step, never a no-response),
    // so this is retried in-cycle up to LEGACY_TASK_MAX_PUSH_ATTEMPTS times -- queue exactly that
    // many failing attempts, or the loop trying a further attempt would hit an empty mock queue and
    // fail the test (the boundedness guarantee this proves). Attempts before the last log at
    // debug1; only the last one escalates to warning.
    for (int attempt = 1; attempt <= LEGACY_TASK_MAX_PUSH_ATTEMPTS; attempt++) {
        bool is_last_attempt = (attempt == LEGACY_TASK_MAX_PUSH_ATTEMPTS);
        expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."
        expect_req_step("ok ", 0);                                  // lock_restart succeeds
        expect_req_step("{\"error\":1,\"message\":\"busy\"}", 0);   // open: rejected, every attempt
        if (is_last_attempt) {
            expect_any(__wrap__mwarn, formatted_msg); // "rejected step targeting 'open': busy"
            expect_any(__wrap__mwarn, formatted_msg); // "'open' step failed, aborting push"
        } else {
            expect_any(__wrap__mdebug1, formatted_msg);
            expect_any(__wrap__mdebug1, formatted_msg); // "'open' step failed, aborting push"
        }
    }

    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '042': task 't-up-2' did not succeed after 5 attempt(s) of "
        "rejections, giving up");

    // This poller does not report a task's outcome back to the Task Manager in any way (see the
    // file header comment) -- no second Task Manager round trip follows the "giving up" log.
    legacy_upgrade_poll_cycle();

    os_free(response_041);
    os_free(response_042);

    os_free(keyentries[0]->id);
    os_free(keyentries[0]);
    os_free(keyentries[1]->id);
    os_free(keyentries[1]);
    os_free(keyentries[2]->id);
    os_free(keyentries[2]);
    os_free(keyentries);
}

/* A task whose "payload" field is not a JSON object (malformed at the task-shape level, before its
 * fields are ever looked at) is simply logged and dropped -- this poller never reports a task's
 * outcome back to the Task Manager (see the file header comment), so it stays 'delivered' in
 * tasks.db regardless; the manager's own log is the only record of this failure. */
static void test_poll_cycle_invalid_payload_logged_and_dropped(void **state) {
    (void) state;

    keyentry **keyentries;
    os_calloc(1, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key("045", 15);
    keys.keyentries = keyentries;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"

    expect_cache_miss("045");
    expect_wdb_version(45, "Wazuh v4.14.6");
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    cJSON *task_bad = cJSON_CreateObject();
    cJSON_AddStringToObject(task_bad, "task_id", "t-bad-payload");
    cJSON_AddStringToObject(task_bad, "task_type", "remote_upgrade");
    cJSON_AddNumberToObject(task_bad, "payload", 42); // neither an object nor a string

    cJSON *tasks_array = cJSON_CreateArray();
    cJSON_AddItemToArray(tasks_array, task_bad);

    cJSON *response_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(response_obj, "status", "ok");
    cJSON_AddItemToObject(response_obj, "tasks", tasks_array);
    char *response = cJSON_PrintUnformatted(response_obj);
    cJSON_Delete(response_obj);

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, response);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    expect_any(__wrap__merror, formatted_msg); // "has an invalid payload, not delivered"

    // No req_send_and_wait mock is queued: an invalid payload must never reach the six-step push.
    // This poller does not report a task's outcome back to the Task Manager in any way -- no
    // second Task Manager round trip follows.
    legacy_upgrade_poll_cycle();

    os_free(response);
    os_free(keyentries[0]->id);
    os_free(keyentries[0]);
    os_free(keyentries);
}

/* Same as above, but for a payload handed back as a JSON *string* -- the shape the retired
 * wazuh-db implementation answered with, which the Task Manager no longer produces. */
static void test_poll_cycle_string_payload_logged_and_dropped(void **state) {
    (void) state;

    keyentry **keyentries;
    os_calloc(1, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key("046", 17);
    keys.keyentries = keyentries;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"

    expect_cache_miss("046");
    expect_wdb_version(46, "Wazuh v4.14.6");
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    cJSON *task_bad = cJSON_CreateObject();
    cJSON_AddStringToObject(task_bad, "task_id", "t-string-payload");
    cJSON_AddStringToObject(task_bad, "task_type", "remote_upgrade");
    // A string, even one carrying a well-formed object, is not the contract: the poller must not
    // parse its way around a server that stopped nesting the object.
    cJSON_AddStringToObject(task_bad, "payload", "{\"wpk_file\":\"wazuh_agent.wpk\",\"wpk_sha1\":\"abc123\",\"installer\":\"upgrade.sh\"}");

    cJSON *tasks_array = cJSON_CreateArray();
    cJSON_AddItemToArray(tasks_array, task_bad);

    cJSON *response_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(response_obj, "status", "ok");
    cJSON_AddItemToObject(response_obj, "tasks", tasks_array);
    char *response = cJSON_PrintUnformatted(response_obj);
    cJSON_Delete(response_obj);

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, response);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    // No req_send_and_wait mock is queued: a string payload must never reach the six-step push.
    expect_any(__wrap__merror, formatted_msg); // "has an invalid payload, not delivered"

    legacy_upgrade_poll_cycle();

    os_free(response);
    os_free(keyentries[0]->id);
    os_free(keyentries[0]);
    os_free(keyentries);
}

/* R15 (previously missing): an eligible (<v5.0.0) agent whose get_pending_tasks response has zero
 * pending tasks. Must not crash, must not log anything spurious, and the cycle must move on to
 * completion cleanly (nothing left in any mock queue at the end). */
static void test_poll_cycle_eligible_agent_zero_pending_tasks(void **state) {
    (void) state;

    keyentry **keyentries;
    os_calloc(1, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key("050", 8);
    keys.keyentries = keyentries;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"

    expect_cache_miss("050");
    expect_wdb_version(50, "Wazuh v4.14.6");
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    cJSON *response_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(response_obj, "status", "ok");
    cJSON_AddItemToObject(response_obj, "tasks", cJSON_CreateArray());
    char *response = cJSON_PrintUnformatted(response_obj);
    cJSON_Delete(response_obj);

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, response);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    // No req_send_and_wait/minfo/merror calls are queued: an empty task list must not attempt
    // any push and must not log a failure -- any unexpected call here fails the test.
    legacy_upgrade_poll_cycle();

    os_free(response);
    os_free(keyentries[0]->id);
    os_free(keyentries[0]);
    os_free(keyentries);
}

/* A remote_upgrade task missing its 'task_id' field that also gets no response at all can't be
 * keyed into legacy_task_retry_list -- must be loudly logged (merror), not silently dropped, since
 * it's already 'delivered' in tasks.db (get_pending_tasks's own side effect) and will otherwise
 * never be offered again. */
static void test_poll_cycle_no_response_without_task_id_is_logged_not_retried(void **state) {
    (void) state;

    keyentry **keyentries;
    os_calloc(1, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key("072", 84);
    keys.keyentries = keyentries;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"

    expect_cache_miss("072");
    expect_wdb_version(72, "Wazuh v4.14.6");
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    cJSON *task_up = cJSON_CreateObject();
    // "task_id" deliberately omitted.
    cJSON_AddStringToObject(task_up, "task_type", "remote_upgrade");
    cJSON_AddItemToObject(task_up, "payload", build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh"));

    cJSON *tasks_array = cJSON_CreateArray();
    cJSON_AddItemToArray(tasks_array, task_up);

    cJSON *response_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(response_obj, "status", "ok");
    cJSON_AddItemToObject(response_obj, "tasks", tasks_array);
    char *response = cJSON_PrintUnformatted(response_obj);
    cJSON_Delete(response_obj);

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, response);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    // lock_restart gets no response at all -- a single attempt (attempt 1 of 5, not the last), so
    // this logs at debug1, not warning.
    expect_any(__wrap__minfo, formatted_msg); // "delivering..."
    expect_req_step(NULL, -1);
    expect_any(__wrap__mdebug1, formatted_msg); // "no response for step targeting 'com'"
    expect_any(__wrap__mdebug1, formatted_msg); // "'lock_restart' step failed, aborting push"

    expect_string(__wrap__merror, formatted_msg,
        "legacy_task_delivery: agent '072': a remote_upgrade task got no response but has no "
        "'task_id', cannot add it to the retry list -- it will not be retried");

    legacy_upgrade_poll_cycle();

    os_free(response);
    os_free(keyentries[0]->id);
    os_free(keyentries[0]);
    os_free(keyentries);
}

/* ---------------------------------------------------------------------- */
/* legacy_task_retry_list -- direct unit coverage                          */
/* ---------------------------------------------------------------------- */

static void test_retry_list_add_and_contains(void **state) {
    (void) state;

    expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."
    legacy_task_retry_list_add("100", "t-100", "{}", time(0));

    assert_true(legacy_task_retry_list_contains("t-100"));
    assert_false(legacy_task_retry_list_contains("t-does-not-exist"));
}

/* get_pending_tasks can never hand back the same task_id twice in practice (it's already
 * 'delivered' after the first read), but a duplicate add must still be a safe no-op rather than
 * silently double-queuing the same task. */
static void test_retry_list_add_dedup_same_task_id_is_noop(void **state) {
    (void) state;

    expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."
    legacy_task_retry_list_add("101", "t-101", "{}", time(0));

    expect_string(__wrap__mdebug1, formatted_msg,
        "legacy_task_delivery: agent '101': task 't-101' is already in the retry list, not duplicating");
    legacy_task_retry_list_add("101", "t-101", "{\"different\":\"payload\"}", time(0));

    assert_true(legacy_task_retry_list_contains("t-101"));
}

/* Entries older than LEGACY_TASK_RETRY_MAX_AGE_SEC must be dropped -- without this, a task for an
 * agent that never comes back ready would be retried forever. */
static void test_retry_list_purge_expired_removes_old_entries(void **state) {
    (void) state;

    time_t old_deferred_at = time(0) - LEGACY_TASK_RETRY_MAX_AGE_SEC - 1;
    expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."
    legacy_task_retry_list_add("102", "t-102-old", "{}", old_deferred_at);

    expect_any(__wrap__mdebug1, formatted_msg); // "dropped from the retry list, older than..."
    legacy_task_retry_list_purge_expired();

    assert_false(legacy_task_retry_list_contains("t-102-old"));
}

/* A fresh entry (well within the age bound) must survive a purge untouched -- no log call is
 * queued, so an unexpected removal here would fail the test via an unexpected-call error. */
static void test_retry_list_purge_expired_keeps_fresh_entries(void **state) {
    (void) state;

    expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."
    legacy_task_retry_list_add("103", "t-103-fresh", "{}", time(0));

    legacy_task_retry_list_purge_expired();

    assert_true(legacy_task_retry_list_contains("t-103-fresh"));
}

/* Once the list is at LEGACY_TASK_RETRY_LIST_MAX_SIZE, adding one more must evict the single
 * oldest entry (by deferred_at) to make room, rather than growing unbounded or rejecting the new
 * task outright. */
static void test_retry_list_evicts_oldest_when_full(void **state) {
    (void) state;

    time_t base = 1700000000;
    char task_id[32];

    for (int i = 0; i < LEGACY_TASK_RETRY_LIST_MAX_SIZE; i++) {
        snprintf(task_id, sizeof(task_id), "t-fill-%d", i);
        expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."
        legacy_task_retry_list_add("104", task_id, "{}", base + i);
    }

    assert_true(legacy_task_retry_list_contains("t-fill-0")); // the oldest, so far

    expect_any(__wrap__mwarn, formatted_msg); // "retry list full (...), dropping oldest task..."
    expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."
    legacy_task_retry_list_add("104", "t-overflow", "{}", base + LEGACY_TASK_RETRY_LIST_MAX_SIZE);

    assert_false(legacy_task_retry_list_contains("t-fill-0")); // evicted
    assert_true(legacy_task_retry_list_contains("t-overflow"));
}

/* Core cross-cycle guarantee: a task whose push gets no response at all must not be lost -- it's
 * deferred to legacy_task_retry_list and retried on a later cycle without blocking the rest of
 * that first cycle's sweep, then removed from the list once it succeeds. */
static void test_poll_cycle_no_response_defers_to_retry_list_then_succeeds_next_cycle(void **state) {
    (void) state;

    char *response = NULL;
    keyentry **keyentries = setup_single_task_poll_cycle("070", 70, "Wazuh v4.14.6", 80, &response);

    // Cycle 1: lock_restart gets no response at all. legacy_task_attempt_delivery() breaks after
    // this single attempt (attempt 1 of 5, so is_last_attempt is false -- debug1, not warning) and
    // hands the task to legacy_task_retry_list instead of spending the rest of the in-cycle budget.
    expect_any(__wrap__minfo, formatted_msg); // "delivering..."
    expect_req_step(NULL, -1);                // lock_restart: no ack at all
    expect_any(__wrap__mdebug1, formatted_msg); // "no response for step targeting 'com'"
    expect_any(__wrap__mdebug1, formatted_msg); // "'lock_restart' step failed, aborting push"
    expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."

    legacy_upgrade_poll_cycle();

    free_single_task_poll_cycle(keyentries, response);

    // Cycle 2: same agent still connected. The task resurfaces from legacy_task_retry_list itself
    // -- not from a fresh get_pending_tasks call -- and this time succeeds fully. The normal sweep
    // still runs afterwards for this cycle too, finding zero further pending tasks.
    keyentry **keyentries2;
    os_calloc(1, sizeof(keyentry *), keyentries2);
    keyentries2[0] = make_key("070", 81);
    keys.keyentries = keyentries2;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"

    // The retry list re-gates on version before pushing, same as the normal sweep: an entry can
    // outlive the agent's own upgrade to v5.0.0 by another route.
    expect_cache_miss("070");
    expect_wdb_version(70, "Wazuh v4.14.6");

    expect_any(__wrap__mdebug1, formatted_msg); // "retrying task '...' from the retry list (attempt 2)"

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);
    expect_full_successful_push(fake_file, "abc123");

    expect_cache_miss("070");
    expect_wdb_version(70, "Wazuh v4.14.6");
    expect_any(__wrap__mdebug2, formatted_msg); // "is eligible, retrieving pending tasks"

    cJSON *empty_response_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(empty_response_obj, "status", "ok");
    cJSON_AddItemToObject(empty_response_obj, "tasks", cJSON_CreateArray());
    char *empty_response = cJSON_PrintUnformatted(empty_response_obj);
    cJSON_Delete(empty_response_obj);

    will_return(__wrap_uhttp_client_new, (void *)1);
    will_return(__wrap_uhttp_post, empty_response);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    legacy_upgrade_poll_cycle();

    os_free(empty_response);
    os_free(keyentries2[0]->id);
    os_free(keyentries2[0]);
    os_free(keyentries2);
}

/* An entry in legacy_task_retry_list for an agent that isn't connected this cycle must simply be
 * left alone -- no push attempted, still present afterwards for a later cycle to try again. */
static void test_poll_cycle_retry_list_entry_skipped_when_agent_not_connected(void **state) {
    (void) state;

    expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."
    legacy_task_retry_list_add("071", "t-071", "{}", time(0));

    keyentry **keyentries;
    os_calloc(1, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key("999", 83); // a different, unrelated connected agent
    keys.keyentries = keyentries;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"
    // No req_send_and_wait/minfo mock is queued for "t-071": if the code tried to retry it despite
    // '071' not being connected, an unexpected call would fail the test.

    expect_cache_miss("999");
    expect_wdb_version(999, NULL); // unknown version: skipped, no get_pending_tasks call either
    expect_any(__wrap__mdebug1, formatted_msg); // "has no known version, skipping..."

    legacy_upgrade_poll_cycle();

    assert_true(legacy_task_retry_list_contains("t-071"));

    os_free(keyentries[0]->id);
    os_free(keyentries[0]);
    os_free(keyentries);
}

static void test_poll_cycle_retry_list_entry_skipped_when_agent_is_now_v5(void **state) {
    (void) state;

    expect_any(__wrap__mdebug1, formatted_msg); // "task '...' added to the retry list..."
    legacy_task_retry_list_add("072", "t-072", "{}", time(0));

    keyentry **keyentries;
    os_calloc(1, sizeof(keyentry *), keyentries);
    keyentries[0] = make_key("072", 84);
    keys.keyentries = keyentries;
    keys.keysize = 1;

    expect_any(__wrap__mdebug2, formatted_msg); // "checking 1 connected agent(s)"

    // The agent reached v5.0.0 by another route while its task sat in the retry list. No
    // req_send_and_wait mock is queued: pushing a legacy step to it would fail the test.
    // Version-gated twice this cycle -- once by the retry list, once by the normal sweep.
    expect_cache_miss("072");
    expect_wdb_version(72, "Wazuh v5.0.0");
    expect_any(__wrap__mdebug2, formatted_msg); // "is on 'v5.0.0' (>= v5.0.0), skipping"

    expect_cache_miss("072");
    expect_wdb_version(72, "Wazuh v5.0.0");
    expect_any(__wrap__mdebug2, formatted_msg); // same, from the normal sweep

    legacy_upgrade_poll_cycle();

    // Kept, not dropped: only the age bound retires an entry the gate keeps rejecting.
    assert_true(legacy_task_retry_list_contains("t-072"));

    os_free(keyentries[0]->id);
    os_free(keyentries[0]);
    os_free(keyentries);
}

/* Tests for legacy_task_process_upgrade_ack() -- the ack must always be replied to with
 * clear_upgrade_result when it's a recognized upgrade_update_status message, regardless of the
 * reported outcome, and never touch any task's stored status (that's out of scope -- 'delivered'
 * is the Task Manager's own terminal state for a legacy push, by design). */

void test_process_upgrade_ack_success_replies_clear_upgrade_result(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg); // "reported upgrade result ..."

    // No req_send_and_wait mock queued: proves the ack call only enqueues, it does not block on
    // the reply round-trip itself.
    bool result = legacy_task_process_upgrade_ack("001",
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":0,"
        "\"message\":\"Upgrade was successful\",\"status\":\"Done\"}}");

    assert_true(result);

    expect_string(__wrap_req_send_and_wait, agent_id, "001");
    expect_string(__wrap_req_send_and_wait, payload, "upgrade {\"command\":\"clear_upgrade_result\",\"parameters\":{}}");
    will_return(__wrap_req_send_and_wait, "{\"error\":0}");
    will_return(__wrap_req_send_and_wait, 0);

    drain_acks();
}

void test_process_upgrade_ack_failure_still_replies_clear_upgrade_result(void **state) {
    (void) state;

    // A non-zero error is a genuine agent-side upgrade failure: warning, so it isn't silently
    // missed by severity-filtered log monitoring, but not error -- the delivery itself succeeded
    // and the manager has nothing to retry or fix.
    expect_any(__wrap__mwarn, formatted_msg); // "reported upgrade result ..."

    bool result = legacy_task_process_upgrade_ack("002",
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":2,"
        "\"message\":\"Upgrade failed\",\"status\":\"Failed\"}}");

    assert_true(result);

    // Reported outcome doesn't matter -- still enqueues and, on drain, still replies.
    expect_string(__wrap_req_send_and_wait, agent_id, "002");
    expect_string(__wrap_req_send_and_wait, payload, "upgrade {\"command\":\"clear_upgrade_result\",\"parameters\":{}}");
    will_return(__wrap_req_send_and_wait, "{\"error\":0}");
    will_return(__wrap_req_send_and_wait, 0);

    drain_acks();
}

void test_process_upgrade_ack_malformed_json_ignored(void **state) {
    (void) state;

    expect_string(__wrap__mdebug1, formatted_msg,
        "legacy_task_delivery: agent '003' sent an unparseable upgrade acknowledgment, ignoring");

    // No req_send_and_wait call queued -- any call here fails the test.
    bool result = legacy_task_process_upgrade_ack("003", "not json");

    assert_false(result);

    // Nothing was enqueued for a rejected ack: draining with no mocks queued must be a no-op.
    drain_acks();
}

void test_process_upgrade_ack_unexpected_command_ignored(void **state) {
    (void) state;

    expect_string(__wrap__mdebug1, formatted_msg,
        "legacy_task_delivery: agent '004' sent an upgrade acknowledgment with an unexpected "
        "'command', ignoring");

    bool result = legacy_task_process_upgrade_ack("004", "{\"command\":\"something_else\",\"parameters\":{}}");

    assert_false(result);

    drain_acks();
}

void test_process_upgrade_ack_missing_parameters_ignored(void **state) {
    (void) state;

    expect_string(__wrap__mdebug1, formatted_msg,
        "legacy_task_delivery: agent '005' sent an upgrade acknowledgment with a missing or "
        "invalid 'parameters', ignoring");

    bool result = legacy_task_process_upgrade_ack("005", "{\"command\":\"upgrade_update_status\"}");

    assert_false(result);

    drain_acks();
}

void test_process_upgrade_ack_non_object_parameters_ignored(void **state) {
    (void) state;

    expect_string(__wrap__mdebug1, formatted_msg,
        "legacy_task_delivery: agent '005' sent an upgrade acknowledgment with a missing or "
        "invalid 'parameters', ignoring");

    bool result = legacy_task_process_upgrade_ack("005",
        "{\"command\":\"upgrade_update_status\",\"parameters\":\"not an object\"}");

    assert_false(result);

    drain_acks();
}

void test_process_upgrade_ack_missing_error_field_ignored(void **state) {
    (void) state;

    expect_string(__wrap__mdebug1, formatted_msg,
        "legacy_task_delivery: agent '005' sent an upgrade acknowledgment with a missing or "
        "invalid 'parameters.error', ignoring");

    bool result = legacy_task_process_upgrade_ack("005",
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"message\":\"x\",\"status\":\"Done\"}}");

    assert_false(result);

    drain_acks();
}

void test_process_upgrade_ack_missing_parameters_object_ignored(void **state) {
    (void) state;

    expect_string(__wrap__mdebug1, formatted_msg,
        "legacy_task_delivery: agent '005' sent an upgrade acknowledgment with a missing or "
        "invalid 'parameters', ignoring");

    // No "parameters" object at all: caught by the standalone 'parameters' guard, before
    // the 'parameters.error' check is ever reached.
    bool result = legacy_task_process_upgrade_ack("005",
        "{\"command\":\"upgrade_update_status\"}");

    assert_false(result);

    drain_acks();
}

void test_process_upgrade_ack_reply_failure_still_returns_true(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg); // "reported upgrade result ..."

    // The ack itself is well-formed and processed -- true even before any reply is attempted.
    bool result = legacy_task_process_upgrade_ack("006",
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":0,"
        "\"message\":\"Upgrade was successful\",\"status\":\"Done\"}}");

    assert_true(result);

    // The wire round-trip itself fails during drain: the warning must still fire there without
    // crashing.
    expect_string(__wrap_req_send_and_wait, agent_id, "006");
    expect_string(__wrap_req_send_and_wait, payload, "upgrade {\"command\":\"clear_upgrade_result\",\"parameters\":{}}");
    will_return(__wrap_req_send_and_wait, NULL);
    will_return(__wrap_req_send_and_wait, -1);

    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '006': no response for step targeting 'upgrade'");
    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '006': failed to deliver 'clear_upgrade_result', the agent "
        "may keep resending its upgrade acknowledgment");

    drain_acks();
}

/* Core regression proof: several distinct agents' acks arriving back-to-back must never block on
 * each other, however many arrive in a row -- the scenario a burst of simultaneous upgrade
 * completions produces. Expressed as an ordering/non-blocking property (zero req_send_and_wait
 * mocks queued while processing every ack) rather than real concurrency: cmocka's mocking model
 * is single-threaded, so a genuine multi-thread stress test would be flaky/non-portable here. */
void test_process_upgrade_ack_burst_of_agents_does_not_block(void **state) {
    (void) state;

    const char *agent_ids[] = {"010", "011", "012", "013"};
    const size_t n = sizeof(agent_ids) / sizeof(agent_ids[0]);

    for (size_t i = 0; i < n; i++) {
        expect_any(__wrap__minfo, formatted_msg);
        bool result = legacy_task_process_upgrade_ack(agent_ids[i],
            "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":0,"
            "\"message\":\"Upgrade was successful\",\"status\":\"Done\"}}");
        assert_true(result);
    }

    // One drain call flushes all of them, in FIFO enqueue order.
    for (size_t i = 0; i < n; i++) {
        expect_string(__wrap_req_send_and_wait, agent_id, agent_ids[i]);
        expect_string(__wrap_req_send_and_wait, payload,
                      "upgrade {\"command\":\"clear_upgrade_result\",\"parameters\":{}}");
        will_return(__wrap_req_send_and_wait, "{\"error\":0}");
        will_return(__wrap_req_send_and_wait, 0);
    }

    drain_acks();
}

/* Draining an empty queue must be a safe no-op: no crash, no wire call, no log. */
void test_drain_clear_upgrade_replies_empty_queue_is_noop(void **state) {
    (void) state;

    drain_acks();
}

#define TEST_SUCCESS_ACK \
    "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":0," \
    "\"message\":\"Upgrade was successful\",\"status\":\"Done\"}}"

static void expect_clear_upgrade_result(const char *agent_id, const char *response, int retcode) {
    expect_string(__wrap_req_send_and_wait, agent_id, agent_id);
    expect_string(__wrap_req_send_and_wait, payload, "upgrade {\"command\":\"clear_upgrade_result\",\"parameters\":{}}");
    will_return(__wrap_req_send_and_wait, response);
    will_return(__wrap_req_send_and_wait, retcode);
}

/* Acks repeated before the drain collapse into one reply per agent, and the repeats log nothing
 * above debug -- the agent, not the manager, decides how many it sends. */
void test_process_upgrade_ack_duplicate_same_agent_replies_once(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg);
    assert_true(legacy_task_process_upgrade_ack("020", TEST_SUCCESS_ACK));

    for (int i = 0; i < 3; i++) {
        expect_string(__wrap__mdebug2, formatted_msg,
            "legacy_task_delivery: agent '020' resent its upgrade acknowledgment, a clear_upgrade_result "
            "reply is already pending");
        // Still a recognized ack: the caller counts it as received.
        assert_true(legacy_task_process_upgrade_ack("020", TEST_SUCCESS_ACK));
    }

    expect_clear_upgrade_result("020", "{\"error\":0}", 0);

    drain_acks();
}

/* After a reply the agent did not answer, its next acks are not answered for the cooldown: one
 * agent that acks and never answers must not cost the poller a reply wait on every drain. */
void test_process_upgrade_ack_after_failed_reply_is_cooled_down(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg);
    assert_true(legacy_task_process_upgrade_ack("021", TEST_SUCCESS_ACK));

    expect_clear_upgrade_result("021", NULL, -1);
    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '021': no response for step targeting 'upgrade'");
    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '021': failed to deliver 'clear_upgrade_result', the agent "
        "may keep resending its upgrade acknowledgment");

    drain_acks();

    char expected[OS_SIZE_256];
    snprintf(expected, sizeof(expected),
             "legacy_task_delivery: agent '021' resent its upgrade acknowledgment, not replying within %ds "
             "of the previous clear_upgrade_result", LEGACY_TASK_ACK_RETRY_COOLDOWN_SEC);
    expect_string(__wrap__mdebug1, formatted_msg, expected);
    assert_true(legacy_task_process_upgrade_ack("021", TEST_SUCCESS_ACK));

    // Nothing queued: no req_send_and_wait mock is queued, so a reply here would fail the test.
    drain_acks();
}

/* A reply the agent answered retires the entry: a later ack (the next upgrade's) is answered again
 * at once, with no cooldown. */
void test_process_upgrade_ack_after_successful_reply_is_answered_again(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg);
    assert_true(legacy_task_process_upgrade_ack("022", TEST_SUCCESS_ACK));
    expect_clear_upgrade_result("022", "{\"error\":0}", 0);
    drain_acks();

    expect_any(__wrap__minfo, formatted_msg);
    assert_true(legacy_task_process_upgrade_ack("022", TEST_SUCCESS_ACK));
    expect_clear_upgrade_result("022", "{\"error\":0}", 0);
    drain_acks();
}

/* Past LEGACY_TASK_ACK_LIST_MAX_SIZE distinct agents, a new agent's ack queues nothing; the ones
 * already queued are unaffected. */
void test_process_upgrade_ack_list_full_refuses_new_agent(void **state) {
    (void) state;
    char agent_id[16];

    for (int i = 0; i < LEGACY_TASK_ACK_LIST_MAX_SIZE; i++) {
        snprintf(agent_id, sizeof(agent_id), "%05d", i);
        expect_any(__wrap__minfo, formatted_msg);
        assert_true(legacy_task_process_upgrade_ack(agent_id, TEST_SUCCESS_ACK));
    }

    char expected[OS_SIZE_256];
    snprintf(expected, sizeof(expected),
             "legacy_task_delivery: agent '99999': too many upgrade acknowledgments pending (%d), not "
             "replying to this one, the agent will resend it", LEGACY_TASK_ACK_LIST_MAX_SIZE);
    expect_string(__wrap__mdebug1, formatted_msg, expected);
    assert_true(legacy_task_process_upgrade_ack("99999", TEST_SUCCESS_ACK));

    // An agent already in the list is still deduplicated, not refused as "full".
    expect_any(__wrap__mdebug2, formatted_msg);
    assert_true(legacy_task_process_upgrade_ack("00000", TEST_SUCCESS_ACK));

    // Left undrained: test_teardown frees the list (checked under ASan/LeakSanitizer).
}

/* The drain starts no reply once its deadline has passed -- that is what keeps the next poll
 * cycle on schedule -- and what it leaves stays queued for the next drain. */
void test_drain_clear_upgrade_replies_stops_at_deadline(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg);
    assert_true(legacy_task_process_upgrade_ack("023", TEST_SUCCESS_ACK));

    // No req_send_and_wait mock queued: a reply here would fail the test.
    legacy_task_drain_clear_upgrade_replies(time(0));

    expect_clear_upgrade_result("023", "{\"error\":0}", 0);
    drain_acks();
}

/* ---------------------------------------------------------------------- */
/* Log injection: every agent-supplied string is logged with CR/LF escaped */
/* ---------------------------------------------------------------------- */

/* The formatted log line carries no raw CR/LF and does carry the escaped marker. Used where the
 * rest of the line holds a value the test does not pin (the CA digest). */
static int check_log_line_is_escaped(const LargestIntegralType value, const LargestIntegralType check_data) {
    const char *line = (const char *) value;
    const char *marker = (const char *) check_data;

    return strpbrk(line, "\r\n") == NULL && strstr(line, marker) != NULL;
}

void test_process_upgrade_ack_message_newlines_are_escaped(void **state) {
    (void) state;

    expect_string(__wrap__minfo, formatted_msg,
        "legacy_task_delivery: agent '007' reported upgrade result (error 0: done\\n2026/10/06 12:00:00 "
        "wazuh-manager-remoted: INFO: forged\\r), replying with clear_upgrade_result");

    assert_true(legacy_task_process_upgrade_ack("007",
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":0,"
        "\"message\":\"done\\n2026/10/06 12:00:00 wazuh-manager-remoted: INFO: forged\\r\"}}"));

    expect_string(__wrap_req_send_and_wait, agent_id, "007");
    expect_string(__wrap_req_send_and_wait, payload, "upgrade {\"command\":\"clear_upgrade_result\",\"parameters\":{}}");
    will_return(__wrap_req_send_and_wait, "{\"error\":0}");
    will_return(__wrap_req_send_and_wait, 0);

    drain_acks();
}

void test_process_upgrade_ack_failure_message_newlines_are_escaped(void **state) {
    (void) state;

    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '008' reported upgrade result (error 2: failed\\nforged), replying "
        "with clear_upgrade_result");

    assert_true(legacy_task_process_upgrade_ack("008",
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":2,\"message\":\"failed\\nforged\"}}"));

    expect_string(__wrap_req_send_and_wait, agent_id, "008");
    expect_string(__wrap_req_send_and_wait, payload, "upgrade {\"command\":\"clear_upgrade_result\",\"parameters\":{}}");
    will_return(__wrap_req_send_and_wait, "{\"error\":0}");
    will_return(__wrap_req_send_and_wait, 0);

    drain_acks();
}

static void test_deliver_rejection_message_newlines_are_escaped(void **state) {
    (void) state;

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                          // lock_restart
    expect_req_step("{\"error\":1,\"message\":\"busy\\nforged\"}", 0); // open: rejected
    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '060' rejected step targeting 'upgrade': busy\\nforged");
    expect_any(__wrap__mwarn, formatted_msg); // "'open' step failed, aborting push"

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("060", "t-060", payload, true, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    cJSON_Delete(payload);
}

static void test_deliver_sha1_mismatch_newlines_are_escaped(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_any(__wrap__minfo, formatted_msg); // "delivering remote_upgrade task..."

    expect_req_step("ok ", 0);                                  // lock_restart
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // open

    expect_string(__wrap_wfopen, path, "var/upgrade/wazuh_agent.wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fake_file);

    expect_fread("hello", 5);
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // write
    expect_fread("", 0);
    expect_fclose(fake_file, 0);

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);              // close
    expect_req_step("{\"error\":0,\"message\":\"dead\\nbeef\"}", 0);    // sha1: injected digest
    expect_string(__wrap__mwarn, formatted_msg,
        "legacy_task_delivery: agent '061': sha1 mismatch after transfer (expected 'abc123', got "
        "'dead\\nbeef'), aborting");

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("061", "t-061", payload, true, &no_response), LEGACY_TASK_PUSH_RETRYABLE);
    cJSON_Delete(payload);
}

static void test_deliver_exit_status_newlines_are_escaped(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_delivery_success();                                       // step 5b

    expect_req_step("{\"error\":0,\"message\":\"1\\nforged\"}", 0);    // upgrade: injected status
    expect_string(__wrap__merror, formatted_msg,
        "legacy_task_delivery: agent '062': installer script failed (exit status: 1\\nforged)");

    cJSON *payload = build_payload("wazuh_agent.wpk", "abc123", "upgrade.sh");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("062", "t-062", payload, true, &no_response), LEGACY_TASK_PUSH_PERMANENT);
    cJSON_Delete(payload);
}

static void test_ca_sha1_mismatch_newlines_are_escaped(void **state) {
    (void) state;

    FILE *fake_file = tmpfile();
    assert_non_null(fake_file);

    expect_wpk_transfer_up_to_sha1(fake_file);
    expect_ca_export(LEGACY_TASK_CA_DEFAULT_PATH, TEST_CA_PEM);
    will_return(__wrap_remoted_module_tls_ca_matches_leaf, 1);
    expect_any(__wrap__mdebug1, formatted_msg); // "sending the manager CA ..."

    for (int attempt = 1; attempt <= LEGACY_TASK_CA_MAX_ATTEMPTS; attempt++) {
        expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);              // open
        expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);              // write
        expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);              // close
        expect_req_step("{\"error\":0,\"message\":\"dead\\r\\nbeef\"}", 0);  // sha1: injected digest
        if (attempt == LEGACY_TASK_CA_MAX_ATTEMPTS) {
            expect_check(__wrap__mwarn, formatted_msg, check_log_line_is_escaped,
                         (LargestIntegralType)(uintptr_t)"got 'dead\\r\\nbeef'");
        } else {
            expect_check(__wrap__mdebug1, formatted_msg, check_log_line_is_escaped,
                         (LargestIntegralType)(uintptr_t)"got 'dead\\r\\nbeef'");
        }
    }

    expect_any(__wrap__mwarn, formatted_msg); // "could not deliver the manager CA ... after 3 attempt(s)"

    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // truncate: open
    expect_req_step("{\"error\":0,\"message\":\"ok\"}", 0);      // truncate: close

    expect_upgrade_step_and_success();

    cJSON *payload = build_payload_versioned("wazuh_agent.wpk", "abc123", "upgrade.sh", "v5.0.0");
    bool no_response = false;
    assert_int_equal(deliver_remote_upgrade("063", "t-063", payload, true, &no_response), LEGACY_TASK_PUSH_SUCCESS);
    cJSON_Delete(payload);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_version_gate_unknown_version_skips, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_version_gate_unparseable_version_skips, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_version_gate_5x_agent_skips, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_version_gate_legacy_agent_is_eligible, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_agent_meta_check_version_classifications, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_write_step_chunks_large_file, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_lock_restart_no_further_steps, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_write_step_no_retry, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_sha1_mismatch_no_upgrade_step, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_open_step, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_open_step_not_ready_backs_off, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_open_step_malformed_response_backs_off, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_close_step, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_upgrade_exit_nonzero, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_invalid_payload_is_permanent, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_local_wpk_file_missing_is_permanent, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_valid_wpk_name, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_wpk_name_that_is_a_path_is_permanent, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_overdue_transfer_is_deferred, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_later_attempt_is_held_to_the_start_of_the_delivery, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_attempt_delivery_overdue_starts_no_new_attempt, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_fails_on_upgrade_step_no_ack_is_permanent_not_retryable, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_disabled_emits_no_extra_steps, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_skipped_when_target_below_5x, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_sent_when_target_version_absent, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_sent_when_target_version_unparseable, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_reads_the_configured_path, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_file_missing_continues_the_upgrade, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_export_capacity_too_small_continues_the_upgrade, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_file_without_certificate_block_is_refused, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_file_truncated_pem_is_refused, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_not_sent_when_it_does_not_sign_the_leaf, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_sent_when_signing_status_is_unknown, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_sha1_mismatch_retries_then_truncates, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_no_response_breaks_early_and_skips_truncate, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_retry_recovers_within_same_cycle, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_retry_exhausts_cap_and_gives_up, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_permanent_failure_short_circuits_no_retry, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_gating_filtering_and_bounded_retry, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_invalid_payload_logged_and_dropped, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_string_payload_logged_and_dropped, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_eligible_agent_zero_pending_tasks, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_no_response_without_task_id_is_logged_not_retried, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_retry_list_add_and_contains, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_retry_list_add_dedup_same_task_id_is_noop, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_retry_list_purge_expired_removes_old_entries, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_retry_list_purge_expired_keeps_fresh_entries, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_retry_list_evicts_oldest_when_full, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_no_response_defers_to_retry_list_then_succeeds_next_cycle, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_retry_list_entry_skipped_when_agent_not_connected, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_poll_cycle_retry_list_entry_skipped_when_agent_is_now_v5, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_success_replies_clear_upgrade_result, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_failure_still_replies_clear_upgrade_result, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_malformed_json_ignored, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_unexpected_command_ignored, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_missing_parameters_ignored, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_non_object_parameters_ignored, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_missing_error_field_ignored, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_missing_parameters_object_ignored, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_reply_failure_still_returns_true, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_burst_of_agents_does_not_block, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_drain_clear_upgrade_replies_empty_queue_is_noop, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_duplicate_same_agent_replies_once, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_after_failed_reply_is_cooled_down, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_after_successful_reply_is_answered_again, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_list_full_refuses_new_agent, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_drain_clear_upgrade_replies_stops_at_deadline, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_message_newlines_are_escaped, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_process_upgrade_ack_failure_message_newlines_are_escaped, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_rejection_message_newlines_are_escaped, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_sha1_mismatch_newlines_are_escaped, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_deliver_exit_status_newlines_are_escaped, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_ca_sha1_mismatch_newlines_are_escaped, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
