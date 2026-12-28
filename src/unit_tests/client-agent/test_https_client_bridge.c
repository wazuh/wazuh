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

#include "shared.h"
#include "agentd.h"
#include "https_client_bridge.h"
#include "enrollment.h"
#include "https_client.h"
#include "task_registry_client.h"
#include "vd_offset_client.h"
#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/libc/stdio_wrappers.h"
#include "../wrappers/posix/unistd_wrappers.h"
#include "../wrappers/posix/time_wrappers.h"
#include "../wrappers/wazuh/shared/pthreads_op_wrappers.h"
#include "ferror_wrapper.h"
#include "sha256_op.h"
#include "metadata_provider.h"

/* hc_create/hc_start/hc_destroy mocks (no pre-existing wrapper for this ABI):
 * hc_create captures both the config and the callback table it was given, so
 * tests can inspect exactly what the bridge built and invoke its callbacks
 * directly (e.g. on_reenroll_required) without a real https_client module. */
static hc_config_t g_captured_config;
static bool g_captured_config_valid = false;
static hc_callbacks_t g_captured_callbacks;

static bool g_sigterm_blocked_at_create = false;
static bool g_sigterm_blocked_at_start = false;

static bool sigterm_blocked(void)
{
    sigset_t mask;
    pthread_sigmask(SIG_BLOCK, NULL, &mask);
    return sigismember(&mask, SIGTERM) == 1;
}

void __wrap_wmcom_send(char *message, size_t length)
{
    check_expected(message);
    check_expected(length);
}

void __wrap_ag_send_syscheck(char *message, size_t length)
{
    check_expected(message);
    check_expected(length);
}

hc_handle *__wrap_hc_create(const hc_config_t *config, const hc_callbacks_t *callbacks)
{
    g_sigterm_blocked_at_create = sigterm_blocked();
    check_expected_ptr(callbacks);
    if (config) {
        g_captured_config = *config;
        g_captured_config_valid = true;
    }
    if (callbacks) {
        g_captured_callbacks = *callbacks;
    }
    return (hc_handle *)mock();
}

bool __wrap_hc_start(hc_handle *handle)
{
    g_sigterm_blocked_at_start = sigterm_blocked();
    check_expected_ptr(handle);
    return mock();
}

void __wrap_hc_destroy(hc_handle *handle)
{
    check_expected_ptr(handle);
}

/* When armed, __wrap_hc_set_agent_identity() frees the keystore before it looks at its arguments:
 * a concurrent OS_UpdateKeys() landing while the identity is in flight. */
static bool g_identity_frees_the_keystore = false;

bool __wrap_hc_set_agent_identity(hc_handle *handle, const char *agent_id, const char *key_hex)
{
    if (g_identity_frees_the_keystore) {
        /* Exactly what OS_UpdateKeys() does to the entry the caller read from: OS_FreeKeys() frees
         * the keyentry AND the id/raw_key strings inside it. A caller that had passed borrowed
         * pointers would now be pointing at freed memory -- under ASAN the checks below are the
         * use-after-free, without it a silently corrupted identity. */
        g_identity_frees_the_keystore = false;
        os_free(keys.keyentries[0]->id);
        os_free(keys.keyentries[0]->raw_key);
        os_free(keys.keyentries[0]);
        os_free(keys.keyentries);
        keys.keyentries = NULL;
        keys.keysize = 0;
    }

    check_expected_ptr(handle);
    check_expected(agent_id);
    check_expected(key_hex);
    return mock();
}

bool __wrap_hc_config_apply_failed(hc_handle *handle, const char *config_hash)
{
    check_expected_ptr(handle);
    check_expected(config_hash);
    return mock();
}

time_t __wrap_w_get_monotonic_time(void)
{
    return mock_type(time_t);
}

bool __wrap_hc_submit_event(hc_handle *handle, const uint8_t *frame, size_t length)
{
    check_expected_ptr(handle);
    check_expected(frame);
    check_expected(length);
    return mock();
}

/* Returns a w_enroll_status_t since #39064: the loops no longer treat every non-zero the same,
 * so a test has to say WHICH failure it is scripting. */
w_enroll_status_t __wrap_try_enroll_to_server(void)
{
    return (w_enroll_status_t)mock();
}

/* hc_enroll mock (#38465): captures the transport config and the request
 * bridge_build_transport_config()/w_https_client_enroll() built, so tests can
 * assert /enroll dials the exact same server/TLS material as every other
 * endpoint, and never the agent's identity (agent_id/agent_key stay empty --
 * an enrolling agent has neither yet). */
static hc_config_t g_captured_enroll_config;
static hc_enroll_request_t g_captured_enroll_request;
static bool g_captured_enroll_valid = false;

bool __wrap_hc_enroll(const hc_config_t *config, const hc_enroll_request_t *request,
                      hc_enroll_result_t *result)
{
    check_expected_ptr(config);
    if (config) {
        g_captured_enroll_config = *config;
        g_captured_enroll_valid = true;
    }
    if (request) {
        g_captured_enroll_request = *request;
    }
    if (result) {
        memset(result, 0, sizeof(*result));
        result->http_code = mock_type(long);
    }
    return mock();
}

void __wrap_w_agentd_state_update(w_agentd_state_update_t type, void *data)
{
    check_expected(type);
    check_expected(data);
}

/* bridge_on_config_downloaded's apply chain (M1/finding 1): no pre-existing
 * wrapper for these two ABIs either (unlike w_copy_file/UnmergeFiles/
 * cldir_ex_ignore below, which reuse the shared wrappers already used by
 * remoted/test_manager.c and wazuh_modules/agent_upgrade). */
int __wrap_verifyRemoteConf(void)
{
    return mock();
}

bool __wrap_reloadAgent(void)
{
    return mock();
}

void __wrap_startup_gate_release_from_https_apply(void)
{
    function_called();
}

/* The pending mark is what keeps a hash match from opening the gate ahead of
 * the reload an apply drives, and from opening it on a manual SIGUSR1 when no
 * validated apply is pending: wrapped so every test pins exactly when it is
 * set and cleared. */
void __wrap_startup_gate_mark_download_pending(void)
{
    function_called();
}

void __wrap_startup_gate_clear_download_pending(void)
{
    function_called();
}

/* bridge_on_config_downloaded() reads the gate to tell an initial apply
 * (modules still blocked, reload regardless of <auto_restart>) from a
 * configuration change on a running agent (<auto_restart> decides). */
bool __wrap_startup_gate_is_ready(void)
{
    return mock();
}

/* /control task readiness: the gate's own timing is covered by test_startup_gate.c. */
bool __wrap_startup_gate_tasks_ready(void)
{
    return mock();
}

bool __wrap_startup_gate_reload_in_progress(void)
{
    return mock();
}

bool __wrap_startup_gate_release_for_tasks(const char *manager_sha256)
{
    check_expected(manager_sha256);
    return mock();
}

/* Counted rather than expected: every test that reaches a reload would
 * otherwise have to expect them. setup_test() resets both. */
static unsigned int g_reload_dispatched_notes = 0;
static unsigned int g_reload_not_dispatched_notes = 0;

void __wrap_startup_gate_note_reload_dispatched(void)
{
    g_reload_dispatched_notes++;
}

void __wrap_startup_gate_note_reload_not_dispatched(void)
{
    g_reload_not_dispatched_notes++;
}

/* WAIT_FILE producer lock: no pre-existing wrapper for either ABI. */
void __wrap_os_delwait(void)
{
    function_called();
}

void __wrap_os_setwait(void)
{
    function_called();
}

/* Real-package validation fix: config_checksum's seed must be a SHA-256 of
 * SHAREDCFG_FILE (matching the module's own ConfigHashState/manager config_hash comparison
 * space), not the legacy MD5 getsharedfiles() used to seed it with. No pre-existing wrapper for
 * this ABI either. */
int __wrap_OS_SHA256_File(const char *fname, os_sha256 output, int mode)
{
    check_expected(fname);
    check_expected(mode);

    const char *hash = mock_ptr_type(const char *);
    if (!hash) {
        return -1;
    }

    strncpy(output, hash, sizeof(os_sha256) - 1);
    output[sizeof(os_sha256) - 1] = '\0';
    return 0;
}

/* bridge_on_startup_result, bridge_on_control_response and bridge_reenroll_thread all
 * republish the agent metadata; the real one (start_agent.c) would touch the metadata
 * shared memory, out of scope here.
 *
 * Counted rather than turned into function_called(): three call sites reach this, and
 * scripting an expectation into every test that touches any of them would be noise for
 * the ones that do not care. Tests that do assert on g_populate_metadata_calls, which
 * setup_test() resets. */
unsigned int g_populate_metadata_calls = 0;

void __wrap_w_agentd_populate_metadata(void)
{
    g_populate_metadata_calls++;
}

/* The metadata callbacks read the agent metadata shared memory; these hand out
 * g_test_metadata instead, with its own copy of the groups so the bridge frees
 * them as it does in production. g_test_metadata_result != 0 means "not available". */
static agent_metadata_t g_test_metadata;
static int g_test_metadata_result = -1;

int __wrap_metadata_provider_get(agent_metadata_t *out_metadata)
{
    if (g_test_metadata_result != 0) {
        return g_test_metadata_result;
    }

    *out_metadata = g_test_metadata;
    out_metadata->groups = NULL;
    out_metadata->groups_count = 0;

    if (g_test_metadata.groups_count > 0) {
        os_calloc(g_test_metadata.groups_count, sizeof(char *), out_metadata->groups);
        for (size_t i = 0; i < g_test_metadata.groups_count; i++) {
            os_strdup(g_test_metadata.groups[i], out_metadata->groups[i]);
        }
        out_metadata->groups_count = g_test_metadata.groups_count;
    }

    return 0;
}

void __wrap_metadata_provider_free_metadata(agent_metadata_t *metadata)
{
    for (size_t i = 0; i < metadata->groups_count; i++) {
        os_free(metadata->groups[i]);
    }
    os_free(metadata->groups);
    metadata->groups_count = 0;
}

/* bridge_build_config() reads the client-buffer occupancy options exactly as
 * buffer_init() does, and the real getDefine_Int() merror_exit()s when a name
 * is not in internal_options.conf. No case here exercises those values, so
 * answer with the shipped defaults instead of scripting three returns into
 * every test that starts the client. */
int __wrap_getDefine_Int(const char *high_name, const char *low_name, int min, int max)
{
    (void)high_name;
    (void)min;
    (void)max;

    if (strcmp(low_name, "warn_level") == 0) {
        return 90;
    }
    if (strcmp(low_name, "normal_level") == 0) {
        return 70;
    }
    if (strcmp(low_name, "tolerance") == 0) {
        return 15;
    }

    return 0;
}

/* Trail of what the bridge resolved, as "name:min:max;" entries. Needed for the two
 * enrollment-retry options: their range is enforced by the real getDefine_Int_default(), not by
 * this wrapper, so the only thing observable here is that the read happens with the right bounds. */
static char g_resolved_options[1024] = {0};

/* What agent.https_enroll_timeout is set to; 0 leaves the default. */
static int g_enroll_timeout_override = 0;

int __wrap_getDefine_Int_default(const char *high_name, const char *low_name, int min, int max, int default_val)
{
    (void)high_name;

    if (low_name) {
        char entry[80];
        snprintf(entry, sizeof(entry), "%s:%d:%d;", low_name, min, max);
        strncat(g_resolved_options, entry, sizeof(g_resolved_options) - strlen(g_resolved_options) - 1);

        if (strcmp(low_name, "https_enroll_timeout") == 0 && g_enroll_timeout_override > 0) {
            return g_enroll_timeout_override;
        }

        if (strcmp(low_name, "https_config_defer_max") == 0) {
            return 120;
        }
    }

    return default_val;
}

/* bridge_reenroll_thread is not static (see its own comment) precisely so it
 * can be called directly here, synchronously, bypassing w_create_thread.
 * g_https_client_stopping is likewise not static: setup_test() below resets
 * it every test, since w_https_client_start() (the normal reset point) isn't
 * called by the tests that invoke bridge_reenroll_thread directly. */
extern void *bridge_reenroll_thread(void *arg);
extern bool g_https_client_stopping;

/* The task work bookkeeping is not static for the same reason: setup_test()
 * resets it, since thread creation is mocked and the threads tests do run are
 * called directly. */
extern int g_bridge_control_tasks_running;
extern int g_bridge_upgrades_running;
extern time_t g_bridge_upgrade_handed_off_at;

/* bridge_control_task_thread/bridge_upgrade_thread are
 * likewise non-static so tests can call them directly, bypassing
 * w_create_thread (whose shared __wrap_CreateThread mock never runs the
 * function it's given -- see pthreads_op_wrappers.c). Their context structs
 * are file-local to https_client_bridge.c (no header exposes them): these
 * mirrors intentionally match that layout exactly (same member order/types)
 * so a pointer built here is valid when the real code reads it as its own
 * struct. Keep them in sync if the real structs change. */
extern void *bridge_control_task_thread(void *arg);
extern void *bridge_fatal_exit_thread(void *arg);
extern void *bridge_upgrade_thread(void *arg);

struct bridge_control_task_ctx_mirror {
    char *task_id;
    bool restart;
};

struct bridge_upgrade_ctx_mirror {
    char *task_id;
    char *wpk_file;
    char *installer;
};

/* __wrap_task_registry_check_and_record, __wrap_restartAgent: no shared
 * wrapper exists for these yet (they are new). check_expected/
 * mock() so each test controls the answer. (__wrap_reloadAgent is defined
 * above, shared with the config-downloaded reload chain tests.) Returns
 * task_registry_result_t, not a plain bool, so a genuine duplicate can be
 * distinguished from a registry error -- see bridge_check_and_record_task(). */
task_registry_result_t __wrap_task_registry_check_and_record(const char *task_id)
{
    check_expected(task_id);
    return (task_registry_result_t)mock();
}

/* __wrap_vd_offset_client_observe/__wrap_vd_offset_client_clear_pending: same
 * check_expected/mock() shape as __wrap_task_registry_check_and_record above.
 * bridge_vd_offset_observe() forwards whatever ends up in *out_changed/
 * *out_pending/*out_pending_offset regardless of the real function's bool
 * return (vd_offset_client_observe() zero-initializes them on any failure
 * path, so there is nothing else for the bridge to branch on) -- so this wrap
 * does not need a will_return for its own return value; only the three out
 * params are test-controlled. bridge_vd_offset_clear_pending()'s return DOES
 * matter (it becomes the callback's own return value), so that wrap needs one. */
bool __wrap_vd_offset_client_observe(uint64_t offset, bool *out_changed, bool *out_pending,
                                     uint64_t *out_pending_offset)
{
    check_expected(offset);

    if (out_changed) {
        *out_changed = (bool)mock();
    }
    if (out_pending) {
        *out_pending = (bool)mock();
    }
    if (out_pending_offset) {
        *out_pending_offset = (uint64_t)mock();
    }

    return true;
}

bool __wrap_vd_offset_client_clear_pending(uint64_t offset)
{
    check_expected(offset);
    return (bool)mock();
}

bool __wrap_restartAgent(void)
{
    return mock();
}

/* A fake, never-dereferenced handle: the bridge only compares it against
 * NULL and passes it back to hc_start/hc_destroy, both mocked here. */
static hc_handle *const FAKE_HANDLE = (hc_handle *)0x1;

static void add_server_config(const char *address, int port)
{
    os_calloc(2, sizeof(agent_server), agt->server);
    os_strdup(address, agt->server[0].rip);
    agt->server[0].port = port;
    agt->server_count = 1;
}

static void set_agent_key(const char *id, const char *raw_key)
{
    os_calloc(1, sizeof(keyentry *), keys.keyentries);
    os_calloc(1, sizeof(keyentry), keys.keyentries[0]);
    if (id) {
        os_strdup(id, keys.keyentries[0]->id);
    }
    if (raw_key) {
        os_strdup(raw_key, keys.keyentries[0]->raw_key);
    }
    /* Mirrors OS_AddKey()/OS_ReadKeys(): a real (even if since-corrupted)
     * entry means keysize is at least 1. keysize == 0 is reserved for "never
     * enrolled" (see bridge_build_config()'s DEBUG-vs-ERROR split). */
    keys.keysize = 1;
}

/* Enables auto-enrollment (#38465: agt->enrollment is a by-value struct now,
 * no separate enrollment target to configure -- try_enroll_to_server()
 * always dials agt->server[0], the same single target every other HTTPS
 * endpoint already uses). */
static void enable_enrollment(void)
{
    agt->enrollment.enabled = true;
}

static int setup_test(void **state)
{
    (void)state;
    agt = (agent *)calloc(1, sizeof(agent));
    memset(&keys, 0, sizeof(keys));
    g_captured_config_valid = false;
    g_identity_frees_the_keystore = false;
    g_https_client_stopping = false;
    g_populate_metadata_calls = 0;
    g_reload_dispatched_notes = 0;
    g_reload_not_dispatched_notes = 0;
    g_bridge_control_tasks_running = 0;
    g_bridge_upgrades_running = 0;
    g_bridge_upgrade_handed_off_at = 0;
    g_resolved_options[0] = '\0';
    g_enroll_timeout_override = 0;

    /* What ClientConf() resolves in production; the loops read it from agt. */
    agt->enrollment.retry_max = 60;
    agt->enrollment.retry_delta = 5;

    add_server_config("10.0.0.1", 8443);
    /* A syntactically valid 64-hex-char (32-byte, AES-256) key by default;
     * individual tests override this to exercise the rejection paths. */
    set_agent_key("001", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");

    /* Process-wide globals bridge_on_startup_result writes into (finding 1b,
     * config.c): reset every test so none leaks state into the next one. */
    memset(&agent_module_limits, 0, sizeof(agent_module_limits));
    agent_cluster_name[0] = '\0';
    agent_agent_groups[0] = '\0';

    return 0;
}

static int teardown_test(void **state)
{
    (void)state;
    w_https_client_stop();

    if (agt) {
        if (agt->server) {
            os_free(agt->server[0].rip);
            os_free(agt->server[0].endpoint);
            os_free(agt->server);
        }
        os_free(agt->profile);
        os_free(agt->ssl.certificate);
        os_free(agt->ssl.key);
        os_free(agt->ssl.certificate_authorities);
        os_free(agt->ssl.ciphers);
        os_free(agt->enrollment.agent_name);
        os_free(agt->enrollment.groups);
        os_free(agt->enrollment.agent_address);
        os_free(agt->enrollment.authorization_pass_path);
        free(agt);
        agt = NULL;
    }
    if (keys.keyentries) {
        if (keys.keyentries[0]) {
            os_free(keys.keyentries[0]->id);
            os_free(keys.keyentries[0]->raw_key);
            os_free(keys.keyentries[0]);
        }
        os_free(keys.keyentries);
    }

    return 0;
}

/* verify_mode mapping + TLS field copying (the point of this workstream) */

static void test_full_verify_mode_and_ca_reach_the_module(void **state)
{
    (void)state;
    os_strdup("/etc/wazuh/ca.pem", agt->ssl.certificate_authorities);
    agt->ssl.verification_mode = AGENT_VERIFY_FULL;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    /* An operator's own CA, so the module is told a published bundle may not replace it. */
    expect_string(__wrap__minfo, formatted_msg,
                  "https_client: '/etc/wazuh/ca.pem' is not the agent's own trust anchor, so a "
                  "CA bundle published by the manager will not replace it.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_true(g_captured_config_valid);
    assert_string_equal(g_captured_config.server_host, "10.0.0.1");
    assert_int_equal(g_captured_config.server_port, 8443);
    assert_string_equal(g_captured_config.agent_id, "001");
    assert_int_equal(g_captured_config.verify_mode, HC_VERIFY_FULL);
    /* #39321: a CA the agent did not install is not a CA it may overwrite. Without this the
     * refresh would write to a path the unprivileged agent cannot replace, and retry it for as
     * long as the manager kept advertising. */
    assert_false(g_captured_config.ca_refresh_allowed);
    assert_string_equal(g_captured_config.ca_path, "/etc/wazuh/ca.pem");

    w_https_client_stop(); /* Consumes the hc_destroy expectation queued above. */
}

static void expect_started_client(void)
{
    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
}

static void test_module_fatal_is_exited_on_from_the_bridge_thread(void **state)
{
    (void)state;

    expect_started_client();
    assert_true(w_https_client_start());
    assert_non_null(g_captured_callbacks.on_fatal);

    g_captured_callbacks.on_fatal("https_client: the trust anchor could not be loaded.", g_captured_callbacks.user_data);

    expect_string(__wrap__merror_exit, formatted_msg, "https_client: the trust anchor could not be loaded. Exiting.");
    expect_assert_failure(bridge_fatal_exit_thread(NULL));

    w_https_client_stop();
}

/* One ill-formed byte in a metadata string must cost only that byte: the module
 * parses the block strictly and would otherwise drop it whole, groups included. */
static void test_stateless_host_metadata_drops_ill_formed_utf8_bytes(void **state)
{
    (void)state;

    expect_started_client();
    assert_true(w_https_client_start());
    assert_non_null(g_captured_callbacks.on_collect_stateless_host);

    char group[] = "linux";
    char *groups[] = {group};
    memset(&g_test_metadata, 0, sizeof(g_test_metadata));
    snprintf(g_test_metadata.hostname, sizeof(g_test_metadata.hostname), "%s", "web\xff-01");
    snprintf(g_test_metadata.os_name, sizeof(g_test_metadata.os_name), "%s", "Ubuntu");
    g_test_metadata.groups = groups;
    g_test_metadata.groups_count = 1;
    g_test_metadata_result = 0;

    static char out[OS_SIZE_65536];
    g_captured_callbacks.on_collect_stateless_host(out, sizeof(out), g_captured_callbacks.user_data);
    g_test_metadata_result = -1;

    assert_true(w_utf8_valid(out));
    cJSON *root = cJSON_Parse(out);
    assert_non_null(root);
    cJSON *agent = cJSON_GetObjectItem(root, "agent");
    assert_string_equal(cJSON_GetObjectItem(cJSON_GetObjectItem(agent, "host"), "hostname")->valuestring, "web-01");
    assert_string_equal(cJSON_GetArrayItem(cJSON_GetObjectItem(agent, "groups"), 0)->valuestring, "linux");
    cJSON_Delete(root);

    w_https_client_stop();
}

static void test_module_threads_start_with_stop_signals_blocked(void **state)
{
    (void)state;

    expect_started_client();
    assert_true(w_https_client_start());

    assert_true(g_sigterm_blocked_at_create);
    assert_true(g_sigterm_blocked_at_start);
    assert_false(sigterm_blocked());

    w_https_client_stop();
}

static void test_certificate_verify_mode_maps_to_hc_verify_cert(void **state)
{
    (void)state;
    agt->ssl.verification_mode = AGENT_VERIFY_CERT;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_int_equal(g_captured_config.verify_mode, HC_VERIFY_CERT);

    w_https_client_stop();
}

static void test_none_verify_mode_maps_to_hc_verify_none(void **state)
{
    (void)state;
    agt->ssl.verification_mode = AGENT_VERIFY_NONE;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_int_equal(g_captured_config.verify_mode, HC_VERIFY_NONE);

    w_https_client_stop();
}

/* With agent.https_compression_enabled absent from both defines files
 * (what __wrap_getDefine_Int_default answers above), the module must still come
 * up compressing. */
static void test_compression_defaults_to_enabled(void **state)
{
    (void)state;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_true(g_captured_config_valid);
    assert_true(g_captured_config.https_compression_enabled);

    w_https_client_stop();
}

/* agent.https_config_defer_max reaches the module as read, within its bounds. */
static void test_bridge_passes_the_config_defer_max_option(void **state)
{
    (void)state;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_non_null(strstr(g_resolved_options, "https_config_defer_max:60:3600;"));
    assert_int_equal(g_captured_config.config_defer_max_s, 120);

    w_https_client_stop();
}

/* ClientConf() resolves the ramp once at startup; a read reintroduced here would be one per
 * iteration again, and an out-of-range value would stop refusing the start. */
static void test_bridge_does_not_resolve_the_enrollment_retry_ramp(void **state)
{
    (void)state;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_null(strstr(g_resolved_options, "enrollment_retry_max"));
    assert_null(strstr(g_resolved_options, "enrollment_retry_delta"));

    w_https_client_stop();
}

static void test_system_verify_mode_maps_to_hc_verify_system(void **state)
{
    (void)state;
    agt->ssl.verification_mode = AGENT_VERIFY_SYSTEM;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    /* The bridge maps the enum unconditionally; whether an OS CA bundle
     * actually exists is https_client's own (module-level) concern. */
    assert_int_equal(g_captured_config.verify_mode, HC_VERIFY_SYSTEM);
    assert_string_equal(g_captured_config.ca_path, "");

    w_https_client_stop();
}

static void test_client_cert_key_and_ciphers_are_copied(void **state)
{
    (void)state;
    os_strdup("/etc/wazuh/agent.pem", agt->ssl.certificate);
    os_strdup("/etc/wazuh/agent.key", agt->ssl.key);
    os_strdup("HIGH:!aNULL", agt->ssl.ciphers);

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_string_equal(g_captured_config.client_cert, "/etc/wazuh/agent.pem");
    assert_string_equal(g_captured_config.client_key, "/etc/wazuh/agent.key");
    assert_string_equal(g_captured_config.ciphers, "HIGH:!aNULL");

    w_https_client_stop();
}

/* #38492: the reverse-proxy path segment, <endpoint>, plumbed through the
 * same bridge_build_transport_config() every other field above already goes
 * through -- so it reaches /enroll for free, proven below. */

static void test_configured_endpoint_reaches_the_module(void **state)
{
    (void)state;
    os_strdup("wazuh-manager", agt->server[0].endpoint);

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_true(g_captured_config_valid);
    assert_string_equal(g_captured_config.server_endpoint, "wazuh-manager");

    w_https_client_stop();
}

static void test_absent_endpoint_leaves_the_field_empty(void **state)
{
    (void)state;
    /* setup_test()'s add_server_config() never sets .endpoint -- it stays NULL. */

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_true(g_captured_config_valid);
    assert_string_equal(g_captured_config.server_endpoint, "");

    w_https_client_stop();
}

/* w_https_client_enroll() / bridge_build_transport_config() (#38465): /enroll
 * must dial the exact same server/TLS material as every other endpoint, and
 * must never carry the agent's identity (agent_id/agent_key) -- an enrolling
 * agent has neither yet, regardless of whatever client.keys already holds. */

static void test_enroll_reuses_transport_config_not_identity(void **state)
{
    (void)state;
    os_strdup("/etc/wazuh/ca.pem", agt->ssl.certificate_authorities);
    os_strdup("/etc/wazuh/agent.pem", agt->ssl.certificate);
    os_strdup("/etc/wazuh/agent.key", agt->ssl.key);
    os_strdup("HIGH:!aNULL", agt->ssl.ciphers);
    agt->ssl.verification_mode = AGENT_VERIFY_FULL;

    expect_any(__wrap_hc_enroll, config);
    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, true);

    hc_enroll_result_t result;
    w_https_client_enroll("{}", "", NULL, NULL, &result);

    assert_true(g_captured_enroll_valid);
    assert_string_equal(g_captured_enroll_config.server_host, "10.0.0.1");
    assert_int_equal(g_captured_enroll_config.server_port, 8443);
    assert_int_equal(g_captured_enroll_config.verify_mode, HC_VERIFY_FULL);
    assert_string_equal(g_captured_enroll_config.ca_path, "/etc/wazuh/ca.pem");
    assert_string_equal(g_captured_enroll_config.client_cert, "/etc/wazuh/agent.pem");
    assert_string_equal(g_captured_enroll_config.client_key, "/etc/wazuh/agent.key");
    assert_string_equal(g_captured_enroll_config.ciphers, "HIGH:!aNULL");

    /* The point of the split: no identity, even though setup_test() already
     * populated a syntactically valid client.keys entry via set_agent_key(). */
    assert_string_equal(g_captured_enroll_config.agent_id, "");
    assert_string_equal(g_captured_enroll_config.agent_key, "");
}

static void test_enroll_reuses_the_configured_endpoint(void **state)
{
    (void)state;
    os_strdup("wazuh-manager", agt->server[0].endpoint);

    expect_any(__wrap_hc_enroll, config);
    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, true);

    hc_enroll_result_t result;
    w_https_client_enroll("{}", "", NULL, NULL, &result);

    assert_true(g_captured_enroll_valid);
    assert_string_equal(g_captured_enroll_config.server_endpoint, "wazuh-manager");
}

static void test_enroll_reads_its_own_timeout_option(void **state)
{
    (void)state;
    expect_any(__wrap_hc_enroll, config);
    will_return(__wrap_hc_enroll, 0L);
    will_return(__wrap_hc_enroll, true);

    hc_enroll_result_t result;
    w_https_client_enroll("{}", "", NULL, NULL, &result);

    assert_true(g_captured_enroll_valid);
    assert_int_equal(g_captured_enroll_config.enroll_timeout_ms, HC_DEFAULT_ENROLL_TIMEOUT_MS);
    assert_non_null(strstr(g_resolved_options, "https_enroll_timeout:1000:600000;"));
    /* The per-request timeout of the other endpoints is not read for /enroll. */
    assert_int_equal(g_captured_enroll_config.request_timeout_ms, 0);
}

static void test_enroll_timeout_getter_honours_an_override(void **state)
{
    (void)state;
    g_enroll_timeout_override = 45000;

    assert_int_equal(w_enrollment_timeout_ms(), 45000);
    assert_non_null(strstr(g_resolved_options, "https_enroll_timeout:1000:600000;"));
}

/* Once per process, so everything about the warning is asserted in this one test. */
static void test_enroll_timeout_below_the_manager_wait_warns_once(void **state)
{
    (void)state;
    g_enroll_timeout_override = 20000;

    expect_string(__wrap__mwarn, formatted_msg,
                  "agent.https_enroll_timeout (20000 ms) is below the manager's default enrollment wait "
                  "(30000 ms): the agent may abandon an enrollment the manager still applies.");
    assert_int_equal(w_enrollment_timeout_ms(), 20000);
    assert_int_equal(w_enrollment_timeout_ms(), 20000);
}

static void test_enroll_passes_body_and_password_through(void **state)
{
    (void)state;
    expect_any(__wrap_hc_enroll, config);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, true);

    hc_enroll_result_t result;
    const bool sent = w_https_client_enroll("{\"name\":\"agent01\"}", "s3cr3t", NULL, NULL, &result);

    assert_true(sent);
    assert_int_equal(result.http_code, 200);
    assert_string_equal(g_captured_enroll_request.body_json, "{\"name\":\"agent01\"}");
    assert_string_equal(g_captured_enroll_request.password, "s3cr3t");
    /* No keyed credential passed: the module must see empty fields, not stale bytes, or it would
     * try to mint a bearer from them (#39064). */
    assert_string_equal(g_captured_enroll_request.enroll_kid, "");
    assert_string_equal(g_captured_enroll_request.enroll_key_hex, "");
}

/* #39064: a re-enrollment credential reaches the module as a `kid` + derived key, and the module
 * is what gives it priority over the password. The bridge's only job is to pass both through. */
static void test_enroll_passes_the_keyed_credential_through(void **state)
{
    (void)state;
    static const char *const KEY_HEX =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    expect_any(__wrap_hc_enroll, config);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, true);

    hc_enroll_result_t result;
    const bool sent = w_https_client_enroll("{\"name\":\"agent01\"}", "s3cr3t", "001", KEY_HEX, &result);

    assert_true(sent);
    assert_string_equal(g_captured_enroll_request.enroll_kid, "001");
    assert_string_equal(g_captured_enroll_request.enroll_key_hex, KEY_HEX);
    /* The password still travels: the precedence decision belongs to the module, which owns the
     * signing, not to the bridge -- so the bridge must not silently drop one of them. */
    assert_string_equal(g_captured_enroll_request.password, "s3cr3t");
}

/* Half a credential is no credential: a `kid` with no key (or the reverse) must arrive empty, so
 * the module falls back to the password instead of minting a bearer it cannot sign. */
static void test_enroll_ignores_a_half_keyed_credential(void **state)
{
    (void)state;
    expect_any(__wrap_hc_enroll, config);
    will_return(__wrap_hc_enroll, 200L);
    will_return(__wrap_hc_enroll, true);

    hc_enroll_result_t result;
    w_https_client_enroll("{}", "s3cr3t", "001", NULL, &result);

    assert_string_equal(g_captured_enroll_request.enroll_kid, "");
    assert_string_equal(g_captured_enroll_request.enroll_key_hex, "");
}

static void test_config_checksum_is_sha256_of_local_merged_file(void **state)
{
    (void)state;
    static const char *const SOME_SHA256 =
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, SOME_SHA256);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_string_equal(g_captured_config.config_checksum, SOME_SHA256);

    w_https_client_stop();
}

static void test_config_checksum_is_empty_when_local_file_unreadable(void **state)
{
    (void)state;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL); /* Simulates OS_SHA256_File's -1 (unreadable). */
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    w_https_client_start();

    assert_string_equal(g_captured_config.config_checksum, "");

    w_https_client_stop();
}

/* Key validation (M4): a broken client.keys must be caught once, loudly, at
 * start -- not left to fail every signing attempt silently forever. */

static void test_missing_key_refuses_to_start(void **state)
{
    (void)state;
    os_free(keys.keyentries[0]->raw_key);
    keys.keyentries[0]->raw_key = NULL;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: agent key is missing or is not a valid HS256 key "
                  "(expected exactly 64 lowercase hex characters); refusing to start.");

    assert_false(w_https_client_start());
    /* No hc_create expectation: must not be reached. */
}

/* keysize == 0 is "never enrolled yet" -- an expected transient on a fresh
 * agent, not an error. start_agent_prepare() blocks on enrollment before
 * w_https_client_start() ever runs, so this should not be reachable in
 * practice; kept as defense-in-depth against a future ordering regression. */
static void test_no_keystore_defers_at_debug(void **state)
{
    (void)state;
    os_free(keys.keyentries[0]->raw_key);
    keys.keyentries[0]->raw_key = NULL;
    keys.keysize = 0;

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap__mdebug1, formatted_msg,
                  "https_client: not enrolled yet (no client.keys); deferring start.");

    assert_false(w_https_client_start());
    /* No hc_create expectation: must not be reached. */
}

static void test_wrong_length_key_refuses_to_start(void **state)
{
    (void)state;
    os_free(keys.keyentries[0]->raw_key);
    os_strdup("aabbccdd", keys.keyentries[0]->raw_key); /* 8 hex chars: not 64 */

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: agent key is missing or is not a valid HS256 key "
                  "(expected exactly 64 lowercase hex characters); refusing to start.");

    assert_false(w_https_client_start());
}

static void test_non_hex_key_refuses_to_start(void **state)
{
    (void)state;
    os_free(keys.keyentries[0]->raw_key);
    /* Right length (64 chars) but 'z' is not a hex digit. */
    os_strdup("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", keys.keyentries[0]->raw_key);

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: agent key is missing or is not a valid HS256 key "
                  "(expected exactly 64 lowercase hex characters); refusing to start.");

    assert_false(w_https_client_start());
}

/* The `wazuh-agent+jwt` key is exactly 32 bytes (64 hex chars), so a client.keys entry of any
 * other length is refused at start (the agent must re-enroll) instead of failing every request later. */
static void test_48_char_key_is_refused(void **state)
{
    (void)state;
    os_free(keys.keyentries[0]->raw_key);
    os_strdup("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", keys.keyentries[0]->raw_key); /* 48 hex chars */

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: agent key is missing or is not a valid HS256 key "
                  "(expected exactly 64 lowercase hex characters); refusing to start.");

    assert_false(w_https_client_start());
}

/* The shared JwtKeyDecoder only takes lowercase hex (canonical client.keys form). */
static void test_uppercase_hex_key_is_refused(void **state)
{
    (void)state;
    os_free(keys.keyentries[0]->raw_key);
    os_strdup("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", keys.keyentries[0]->raw_key);

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: agent key is missing or is not a valid HS256 key "
                  "(expected exactly 64 lowercase hex characters); refusing to start.");

    assert_false(w_https_client_start());
}

static void test_valid_64_char_key_is_accepted(void **state)
{
    (void)state;
    os_free(keys.keyentries[0]->raw_key);
    os_strdup("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", keys.keyentries[0]->raw_key);

    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    assert_true(w_https_client_start());

    assert_string_equal(g_captured_config.agent_key,
                         "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    w_https_client_stop();
}

/* Lifecycle failure paths */

static void test_hc_create_failure_is_logged(void **state)
{
    (void)state;
    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, NULL);
    expect_string(__wrap__merror, formatted_msg, "https_client: failed to create the client instance.");

    assert_false(w_https_client_start());
    /* No hc_start/hc_destroy expectation: neither must be reached. */
}

/* #38859: a rejected transport config (e.g. an inverted https_backoff_base/
 * https_backoff_cap pair -- see ModuleConfigTest.ValidateRejectsInvertedBackoffBounds)
 * surfaces here as hc_start() returning false. Before this fix the caller
 * (AgentdStart()) had no way to observe that: w_https_client_start() was void,
 * so the agent kept running with no transport and no visible failure. */
static void test_hc_start_failure_destroys_and_logs(void **state)
{
    (void)state;
    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, false);
    expect_string(__wrap__merror, formatted_msg, "https_client: failed to start (configuration rejected).");
    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);

    assert_false(w_https_client_start());
}

/* 401 -> re-enrollment (M5): bridge_on_reenroll_required's spawn decision,
 * exercised through the real callback the module would actually invoke
 * (captured from a successful w_https_client_start()). */

static void start_client_successfully(void)
{
    expect_string(__wrap__minfo, formatted_msg, "https_client: starting.");
    expect_string(__wrap_OS_SHA256_File, fname, SHAREDCFG_FILE);
    expect_value(__wrap_OS_SHA256_File, mode, OS_BINARY);
    will_return(__wrap_OS_SHA256_File, NULL);
    expect_any(__wrap_hc_create, callbacks);
    will_return(__wrap_hc_create, FAKE_HANDLE);
    expect_value(__wrap_hc_start, handle, FAKE_HANDLE);
    will_return(__wrap_hc_start, true);
    w_https_client_start();
}

static void test_reenroll_callback_disabled_enrollment_logs_error_only(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg, "https_client: credential rejected (401); re-enrolling.");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: re-enrollment required but auto-enrollment is disabled "
                  "(<enrollment><enabled>); traffic stays paused until the key is fixed manually.");

    g_captured_callbacks.on_reenroll_required(g_captured_callbacks.user_data);
    /* No CreateThread expectation needed: the shared __wrap_CreateThread
     * always succeeds without invoking its argument, and this path must not
     * even reach the call. */

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_reenroll_callback_enabled_enrollment_only_warns(void **state)
{
    (void)state;
    enable_enrollment();
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg, "https_client: credential rejected (401); re-enrolling.");
    /* No __wrap__merror expectation: the disabled-path error must not fire. */

    g_captured_callbacks.on_reenroll_required(g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* bridge_reenroll_thread's retry-loop logic, called directly (synchronously)
 * to bypass w_create_thread/CreateThread -- the shared CreateThread test
 * double intentionally never runs the function it's handed. */

static void test_reenroll_thread_succeeds_on_first_attempt(void **state)
{
    (void)state;
    enable_enrollment();

    will_return(__wrap_try_enroll_to_server, W_ENROLL_OK);
    expect_value(__wrap_hc_set_agent_identity, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_set_agent_identity, agent_id, keys.keyentries[0]->id);
    expect_string(__wrap_hc_set_agent_identity, key_hex, keys.keyentries[0]->raw_key);
    will_return(__wrap_hc_set_agent_identity, true);
    expect_string(__wrap__minfo, formatted_msg,
                  "https_client: re-enrollment succeeded; the agent now uses its new key.");

    bridge_reenroll_thread(FAKE_HANDLE);

    /* #38601: the new id has to reach the metadata provider here. Every outgoing session is
     * stamped from it, and each module compares against it to notice its own id changed, so
     * leaving it stale means 403s and blind detection until something else republishes. */
    assert_int_equal(g_populate_metadata_calls, 1);
}

/* The identity handed to the module is a copy taken under the keystore lock, not a view of the
 * keystore: OS_UpdateKeys() frees every keyentry and the strings inside it, so a borrowed identity
 * would dangle after any later reload. The keystore is destroyed from inside the module call, before the module reads its
 * arguments, so the freed strings are the very ones a borrowed identity would point at. Under ASAN
 * this case turns red if the copy is ever replaced by a borrow. */
static void test_reenroll_thread_reloads_a_copied_identity(void **state)
{
    (void)state;
    enable_enrollment();

    g_identity_frees_the_keystore = true;
    will_return(__wrap_try_enroll_to_server, W_ENROLL_OK);
    expect_value(__wrap_hc_set_agent_identity, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_set_agent_identity, agent_id, "001");
    expect_string(__wrap_hc_set_agent_identity, key_hex,
                  "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    will_return(__wrap_hc_set_agent_identity, true);
    expect_string(__wrap__minfo, formatted_msg,
                  "https_client: re-enrollment succeeded; the agent now uses its new key.");

    bridge_reenroll_thread(FAKE_HANDLE);

    assert_int_equal(g_populate_metadata_calls, 1);
    /* The keystore really is gone, so the checks above ran against the copy, not a live entry. */
    assert_null(keys.keyentries);
}

/* #39064: the loop used to run for ever on any failure. A credential the manager judged and
 * refused must stop it instead -- the agent keeps the key it has, the AuthGate keeps traffic
 * paused, and an operator has something to see. Deliberately no hc_set_agent_identity and no gate
 * release: nothing has changed that would make the paused traffic succeed. */
static void test_reenroll_thread_stops_on_a_fatal_rejection(void **state)
{
    (void)state;
    enable_enrollment();

    will_return(__wrap_try_enroll_to_server, W_ENROLL_ERR_AUTH_FATAL);
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: re-enrollment cannot succeed; giving up until the agent is "
                  "restarted or an operator intervenes. Traffic stays paused.");

    bridge_reenroll_thread(FAKE_HANDLE);

    /* No retry: no sleep was requested and the identity was never reloaded. Both are scripted
     * expectations elsewhere, so an unexpected call fails the test on its own. */
    assert_int_equal(g_populate_metadata_calls, 0);
}

static void test_reenroll_thread_retries_with_backoff_then_succeeds(void **state)
{
    (void)state;
    enable_enrollment();

    /* First pass fails (#38465: a single unconditional target now --
     * agt->server[0] via the shared transport config -- so one failure is
     * one whole pass, unlike the old dual-target loop). */
    will_return(__wrap_try_enroll_to_server, W_ENROLL_ERR_TRANSPORT);

    expect_string(__wrap__mdebug1, formatted_msg,
                  "https_client: re-enrollment attempt failed; retrying in 5 seconds.");
    expect_value(__wrap_sleep, seconds, 5); /* first back-off step */

    /* Second pass succeeds. */
    will_return(__wrap_try_enroll_to_server, W_ENROLL_OK);

    expect_value(__wrap_hc_set_agent_identity, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_set_agent_identity, agent_id, keys.keyentries[0]->id);
    expect_string(__wrap_hc_set_agent_identity, key_hex, keys.keyentries[0]->raw_key);
    will_return(__wrap_hc_set_agent_identity, true);
    expect_string(__wrap__minfo, formatted_msg,
                  "https_client: re-enrollment succeeded; the agent now uses its new key.");

    bridge_reenroll_thread(FAKE_HANDLE);
}

/* Driven with values that are not the shipped defaults on purpose: a reintroduced
 * getDefine_Int_default() gets the default back from the wrapper, so the steps would come out
 * 5, 10 and 15 instead of 7, 14 and 14. */
static void test_reenroll_thread_backoff_follows_the_resolved_ramp(void **state)
{
    (void)state;
    enable_enrollment();

    agt->enrollment.retry_delta = 7;
    agt->enrollment.retry_max = 14;

    will_return(__wrap_try_enroll_to_server, W_ENROLL_ERR_TRANSPORT);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "https_client: re-enrollment attempt failed; retrying in 7 seconds.");
    expect_value(__wrap_sleep, seconds, 7);

    will_return(__wrap_try_enroll_to_server, W_ENROLL_ERR_TRANSPORT);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "https_client: re-enrollment attempt failed; retrying in 14 seconds.");
    expect_value(__wrap_sleep, seconds, 14);

    /* At the ceiling the delay stops growing rather than being clamped afterwards. */
    will_return(__wrap_try_enroll_to_server, W_ENROLL_ERR_TRANSPORT);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "https_client: re-enrollment attempt failed; retrying in 14 seconds.");
    expect_value(__wrap_sleep, seconds, 14);

    will_return(__wrap_try_enroll_to_server, W_ENROLL_OK);
    expect_value(__wrap_hc_set_agent_identity, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_set_agent_identity, agent_id, keys.keyentries[0]->id);
    expect_string(__wrap_hc_set_agent_identity, key_hex, keys.keyentries[0]->raw_key);
    will_return(__wrap_hc_set_agent_identity, true);
    expect_string(__wrap__minfo, formatted_msg,
                  "https_client: re-enrollment succeeded; the agent now uses its new key.");

    bridge_reenroll_thread(FAKE_HANDLE);
}

static void test_reenroll_thread_aborts_when_stopping_flag_already_set(void **state)
{
    (void)state;
    enable_enrollment();

    w_https_client_stop(); /* g_https_client is NULL here, so no hc_destroy call; only sets the flag. */

    expect_string(__wrap__mdebug1, formatted_msg,
                  "https_client: agent shutting down; abandoning re-enrollment.");

    bridge_reenroll_thread(FAKE_HANDLE);
    /* No try_enroll_to_server/hc_set_agent_identity expectation: must not be reached. */
}

static void test_reenroll_thread_logs_error_when_new_key_fails_validation(void **state)
{
    (void)state;
    enable_enrollment();

    will_return(__wrap_try_enroll_to_server, W_ENROLL_OK);
    expect_value(__wrap_hc_set_agent_identity, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_set_agent_identity, agent_id, keys.keyentries[0]->id);
    expect_string(__wrap_hc_set_agent_identity, key_hex, keys.keyentries[0]->raw_key);
    will_return(__wrap_hc_set_agent_identity, false);
    /* Only the ERROR: the agent does not use the new key, so the success line must not appear. */
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: re-enrolled, but the new identity failed validation; traffic stays paused.");

    bridge_reenroll_thread(FAKE_HANDLE);

    /* #38601: no republish when the identity failed validation -- the module keeps traffic
     * paused, so there is no session to stamp and nothing for a module to act on yet. */
    assert_int_equal(g_populate_metadata_calls, 0);
}

/* on_state_change -> .state (M7 partial): exercised through the real
 * callback, like the reenroll spawn-decision tests above. */

/* Finding 2: a REGISTERED transition must clear the WAIT_FILE/os_setwait()
 * producer lock too (the interim fix for it never releasing over HTTPS). */
static void test_registered_state_maps_to_active(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client connection state -> registered (2)");
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_ACTIVE);
    expect_function_call(__wrap_os_delwait);

    g_captured_callbacks.on_state_change(HC_STATE_REGISTERED, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* on_sync_response: a /stateful answer is relayed to its module as one framed message. */
static void test_sync_response_is_framed_for_the_module(void **state)
{
    (void)state;
    static const char BODY[] = "{\"status\":\"ok\"}";
    static const char FRAME[] = SYSCOLECTOR_SYNC_HEADER "HCRESULT:7:200:{\"status\":\"ok\"}";
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client /stateful session=syscollector-7 result=200 (15 byte answer)");
    expect_string(__wrap_wmcom_send, message, FRAME);
    expect_value(__wrap_wmcom_send, length, strlen(FRAME));

    g_captured_callbacks.on_sync_response("syscollector-7", 200, BODY, strlen(BODY), g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Sends a FIM answer whose frame ("fim_sync HCRESULT:7:200:<body>") is frame_len bytes long. */
static void send_fim_answer_of_frame_length(size_t frame_len)
{
    const size_t body_len = frame_len - strlen(FIM_SYNC_HEADER "HCRESULT:7:200:");
    char *body = NULL;
    os_calloc(body_len, sizeof(char), body);
    memset(body, 'x', body_len);
    g_captured_callbacks.on_sync_response("fim-7", 200, body, body_len, g_captured_callbacks.user_data);
    os_free(body);
}

/* A frame of OS_MAXSTR bytes or more does not fit the module's receive buffer: the outcome is
 * relayed as no answer (code 0, no body) instead of being lost. */
static void test_sync_response_too_large_to_frame_is_relayed_as_no_answer(void **state)
{
    (void)state;
    static const char FRAME[] = FIM_SYNC_HEADER "HCRESULT:7:0:";
    char expected_debug[OS_SIZE_256];
    char expected_warning[OS_SIZE_256];
    const size_t body_len = OS_MAXSTR - strlen(FIM_SYNC_HEADER "HCRESULT:7:200:");
    start_client_successfully();

    snprintf(expected_debug, sizeof(expected_debug),
             "https_client /stateful session=fim-7 result=200 (%zu byte answer)", body_len);
    snprintf(expected_warning, sizeof(expected_warning),
             "https_client: the /stateful answer for session 'fim-7' is too large to relay (%zu bytes); "
             "relaying it as no answer.", body_len);
    expect_string(__wrap__mdebug1, formatted_msg, expected_debug);
    expect_string(__wrap__mwarn, formatted_msg, expected_warning);
    expect_string(__wrap_ag_send_syscheck, message, FRAME);
    expect_value(__wrap_ag_send_syscheck, length, strlen(FRAME));

    send_fim_answer_of_frame_length(OS_MAXSTR);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* One byte under the limit, the answer is relayed whole. */
static void test_sync_response_just_under_the_frame_limit_is_relayed_whole(void **state)
{
    (void)state;
    char expected_debug[OS_SIZE_256];
    const size_t body_len = OS_MAXSTR - 1 - strlen(FIM_SYNC_HEADER "HCRESULT:7:200:");
    start_client_successfully();

    snprintf(expected_debug, sizeof(expected_debug),
             "https_client /stateful session=fim-7 result=200 (%zu byte answer)", body_len);
    expect_string(__wrap__mdebug1, formatted_msg, expected_debug);
    expect_any(__wrap_ag_send_syscheck, message);
    expect_value(__wrap_ag_send_syscheck, length, OS_MAXSTR - 1);

    send_fim_answer_of_frame_length(OS_MAXSTR - 1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A REGISTERED transition after a reconnect must clear the lock again:
 * os_delwait() is idempotent, so this is wired unconditionally, not once. */
static void test_registered_state_twice_clears_wait_file_each_time(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client connection state -> registered (2)");
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_ACTIVE);
    expect_function_call(__wrap_os_delwait);
    g_captured_callbacks.on_state_change(HC_STATE_REGISTERED, g_captured_callbacks.user_data);

    expect_string(__wrap__mdebug1, formatted_msg, "https_client connection state -> registered (2)");
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_ACTIVE);
    expect_function_call(__wrap_os_delwait);
    g_captured_callbacks.on_state_change(HC_STATE_REGISTERED, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* on_producer_pause: the confirmed-disconnect pause. Both directions move the
 * lock and the .state status together; the pause cases below differ in the
 * cause the module names, which picks the line, and in whether it handed over
 * a reason to quote. */
static void test_producer_pause_with_a_reason_names_the_cause(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg,
                  "Manager unreachable. Pausing module event production. Reason: (60) SSL peer "
                  "certificate or SSH remote key was not OK");
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);

    will_return(__wrap_time, (time_t)1000);
    g_captured_callbacks.on_producer_pause(true, HC_PAUSE_UNREACHABLE,
                                          "(60) SSL peer certificate or SSH remote key was not OK",
                                          g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* The reason is empty whenever the module has nothing to add. */
static void test_producer_pause_without_a_reason_logs_the_bare_message(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg, "Manager unreachable. Pausing module event production.");
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);

    will_return(__wrap_time, (time_t)1000);
    g_captured_callbacks.on_producer_pause(true, HC_PAUSE_UNREACHABLE, "", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A manager that answers and refuses is not unreachable: each answered refusal
 * gets its own line, and still arms the same lock and .state status. */
static void test_producer_pause_for_a_rejected_credential_does_not_say_unreachable(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg,
                  "Manager rejects this agent's credential. Pausing module event production.");
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);

    will_return(__wrap_time, (time_t)1000);
    g_captured_callbacks.on_producer_pause(true, HC_PAUSE_CREDENTIAL_REJECTED, "", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_producer_pause_for_a_rejected_version_does_not_say_unreachable(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg,
                  "Manager rejects this agent's version. Pausing module event production.");
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);

    will_return(__wrap_time, (time_t)1000);
    g_captured_callbacks.on_producer_pause(true, HC_PAUSE_VERSION_REJECTED, "", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* The 403 refusal names itself and quotes the manager's reason, and moves the
 * .state status off "connected" like any other pause. */
static void test_producer_pause_for_a_forbidden_connection_names_the_refusal(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg,
                  "Manager refuses this agent's connections (HTTP 403). Pausing module event production. "
                  "Reason: Client certificate does not match the peer address");
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);

    will_return(__wrap_time, (time_t)1000);
    g_captured_callbacks.on_producer_pause(true, HC_PAUSE_FORBIDDEN, "Client certificate does not match the peer address",
                                          g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* The release cannot ride on on_state_change: an agent that loses the manager
 * while REGISTERED never leaves that state, so there is no transition to hook. */
static void test_producer_pause_release_clears_the_lock_and_reports_connected(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__minfo, formatted_msg, "Manager reachable again. Resuming module event production.");
    expect_function_call(__wrap_os_delwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_ACTIVE);

    g_captured_callbacks.on_producer_pause(false, HC_PAUSE_NONE, "", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A pause the manager answered (here a 403) is released as accepted again, not as "reachable
 * again": it was reachable all along. */
static void test_producer_pause_release_after_an_answered_refusal_says_accepted(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg,
                  "Manager refuses this agent's connections (HTTP 403). Pausing module event production.");
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);
    will_return(__wrap_time, (time_t)1000);
    g_captured_callbacks.on_producer_pause(true, HC_PAUSE_FORBIDDEN, "", g_captured_callbacks.user_data);

    expect_string(__wrap__minfo, formatted_msg, "Manager accepts this agent again. Resuming module event production.");
    expect_function_call(__wrap_os_delwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_ACTIVE);
    g_captured_callbacks.on_producer_pause(false, HC_PAUSE_NONE, "", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A pause that ends as unreachable keeps "reachable again", even if it started as a refusal: the
 * last cause reported is the one being lifted. */
static void test_producer_pause_release_after_a_cause_change_follows_the_last_cause(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg,
                  "Manager rejects this agent's credential. Pausing module event production.");
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);
    will_return(__wrap_time, (time_t)1000);
    g_captured_callbacks.on_producer_pause(true, HC_PAUSE_CREDENTIAL_REJECTED, "", g_captured_callbacks.user_data);

    expect_string(__wrap__mwarn, formatted_msg, "Manager unreachable. Pausing module event production.");
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);
    will_return(__wrap_time, (time_t)1000);
    g_captured_callbacks.on_producer_pause(true, HC_PAUSE_UNREACHABLE, "", g_captured_callbacks.user_data);

    expect_string(__wrap__minfo, formatted_msg, "Manager reachable again. Resuming module event production.");
    expect_function_call(__wrap_os_delwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_ACTIVE);
    g_captured_callbacks.on_producer_pause(false, HC_PAUSE_NONE, "", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* One pause callback: `warns` says whether the line is due as a WARNING or left at debug level. The
 * lock and the .state status are refreshed either way. */
static void pause_at(time_t now, hc_pause_cause_t cause, const char *line, bool warns)
{
    will_return(__wrap_time, now);
    if (warns) {
        expect_string(__wrap__mwarn, formatted_msg, line);
    } else {
        expect_string(__wrap__mdebug1, formatted_msg, line);
    }
    expect_function_call(__wrap_os_setwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);
    g_captured_callbacks.on_producer_pause(true, cause, "", g_captured_callbacks.user_data);
}

/* Two managers in different states behind a load balancer make the cause alternate for the whole
 * outage: each cause is a WARNING once an hour, not on every change. A pause that starts after a
 * release is a new one, and is reported at once. */
static void test_producer_pause_alternating_causes_warn_once_an_hour_each(void **state)
{
    (void)state;
    static const char *const forbidden =
        "Manager refuses this agent's connections (HTTP 403). Pausing module event production.";
    static const char *const unreachable = "Manager unreachable. Pausing module event production.";
    start_client_successfully();

    pause_at(1000, HC_PAUSE_FORBIDDEN, forbidden, true);
    pause_at(1010, HC_PAUSE_UNREACHABLE, unreachable, true);
    pause_at(1020, HC_PAUSE_FORBIDDEN, forbidden, false);
    pause_at(1030, HC_PAUSE_UNREACHABLE, unreachable, false);
    pause_at(4599, HC_PAUSE_FORBIDDEN, forbidden, false);
    pause_at(4609, HC_PAUSE_UNREACHABLE, unreachable, false);
    pause_at(4610, HC_PAUSE_FORBIDDEN, forbidden, true);
    pause_at(4611, HC_PAUSE_UNREACHABLE, unreachable, true);
    pause_at(4612, HC_PAUSE_FORBIDDEN, forbidden, false);

    /* The release names the last cause, even though its last line was a debug one. */
    expect_string(__wrap__minfo, formatted_msg, "Manager accepts this agent again. Resuming module event production.");
    expect_function_call(__wrap_os_delwait);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_ACTIVE);
    g_captured_callbacks.on_producer_pause(false, HC_PAUSE_NONE, "", g_captured_callbacks.user_data);

    pause_at(4620, HC_PAUSE_FORBIDDEN, forbidden, true);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_starting_state_maps_to_pending(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client connection state -> starting (1)");
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_PENDING);

    g_captured_callbacks.on_state_change(HC_STATE_STARTING, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_stopped_state_maps_to_nactive(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client connection state -> stopped (0)");
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);

    g_captured_callbacks.on_state_change(HC_STATE_STOPPED, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_rejected_state_maps_to_nactive(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client connection state -> rejected (3)");
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);

    g_captured_callbacks.on_state_change(HC_STATE_REJECTED, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* w_https_client_submit_event: the stateless intake seam */

static void test_submit_event_forwards_the_frame_to_the_module(void **state)
{
    (void)state;
    const char *frame = "1:/var/log/syslog:hello";
    start_client_successfully();

    expect_value(__wrap_hc_submit_event, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_submit_event, frame, frame);
    expect_value(__wrap_hc_submit_event, length, strlen(frame));
    will_return(__wrap_hc_submit_event, true);

    assert_int_equal(w_https_client_submit_event(frame, strlen(frame)), 0);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_submit_event_reports_a_dropped_frame(void **state)
{
    (void)state;
    const char *frame = "1:/var/log/syslog:dropped";
    start_client_successfully();

    /* The accumulator is full: drop-newest, traced like the leaky bucket did. */
    expect_value(__wrap_hc_submit_event, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_submit_event, frame, frame);
    expect_value(__wrap_hc_submit_event, length, strlen(frame));
    will_return(__wrap_hc_submit_event, false);
    expect_string(__wrap__mdebug2, formatted_msg,
                  "https_client: unable to store new packet: buffer is full.");

    assert_int_equal(w_https_client_submit_event(frame, strlen(frame)), -1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_submit_event_rejects_an_empty_frame(void **state)
{
    (void)state;
    start_client_successfully();

    /* Guarded before the module is ever reached: no hc_submit_event expectation
     * is queued, so cmocka fails the test if one is made. */
    assert_int_equal(w_https_client_submit_event(NULL, 8), -1);
    assert_int_equal(w_https_client_submit_event("frame", 0), -1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_submit_event_is_a_noop_before_start(void **state)
{
    (void)state;
    /* No client yet: the handle is NULL, so nothing may be called through it. */
    assert_int_equal(w_https_client_submit_event("1:/loc:early", 12), -1);
}

static void test_submit_event_is_a_noop_once_stopping(void **state)
{
    (void)state;
    start_client_successfully();

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();

    /* After stop() the handle is destroyed; the stopping flag is what keeps a
     * late intake frame from reaching freed memory. */
    assert_int_equal(w_https_client_submit_event("1:/loc:late", 11), -1);
}

static void test_auth_error_state_maps_to_nactive(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client connection state -> auth_error (4)");
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_STATUS);
    expect_value(__wrap_w_agentd_state_update, data, GA_STATUS_NACTIVE);

    g_captured_callbacks.on_state_change(HC_STATE_AUTH_ERROR, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* bridge_on_config_downloaded: the /download apply chain + startup_gate release. */

static const char *const DOWNLOAD_HASH = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85";
static const char *const DOWNLOAD_FILE = "/tmp/https-client-spool/download-xyz";

static void expect_config_downloaded_log(const char *hash, const char *file)
{
    /* expect_string() keeps a reference to this buffer rather than copying
     * it (confirmed the hard way: a local/automatic buffer here caused a
     * stack-use-after-return once bridge_on_config_downloaded() actually ran
     * and check_expected() dereferenced it) -- static so it outlives this
     * call, matching the lifetime expect_string() actually needs. */
    static char expected[256];
    snprintf(expected, sizeof(expected), "https_client config downloaded (hash=%s, file=%s)",
             hash ? hash : "?", file ? file : "?");
    expect_string(__wrap__mdebug1, formatted_msg, expected);
}

#define APPLYING   SHAREDCFG_DIR "/.applying"
#define MERGED_TMP SHAREDCFG_FILE ".tmp"

static FILE *const APPLYING_FP = (FILE *)0x6860;
static const char *const OTHER_DOWNLOAD_HASH = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

/* wfopen()/fclose() only mock while test_mode is set; scoped to the callback
 * so nothing else in the test reaches the real or the mocked versions by
 * surprise. */
static void deliver_download(const char *file)
{
    test_mode = 1;
    g_captured_callbacks.on_config_downloaded(DOWNLOAD_HASH, file, g_captured_callbacks.user_data);
    test_mode = 0;
}

static void expect_unlink_ok(const char *path)
{
    expect_string(__wrap_unlink, file, path);
    will_return(__wrap_unlink, 0);
}

static void expect_begin_apply(void)
{
    expect_wfopen(APPLYING, "w", APPLYING_FP);
    expect_fclose(APPLYING_FP, 0);
}

/* UnmergeFiles into SHAREDCFG_DIR, then the sweep when it succeeded. */
static void expect_unmerge_into_shared(const char *bundle, int unmerge_ret, int sweep_ret)
{
    expect_string(__wrap_UnmergeFiles, finalpath, bundle);
    expect_string(__wrap_UnmergeFiles, optdir, SHAREDCFG_DIR);
    expect_value(__wrap_UnmergeFiles, mode, OS_BINARY);
    will_return(__wrap_UnmergeFiles, unmerge_ret); /* UnmergeFiles: 1 = success, 0 = failure. */

    if (unmerge_ret) {
        expect_string(__wrap_cldir_ex_ignore, name, SHAREDCFG_DIR);
        will_return(__wrap_cldir_ex_ignore, sweep_ret);
    }
}

/* Rebuild SHAREDCFG_DIR from SHAREDCFG_FILE: everything else goes, then the
 * previous bundle is unmerged again (or nothing, on a fresh agent). */
static void expect_rollback(bool has_previous)
{
    expect_string(__wrap_cldir_ex_ignore, name, SHAREDCFG_DIR);
    will_return(__wrap_cldir_ex_ignore, 0);
    expect_string(__wrap_IsFile, file, SHAREDCFG_FILE);
    will_return(__wrap_IsFile, has_previous ? 0 : -1);

    if (has_previous) {
        expect_unmerge_into_shared(SHAREDCFG_FILE, 1, 0);
    }

    expect_unlink_ok(APPLYING);
}

/* Pending mark, then SHAREDCFG_FILE copied next to itself and renamed in. */
static void expect_commit(int copy_ret, int rename_ret)
{
    expect_function_call(__wrap_startup_gate_mark_download_pending);

    expect_string(__wrap_w_copy_file, src, DOWNLOAD_FILE);
    expect_string(__wrap_w_copy_file, dst, MERGED_TMP);
    expect_value(__wrap_w_copy_file, mode, 'b');
    expect_value(__wrap_w_copy_file, silent, 0);
    will_return(__wrap_w_copy_file, copy_ret);

    if (copy_ret == 0) {
        expect_rename_ex(MERGED_TMP, SHAREDCFG_FILE, rename_ret);
    }

    if (copy_ret != 0 || rename_ret != 0) {
        expect_unlink_ok(MERGED_TMP);
    } else {
        expect_unlink_ok(APPLYING);
    }
}

static void expect_apply_ok(void)
{
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    will_return(__wrap_verifyRemoteConf, 0); /* valid */
    expect_commit(0, 0);
}

static void expect_rejected_config_warning(const char *hash, bool gate_open)
{
    static char expected[2][320];
    char *buf = expected[gate_open ? 1 : 0];

    snprintf(buf, sizeof(expected[0]),
             "The shared configuration the manager provides (hash=%s) is invalid; %s until the manager "
             "provides a valid one.",
             hash, gate_open ? "the agent keeps its current configuration" : "the modules stay on hold");
    expect_string(__wrap__mwarn, formatted_msg, buf);
}

static void expect_unmerge_failure_report(void)
{
    expect_string(__wrap__merror, formatted_msg,
                  "Failed to unmerge the downloaded configuration into '" SHAREDCFG_DIR "'; "
                  "restoring the previously applied configuration.");
    /* AG_IN_UNMERGE manager-visible report, now submitted to the /stateless
     * accumulator like any other event. */
    expect_value(__wrap_hc_submit_event, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_submit_event, frame, "1:wazuh-agent:wazuh: Could not unmerge shared file.");
    expect_any(__wrap_hc_submit_event, length);
    will_return(__wrap_hc_submit_event, true);
    expect_value(__wrap_hc_config_apply_failed, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_config_apply_failed, config_hash, DOWNLOAD_HASH);
    will_return(__wrap_hc_config_apply_failed, true);
}

static void expect_keepalive(time_t now)
{
    will_return(__wrap_time, (time_t)1700000000); /* The wall clock only dates the keepalive. */
    will_return(__wrap_w_get_monotonic_time, now);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_KEEPALIVE);
    expect_any(__wrap_w_agentd_state_update, data);
}

/* The hash of the bytes just applied: a debug detail, unlike the reload the
 * user does see reported at INFO. */
static void expect_applying_config_log(void)
{
    expect_string(__wrap__mdebug1, formatted_msg,
                  "Applying configuration downloaded over HTTPS (hash="
                  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b85).");
}

/* Anti-race sequencing: when reloadAgent() actually dispatches, the gate must
 * NOT be released here -- agentd.c's own SIGUSR1 handling
 * (needs_config_reload) releases it once the restart that reload triggers has
 * actually happened. Releasing inline regardless of reloadAgent()'s outcome
 * would let a module still blocked in startup_gate_wait_for_ready() unblock
 * and start a moment before the reload chain restarts it anyway. */
static void test_config_downloaded_happy_path_reload_dispatched_defers_gate_to_sigusr1(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    agt->flags.auto_restart = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_apply_ok();
    expect_applying_config_log();
    will_return(__wrap_startup_gate_is_ready, false); /* Still blocked: initial apply. */
    expect_string(__wrap__minfo, formatted_msg,
                  "Agent is reloading due to shared configuration changes.");
    will_return(__wrap_reloadAgent, true);
    /* No expect_function_call(__wrap_startup_gate_release_from_https_apply):
     * must NOT be reached when the reload chain actually dispatched. */

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Fallback: reloadAgent() could not even dispatch (control socket
 * unreachable -- concretely, the fresh-install/first-boot case, where
 * modulesd/monitoring processes are still blocked in their very first
 * startup_gate_wait_for_ready() call and have no prior instance to restart).
 * No SIGUSR1 will ever arrive to release the gate later, so this is the only
 * release path such an agent will ever get -- release inline. */
static void test_config_downloaded_releases_gate_when_reload_chain_unreachable(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    agt->flags.auto_restart = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_apply_ok();
    expect_applying_config_log();
    will_return(__wrap_startup_gate_is_ready, false);
    expect_string(__wrap__minfo, formatted_msg,
                  "Agent is reloading due to shared configuration changes.");
    will_return(__wrap_reloadAgent, false); /* Control socket unreachable (e.g. first boot). */
    expect_string(__wrap__mdebug1, formatted_msg,
                  "Could not dispatch the reload chain; releasing "
                  "the startup gate directly instead (no restart will arrive to do it).");
    expect_function_call(__wrap_startup_gate_release_from_https_apply);

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* <auto_restart>no</auto_restart> on an agent whose modules are already
 * running: the configuration is put in place for the next restart, nothing is
 * reloaded behind the user's back, and the operator is told at INFO that the
 * agent is now running configuration older than what is on disk. */
static void test_config_downloaded_auto_restart_disabled_stages_without_reloading(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    agt->flags.auto_restart = 0;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_apply_ok();
    expect_applying_config_log();
    will_return(__wrap_startup_gate_is_ready, true); /* Modules already started. */
    expect_string(__wrap__minfo, formatted_msg,
                  "Agent must restart to apply the new shared configuration; auto_restart is disabled.");
    /* No reloadAgent/gate-release expectation: must not be reached. */

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* <auto_restart>no</auto_restart> cannot leave modules blocked forever: with
 * the gate still closed they are waiting for this very configuration to
 * start, so the reload runs anyway, and is reported like any other restart the
 * agent decides on its own. */
static void test_config_downloaded_blocked_gate_reloads_despite_auto_restart_disabled(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    agt->flags.auto_restart = 0;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_apply_ok();
    expect_applying_config_log();
    will_return(__wrap_startup_gate_is_ready, false);
    expect_string(__wrap__minfo, formatted_msg,
                  "Agent is reloading to apply startup hash validated configuration.");
    will_return(__wrap_reloadAgent, true);

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Validated in place, so references to files the bundle ships resolve the way
 * they will at runtime; on failure SHAREDCFG_DIR is rebuilt from the previous
 * SHAREDCFG_FILE, which is never replaced, and the pending mark is never set
 * (no __wrap_startup_gate_mark_download_pending expectation, so cmocka fails
 * if it is). The module keeps the adopted hash (no hc_config_apply_failed): the
 * bundle is not downloaded again until the manager advertises another one. */
static void test_config_downloaded_invalid_config_rolls_back_without_marking(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    will_return(__wrap_verifyRemoteConf, -1); /* invalid */
    expect_rollback(true);
    will_return(__wrap_w_get_monotonic_time, (time_t)1000);
    will_return(__wrap_startup_gate_is_ready, false);
    expect_rejected_config_warning(DOWNLOAD_HASH, false);

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Fresh agent (no SHAREDCFG_FILE yet): the rollback leaves the directory empty. */
static void test_config_downloaded_invalid_config_on_fresh_agent_empties_shared_dir(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    will_return(__wrap_verifyRemoteConf, -1);
    expect_rollback(false);
    will_return(__wrap_w_get_monotonic_time, (time_t)1000);
    will_return(__wrap_startup_gate_is_ready, false);
    expect_rejected_config_warning(DOWNLOAD_HASH, false);

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* The rollback itself fails: SHAREDCFG_FILE is dropped so no hash can match
 * a directory that holds no bundle, and the module downloads again. */
static void test_config_downloaded_rollback_failure_discards_merged_file(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    will_return(__wrap_verifyRemoteConf, -1);
    expect_string(__wrap_cldir_ex_ignore, name, SHAREDCFG_DIR);
    will_return(__wrap_cldir_ex_ignore, -1); /* rollback sweep fails */
    expect_string(__wrap__merror, formatted_msg,
                  "Could not restore '" SHAREDCFG_DIR "' from '" SHAREDCFG_FILE "'; discarding it so the "
                  "manager's configuration is downloaded and validated again.");
    expect_unlink_ok(SHAREDCFG_FILE);
    expect_value(__wrap_hc_config_apply_failed, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_config_apply_failed, config_hash, DOWNLOAD_HASH);
    will_return(__wrap_hc_config_apply_failed, true);
    /* APPLYING stays: a restart discards the directory before anything reads it. */
    will_return(__wrap_w_get_monotonic_time, (time_t)1000);
    will_return(__wrap_startup_gate_is_ready, false);
    expect_rejected_config_warning(DOWNLOAD_HASH, false);

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Downloaded again after a failed rollback and rejected again: reported once per
 * interval, not once per download. */
static void test_config_rejected_twice_after_a_failed_rollback_warns_once(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();
    will_return(__wrap_startup_gate_is_ready, false);
    expect_rejected_config_warning(DOWNLOAD_HASH, false);

    for (int i = 0; i < 2; i++) {
        expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
        expect_begin_apply();
        expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
        will_return(__wrap_verifyRemoteConf, -1);
        expect_string(__wrap_cldir_ex_ignore, name, SHAREDCFG_DIR);
        will_return(__wrap_cldir_ex_ignore, -1); /* rollback sweep fails */
        expect_string(__wrap__merror, formatted_msg,
                      "Could not restore '" SHAREDCFG_DIR "' from '" SHAREDCFG_FILE "'; discarding it so the "
                      "manager's configuration is downloaded and validated again.");
        expect_unlink_ok(SHAREDCFG_FILE);
        expect_value(__wrap_hc_config_apply_failed, handle, FAKE_HANDLE);
        expect_string(__wrap_hc_config_apply_failed, config_hash, DOWNLOAD_HASH);
        will_return(__wrap_hc_config_apply_failed, true);
        will_return(__wrap_w_get_monotonic_time, (time_t)(1000 + 30 * i));
        deliver_download(DOWNLOAD_FILE);
    }

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* The agent is going away: the files are stored for its next start, and nothing reloads
 * (no __wrap_reloadAgent expectation). */
static void test_config_downloaded_while_stopping_does_not_reload(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_apply_ok();
    expect_applying_config_log();
    expect_string(__wrap__mdebug1, formatted_msg,
                  "The agent is stopping; the new configuration is used on its next start.");

    g_https_client_stopping = true;
    deliver_download(DOWNLOAD_FILE);
    g_https_client_stopping = false;

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Not downloaded again while the manager advertises the same rejected hash, so
 * the WARNING is what keeps it from going unnoticed: issued with the failure,
 * repeated once SHARED_CONFIG_WARN_INTERVAL has elapsed while the
 * manager keeps advertising that hash. */
static void test_rejected_config_warning_repeats_after_interval(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    will_return(__wrap_verifyRemoteConf, -1);
    expect_rollback(true);
    will_return(__wrap_w_get_monotonic_time, (time_t)1000);
    will_return(__wrap_startup_gate_is_ready, true); /* Already running: keeps its configuration. */
    expect_rejected_config_warning(DOWNLOAD_HASH, true);
    deliver_download(DOWNLOAD_FILE);

    /* Same hash, inside the interval: no repeat (no __wrap__mwarn expectation
     * queued, so cmocka fails if one is logged). */
    expect_keepalive((time_t)1599);
    g_captured_callbacks.on_manager_config_hash(DOWNLOAD_HASH, g_captured_callbacks.user_data);

    /* Same hash, interval elapsed: repeated. */
    expect_keepalive((time_t)1600);
    will_return(__wrap_startup_gate_is_ready, true);
    expect_rejected_config_warning(DOWNLOAD_HASH, true);
    g_captured_callbacks.on_manager_config_hash(DOWNLOAD_HASH, g_captured_callbacks.user_data);

    /* The manager advertises another configuration: nothing to say about it... */
    expect_keepalive((time_t)5000);
    g_captured_callbacks.on_manager_config_hash(OTHER_DOWNLOAD_HASH, g_captured_callbacks.user_data);

    /* ...but the rejected one is still rejected if it comes back. */
    expect_keepalive((time_t)5010);
    will_return(__wrap_startup_gate_is_ready, true);
    expect_rejected_config_warning(DOWNLOAD_HASH, true);
    g_captured_callbacks.on_manager_config_hash(DOWNLOAD_HASH, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void expect_oversized_config_warning(const char *hash, bool gate_open)
{
    static char expected[2][400];
    char *buf = expected[gate_open ? 1 : 0];

    snprintf(buf, sizeof(expected[0]),
             "The shared configuration the manager provides (hash=%s) is larger than "
             "agent.https_config_max_download_bytes (1073741824 bytes); %s until the manager provides a "
             "smaller one, or the limit is raised and the agent restarted.",
             hash, gate_open ? "the agent keeps its current configuration" : "the modules stay on hold");
    will_return(__wrap_startup_gate_is_ready, gate_open);
    expect_string(__wrap__mwarn, formatted_msg, buf);
}

static void expect_timed_out_config_warning(const char *hash, bool gate_open)
{
    static char expected[2][400];
    char *buf = expected[gate_open ? 1 : 0];

    snprintf(buf, sizeof(expected[0]),
             "The shared configuration the manager provides (hash=%s) could not be downloaded within "
             "agent.https_stateful_timeout (90000 ms); %s and the download will be tried again.",
             hash, gate_open ? "the agent keeps its current configuration" : "the modules stay on hold");
    will_return(__wrap_startup_gate_is_ready, gate_open);
    expect_string(__wrap__mwarn, formatted_msg, buf);
}

static void fail_download(const char *hash, int failure, time_t now)
{
    will_return(__wrap_w_get_monotonic_time, now);
    g_captured_callbacks.on_config_download_failed(hash, failure, "/tmp/hc_sync_1: No space left on device",
                                                   g_captured_callbacks.user_data);
}

static void test_config_that_cannot_be_written_warns_with_the_reason(void **state)
{
    (void)state;
    char expected[400];
    start_client_successfully();

    snprintf(expected, sizeof(expected),
             "The shared configuration the manager provides (hash=%s) could not be written to a temporary "
             "file (/tmp/hc_sync_1: No space left on device); the modules stay on hold and the download "
             "will be tried again.", DOWNLOAD_HASH);
    will_return(__wrap_startup_gate_is_ready, false);
    expect_string(__wrap__mwarn, formatted_msg, expected);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_NOT_WRITTEN, 1000);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_NOT_WRITTEN, 1030);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* With remote_conf off, so that nothing reloads. */
static void apply_download(void)
{
    agt->flags.remote_conf = 0;
    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    expect_commit(0, 0);
    deliver_download(DOWNLOAD_FILE);
}

static void notify_hash(const char *hash, time_t now)
{
    expect_keepalive(now);
    g_captured_callbacks.on_manager_config_hash(hash, g_captured_callbacks.user_data);
}

/* It is not downloaded again for hours, so the Notify is what repeats the warning. */
static void test_oversized_config_warning_repeats_until_applied(void **state)
{
    (void)state;
    start_client_successfully();

    expect_oversized_config_warning(DOWNLOAD_HASH, false);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_TOO_LARGE, 1000);

    notify_hash(DOWNLOAD_HASH, 1599);

    expect_oversized_config_warning(DOWNLOAD_HASH, true); /* The gate opened meanwhile. */
    notify_hash(DOWNLOAD_HASH, 1600);

    /* A later try got a configuration under the limit. */
    apply_download();
    notify_hash(DOWNLOAD_HASH, 5000);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Two nodes of a cluster can advertise different configurations in turn. */
static void test_oversized_config_warning_is_not_restarted_by_another_hash(void **state)
{
    (void)state;
    start_client_successfully();

    expect_oversized_config_warning(DOWNLOAD_HASH, false);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_TOO_LARGE, 1000);

    notify_hash(OTHER_DOWNLOAD_HASH, 1010);
    notify_hash(DOWNLOAD_HASH, 1020);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_TOO_LARGE, 1021);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* It is downloaded again within minutes, so its failures repeat the warning, at the same pace. */
static void test_timed_out_config_warning_repeats_only_with_a_new_failure(void **state)
{
    (void)state;
    start_client_successfully();

    expect_timed_out_config_warning(DOWNLOAD_HASH, false);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_TIMED_OUT, 1000);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_TIMED_OUT, 1190);

    notify_hash(DOWNLOAD_HASH, 1700);

    expect_timed_out_config_warning(DOWNLOAD_HASH, true);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_TIMED_OUT, 1890);

    /* Another problem with the same configuration is reported at once. */
    expect_oversized_config_warning(DOWNLOAD_HASH, true);
    fail_download(DOWNLOAD_HASH, HC_CONFIG_DOWNLOAD_TOO_LARGE, 1900);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_config_downloaded_remote_conf_disabled_applies_without_validating(void **state)
{
    (void)state;
    agt->flags.remote_conf = 0;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    expect_commit(0, 0);
    /* No verifyRemoteConf/reloadAgent/gate-release expectation: remote_conf is
     * off, mirrors receiver.c's own guard. */

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* SHAREDCFG_FILE could not be written: the pending mark set just before is
 * cleared again (nothing else would, and a stale one would let an unrelated
 * SIGUSR1 open the gate), SHAREDCFG_DIR goes back to the previous bundle, and
 * the module downloads again. */
static void test_config_downloaded_copy_failure_clears_mark_and_rolls_back(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    will_return(__wrap_verifyRemoteConf, 0);
    expect_commit(-1, 0); /* I/O error */
    expect_string(__wrap__merror, formatted_msg,
                  "Could not write '" SHAREDCFG_FILE "'; the configuration will be downloaded again.");
    expect_function_call(__wrap_startup_gate_clear_download_pending);
    expect_rollback(true);
    expect_value(__wrap_hc_config_apply_failed, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_config_apply_failed, config_hash, DOWNLOAD_HASH);
    will_return(__wrap_hc_config_apply_failed, true);
    /* No reloadAgent/gate-release expectation. */

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_config_downloaded_rename_failure_clears_mark_and_rolls_back(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, 0);
    will_return(__wrap_verifyRemoteConf, 0);
    expect_commit(0, -1);
    expect_string(__wrap__merror, formatted_msg,
                  "Could not write '" SHAREDCFG_FILE "'; the configuration will be downloaded again.");
    expect_function_call(__wrap_startup_gate_clear_download_pending);
    expect_rollback(true);
    expect_value(__wrap_hc_config_apply_failed, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_config_apply_failed, config_hash, DOWNLOAD_HASH);
    will_return(__wrap_hc_config_apply_failed, true);

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Unmerge failure: reported, the previous bundle is restored, never marked. */
static void test_config_downloaded_unmerge_failure_rolls_back_without_marking(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 0, 0); /* failure */
    expect_unmerge_failure_report();
    expect_rollback(true);
    /* No verifyRemoteConf, mark, w_copy_file, reloadAgent or gate-release expectation. */

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A file the new bundle no longer carries could not be removed: it could still
 * be referenced, so the apply fails like an unmerge failure. */
static void test_config_downloaded_sweep_failure_rolls_back(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_begin_apply();
    expect_unmerge_into_shared(DOWNLOAD_FILE, 1, -1);
    expect_string(__wrap__mwarn, formatted_msg, "Could not clean up the shared configuration directory.");
    expect_unmerge_failure_report();
    expect_rollback(true);

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Without the in-progress marker a crash could not be told apart from a
 * consistent directory, so the apply does not start. */
static void test_config_downloaded_marker_failure_does_not_touch_shared_dir(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, DOWNLOAD_FILE);
    expect_wfopen(APPLYING, "w", NULL);
    expect_string(__wrap__merror, formatted_msg,
                  "Could not create '" APPLYING "'; not applying the downloaded configuration.");
    expect_value(__wrap_hc_config_apply_failed, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_config_apply_failed, config_hash, DOWNLOAD_HASH);
    will_return(__wrap_hc_config_apply_failed, true);
    /* No UnmergeFiles expectation: SHAREDCFG_DIR is not touched. */

    deliver_download(DOWNLOAD_FILE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_config_downloaded_null_file_path_is_a_noop(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;
    start_client_successfully();

    expect_config_downloaded_log(DOWNLOAD_HASH, NULL);
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: config downloaded callback fired without a file path; nothing to apply.");
    /* No wfopen expectation: must not be reached. */

    deliver_download(NULL);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* w_https_client_reconcile_shared_config(): runs before the client starts. */

static void expect_reconcile_probe(bool applying, bool has_merged)
{
    expect_unlink_ok(MERGED_TMP);
    expect_string(__wrap_IsFile, file, APPLYING);
    will_return(__wrap_IsFile, applying ? 0 : -1);

    if (!applying && agt->flags.remote_conf) {
        expect_string(__wrap_IsFile, file, SHAREDCFG_FILE);
        will_return(__wrap_IsFile, has_merged ? 0 : -1);
    }
}

static void expect_discard(const char *reason, int sweep_ret)
{
    static char expected[256];
    snprintf(expected, sizeof(expected),
             "Discarding the shared configuration in '" SHAREDCFG_DIR "' because %s; the manager's "
             "configuration will be downloaded and validated again.", reason);
    expect_string(__wrap__mwarn, formatted_msg, expected);
    expect_unlink_ok(SHAREDCFG_FILE);
    expect_string(__wrap_cldir_ex_ignore, name, SHAREDCFG_DIR);
    will_return(__wrap_cldir_ex_ignore, sweep_ret);
}

static void test_reconcile_consistent_valid_config_is_kept(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;

    expect_reconcile_probe(false, true);
    will_return(__wrap_verifyRemoteConf, 0);
    /* No discard expectation. */

    w_https_client_reconcile_shared_config();
}

static void test_reconcile_without_merged_file_does_not_validate(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;

    expect_reconcile_probe(false, false);
    /* No verifyRemoteConf expectation: nothing was applied yet. */

    w_https_client_reconcile_shared_config();
}

/* An apply was interrupted: the directory may mix two bundles, and a daemon
 * reading it before the gate opens may already have loaded part of it, so it
 * is discarded whole and downloaded again, which also drives the reload. */
static void test_reconcile_interrupted_apply_discards_shared_dir(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;

    expect_reconcile_probe(true, false);
    expect_discard("an update of it was interrupted", 0);
    expect_unlink_ok(APPLYING);

    w_https_client_reconcile_shared_config();
}

/* A configuration that does not validate (for example one an older version
 * left behind after rejecting it) is not trusted either. */
static void test_reconcile_invalid_config_on_disk_discards_shared_dir(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;

    expect_reconcile_probe(false, true);
    will_return(__wrap_verifyRemoteConf, -1);
    expect_discard("it does not pass validation", 0);
    expect_unlink_ok(APPLYING);

    w_https_client_reconcile_shared_config();
}

/* The cleanup fails: the marker stays, so the next start tries again, and
 * SHAREDCFG_FILE is already gone so nothing can match its hash meanwhile. */
static void test_reconcile_cleanup_failure_keeps_marker(void **state)
{
    (void)state;
    agt->flags.remote_conf = 1;

    expect_reconcile_probe(true, false);
    expect_discard("an update of it was interrupted", -1);
    expect_string(__wrap__merror, formatted_msg,
                  "Could not clean up '" SHAREDCFG_DIR "'; it is discarded again on the next start.");
    /* No unlink(APPLYING) expectation. */

    w_https_client_reconcile_shared_config();
}

/* remote_conf off: the daemons do not read the shared configuration, so only
 * an interrupted apply is cleaned up. */
static void test_reconcile_remote_conf_disabled_skips_validation(void **state)
{
    (void)state;
    agt->flags.remote_conf = 0;

    expect_reconcile_probe(false, true);
    /* No IsFile(SHAREDCFG_FILE)/verifyRemoteConf expectation. */

    w_https_client_reconcile_shared_config();
}

/* bridge_on_startup_result: module limits + cluster-name authority + agent groups. */

#define FULL_LIMITS_JSON_FMT \
    "{\"limits\":{\"fim\":{\"file\":%d,\"registry_key\":2,\"registry_value\":3}," \
    "\"syscollector\":{\"hotfixes\":4,\"packages\":5,\"processes\":6,\"ports\":7," \
    "\"network_iface\":8,\"network_protocol\":9,\"network_address\":10,\"hardware\":11," \
    "\"os_info\":12,\"users\":13,\"groups\":14,\"services\":15,\"browser_extensions\":16}," \
    "\"sca\":{\"checks\":17}}," \
    "\"cluster\":{\"name\":\"demo-cluster\"}," \
    "\"agent\":{\"groups\":[\"default\",\"linux\"]}}"

static void test_startup_result_rejected_does_not_touch_globals(void **state)
{
    (void)state;
    strcpy(agent_cluster_name, "sentinel");
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client startup rejected: (no metadata)");

    g_captured_callbacks.on_startup_result(false, NULL, g_captured_callbacks.user_data);

    assert_string_equal(agent_cluster_name, "sentinel"); /* Untouched: not accepted. */
    assert_false(agent_module_limits.limits_received);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_startup_result_invalid_json_logs_and_returns(void **state)
{
    (void)state;
    strcpy(agent_cluster_name, "sentinel");
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client startup accepted: not-json{");
    expect_string(__wrap__mdebug2, formatted_msg,
                  "https_client: startup metadata is not valid JSON; module limits and "
                  "cluster identity are unchanged.");

    g_captured_callbacks.on_startup_result(true, "not-json{", g_captured_callbacks.user_data);

    assert_string_equal(agent_cluster_name, "sentinel");
    assert_false(agent_module_limits.limits_received);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_startup_result_first_time_applies_without_reload(void **state)
{
    (void)state;
    char body[1024];
    snprintf(body, sizeof(body), FULL_LIMITS_JSON_FMT, 100);
    start_client_successfully();

    /* Loosen the first log's exact-match: use expect_any since the raw JSON
     * body is long and not the point of this test. */
    expect_any(__wrap__mdebug1, formatted_msg); /* "https_client startup accepted: <json>" */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: module limits received from manager.");
    /* limits_received was false (fresh global): no changed-check, no reload. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name='demo-cluster'.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default,linux.");

    g_captured_callbacks.on_startup_result(true, body, g_captured_callbacks.user_data);

    assert_true(agent_module_limits.limits_received);
    assert_int_equal(agent_module_limits.fim.file, 100);
    assert_string_equal(agent_cluster_name, "demo-cluster");
    assert_string_equal(agent_agent_groups, "default,linux");

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_startup_result_limits_changed_reloads_under_auto_restart(void **state)
{
    (void)state;
    char body_v1[1024];
    char body_v2[1024];
    snprintf(body_v1, sizeof(body_v1), FULL_LIMITS_JSON_FMT, 100);
    snprintf(body_v2, sizeof(body_v2), FULL_LIMITS_JSON_FMT, 200);
    agt->flags.auto_restart = 1;
    start_client_successfully();

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: module limits received from manager.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name='demo-cluster'.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default,linux.");
    g_captured_callbacks.on_startup_result(true, body_v1, g_captured_callbacks.user_data); /* Establishes previous_limits. */

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: module limits received from manager.");
    expect_string(__wrap__minfo, formatted_msg, "Agent is reloading due to module limits changes.");
    will_return(__wrap_reloadAgent, true);
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name='demo-cluster'.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default,linux.");

    g_captured_callbacks.on_startup_result(true, body_v2, g_captured_callbacks.user_data);

    assert_int_equal(agent_module_limits.fim.file, 200);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_startup_result_limits_changed_no_reload_without_auto_restart(void **state)
{
    (void)state;
    char body_v1[1024];
    char body_v2[1024];
    snprintf(body_v1, sizeof(body_v1), FULL_LIMITS_JSON_FMT, 100);
    snprintf(body_v2, sizeof(body_v2), FULL_LIMITS_JSON_FMT, 200);
    agt->flags.auto_restart = 0;
    start_client_successfully();

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: module limits received from manager.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name='demo-cluster'.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default,linux.");
    g_captured_callbacks.on_startup_result(true, body_v1, g_captured_callbacks.user_data);

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: module limits received from manager.");
    expect_string(__wrap__mdebug1, formatted_msg, "Module limits have been updated.");
    /* No reloadAgent expectation: must not be reached. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name='demo-cluster'.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default,linux.");

    g_captured_callbacks.on_startup_result(true, body_v2, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_startup_result_limits_unchanged_no_reload(void **state)
{
    (void)state;
    char body[1024];
    snprintf(body, sizeof(body), FULL_LIMITS_JSON_FMT, 100);
    agt->flags.auto_restart = 1;
    start_client_successfully();

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: module limits received from manager.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name='demo-cluster'.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default,linux.");
    g_captured_callbacks.on_startup_result(true, body, g_captured_callbacks.user_data);

    /* Same body again: module_limits_changed() must see no difference. */
    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: module limits received from manager.");
    /* No reload/"updated" log: unchanged skips the whole changed-branch. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name='demo-cluster'.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default,linux.");

    g_captured_callbacks.on_startup_result(true, body, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* on_agent_groups: the Notify-driven groups refresh (bug #11). Unlike
 * bridge_apply_agent_groups() (Startup-only), this is the only thing that keeps
 * agent_agent_groups from going stale after a group-only change, since settings_hash
 * deliberately excludes groups and never re-triggers a Startup for one. */

static void test_agent_groups_notify_updates_on_change(void **state)
{
    (void)state;
    start_client_successfully();
    strcpy(agent_agent_groups, "default");

    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default,test.");

    g_captured_callbacks.on_agent_groups("default,test", g_captured_callbacks.user_data);

    assert_string_equal(agent_agent_groups, "default,test");

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_agent_groups_notify_no_op_when_unchanged(void **state)
{
    (void)state;
    start_client_successfully();
    strcpy(agent_agent_groups, "default,test");

    /* No "agent groups ->" log expected: unchanged, so the compare-before-write
     * short-circuits before the log/republish. */
    g_captured_callbacks.on_agent_groups("default,test", g_captured_callbacks.user_data);

    assert_string_equal(agent_agent_groups, "default,test");

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_agent_groups_notify_preserves_empty(void **state)
{
    (void)state;
    start_client_successfully();
    strcpy(agent_agent_groups, "default");

    /* Empty is a real, meaningful value here (agcom.c: fallback to merged.mg),
     * never turned into "default" the way /download's own selector would. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> (none).");

    g_captured_callbacks.on_agent_groups("", g_captured_callbacks.user_data);

    assert_string_equal(agent_agent_groups, "");

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_startup_result_missing_limits_object_leaves_limits_unchanged(void **state)
{
    (void)state;
    const char *body = "{\"cluster\":{\"name\":\"demo-cluster\",\"node\":\"node01\"},"
                       "\"agent\":{\"groups\":[\"default\"]}}";
    start_client_successfully();

    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__mdebug2, formatted_msg,
                  "https_client: no valid 'limits' object in the startup response; "
                  "module limits are unchanged.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name='demo-cluster'.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: agent groups -> default.");

    g_captured_callbacks.on_startup_result(true, body, g_captured_callbacks.user_data);

    assert_false(agent_module_limits.limits_received);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Overwrite cluster/groups unconditionally, even to
 * empty, rather than leaving a stale value when the manager omits them. */
static void test_startup_result_cluster_and_groups_cleared_when_absent(void **state)
{
    (void)state;
    strcpy(agent_cluster_name, "stale-cluster");
    strcpy(agent_agent_groups, "stale,groups");
    start_client_successfully();

    const char *body = "{}";

    expect_string(__wrap__mdebug1, formatted_msg, "https_client startup accepted: {}");
    expect_string(__wrap__mdebug2, formatted_msg,
                  "https_client: no valid 'limits' object in the startup response; "
                  "module limits are unchanged.");
    expect_string(__wrap__mdebug1, formatted_msg, "https_client: cluster identity -> name=''.");
    /* No "agent groups ->" log: bridge_apply_agent_groups only logs when
     * the resulting CSV is non-empty. */

    g_captured_callbacks.on_startup_result(true, body, g_captured_callbacks.user_data);

    assert_string_equal(agent_cluster_name, "");
    assert_string_equal(agent_agent_groups, "");

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}


/* check_and_record_task: the durable-dedup callback the C++ module
 * calls synchronously before dispatch (ITaskIdStore/TaskIdStoreAdapter). */

static void test_check_and_record_task_new_returns_one(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap_task_registry_check_and_record, task_id, "t1");
    will_return(__wrap_task_registry_check_and_record, TASK_REGISTRY_RESULT_NEW);

    assert_int_equal(g_captured_callbacks.check_and_record_task("t1", g_captured_callbacks.user_data), 1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_check_and_record_task_duplicate_returns_zero_and_counts_it(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap_task_registry_check_and_record, task_id, "t1");
    will_return(__wrap_task_registry_check_and_record, TASK_REGISTRY_RESULT_DUPLICATE);
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISCARDED_DUPLICATE);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    assert_int_equal(g_captured_callbacks.check_and_record_task("t1", g_captured_callbacks.user_data), 0);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A registry ERROR (agent-info not answering yet, or a malformed reply) is not
 * a duplicate, and not a failure yet either: the module keeps the task and asks
 * again later, and only a task it finally gives up on is counted as failed
 * (through on_task_failed). So nothing is counted here. */
static void test_check_and_record_task_error_returns_minus_one_and_counts_nothing(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap_task_registry_check_and_record, task_id, "t1");
    will_return(__wrap_task_registry_check_and_record, TASK_REGISTRY_RESULT_ERROR);

    assert_int_equal(g_captured_callbacks.check_and_record_task("t1", g_captured_callbacks.user_data), -1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_check_and_record_task_null_id_returns_minus_one(void **state)
{
    (void)state;
    start_client_successfully();

    /* No task_registry_check_and_record expectation: guarded before the call. */
    assert_int_equal(g_captured_callbacks.check_and_record_task(NULL, g_captured_callbacks.user_data), -1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* vd_offset_observe/vd_offset_clear_pending: the IVdOffsetStore backing
 * (hc_callbacks_t.vd_offset_observe/vd_offset_clear_pending) -- see
 * bridge_vd_offset_observe()/bridge_vd_offset_clear_pending(). */

static void test_vd_offset_observe_forwards_changed_pending_and_offset(void **state)
{
    (void)state;
    start_client_successfully();

    expect_value(__wrap_vd_offset_client_observe, offset, 100);
    will_return(__wrap_vd_offset_client_observe, true);  /* *out_changed */
    will_return(__wrap_vd_offset_client_observe, true);  /* *out_pending */
    will_return(__wrap_vd_offset_client_observe, 100);   /* *out_pending_offset */

    int changed = -1;
    int pending = -1;
    uint64_t pending_offset = 0;
    g_captured_callbacks.vd_offset_observe(100, &changed, &pending, &pending_offset,
                                           g_captured_callbacks.user_data);

    assert_int_equal(changed, 1);
    assert_int_equal(pending, 1);
    assert_int_equal(pending_offset, 100);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_vd_offset_observe_reports_no_change_when_not_newer(void **state)
{
    (void)state;
    start_client_successfully();

    expect_value(__wrap_vd_offset_client_observe, offset, 50);
    will_return(__wrap_vd_offset_client_observe, false); /* *out_changed */
    will_return(__wrap_vd_offset_client_observe, true);  /* *out_pending: unrelated pending state */
    will_return(__wrap_vd_offset_client_observe, 100);   /* *out_pending_offset */

    int changed = -1;
    int pending = -1;
    uint64_t pending_offset = 0;
    g_captured_callbacks.vd_offset_observe(50, &changed, &pending, &pending_offset,
                                           g_captured_callbacks.user_data);

    assert_int_equal(changed, 0);
    assert_int_equal(pending, 1);
    assert_int_equal(pending_offset, 100);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_vd_offset_observe_tolerates_null_out_params(void **state)
{
    (void)state;
    start_client_successfully();

    expect_value(__wrap_vd_offset_client_observe, offset, 100);
    will_return(__wrap_vd_offset_client_observe, true);
    will_return(__wrap_vd_offset_client_observe, true);
    will_return(__wrap_vd_offset_client_observe, 100);

    /* Must not crash when the caller doesn't care about some outputs. */
    g_captured_callbacks.vd_offset_observe(100, NULL, NULL, NULL, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_vd_offset_clear_pending_forwards_true(void **state)
{
    (void)state;
    start_client_successfully();

    expect_value(__wrap_vd_offset_client_clear_pending, offset, 100);
    will_return(__wrap_vd_offset_client_clear_pending, true);

    assert_int_equal(g_captured_callbacks.vd_offset_clear_pending(100, g_captured_callbacks.user_data), 1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_vd_offset_clear_pending_forwards_false(void **state)
{
    (void)state;
    start_client_successfully();

    expect_value(__wrap_vd_offset_client_clear_pending, offset, 50);
    will_return(__wrap_vd_offset_client_clear_pending, false);

    assert_int_equal(g_captured_callbacks.vd_offset_clear_pending(50, g_captured_callbacks.user_data), 0);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* on_task routing: active_response forwards to execd inline; an
 * unknown/unsupported type (including remote_upgrade reaching here by
 * mistake) is rejected. */

/* The manager's own contract confirms a payload without a top-level "wazuh"
 * key is not a valid alternate shape -- it never happens in real traffic,
 * so it's now treated as malformed, same as unparsable JSON. */
static void test_on_task_active_response_missing_wazuh_key_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 5;

    /* No OS_SendUnix expectation: guarded before the call. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: active_response task t1 has a malformed payload; dropping.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", "{\"cmd\":\"x\"}", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_on_task_active_response_already_wrapped_payload_forwards_as_is(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 5;

    const char *payload = "{\"wazuh\":{\"active_response\":{\"executable\":\"x\"}}}";
    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_value(__wrap_OS_SendUnix, socket, 5);
    expect_string(__wrap_OS_SendUnix, msg, payload);
    expect_value(__wrap_OS_SendUnix, size, 0);
    will_return(__wrap_OS_SendUnix, 0);
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", payload, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Locks in the confirmed contract's full example verbatim: a complete AR
 * document with "rule"/"data"/"agent" siblings next
 * to "wazuh" forwards to execd byte-for-byte unchanged, not just the
 * minimal {"wazuh":{"active_response":{...}}} shape tested above. */
static void test_on_task_active_response_full_confirmed_contract_forwards_unchanged(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 5;

    const char *payload =
        "{\"wazuh\":{\"active_response\":{\"name\":\"firewall-drop\",\"executable\":\"firewall-drop\","
        "\"extra_arguments\":\"192.168.1.100\",\"type\":\"stateless\",\"location\":\"local\","
        "\"agent_id\":\"001\"},\"agent\":{\"id\":\"001\"}},"
        "\"rule\":{\"id\":5503,\"description\":\"Brute force attack detected\"},"
        "\"data\":{\"srcip\":\"192.168.1.100\"}}";
    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_value(__wrap_OS_SendUnix, socket, 5);
    expect_string(__wrap_OS_SendUnix, msg, payload);
    expect_value(__wrap_OS_SendUnix, size, 0);
    will_return(__wrap_OS_SendUnix, 0);
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", payload, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_on_task_active_response_malformed_payload_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 5;

    /* No OS_SendUnix expectation: guarded before the call. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: active_response task t1 has a malformed payload; dropping.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", "not-json{{", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_on_task_active_response_execd_send_failure_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 5;

    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_value(__wrap_OS_SendUnix, socket, 5);
    expect_string(__wrap_OS_SendUnix, msg, "{\"wazuh\":{\"active_response\":{}}}");
    expect_value(__wrap_OS_SendUnix, size, 0);
    will_return(__wrap_OS_SendUnix, -1);
    expect_string(__wrap__mwarn, formatted_msg,
                  "https_client: active_response task t1 dropped: error communicating with wazuh-execd.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", "{\"wazuh\":{\"active_response\":{}}}", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* An AR document of exactly @p len bytes once serialized: cJSON_PrintUnformatted() gives back this
 * compact ASCII text unchanged, so the length execd would receive is the length built here. */
static char *build_ar_document_of_length(size_t len)
{
    static const char head[] = "{\"wazuh\":{\"active_response\":{\"extra_arguments\":\"";
    static const char tail[] = "\"}}}";
    const size_t fixed = strlen(head) + strlen(tail);
    char *doc = NULL;

    assert_true(len > fixed);
    os_calloc(len + 1, 1, doc);
    memcpy(doc, head, strlen(head));
    memset(doc + strlen(head), 'A', len - fixed);
    memcpy(doc + len - strlen(tail), tail, strlen(tail));
    return doc;
}

/* The longest document execd takes whole from its datagram queue still goes out. */
static void test_on_task_active_response_at_execq_limit_forwards(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 5;

    char *payload = build_ar_document_of_length(AR_EXECQ_MAX_MSG_LEN);
    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_value(__wrap_OS_SendUnix, socket, 5);
    expect_string(__wrap_OS_SendUnix, msg, payload);
    expect_value(__wrap_OS_SendUnix, size, 0);
    will_return(__wrap_OS_SendUnix, 0);
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", payload, g_captured_callbacks.user_data);
    os_free(payload);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* One byte more would reach execd cut short and fail as an invalid JSON message, so it is refused
 * before the send, naming the task and the size. */
static void test_on_task_active_response_over_execq_limit_dropped(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 5;

    char *payload = build_ar_document_of_length(AR_EXECQ_MAX_MSG_LEN + 1);
    char expected[OS_SIZE_512];
    snprintf(expected, sizeof(expected),
             "https_client: active_response task t1 dropped: its document is %d bytes, larger than the "
             "%d bytes wazuh-execd can receive. Shorten the response's extra_arguments.",
             AR_EXECQ_MAX_MSG_LEN + 1, AR_EXECQ_MAX_MSG_LEN);

    /* No OS_SendUnix expectation: refused before the call. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_string(__wrap__merror, formatted_msg, expected);
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", payload, g_captured_callbacks.user_data);
    os_free(payload);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_on_task_no_execd_queue_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = -1;

    /* No OS_SendUnix expectation: guarded before the call. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_string(__wrap__mwarn, formatted_msg,
                  "https_client: active_response task t1 dropped: the active response queue is not "
                  "available (active response disabled, or wazuh-execd not running).");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", "{\"wazuh\":{\"active_response\":{}}}", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* 0 is the descriptor agentd starts with, before it ever connects to execd:
 * writing to it would write to the agent's standard input. */
static void test_on_task_execd_queue_never_connected_is_not_written_to(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 0;

    /* No OS_SendUnix expectation: guarded before the call. */
    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=active_response");
    expect_string(__wrap__mwarn, formatted_msg,
                  "https_client: active_response task t1 dropped: the active response queue is not "
                  "available (active response disabled, or wazuh-execd not running).");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_task("t1", "active_response", "{\"wazuh\":{\"active_response\":{}}}", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_on_task_unknown_type_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t1 type=remote_upgrade");
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: task t1 has an unknown/unsupported task_type 'remote_upgrade'; dropping.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    /* remote_upgrade reaching on_task at all would mean ControlStream's own
     * interception broke; either way this is the generic unknown-type path. */
    g_captured_callbacks.on_task("t1", "remote_upgrade", "{}", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_on_task_missing_id_or_type_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=? type=active_response");
    expect_string(__wrap__merror, formatted_msg, "https_client: task missing id/type; dropping.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);
    g_captured_callbacks.on_task(NULL, "active_response", "{}", g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* agent_restart/agent_reload: bridge_control_task_thread is called
 * directly (see the mirrored-struct note above), exercising the actual
 * restartAgent()/reloadAgent() dispatch and metric outcome that
 * w_create_thread's mock would otherwise skip. */

static void test_control_task_thread_restart_success_counts_dispatched(void **state)
{
    (void)state;
    will_return(__wrap_restartAgent, true);
    expect_string(__wrap__minfo, formatted_msg, "https_client: task t-restart (agent_restart) dispatched.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    struct bridge_control_task_ctx_mirror *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup("t-restart", ctx->task_id);
    ctx->restart = true;

    bridge_control_task_thread(ctx); /* Frees ctx itself, matching the real thread. */
}

static void test_control_task_thread_reload_failure_counts_failed(void **state)
{
    (void)state;
    will_return(__wrap_reloadAgent, false);
    expect_string(__wrap__merror, formatted_msg, "https_client: task t-reload (agent_reload) failed to dispatch.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    struct bridge_control_task_ctx_mirror *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup("t-reload", ctx->task_id);
    ctx->restart = false;

    bridge_control_task_thread(ctx);
}

/* remote_upgrade: bridge_on_remote_upgrade_ready's guard clauses run
 * synchronously (they stage the file / validate before ever spawning a
 * thread), so they are reachable via the captured callback directly. The
 * dispatch-to-upgrade-module step itself (bridge_upgrade_thread) is called
 * directly afterward, same convention as the control-task tests above. */

static void test_on_remote_upgrade_ready_missing_fields_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__merror, formatted_msg,
                  "https_client: remote_upgrade callback missing required fields; aborting.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", NULL, "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_on_remote_upgrade_ready_unsafe_wpk_file_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap_w_is_bare_filename, filename, "../evil.wpk");
    will_return(__wrap_w_is_bare_filename, 0); /* Unsafe: contains a parent-folder reference. */
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: remote_upgrade task t1: wpk_file '../evil.wpk' is not a safe "
                  "filename; aborting.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "../evil.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* w_is_bare_filename() (unlike a bare w_ref_parent_folder() check) also rejects a subdirectory
 * component with no ".." in it -- e.g. "sub/evil.wpk". That matters here specifically because the
 * unlink() below runs before w_fopen_nofollow()'s own internal bare-filename check on the
 * destination: a weaker guard would let such a path reach that unlink() unrejected. */
static void test_on_remote_upgrade_ready_subdirectory_wpk_file_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap_w_is_bare_filename, filename, "sub/evil.wpk");
    will_return(__wrap_w_is_bare_filename, 0);
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: remote_upgrade task t1: wpk_file 'sub/evil.wpk' is not a safe "
                  "filename; aborting.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "sub/evil.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* Staging now always unlinks INCOMING_DIR/<wpk_file> first (#38833: a prior legacy-path upgrade,
 * delivered by root, can leave a same-named WPK behind that the unprivileged agent process
 * cannot open for writing), then copies via wfopen(src)/w_fopen_nofollow(dst) instead of
 * w_copy_file(). ENOENT from that unlink is the common case (no stale file) and is not an error. */

static void test_on_remote_upgrade_ready_unlink_stale_wpk_failure_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap_w_is_bare_filename, filename, "agent.wpk");
    will_return(__wrap_w_is_bare_filename, 1);
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, -1);
    expect_unlink_errno(EACCES); /* Real removal failure, not "nothing to remove". */
    /* strerror() content is not deterministic here, so only that the failure
     * path logs and counts it is asserted -- same convention as
     * test_upgrade_thread_socket_unreachable_counts_failed. */
    expect_any(__wrap__merror, formatted_msg);
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "agent.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_on_remote_upgrade_ready_stage_source_open_failure_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    /* This is the only group of tests in this file that reaches wfopen()/fclose()/ferror():
     * those wrappers only mock when test_mode is set (see stdio_wrappers.c/file_op_wrappers.c),
     * otherwise they fall through to the real libc/wazuh call. Scoped to just these tests so no
     * other test in this file is affected. */
    test_mode = 1;

    expect_string(__wrap_w_is_bare_filename, filename, "agent.wpk");
    will_return(__wrap_w_is_bare_filename, 1);
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, -1);
    expect_unlink_errno(ENOENT); /* No stale file to begin with: not an error. */
    expect_string(__wrap_wfopen, path, "/tmp/wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, NULL);
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: remote_upgrade task t1: could not open downloaded WPK "
                  "'/tmp/wpk'; aborting.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "agent.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
    test_mode = 0;
}

static void test_on_remote_upgrade_ready_stage_dest_open_failure_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    test_mode = 1; /* See test_on_remote_upgrade_ready_stage_source_open_failure_counts_failed. */
    FILE *fsrc = (FILE *)1111;

    expect_string(__wrap_w_is_bare_filename, filename, "agent.wpk");
    will_return(__wrap_w_is_bare_filename, 1);
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, 0);
    expect_string(__wrap_wfopen, path, "/tmp/wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fsrc);
    expect_string(__wrap_w_fopen_nofollow, basedir, INCOMING_DIR);
    expect_string(__wrap_w_fopen_nofollow, filename, "agent.wpk");
    expect_string(__wrap_w_fopen_nofollow, mode, "wb");
    will_return(__wrap_w_fopen_nofollow, NULL);
    will_return(__wrap_w_fopen_nofollow, 0);
    errno = EACCES; /* Not a symlink: the generic message applies. */
    expect_fclose(fsrc, 0);
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: remote_upgrade task t1: could not stage the WPK at '" INCOMING_DIR
                  "/agent.wpk'; aborting.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "agent.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
    test_mode = 0;
}

/* Mirrors the symlink hardening already applied to the legacy path's WCOM uncompress()
 * (os_execd/src/wcom.c, #38200): a symlink planted at INCOMING_DIR/<wpk_file> between the
 * unlink() above and this open must be refused, not followed. */
static void test_on_remote_upgrade_ready_stage_symlink_rejected_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    test_mode = 1; /* See test_on_remote_upgrade_ready_stage_source_open_failure_counts_failed. */
    FILE *fsrc = (FILE *)1111;

    expect_string(__wrap_w_is_bare_filename, filename, "agent.wpk");
    will_return(__wrap_w_is_bare_filename, 1);
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, 0);
    expect_string(__wrap_wfopen, path, "/tmp/wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fsrc);
    expect_string(__wrap_w_fopen_nofollow, basedir, INCOMING_DIR);
    expect_string(__wrap_w_fopen_nofollow, filename, "agent.wpk");
    expect_string(__wrap_w_fopen_nofollow, mode, "wb");
    will_return(__wrap_w_fopen_nofollow, NULL);
    will_return(__wrap_w_fopen_nofollow, 0);
    errno = ELOOP;
    expect_fclose(fsrc, 0);
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: remote_upgrade task t1: refused to stage the WPK at '"
                  INCOMING_DIR "/agent.wpk': the path is a symbolic link; aborting.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "agent.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
    test_mode = 0;
}

static void test_on_remote_upgrade_ready_stage_write_failure_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    test_mode = 1; /* See test_on_remote_upgrade_ready_stage_source_open_failure_counts_failed. */
    FILE *fsrc = (FILE *)1111;
    FILE *fdst = (FILE *)2222;

    expect_string(__wrap_w_is_bare_filename, filename, "agent.wpk");
    will_return(__wrap_w_is_bare_filename, 1);
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, 0);
    expect_string(__wrap_wfopen, path, "/tmp/wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fsrc);
    expect_string(__wrap_w_fopen_nofollow, basedir, INCOMING_DIR);
    expect_string(__wrap_w_fopen_nofollow, filename, "agent.wpk");
    expect_string(__wrap_w_fopen_nofollow, mode, "wb");
    will_return(__wrap_w_fopen_nofollow, fdst);
    will_return(__wrap_w_fopen_nofollow, 0);
    expect_fread("some-wpk-bytes", 14);
    will_return(__wrap_fwrite, 0); /* Disk full / write error: short write. */
    expect_ferror(fsrc, 0);
    expect_fclose(fsrc, 0);
    expect_fclose(fdst, 0);
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, 0); /* Clean up the partial file left behind. */
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: remote_upgrade task t1: could not stage the WPK at '" INCOMING_DIR
                  "/agent.wpk'; aborting.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "agent.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
    test_mode = 0;
}

/* A write failure that only surfaces at flush time (e.g. disk full right as the last buffered
 * data is flushed) shows up only in fclose()'s return value, not in fwrite()/ferror() -- so
 * fclose(fdst) must be checked too, not just called for its side effect. */
static void test_on_remote_upgrade_ready_stage_close_failure_counts_failed(void **state)
{
    (void)state;
    start_client_successfully();
    test_mode = 1; /* See test_on_remote_upgrade_ready_stage_source_open_failure_counts_failed. */
    FILE *fsrc = (FILE *)1111;
    FILE *fdst = (FILE *)2222;

    expect_string(__wrap_w_is_bare_filename, filename, "agent.wpk");
    will_return(__wrap_w_is_bare_filename, 1);
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, 0);
    expect_string(__wrap_wfopen, path, "/tmp/wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fsrc);
    expect_string(__wrap_w_fopen_nofollow, basedir, INCOMING_DIR);
    expect_string(__wrap_w_fopen_nofollow, filename, "agent.wpk");
    expect_string(__wrap_w_fopen_nofollow, mode, "wb");
    will_return(__wrap_w_fopen_nofollow, fdst);
    will_return(__wrap_w_fopen_nofollow, 0);
    expect_fread("", 0); /* EOF immediately: the copy loop itself sees nothing wrong. */
    expect_ferror(fsrc, 0);
    expect_fclose(fsrc, 0);
    expect_fclose(fdst, -1); /* Flush failure surfaced only here. */
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, 0); /* Clean up the partial file left behind. */
    expect_string(__wrap__merror, formatted_msg,
                  "https_client: remote_upgrade task t1: could not stage the WPK at '" INCOMING_DIR
                  "/agent.wpk'; aborting.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "agent.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
    test_mode = 0;
}

/* bridge_upgrade_thread now opens COM_LOCAL_SOCK first (lock_restart) before it ever
 * touches AGENT_UPGRADE_SOCK; this helper queues a successful lock_restart round trip so tests
 * that are really about the upgrade-dispatch step don't have to restate it every time. */
static void expect_lock_restart_success(void)
{
    expect_string(__wrap_OS_ConnectUnixDomain, path, COM_LOCAL_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, 3);
    expect_value(__wrap_OS_SendSecureTCP, sock, 3);
    expect_string(__wrap_OS_SendSecureTCP, msg, "lock_restart -1");
    expect_any(__wrap_OS_SendSecureTCP, size);
    will_return(__wrap_OS_SendSecureTCP, 0);
}

/* A staged WPK hands the upgrade to its worker, which counts as an upgrade in
 * progress from then on: no restart, reload or configuration may interrupt it. */
static void test_on_remote_upgrade_ready_staged_counts_an_upgrade_in_progress(void **state)
{
    (void)state;
    start_client_successfully();
    test_mode = 1; /* See test_on_remote_upgrade_ready_stage_source_open_failure_counts_failed. */
    FILE *fsrc = (FILE *)1111;
    FILE *fdst = (FILE *)2222;
    __wrap_CreateThread_last_function = NULL;
    __wrap_CreateThread_last_data = NULL;

    expect_string(__wrap_w_is_bare_filename, filename, "agent.wpk");
    will_return(__wrap_w_is_bare_filename, 1);
    expect_string(__wrap_unlink, file, INCOMING_DIR "/agent.wpk");
    will_return(__wrap_unlink, 0);
    expect_string(__wrap_wfopen, path, "/tmp/wpk");
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, fsrc);
    expect_string(__wrap_w_fopen_nofollow, basedir, INCOMING_DIR);
    expect_string(__wrap_w_fopen_nofollow, filename, "agent.wpk");
    expect_string(__wrap_w_fopen_nofollow, mode, "wb");
    will_return(__wrap_w_fopen_nofollow, fdst);
    will_return(__wrap_w_fopen_nofollow, 0);
    expect_fread("some-wpk-bytes", 14);
    will_return(__wrap_fwrite, 14);
    expect_fread("", 0);
    expect_ferror(fsrc, 0);
    expect_fclose(fsrc, 0);
    expect_fclose(fdst, 0);

    g_captured_callbacks.on_remote_upgrade_ready("t1", "agent.wpk", "/tmp/wpk", "upgrade.sh",
                                                 g_captured_callbacks.user_data);
    test_mode = 0;

    assert_int_equal(g_bridge_upgrades_running, 1);
    assert_true(__wrap_CreateThread_last_function == bridge_upgrade_thread);
    will_return(__wrap_startup_gate_is_ready, true);
    assert_int_equal(g_captured_callbacks.config_apply_blocker(g_captured_callbacks.user_data),
                     HC_CONFIG_APPLY_BLOCKED_BY_UPGRADE);

    /* The worker the mocked thread creation never started: the upgrade module
     * cannot be reached, so nothing is handed off and the upgrade is over. */
    expect_lock_restart_success();
    expect_string(__wrap_OS_ConnectUnixDomain, path, AGENT_UPGRADE_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, -1);
    expect_any(__wrap__merror, formatted_msg);
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);
    bridge_upgrade_thread(__wrap_CreateThread_last_data);
    assert_int_equal(g_bridge_upgrades_running, 0);
    assert_int_equal(g_bridge_upgrade_handed_off_at, 0);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}


static void test_upgrade_thread_socket_unreachable_counts_failed(void **state)
{
    (void)state;

    expect_lock_restart_success();

    expect_string(__wrap_OS_ConnectUnixDomain, path, AGENT_UPGRADE_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, -1);
    /* errno/strerror() content is not deterministic here (the mock doesn't
     * set errno), so the log content itself is not asserted -- only that the
     * failure path logs and counts it. */
    expect_any(__wrap__merror, formatted_msg);
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    struct bridge_upgrade_ctx_mirror *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup("t-up", ctx->task_id);
    os_strdup("agent.wpk", ctx->wpk_file);
    os_strdup("upgrade.sh", ctx->installer);

    g_bridge_upgrades_running = 1; /* As the dispatch left it. */
    bridge_upgrade_thread(ctx);
    assert_int_equal(g_bridge_upgrades_running, 0);
    assert_int_equal(g_bridge_upgrade_handed_off_at, 0); /* Nothing was handed off. */
}

static void test_upgrade_thread_module_accepts_counts_dispatched(void **state)
{
    (void)state;

    expect_lock_restart_success();

    expect_string(__wrap_OS_ConnectUnixDomain, path, AGENT_UPGRADE_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, 7);
    expect_value(__wrap_OS_SendSecureTCP, sock, 7);
    expect_string(__wrap_OS_SendSecureTCP, msg,
                  "{\"command\":\"upgrade\",\"parameters\":{\"file\":\"agent.wpk\","
                  "\"installer\":\"upgrade.sh\"}}");
    expect_any(__wrap_OS_SendSecureTCP, size);
    will_return(__wrap_OS_SendSecureTCP, 0);
    expect_value(__wrap_OS_RecvSecureTCP, sock, 7);
    expect_any(__wrap_OS_RecvSecureTCP, size);
    will_return(__wrap_OS_RecvSecureTCP, "{\"error\":0,\"message\":\"ok\",\"data\":[]}");
    will_return(__wrap_OS_RecvSecureTCP, 38);
    expect_string(__wrap__minfo, formatted_msg,
                  "https_client: remote_upgrade task t-up dispatched to the upgrade module "
                  "(installer running; the agent may restart shortly). No /control response is "
                  "sent.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);
    will_return(__wrap_w_get_monotonic_time, 1000); /* The hand-off is timed: an upgrade is now in progress. */

    struct bridge_upgrade_ctx_mirror *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup("t-up", ctx->task_id);
    os_strdup("agent.wpk", ctx->wpk_file);
    os_strdup("upgrade.sh", ctx->installer);

    g_bridge_upgrades_running = 1; /* As the dispatch left it. */
    bridge_upgrade_thread(ctx);
    assert_int_equal(g_bridge_upgrades_running, 0);
    assert_int_equal(g_bridge_upgrade_handed_off_at, 1000);
}

/* lock_restart: a failed connect/send to COM_LOCAL_SOCK only logs a warning -- it must
 * not stop the upgrade dispatch that follows, since the lock is best-effort (mirroring the old
 * manager-driven protocol's own tolerance for this step). */
static void test_upgrade_thread_lock_restart_connect_failure_still_dispatches(void **state)
{
    (void)state;

    expect_string(__wrap_OS_ConnectUnixDomain, path, COM_LOCAL_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, -1);
    expect_any(__wrap__mwarn, formatted_msg);

    expect_string(__wrap_OS_ConnectUnixDomain, path, AGENT_UPGRADE_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, 7);
    expect_value(__wrap_OS_SendSecureTCP, sock, 7);
    expect_string(__wrap_OS_SendSecureTCP, msg,
                  "{\"command\":\"upgrade\",\"parameters\":{\"file\":\"agent.wpk\","
                  "\"installer\":\"upgrade.sh\"}}");
    expect_any(__wrap_OS_SendSecureTCP, size);
    will_return(__wrap_OS_SendSecureTCP, 0);
    expect_value(__wrap_OS_RecvSecureTCP, sock, 7);
    expect_any(__wrap_OS_RecvSecureTCP, size);
    will_return(__wrap_OS_RecvSecureTCP, "{\"error\":0,\"message\":\"ok\",\"data\":[]}");
    will_return(__wrap_OS_RecvSecureTCP, 38);
    expect_string(__wrap__minfo, formatted_msg,
                  "https_client: remote_upgrade task t-up dispatched to the upgrade module "
                  "(installer running; the agent may restart shortly). No /control response is "
                  "sent.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);
    will_return(__wrap_w_get_monotonic_time, 1000); /* The hand-off is timed: an upgrade is now in progress. */

    struct bridge_upgrade_ctx_mirror *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup("t-up", ctx->task_id);
    os_strdup("agent.wpk", ctx->wpk_file);
    os_strdup("upgrade.sh", ctx->installer);

    bridge_upgrade_thread(ctx);
    assert_int_equal(g_bridge_upgrade_handed_off_at, 1000);
}

static void test_upgrade_thread_lock_restart_send_failure_still_dispatches(void **state)
{
    (void)state;

    expect_string(__wrap_OS_ConnectUnixDomain, path, COM_LOCAL_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, 3);
    expect_value(__wrap_OS_SendSecureTCP, sock, 3);
    expect_string(__wrap_OS_SendSecureTCP, msg, "lock_restart -1");
    expect_any(__wrap_OS_SendSecureTCP, size);
    will_return(__wrap_OS_SendSecureTCP, -1);
    expect_any(__wrap__mwarn, formatted_msg);

    expect_string(__wrap_OS_ConnectUnixDomain, path, AGENT_UPGRADE_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, 7);
    expect_value(__wrap_OS_SendSecureTCP, sock, 7);
    expect_string(__wrap_OS_SendSecureTCP, msg,
                  "{\"command\":\"upgrade\",\"parameters\":{\"file\":\"agent.wpk\","
                  "\"installer\":\"upgrade.sh\"}}");
    expect_any(__wrap_OS_SendSecureTCP, size);
    will_return(__wrap_OS_SendSecureTCP, 0);
    expect_value(__wrap_OS_RecvSecureTCP, sock, 7);
    expect_any(__wrap_OS_RecvSecureTCP, size);
    will_return(__wrap_OS_RecvSecureTCP, "{\"error\":0,\"message\":\"ok\",\"data\":[]}");
    will_return(__wrap_OS_RecvSecureTCP, 38);
    expect_string(__wrap__minfo, formatted_msg,
                  "https_client: remote_upgrade task t-up dispatched to the upgrade module "
                  "(installer running; the agent may restart shortly). No /control response is "
                  "sent.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);
    will_return(__wrap_w_get_monotonic_time, 1000); /* The hand-off is timed: an upgrade is now in progress. */

    struct bridge_upgrade_ctx_mirror *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup("t-up", ctx->task_id);
    os_strdup("agent.wpk", ctx->wpk_file);
    os_strdup("upgrade.sh", ctx->installer);

    bridge_upgrade_thread(ctx);
    assert_int_equal(g_bridge_upgrade_handed_off_at, 1000);
}

/* Reloads and restarts go through the startup gate's bookkeeping, so /control
 * tasks wait while the daemons restart; a reload that could not be dispatched
 * stops counting at once. The worker also stops counting as running work. */
static void test_control_task_thread_notes_the_reload_and_ends_its_work(void **state)
{
    (void)state;
    g_bridge_control_tasks_running = 1;
    will_return(__wrap_reloadAgent, true);
    expect_string(__wrap__minfo, formatted_msg, "https_client: task t-reload (agent_reload) dispatched.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    struct bridge_control_task_ctx_mirror *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup("t-reload", ctx->task_id);
    ctx->restart = false;

    bridge_control_task_thread(ctx);

    assert_int_equal(g_reload_dispatched_notes, 1);
    assert_int_equal(g_reload_not_dispatched_notes, 0);
    assert_int_equal(g_bridge_control_tasks_running, 0);
}

static void test_control_task_thread_withdraws_a_restart_that_was_not_dispatched(void **state)
{
    (void)state;
    will_return(__wrap_restartAgent, false);
    expect_string(__wrap__merror, formatted_msg, "https_client: task t-restart (agent_restart) failed to dispatch.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_FAILED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);

    struct bridge_control_task_ctx_mirror *ctx;
    os_malloc(sizeof(*ctx), ctx);
    os_strdup("t-restart", ctx->task_id);
    ctx->restart = true;

    bridge_control_task_thread(ctx);

    assert_int_equal(g_reload_dispatched_notes, 1);
    assert_int_equal(g_reload_not_dispatched_notes, 1);
    assert_int_equal(g_bridge_control_tasks_running, 0); /* Never below zero. */
}

static void test_task_readiness_waits_for_the_startup_gate(void **state)
{
    (void)state;
    start_client_successfully();
    agt->execdq = 5;

    will_return(__wrap_startup_gate_tasks_ready, false);
    assert_int_equal(g_captured_callbacks.task_readiness("active_response", g_captured_callbacks.user_data), 0);
    will_return(__wrap_startup_gate_tasks_ready, false);
    assert_int_equal(g_captured_callbacks.task_readiness("agent_restart", g_captured_callbacks.user_data), 0);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* agentd connects to the execd queue on its own loop after start and after
 * every reload: an active response waits for its first attempt (the 0 the
 * descriptor starts with). Once agentd has tried, the task goes: -1 means
 * execd has no queue (active response disabled there), which the dispatch
 * reports at once rather than holding the task and any configuration behind
 * it. It does not wait for an upgrade -- it restarts nothing. */
static void test_task_readiness_active_response_needs_the_execd_queue_only(void **state)
{
    (void)state;
    start_client_successfully();
    g_bridge_upgrades_running = 1;

    agt->execdq = 0;
    will_return(__wrap_startup_gate_tasks_ready, true);
    assert_int_equal(g_captured_callbacks.task_readiness("active_response", g_captured_callbacks.user_data), 0);

    agt->execdq = -1;
    will_return(__wrap_startup_gate_tasks_ready, true);
    assert_int_equal(g_captured_callbacks.task_readiness("active_response", g_captured_callbacks.user_data), 1);

    agt->execdq = 5;
    will_return(__wrap_startup_gate_tasks_ready, true);
    assert_int_equal(g_captured_callbacks.task_readiness("active_response", g_captured_callbacks.user_data), 1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A restart, a reload or another upgrade would interrupt an upgrade: from the
 * WPK hand-off, through the grace period that covers the installer's launcher,
 * until its lock file goes away (none exists here). */
static void test_task_readiness_holds_other_tasks_while_an_upgrade_runs(void **state)
{
    (void)state;
    start_client_successfully();

    g_bridge_upgrades_running = 1;
    will_return(__wrap_startup_gate_tasks_ready, true);
    assert_int_equal(g_captured_callbacks.task_readiness("agent_restart", g_captured_callbacks.user_data), 0);

    g_bridge_upgrades_running = 0;
    g_bridge_upgrade_handed_off_at = 1000;
    will_return(__wrap_startup_gate_tasks_ready, true);
    will_return(__wrap_w_get_monotonic_time, 1029);
    assert_int_equal(g_captured_callbacks.task_readiness("agent_reload", g_captured_callbacks.user_data), 0);

    will_return(__wrap_startup_gate_tasks_ready, true);
    will_return(__wrap_w_get_monotonic_time, 1030);
    assert_int_equal(g_captured_callbacks.task_readiness("remote_upgrade", g_captured_callbacks.user_data), 1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A closed gate means the daemons wait for the very configuration being
 * applied and no task was handed to them yet, so nothing blocks it; an open
 * one reports an upgrade before running task work. */
static void test_config_apply_blocker_reports_upgrade_then_tasks_with_the_gate_open(void **state)
{
    (void)state;
    start_client_successfully();
    g_bridge_upgrades_running = 1;
    g_bridge_control_tasks_running = 1;

    will_return(__wrap_startup_gate_is_ready, false);
    assert_int_equal(g_captured_callbacks.config_apply_blocker(g_captured_callbacks.user_data), HC_CONFIG_APPLY_FREE);

    will_return(__wrap_startup_gate_is_ready, true);
    assert_int_equal(g_captured_callbacks.config_apply_blocker(g_captured_callbacks.user_data),
                     HC_CONFIG_APPLY_BLOCKED_BY_UPGRADE);

    g_bridge_upgrades_running = 0;
    will_return(__wrap_startup_gate_is_ready, true);
    assert_int_equal(g_captured_callbacks.config_apply_blocker(g_captured_callbacks.user_data),
                     HC_CONFIG_APPLY_BLOCKED_BY_TASKS);

    g_bridge_control_tasks_running = 0;
    will_return(__wrap_startup_gate_is_ready, true);
    will_return(__wrap_startup_gate_reload_in_progress, false);
    assert_int_equal(g_captured_callbacks.config_apply_blocker(g_captured_callbacks.user_data), HC_CONFIG_APPLY_FREE);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* The worker of an agent_reload ends as soon as the reload is sent, while the
 * daemons are still restarting: a configuration applied then would start a
 * second reload over the first, and the first one's completion would release
 * the /control tasks while the second is still restarting the daemons. */
static void test_config_apply_blocker_waits_for_a_reload_in_progress(void **state)
{
    (void)state;
    start_client_successfully();

    will_return(__wrap_startup_gate_is_ready, true);
    will_return(__wrap_startup_gate_reload_in_progress, true);
    assert_int_equal(g_captured_callbacks.config_apply_blocker(g_captured_callbacks.user_data),
                     HC_CONFIG_APPLY_BLOCKED_BY_TASKS);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* What the dispatch itself counts: the restart's worker is running work from
 * the moment it is handed over until it ends, and the configuration waits for
 * it all that time. */
static void test_dispatched_restart_counts_as_running_work_until_its_worker_ends(void **state)
{
    (void)state;
    start_client_successfully();
    __wrap_CreateThread_last_function = NULL;
    __wrap_CreateThread_last_data = NULL;

    expect_string(__wrap__mdebug1, formatted_msg, "https_client task received: id=t-restart type=agent_restart");
    g_captured_callbacks.on_task("t-restart", "agent_restart", "{}", g_captured_callbacks.user_data);

    assert_int_equal(g_bridge_control_tasks_running, 1);
    assert_true(__wrap_CreateThread_last_function == bridge_control_task_thread);
    will_return(__wrap_startup_gate_is_ready, true);
    assert_int_equal(g_captured_callbacks.config_apply_blocker(g_captured_callbacks.user_data),
                     HC_CONFIG_APPLY_BLOCKED_BY_TASKS);

    /* The worker the mocked thread creation never started. */
    will_return(__wrap_restartAgent, true);
    expect_string(__wrap__minfo, formatted_msg, "https_client: task t-restart (agent_restart) dispatched.");
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_TASK_DISPATCHED);
    expect_value(__wrap_w_agentd_state_update, data, NULL);
    bridge_control_task_thread(__wrap_CreateThread_last_data);
    assert_int_equal(g_bridge_control_tasks_running, 0);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

static void test_release_gate_for_tasks_forwards_to_the_startup_gate(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap_startup_gate_release_for_tasks, manager_sha256, "abc");
    will_return(__wrap_startup_gate_release_for_tasks, true);
    assert_int_equal(g_captured_callbacks.release_gate_for_tasks("abc", g_captured_callbacks.user_data), 1);

    expect_string(__wrap_startup_gate_release_for_tasks, manager_sha256, "abc");
    will_return(__wrap_startup_gate_release_for_tasks, false);
    assert_int_equal(g_captured_callbacks.release_gate_for_tasks("abc", g_captured_callbacks.user_data), 0);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* The installer's lock file, in a scratch working directory laid out like the
 * agent's (the bridge reads it by its relative path). */
static char g_lock_dir[] = "/tmp/wz-bridge-lock-XXXXXX";
static char g_lock_saved_cwd[PATH_MAX];

static time_t write_upgrade_lock(long pid)
{
    struct stat lock_stat;

    assert_non_null(mkdtemp(g_lock_dir));
    assert_non_null(getcwd(g_lock_saved_cwd, sizeof(g_lock_saved_cwd)));
    assert_int_equal(chdir(g_lock_dir), 0);
    assert_int_equal(mkdir("var", 0700), 0);
    assert_int_equal(mkdir("var/upgrade", 0700), 0);

    FILE *lock = fopen("var/upgrade/upgrade_in_progress_pid", "w");
    assert_non_null(lock);

    if (pid > 0) {
        char line[32];
        snprintf(line, sizeof(line), "%ld\n", pid);
        assert_true(fputs(line, lock) >= 0);
    }

    fclose(lock);
    assert_int_equal(stat("var/upgrade/upgrade_in_progress_pid", &lock_stat), 0);
    return lock_stat.st_mtime;
}

static void remove_upgrade_lock(void)
{
    remove("var/upgrade/upgrade_in_progress_pid");
    remove("var/upgrade");
    remove("var");
    assert_int_equal(chdir(g_lock_saved_cwd), 0);
    remove(g_lock_dir);
    strcpy(g_lock_dir, "/tmp/wz-bridge-lock-XXXXXX");
}

/* An installer that is still alive holds every task but an active response.
 * PID 1 always exists; the installer runs as root, so EPERM counts as alive. */
static void test_upgrade_lock_file_of_a_live_installer_holds_tasks(void **state)
{
    (void)state;
    start_client_successfully();
    const time_t written_at = write_upgrade_lock(1);

    will_return(__wrap_startup_gate_tasks_ready, true);
    will_return(__wrap_time, written_at + 10);
    const int ready = g_captured_callbacks.task_readiness("agent_restart", g_captured_callbacks.user_data);

    remove_upgrade_lock();
    assert_int_equal(ready, 0);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* A lock file whose installer is gone, or one older than an upgrade can take,
 * is left behind by an installer that died: it holds nothing. */
static void test_upgrade_lock_file_left_behind_holds_nothing(void **state)
{
    (void)state;
    start_client_successfully();

    pid_t child = fork();
    assert_true(child >= 0);

    if (child == 0) {
        _exit(0);
    }

    assert_int_equal(waitpid(child, NULL, 0), child);

    time_t written_at = write_upgrade_lock(child);
    will_return(__wrap_startup_gate_tasks_ready, true);
    will_return(__wrap_time, written_at + 10);
    const int dead_installer = g_captured_callbacks.task_readiness("agent_restart", g_captured_callbacks.user_data);
    remove_upgrade_lock();

    written_at = write_upgrade_lock(1);
    will_return(__wrap_startup_gate_tasks_ready, true);
    will_return(__wrap_time, written_at + 3600);
    const int stale_lock = g_captured_callbacks.task_readiness("agent_restart", g_captured_callbacks.user_data);
    remove_upgrade_lock();

    written_at = write_upgrade_lock(0);
    will_return(__wrap_startup_gate_tasks_ready, true);
    will_return(__wrap_time, written_at + 10);
    const int no_pid = g_captured_callbacks.task_readiness("agent_restart", g_captured_callbacks.user_data);
    remove_upgrade_lock();

    assert_int_equal(dead_installer, 1);
    assert_int_equal(stale_lock, 1);
    assert_int_equal(no_pid, 1);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* bridge_on_buffer_level: the same wazuh-agent.buffer event the leaky bucket
 * emitted, now through the accumulator. */
static void test_buffer_level_full_emits_the_state_event(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mwarn, formatted_msg, FULL_BUFFER);
    expect_value(__wrap_hc_submit_event, handle, FAKE_HANDLE);
    expect_string(__wrap_hc_submit_event, frame,
                  "1:wazuh-agent:{\"event.module\":\"wazuh-agent\",\"event.category\":\"change\","
                  "\"event.dataset\":\"wazuh-agent.buffer\",\"event.severity\":2,"
                  "\"event.action\":\"full\"}");
    expect_any(__wrap_hc_submit_event, length);
    will_return(__wrap_hc_submit_event, true);

    g_captured_callbacks.on_buffer_level(HC_BUFFER_FULL, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

/* An unknown level is traced, not reported. */
static void test_buffer_level_unknown_is_traced_only(void **state)
{
    (void)state;
    start_client_successfully();

    expect_string(__wrap__mdebug2, formatted_msg, "https_client: unknown buffer level 42.");
    /* No hc_submit_event expectation: nothing may be emitted. */

    g_captured_callbacks.on_buffer_level(42, g_captured_callbacks.user_data);

    expect_value(__wrap_hc_destroy, handle, FAKE_HANDLE);
    w_https_client_stop();
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_full_verify_mode_and_ca_reach_the_module, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_module_fatal_is_exited_on_from_the_bridge_thread, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_stateless_host_metadata_drops_ill_formed_utf8_bytes, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_module_threads_start_with_stop_signals_blocked, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_certificate_verify_mode_maps_to_hc_verify_cert, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_none_verify_mode_maps_to_hc_verify_none, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_system_verify_mode_maps_to_hc_verify_system, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_compression_defaults_to_enabled, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_bridge_does_not_resolve_the_enrollment_retry_ramp, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_bridge_passes_the_config_defer_max_option, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_client_cert_key_and_ciphers_are_copied, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_configured_endpoint_reaches_the_module, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_absent_endpoint_leaves_the_field_empty, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_reuses_transport_config_not_identity, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_reuses_the_configured_endpoint, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_reads_its_own_timeout_option, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_timeout_getter_honours_an_override, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_timeout_below_the_manager_wait_warns_once, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_passes_body_and_password_through, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_passes_the_keyed_credential_through, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_enroll_ignores_a_half_keyed_credential, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_checksum_is_sha256_of_local_merged_file, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_checksum_is_empty_when_local_file_unreadable, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_missing_key_refuses_to_start, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_no_keystore_defers_at_debug, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_wrong_length_key_refuses_to_start, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_non_hex_key_refuses_to_start, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_48_char_key_is_refused, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_uppercase_hex_key_is_refused, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_valid_64_char_key_is_accepted, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_hc_create_failure_is_logged, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_hc_start_failure_destroys_and_logs, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_callback_disabled_enrollment_logs_error_only, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_callback_enabled_enrollment_only_warns, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_thread_succeeds_on_first_attempt, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_thread_reloads_a_copied_identity, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_thread_stops_on_a_fatal_rejection, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_thread_retries_with_backoff_then_succeeds, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_thread_backoff_follows_the_resolved_ramp, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_thread_aborts_when_stopping_flag_already_set, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reenroll_thread_logs_error_when_new_key_fails_validation, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_registered_state_maps_to_active, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_registered_state_twice_clears_wait_file_each_time, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_sync_response_is_framed_for_the_module, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_sync_response_too_large_to_frame_is_relayed_as_no_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_sync_response_just_under_the_frame_limit_is_relayed_whole, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_with_a_reason_names_the_cause, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_without_a_reason_logs_the_bare_message, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_for_a_rejected_credential_does_not_say_unreachable, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_for_a_rejected_version_does_not_say_unreachable, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_for_a_forbidden_connection_names_the_refusal, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_release_clears_the_lock_and_reports_connected, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_release_after_an_answered_refusal_says_accepted, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_release_after_a_cause_change_follows_the_last_cause, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_producer_pause_alternating_causes_warn_once_an_hour_each, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_starting_state_maps_to_pending, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_stopped_state_maps_to_nactive, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_rejected_state_maps_to_nactive, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_auth_error_state_maps_to_nactive, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_submit_event_forwards_the_frame_to_the_module, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_buffer_level_full_emits_the_state_event, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_buffer_level_unknown_is_traced_only, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_submit_event_reports_a_dropped_frame, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_submit_event_rejects_an_empty_frame, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_submit_event_is_a_noop_before_start, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_submit_event_is_a_noop_once_stopping, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_happy_path_reload_dispatched_defers_gate_to_sigusr1, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_releases_gate_when_reload_chain_unreachable, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_auto_restart_disabled_stages_without_reloading, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_blocked_gate_reloads_despite_auto_restart_disabled, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_invalid_config_rolls_back_without_marking, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_invalid_config_on_fresh_agent_empties_shared_dir, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_rollback_failure_discards_merged_file, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_rejected_config_warning_repeats_after_interval, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_rejected_twice_after_a_failed_rollback_warns_once, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_while_stopping_does_not_reload, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_that_cannot_be_written_warns_with_the_reason, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_oversized_config_warning_repeats_until_applied, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_oversized_config_warning_is_not_restarted_by_another_hash, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_timed_out_config_warning_repeats_only_with_a_new_failure, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_remote_conf_disabled_applies_without_validating, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_copy_failure_clears_mark_and_rolls_back, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_rename_failure_clears_mark_and_rolls_back, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_unmerge_failure_rolls_back_without_marking, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_sweep_failure_rolls_back, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_marker_failure_does_not_touch_shared_dir, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reconcile_consistent_valid_config_is_kept, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reconcile_without_merged_file_does_not_validate, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reconcile_interrupted_apply_discards_shared_dir, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reconcile_invalid_config_on_disk_discards_shared_dir, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reconcile_cleanup_failure_keeps_marker, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_reconcile_remote_conf_disabled_skips_validation, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_downloaded_null_file_path_is_a_noop, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_startup_result_rejected_does_not_touch_globals, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_startup_result_invalid_json_logs_and_returns, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_startup_result_first_time_applies_without_reload, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_startup_result_limits_changed_reloads_under_auto_restart, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_startup_result_limits_changed_no_reload_without_auto_restart, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_startup_result_limits_unchanged_no_reload, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_startup_result_missing_limits_object_leaves_limits_unchanged, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_startup_result_cluster_and_groups_cleared_when_absent, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_agent_groups_notify_updates_on_change, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_agent_groups_notify_no_op_when_unchanged, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_agent_groups_notify_preserves_empty, setup_test, teardown_test),
        // Durable check-and-record callback
        cmocka_unit_test_setup_teardown(test_check_and_record_task_new_returns_one, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_check_and_record_task_duplicate_returns_zero_and_counts_it, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_check_and_record_task_error_returns_minus_one_and_counts_nothing, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_check_and_record_task_null_id_returns_minus_one, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_control_task_thread_notes_the_reload_and_ends_its_work, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_control_task_thread_withdraws_a_restart_that_was_not_dispatched, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_task_readiness_waits_for_the_startup_gate, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_task_readiness_active_response_needs_the_execd_queue_only, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_task_readiness_holds_other_tasks_while_an_upgrade_runs, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_apply_blocker_reports_upgrade_then_tasks_with_the_gate_open, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_config_apply_blocker_waits_for_a_reload_in_progress, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_dispatched_restart_counts_as_running_work_until_its_worker_ends, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_release_gate_for_tasks_forwards_to_the_startup_gate, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_upgrade_lock_file_of_a_live_installer_holds_tasks, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_upgrade_lock_file_left_behind_holds_nothing, setup_test, teardown_test),

        cmocka_unit_test_setup_teardown(test_vd_offset_observe_forwards_changed_pending_and_offset, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_vd_offset_observe_reports_no_change_when_not_newer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_vd_offset_observe_tolerates_null_out_params, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_vd_offset_clear_pending_forwards_true, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_vd_offset_clear_pending_forwards_false, setup_test, teardown_test),

        // on_task routing
        cmocka_unit_test_setup_teardown(test_on_task_active_response_missing_wazuh_key_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_active_response_already_wrapped_payload_forwards_as_is, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_active_response_full_confirmed_contract_forwards_unchanged, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_active_response_malformed_payload_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_active_response_execd_send_failure_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_active_response_at_execq_limit_forwards, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_active_response_over_execq_limit_dropped, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_no_execd_queue_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_execd_queue_never_connected_is_not_written_to, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_unknown_type_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_task_missing_id_or_type_counts_failed, setup_test, teardown_test),

        // agent_restart/agent_reload worker thread body
        cmocka_unit_test(test_control_task_thread_restart_success_counts_dispatched),
        cmocka_unit_test(test_control_task_thread_reload_failure_counts_failed),

        // remote_upgrade
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_missing_fields_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_unsafe_wpk_file_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_subdirectory_wpk_file_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_unlink_stale_wpk_failure_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_stage_source_open_failure_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_stage_dest_open_failure_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_stage_symlink_rejected_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_stage_write_failure_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_stage_close_failure_counts_failed, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_on_remote_upgrade_ready_staged_counts_an_upgrade_in_progress, setup_test, teardown_test),
        cmocka_unit_test(test_upgrade_thread_socket_unreachable_counts_failed),
        cmocka_unit_test(test_upgrade_thread_module_accepts_counts_dispatched),
        cmocka_unit_test(test_upgrade_thread_lock_restart_connect_failure_still_dispatches),
        cmocka_unit_test(test_upgrade_thread_lock_restart_send_failure_still_dispatches),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
