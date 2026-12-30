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
#include "agentd.h"
#include <string.h>
#include "../wrappers/externals/cJSON/cJSON_wrappers.h"
#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "startup_gate_op.h"
#include "os_win.h"
#include "../wrappers/windows/handleapi_wrappers.h"

#ifdef TEST_WINAGENT

static agent global_config = { 0 };

/* Every frame goes to the HTTPS module: the legacy egress is gone (#38030). */
int __wrap_w_https_client_submit_event(const char *frame, size_t length) {
    check_expected(frame);
    check_expected(length);
    return mock();
}

/* Defined in win_utils.c; in the real agent it's called from
 * OssecServiceStart() before the SCM can invoke stop_wmodules(). The tests
 * below call stop_wmodules()/wm_start_modules_unless_shutting_down()
 * directly, so wm_lifecycle_lock must be initialized here first -- entering
 * an uninitialized CRITICAL_SECTION is undefined behavior (issue 38428). */
extern void wm_lifecycle_lock_init(void);

static int setup_group(void **state) {
    agt = &global_config;
    wm_lifecycle_lock_init();

    return 0;
}

static void test_SendMSGAction_mutex_abandoned(void **state) {

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_ABANDONED);

    expect_string(__wrap__merror, formatted_msg, "Error waiting mutex (abandoned).");

    int ret = SendMSG(0, "message", "locmsg", LOCALFILE_MQ);

    assert_int_equal(ret, -1);
}

static void test_SendMSGAction_mutex_error(void **state) {

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, -8);

    expect_string(__wrap__merror, formatted_msg, "Error waiting mutex.");

    int ret = SendMSG(0, "message", "locmsg", LOCALFILE_MQ);

    assert_int_equal(ret, -1);
}

static void test_SendMSGAction_non_escape(void **state) {


    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    expect_string(__wrap_w_https_client_submit_event, frame, "1:locmsg:message");
    expect_value(__wrap_w_https_client_submit_event, length, strlen("1:locmsg:message"));
    will_return(__wrap_w_https_client_submit_event, 0);

    expect_any_always(wrap_ReleaseMutex, hMutex);
    will_return(wrap_ReleaseMutex, 1);

    int ret = SendMSG(0, "message", "locmsg", LOCALFILE_MQ);

    assert_int_equal(ret, 0);
}

static void test_SendMSGAction_escape(void **state) {


    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    expect_string(__wrap_w_https_client_submit_event, frame, "1:loc||msg|:test:message");
    expect_value(__wrap_w_https_client_submit_event, length, strlen("1:loc||msg|:test:message"));
    will_return(__wrap_w_https_client_submit_event, 0);

    expect_any_always(wrap_ReleaseMutex, hMutex);
    will_return(wrap_ReleaseMutex, 0);
    expect_string(__wrap__merror, formatted_msg, "Error releasing mutex.");

    int ret = SendMSG(0, "message", "loc|msg:test", LOCALFILE_MQ);

    assert_int_equal(ret, 0);
}

static void test_SendMSGAction_multi_escape(void **state) {


    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    expect_string(__wrap_w_https_client_submit_event, frame, "1:a||||a|:|:|:|:|:|:|:|:|:|:|:|:|:|:|:|:a||||a:message");
    expect_value(__wrap_w_https_client_submit_event, length, strlen("1:a||||a|:|:|:|:|:|:|:|:|:|:|:|:|:|:|:|:a||||a:message"));
    will_return(__wrap_w_https_client_submit_event, 0);

    expect_any_always(wrap_ReleaseMutex, hMutex);
    will_return(wrap_ReleaseMutex, 1);

    int ret = SendMSG(0, "message", "a||a::::::::::::::::a||a", LOCALFILE_MQ);

    assert_int_equal(ret, 0);
}

static void test_SendMSGAction_rejects_a_null_message(void **state) {
    (void) state;

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    expect_string(__wrap__merror, formatted_msg, "(1106): String not correctly formatted.");

    expect_any(wrap_ReleaseMutex, hMutex);
    will_return(wrap_ReleaseMutex, 1);

    int ret = SendMSG(0, NULL, "locmsg", LOCALFILE_MQ);

    assert_int_equal(ret, -1);
}

/* utf8_reported in SendMSGAction() is process-global and cmocka runs every test in one
 * process, so this must stay the first registered test that sends invalid UTF-8. A later
 * one reaches the mdebug2 arm instead and this mwarn expectation fails. */
static void test_SendMSGAction_replaces_an_invalid_utf8_byte_in_the_message(void **state) {
    (void) state;

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    expect_string(__wrap__mwarn, formatted_msg,
                  "Invalid UTF-8 byte in a message from 'test.log'. Replacing it with U+FFFD.");

    expect_string(__wrap_w_https_client_submit_event, frame, "1:test.log:caf\xEF\xBF\xBD");
    expect_value(__wrap_w_https_client_submit_event, length, strlen("1:test.log:caf\xEF\xBF\xBD"));
    will_return(__wrap_w_https_client_submit_event, 0);

    expect_any(wrap_ReleaseMutex, hMutex);
    will_return(wrap_ReleaseMutex, 1);

    int ret = SendMSG(0, "caf\xE9", "test.log", LOCALFILE_MQ);

    assert_int_equal(ret, 0);
}

static void test_SendMSGAction_cuts_an_oversize_message_on_a_character_boundary(void **state) {
    (void) state;
    static char location[300];
    static char message[OS_MAXSTR];
    static char expected[OS_MAXSTR];
    char expected_debug[512];

    memset(location, 'a', sizeof(location) - 1);
    location[sizeof(location) - 1] = '\0';

    size_t budget = OS_MAXSTR - 1 - (strlen(location) + 3);

    memset(message, 'b', budget - 1);
    memcpy(message + budget - 1, "\xE2\x82\xAC", 3);
    message[budget + 2] = '\0';

    int header = snprintf(expected, sizeof(expected), "1:%s:", location);
    memset(expected + header, 'b', budget - 1);
    expected[header + budget - 1] = '\0';

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    snprintf(expected_debug, sizeof(expected_debug),
             "Message from '%s' cut to %zu bytes to fit the queue.", location, budget - 1);
    expect_string(__wrap__mdebug2, formatted_msg, expected_debug);

    expect_string(__wrap_w_https_client_submit_event, frame, expected);
    expect_value(__wrap_w_https_client_submit_event, length, strlen(expected));
    will_return(__wrap_w_https_client_submit_event, 0);

    expect_any(wrap_ReleaseMutex, hMutex);
    will_return(wrap_ReleaseMutex, 1);

    int ret = SendMSG(0, message, location, LOCALFILE_MQ);

    assert_int_equal(ret, 0);

    /* Independent of the header formula above: OS_MAXSTR - 1 is what snprintf
     * can write, the header takes 302 bytes of it, and the trailing three-byte
     * character does not fit in the remainder, so the line stops one byte short
     * of a full buffer. A header off by any amount moves this. */
    assert_int_equal(strlen(expected), 65534);
}

static void test_SendBinaryMSGAction_mutex_abandoned(void **state) {
    (void) state;

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_ABANDONED);

    expect_string(__wrap__merror, formatted_msg, "Error waiting mutex (abandoned).");

    int ret = SendBinaryMSG(0, "data", 4, "locmsg", 's');
    assert_int_equal(ret, -1);
}

static void test_SendBinaryMSGAction_message_too_large(void **state) {
    (void) state;

    size_t payload_len = OS_MAXSTR;
    char payload[payload_len];
    memset(payload, 'A', payload_len);

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    expect_string(__wrap__mwarn, formatted_msg, "Binary message is too large to be sent (65542 bytes required, 65536 max). Payload of 65536 bytes for module 'FIM' was dropped.");

    expect_any(wrap_ReleaseMutex, hMutex);
    will_return(wrap_ReleaseMutex, 1);

    int ret = SendBinaryMSG(0, payload, payload_len, "FIM", 's');
    assert_int_equal(ret, -1);
}

static void test_SendBinaryMSGAction_submits_the_binary_frame(void **state) {
    (void) state;


    const char payload[] = {'d', 'a', 't', 'a', '\0', 'm', 'o', 'r', 'e'};
    size_t payload_len = sizeof(payload);
    const char *locmsg = "FIM";
    char loc = 's';

    char expected_msg[100];
    char *p = expected_msg;
    strcpy(p, "s:FIM:");
    p += strlen("s:FIM:");
    memcpy(p, payload, payload_len);
    size_t total_len = strlen("s:FIM:") + payload_len;

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_value(wrap_WaitForSingleObject, value, 1000000L);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    /* Binary payloads carry embedded NULs: the length must be the real one. */
    expect_memory(__wrap_w_https_client_submit_event, frame, expected_msg, total_len);
    expect_value(__wrap_w_https_client_submit_event, length, total_len);
    will_return(__wrap_w_https_client_submit_event, 0);

    expect_any(wrap_ReleaseMutex, hMutex);
    will_return(wrap_ReleaseMutex, 1);

    int ret = SendBinaryMSG(0, payload, payload_len, locmsg, loc);
    assert_int_equal(ret, 0);
}

/* --- issue 38428: startup vs. shutdown mutual exclusion ------------------ */

extern volatile sig_atomic_t wm_shutdown_requested;
extern wmodule *wmodules;
extern void wm_start_modules_unless_shutting_down(void);
extern void stop_wmodules(void);

startup_gate_wait_result_t __wrap_startup_gate_wait_for_ready(const char *module_name) {
    check_expected(module_name);
    return mock_type(startup_gate_wait_result_t);
}

int __wrap_wm_config(void) {
    return mock_type(int);
}

int __wrap_wm_check(void) {
    return mock_type(int);
}

static int teardown_wm_lifecycle(void **state) {
    (void)state;
    wm_shutdown_requested = 0;
    wmodules = NULL;
    return 0;
}

/* --- skthread(): must not start syscheck once a shutdown is in flight --- */

static void test_skthread_skips_start_on_shutdown_requested(void **state) {
    (void)state;
    expect_string(__wrap_startup_gate_wait_for_ready, module_name, "wazuh-syscheckd");
    will_return(__wrap_startup_gate_wait_for_ready, STARTUP_GATE_SHUTDOWN_REQUESTED);

    /* No expect_function_call(__wrap_Start_win32_Syscheck) queued: cmocka
     * fails this test if skthread() calls it anyway. */
    skthread(NULL);
}

static void test_skthread_starts_syscheck_when_gate_ready(void **state) {
    (void)state;
    expect_string(__wrap_startup_gate_wait_for_ready, module_name, "wazuh-syscheckd");
    will_return(__wrap_startup_gate_wait_for_ready, STARTUP_GATE_READY);

    expect_function_call(__wrap_Start_win32_Syscheck);
    will_return(__wrap_Start_win32_Syscheck, 0);

    skthread(NULL);
}

/* --- win_module_thread(): must not run a module's start routine once a
 * shutdown is in flight -- this is the exact mechanism behind issue 38428's
 * SCA scan_on_start being silently dropped: the thread had already been
 * spawned before the shutdown was requested, so closing the race requires
 * this check to happen here, not just at spawn time. */

static int test_routine_call_count = 0;

DWORD WINAPI test_module_routine(__attribute__((unused)) void *data) {
    test_routine_call_count++;
    return 0;
}

static int setup_module_routine_counter(void **state) {
    (void)state;
    test_routine_call_count = 0;
    return 0;
}

static void test_win_module_thread_skips_routine_on_shutdown_requested(void **state) {
    (void)state;
    win_module_start_ctx_t *ctx = NULL;
    os_calloc(1, sizeof(win_module_start_ctx_t), ctx);
    ctx->routine = test_module_routine;
    ctx->data = NULL;
    snprintf(ctx->name, sizeof(ctx->name), "wazuh-modulesd/test");

    expect_string(__wrap_startup_gate_wait_for_ready, module_name, "wazuh-modulesd/test");
    will_return(__wrap_startup_gate_wait_for_ready, STARTUP_GATE_SHUTDOWN_REQUESTED);

    win_module_thread(ctx);

    assert_int_equal(test_routine_call_count, 0);
}

static void test_win_module_thread_runs_routine_when_gate_ready(void **state) {
    (void)state;
    win_module_start_ctx_t *ctx = NULL;
    os_calloc(1, sizeof(win_module_start_ctx_t), ctx);
    ctx->routine = test_module_routine;
    ctx->data = NULL;
    snprintf(ctx->name, sizeof(ctx->name), "wazuh-modulesd/test");

    expect_string(__wrap_startup_gate_wait_for_ready, module_name, "wazuh-modulesd/test");
    will_return(__wrap_startup_gate_wait_for_ready, STARTUP_GATE_READY);

    win_module_thread(ctx);

    assert_int_equal(test_routine_call_count, 1);
}

/* --- wm_start_modules_unless_shutting_down(): the lock-guarded region that
 * replaces local_start()'s old unconditional wm_config()+spawn-loop. */

static void test_wm_start_modules_skips_everything_when_shutdown_already_requested(void **state) {
    (void)state;
    wm_shutdown_requested = 1;

    expect_string(__wrap__mdebug1, formatted_msg, "Shutdown already in progress; skipping wodle startup.");

    /* No will_return(__wrap_wm_config, ...) queued: cmocka fails this test
     * if wm_config() is called despite the shutdown flag already being set. */
    wm_start_modules_unless_shutting_down();

    assert_null(wmodules);
}

static void test_wm_start_modules_spawns_a_thread_per_module_when_not_shutting_down(void **state) {
    (void)state;
    wm_context ctx = {
        .name = "test-module",
        .start = test_module_routine,
    };
    wmodule mod = { .context = &ctx, .data = NULL, .next = NULL };
    wmodules = &mod;

    will_return(__wrap_wm_config, 0);
    will_return(__wrap_wm_check, 0);
    will_return(wrap_CreateThread, (HANDLE)0x1234);

    wm_start_modules_unless_shutting_down();

    assert_ptr_equal(mod.win_thread, (HANDLE)0x1234);
}

/* --- stop_wmodules(): sets the shutdown flag and joins every spawned module,
 * even when it never got a real thread (mid-startup race, issue 38428 §2). */

static void test_stop_wmodules_sets_shutdown_flag_and_skips_join_without_a_thread(void **state) {
    (void)state;
    wm_context ctx = { .name = "test-module" };
    wmodule mod = { .context = &ctx, .data = NULL, .win_thread = NULL, .next = NULL };
    wmodules = &mod;
    wm_shutdown_requested = 0;

    stop_wmodules();

    assert_int_equal(wm_shutdown_requested, 1);
}

static void test_stop_wmodules_joins_a_spawned_thread(void **state) {
    (void)state;
    wm_context ctx = { .name = "test-module" };
    wmodule mod = { .context = &ctx, .data = NULL, .win_thread = (HANDLE)0x5678, .next = NULL };
    wmodules = &mod;
    wm_shutdown_requested = 0;

    expect_any(wrap_WaitForSingleObject, hMutex);
    expect_any(wrap_WaitForSingleObject, value);
    will_return(wrap_WaitForSingleObject, WAIT_OBJECT_0);

    expect_CloseHandle_call((HANDLE)0x5678, 1);

    stop_wmodules();

    assert_int_equal(wm_shutdown_requested, 1);
    assert_null(mod.win_thread);
}

/* --- config_readers_accept(): the configuration test before a service restart (issue 41420) --- */

extern bool config_readers_accept(const char *cfg);
extern bool config_file_parses(const char *cfg);

time_t __wrap_File_DateofChange(const char *file) {
    check_expected(file);
    return mock_type(time_t);
}

int __wrap_ClientConf(const char *cfgfile) {
    check_expected(cfgfile);
    return mock_type(int);
}

bool __wrap_w_agent_validate_manager_address(__attribute__((unused)) const agent *cfg,
                                             __attribute__((unused)) const char *home_path) {
    return mock_type(bool);
}

bool __wrap_Validate_IPv6_Link_Local_Interface(__attribute__((unused)) agent_server *servers) {
    return mock_type(bool);
}

bool __wrap_w_agent_validate_ssl_ca(__attribute__((unused)) const agent *cfg) {
    return mock_type(bool);
}

bool __wrap_w_agent_validate_ssl_client_pair(__attribute__((unused)) const agent *cfg) {
    return mock_type(bool);
}

int __wrap_ExecdConfig(const char *cfgfile) {
    check_expected(cfgfile);
    return mock_type(int);
}

void __wrap_w_msg_hash_queues_init(void) {
    function_called();
}

int __wrap_LogCollectorConfig(const char *cfgfile) {
    check_expected(cfgfile);
    return mock_type(int);
}

/* The steps in the order config_readers_accept() runs them; each one passes until `failing`. */
enum reader_step { FILE_PRESENT, CLIENT_CONF, MANAGER_ADDRESS, IPV6_LINK_LOCAL, SSL_CA, SSL_CLIENT_PAIR, EXECD_CONF, LOGCOLLECTOR_CONF, WM_CONF, NO_FAILURE };

static void expect_readers(enum reader_step failing) {
    expect_string(__wrap_File_DateofChange, file, "ossec.conf");
    will_return(__wrap_File_DateofChange, failing == FILE_PRESENT ? (time_t)-1 : (time_t)1);
    if (failing == FILE_PRESENT) {
        expect_string(__wrap__merror, formatted_msg, "Configuration file 'ossec.conf' not found");
        return;
    }

    expect_string(__wrap_ClientConf, cfgfile, "ossec.conf");
    will_return(__wrap_ClientConf, failing == CLIENT_CONF ? -1 : 0);
    if (failing > CLIENT_CONF) {
        will_return(__wrap_w_agent_validate_manager_address, failing != MANAGER_ADDRESS);
    }
    if (failing > MANAGER_ADDRESS) {
        will_return(__wrap_Validate_IPv6_Link_Local_Interface, failing != IPV6_LINK_LOCAL);
    }
    if (failing > IPV6_LINK_LOCAL) {
        will_return(__wrap_w_agent_validate_ssl_ca, failing != SSL_CA);
    }
    if (failing > SSL_CA) {
        will_return(__wrap_w_agent_validate_ssl_client_pair, failing != SSL_CLIENT_PAIR);
    }
    if (failing > SSL_CLIENT_PAIR) {
        expect_string(__wrap_ExecdConfig, cfgfile, "ossec.conf");
        will_return(__wrap_ExecdConfig, failing == EXECD_CONF ? -1 : 0);
    }
    if (failing > EXECD_CONF) {
        expect_function_call(__wrap_w_msg_hash_queues_init);
        expect_string(__wrap_LogCollectorConfig, cfgfile, "ossec.conf");
        will_return(__wrap_LogCollectorConfig, failing == LOGCOLLECTOR_CONF ? -1 : 0);
    }
    if (failing > LOGCOLLECTOR_CONF) {
        will_return(__wrap_wm_config, failing == WM_CONF ? -1 : 0);
    }
    if (failing == IPV6_LINK_LOCAL) {
        expect_string(__wrap__merror, formatted_msg, AG_INV_INT);
    }
    if (failing != NO_FAILURE) {
        expect_string(__wrap__merror, formatted_msg, "(1202): Configuration error at 'ossec.conf'.");
    }
}

static void test_config_readers_accept_a_configuration_every_reader_accepts(void **state) {
    (void)state;
    expect_readers(NO_FAILURE);
    assert_true(config_readers_accept("ossec.conf"));
}

static void test_config_readers_reject_a_missing_file(void **state) {
    (void)state;
    expect_readers(FILE_PRESENT);
    assert_false(config_readers_accept("ossec.conf"));
}

static void test_config_readers_reject_a_failing_reader(void **state) {
    (void)state;
    // Each case stops at the failing step: a later reader called anyway would have no mock value queued.
    for (enum reader_step step = CLIENT_CONF; step < NO_FAILURE; step++) {
        expect_readers(step);
        assert_false(config_readers_accept("ossec.conf"));
    }
}

void __wrap__plain_merror(__attribute__((unused)) const char *file, __attribute__((unused)) int line,
                          __attribute__((unused)) const char *func, const char *msg, ...) {
    char formatted_msg[OS_MAXSTR];
    va_list args;

    va_start(args, msg);
    vsnprintf(formatted_msg, OS_MAXSTR, msg, args);
    va_end(args);

    check_expected(formatted_msg);
}

static void test_config_file_parses_valid_xml(void **state) {
    (void)state;
    will_return(__wrap_OS_ReadXML, 0);
    assert_true(config_file_parses("ossec.conf"));
}

static void test_config_file_parses_rejects_invalid_xml(void **state) {
    (void)state;
    will_return(__wrap_OS_ReadXML, -1);
    will_return(__wrap_OS_ReadXML, "XMLERR: End of file and some elements were not closed.");
    will_return(__wrap_OS_ReadXML, 3);
    expect_string(__wrap__plain_merror, formatted_msg, "(1226): Error reading XML file 'ossec.conf': "
                  "XMLERR: End of file and some elements were not closed. (line 3).");
    assert_false(config_file_parses("ossec.conf"));
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_SendMSGAction_mutex_abandoned), cmocka_unit_test(test_SendMSGAction_mutex_error),
        cmocka_unit_test(test_SendMSGAction_non_escape), cmocka_unit_test(test_SendMSGAction_escape),
        cmocka_unit_test(test_SendMSGAction_multi_escape),
        cmocka_unit_test(test_SendMSGAction_rejects_a_null_message),
        cmocka_unit_test(test_SendMSGAction_replaces_an_invalid_utf8_byte_in_the_message),
        cmocka_unit_test(test_SendMSGAction_cuts_an_oversize_message_on_a_character_boundary),
        cmocka_unit_test(test_SendBinaryMSGAction_mutex_abandoned),
        cmocka_unit_test(test_SendBinaryMSGAction_message_too_large),
        cmocka_unit_test(test_SendBinaryMSGAction_submits_the_binary_frame),
        cmocka_unit_test(test_skthread_skips_start_on_shutdown_requested),
        cmocka_unit_test(test_skthread_starts_syscheck_when_gate_ready),
        cmocka_unit_test_setup(test_win_module_thread_skips_routine_on_shutdown_requested, setup_module_routine_counter),
        cmocka_unit_test_setup(test_win_module_thread_runs_routine_when_gate_ready, setup_module_routine_counter),
        cmocka_unit_test_teardown(test_wm_start_modules_skips_everything_when_shutdown_already_requested, teardown_wm_lifecycle),
        cmocka_unit_test_teardown(test_wm_start_modules_spawns_a_thread_per_module_when_not_shutting_down, teardown_wm_lifecycle),
        cmocka_unit_test_teardown(test_stop_wmodules_sets_shutdown_flag_and_skips_join_without_a_thread, teardown_wm_lifecycle),
        cmocka_unit_test_teardown(test_stop_wmodules_joins_a_spawned_thread, teardown_wm_lifecycle),
        cmocka_unit_test(test_config_readers_accept_a_configuration_every_reader_accepts),
        cmocka_unit_test(test_config_readers_reject_a_missing_file),
        cmocka_unit_test(test_config_readers_reject_a_failing_reader),
        cmocka_unit_test(test_config_file_parses_valid_xml),
        cmocka_unit_test(test_config_file_parses_rejects_invalid_xml),
    };

    return cmocka_run_group_tests(tests, setup_group, NULL);
}

#endif
