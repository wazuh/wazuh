/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Test corresponding to the scheduling capacities
 * for command Module
 * */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <time.h>
#include <string.h>

#include "shared.h"
#include "wmodules.h"
#include "wm_command.h"
#include "cJSON.h"

#include "../scheduling/wmodules_scheduling_helpers.h"
#include "../../wrappers/common.h"
#include "../../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../../wrappers/wazuh/shared/binaries_op_wrappers.h"
#include "../../wrappers/wazuh/wazuh_modules/wm_exec_wrappers.h"
#include "../../wrappers/wazuh/shared/mq_op_wrappers.h"
#include "../../wrappers/wazuh/wazuh_modules/wmodules_wrappers.h"
#include "../../wrappers/wazuh/shared/validate_op_wrappers.h"

#define TEST_MAX_DATES 5

#define WM_COMMAND_TEST_LOGTAG "wazuh-modulesd:command"

static wmodule *command_module;
static OS_XML *lxml;
extern int test_mode;

typedef enum wm_command_payload_case {
    WM_PAYLOAD_CASE_NORMAL = 0,
    WM_PAYLOAD_CASE_EMPTY,
    WM_PAYLOAD_CASE_SPLIT,
    WM_PAYLOAD_CASE_METADATA_ONLY,
} wm_command_payload_case;

typedef struct wm_command_payload_expectation {
    wm_command_payload_case payload_case;
    const char *command_line;
    const char *tag;
    int exit_code;
    const char *raw_output;
    const char *expected_output;   // For NORMAL/EMPTY expects exact.
} wm_command_payload_expectation;

static wm_command_payload_expectation g_payload_expectation;

// Parts received in a SPLIT run.
static struct {
    char trace_id[33];
    size_t events;
    size_t skipped;
    size_t captured;
    char *text;
    size_t text_len;
    size_t stop_after; // Request a shutdown once this part is sent.
} g_parts;

static size_t wm_command_max_json_payload_len(void) {
    const char *extag = WM_COMMAND_CONTEXT.name;
    const size_t header_len = 3 + strlen(extag); // "1:" + extag + ":"
    return header_len < OS_MAXSTR ? (OS_MAXSTR - header_len - 1) : 0;
}

static const char *wm_command_json_get_string(const cJSON *obj, const char *key) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive((cJSON *)obj, key);
    if (!cJSON_IsString(item) || !item->valuestring) {
        return NULL;
    }
    return item->valuestring;
}

static const cJSON *wm_command_json_get_object(const cJSON *obj, const char *key) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive((cJSON *)obj, key);
    return cJSON_IsObject(item) ? item : NULL;
}

static const cJSON *wm_command_json_get_array(const cJSON *obj, const char *key) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive((cJSON *)obj, key);
    return cJSON_IsArray(item) ? item : NULL;
}

static int check_wm_sendmsg_message_is_valid_command_json(const LargestIntegralType value,
                                                          const LargestIntegralType check_data) {
    (void)check_data;
    const char *message = (const char *)value;
    const size_t max_len = wm_command_max_json_payload_len();

    assert_non_null(message);
    assert_true(max_len > 0);
    assert_true(strlen(message) <= max_len);

    cJSON *root = cJSON_Parse(message);
    assert_non_null(root);

    const cJSON *event_obj = wm_command_json_get_object(root, "event");
    assert_non_null(event_obj);

    const char *event_module = wm_command_json_get_string(event_obj, "module");
    assert_non_null(event_module);
    assert_string_equal(event_module, "wazuh-wodle-cmd");

    const char *event_start = wm_command_json_get_string(event_obj, "start");
    assert_non_null(event_start);

    if (g_payload_expectation.tag) {
        const cJSON *tags = wm_command_json_get_array(root, "tags");
        assert_non_null(tags);
        assert_int_equal(cJSON_GetArraySize((cJSON *)tags), 1);
        const cJSON *tag_item = cJSON_GetArrayItem((cJSON *)tags, 0);
        assert_non_null(tag_item);
        assert_true(cJSON_IsString(tag_item));
        char *expected_tag = w_utf8_filter(g_payload_expectation.tag, true);
        assert_string_equal(tag_item->valuestring, expected_tag);
        os_free(expected_tag);
    }

    const cJSON *process = wm_command_json_get_object(root, "process");
    assert_non_null(process);

    const char *proc_name = wm_command_json_get_string(process, "name");
    assert_non_null(proc_name);
    assert_string_equal(proc_name, "echo");

    const char *proc_path = wm_command_json_get_string(process, "path");
    assert_non_null(proc_path);
    assert_true(strstr(proc_path, "echo") != NULL);

    const char *command_line = wm_command_json_get_string(process, "command_line");
    assert_non_null(command_line);
    assert_string_equal(command_line, g_payload_expectation.command_line);

    const cJSON *exit_code = cJSON_GetObjectItemCaseSensitive((cJSON *)process, "exit_code");
    assert_true(cJSON_IsNumber(exit_code));
    assert_int_equal(exit_code->valueint, g_payload_expectation.exit_code);

    const cJSON *args = wm_command_json_get_array(process, "args");
    assert_non_null(args);
    // Validate expected args for the default command line used in most tests.
    if (strcmp(g_payload_expectation.command_line, "/bin/echo arg1 arg2") == 0) {
        assert_int_equal(cJSON_GetArraySize((cJSON *)args), 2);
        const cJSON *arg0 = cJSON_GetArrayItem((cJSON *)args, 0);
        const cJSON *arg1 = cJSON_GetArrayItem((cJSON *)args, 1);
        assert_true(cJSON_IsString(arg0));
        assert_true(cJSON_IsString(arg1));
        assert_string_equal(arg0->valuestring, "arg1");
        assert_string_equal(arg1->valuestring, "arg2");
    }

    const cJSON *process_io = wm_command_json_get_object(process, "io");
    assert_non_null(process_io);
    const char *io_text = wm_command_json_get_string(process_io, "text");
    assert_non_null(io_text);

    const cJSON *sequence = cJSON_GetObjectItemCaseSensitive((cJSON *)event_obj, "sequence");
    const cJSON *captured = cJSON_GetObjectItemCaseSensitive((cJSON *)process_io, "total_bytes_captured");
    const cJSON *skipped = cJSON_GetObjectItemCaseSensitive((cJSON *)process_io, "total_bytes_skipped");
    const cJSON *trace = wm_command_json_get_object(root, "trace");

    switch (g_payload_expectation.payload_case) {
    case WM_PAYLOAD_CASE_NORMAL:
    case WM_PAYLOAD_CASE_EMPTY:
        assert_string_equal(io_text, g_payload_expectation.expected_output ? g_payload_expectation.expected_output : "");
        assert_null(sequence);
        assert_null(captured);
        assert_null(skipped);
        assert_null(trace);
        break;
    case WM_PAYLOAD_CASE_METADATA_ONLY:
        assert_string_equal(io_text, "");
        assert_null(sequence);
        assert_null(trace);
        break;
    case WM_PAYLOAD_CASE_SPLIT:
        assert_true(w_utf8_valid(message));
        assert_true(cJSON_IsNumber(sequence));
        assert_int_equal(sequence->valueint, ++g_parts.events);
        // Every part of the run has the same 32 hex digit trace.id.
        assert_non_null(trace);
        const char *trace_id = wm_command_json_get_string(trace, "id");
        assert_non_null(trace_id);
        assert_int_equal(strlen(trace_id), 32);
        assert_int_equal(strspn(trace_id, "0123456789abcdef"), 32);
        if (g_parts.events == 1) {
            strcpy(g_parts.trace_id, trace_id);
        }
        assert_string_equal(trace_id, g_parts.trace_id);
        assert_true(cJSON_IsNumber(captured));
        g_parts.captured = captured->valueint;
        if (skipped) {
            g_parts.skipped += skipped->valueint;
        }
        os_realloc(g_parts.text, g_parts.text_len + strlen(io_text) + 1, g_parts.text);
        memcpy(g_parts.text + g_parts.text_len, io_text, strlen(io_text) + 1);
        g_parts.text_len += strlen(io_text);
        if (g_parts.events == g_parts.stop_after) {
            wm_shutdown_requested = 1;
        }
        break;
    }

    cJSON_Delete(root);
    return 1;
}

static int setup_test_payload(void **state) {
    wm_command_t *command = calloc(1, sizeof(wm_command_t));
    assert_non_null(command);

    command->enabled = 1;
    command->run_on_start = 1;
    command->ignore_output = 0;
    command->agent_cfg = 0;
    command->timeout = 0;

    command->tag = strdup("test");
    command->command = strdup("/bin/echo arg1 arg2");
    assert_non_null(command->tag);
    assert_non_null(command->command);

    command->scan_config = init_config_from_string("<interval>10s</interval>\n");

    wm_max_eps = 1000000; // Avoid division by zero; wm_sendmsg is wrapped in these tests.
    *state = command;
    return 0;
}

static int teardown_test_payload(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    os_free(g_parts.text);
    memset(&g_parts, 0, sizeof(g_parts));
    wm_shutdown_requested = 0;
    if (command) {
        sched_scan_free(&(command->scan_config));
        free(command->tag);
        free(command->command);
        free(command->full_command);
        free(command);
    }
    return 0;
}

static void wm_command_prepare_single_iteration(void) {
    will_return(__wrap_FOREVER, 0);
}

static void wm_command_expect_sendmsg_json(void) {
    expect_any(__wrap_wm_sendmsg_with_reconnect, usec);
    expect_any(__wrap_wm_sendmsg_with_reconnect, queue);
    expect_check(__wrap_wm_sendmsg_with_reconnect, message, check_wm_sendmsg_message_is_valid_command_json, 0);
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, WM_COMMAND_CONTEXT.name);
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_COMMAND_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 0);
}

static size_t wm_command_build_base_len_for_test(const char *event_start,
                                                 const char *tag,
                                                 const char *command_line,
                                                 const char *proc_name,
                                                 const char *proc_path,
                                                 char **proc_argv,
                                                 int status) {
    cJSON *json_event = cJSON_CreateObject();
    assert_non_null(json_event);

    cJSON *event_obj = cJSON_AddObjectToObject(json_event, "event");
    if (event_obj) {
        cJSON_AddStringToObject(event_obj, "module", "wazuh-wodle-cmd");
        cJSON_AddStringToObject(event_obj, "start", event_start ? event_start : "");
    }
    if (tag) {
        cJSON *tags_array = cJSON_AddArrayToObject(json_event, "tags");
        if (tags_array) {
            cJSON_AddItemToArray(tags_array, cJSON_CreateString(tag));
        }
    }

    cJSON *process = cJSON_AddObjectToObject(json_event, "process");
    assert_non_null(process);

    cJSON *process_args = cJSON_AddArrayToObject(process, "args");
    if (process_args && proc_argv) {
        for (size_t i = 1; proc_argv[i]; ++i) {
            cJSON_AddItemToArray(process_args, cJSON_CreateString(proc_argv[i]));
        }
    }

    cJSON_AddStringToObject(process, "name", proc_name ? proc_name : "");
    cJSON_AddStringToObject(process, "path", proc_path ? proc_path : "");
    cJSON_AddStringToObject(process, "command_line", command_line ? command_line : "");
    cJSON_AddNumberToObject(process, "exit_code", status);

    cJSON *process_io = cJSON_AddObjectToObject(process, "io");
    assert_non_null(process_io);
    cJSON_AddStringToObject(process_io, "text", "");

    char *json_payload = cJSON_PrintUnformatted(json_event);
    cJSON_Delete(json_event);

    assert_non_null(json_payload);
    size_t len = strlen(json_payload);
    free(json_payload);
    return len;
}

static size_t wm_command_build_payload_len_for_test(const char *event_start,
                                                    const char *tag,
                                                    const char *command_line,
                                                    const char *proc_name,
                                                    const char *proc_path,
                                                    char **proc_argv,
                                                    int status,
                                                    const char *output_text) {
    cJSON *json_event = cJSON_CreateObject();
    assert_non_null(json_event);

    cJSON *event_obj = cJSON_AddObjectToObject(json_event, "event");
    if (event_obj) {
        cJSON_AddStringToObject(event_obj, "module", "wazuh-wodle-cmd");
        cJSON_AddStringToObject(event_obj, "start", event_start ? event_start : "");
    }
    if (tag) {
        cJSON *tags_array = cJSON_AddArrayToObject(json_event, "tags");
        if (tags_array) {
            cJSON_AddItemToArray(tags_array, cJSON_CreateString(tag));
        }
    }

    cJSON *process = cJSON_AddObjectToObject(json_event, "process");
    assert_non_null(process);

    cJSON *process_args = cJSON_AddArrayToObject(process, "args");
    if (process_args && proc_argv) {
        for (size_t i = 1; proc_argv[i]; ++i) {
            cJSON_AddItemToArray(process_args, cJSON_CreateString(proc_argv[i]));
        }
    }

    cJSON_AddStringToObject(process, "name", proc_name ? proc_name : "");
    cJSON_AddStringToObject(process, "path", proc_path ? proc_path : "");
    cJSON_AddStringToObject(process, "command_line", command_line ? command_line : "");
    cJSON_AddNumberToObject(process, "exit_code", status);

    cJSON *process_io = cJSON_AddObjectToObject(process, "io");
    assert_non_null(process_io);
    cJSON_AddStringToObject(process_io, "text", output_text ? output_text : "");

    char *json_payload = cJSON_PrintUnformatted(json_event);
    cJSON_Delete(json_event);

    assert_non_null(json_payload);
    size_t len = strlen(json_payload);
    free(json_payload);
    return len;
}

static size_t wm_command_compute_metadata_only_command_filler_len(void) {
    const size_t max_len = wm_command_max_json_payload_len();
    assert_true(max_len > 0);

    const char *event_start = "2026-04-27T00:00:00.000Z";
    const char *tag = "test";
    const char *proc_path = "/bin/echo";
    const char *proc_name = "echo";
    const int status = 0;
    const char *prefix = "/bin/echo ";

    const char *probe_output = "\x1f"; // Control char: JSON-encodes to  (6 bytes), adding 4 net bytes vs empty.

    // Brute-force search for a command length where:
    // - Metadata-only event (empty output) fits within the payload limit.
    // - Event with a 1-char output that JSON-encodes to 6 bytes does NOT fit (triggering metadata-only fallback).
    for (size_t filler_len = 0; filler_len < max_len; ++filler_len) {
        const size_t cmd_len = strlen(prefix) + filler_len;
        char *cmdline = calloc(cmd_len + 1, 1);
        assert_non_null(cmdline);
        memcpy(cmdline, prefix, strlen(prefix));
        memset(cmdline + strlen(prefix), 'A', filler_len);
        cmdline[cmd_len] = '\0';

        char *cmd_cpy = strdup(cmdline);
        assert_non_null(cmd_cpy);
        char **argv = w_strtok(cmd_cpy);

        const size_t len_empty = wm_command_build_payload_len_for_test(event_start, tag, cmdline, proc_name, proc_path, argv, status, "");
        const size_t len_probe = wm_command_build_payload_len_for_test(event_start, tag, cmdline, proc_name, proc_path, argv, status, probe_output);

        free_strarray(argv);
        free(cmd_cpy);
        free(cmdline);

        if (len_empty <= max_len && len_probe > max_len) {
            return filler_len;
        }
    }

    fail_msg("Unable to compute filler length for metadata-only fallback");
    return 0;
}

/****************************************************************/
static void wmodule_cleanup(wmodule *module){
    wm_command_t* module_data = (wm_command_t *)module->data;
    free(module_data->sha256_hash);
    free(module_data->sha1_hash);
    free(module_data->full_command);
    free(module_data->command);
    free(module_data->tag);
    free(module_data);
    free(module->tag);
    free(module);
}

/***  SETUPS/TEARDOWNS  ******/
static int setup_module() {
    command_module = calloc(1, sizeof(wmodule));
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<interval>1d</interval>\n"
        "<ignore_output>no</ignore_output>\n"
        "<run_on_start>no</run_on_start>\n"
        "<timeout>0</timeout>\n"
        "<verify_sha1>da39a3ee5e6b4b0d3255bfef95601890afd80709</verify_sha1>\n"
        "<verify_sha256>292a188e498caea5c5fbfb0beca413c980e7a5edf40d47cf70e1dbc33e4f395e</verify_sha256>\n"
        "<interval>10m</interval>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    lxml = malloc(sizeof(OS_XML));
    XML_NODE nodes = string_to_xml_node(string, lxml);

    int ret = wm_command_read(nodes, command_module, 0);
    OS_ClearNode(nodes);
    test_mode = 1;
    return ret;
}

static int teardown_module(){
    test_mode = 0;
    wmodule_cleanup(command_module);
    OS_ClearXML(lxml);
    return 0;
}

static int setup_test_executions(void **state){
    wm_max_eps = 1;
    return 0;
}

static int teardown_test_executions(void **state){
    wm_command_t* module_data = (wm_command_t *) *state;
    sched_scan_free(&(module_data->scan_config));
    return 0;
}

static int setup_test_read(void **state) {
    test_structure *test = calloc(1, sizeof(test_structure));
    test->module =  calloc(1, sizeof(wmodule));
    *state = test;
    return 0;
}

static int teardown_test_read(void **state) {
    test_structure *test = *state;
    OS_ClearNode(test->nodes);
    OS_ClearXML(&(test->xml));
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    sched_scan_free(&(module_data->scan_config));
    wmodule_cleanup(test->module);
    os_free(test);
    return 0;
}

static int setup_test_checksum(void **state) {
    wm_command_t *command = calloc(1, sizeof(wm_command_t));
    command->full_command = strdup("/test/file.sh --debug");
    command->md5_hash = strdup("d41d8cd98f00b204e9800998ecf8427e");
    command->sha1_hash = strdup("da39a3ee5e6b4b0d3255bfef95601890afd80709");
    command->sha256_hash = strdup("e69ee96c1f3f6117391ce27b4656193e54b7b187d66c9920806eced9dd4a4129");
    *state = command;
    return 0;
}

static int teardown_test_checksum(void **state) {
    wm_command_t *command = *state;
    os_free(command->full_command);
    os_free(command->md5_hash);
    os_free(command->sha1_hash);
    os_free(command->sha256_hash);
    os_free(command);
    return 0;
}

/** Tests **/
void test_interval_execution(void **state) {
    wm_command_t* module_data = (wm_command_t *)command_module->data;
    *state = module_data;
    module_data->scan_config.next_scheduled_scan_time = 0;
    module_data->scan_config.scan_day = 0;
    module_data->scan_config.scan_wday = -1;
    module_data->scan_config.interval = 60; // 1min
    module_data->scan_config.month_interval = false;

    expect_any(__wrap_get_binary_path, command);
    will_return(__wrap_get_binary_path, strdup("/bin/bash"));
    will_return(__wrap_get_binary_path, 0);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 0);

    expect_any_always(__wrap_wm_exec, command);
    expect_any_always(__wrap_wm_exec, secs);
    expect_any_always(__wrap_wm_exec, add_path);

    will_return_always(__wrap_wm_exec, 0);

    // The module uses a do-while loop; to run exactly TEST_MAX_DATES iterations
    // we need TEST_MAX_DATES-1 "continue" returns and a final "stop".
    will_return_count(__wrap_FOREVER, 1, TEST_MAX_DATES - 1);
    will_return(__wrap_FOREVER, 0);

    const int verify_debug_calls =
        ((module_data->md5_hash && module_data->md5_hash[0]) ? 1 : 0) +
        ((module_data->sha1_hash && module_data->sha1_hash[0]) ? 1 : 0) +
        ((module_data->sha256_hash && module_data->sha256_hash[0]) ? 1 : 0);

    // Expected logs:
    // - mtinfo: 1x module started + 1x per iteration ("Starting command")
    // - mtdebug1: 1x per iteration ("finished") + 1x per hash in initial checksum validation
    expect_any_count(__wrap__mtinfo, tag, 1 + TEST_MAX_DATES);
    expect_any_count(__wrap__mtinfo, formatted_msg, 1 + TEST_MAX_DATES);
    expect_any_count(__wrap__mtdebug1, tag, TEST_MAX_DATES + verify_debug_calls);
    expect_any_count(__wrap__mtdebug1, formatted_msg, TEST_MAX_DATES + verify_debug_calls);

    // Queue sends: 1 event per iteration.
    expect_any_count(__wrap_wm_sendmsg_with_reconnect, usec, TEST_MAX_DATES);
    expect_any_count(__wrap_wm_sendmsg_with_reconnect, queue, TEST_MAX_DATES);
    expect_any_count(__wrap_wm_sendmsg_with_reconnect, message, TEST_MAX_DATES);
    expect_any_count(__wrap_wm_sendmsg_with_reconnect, locmsg, TEST_MAX_DATES);
    expect_any_count(__wrap_wm_sendmsg_with_reconnect, loc, TEST_MAX_DATES);
    expect_any_count(__wrap_wm_sendmsg_with_reconnect, tag, TEST_MAX_DATES);
    will_return_always(__wrap_wm_sendmsg_with_reconnect, 0);

    expect_any_always(__wrap_wm_validate_command, command);
    expect_any_always(__wrap_wm_validate_command, digest);
    expect_any_always(__wrap_wm_validate_command, ctype);
    will_return_always(__wrap_wm_validate_command, 1);

    command_module->context->start(module_data);
}

static void test_command_payload_normal_output(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    const char *output = "hello \"world\"\\nsecond-line";

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 0);

    expect_any(__wrap_wm_exec, command);
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, (char *)output);
    will_return(__wrap_wm_exec, 7);
    will_return(__wrap_wm_exec, 0);

    expect_any(__wrap_get_binary_path, command);
    will_return(__wrap_get_binary_path, strdup("/bin/echo"));
    will_return(__wrap_get_binary_path, 0);

    // status > 0 triggers mtwarn + mtdebug2(OUTPUT).
    expect_any(__wrap__mtwarn, tag);
    expect_any(__wrap__mtwarn, formatted_msg);

    expect_any_count(__wrap__mtinfo, tag, 2);
    expect_any_count(__wrap__mtinfo, formatted_msg, 2);
    expect_any(__wrap__mtdebug1, tag);
    expect_any(__wrap__mtdebug1, formatted_msg);

    wm_command_prepare_single_iteration();
    wm_command_expect_sendmsg_json();

    g_payload_expectation.payload_case = WM_PAYLOAD_CASE_NORMAL;
    g_payload_expectation.command_line = command->command;
    g_payload_expectation.tag = command->tag;
    g_payload_expectation.exit_code = 7;
    g_payload_expectation.raw_output = output;
    g_payload_expectation.expected_output = output;

    WM_COMMAND_CONTEXT.start(command);
}

static void test_command_payload_empty_output(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    const char *output = "";

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 0);

    expect_any(__wrap_wm_exec, command);
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, (char *)output);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    expect_any(__wrap_get_binary_path, command);
    will_return(__wrap_get_binary_path, strdup("/bin/echo"));
    will_return(__wrap_get_binary_path, 0);

    expect_any_count(__wrap__mtinfo, tag, 2);
    expect_any_count(__wrap__mtinfo, formatted_msg, 2);
    expect_any(__wrap__mtdebug1, tag);
    expect_any(__wrap__mtdebug1, formatted_msg);

    wm_command_prepare_single_iteration();
    wm_command_expect_sendmsg_json();

    g_payload_expectation.payload_case = WM_PAYLOAD_CASE_EMPTY;
    g_payload_expectation.command_line = command->command;
    g_payload_expectation.tag = command->tag;
    g_payload_expectation.exit_code = 0;
    g_payload_expectation.raw_output = output;
    g_payload_expectation.expected_output = "";

    WM_COMMAND_CONTEXT.start(command);
}

// Runs the module once on output and collects every event it sends.
static void wm_command_run_split(wm_command_t *command, const char *output, int split_output, int warnings) {
    will_return(__wrap_getDefine_Int_default, split_output);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 0);

    expect_any(__wrap_wm_exec, command);
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, (char *)output);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    expect_any(__wrap_get_binary_path, command);
    will_return(__wrap_get_binary_path, strdup("/bin/echo"));
    will_return(__wrap_get_binary_path, 0);

    if (warnings) {
        expect_any_count(__wrap__mtwarn, tag, warnings);
        expect_any_count(__wrap__mtwarn, formatted_msg, warnings);
    }

    expect_any_count(__wrap__mtinfo, tag, 2);
    expect_any_count(__wrap__mtinfo, formatted_msg, 2);
    // "output sent in N events" and "finished".
    expect_any_count(__wrap__mtdebug1, tag, 2);
    expect_any_count(__wrap__mtdebug1, formatted_msg, 2);

    wm_command_prepare_single_iteration();

    expect_any_always(__wrap_wm_sendmsg_with_reconnect, usec);
    expect_any_always(__wrap_wm_sendmsg_with_reconnect, queue);
    // cmocka has no expect_check_count(); -1 accepts any number of calls.
    _expect_check("__wrap_wm_sendmsg_with_reconnect", "message", __FILE__, __LINE__, check_wm_sendmsg_message_is_valid_command_json, 0, NULL, -1);
    expect_string_count(__wrap_wm_sendmsg_with_reconnect, locmsg, WM_COMMAND_CONTEXT.name, -1);
    expect_value_count(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ, -1);
    expect_string_count(__wrap_wm_sendmsg_with_reconnect, tag, WM_COMMAND_LOGTAG, -1);
    will_return_always(__wrap_wm_sendmsg_with_reconnect, 0);

    g_payload_expectation.payload_case = WM_PAYLOAD_CASE_SPLIT;
    g_payload_expectation.command_line = command->command;
    g_payload_expectation.tag = command->tag;
    g_payload_expectation.exit_code = 0;
    g_payload_expectation.raw_output = output;

    WM_COMMAND_CONTEXT.start(command);
}

static void test_command_payload_long_output_split(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    const size_t lines = (wm_command_max_json_payload_len() * 2) / 40;
    char *output = calloc(lines * 40 + 1, 1);
    assert_non_null(output);

    for (size_t i = 0; i < lines; i++) {
        snprintf(output + i * 40, 41, "%5zu root     /usr/bin/proc \"%8zu\"\n", i % 100000, i % 100000000);
    }

    wm_command_run_split(command, output, 1, 0);

    // Every line arrives, in order, and no event cuts a line.
    assert_true(g_parts.events >= 2);
    assert_int_equal(g_parts.skipped, 0);
    assert_int_equal(g_parts.captured, strlen(output));
    assert_string_equal(g_parts.text, output);
    free(output);
}

static void test_command_payload_long_line_truncated(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    const size_t long_len = wm_command_max_json_payload_len() * 2;
    const char *first = "first line\n";
    const char *last = "last line\n";
    const size_t len = strlen(first) + long_len + 1 + strlen(last);
    char *output = calloc(len + 1, 1);
    assert_non_null(output);

    strcpy(output, first);
    memset(output + strlen(first), 'B', long_len);
    output[strlen(first) + long_len] = '\n';
    strcpy(output + strlen(first) + long_len + 1, last);

    wm_command_run_split(command, output, 1, 1);

    // Only the long line is cut, and its event says how much of it was dropped.
    assert_int_equal(g_parts.events, 3);
    assert_true(g_parts.skipped > 0);
    assert_int_equal(g_parts.captured, len);
    assert_int_equal(g_parts.text_len + g_parts.skipped, len);
    assert_true(strncmp(g_parts.text, first, strlen(first)) == 0);
    assert_string_equal(g_parts.text + g_parts.text_len - strlen(last), last);
    free(output);
}

static void test_command_payload_invalid_utf8_tag_split(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    const size_t long_len = wm_command_max_json_payload_len() * 2;
    char *output = calloc(long_len + 32, 1);
    assert_non_null(output);

    strcpy(output, "first line\n");
    memset(output + strlen(output), 'B', long_len);
    strcat(output, "\nlast line\n");

    // The cut line fills its part up to the limit, so each invalid tag byte (3 bytes as U+FFFD) must already be counted.
    os_free(command->tag);
    os_strdup("tag \xe9\xe9\xe9\xe9", command->tag);

    wm_command_run_split(command, output, 1, 1);

    assert_int_equal(g_parts.events, 3);
    assert_int_equal(g_parts.text_len + g_parts.skipped, strlen(output));
    free(output);
}

static void test_command_payload_split_stops_on_shutdown(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    const size_t lines = (wm_command_max_json_payload_len() * 3) / 40;
    char *output = calloc(lines * 40 + 1, 1);
    assert_non_null(output);

    for (size_t i = 0; i < lines; i++) {
        snprintf(output + i * 40, 41, "%5zu root     /usr/bin/proc \"%8zu\"\n", i % 100000, i % 100000000);
    }

    g_parts.stop_after = 1;
    wm_command_run_split(command, output, 1, 0);

    assert_int_equal(g_parts.events, 1);
    free(output);
}

static void test_command_payload_invalid_utf8_split(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    // Fits the limit as raw bytes, but not once each invalid byte becomes U+FFFD (3 bytes).
    const char *line = "caf\xe9 a\xf1o dise\xf1o\n";
    const size_t lines = (wm_command_max_json_payload_len() - 1024) / (strlen(line) + 1);
    char *output = calloc(lines * strlen(line) + 1, 1);
    assert_non_null(output);

    for (size_t i = 0; i < lines; i++) {
        memcpy(output + i * strlen(line), line, strlen(line));
    }

    wm_command_run_split(command, output, 1, 0);

    char *filtered = w_utf8_filter(output, true);
    assert_true(g_parts.events >= 2);
    assert_int_equal(g_parts.skipped, 0);
    assert_string_equal(g_parts.text, filtered);
    free(filtered);
    free(output);
}

static void test_command_payload_long_output_truncated(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    const size_t lines = (wm_command_max_json_payload_len() * 2) / 40;
    char *output = calloc(lines * 40 + 1, 1);
    assert_non_null(output);

    for (size_t i = 0; i < lines; i++) {
        snprintf(output + i * 40, 41, "%5zu root     /usr/bin/proc \"%8zu\"\n", i % 100000, i % 100000000);
    }

    // split_output=0: one event filled up to the limit on a line boundary, and the rest reported as skipped.
    wm_command_run_split(command, output, 0, 1);

    assert_int_equal(g_parts.events, 1);
    assert_int_equal(g_parts.captured, strlen(output));
    assert_int_equal(g_parts.text_len + g_parts.skipped, strlen(output));
    assert_true(g_parts.text_len > wm_command_max_json_payload_len() / 2);
    assert_int_equal(g_parts.text[g_parts.text_len - 1], '\n');
    assert_true(strncmp(g_parts.text, output, g_parts.text_len) == 0);
    free(output);
}

static void test_command_payload_metadata_only_fallback(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    
    size_t filler_len = wm_command_compute_metadata_only_command_filler_len();
    const char *prefix = "/bin/echo ";

    // Reduce until it actually fits at runtime
    while (filler_len > 0) {
        size_t cmd_len = strlen(prefix) + filler_len;

        char *cmdline = calloc(cmd_len + 1, 1);
        assert_non_null(cmdline);
        memcpy(cmdline, prefix, strlen(prefix));
        memset(cmdline + strlen(prefix), 'A', filler_len);
        cmdline[cmd_len] = '\0';

        char *cmd_cpy = strdup(cmdline);
        char **argv = w_strtok(cmd_cpy);

        size_t len_empty = wm_command_build_payload_len_for_test(
            "2026-04-27T00:00:00.000Z",
            command->tag,
            cmdline,
            "echo",
            "/bin/echo",
            argv,
            0,
            ""
        );

        free_strarray(argv);
        free(cmd_cpy);
        free(cmdline);

        if (len_empty <= wm_command_max_json_payload_len()) {
            break;
        }

        filler_len--;  // shrink until it fits
    }

    // Replace the command line with a very long one that almost fills the max payload.
    free(command->command);
    size_t cmd_len = strlen(prefix) + filler_len;
    command->command = calloc(cmd_len + 1, 1);
    assert_non_null(command->command);
    memcpy(command->command, prefix, strlen(prefix));
    memset(command->command + strlen(prefix), 'A', filler_len);
    command->command[cmd_len] = '\0';

    command->md5_hash = NULL;
    command->sha1_hash = NULL;
    command->sha256_hash = NULL;

    const char *output = "\x1f"; // Control char: JSON-encodes to 6 bytes (), so truncation never fits.
    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 0);

    expect_any(__wrap_wm_exec, command);
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, (char *)output);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    expect_any(__wrap_get_binary_path, command);
    will_return(__wrap_get_binary_path, strdup("/bin/echo"));
    will_return(__wrap_get_binary_path, 0);

    // No room for any output: one event without it, and one warning.
    expect_any(__wrap__mtwarn, tag);
    expect_any(__wrap__mtwarn, formatted_msg);

    expect_any_count(__wrap__mtinfo, tag, 2);
    expect_any_count(__wrap__mtinfo, formatted_msg, 2);
    expect_any(__wrap__mtdebug1, tag);
    expect_any(__wrap__mtdebug1, formatted_msg);

    will_return(__wrap_getDefine_Int_default, 1);
    wm_command_prepare_single_iteration();
    wm_command_expect_sendmsg_json();

    g_payload_expectation.payload_case = WM_PAYLOAD_CASE_METADATA_ONLY;
    g_payload_expectation.command_line = command->command;
    g_payload_expectation.tag = command->tag;
    g_payload_expectation.exit_code = 0;
    g_payload_expectation.raw_output = output;
    g_payload_expectation.expected_output = "";

    WM_COMMAND_CONTEXT.start(command);
}

static void test_next_part_fits(void **state) {
    const char *text = "one\ntwo\n";
    size_t part_len, skipped;

    assert_int_equal(wm_command_next_part(text, strlen(text), 0, 100, &part_len, &skipped), strlen(text));
    assert_int_equal(part_len, strlen(text));
    assert_int_equal(skipped, 0);
}

static void test_next_part_ends_at_line_break(void **state) {
    const char *text = "aaaa\nbbbb\n";
    size_t part_len, skipped;

    // "aaaa\n" escapes to 6 bytes, and the next line does not fit with it.
    assert_int_equal(wm_command_next_part(text, strlen(text), 0, 7, &part_len, &skipped), 5);
    assert_int_equal(part_len, 5);
    assert_int_equal(skipped, 0);
    assert_int_equal(wm_command_next_part(text, strlen(text), 5, 7, &part_len, &skipped), strlen(text));
    assert_int_equal(part_len, 5);
}

static void test_next_part_counts_escapes(void **state) {
    const char *text = "x\"\ny\n";
    size_t part_len, skipped;

    // 'x' (1) + '"' (2) + '\n' (2) fill the 5 bytes.
    assert_int_equal(wm_command_next_part(text, strlen(text), 0, 5, &part_len, &skipped), 3);
    assert_int_equal(part_len, 3);
    assert_int_equal(skipped, 0);
}

static void test_next_part_cuts_long_line_on_utf8_boundary(void **state) {
    const char *text = "\xc3\xa9\xc3\xa9\xc3\xa9\nok\n";
    size_t part_len, skipped;

    // 5 bytes fit, but the 5th one starts a 2-byte character.
    assert_int_equal(wm_command_next_part(text, strlen(text), 0, 5, &part_len, &skipped), 7);
    assert_int_equal(part_len, 4);
    assert_int_equal(skipped, 3);
    assert_int_equal(wm_command_next_part(text, strlen(text), 7, 5, &part_len, &skipped), strlen(text));
    assert_int_equal(part_len, 3);
}

static void test_next_part_no_room(void **state) {
    const char *text = "one\ntwo\n";
    size_t part_len, skipped;

    assert_int_equal(wm_command_next_part(text, strlen(text), 0, 0, &part_len, &skipped), strlen(text));
    assert_int_equal(part_len, 0);
    assert_int_equal(skipped, strlen(text));
}

void test_fake_tag(void **state) {
    const char *string =
        "<fake>True</fake>\n"
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>1800</timeout>\n"
        "<time>19:55</time>\n"
        "<ignore_output>no</ignore_output>\n"
        "<run_on_start>no</run_on_start>\n"
        "<timeout>0</timeout>\n"
        "<verify_sha1>da39a3ee5e6b4b0d3255bfef95601890afd80709</verify_sha1>\n"
        "<verify_sha256>292a188e498caea5c5fbfb0beca413c980e7a5edf40d47cf70e1dbc33e4f395e</verify_sha256>\n"
        "<interval>10m</interval>\n"
        "<skip_verification>yes</skip_verification>";
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "No such tag 'fake' at module 'command'.");
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0),-1);
}

void test_read_scheduling_monthday_configuration(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<time>12:05</time>\n"
        "<day>1</day>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>1800</timeout>\n"
        "<ignore_output>no</ignore_output>\n"
        "<run_on_start>no</run_on_start>\n"
        "<timeout>0</timeout>\n"
        "<verify_sha1>da39a3ee5e6b4b0d3255bfef95601890afd80709</verify_sha1>\n"
        "<verify_sha256>292a188e498caea5c5fbfb0beca413c980e7a5edf40d47cf70e1dbc33e4f395e</verify_sha256>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    expect_string(__wrap__mwarn, formatted_msg, "Interval must be a multiple of one month. New interval value: 1M");
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0),0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->scan_config.scan_day, 1);
    assert_int_equal(module_data->scan_config.interval, 1);
    assert_int_equal(module_data->scan_config.month_interval, true);
    assert_int_equal(module_data->scan_config.scan_wday, -1);
    assert_string_equal(module_data->scan_config.scan_time, "12:05");
}

void test_read_scheduling_weekday_configuration(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<time>10:59</time>\n"
        "<wday>Tuesday</wday>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>1800</timeout>\n"
        "<ignore_output>no</ignore_output>\n"
        "<run_on_start>no</run_on_start>\n"
        "<timeout>0</timeout>\n"
        "<verify_sha1>da39a3ee5e6b4b0d3255bfef95601890afd80709</verify_sha1>\n"
        "<verify_sha256>292a188e498caea5c5fbfb0beca413c980e7a5edf40d47cf70e1dbc33e4f395e</verify_sha256>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    expect_string(__wrap__mwarn, formatted_msg, "Interval must be a multiple of one week. New interval value: 1w");
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0),0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->scan_config.scan_day, 0);
    assert_int_equal(module_data->scan_config.interval, 604800);
    assert_int_equal(module_data->scan_config.month_interval, false);
    assert_int_equal(module_data->scan_config.scan_wday, 2);
    assert_string_equal(module_data->scan_config.scan_time, "10:59");
}

void test_read_scheduling_daytime_configuration(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<time>10:53</time>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>1800</timeout>\n"
        "<ignore_output>no</ignore_output>\n"
        "<run_on_start>no</run_on_start>\n"
        "<timeout>0</timeout>\n"
        "<verify_sha1>da39a3ee5e6b4b0d3255bfef95601890afd80709</verify_sha1>\n"
        "<verify_sha256>292a188e498caea5c5fbfb0beca413c980e7a5edf40d47cf70e1dbc33e4f395e</verify_sha256>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    expect_string(__wrap__mwarn, formatted_msg, "Interval must be a multiple of one day. New interval value: 1d");
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0),0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->scan_config.scan_day, 0);
    assert_int_equal(module_data->scan_config.interval, WM_DEF_INTERVAL);
    assert_int_equal(module_data->scan_config.month_interval, false);
    assert_int_equal(module_data->scan_config.scan_wday, -1);
    assert_string_equal(module_data->scan_config.scan_time, "10:53");
}

void test_read_scheduling_interval_configuration(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<interval>10s</interval>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>1800</timeout>\n"
        "<ignore_output>no</ignore_output>\n"
        "<run_on_start>no</run_on_start>\n"
        "<timeout>0</timeout>\n"
        "<verify_sha1>da39a3ee5e6b4b0d3255bfef95601890afd80709</verify_sha1>\n"
        "<verify_sha256>292a188e498caea5c5fbfb0beca413c980e7a5edf40d47cf70e1dbc33e4f395e</verify_sha256>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0),0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->scan_config.scan_day, 0);
    assert_int_equal(module_data->scan_config.interval, 10); // 10 seconds
    assert_int_equal(module_data->scan_config.month_interval, false);
    assert_int_equal(module_data->scan_config.scan_wday, -1);
}

void test_read_timeout_decimal(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>10</timeout>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0), 0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->timeout, 10);
}

void test_read_timeout_leading_zero(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>010</timeout>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0), 0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->timeout, 10);
}

void test_read_timeout_leading_zero_not_octal(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>090</timeout>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0), 0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->timeout, 90);
}

void test_read_timeout_hexadecimal(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<timeout>0x10</timeout>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'timeout' at module 'command'.");
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0), -1);
}

void test_read_interval_leading_zero(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<interval>010s</interval>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0), 0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->scan_config.interval, 10);
}

void test_read_interval_leading_zero_not_octal(void **state) {
    const char *string =
        "<disabled>no</disabled>\n"
        "<tag>test</tag>\n"
        "<command>/bin/bash /root/script.sh</command>\n"
        "<interval>08s</interval>\n"
        "<skip_verification>yes</skip_verification>"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(string, &(test->xml));
    assert_int_equal(wm_command_read(test->nodes, test->module, 0), 0);
    wm_command_t *module_data = (wm_command_t*)test->module->data;
    assert_int_equal(module_data->scan_config.interval, 8);
}

void test_validate_command_checksums_success(void **state) {
    wm_command_t *command = *state;

    expect_wm_validate_command("/test/file.sh", command->md5_hash, MD5SUM, 1);
    expect_wm_validate_command("/test/file.sh", command->sha1_hash, SHA1SUM, 1);
    expect_wm_validate_command("/test/file.sh", command->sha256_hash, SHA256SUM, 1);

    expect_string(__wrap__mtdebug1, tag, WM_COMMAND_TEST_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "MD5 checksum verification was successful for command '/test/file.sh --debug'.");
    expect_string(__wrap__mtdebug1, tag, WM_COMMAND_TEST_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "SHA1 checksum verification was successful for command '/test/file.sh --debug'.");
    expect_string(__wrap__mtdebug1, tag, WM_COMMAND_TEST_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "SHA256 checksum verification was successful for command '/test/file.sh --debug'.");

    assert_int_equal(validate_command_checksums(command, "/test/file.sh"), 0);
}

void test_validate_command_checksums_failure(void **state) {
    wm_command_t *command = *state;

    expect_wm_validate_command("/test/file.sh", command->md5_hash, MD5SUM, 1);
    expect_wm_validate_command("/test/file.sh", command->sha1_hash, SHA1SUM, 0);

    expect_string(__wrap__mtdebug1, tag, WM_COMMAND_TEST_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "MD5 checksum verification was successful for command '/test/file.sh --debug'.");
    expect_string(__wrap__mterror, tag, WM_COMMAND_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, "SHA1 checksum verification failed for command '/test/file.sh --debug'.");

    assert_int_equal(validate_command_checksums(command, "/test/file.sh"), -1);
}

static int setup_test_full_command(void **state) {
    wm_command_t *command = calloc(1, sizeof(wm_command_t));
    assert_non_null(command);

    command->enabled = 1;
    command->run_on_start = 1;
    command->ignore_output = 1;
    command->agent_cfg = 0;
    command->timeout = 0;
    command->skip_verification = 0;

    command->tag = strdup("test-cmd");
    command->sha1_hash = strdup("da39a3ee5e6b4b0d3255bfef95601890afd80709");
    command->scan_config = init_config_from_string("<interval>10s</interval>\n");

    wm_max_eps = 1000000;
    *state = command;
    return 0;
}

static int teardown_test_full_command(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    if (command) {
        sched_scan_free(&(command->scan_config));
        free(command->tag);
        free(command->command);
        free(command->full_command);
        free(command->sha1_hash);
        free(command);
    }
    return 0;
}

static void test_full_command_windows_no_args(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    command->command = strdup("C:\\\\Windows\\\\System32\\\\whoami.exe");

    expect_string(__wrap_get_binary_path, command, "C:\\Windows\\System32\\whoami.exe");
    will_return(__wrap_get_binary_path, strdup("C:\\Windows\\System32\\whoami.exe"));
    will_return(__wrap_get_binary_path, 0);

    expect_any_always(__wrap_wm_validate_command, command);
    expect_any_always(__wrap_wm_validate_command, digest);
    expect_any_always(__wrap_wm_validate_command, ctype);
    will_return_always(__wrap_wm_validate_command, 1);

    expect_any_always(__wrap__mtinfo, tag);
    expect_any_always(__wrap__mtinfo, formatted_msg);
    expect_any_always(__wrap__mtdebug1, tag);
    expect_any_always(__wrap__mtdebug1, formatted_msg);

    expect_string(__wrap_wm_exec, command, "C:\\Windows\\System32\\whoami.exe");
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    will_return(__wrap_FOREVER, 0);

    WM_COMMAND_CONTEXT.start(command);

    assert_string_equal(command->full_command, "C:\\Windows\\System32\\whoami.exe");
}

static void test_full_command_windows_with_args(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    command->command = strdup("C:\\\\Windows\\\\System32\\\\cmd.exe /c dir");

    expect_string(__wrap_get_binary_path, command, "C:\\Windows\\System32\\cmd.exe");
    will_return(__wrap_get_binary_path, strdup("C:\\Windows\\System32\\cmd.exe"));
    will_return(__wrap_get_binary_path, 0);

    expect_any_always(__wrap_wm_validate_command, command);
    expect_any_always(__wrap_wm_validate_command, digest);
    expect_any_always(__wrap_wm_validate_command, ctype);
    will_return_always(__wrap_wm_validate_command, 1);

    expect_any_always(__wrap__mtinfo, tag);
    expect_any_always(__wrap__mtinfo, formatted_msg);
    expect_any_always(__wrap__mtdebug1, tag);
    expect_any_always(__wrap__mtdebug1, formatted_msg);

    expect_string(__wrap_wm_exec, command, "C:\\Windows\\System32\\cmd.exe /c dir");
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    will_return(__wrap_FOREVER, 0);

    WM_COMMAND_CONTEXT.start(command);

    assert_string_equal(command->full_command, "C:\\Windows\\System32\\cmd.exe /c dir");
}

static void test_full_command_linux_no_args(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    command->command = strdup("/usr/bin/uptime");

    expect_string(__wrap_get_binary_path, command, "/usr/bin/uptime");
    will_return(__wrap_get_binary_path, strdup("/usr/bin/uptime"));
    will_return(__wrap_get_binary_path, 0);

    expect_any_always(__wrap_wm_validate_command, command);
    expect_any_always(__wrap_wm_validate_command, digest);
    expect_any_always(__wrap_wm_validate_command, ctype);
    will_return_always(__wrap_wm_validate_command, 1);

    expect_any_always(__wrap__mtinfo, tag);
    expect_any_always(__wrap__mtinfo, formatted_msg);
    expect_any_always(__wrap__mtdebug1, tag);
    expect_any_always(__wrap__mtdebug1, formatted_msg);

    expect_string(__wrap_wm_exec, command, "/usr/bin/uptime");
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    will_return(__wrap_FOREVER, 0);

    WM_COMMAND_CONTEXT.start(command);

    assert_string_equal(command->full_command, "/usr/bin/uptime");
}

static void test_full_command_quoted_args(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    command->command = strdup("/bin/bash \"my script.sh\" \"arg with spaces\"");

    expect_string(__wrap_get_binary_path, command, "/bin/bash");
    will_return(__wrap_get_binary_path, strdup("/bin/bash"));
    will_return(__wrap_get_binary_path, 0);

    expect_any_always(__wrap_wm_validate_command, command);
    expect_any_always(__wrap_wm_validate_command, digest);
    expect_any_always(__wrap_wm_validate_command, ctype);
    will_return_always(__wrap_wm_validate_command, 1);

    expect_any_always(__wrap__mtinfo, tag);
    expect_any_always(__wrap__mtinfo, formatted_msg);
    expect_any_always(__wrap__mtdebug1, tag);
    expect_any_always(__wrap__mtdebug1, formatted_msg);

    expect_string(__wrap_wm_exec, command, "/bin/bash \"my script.sh\" \"arg with spaces\"");
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    will_return(__wrap_FOREVER, 0);

    WM_COMMAND_CONTEXT.start(command);

    assert_string_equal(command->full_command, "/bin/bash \"my script.sh\" \"arg with spaces\"");
}

static void test_full_command_quoted_binary_with_spaces(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    command->command = strdup("\"C:\\\\Program Files\\\\app.exe\" --flag value");

    expect_string(__wrap_get_binary_path, command, "C:\\Program Files\\app.exe");
    will_return(__wrap_get_binary_path, strdup("C:\\Program Files\\app.exe"));
    will_return(__wrap_get_binary_path, 0);

    expect_any_always(__wrap_wm_validate_command, command);
    expect_any_always(__wrap_wm_validate_command, digest);
    expect_any_always(__wrap_wm_validate_command, ctype);
    will_return_always(__wrap_wm_validate_command, 1);

    expect_any_always(__wrap__mtinfo, tag);
    expect_any_always(__wrap__mtinfo, formatted_msg);
    expect_any_always(__wrap__mtdebug1, tag);
    expect_any_always(__wrap__mtdebug1, formatted_msg);

    expect_string(__wrap_wm_exec, command, "\"C:\\Program Files\\app.exe\" --flag value");
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    will_return(__wrap_FOREVER, 0);

    WM_COMMAND_CONTEXT.start(command);

    assert_string_equal(command->full_command, "\"C:\\Program Files\\app.exe\" --flag value");
}

static void test_full_command_leading_spaces(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    command->command = strdup("  /usr/bin/echo hello");

    expect_string(__wrap_get_binary_path, command, "/usr/bin/echo");
    will_return(__wrap_get_binary_path, strdup("/usr/bin/echo"));
    will_return(__wrap_get_binary_path, 0);

    expect_any_always(__wrap_wm_validate_command, command);
    expect_any_always(__wrap_wm_validate_command, digest);
    expect_any_always(__wrap_wm_validate_command, ctype);
    will_return_always(__wrap_wm_validate_command, 1);

    expect_any_always(__wrap__mtinfo, tag);
    expect_any_always(__wrap__mtinfo, formatted_msg);
    expect_any_always(__wrap__mtdebug1, tag);
    expect_any_always(__wrap__mtdebug1, formatted_msg);

    expect_string(__wrap_wm_exec, command, "/usr/bin/echo hello");
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    will_return(__wrap_FOREVER, 0);

    WM_COMMAND_CONTEXT.start(command);

    assert_string_equal(command->full_command, "/usr/bin/echo hello");
}

static void test_full_command_unquoted_path_with_spaces(void **state) {
    wm_command_t *command = (wm_command_t *)*state;
    command->command = strdup("C:\\\\Program\\ Files\\\\app.exe --verbose");

    expect_string(__wrap_get_binary_path, command, "C:\\Program Files\\app.exe");
    will_return(__wrap_get_binary_path, strdup("C:\\Program Files\\app.exe"));
    will_return(__wrap_get_binary_path, 0);

    expect_any_always(__wrap_wm_validate_command, command);
    expect_any_always(__wrap_wm_validate_command, digest);
    expect_any_always(__wrap_wm_validate_command, ctype);
    will_return_always(__wrap_wm_validate_command, 1);

    expect_any_always(__wrap__mtinfo, tag);
    expect_any_always(__wrap__mtinfo, formatted_msg);
    expect_any_always(__wrap__mtdebug1, tag);
    expect_any_always(__wrap__mtdebug1, formatted_msg);

    expect_string(__wrap_wm_exec, command, "\"C:\\Program Files\\app.exe\" --verbose");
    expect_any(__wrap_wm_exec, secs);
    expect_any(__wrap_wm_exec, add_path);
    will_return(__wrap_wm_exec, 0);
    will_return(__wrap_wm_exec, 0);

    will_return(__wrap_FOREVER, 0);

    WM_COMMAND_CONTEXT.start(command);

    assert_string_equal(command->full_command, "\"C:\\Program Files\\app.exe\" --verbose");
}

int main(void) {
    const struct CMUnitTest tests_with_startup[] = {
        cmocka_unit_test_setup_teardown(test_interval_execution, setup_test_executions, teardown_test_executions)
    };
    const struct CMUnitTest tests_without_startup[] = {
        cmocka_unit_test_setup_teardown(test_fake_tag, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_scheduling_monthday_configuration, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_scheduling_weekday_configuration, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_scheduling_daytime_configuration, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_scheduling_interval_configuration, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_timeout_decimal, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_timeout_leading_zero, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_timeout_leading_zero_not_octal, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_timeout_hexadecimal, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_interval_leading_zero, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_read_interval_leading_zero_not_octal, setup_test_read, teardown_test_read)
    };
    const struct CMUnitTest tests_validate_command_checksums[] = {
        cmocka_unit_test_setup_teardown(test_validate_command_checksums_success, setup_test_checksum, teardown_test_checksum),
        cmocka_unit_test_setup_teardown(test_validate_command_checksums_failure, setup_test_checksum, teardown_test_checksum)
    };
    const struct CMUnitTest tests_payload_json[] = {
        cmocka_unit_test_setup_teardown(test_command_payload_normal_output, setup_test_payload, teardown_test_payload),
        cmocka_unit_test_setup_teardown(test_command_payload_empty_output, setup_test_payload, teardown_test_payload),
        cmocka_unit_test_setup_teardown(test_command_payload_long_output_split, setup_test_payload, teardown_test_payload),
        cmocka_unit_test_setup_teardown(test_command_payload_long_line_truncated, setup_test_payload, teardown_test_payload),
        cmocka_unit_test_setup_teardown(test_command_payload_invalid_utf8_split, setup_test_payload, teardown_test_payload),
        cmocka_unit_test_setup_teardown(test_command_payload_invalid_utf8_tag_split, setup_test_payload, teardown_test_payload),
        cmocka_unit_test_setup_teardown(test_command_payload_split_stops_on_shutdown, setup_test_payload, teardown_test_payload),
        cmocka_unit_test_setup_teardown(test_command_payload_long_output_truncated, setup_test_payload, teardown_test_payload),
        cmocka_unit_test_setup_teardown(test_command_payload_metadata_only_fallback, setup_test_payload, teardown_test_payload)
    };
    const struct CMUnitTest tests_next_part[] = {
        cmocka_unit_test(test_next_part_fits),
        cmocka_unit_test(test_next_part_ends_at_line_break),
        cmocka_unit_test(test_next_part_counts_escapes),
        cmocka_unit_test(test_next_part_cuts_long_line_on_utf8_boundary),
        cmocka_unit_test(test_next_part_no_room)
    };
    const struct CMUnitTest tests_full_command[] = {
        cmocka_unit_test_setup_teardown(test_full_command_windows_no_args, setup_test_full_command, teardown_test_full_command),
        cmocka_unit_test_setup_teardown(test_full_command_windows_with_args, setup_test_full_command, teardown_test_full_command),
        cmocka_unit_test_setup_teardown(test_full_command_linux_no_args, setup_test_full_command, teardown_test_full_command),
        cmocka_unit_test_setup_teardown(test_full_command_quoted_args, setup_test_full_command, teardown_test_full_command),
        cmocka_unit_test_setup_teardown(test_full_command_quoted_binary_with_spaces, setup_test_full_command, teardown_test_full_command),
        cmocka_unit_test_setup_teardown(test_full_command_leading_spaces, setup_test_full_command, teardown_test_full_command),
        cmocka_unit_test_setup_teardown(test_full_command_unquoted_path_with_spaces, setup_test_full_command, teardown_test_full_command)
    };
    int result;
    result = cmocka_run_group_tests(tests_with_startup, setup_module, teardown_module);
    result += cmocka_run_group_tests(tests_without_startup, NULL, NULL);
    result += cmocka_run_group_tests(tests_validate_command_checksums, NULL, NULL);
    result += cmocka_run_group_tests(tests_payload_json, NULL, NULL);
    result += cmocka_run_group_tests(tests_next_part, NULL, NULL);
    result += cmocka_run_group_tests(tests_full_command, NULL, NULL);
    return result;
}
