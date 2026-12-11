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
#include <string.h>

#include "shared.h"
#include "list_op.h"
#include "os_regex.h"
#include "os_net.h"
#include "execd.h"

#include "../wrappers/common.h"
#include "../wrappers/libc/stdio_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/exec_op_wrappers.h"
#include "../wrappers/windows/libc/stdio_wrappers.h"

extern int test_mode;
extern OSList *timeout_list;

/* Persistence of the timeout list (pending.c) */
static int pending_add_calls;

int __wrap_ExecdPendingSave(const OSList *list) {
    return 0;
}

int __wrap_ExecdPendingAdd(const OSList *list, const timeout_data *entry) {
    pending_add_calls++;
    return 0;
}

int __wrap_ExecdPendingDelete(const OSList *list, const char *rkey) {
    return 0;
}

void __wrap_ExecdPendingRemove(void) {
}

int __wrap_ExecdPendingLoad(OSList *list, time_t now) {
    return 0;
}

/* Setup/Teardown */

static int group_setup(void ** state) {
    test_mode = 1;
    return 0;
}

static int group_teardown(void ** state) {
    test_mode = 0;
    return 0;
}

static int test_setup_file(void **state) {
    wfd_t* wfd = NULL;
    pending_add_calls = 0;
    os_calloc(1, sizeof(wfd_t), wfd);
    wfd->file_in = (FILE *)1;
    wfd->file_out = (FILE *)2;
    timeout_list = OSList_Create();
    *state = wfd;
    return 0;
}

static int test_setup_file_timeout(void **state) {
    wfd_t* wfd = NULL;
    pending_add_calls = 0;
    os_calloc(1, sizeof(wfd_t), wfd);
    wfd->file_in = (FILE *)1;
    wfd->file_out = (FILE *)2;
    timeout_list = OSList_Create();
    timeout_data *timeout_entry;
    os_calloc(1, sizeof(timeout_data), timeout_entry);
    os_calloc(2, sizeof(char *), timeout_entry->command);
    os_strdup(AR_BINDIR "/block-ip.exe", timeout_entry->command[0]);
    timeout_entry->command[1] = NULL;
    os_strdup("block-ip.exe-10.0.0.1-root", timeout_entry->rkey);
    timeout_entry->time_of_addition = 123456789;
    timeout_entry->time_to_block = 10;
    OSList_AddData(timeout_list, timeout_entry);
    *state = wfd;
    return 0;
}

static int test_teardown_file(void **state) {
    wfd_t* wfd = *state;
    os_free(wfd);
    FreeTimeoutList();
    return 0;
}

/* Tests */

static void test_WinExecdRun_ok(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"block-ip\","
                                "\"executable\":\"block-ip\","
                                "\"type\":\"stateless\","
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.1\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    expect_wfopen(AR_BINDIR "/block-ip.exe", "r", (FILE *)1);
    expect_fclose((FILE *)1, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Executing command '" AR_BINDIR "/block-ip.exe {"
                                                                                        "\"wazuh\":{"
                                                                                            "\"active_response\":{"
                                                                                                "\"name\":\"block-ip\","
                                                                                                "\"executable\":\"block-ip\","
                                                                                                "\"type\":\"stateless\","
                                                                                                "\"location\":\"agent\","
                                                                                                "\"agent_id\":\"001\""
                                                                                            "}"
                                                                                        "},"
                                                                                        "\"event\":{"
                                                                                            "\"original\":\"Test event\","
                                                                                            "\"kind\":\"event\""
                                                                                        "},"
                                                                                        "\"source\":{"
                                                                                            "\"ip\":\"10.0.0.1\""
                                                                                        "},"
                                                                                        "\"user\":{"
                                                                                            "\"name\":\"root\""
                                                                                        "},"
                                                                                        "\"command\":\"enable\""
                                                                                    "}'");

    will_return(__wrap_wpopenv, wfd);

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                        "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateless\","
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                    "\"source\":{"
                                                        "\"ip\":\"10.0.0.1\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"enable\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    expect_value(wrap_fgets, __stream, wfd->file_out);
    will_return(wrap_fgets, "{"
                                  "\"version\":1,"
                                  "\"origin\":{"
                                      "\"name\":\"block-ip\","
                                      "\"module\":\"active-response\""
                                  "},"
                                  "\"command\":\"check_keys\","
                                  "\"parameters\":{"
                                      "\"keys\":[\"10.0.0.1\", \"root\"]"
                                  "}"
                              "}\n");

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                        "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateless\","
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                    "\"source\":{"
                                                        "\"ip\":\"10.0.0.1\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"continue\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    will_return(__wrap_wpclose, 0);

    ExecdRun(message);
}

static void test_WinExecdRun_ar_reports_failure(void **state) {
    wfd_t * wfd = *state;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"block-ip\","
                                "\"executable\":\"block-ip\","
                                "\"type\":\"stateless\","
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.1\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    expect_wfopen(AR_BINDIR "/block-ip.exe", "r", (FILE *)1);
    expect_fclose((FILE *)1, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Executing command '" AR_BINDIR "/block-ip.exe {"
                                                                                        "\"wazuh\":{"
                                                                                            "\"active_response\":{"
                                                                                                "\"name\":\"block-ip\","
                                                                                                "\"executable\":\"block-ip\","
                                                                                                "\"type\":\"stateless\","
                                                                                                "\"location\":\"agent\","
                                                                                                "\"agent_id\":\"001\""
                                                                                            "}"
                                                                                        "},"
                                                                                        "\"event\":{"
                                                                                            "\"original\":\"Test event\","
                                                                                            "\"kind\":\"event\""
                                                                                        "},"
                                                                                        "\"source\":{"
                                                                                            "\"ip\":\"10.0.0.1\""
                                                                                        "},"
                                                                                        "\"user\":{"
                                                                                            "\"name\":\"root\""
                                                                                        "},"
                                                                                        "\"command\":\"enable\""
                                                                                    "}'");

    will_return(__wrap_wpopenv, wfd);

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                        "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateless\","
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                    "\"source\":{"
                                                        "\"ip\":\"10.0.0.1\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"enable\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    expect_value(wrap_fgets, __stream, wfd->file_out);
    will_return(wrap_fgets, "{"
                                  "\"version\":1,"
                                  "\"origin\":{"
                                      "\"name\":\"block-ip\","
                                      "\"module\":\"active-response\""
                                  "},"
                                  "\"command\":\"check_keys\","
                                  "\"parameters\":{"
                                      "\"keys\":[\"10.0.0.1\", \"root\"]"
                                  "}"
                              "}\n");

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                        "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateless\","
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                    "\"source\":{"
                                                        "\"ip\":\"10.0.0.1\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"continue\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    /* On Windows, wpclose() returns the exit code directly; any nonzero value is a failure */
    expect_string(__wrap__mwarn, formatted_msg, "Active response command '" AR_BINDIR "/block-ip.exe' reported failure (exit code 3).");
    will_return(__wrap_wpclose, 3);

    ExecdRun(message);
}

static void test_WinExecdRun_timeout_not_repeated(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"block-ip\","
                                "\"executable\":\"block-ip\","
                                "\"type\":\"stateful\","
                                "\"stateful_timeout\":10,"
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.2\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    expect_wfopen(AR_BINDIR "/block-ip.exe", "r", (FILE *)1);
    expect_fclose((FILE *)1, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Executing command '" AR_BINDIR "/block-ip.exe {"
                                                                                        "\"wazuh\":{"
                                                                                            "\"active_response\":{"
                                                                                                "\"name\":\"block-ip\","
                                                                                                "\"executable\":\"block-ip\","
                                                                                                "\"type\":\"stateful\","
                                                                                                "\"stateful_timeout\":10,"
                                                                                                "\"location\":\"agent\","
                                                                                                "\"agent_id\":\"001\""
                                                                                            "}"
                                                                                        "},"
                                                                                        "\"event\":{"
                                                                                            "\"original\":\"Test event\","
                                                                                            "\"kind\":\"event\""
                                                                                        "},"
                                                                                        "\"source\":{"
                                                                                            "\"ip\":\"10.0.0.2\""
                                                                                        "},"
                                                                                        "\"user\":{"
                                                                                            "\"name\":\"root\""
                                                                                        "},"
                                                                                        "\"command\":\"enable\""
                                                                                    "}'");

    will_return(__wrap_wpopenv, wfd);

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                                    "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateful\","
                                                            "\"stateful_timeout\":10,"
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                   "\"source\":{"
                                                        "\"ip\":\"10.0.0.2\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"enable\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    expect_value(wrap_fgets, __stream, wfd->file_out);
    will_return(wrap_fgets, "{"
                                  "\"version\":1,"
                                  "\"origin\":{"
                                      "\"name\":\"block-ip\","
                                      "\"module\":\"active-response\""
                                  "},"
                                  "\"command\":\"check_keys\","
                                  "\"parameters\":{"
                                      "\"keys\":[\"10.0.0.2\", \"root\"]"
                                  "}"
                              "}\n");

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                        "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateful\","
                                                            "\"stateful_timeout\":10,"
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                    "\"source\":{"
                                                        "\"ip\":\"10.0.0.2\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"continue\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    will_return(__wrap_wpclose, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Adding command '" AR_BINDIR "/block-ip.exe {"
                                                                                        "\"wazuh\":{"
                                                                                            "\"active_response\":{"
                                                                                                "\"name\":\"block-ip\","
                                                                                                "\"executable\":\"block-ip\","
                                                                                                "\"type\":\"stateful\","
                                                                                                "\"stateful_timeout\":10,"
                                                                                                "\"location\":\"agent\","
                                                                                                "\"agent_id\":\"001\""
                                                                                            "}"
                                                                                        "},"
                                                                                        "\"event\":{"
                                                                                            "\"original\":\"Test event\","
                                                                                            "\"kind\":\"event\""
                                                                                        "},"
                                                                                        "\"source\":{"
                                                                                            "\"ip\":\"10.0.0.2\""
                                                                                        "},"
                                                                                        "\"user\":{"
                                                                                            "\"name\":\"root\""
                                                                                        "},"
                                                                                        "\"command\":\"disable\""
                                                                                    "}' to the timeout list, with a timeout of '10s'.");

    ExecdRun(message);

    // The new entry is on disk before the script is told to continue
    assert_int_equal(pending_add_calls, 1);
}

static void test_WinExecdRun_timeout_repeated(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"block-ip\","
                                "\"executable\":\"block-ip\","
                                "\"type\":\"stateful\","
                                "\"stateful_timeout\":10,"
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.1\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    expect_wfopen(AR_BINDIR "/block-ip.exe", "r", (FILE *)1);
    expect_fclose((FILE *)1, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Executing command '" AR_BINDIR "/block-ip.exe {"
                                                                                        "\"wazuh\":{"
                                                                                            "\"active_response\":{"
                                                                                                "\"name\":\"block-ip\","
                                                                                                "\"executable\":\"block-ip\","
                                                                                                "\"type\":\"stateful\","
                                                                                                "\"stateful_timeout\":10,"
                                                                                                "\"location\":\"agent\","
                                                                                                "\"agent_id\":\"001\""
                                                                                            "}"
                                                                                        "},"
                                                                                        "\"event\":{"
                                                                                            "\"original\":\"Test event\","
                                                                                            "\"kind\":\"event\""
                                                                                        "},"
                                                                                        "\"source\":{"
                                                                                            "\"ip\":\"10.0.0.1\""
                                                                                        "},"
                                                                                        "\"user\":{"
                                                                                            "\"name\":\"root\""
                                                                                        "},"
                                                                                        "\"command\":\"enable\""
                                                                                    "}'");

    will_return(__wrap_wpopenv, wfd);

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                        "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateful\","
                                                            "\"stateful_timeout\":10,"
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                    "\"source\":{"
                                                        "\"ip\":\"10.0.0.1\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"enable\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    expect_value(wrap_fgets, __stream, wfd->file_out);
    will_return(wrap_fgets, "{"
                                  "\"version\":1,"
                                  "\"origin\":{"
                                      "\"name\":\"block-ip\","
                                      "\"module\":\"active-response\""
                                  "},"
                                  "\"command\":\"check_keys\","
                                  "\"parameters\":{"
                                      "\"keys\":[\"10.0.0.1\", \"root\"]"
                                  "}"
                              "}\n");

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                        "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateful\","
                                                            "\"stateful_timeout\":10,"
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                    "\"source\":{"
                                                        "\"ip\":\"10.0.0.1\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"abort\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    will_return(__wrap_wpclose, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Command already received, updating time of addition to now.");

    ExecdRun(message);

    // The restarted countdown is on disk too
    assert_int_equal(pending_add_calls, 1);
}

static void test_WinExecdRun_wpopenv_err(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"block-ip\","
                                "\"executable\":\"block-ip\","
                                "\"type\":\"stateless\","
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.1\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    expect_wfopen(AR_BINDIR "/block-ip.exe", "r", (FILE *)1);
    expect_fclose((FILE *)1, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Executing command '" AR_BINDIR "/block-ip.exe {"
                                                                                            "\"wazuh\":{"
                                                                                                "\"active_response\":{"
                                                                                                    "\"name\":\"block-ip\","
                                                                                                    "\"executable\":\"block-ip\","
                                                                                                    "\"type\":\"stateless\","
                                                                                                    "\"location\":\"agent\","
                                                                                                    "\"agent_id\":\"001\""
                                                                                                "}"
                                                                                            "},"
                                                                                            "\"event\":{"
                                                                                                "\"original\":\"Test event\","
                                                                                                "\"kind\":\"event\""
                                                                                            "},"
                                                                                            "\"source\":{"
                                                                                            "\"ip\":\"10.0.0.1\""
                                                                                        "},"
                                                                                        "\"user\":{"
                                                                                            "\"name\":\"root\""
                                                                                        "},"
                                                                                            "\"command\":\"enable\""
                                                                                        "}'");

    will_return(__wrap_wpopenv, NULL);

    expect_string(__wrap__merror, formatted_msg, "(1317): Could not launch command Success (0)");

    ExecdRun(message);
}

static void test_WinExecdRun_fgets_err(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"block-ip\","
                                "\"executable\":\"block-ip\","
                                "\"type\":\"stateless\","
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.1\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    expect_wfopen(AR_BINDIR "/block-ip.exe", "r", (FILE *)1);
    expect_fclose((FILE *)1, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Executing command '" AR_BINDIR "/block-ip.exe {"
                                                                                        "\"wazuh\":{"
                                                                                            "\"active_response\":{"
                                                                                                "\"name\":\"block-ip\","
                                                                                                "\"executable\":\"block-ip\","
                                                                                                "\"type\":\"stateless\","
                                                                                                "\"location\":\"agent\","
                                                                                                "\"agent_id\":\"001\""
                                                                                            "}"
                                                                                        "},"
                                                                                        "\"event\":{"
                                                                                            "\"original\":\"Test event\","
                                                                                            "\"kind\":\"event\""
                                                                                        "},"
                                                                                        "\"source\":{"
                                                                                            "\"ip\":\"10.0.0.1\""
                                                                                        "},"
                                                                                        "\"user\":{"
                                                                                            "\"name\":\"root\""
                                                                                        "},"
                                                                                        "\"command\":\"enable\""
                                                                                    "}'");

    will_return(__wrap_wpopenv, wfd);

    expect_value(wrap_fprintf, __stream, wfd->file_in);
    expect_string(wrap_fprintf, formatted_msg, "{"
                                                    "\"wazuh\":{"
                                                        "\"active_response\":{"
                                                            "\"name\":\"block-ip\","
                                                            "\"executable\":\"block-ip\","
                                                            "\"type\":\"stateless\","
                                                            "\"location\":\"agent\","
                                                            "\"agent_id\":\"001\""
                                                        "}"
                                                    "},"
                                                    "\"event\":{"
                                                        "\"original\":\"Test event\","
                                                        "\"kind\":\"event\""
                                                    "},"
                                                    "\"source\":{"
                                                        "\"ip\":\"10.0.0.1\""
                                                    "},"
                                                    "\"user\":{"
                                                        "\"name\":\"root\""
                                                    "},"
                                                    "\"command\":\"enable\""
                                                "}\n");
    will_return(wrap_fprintf, 0);

    expect_value(wrap_fgets, __stream, wfd->file_out);
    will_return(wrap_fgets, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Active response won't be added to timeout list. Message not received with alert keys from script '" AR_BINDIR "/block-ip.exe'");

    will_return(__wrap_wpclose, 0);

    ExecdRun(message);
}

static void test_WinExecdRun_get_command_err(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"block-ip\","
                                "\"executable\":\"block-ip\","
                                "\"type\":\"stateless\","
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.1\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    expect_wfopen(AR_BINDIR "/block-ip.exe", "r", NULL);

    expect_string(__wrap__merror, formatted_msg, "(1311): Invalid command name 'block-ip' provided.");

    ExecdRun(message);
}

static void test_WinExecdRun_custom_ar_no_extension_appends_exe(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"custom-ar\","
                                "\"executable\":\"custom-ar\","
                                "\"type\":\"stateless\","
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.1\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    /* A custom AR name with no extension should still get '.exe' appended, just like block-ip */
    expect_wfopen(AR_BINDIR "/custom-ar.exe", "r", NULL);

    expect_string(__wrap__merror, formatted_msg, "(1311): Invalid command name 'custom-ar' provided.");

    ExecdRun(message);
}

static void test_WinExecdRun_custom_ar_with_extension_not_duplicated(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{"
                        "\"wazuh\":{"
                            "\"active_response\":{"
                                "\"name\":\"custom-ar\","
                                "\"executable\":\"custom-ar.bat\","
                                "\"type\":\"stateless\","
                                "\"location\":\"agent\","
                                "\"agent_id\":\"001\""
                            "}"
                        "},"
                        "\"event\":{"
                            "\"original\":\"Test event\","
                            "\"kind\":\"event\""
                        "},"
                        "\"source\":{"
                            "\"ip\":\"10.0.0.1\""
                        "},"
                        "\"user\":{"
                            "\"name\":\"root\""
                        "}"
                    "}";

    /* A custom AR name that already has a non-.exe extension must not be suffixed again */
    expect_wfopen(AR_BINDIR "/custom-ar.bat", "r", NULL);

    expect_string(__wrap__merror, formatted_msg, "(1311): Invalid command name 'custom-ar.bat' provided.");

    ExecdRun(message);
}

static void test_WinExecdRun_get_name_err(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "{}";
    int timeout = 0;

    expect_string(__wrap__merror, formatted_msg, "(1316): Invalid AR command: '{}'");

    ExecdRun(message);
}

static void test_WinExecdRun_json_err(void **state) {
    wfd_t * wfd = *state;
    int queue = 1;
    int now = 123456789;
    char *message = "unknown";
    int timeout = 0;

    expect_string(__wrap__merror, formatted_msg, "(1315): Invalid JSON message: 'unknown'");

    ExecdRun(message);
}

static void test_WinExecdRun_allowlisted_source(void **state) {
    char *message = "{\"wazuh\":{\"active_response\":{\"name\":\"block-ip\",\"executable\":\"block-ip\","
                    "\"type\":\"stateless\",\"location\":\"local\"}},\"source\":{\"ip\":\"::ffff:172.30.68.10\"}}";

    os_calloc(2, sizeof(char *), ar_manager_hosts);
    os_strdup("172.30.68.10", ar_manager_hosts[0]);

    assert_true(ar_source_allowlisted("172.30.68.10"));
    assert_false(ar_source_allowlisted("172.30.68.11"));

    // No wfopen/wpopenv expectations: the executable must not run.
    expect_string(__wrap__mwarn, formatted_msg, "Active response 'block-ip' not executed: source.ip "
                                                "'::ffff:172.30.68.10' is the manager or in the allowlist.");

    ExecdRun(message);

    free_strarray(ar_manager_hosts);
    ar_manager_hosts = NULL;
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_WinExecdRun_ok, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_ar_reports_failure, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_timeout_not_repeated, test_setup_file_timeout, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_timeout_repeated, test_setup_file_timeout, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_wpopenv_err, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_fgets_err, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_get_command_err, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_custom_ar_no_extension_appends_exe, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_allowlisted_source, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_custom_ar_with_extension_not_duplicated, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_get_name_err, test_setup_file, test_teardown_file),
        cmocka_unit_test_setup_teardown(test_WinExecdRun_json_err, test_setup_file, test_teardown_file),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
