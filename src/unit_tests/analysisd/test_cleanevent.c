/*
 * Copyright (C) 2015, Wazuh Inc.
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
#include <stdint.h>
#include <string.h>

#include "../analysisd/cleanevent.h"

#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

static int test_setup(void **state) {
    Eventinfo *lf = NULL;
    os_calloc(1, sizeof(Eventinfo), lf);
    *state = lf;

    return OS_SUCCESS;
}

static int test_teardown(void **state) {
    Eventinfo *lf = (Eventinfo *)*state;
    os_free(lf->full_log);
    os_free(lf->location);
    os_free(lf->location);
    os_free(lf->agent_id);
    os_free(lf->hostname);
    os_free(lf);

    return OS_SUCCESS;
}

/* lf->log must stay inside the copy of the line it parses: between its first byte and its terminator. */
static void assert_log_in_bounds(const Eventinfo *lf) {
    const size_t len = strlen(lf->full_log);
    const char *log_begin = lf->full_log + len + 1;
    const char *log_end = log_begin + len;

    assert_non_null(lf->log);
    assert_in_range((uintptr_t)lf->log, (uintptr_t)log_begin, (uintptr_t)log_end);
}

/* Parse a local syslog line and check the text left after the [ID ...] tag. A NULL program_name is not checked. */
static void check_id_tag(Eventinfo *lf, const char *line, const char *program_name, const char *expected_log) {
    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "1:/var/log/syslog:%s", line);

    int value = OS_CleanMSG(msg, lf);

    os_free(msg);

    assert_int_equal(value, 0);
    assert_string_equal(lf->full_log, line);
    if (program_name) {
        assert_string_equal(lf->program_name, program_name);
    }
    assert_log_in_bounds(lf);
    assert_string_equal(lf->log, expected_log);
}

/* Free what OS_CleanMSG allocated in an Eventinfo created inside a test. */
static void free_event(Eventinfo *lf) {
    os_free(lf->full_log);
    os_free(lf->location);
    os_free(lf->agent_id);
    os_free(lf->hostname);
    os_free(lf);
}

/* Tests */

static void test_OS_CleanMSG_fail(void **state) {

    Eventinfo lf;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%s", "fail message");
    expect_string(__wrap__merror, formatted_msg, "(1106): String not correctly formatted.");

    int value = OS_CleanMSG(msg, &lf);

    assert_int_equal(value, -1);

    os_free(msg);
}

static void test_OS_CleanMSG_fail_short_msg(void **state) {

    Eventinfo lf;

    char *msg = NULL;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%s", "1:a");
    expect_string(__wrap__merror, formatted_msg, "(1106): String not correctly formatted.");

    int value = OS_CleanMSG(msg, &lf);

    assert_int_equal(value, -1);

    os_free(msg);
}

static void test_OS_CleanMSG_ossec_min_msg(void **state) {

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "a", "b");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->full_log, "b");
    assert_string_equal(lf->location, "a");

    os_free(msg);
}

static void test_OS_CleanMSG_ossec_arrow_msg(void **state) {

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s->%s", '5', "[015] (DESKTOP) any", "fim_registry:payload");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->full_log, "payload");
    assert_string_equal(lf->location, "(DESKTOP) any->fim_registry");

    os_free(msg);
}

static void test_OS_CleanMSG_ossec_test_msg(void **state) {

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "location test", "payload test");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->full_log, "payload test");
    assert_string_equal(lf->location, "location test");

    os_free(msg);
}

static void test_OS_CleanMSG_ossec_syslog_msg(void **state) {

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "payload test");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->full_log, "payload test");
    assert_string_equal(lf->location, "/var/log/syslog");

    os_free(msg);
}

static void test_OS_CleanMSG_syslog_ipv4_msg(void **state) {

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '2', "127.0.0.1", "payload test");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->full_log, "payload test");
    assert_string_equal(lf->location, "127.0.0.1");

    os_free(msg);
}

static void test_OS_CleanMSG_syslog_ipv6_msg(void **state) {

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '2', "0000|:0000|:0000|:0000|:0000|:0000|:0000|:0001", "payload test");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->full_log, "payload test");
    assert_string_equal(lf->location, "0000:0000:0000:0000:0000:0000:0000:0001");

    os_free(msg);
}

static void test_OS_CleanMSG_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2015 Dec 29 10:00:01 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "2015 Dec 29 10:00:01 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");
    assert_string_equal(lf->dec_timestamp, "2015 Dec 29 10:00:01");

    os_free(msg);
}

static void test_OS_CleanMSG_macos_ULS_syslog_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-21 10:16:09.404756-0700 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "2021-04-21 10:16:09.404756-0700 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");
    assert_string_equal(lf->dec_timestamp, "2021-04-21 10:16:09.404756-0700");

    os_free(msg);
}

static void test_OS_CleanMSG_proftpd_1_3_5_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2015-04-16 21:51:02,805 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "2015-04-16 21:51:02,805 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");
    assert_string_equal(lf->dec_timestamp, "2015-04-16 21:51:02,805");

    os_free(msg);
}

static void test_OS_CleanMSG_syslog_ng_isodate_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2007-06-14T15:48:55-04:00 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "2007-06-14T15:48:55-04:00 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");
    assert_string_equal(lf->dec_timestamp, "2007-06-14T15:48:55-04:00");

    os_free(msg);
}

static void test_OS_CleanMSG_rsyslog_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2009-05-22T09:36:46.214994-07:00 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "2009-05-22T09:36:46.214994-07:00 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");
    assert_string_equal(lf->dec_timestamp, "2009-05-22T09:36:46.214994-07:00");

    os_free(msg);
}

static void test_OS_CleanMSG_syslog_isodate_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2022-12-19T15:02:53.288+00:00 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "2022-12-19T15:02:53.288+00:00 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");
    assert_string_equal(lf->dec_timestamp, "2022-12-19T15:02:53.288+00:00");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_usec_offset_no_colon_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2009-05-22T09:36:46.214994-0700 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2009-05-22T09:36:46.214994-0700");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_msec_utc_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255Z wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2021-04-06T14:54:34.255Z");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_usec_utc_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255123Z wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2021-04-06T14:54:34.255123Z");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_msec_offset_no_colon_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2017-03-27T19:32:31.916+0200 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2017-03-27T19:32:31.916+0200");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_msec_no_offset_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2021-04-06T14:54:34.255");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_msec_utc_comma_separator_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255Z,61d2c86f-f9bb-456d-88c0-3529172510ac,15,0,847,30,,Ecp");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2021-04-06T14:54:34.255Z");
    assert_null(lf->program_name);
    assert_string_equal(lf->log, "61d2c86f-f9bb-456d-88c0-3529172510ac,15,0,847,30,,Ecp");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_empty_fraction_not_predecoded(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.Zx wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_null(lf->dec_timestamp);
    assert_null(lf->program_name);
    assert_string_equal(lf->log, "2021-04-06T14:54:34.Zx wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_msec_offset_hours_only_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255+02 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2021-04-06T14:54:34.255+02");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_msec_lowercase_z_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255z wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2021-04-06T14:54:34.255z");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_msec_utc_suffix_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255UTC wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2021-04-06T14:54:34.255UTC");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_msec_utc_tab_separator_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255Z\twazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->dec_timestamp, "2021-04-06T14:54:34.255Z");
    assert_string_equal(lf->hostname, "wazuh-agent01");
    assert_string_equal(lf->program_name, "AUTH");
    assert_string_equal(lf->log, "INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_offset_one_digit_not_predecoded(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255+0 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_null(lf->dec_timestamp);
    assert_null(lf->program_name);
    assert_string_equal(lf->log, "2021-04-06T14:54:34.255+0 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_offset_three_digits_not_predecoded(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255+020 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_null(lf->dec_timestamp);
    assert_null(lf->program_name);
    assert_string_equal(lf->log, "2021-04-06T14:54:34.255+020 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_offset_incomplete_minutes_not_predecoded(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.255+02:0 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_null(lf->dec_timestamp);
    assert_null(lf->program_name);
    assert_string_equal(lf->log, "2021-04-06T14:54:34.255+02:0 wazuh-agent01 AUTH:INFO sshd[223468]: LOG BODY");

    os_free(msg);
}

static void test_OS_CleanMSG_iso8601_timestamp_ends_line_not_predecoded(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "2021-04-06T14:54:34.123456789012Z");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_null(lf->dec_timestamp);
    assert_null(lf->program_name);
    assert_string_equal(lf->log, "2021-04-06T14:54:34.123456789012Z");

    os_free(msg);
}

static void test_OS_CleanMSG_apache_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/apache", "[Fri Feb 11 18:06:35 2004] [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/apache");
    assert_string_equal(lf->full_log, "[Fri Feb 11 18:06:35 2004] [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]");
    assert_string_equal(lf->dec_timestamp, "Fri Feb 11 18:06:35 2004");

    os_free(msg);
}

static void test_OS_CleanMSG_suricata_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "01/28/1979-09:13:16.240702  [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "01/28/1979-09:13:16.240702  [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]");
    assert_string_equal(lf->dec_timestamp, "01/28/1979-09:13:16.240702");

    os_free(msg);
}

static void test_OS_CleanMSG_osx_asl_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "[Time 2006.12.28 15:53:55 UTC] [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->program_name, "sshd");
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "[Time 2006.12.28 15:53:55 UTC] [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]");
    assert_null(lf->dec_timestamp);

    os_free(msg);
}

static void test_OS_CleanMSG_snort_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "01/28-09:13:16.240702  [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);

    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "01/28-09:13:16.240702  [Facility auth] [Sender sshd] [PID 483] [Message error: PAM: Authentication failure for username from 192.168.0.2] [Level 3] [UID -2] [GID -2] [Host Hostname]");
    assert_string_equal(lf->dec_timestamp, "01/28-09:13:16.240702");

    os_free(msg);
}

static void test_OS_CleanMSG_xferlog_timestamp(void **state){

    Eventinfo *lf = (Eventinfo *)*state;

    char *msg;
    os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
    snprintf(msg, OS_BUFFER_SIZE, "%c:%s:%s", '1', "/var/log/syslog", "Mon Apr 17 18:27:14 2006 1 64.160.42.130");

    int value = OS_CleanMSG(msg, lf);

    assert_int_equal(value, 0);
    assert_string_equal(lf->agent_id, "000");
    assert_string_equal(lf->location, "/var/log/syslog");
    assert_string_equal(lf->full_log, "Mon Apr 17 18:27:14 2006 1 64.160.42.130");
    assert_string_equal(lf->dec_timestamp, "Mon Apr 17 18:27:14 2006");

    os_free(msg);
}

/* [ID n facility.severity] tag: the line ends at the closing bracket */

static void test_OS_CleanMSG_id_tag_ends_line_program_pid(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_program(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_program_no_space(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd:[ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_program_pid_no_space(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]:[ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_program_pid_no_colon(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123] [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_no_hostname(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 sshd: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_aix_program(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host |auth:info sshd: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_aix_program_pid(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host |auth:info sshd[123]: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_aix_no_program(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host |auth:info [ID 123 auth.notice]", NULL, "");
}

static void test_OS_CleanMSG_id_tag_ends_line_empty_tag(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]: [ID ]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_year_timestamp(void **state) {
    check_id_tag(*state, "2015 Nov 19 10:00:00 host sshd[123]: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_proftpd_timestamp(void **state) {
    check_id_tag(*state, "2015-04-16 21:51:02,805 host sshd[123]: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_syslog_ng_timestamp(void **state) {
    check_id_tag(*state, "2007-06-14T15:48:55-04:00 host sshd[123]: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_iso8601_timestamp(void **state) {
    check_id_tag(*state, "2021-04-06T14:54:34.255Z host sshd[123]: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_macos_timestamp(void **state) {
    check_id_tag(*state, "2021-04-21 10:16:09.404756-0700 host sshd[123]: [ID 123 auth.notice]", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_ends_line_umlaut_month(void **state) {
    check_id_tag(*state, "M\xc3\xa4r 02 17:30:52 host sshd[123]: [ID 123 auth.notice]", "sshd", "");
}

/* [ID n facility.severity] tag: what follows the closing bracket */

static void test_OS_CleanMSG_id_tag_no_space_after(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]: [ID 123 auth.notice]x", "sshd", "x");
}

static void test_OS_CleanMSG_id_tag_no_space_after_long(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]: [ID 123 auth.notice]LOG BODY", "sshd", "LOG BODY");
}

static void test_OS_CleanMSG_id_tag_space_after(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]: [ID 123 auth.notice] x", "sshd", "x");
}

static void test_OS_CleanMSG_id_tag_space_ends_line(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]: [ID 123 auth.notice] ", "sshd", "");
}

static void test_OS_CleanMSG_id_tag_two_spaces_after(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]: [ID 123 auth.notice]  x", "sshd", " x");
}

/* [ID n facility.severity] tag: no closing bracket */

static void test_OS_CleanMSG_id_tag_not_closed(void **state) {
    check_id_tag(*state, "Nov 19 10:00:00 host sshd[123]: [ID 123 auth.notice", "sshd", "[ID 123 auth.notice");
}

/* Lines that end right after each token OS_CleanMSG recognises */

static void test_OS_CleanMSG_line_ends_after_token(void **state) {
    const char *lines[] = {
        /* Timestamps */
        "Dec 29 10:00:01 ",
        "Dec 29 10:00:01  ",
        "M\xc3\xa4r 02 17:30:52 ",
        "M\xc3\xa4r 02 17:30:52  ",
        "2015 Dec 29 10:00:01 ",
        "2015 Dec 29 10:00:01  ",
        "2015-04-16 21:51:02,805 ",
        "2015-04-16 21:51:02,805  ",
        "2007-06-14T15:48:55-04:00 ",
        "2007-06-14T15:48:55-04:00        ",
        "2021-04-06T14:54:34.25500000000Z ",
        "2009-05-22T09:36:46.214994-07:00 ",
        "2009-05-22T09:36:46.214994-07:00  ",
        "2021-04-21 10:16:09.404756-0700 ",
        "2021-04-21 10:16:09.404756-0700  ",
        "Mon Apr 17 18:27:14 2006 1 ",
        "Mon Apr 17 18:27:14 2006 1 6",
        "01/28-09:13:16.240702  ",
        "01/28-09:13:16.240702   ",
        "01/28/1979-09:13:16.240702 ",
        "01/28/1979-09:13:16.240702  ",
        "[Fri Feb 11 18:06:35 2004]",
        "[Fri Feb 11 18:06:35 2004] ",
        "1140804070.368                  ",
        "1140804070.368                   ",
        /* OSX ASL entries */
        "[Time 2006.12.28 15:53:55 UTC]",
        "[Time 2006.12.28 15:53:55 UTC] [",
        "[Time 2006.12.28 15:53:55 UTC] [Sender ",
        "[Time 2006.12.28 15:53:55 UTC] [Sender sshd",
        "[Time 2006.12.28 15:53:55 UTC] [Sender sshd]",
        "[Time 2006.12.28 15:53:55 UTC] [Message ",
        "[Time 2006.12.28 15:53:55 UTC] [Message error",
        "[Time 2006.12.28 15:53:55 UTC] [Message error]",
        "[Time 2006.12.28 15:53:55 UTC] [Host ",
        "[Time 2006.12.28 15:53:55 UTC] [Host hostname",
        "[Time 2006.12.28 15:53:55 UTC] [Host hostname]",
        /* Hostname and program name */
        "Dec 29 10:00:01 host",
        "Dec 29 10:00:01 host ",
        "Dec 29 10:00:01 host sshd",
        "Dec 29 10:00:01 host sshd:",
        "Dec 29 10:00:01 host sshd: ",
        "Dec 29 10:00:01 host sshd[",
        "Dec 29 10:00:01 host sshd[1",
        "Dec 29 10:00:01 host sshd[1]",
        "Dec 29 10:00:01 host sshd[1]:",
        "Dec 29 10:00:01 host sshd[1]: ",
        "Dec 29 10:00:01 host sshd[1] ",
        /* No hostname */
        "Dec 29 10:00:01 sshd:",
        "Dec 29 10:00:01 sshd: ",
        /* AIX */
        "Dec 29 10:00:01 host |",
        "Dec 29 10:00:01 host |a",
        "Dec 29 10:00:01 host |auth",
        "Dec 29 10:00:01 host |auth:",
        "Dec 29 10:00:01 host |auth:info",
        "Dec 29 10:00:01 host |auth:info ",
        "Dec 29 10:00:01 host |auth:info sshd",
        "Dec 29 10:00:01 host |auth:info sshd:",
        "Dec 29 10:00:01 host |auth:info sshd: ",
        "Dec 29 10:00:01 host |auth:info sshd[",
        "Dec 29 10:00:01 host |auth:info sshd[1",
        "Dec 29 10:00:01 host |auth:info sshd[1]",
        "Dec 29 10:00:01 host |auth:info sshd[1]:",
        "Dec 29 10:00:01 host |auth:info sshd[1]: ",
        /* Opening of the [ID ...] tag */
        "Dec 29 10:00:01 host sshd[1]: [",
        "Dec 29 10:00:01 host sshd[1]: [I",
        "Dec 29 10:00:01 host sshd[1]: [ID",
        "Dec 29 10:00:01 host sshd[1]: [ID ",
        "Dec 29 10:00:01 host sshd[1]: [ID 123",
        "Dec 29 10:00:01 host sshd[1]: [ID 123 ",
        "Dec 29 10:00:01 host sshd[1]: [ID 123 auth.notice",
        NULL
    };

    for (int i = 0; lines[i]; i++) {
        Eventinfo *lf;
        char *msg;

        os_calloc(1, sizeof(Eventinfo), lf);
        os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
        snprintf(msg, OS_BUFFER_SIZE, "1:/var/log/syslog:%s", lines[i]);

        int value = OS_CleanMSG(msg, lf);

        os_free(msg);

        if (value != 0) {
            fail_msg("OS_CleanMSG failed for '%s'", lines[i]);
        }

        const size_t len = strlen(lines[i]);
        const char *log_begin = lf->full_log + len + 1;

        if (strcmp(lf->full_log, lines[i]) != 0 || lf->log < log_begin || lf->log > log_begin + len) {
            fail_msg("log out of bounds for '%s'", lines[i]);
        }

        free_event(lf);
    }
}

/* Agent locations that end right after each token OS_CleanMSG recognises */

static void test_OS_CleanMSG_location_ends_after_token(void **state) {
    const struct {
        const char *input;
        const char *location;
        const char *hostname;
    } locations[] = {
        { "[015]", "", "" },
        { "[015] ", "", "" },
        { "[015] (", "(", "" },
        { "[015] (agent", "(agent", "" },
        { "[015] (agent)", "(agent)", "agent" },
        { "[015] (agent) ", "(agent) ", "agent" },
        { "[015] (agent) any", "(agent) any", "agent" },
        { "[015] (agent) any->", "(agent) any->", "agent" },
        { NULL, NULL, NULL }
    };

    for (int i = 0; locations[i].input; i++) {
        Eventinfo *lf;
        char *msg;

        os_calloc(1, sizeof(Eventinfo), lf);
        os_calloc(OS_BUFFER_SIZE, sizeof(char), msg);
        snprintf(msg, OS_BUFFER_SIZE, "1:%s:payload", locations[i].input);

        int value = OS_CleanMSG(msg, lf);

        os_free(msg);

        if (value != 0) {
            fail_msg("OS_CleanMSG failed for location '%s'", locations[i].input);
        }

        assert_string_equal(lf->agent_id, "015");
        assert_string_equal(lf->log, "payload");
        assert_string_equal(lf->location, locations[i].location);
        assert_string_equal(lf->hostname, locations[i].hostname);

        free_event(lf);
    }
}

void test_extract_module_from_message(void ** state) {
    char message[32] = "1:/var/log/demo.log:Hello world";

    char *module = extract_module_from_message(message);

    assert_string_equal(module, "/var/log/demo.log");
}

void test_extract_module_from_message_arrow(void ** state) {
    char message[61] = "1:[001] (testing) 192.168.1.1->/var/log/demo.log:Hello world";

    char *module = extract_module_from_message(message);

    assert_string_equal(module, "/var/log/demo.log");
}

void test_extract_module_from_message_end_error(void ** state) {
    char message[32] = "1:/var/log/demo.log;Hello world";

    expect_string(__wrap__merror, formatted_msg, "(1106): String not correctly formatted.");

    char *module = extract_module_from_message(message);

    assert_null(module);
}

void test_extract_module_from_message_arrow_error(void ** state) {
    char message[61] = "1:[001] (testing) 192.168.1.1-</var/log/demo.log:Hello world";

    expect_string(__wrap__merror, formatted_msg, "(1106): String not correctly formatted.");

    char *module = extract_module_from_message(message);

    assert_null(module);
}

void test_extract_module_from_location(void ** state) {
    char *location = "/var/log/demo.log";

    const char *module = extract_module_from_location(location);

    assert_string_equal(module, "/var/log/demo.log");
}

void test_extract_module_from_location_arrow(void ** state) {
    char *location = "[001] (testing) 192.168.1.1->/var/log/demo.log";

    const char *module = extract_module_from_location(location);

    assert_string_equal(module, "/var/log/demo.log");
}

int main(void) {
    const struct CMUnitTest tests[] = {
        // Test OS_CleanMSG
        cmocka_unit_test(test_OS_CleanMSG_fail),
        cmocka_unit_test(test_OS_CleanMSG_fail_short_msg),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_ossec_min_msg, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_ossec_arrow_msg, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_ossec_test_msg, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_ossec_syslog_msg, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_syslog_ipv4_msg, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_syslog_ipv6_msg, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_syslog_isodate_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_usec_offset_no_colon_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_msec_utc_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_usec_utc_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_msec_offset_no_colon_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_msec_no_offset_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_msec_utc_comma_separator_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_empty_fraction_not_predecoded, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_msec_offset_hours_only_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_msec_lowercase_z_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_msec_utc_suffix_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_msec_utc_tab_separator_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_offset_one_digit_not_predecoded, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_offset_three_digits_not_predecoded, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_offset_incomplete_minutes_not_predecoded, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_iso8601_timestamp_ends_line_not_predecoded, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_rsyslog_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_syslog_ng_isodate_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_proftpd_1_3_5_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_macos_ULS_syslog_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_osx_asl_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_apache_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_suricata_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_snort_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_xferlog_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_program_pid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_program, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_program_no_space, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_program_pid_no_space, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_program_pid_no_colon, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_no_hostname, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_aix_program, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_aix_program_pid, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_aix_no_program, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_empty_tag, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_year_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_proftpd_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_syslog_ng_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_iso8601_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_macos_timestamp, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_ends_line_umlaut_month, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_no_space_after, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_no_space_after_long, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_space_after, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_space_ends_line, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_two_spaces_after, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_OS_CleanMSG_id_tag_not_closed, test_setup, test_teardown),
        cmocka_unit_test(test_OS_CleanMSG_line_ends_after_token),
        cmocka_unit_test(test_OS_CleanMSG_location_ends_after_token),

        // Test extract_module_from_message
        cmocka_unit_test(test_extract_module_from_message),
        cmocka_unit_test(test_extract_module_from_message_arrow),
        cmocka_unit_test(test_extract_module_from_message_end_error),
        cmocka_unit_test(test_extract_module_from_message_arrow_error),
        // Test extract_module_from_location
        cmocka_unit_test(test_extract_module_from_location),
        cmocka_unit_test(test_extract_module_from_location_arrow),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
