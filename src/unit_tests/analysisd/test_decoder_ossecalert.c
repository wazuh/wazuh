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
#include "../analysisd/eventinfo.h"
#include "../analysisd/rules.h"
#include "../analysisd/decoders/plugin_decoders.h"

#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

#define KNOWN_ID        "5715"
#define UNKNOWN_ID     "99999"
#define SYSLOG_TS      "Dec 29 10:00:01"
#define ORIGINAL_EVENT "Dec 29 09:59:59 web sshd[1]: Accepted password for root"

/* An alert as logcollector forwards it, after the "ossec: " tag. */
#define ALERT(id) "Alert Level: 5; Rule: " id " - sshd authentication success.; Location: (web) any->/var/log/auth.log;"
#define ALERT_FULL ALERT(KNOWN_ID) " srcip: 10.0.0.9; user: root;  " ORIGINAL_EVENT

typedef struct {
    Eventinfo *lf;
    OSHash *rules;
    RuleInfo rule;
    char *buffer;       /* The block OS_CleanMSG allocated for full_log */
    size_t buffer_size;
} test_data_t;

static int test_setup(void **state) {
    test_data_t *data;
    os_calloc(1, sizeof(test_data_t), data);
    os_calloc(1, sizeof(Eventinfo), data->lf);
    os_calloc(1, sizeof(OSDecoderInfo), data->lf->decoder_info);

    data->rules = OSHash_Create();
    assert_non_null(data->rules);
    assert_int_equal(OSHash_Add(data->rules, KNOWN_ID, &data->rule), 2);

    *state = data;
    return OS_SUCCESS;
}

static int test_teardown(void **state) {
    test_data_t *data = *state;
    Eventinfo *lf = data->lf;

    os_free(lf->full_log);
    os_free(lf->location);
    os_free(lf->agent_id);
    os_free(lf->hostname);
    os_free(lf->srcip);
    os_free(lf->dstuser);
    os_free(lf->decoder_info);
    os_free(lf);
    OSHash_Free(data->rules);
    os_free(data);

    return OS_SUCCESS;
}

/* Run the predecoder on a local syslog line and remember the block it allocated. */
static void predecode(test_data_t *data, const char *line) {
    char *msg;
    const size_t size = strlen(line) + sizeof("1:/var/log/syslog:");

    os_calloc(size, sizeof(char), msg);
    snprintf(msg, size, "1:/var/log/syslog:%s", line);

    assert_int_equal(OS_CleanMSG(msg, data->lf), 0);
    os_free(msg);

    data->buffer = data->lf->full_log;
    data->buffer_size = 2 * (strlen(line) + 1) + 1;
}

static bool in_buffer(const test_data_t *data, const char *ptr) {
    return ptr >= data->buffer && ptr < data->buffer + data->buffer_size;
}

/* The decoder replaced the log with the original event: nothing may still point to the block it freed. */
static void assert_log_replaced(const test_data_t *data) {
    const Eventinfo *lf = data->lf;

    assert_ptr_equal(lf->generated_rule, &data->rule);
    assert_string_equal(lf->full_log, ORIGINAL_EVENT);
    assert_ptr_equal(lf->log, lf->full_log);
    assert_null(lf->program_name);
    assert_null(lf->dec_timestamp);
}

/* The decoder gave up before replacing the log: the predecoder fields must be left as they were. */
static void assert_log_kept(const test_data_t *data) {
    const Eventinfo *lf = data->lf;

    assert_null(lf->generated_rule);
    assert_ptr_equal(lf->full_log, data->buffer);
    assert_true(in_buffer(data, lf->log));
    assert_true(in_buffer(data, lf->program_name));
    assert_string_equal(lf->program_name, "ossec");
    assert_true(in_buffer(data, lf->dec_timestamp));
    assert_string_equal(lf->dec_timestamp, SYSLOG_TS);
}

/* Predecode "<timestamp> host ossec: <payload>" and run the decoder on it. */
static void decode_syslog_payload(test_data_t *data, const char *payload) {
    char line[OS_SIZE_1024];

    snprintf(line, sizeof(line), SYSLOG_TS " host ossec: %s", payload);
    predecode(data, line);

    assert_true(in_buffer(data, data->lf->program_name));
    assert_true(in_buffer(data, data->lf->dec_timestamp));

    OSSECAlert_Decoder_Exec(data->lf, data->rules, NULL);
}

/* Log replaced: the predecoder fields pointed into the freed block */

static void test_replaced_syslog_header(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, ALERT_FULL);

    assert_log_replaced(data);
    assert_string_equal(data->lf->srcip, "10.0.0.9");
    assert_string_equal(data->lf->dstuser, "root");
    assert_string_equal(data->lf->location, "/var/log/syslog|(web) any->/var/log/auth.log");
}

static void test_replaced_syslog_header_no_extra_fields(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, ALERT(KNOWN_ID) "  " ORIGINAL_EVENT);

    assert_log_replaced(data);
    assert_null(data->lf->srcip);
    assert_null(data->lf->dstuser);
}

/* Syslog line without hostname: the program name is taken from the hostname position. */
static void test_replaced_syslog_header_no_hostname(void **state) {
    test_data_t *data = *state;

    predecode(data, SYSLOG_TS " ossec: " ALERT_FULL);
    assert_true(in_buffer(data, data->lf->program_name));
    assert_string_equal(data->lf->program_name, "ossec");
    assert_true(in_buffer(data, data->lf->dec_timestamp));

    OSSECAlert_Decoder_Exec(data->lf, data->rules, NULL);

    assert_log_replaced(data);
}

/* A timestamp format with no program name: only the timestamp points into the block. */
static void test_replaced_timestamp_only(void **state) {
    test_data_t *data = *state;

    predecode(data, "01/28-09:13:16.240702  ossec: " ALERT_FULL);
    assert_null(data->lf->program_name);
    assert_true(in_buffer(data, data->lf->dec_timestamp));
    assert_string_equal(data->lf->log, "ossec: " ALERT_FULL);

    OSSECAlert_Decoder_Exec(data->lf, data->rules, NULL);

    assert_log_replaced(data);
}

/* Log kept: every early return leaves the block alive */

static void test_kept_not_an_alert(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Agent started: 'web->any'.");

    assert_log_kept(data);
}

static void test_kept_no_level_separator(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5");

    assert_log_kept(data);
}

static void test_kept_no_rule_field(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule");

    assert_log_kept(data);
}

static void test_kept_no_space_before_rule_id(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule:" KNOWN_ID " - x; Location: y;  " ORIGINAL_EVENT);

    assert_log_kept(data);
}

static void test_kept_unterminated_rule_id(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID);

    assert_log_kept(data);
}

static void test_kept_unknown_rule(void **state) {
    test_data_t *data = *state;

    /* The warning prints the log cut at the end of the rule id. */
    expect_string(__wrap__mwarn, formatted_msg,
                  "Rule id '" UNKNOWN_ID "' not found internally: Alert Level: 5; Rule: " UNKNOWN_ID);

    decode_syslog_payload(data, ALERT(UNKNOWN_ID) "  " ORIGINAL_EVENT);

    assert_log_kept(data);
}

static void test_kept_no_description_separator(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID " - x");

    assert_log_kept(data);
}

static void test_kept_no_location(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID " - x; srcip: 10.0.0.9;  " ORIGINAL_EVENT);

    assert_log_kept(data);
}

static void test_kept_unterminated_location(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID " - x; Location: y");

    assert_log_kept(data);
}

static void test_kept_unterminated_extra_field(void **state) {
    test_data_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID " - x; Location: y; srcip: 10.0.0.9");

    assert_log_kept(data);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_replaced_syslog_header, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_replaced_syslog_header_no_extra_fields, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_replaced_syslog_header_no_hostname, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_replaced_timestamp_only, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_not_an_alert, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_no_level_separator, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_no_rule_field, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_no_space_before_rule_id, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_unterminated_rule_id, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_unknown_rule, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_no_description_separator, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_no_location, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_unterminated_location, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_kept_unterminated_extra_field, test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
