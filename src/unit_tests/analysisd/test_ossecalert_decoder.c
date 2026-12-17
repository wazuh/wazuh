/*
 * Copyright (C) 2026, Wazuh Inc.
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

#include "../../analysisd/cleanevent.h"
#include "../../analysisd/eventinfo.h"
#include "../../analysisd/config.h"
#include "../../analysisd/decoders/plugin_decoders.h"
#include "../../headers/hash_op.h"

#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

#define TRACKED_MAX 64

/* Allocation tracking, used to detect values that the decoder replaces without releasing */

static void * tracked[TRACKED_MAX];
static int tracked_released[TRACKED_MAX];
static int tracked_count = 0;
static int tracking = 0;

extern char * __real_strdup(const char *s);
extern void __real_free(void *ptr);

char * __wrap_strdup(const char *s) {
    char * ptr = __real_strdup(s);

    if (tracking && ptr != NULL && tracked_count < TRACKED_MAX) {
        tracked[tracked_count] = ptr;
        tracked_released[tracked_count] = 0;
        tracked_count++;
    }

    return ptr;
}

void __wrap_free(void *ptr) {
    for (int i = 0; i < tracked_count; i++) {
        if (tracked[i] == ptr) {
            tracked_released[i] = 1;
        }
    }

    __real_free(ptr);
}

static void tracking_reset(void) {
    tracked_count = 0;
    tracking = 0;
}

static int pending(void) {
    int count = 0;

    for (int i = 0; i < tracked_count; i++) {
        if (!tracked_released[i]) {
            count++;
        }
    }

    return count;
}

/* Setup / teardown */

static OSDecoderInfo decoder_info;
static RuleInfo rule;
static OSHash *rules_hash;

static int setup_group(void **state) {
    (void) state;

    memset(&Config, 0, sizeof(Config));
    memset(&decoder_info, 0, sizeof(decoder_info));
    decoder_info.name = "ossec";
    memset(&rule, 0, sizeof(rule));
    rule.sigid = 5710;

    rules_hash = OSHash_Create();
    assert_non_null(rules_hash);
    assert_int_equal(OSHash_Add(rules_hash, "5710", &rule), 2);

    return 0;
}

static int teardown_group(void **state) {
    (void) state;
    OSHash_Free(rules_hash);
    return 0;
}

static int setup_event(void **state) {
    tracking_reset();

    Eventinfo * lf = calloc(1, sizeof(Eventinfo));
    assert_non_null(lf);

    lf->decoder_info = &decoder_info;
    lf->location = strdup("(agent) any->/var/log/messages");
    assert_non_null(lf->location);

    *state = lf;

    return 0;
}

static int teardown_event(void **state) {
    Eventinfo * lf = *state;

    if (lf != NULL) {
        free(lf->location);
        free(lf->hostname);
        free(lf->full_log);
        free(lf->srcip);
        free(lf->dstuser);
        free(lf);
        *state = NULL;
    }

    tracking_reset();

    return 0;
}

/* Runs the decoder over a copy of the line, as analysisd does with the event log */
static void decode(Eventinfo *lf, const char *line) {
    lf->full_log = strdup(line);
    assert_non_null(lf->full_log);
    lf->log = lf->full_log;

    tracking = 1;
    OSSECAlert_Decoder_Exec(lf, rules_hash, NULL);
    tracking = 0;
}

/* Tests */

static void test_OSSECAlert_Decoder_Exec_single_fields(void **state) {
    Eventinfo * lf = *state;

    decode(lf, "ossec: Alert Level: 10; Rule: 5710 - Login attempt; Location: host->/var/log/secure;"
               " srcip: 192.168.1.10; user: root;  sshd: Invalid user");

    assert_ptr_equal(lf->generated_rule, &rule);
    assert_string_equal(lf->srcip, "192.168.1.10");
    assert_string_equal(lf->dstuser, "root");
    assert_string_equal(lf->location, "(agent) any->/var/log/messages|host->/var/log/secure");
    assert_string_equal(lf->hostname, lf->location);
    assert_string_equal(lf->full_log, "sshd: Invalid user");
    assert_ptr_equal(lf->log, lf->full_log);

    /* location, hostname, srcip, dstuser and full_log */
    assert_int_equal(pending(), 5);
}

static void test_OSSECAlert_Decoder_Exec_repeated_fields_keep_last(void **state) {
    Eventinfo * lf = *state;

    decode(lf, "ossec: Alert Level: 10; Rule: 5710 - Login attempt; Location: host->/var/log/secure;"
               " srcip: 10.0.0.1; user: alice; srcip: 10.0.0.2; user: bob; srcip: 10.0.0.3;  sshd: Invalid user");

    assert_string_equal(lf->srcip, "10.0.0.3");
    assert_string_equal(lf->dstuser, "bob");
    assert_string_equal(lf->full_log, "sshd: Invalid user");

    /* Five values allocated for srcip and dstuser, plus location, hostname and full_log */
    assert_int_equal(tracked_count, 8);
    /* Only the surviving srcip and dstuser must still be held */
    assert_int_equal(pending(), 5);
}

static void test_OSSECAlert_Decoder_Exec_repeated_empty_fields_keep_one_copy(void **state) {
    Eventinfo * lf = *state;
    char line[1024] = "Alert Level: 3; Rule: 5710 - Login attempt; Location: host->/var/log/secure;";

    for (int i = 0; i < 20; i++) {
        strcat(line, " srcip: ; user: ;");
    }
    strcat(line, "  sshd: message");

    decode(lf, line);

    assert_string_equal(lf->srcip, "");
    assert_string_equal(lf->dstuser, "");
    assert_string_equal(lf->full_log, "sshd: message");

    /* 40 values for srcip and dstuser, plus location, hostname and full_log */
    assert_int_equal(tracked_count, 43);
    assert_int_equal(pending(), 5);
}

static void test_OSSECAlert_Decoder_Exec_event_values_are_replaced(void **state) {
    Eventinfo * lf = *state;

    /* Values set before the decoder runs, e.g. by a previous decoding stage */
    lf->srcip = strdup("172.16.0.1");
    lf->dstuser = strdup("nobody");
    assert_non_null(lf->srcip);
    assert_non_null(lf->dstuser);

    char * previous_srcip = lf->srcip;
    char * previous_dstuser = lf->dstuser;
    tracked[0] = previous_srcip;
    tracked[1] = previous_dstuser;
    tracked_released[0] = tracked_released[1] = 0;
    tracked_count = 2;

    decode(lf, "ossec: Alert Level: 10; Rule: 5710 - Login attempt; Location: host->/var/log/secure;"
               " srcip: 192.168.1.10; user: root;  sshd: Invalid user");

    assert_true(tracked_released[0]);
    assert_true(tracked_released[1]);
    assert_string_equal(lf->srcip, "192.168.1.10");
    assert_string_equal(lf->dstuser, "root");
    assert_int_equal(pending(), 5);
}

/* Predecoder fields: the decoder runs on an event that OS_CleanMSG() predecoded */

#define KNOWN_ID        "5710"
#define UNKNOWN_ID     "99999"
#define SYSLOG_TS      "Dec 29 10:00:01"
#define ORIGINAL_EVENT "Dec 29 09:59:59 web sshd[1]: Accepted password for root"

/* An alert as logcollector forwards it, after the "ossec: " tag. */
#define ALERT(id) "Alert Level: 5; Rule: " id " - sshd authentication success.; Location: (web) any->/var/log/auth.log;"
#define ALERT_FULL ALERT(KNOWN_ID) " srcip: 10.0.0.9; user: root;  " ORIGINAL_EVENT

typedef struct {
    Eventinfo *lf;
    char *buffer;       /* The block OS_CleanMSG allocated for full_log */
    size_t buffer_size;
} predecoded_t;

static int setup_predecoded(void **state) {
    predecoded_t *data;

    tracking_reset();

    os_calloc(1, sizeof(predecoded_t), data);
    os_calloc(1, sizeof(Eventinfo), data->lf);
    data->lf->decoder_info = &decoder_info;

    *state = data;
    return 0;
}

static int teardown_predecoded(void **state) {
    predecoded_t *data = *state;
    Eventinfo *lf = data->lf;

    os_free(lf->full_log);
    os_free(lf->location);
    os_free(lf->agent_id);
    os_free(lf->hostname);
    os_free(lf->srcip);
    os_free(lf->dstuser);
    os_free(lf);
    os_free(data);

    tracking_reset();

    return 0;
}

/* Run the predecoder on a local syslog line and remember the block it allocated. */
static void predecode(predecoded_t *data, const char *line) {
    char *msg;
    const size_t size = strlen(line) + sizeof("1:/var/log/syslog:");

    os_calloc(size, sizeof(char), msg);
    snprintf(msg, size, "1:/var/log/syslog:%s", line);

    assert_int_equal(OS_CleanMSG(msg, data->lf), 0);
    os_free(msg);

    data->buffer = data->lf->full_log;
    data->buffer_size = 2 * (strlen(line) + 1) + 1;
}

static bool in_buffer(const predecoded_t *data, const char *ptr) {
    return ptr >= data->buffer && ptr < data->buffer + data->buffer_size;
}

/* The decoder replaced the log with the original event: nothing may still point to the block it freed. */
static void assert_log_replaced(const predecoded_t *data) {
    const Eventinfo *lf = data->lf;

    assert_ptr_equal(lf->generated_rule, &rule);
    assert_string_equal(lf->full_log, ORIGINAL_EVENT);
    assert_ptr_equal(lf->log, lf->full_log);
    assert_null(lf->program_name);
    assert_null(lf->dec_timestamp);
}

/* The decoder gave up before replacing the log: the predecoder fields must be left as they were. */
static void assert_log_kept(const predecoded_t *data) {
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
static void decode_syslog_payload(predecoded_t *data, const char *payload) {
    char line[OS_SIZE_1024];

    snprintf(line, sizeof(line), SYSLOG_TS " host ossec: %s", payload);
    predecode(data, line);

    assert_true(in_buffer(data, data->lf->program_name));
    assert_true(in_buffer(data, data->lf->dec_timestamp));

    OSSECAlert_Decoder_Exec(data->lf, rules_hash, NULL);
}

/* Log replaced: the predecoder fields pointed into the freed block */

static void test_OSSECAlert_Decoder_Exec_replaced_syslog_header(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, ALERT_FULL);

    assert_log_replaced(data);
    assert_string_equal(data->lf->location, "/var/log/syslog|(web) any->/var/log/auth.log");
}

static void test_OSSECAlert_Decoder_Exec_replaced_syslog_header_no_extra_fields(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, ALERT(KNOWN_ID) "  " ORIGINAL_EVENT);

    assert_log_replaced(data);
    assert_null(data->lf->srcip);
    assert_null(data->lf->dstuser);
}

/* Syslog line without hostname: the program name is taken from the hostname position. */
static void test_OSSECAlert_Decoder_Exec_replaced_syslog_header_no_hostname(void **state) {
    predecoded_t *data = *state;

    predecode(data, SYSLOG_TS " ossec: " ALERT_FULL);
    assert_true(in_buffer(data, data->lf->program_name));
    assert_string_equal(data->lf->program_name, "ossec");
    assert_true(in_buffer(data, data->lf->dec_timestamp));

    OSSECAlert_Decoder_Exec(data->lf, rules_hash, NULL);

    assert_log_replaced(data);
}

/* A timestamp format with no program name: only the timestamp points into the block. */
static void test_OSSECAlert_Decoder_Exec_replaced_timestamp_only(void **state) {
    predecoded_t *data = *state;

    predecode(data, "01/28-09:13:16.240702  ossec: " ALERT_FULL);
    assert_null(data->lf->program_name);
    assert_true(in_buffer(data, data->lf->dec_timestamp));
    assert_string_equal(data->lf->log, "ossec: " ALERT_FULL);

    OSSECAlert_Decoder_Exec(data->lf, rules_hash, NULL);

    assert_log_replaced(data);
}

/* Log kept: every early return leaves the block alive */

static void test_OSSECAlert_Decoder_Exec_kept_not_an_alert(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Agent started: 'web->any'.");

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_no_level_separator(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5");

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_no_rule_field(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule");

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_no_space_before_rule_id(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule:" KNOWN_ID " - x; Location: y;  " ORIGINAL_EVENT);

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_unterminated_rule_id(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID);

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_unknown_rule(void **state) {
    predecoded_t *data = *state;

    /* The warning prints the log cut at the end of the rule id. */
    expect_string(__wrap__mwarn, formatted_msg,
                  "Rule id '" UNKNOWN_ID "' not found internally: Alert Level: 5; Rule: " UNKNOWN_ID);

    decode_syslog_payload(data, ALERT(UNKNOWN_ID) "  " ORIGINAL_EVENT);

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_no_description_separator(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID " - x");

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_no_location(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID " - x; srcip: 10.0.0.9;  " ORIGINAL_EVENT);

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_unterminated_location(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID " - x; Location: y");

    assert_log_kept(data);
}

static void test_OSSECAlert_Decoder_Exec_kept_unterminated_extra_field(void **state) {
    predecoded_t *data = *state;

    decode_syslog_payload(data, "Alert Level: 5; Rule: " KNOWN_ID " - x; Location: y; srcip: 10.0.0.9");

    assert_log_kept(data);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_single_fields, setup_event, teardown_event),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_repeated_fields_keep_last, setup_event, teardown_event),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_repeated_empty_fields_keep_one_copy, setup_event, teardown_event),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_event_values_are_replaced, setup_event, teardown_event),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_replaced_syslog_header, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_replaced_syslog_header_no_extra_fields, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_replaced_syslog_header_no_hostname, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_replaced_timestamp_only, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_not_an_alert, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_no_level_separator, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_no_rule_field, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_no_space_before_rule_id, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_unterminated_rule_id, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_unknown_rule, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_no_description_separator, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_no_location, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_unterminated_location, setup_predecoded, teardown_predecoded),
        cmocka_unit_test_setup_teardown(test_OSSECAlert_Decoder_Exec_kept_unterminated_extra_field, setup_predecoded, teardown_predecoded),
    };

    return cmocka_run_group_tests(tests, setup_group, teardown_group);
}
