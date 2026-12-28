/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* Includes */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <time.h>

#include "logcollector.h"
#include "shared.h"
#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/libc/stdio_wrappers.h"
#include "../wrappers/linux/socket_wrappers.h"
#include "../wrappers/wazuh/shared/expression_wrappers.h"
#include "../wrappers/wazuh/logcollector/logcollector_wrappers.h"
#include "../wrappers/wazuh/logcollector/macos_log_wrappers.h"
#include "../wrappers/posix/signal_wrappers.h"
#include "../wrappers/linux/wait_wrappers.h"
#include "../wrappers/posix/time_wrappers.h"

/* Defines */

#define TESTING_MAXIMUM_LINES   1000

/* Prototypes */

bool w_macos_log_ctxt_restore(char * buffer, w_macos_log_ctxt_t * ctxt);
void w_macos_log_ctxt_backup(char * buffer, w_macos_log_ctxt_t * ctxt);
void w_macos_log_ctxt_clean(w_macos_log_ctxt_t * ctxt);
bool w_macos_is_log_ctxt_expired(time_t timeout, w_macos_log_ctxt_t * ctxt);
char * w_macos_log_get_last_valid_line(char * str);
bool w_macos_is_log_header(w_macos_log_config_t * macos_log_cfg, char * buffer);
bool w_macos_log_getlog(char * buffer, int length, FILE * stream, w_macos_log_config_t * macos_log_cfg);
char * w_macos_trim_full_timestamp(char *);
char * w_macos_get_last_log_timestamp(void);
bool w_macos_log_ndjson_to_syslog(char * buffer, int length, bool is_show);

/* Globals */

extern bool macos_log_ndjson;

extern w_macos_log_procceses_t * macos_processes;
extern volatile sig_atomic_t macos_log_shutdown;

extern int maximum_lines;
extern int errno;

/* Tests */

/* setup/teardown */

static int group_setup(void ** state) {

    test_mode = 1;
    return 0;
}

static int group_teardown(void ** state) {

    test_mode = 0;
    return 0;
}

static int setup_macos_log_ndjson(void ** state) {
    macos_log_ndjson = true;
    return 0;
}

static int teardown_macos_log_ndjson(void ** state) {
    macos_log_ndjson = false;
    return 0;
}

static int teardown_macos_log_shutdown(void ** state) {

    macos_log_shutdown = 0;
    return 0;
}

/* wraps */

int __wrap_isDebug() {
    return mock();
}

int __wrap_can_read() {

    return mock_type(int);
}

// todo: this function is repeated in other file
int __wrap_w_msg_hash_queues_push(void) {

    return mock_type(int);
}

/* tests */

/* w_macos_log_ctxt_restore */

void test_w_macos_log_ctxt_restore_false(void ** state) {

    w_macos_log_ctxt_t ctxt;
    ctxt.buffer[0] = '\0';

    char * buffer = NULL;

    bool ret = w_macos_log_ctxt_restore(buffer, &ctxt);
    assert_false(ret);
}

void test_w_macos_log_ctxt_restore_true(void ** state) {

    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    bool ret = w_macos_log_ctxt_restore(buffer, &ctxt);
    assert_true(ret);
}

/* w_macos_log_ctxt_backup */

void test_w_macos_log_ctxt_backup_success(void ** state) {

    w_macos_log_ctxt_t ctxt;
    char buffer[OS_MAXSTR + 1];

    buffer[OS_MAXSTR] = '\0';

    strncpy(buffer, "test\n", OS_MAXSTR);
    will_return(__wrap_time, 123456);

    w_macos_log_ctxt_backup(buffer, &ctxt);

    assert_string_equal(ctxt.buffer, "test\n");
    assert_int_equal(ctxt.timestamp, 123456);
}

/* w_macos_log_ctxt_clean */

void test_w_macos_log_ctxt_clean_success(void ** state) {

    w_macos_log_ctxt_t ctxt;

    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);
    ctxt.timestamp = 123456;


    w_macos_log_ctxt_clean(&ctxt);

    assert_int_equal(ctxt.timestamp, 0);
    assert_string_equal(ctxt.buffer, "\0");
}

/* w_macos_is_log_ctxt_expired */

void test_w_macos_is_log_ctxt_expired_true(void ** state) {

    w_macos_log_ctxt_t ctxt;
    time_t timeout = (time_t) MACOS_LOG_TIMEOUT;

    ctxt.timestamp = (time_t) 1000;

    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);
    bool ret = w_macos_is_log_ctxt_expired(timeout, &ctxt);

    assert_true(ret);
}

void test_w_macos_is_log_ctxt_expired_false(void ** state) {

    w_macos_log_ctxt_t ctxt;
    time_t timeout = (time_t) MACOS_LOG_TIMEOUT;

    ctxt.timestamp = 1000;

    // threshold timeout
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT);

    bool ret = w_macos_is_log_ctxt_expired(timeout, &ctxt);

    assert_false(ret);
}

/* w_macos_log_get_last_valid_line */

void test_w_macos_log_get_last_valid_line_str_null(void ** state) {

    char * str = NULL;

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_null(ret);
}

void test_w_macos_log_get_last_valid_line_str_empty(void ** state) {

    char * str = '\0';

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_null(ret);
}

void test_w_macos_log_get_last_valid_line_str_without_new_line(void ** state) {

    char * str = NULL;

    os_strdup("2021-04-22 12:00:00.230270-0700 test", str);

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_null(ret);
    os_free(str);
}

void test_w_macos_log_get_last_valid_line_str_with_new_line_end(void ** state) {

    char * str = NULL;

    os_strdup("2021-04-22 12:00:00.230270-0700 test\n", str);

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_null(ret);
    os_free(str);
}

void test_w_macos_log_get_last_valid_line_str_with_new_line_not_end(void ** state) {

    char * str = NULL;

    os_strdup("2021-04-22 12:00:00.230270-0700 test\n2021-04-22 12:00:00.230270-0700 test2", str);

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_string_equal(ret, "\n2021-04-22 12:00:00.230270-0700 test2");
    os_free(str);
}

void test_w_macos_log_get_last_valid_line_str_with_two_new_lines_end(void ** state) {

    char * str = NULL;

    os_strdup("2021-04-22 12:00:00.230270-0700 test\n2021-04-22 12:00:00.230270-0700 test2\n", str);

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_string_equal(ret, "\n2021-04-22 12:00:00.230270-0700 test2\n");
    os_free(str);
}

void test_w_macos_log_get_last_valid_line_str_with_two_new_lines_not_end(void ** state) {

    char * str = NULL;

    os_strdup("2021-04-22 12:00:00.230270-0700 test\n2021-04-22 12:00:00.230270-0700 test2\n2021-04-22 12:00:00.230270-0700 test3", str);

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_string_equal(ret, "\n2021-04-22 12:00:00.230270-0700 test3");
    os_free(str);
}

void test_w_macos_log_get_last_valid_line_str_with_three_new_lines_end(void ** state) {

    char * str = NULL;

    os_strdup("2021-04-22 12:00:00.230270-0700 test\n2021-04-22 12:00:00.230270-0700 test2\n2021-04-22 12:00:00.230270-0700 test3\n", str);

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_string_equal(ret, "\n2021-04-22 12:00:00.230270-0700 test3\n");
    os_free(str);
}

void test_w_macos_log_get_last_valid_line_str_with_three_new_lines_not_end(void ** state) {

    char * str = NULL;

    os_strdup("2021-04-22 12:00:00.230270-0700 test\n2021-04-22 12:00:00.230270-0700 test2\n2021-04-22 12:00:00.230270-0700 test3\n2021-04-22 12:00:00.230270-0700 test4", str);

    char * ret = w_macos_log_get_last_valid_line(str);

    assert_string_equal(ret, "\n2021-04-22 12:00:00.230270-0700 test4");
    os_free(str);
}

/* w_macos_is_log_header */

void test_w_macos_is_log_header_false(void ** state) {

    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char * buffer = NULL;
    os_strdup("test", buffer);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.log_start_regex = NULL;
    macos_log_cfg.is_header_processed = false;
    macos_log_cfg.log_error = true;

    will_return(__wrap_w_expression_match, true);
    expect_value(__wrap_w_macos_set_is_valid_data, is_valid, true);

    bool ret = w_macos_is_log_header(& macos_log_cfg, buffer);

    assert_false(ret);
    assert_false(macos_log_cfg.log_error);

    os_free(buffer);
}

void test_w_macos_is_log_header_first_event_keeps_streak(void ** state) {

    char * buffer = NULL;
    os_strdup("test", buffer);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.restart_streak = true;

    will_return(__wrap_w_expression_match, true);
    expect_value(__wrap_w_macos_set_is_valid_data, is_valid, true);

    assert_false(w_macos_is_log_header(&macos_log_cfg, buffer));

    assert_true(macos_log_cfg.is_header_processed);
    /* Only a healthy run ends the streak, see w_macos_log_check_resumed */
    assert_true(macos_log_cfg.restart_streak);

    os_free(buffer);
}

void test_w_macos_is_log_header_first_event_without_streak_logs_nothing(void ** state) {

    char * buffer = NULL;
    os_strdup("test", buffer);

    /* Agent startup or a restart outside a failure streak */
    w_macos_log_config_t macos_log_cfg = {0};

    will_return(__wrap_w_expression_match, true);
    expect_value(__wrap_w_macos_set_is_valid_data, is_valid, true);

    assert_false(w_macos_is_log_header(&macos_log_cfg, buffer));

    assert_true(macos_log_cfg.is_header_processed);
    assert_false(macos_log_cfg.restart_streak);

    os_free(buffer);
}

void test_w_macos_is_log_header_log_stream_execution_error_after_exec(void ** state) {

    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char * buffer = NULL;
    os_strdup("log: test", buffer);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.log_start_regex = NULL;
    macos_log_cfg.is_header_processed = true;
    macos_log_cfg.log_error = false;

    will_return(__wrap_w_expression_match, false);

    expect_string(__wrap__merror, formatted_msg, "(1602): Execution error 'log: test'");

    expect_value(__wrap_w_macos_set_is_valid_data, is_valid, false);

    bool ret = w_macos_is_log_header(&macos_log_cfg, buffer);

    assert_true(ret);
    assert_true(macos_log_cfg.log_error);

    os_free(buffer);
}

void test_w_macos_is_log_header_error_after_restart_keeps_valid_data(void ** state) {

    char buffer[] = "log: test";
    w_macos_log_config_t macos_log_cfg = {0};

    macos_log_cfg.restarted = true;
    will_return(__wrap_w_expression_match, false);
    expect_string(__wrap__merror, formatted_msg, "(1602): Execution error 'log: test'");

    /* No call to w_macos_set_is_valid_data() is expected */
    assert_true(w_macos_is_log_header(&macos_log_cfg, buffer));
    assert_true(macos_log_cfg.log_error);
}

void test_w_macos_is_log_header_error_in_retry_logs_debug(void ** state) {

    char buffer[] = "log: test";
    w_macos_log_config_t macos_log_cfg = {0};

    macos_log_cfg.restarted = true;
    macos_log_cfg.error_retry = true;
    will_return(__wrap_w_expression_match, false);
    expect_string(__wrap__mdebug1, formatted_msg, "(1602): Execution error 'log: test'");

    assert_true(w_macos_is_log_header(&macos_log_cfg, buffer));
    assert_true(macos_log_cfg.log_error);
}

void test_w_macos_is_log_header_log_stream_execution_error_colon(void ** state) {

    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char * buffer = NULL;
    os_strdup("log: ", buffer);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.log_start_regex = NULL;
    macos_log_cfg.is_header_processed = true;

    will_return(__wrap_w_expression_match, false);

    expect_string(__wrap__merror, formatted_msg, "(1602): Execution error 'log'");
    expect_value(__wrap_w_macos_set_is_valid_data, is_valid, false);

    bool ret = w_macos_is_log_header(& macos_log_cfg, buffer);

    assert_true(ret);

    os_free(buffer);
}

void test_w_macos_is_log_header_log_stream_execution_error_line_break(void ** state) {

    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char * buffer = NULL;
    os_strdup("log: test\n", buffer);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.log_start_regex = NULL;
    macos_log_cfg.is_header_processed = true;

    will_return(__wrap_w_expression_match, false);

    expect_string(__wrap__merror, formatted_msg, "(1602): Execution error 'log: test'");
    expect_value(__wrap_w_macos_set_is_valid_data, is_valid, false);

    bool ret = w_macos_is_log_header(& macos_log_cfg, buffer);

    assert_true(ret);

    os_free(buffer);
}

void test_w_macos_is_log_header_reading_other_log(void ** state) {

    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char * buffer = NULL;
    os_strdup("test", buffer);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.log_start_regex = NULL;
    macos_log_cfg.is_header_processed = false;

    will_return(__wrap_w_expression_match, false);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Reading other log headers or errors: 'test'.");

    bool ret = w_macos_is_log_header(& macos_log_cfg, buffer);

    assert_true(ret);

    os_free(buffer);
}

void test_w_macos_is_log_header_reading_other_log_line_break(void ** state) {

    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char * buffer = NULL;
    os_strdup("test\n", buffer);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.log_start_regex = NULL;
    macos_log_cfg.is_header_processed = false;

    will_return(__wrap_w_expression_match, false);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Reading other log headers or errors: 'test'.");

    bool ret = w_macos_is_log_header(& macos_log_cfg, buffer);

    assert_true(ret);

    os_free(buffer);
}

/* w_macos_log_getlog */
void test_w_macos_log_getlog_context_expired(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_true
    ctxt.timestamp = (time_t) 1000;
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = OS_MAXSTR - OS_LOG_HEADER;

    FILE * stream = NULL;

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_true(ret);
    assert_string_equal(buffer, "test");
}

void test_w_macos_log_getlog_context_expired_new_line(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_true
    ctxt.timestamp = (time_t) 1000;
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = OS_MAXSTR - OS_LOG_HEADER;

    FILE * stream = NULL;

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_true(ret);
    assert_string_equal(buffer, "test");
}

void test_w_macos_log_getlog_context_not_expired(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = OS_MAXSTR - OS_LOG_HEADER;

    FILE * stream = (FILE*)1;

    will_return(__wrap_can_read, 1);

    expect_value(__wrap_fgets, __stream, (FILE*)1);
    will_return(__wrap_fgets, NULL);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_false(ret);
    assert_string_equal("test\n", macos_log_cfg.ctxt.buffer);
    assert_int_equal(ctxt.timestamp, 1000);
}

void test_w_macos_log_getlog_context_buffer_full(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\n", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = strlen(ctxt.buffer) + 1;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test");

    //test_w_macos_log_get_last_valid_line

    will_return(__wrap_isDebug, 0);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(buffer, "test");
    assert_true(ret);

    os_free(stream);
}

void test_w_macos_log_getlog_context_buffer_full_no_endl_force_split(void ** state) {

    /* It must split the log, because the last line received (incomplete) can be part of a second log  */
    w_macos_log_ctxt_t ctxt;
    ctxt.buffer[0] = '\0';
    ctxt.timestamp = 1000;
    ctxt.force_send = false;

    const char *test_str = "test large\nlog";
    char buffer[OS_MAXSTR + 1];

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = strlen(test_str) + 1;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, test_str);

    will_return(__wrap_isDebug, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Maximum message length reached. The remainder will be send separately.");
    will_return(__wrap_time, 1000);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(buffer, "test large");
    assert_string_equal(macos_log_cfg.ctxt.buffer, "log");
    assert_int_equal(macos_log_cfg.ctxt.timestamp, 1000);
    assert_true(ret);

    os_free(stream);
}

void test_w_macos_log_getlog_context_not_endline(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test-\0", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = strlen(ctxt.buffer) + 10;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test");

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Incomplete message.");
    will_return(__wrap_time, ctxt.timestamp + 1);

    //test_w_macos_log_ctxt_backup_success

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(macos_log_cfg.ctxt.buffer, "test-test");
    assert_int_equal(macos_log_cfg.ctxt.timestamp, 1000 + 1);
    assert_false(ret);

    os_free(stream);
}

void test_w_macos_log_getlog_context_full_buffer(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test--max...\0", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "more content................");
    int length = strlen(ctxt.buffer) + strlen("more content...") + 1;

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_fgetc, '\n');

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Maximum message length reached. The remainder was discarded.");

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(buffer, "test--max...more content...");
    assert_string_equal("", macos_log_cfg.ctxt.buffer);
    assert_int_equal(0, macos_log_cfg.ctxt.timestamp);
    assert_true(ret);

    os_free(stream);
}

void test_w_macos_log_getlog_discards_irrelevant_headers(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "Other headers, line1\n\0", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = false;

    int length = strlen(ctxt.buffer) + 100;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "Other headers, line2\n");

    will_return(__wrap_w_is_macos_sierra, false);

    //test_w_macos_is_log_header_reading_other_log
    will_return(__wrap_w_expression_match, false);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Reading other log headers or errors:"
                                                  " 'Other headers, line1\nOther headers, line2'.");

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(buffer, "");
    assert_true(ret);

    os_free(stream);
}

void test_w_macos_log_getlog_discards_irrelevant_headers_sierra_child_processes_already_set(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "Other headers, line1\n\0", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = false;
    macos_log_cfg.processes.show.wfd = (wfd_t*) 123;
    macos_log_cfg.processes.stream.wfd = (wfd_t*) 124;
    macos_log_cfg.processes.show.child = 5;
    macos_log_cfg.processes.stream.child = 6;

    int length = strlen(ctxt.buffer) + 100;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "Other headers, line2\n");

    will_return(__wrap_w_is_macos_sierra, true);

    //test_w_macos_is_log_header_reading_other_log
    will_return(__wrap_w_expression_match, false);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Reading other log headers or errors:"
                                                  " 'Other headers, line1\nOther headers, line2'.");

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(buffer, "");
    assert_true(ret);
    assert(macos_log_cfg.processes.show.child == 5);
    assert(macos_log_cfg.processes.stream.child == 6);

    os_free(stream);
}

void test_w_macos_log_getlog_discards_irrelevant_headers_sierra_stream_and_show_without_child_pid(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "Other headers, line1\n\0", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = false;
    os_calloc(1, sizeof(wfd_t), macos_log_cfg.processes.show.wfd);
    os_calloc(1, sizeof(wfd_t), macos_log_cfg.processes.stream.wfd);
    macos_log_cfg.processes.show.wfd->pid = 10;
    macos_log_cfg.processes.stream.wfd->pid = 11;
    macos_log_cfg.processes.show.child = 0;
    macos_log_cfg.processes.stream.child = 0;

    int length = strlen(ctxt.buffer) + 100;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "Other headers, line2\n");

    will_return(__wrap_w_is_macos_sierra, true);
    expect_value(__wrap_w_get_first_child, parent_pid, 10);
    will_return(__wrap_w_get_first_child, 5);
    expect_value(__wrap_w_get_first_child, parent_pid, 11);
    will_return(__wrap_w_get_first_child, 6);


    //test_w_macos_is_log_header_reading_other_log
    will_return(__wrap_w_expression_match, false);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Reading other log headers or errors:"
                                                  " 'Other headers, line1\nOther headers, line2'.");

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(buffer, "");
    assert_true(ret);
    assert(macos_log_cfg.processes.show.child == 5);
    assert(macos_log_cfg.processes.stream.child == 6);

    os_free(stream);
    os_free(macos_log_cfg.processes.show.wfd);
    os_free(macos_log_cfg.processes.stream.wfd);
}

void test_w_macos_log_getlog_split_two_logs(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "log 1 first line\nlog 1 second line\n", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = strlen(ctxt.buffer) + 100;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "log 2 first line\r\n");

    //test_w_macos_log_get_last_valid_line

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_w_expression_match, true);
    will_return(__wrap_time, 1001);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(buffer, "log 1 first line\nlog 1 second line");
    assert_string_equal(macos_log_cfg.ctxt.buffer, "log 2 first line\n");
    assert_int_equal(macos_log_cfg.ctxt.timestamp, 1001);
    assert_true(ret);

    os_free(stream);
}

void test_w_macos_log_getlog_backup_context(void ** state) {

    w_macos_log_ctxt_t ctxt;
    ctxt.buffer[0] = '\0';
    ctxt.timestamp = 0;
    ctxt.force_send = false;

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = OS_MAXSTR;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test\n");
    will_return(__wrap_time, 1000);
    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    will_return(__wrap_isDebug, 0);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_false(ret);
    assert_string_equal(macos_log_cfg.ctxt.buffer, "test\n");
    assert_int_equal(macos_log_cfg.ctxt.timestamp, 1000);

    os_free(stream);
}

void test_w_macos_log_getlog_backup_context_sierra(void ** state) {

    w_macos_log_ctxt_t ctxt;
    ctxt.buffer[0] = '\0';
    ctxt.timestamp = 0;
    ctxt.force_send = false;

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = OS_MAXSTR;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test\r\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_time, 1000);
    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_false(ret);
    assert_string_equal(macos_log_cfg.ctxt.buffer, "test\n");
    assert_int_equal(macos_log_cfg.ctxt.timestamp, 1000);

    os_free(stream);
}

void test_w_macos_log_getlog_backup_context_sierra_multiline(void ** state) {

    w_macos_log_ctxt_t ctxt;
    ctxt.buffer[0] = '\0';
    ctxt.timestamp = 0;
    ctxt.force_send = false;

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = OS_MAXSTR;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test multiline line 1\r\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_time, 1000);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test multiline line 2\r\n");
    will_return(__wrap_w_expression_match, false);
    will_return(__wrap_time, 1000);
    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    will_return(__wrap_isDebug, 0);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_false(ret);
    assert_string_equal(macos_log_cfg.ctxt.buffer, "test multiline line 1\ntest multiline line 2\n");
    assert_int_equal(macos_log_cfg.ctxt.timestamp, 1000);

    os_free(stream);
}

void test_w_macos_log_getlog_backup_context_sierra_new_line(void ** state) {

    w_macos_log_ctxt_t ctxt;
    ctxt.buffer[0] = '\0';
    ctxt.timestamp = 0;
    ctxt.force_send = false;

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = OS_MAXSTR;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "\r\n");
    will_return(__wrap_time, 1000);
    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    will_return(__wrap_isDebug, 0);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_false(ret);
    assert_string_equal(macos_log_cfg.ctxt.buffer, "\n");
    assert_int_equal(macos_log_cfg.ctxt.timestamp, 1000);

    os_free(stream);
}

void test_w_macos_log_getlog_cannot_read(void ** state) {

    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test", OS_MAXSTR);
    ctxt.force_send = false;
    time_t now = 1000;
    ctxt.timestamp = now;
    will_return(__wrap_time, 1000 + 1);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = OS_MAXSTR;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 0);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_false(ret);
    assert_string_equal(macos_log_cfg.ctxt.buffer, "test");
    assert(macos_log_cfg.ctxt.timestamp == now);
    os_free(stream);

}

void test_w_macos_log_getlog_discard_until_null(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\0", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = strlen(ctxt.buffer) + 1;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test");

    will_return(__wrap_isDebug, 0);

    //test_w_macos_log_ctxt_backup_success

    will_return(__wrap_fgetc, 'X');
    will_return(__wrap_fgetc, 'X');
    will_return(__wrap_fgetc, NULL);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Maximum message length reached. The remainder was discarded.");

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    //assert_string_equal(buffer, "test");
    assert_true(ret);

    os_free(stream);

}

void test_w_macos_log_getlog_discard_until_eof(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "test\0", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = strlen(ctxt.buffer) + 1;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_fgetc, 'X');
    will_return(__wrap_fgetc, 'X');
    will_return(__wrap_fgetc, EOF);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Maximum message length reached. The remainder was discarded.");

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    //assert_string_equal(buffer, "test");
    assert_true(ret);

    os_free(stream);

}

void test_w_macos_log_getlog_split_two_logs_debug(void ** state) {

    //test_w_macos_ctxt_restore_true
    w_macos_log_ctxt_t ctxt;
    strncpy(ctxt.buffer, "log 1 first line\nlog 1 second line\n", OS_MAXSTR);

    char buffer[OS_MAXSTR + 1];
    buffer[OS_MAXSTR] = '\0';

    //test_w_macos_is_log_ctxt_expired_false
    ctxt.timestamp = 1000;
    ctxt.force_send = false;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    w_macos_log_config_t macos_log_cfg = {0};
    macos_log_cfg.ctxt = ctxt;
    macos_log_cfg.is_header_processed = true;

    int length = strlen(ctxt.buffer) + 100;

    FILE * stream;
    os_calloc(1, sizeof(FILE *), stream);

    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "log 2 first line\r\n");

    //test_w_macos_log_ctxt_backup_success

    //test_w_macos_is_log_header_false
    will_return(__wrap_w_expression_match, true);

    //test_w_macos_log_get_last_valid_line

    will_return(__wrap_isDebug, 2);

    expect_string(__wrap__mdebug2, formatted_msg, "Reading macOS message: ''...");

    will_return(__wrap_time, 1001);

    bool ret = w_macos_log_getlog(buffer, length, stream, &macos_log_cfg);

    assert_string_equal(buffer, "log 1 first line\nlog 1 second line");
    assert_string_equal(macos_log_cfg.ctxt.buffer, "log 2 first line\n");
    assert_int_equal(macos_log_cfg.ctxt.timestamp, 1001);
    assert_true(ret);

    os_free(stream);
}

/* w_macos_trim_full_timestamp */

void test_w_macos_trim_full_timestamp_null_pointer(void ** state) {

    assert_null(w_macos_trim_full_timestamp(NULL));
}

void test_w_macos_trim_full_timestamp_empty_string(void ** state) {

    assert_null(w_macos_trim_full_timestamp(""));
}

void test_w_macos_trim_full_timestamp_incomplete_timestamp(void ** state) {

    char * INCOMPLETE_TIMESTAMP = "2019-12-14 05:43:58.9";

    assert_null(w_macos_trim_full_timestamp(INCOMPLETE_TIMESTAMP));
}

void test_w_macos_trim_full_timestamp_full_timestamp(void ** state) {

    char * FULL_TIMESTAMP = "2019-12-14 05:43:58.972536-0800";
    char * EXPECTED_TRIMMED_TIMESTAMP = "2019-12-14 05:43:58-0800";
    char * retstr;

    retstr = w_macos_trim_full_timestamp(FULL_TIMESTAMP);

    assert_non_null(retstr);
    assert_string_equal(retstr, EXPECTED_TRIMMED_TIMESTAMP);

    os_free(retstr);
}

/* read_macos */

void test_read_macos_can_read_false(void ** state) {

    logreader dummy_lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), dummy_lf.macos_log);
    dummy_lf.macos_log->state = LOG_RUNNING_STREAM;

    will_return(__wrap_can_read, 0);

    assert_null(read_macos(&dummy_lf, &dummy_rc, 0));

    os_free(dummy_lf.macos_log);
}

void test_read_macos_getlog_false(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = getpid();

    will_return(__wrap_can_read, 1);
    will_return(__wrap_can_read, 0); // forces w_macos_log_getlog to return NULL

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 0);
    will_return(__wrap_waitpid, 0);

    assert_null(read_macos(&lf, &dummy_rc, 0));

    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);
}

void test_read_macos_empty_log(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = getpid();
    lf.macos_log->is_header_processed = true;


    will_return(__wrap_can_read, 1);

    // This block forces w_macos_log_getlog to return "true" and an empty buffer
    lf.macos_log->ctxt.buffer[0] = '\n';
    lf.macos_log->ctxt.buffer[1] = '\0';
    lf.macos_log->ctxt.timestamp = 1000;
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Discarding empty message.");
    will_return(__wrap_can_read, 0); // second loop

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 0);
    will_return(__wrap_waitpid, 0);

    assert_null(read_macos(&lf, &dummy_rc, 0));

    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);
}

void test_read_macos_incomplete_short_log(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = getpid();
    lf.macos_log->ctxt.buffer[0] = '\0';

    will_return(__wrap_can_read, 1);

    will_return(__wrap_can_read, 1);
    lf.macos_log->ctxt.timestamp = 1000;
    will_return(__wrap_time, 999 + MACOS_LOG_TIMEOUT);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "test");

    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Incomplete message.");
    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 0);
    will_return(__wrap_waitpid, 0);

    assert_null(read_macos(&lf, &dummy_rc, 0));

    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);
}

void test_read_macos_single_full_log_store_timestamp_and_setting(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = getpid();
    lf.macos_log->is_header_processed = true;
    lf.macos_log->store_current_settings = false;
    lf.macos_log->current_settings = "some log command with predicate and stuff";
    lf.macos_log->ctxt.timestamp = 1000;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_can_read, 1);
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 0);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");
    expect_string(__wrap_w_macos_set_log_settings, settings, lf.macos_log->current_settings);

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 0);
    will_return(__wrap_waitpid, 0);
    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_true(lf.macos_log->store_current_settings);
    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);
}

void test_read_macos_more_logs_than_maximum(void ** state) {

    logreader lf;
    int dummy_rc;
    int TIMESTAMP_TIME = 10;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = getpid();
    lf.macos_log->is_header_processed = true;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->ctxt.timestamp = TIMESTAMP_TIME;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;
    maximum_lines = 3;

    will_return(__wrap_can_read, 1);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_time, TIMESTAMP_TIME);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "2021-05-17 15:31:54.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

     will_return(__wrap_isDebug, 0);

    will_return(__wrap_w_expression_match, true);
    will_return(__wrap_time, TIMESTAMP_TIME);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_time, TIMESTAMP_TIME);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "2021-05-17 15:31:55.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_w_expression_match, true);
    will_return(__wrap_time, TIMESTAMP_TIME);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_time, TIMESTAMP_TIME);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "2021-05-17 15:31:56.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_w_expression_match, true);
    will_return(__wrap_time, TIMESTAMP_TIME);
    will_return(__wrap_w_msg_hash_queues_push, 0);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:55-0700");

    assert_null(read_macos(&lf, &dummy_rc, 0));

    maximum_lines = TESTING_MAXIMUM_LINES;
    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);
}

void test_read_macos_disable_maximum_lines(void ** state) {

    logreader lf;
    int dummy_rc;
    int TIMESTAMP_TIME = 10;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = getpid();
    lf.macos_log->is_header_processed = true;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->ctxt.timestamp = TIMESTAMP_TIME;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;
    maximum_lines = 0;

    will_return(__wrap_can_read, 1);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_time, TIMESTAMP_TIME);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "2021-05-17 15:31:54.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_w_expression_match, true);
    will_return(__wrap_time, TIMESTAMP_TIME);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_time, TIMESTAMP_TIME);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "2021-05-17 15:31:55.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_w_expression_match, true);
    will_return(__wrap_time, TIMESTAMP_TIME);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_time, TIMESTAMP_TIME);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, "2021-05-17 15:31:56.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_isDebug, 0);

    will_return(__wrap_w_expression_match, true);
    will_return(__wrap_time, TIMESTAMP_TIME);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_time, TIMESTAMP_TIME + 100);
    will_return(__wrap_w_msg_hash_queues_push, 0);

    will_return(__wrap_can_read, 1);
    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:56-0700");

    expect_value(__wrap_waitpid, __pid, getpid());
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 0);
    will_return(__wrap_waitpid, 0);

    assert_null(read_macos(&lf, &dummy_rc, 0));

    maximum_lines = TESTING_MAXIMUM_LINES;
    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);
}

void test_read_macos_toggle_correctly_ended_show_to_stream(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.show.wfd);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    wfd_t * show_ptr = lf.macos_log->processes.show.wfd;
    wfd_t * stream_ptr = lf.macos_log->processes.stream.wfd;
    lf.macos_log->state = LOG_RUNNING_SHOW;
    lf.macos_log->processes.show.wfd->pid = 10;
    lf.macos_log->processes.stream.wfd->pid = 11;
    macos_processes = &lf.macos_log->processes;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->is_header_processed = true;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;

    // Save an expired context to send it immediately
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib)\n");
    lf.macos_log->ctxt.timestamp = 1000;
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    will_return(__wrap_can_read, 1);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 0);
    will_return(__wrap_waitpid, 10);

    expect_string(__wrap__minfo, formatted_msg, "(1607): macOS 'log show' process exited, pid: 10, exit value: 0.");
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log show` resources.");

    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, NULL);

    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_string_equal(lf.macos_log->ctxt.buffer, "");
    assert_true(lf.macos_log->store_current_settings);
    assert_int_equal(lf.macos_log->state, LOG_RUNNING_STREAM);
    assert_non_null(lf.macos_log->processes.stream.wfd);
    assert_false(lf.macos_log->is_header_processed);

    os_free(show_ptr);
    os_free(stream_ptr);
    os_free(lf.macos_log);
}

void test_read_macos_toggle_faulty_ended_show_to_stream(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.show.wfd);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    wfd_t * show_ptr = lf.macos_log->processes.show.wfd;
    wfd_t * stream_ptr = lf.macos_log->processes.stream.wfd;
    lf.macos_log->state = LOG_RUNNING_SHOW;
    lf.macos_log->processes.show.wfd->pid = 10;
    lf.macos_log->processes.stream.wfd->pid = 11;
    macos_processes = &lf.macos_log->processes;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->is_header_processed = true;
    /* An error line of `log show` must not stop the restart of `log stream` */
    lf.macos_log->log_error = true;
    /* The `log` start time is stale: `log show` ran for a long time */
    lf.macos_log->started_at = 0;
    const time_t before_switch = w_get_monotonic_time();
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;

    // Save an expired context to send it immediately
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib)\n");
    lf.macos_log->ctxt.timestamp = 1000;
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    will_return(__wrap_can_read, 1);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 1);
    will_return(__wrap_waitpid, 10);

    expect_string(__wrap__merror, formatted_msg, "(1607): macOS 'log show' process exited, pid: 10, exit value: 1.");
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log show` resources.");

    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, NULL);

    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_string_equal(lf.macos_log->ctxt.buffer, "");
    assert_true(lf.macos_log->store_current_settings);
    assert_int_equal(lf.macos_log->state, LOG_RUNNING_STREAM);
    assert_non_null(lf.macos_log->processes.stream.wfd);
    assert_false(lf.macos_log->is_header_processed);
    assert_false(lf.macos_log->log_error);
    /* The healthy-run window is measured from the switch to `log stream` */
    assert_true(lf.macos_log->started_at >= before_switch);

    os_free(show_ptr);
    os_free(stream_ptr);
    os_free(lf.macos_log);
}

void test_read_macos_toggle_correctly_ended_show_to_faulty_stream(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.show.wfd);
    wfd_t * show_ptr = lf.macos_log->processes.show.wfd;
    lf.macos_log->state = LOG_RUNNING_SHOW;
    lf.macos_log->processes.show.wfd->pid = 10;
    lf.macos_log->processes.stream.wfd = NULL;
    macos_processes = &lf.macos_log->processes;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->is_header_processed = true;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;

    // Save an expired context to send it immediately
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib)\n");
    lf.macos_log->ctxt.timestamp = 1000;
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    will_return(__wrap_can_read, 1);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 0);
    will_return(__wrap_waitpid, 10);

    expect_string(__wrap__minfo, formatted_msg, "(1607): macOS 'log show' process exited, pid: 10, exit value: 0.");
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log show` resources.");

    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, NULL);

    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_string_equal(lf.macos_log->ctxt.buffer, "");
    assert_true(lf.macos_log->store_current_settings);
    assert_int_equal(lf.macos_log->state, LOG_NOT_RUNNING);
    assert_null(macos_processes->show.wfd);

    os_free(show_ptr);
    os_free(lf.macos_log);
}

void test_read_macos_faulty_ended_stream(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    wfd_t * stream_ptr = lf.macos_log->processes.stream.wfd;
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = 10;
    macos_processes = &lf.macos_log->processes;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->is_header_processed = true;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;

    // Save an expired context to send it immediately
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib)\n");
    lf.macos_log->ctxt.timestamp = 1000;

    will_return(__wrap_can_read, 1);

    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 1);
    will_return(__wrap_waitpid, 10);

    expect_string(__wrap__merror, formatted_msg, "(1607): macOS 'log stream' process exited, pid: 10, exit value: 1.");
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");

    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, NULL);

    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_string_equal(lf.macos_log->ctxt.buffer, "");
    assert_true(lf.macos_log->store_current_settings);
    assert_int_equal(lf.macos_log->state, LOG_NOT_RUNNING);
    assert_null(macos_processes->show.wfd);


    os_free(stream_ptr);
    os_free(lf.macos_log);
}

void test_read_macos_faulty_ended_stream_in_restart_streak(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    wfd_t * stream_ptr = lf.macos_log->processes.stream.wfd;
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->restart_streak = true;
    lf.macos_log->started_at = w_get_monotonic_time();
    lf.macos_log->processes.stream.wfd->pid = 10;
    macos_processes = &lf.macos_log->processes;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->is_header_processed = true;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;

    // Save an expired context to send it immediately
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib)\n");
    lf.macos_log->ctxt.timestamp = 1000;

    will_return(__wrap_can_read, 1);

    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 1);
    will_return(__wrap_waitpid, 10);

    /* A `log` that keeps dying after each restart is logged at debug level */
    expect_string(__wrap__mdebug1, formatted_msg, "(1607): macOS 'log stream' process exited, pid: 10, exit value: 1.");
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");

    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, NULL);

    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_string_equal(lf.macos_log->ctxt.buffer, "");
    assert_true(lf.macos_log->store_current_settings);
    assert_int_equal(lf.macos_log->state, LOG_NOT_RUNNING);
    assert_null(macos_processes->show.wfd);


    os_free(stream_ptr);
    os_free(lf.macos_log);
}

void test_read_macos_faulty_ended_stream_after_healthy_run_in_restart_streak(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    wfd_t * stream_ptr = lf.macos_log->processes.stream.wfd;
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->restart_streak = true;
    /* `log` ran long enough to be healthy, so its death is an error even though the streak flag is still set */
    lf.macos_log->started_at = w_get_monotonic_time() - MACOS_LOG_HEALTHY_RUN_S;
    lf.macos_log->processes.stream.wfd->pid = 10;
    macos_processes = &lf.macos_log->processes;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->is_header_processed = true;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;

    // Save an expired context to send it immediately
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib)\n");
    lf.macos_log->ctxt.timestamp = 1000;

    will_return(__wrap_can_read, 1);

    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 1);
    will_return(__wrap_waitpid, 10);

    expect_string(__wrap__merror, formatted_msg, "(1607): macOS 'log stream' process exited, pid: 10, exit value: 1.");
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");

    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, NULL);

    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_string_equal(lf.macos_log->ctxt.buffer, "");
    assert_true(lf.macos_log->store_current_settings);
    assert_int_equal(lf.macos_log->state, LOG_NOT_RUNNING);
    assert_null(macos_processes->show.wfd);


    os_free(stream_ptr);
    os_free(lf.macos_log);
}

void test_read_macos_stream_external_sigterm(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    wfd_t * stream_ptr = lf.macos_log->processes.stream.wfd;
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = 10;
    macos_processes = &lf.macos_log->processes;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->is_header_processed = true;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;

    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib)\n");
    lf.macos_log->ctxt.timestamp = 1000;

    will_return(__wrap_can_read, 1);
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");

    expect_value(__wrap_waitpid, __pid, 10);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 15);
    will_return(__wrap_waitpid, 10);

    expect_string(__wrap__merror, formatted_msg, "(1607): macOS 'log stream' process exited, pid: 10, exit value: 15.");
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");

    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, NULL);

    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_string_equal(lf.macos_log->ctxt.buffer, "");
    assert_int_equal(lf.macos_log->state, LOG_NOT_RUNNING);
    assert_null(macos_processes->stream.wfd);

    os_free(stream_ptr);
    os_free(lf.macos_log);
}

void test_read_macos_shutdown_before_read(void ** state) {

    logreader lf;
    int dummy_rc;

    // State left by the atexit handler
    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    lf.macos_log->state = LOG_RUNNING_STREAM;
    macos_log_shutdown = 1;

    assert_null(read_macos(&lf, &dummy_rc, 0));

    os_free(lf.macos_log);
}

/* Simulates the atexit handler setting the flag while the reader is blocked in fgets() */
static int set_macos_log_shutdown(__attribute__((unused)) const LargestIntegralType value,
                                  __attribute__((unused)) const LargestIntegralType data) {
    macos_log_shutdown = 1;
    return 1;
}

void test_read_macos_shutdown_during_read(void ** state) {

    logreader lf;
    int dummy_rc;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);
    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = 10;

    will_return(__wrap_can_read, 1);
    will_return(__wrap_can_read, 1);
    expect_check(__wrap_fgets, __stream, set_macos_log_shutdown, 0);
    will_return(__wrap_fgets, NULL);

    // No waitpid() expected: the atexit handler reaps the child
    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_int_equal(lf.macos_log->state, LOG_RUNNING_STREAM);
    assert_non_null(lf.macos_log->processes.stream.wfd);

    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);
}

void test_read_macos_faulty_waitpid(void ** state) {

    logreader lf;
    int dummy_rc;
    errno = 123;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);

    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = 10;
    macos_processes = &lf.macos_log->processes;
    lf.macos_log->store_current_settings = true;
    lf.macos_log->is_header_processed = true;
    lf.regex_ignore = NULL;
    lf.regex_restrict = NULL;

    // Save an expired context to send it immediately
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib)\n");
    lf.macos_log->ctxt.timestamp = 1000;

    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);

    will_return(__wrap_can_read, 1);
    will_return(__wrap_w_msg_hash_queues_push, 0);
    will_return(__wrap_can_read, 1);

    expect_any(__wrap_fgets, __stream);
    will_return(__wrap_fgets, NULL);

    expect_string(__wrap_w_macos_set_last_log_timestamp, timestamp, "2021-05-17 15:31:53-0700");

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 1);
    will_return(__wrap_waitpid, 2);
    will_return(__wrap_strerror, "error test");

    expect_string(__wrap__merror, formatted_msg, "(1111): Error during waitpid()-call due to [(123)-(error test)].");

    assert_null(read_macos(&lf, &dummy_rc, 0));
    assert_string_equal(lf.macos_log->ctxt.buffer, "");
    assert_true(lf.macos_log->store_current_settings);
    assert_null(macos_processes->show.wfd);


    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);
}

void test_read_macos_log_ignored(void ** state) {
    logreader lf;
    int dummy_rc;
    char log_str[PATH_MAX + 1] = {0};
    w_expression_t * expression_ignore;

    os_calloc(1, sizeof(w_macos_log_config_t), lf.macos_log);
    os_calloc(1, sizeof(wfd_t), lf.macos_log->processes.stream.wfd);

    lf.regex_ignore = OSList_Create();
    OSList_SetFreeDataPointer(lf.regex_ignore, (void (*)(void *))w_free_expression);

    w_calloc_expression_t(&expression_ignore, EXP_TYPE_PCRE2);
    w_expression_compile(expression_ignore, "ignore.*", 0);
    OSList_InsertData(lf.regex_ignore, NULL, expression_ignore);

    lf.macos_log->state = LOG_RUNNING_STREAM;
    lf.macos_log->processes.stream.wfd->pid = getpid();
    lf.macos_log->is_header_processed = true;
    lf.macos_log->store_current_settings = false;
    lf.macos_log->current_settings = "some log command with predicate and stuff";
    lf.macos_log->ctxt.timestamp = 1000;
    lf.regex_restrict = NULL;
    strcpy(lf.macos_log->ctxt.buffer, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name\n");

    will_return(__wrap_can_read, 1);
    will_return(__wrap_time, 1000 + MACOS_LOG_TIMEOUT + 1);
    will_return(__wrap_w_expression_match, true);

    snprintf(log_str, PATH_MAX, LF_MATCH_REGEX, "2021-05-17 15:31:53.586313-0700  localhost sshd[880]: (libsystem_info.dylib) Created Activity ID: 0x2040, Description: Retrieve User by Name", "ignore", "ignore.*");
    expect_string(__wrap__mdebug2, formatted_msg, log_str);

    will_return(__wrap_can_read, 0);

    expect_any(__wrap_waitpid, __pid);
    expect_any(__wrap_waitpid, __options);
    will_return(__wrap_waitpid, 0);
    will_return(__wrap_waitpid, 0);

    assert_null(read_macos(&lf, &dummy_rc, 0));

    os_free(lf.macos_log->processes.stream.wfd);
    os_free(lf.macos_log);

    if (lf.regex_ignore) {
        OSList_Destroy(lf.regex_ignore);
        lf.regex_ignore = NULL;
    }
}

/* w_macos_log_ndjson_to_syslog */

#define NDJSON_MULTILINE_EVENT "{\"eventMessage\":\"first line\\nsecond line\",\"eventType\":\"logEvent\"," \
    "\"subsystem\":\"\",\"category\":\"\",\"processImagePath\":\"\\/usr\\/bin\\/logger\"," \
    "\"timestamp\":\"2026-10-14 11:25:56.089644+0000\",\"senderImagePath\":\"\\/usr\\/bin\\/logger\"," \
    "\"processID\":98082,\"parentActivityIdentifier\":0}"

#define SYSLOG_MULTILINE_EVENT "2026-10-14 11:25:56.089644+0000  localhost logger[98082]: first line\nsecond line"

void test_w_macos_log_ndjson_to_syslog_log_event(void ** state) {

    char buffer[OS_MAXSTR] = "{\"eventMessage\":\"Name: <private>, Node: \\/Local\\/Default\",\"eventType\":\"logEvent\","
                             "\"subsystem\":\"com.apple.opendirectoryd\",\"category\":\"libinfo\","
                             "\"processImagePath\":\"\\/usr\\/libexec\\/opendirectoryd\","
                             "\"timestamp\":\"2026-10-14 11:29:54.969589+0000\","
                             "\"senderImagePath\":\"\\/System\\/Library\\/OpenDirectory\\/Modules\\/SystemCache\","
                             "\"processID\":121}";

    assert_true(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, false));
    assert_string_equal(buffer, "2026-10-14 11:29:54.969589+0000  localhost opendirectoryd[121]: (SystemCache) "
                                "[com.apple.opendirectoryd:libinfo] Name: <private>, Node: /Local/Default");
}

void test_w_macos_log_ndjson_to_syslog_embedded_newline(void ** state) {

    char buffer[OS_MAXSTR] = NDJSON_MULTILINE_EVENT;

    assert_true(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, false));
    assert_string_equal(buffer, SYSLOG_MULTILINE_EVENT);
}

void test_w_macos_log_ndjson_to_syslog_activity_parent(void ** state) {

    char buffer[OS_MAXSTR] = "{\"eventMessage\":\"SecTrustEvaluateIfNecessary\",\"eventType\":\"activityCreateEvent\","
                             "\"activityIdentifier\":14075992,\"subsystem\":\"\",\"category\":\"\","
                             "\"processImagePath\":\"\\/System\\/Library\\/PrivateFrameworks\\/TCC.framework\\/Resources\\/tccd\","
                             "\"timestamp\":\"2026-10-14 11:30:05.102727+0000\","
                             "\"senderImagePath\":\"\\/System\\/Library\\/Frameworks\\/Security.framework\\/Versions\\/A\\/Security\","
                             "\"processID\":150,\"parentActivityIdentifier\":14075798}";

    assert_true(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, true));
    assert_string_equal(buffer, "2026-10-14 11:30:05.102727+0000  localhost tccd[150]: (Security) Created Activity ID: "
                                "0xd6c858, Parent ID: 0x8000000000d6c796, Description: SecTrustEvaluateIfNecessary");
}

void test_w_macos_log_ndjson_to_syslog_activity_parent_stream(void ** state) {

    char buffer[OS_MAXSTR] = "{\"eventMessage\":\"SecTrustEvaluateIfNecessary\",\"eventType\":\"activityCreateEvent\","
                             "\"activityIdentifier\":14075992,\"subsystem\":\"\",\"category\":\"\","
                             "\"processImagePath\":\"\\/System\\/Library\\/PrivateFrameworks\\/TCC.framework\\/Resources\\/tccd\","
                             "\"timestamp\":\"2026-10-14 11:30:05.102727+0000\","
                             "\"senderImagePath\":\"\\/System\\/Library\\/Frameworks\\/Security.framework\\/Versions\\/A\\/Security\","
                             "\"processID\":150,\"parentActivityIdentifier\":14075798}";

    assert_true(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, false));
    assert_string_equal(buffer, "2026-10-14 11:30:05.102727+0000  localhost tccd[150]: (Security) Created Activity ID: "
                                "0xd6c858, Description: SecTrustEvaluateIfNecessary");
}

void test_w_macos_log_ndjson_to_syslog_activity_no_parent(void ** state) {

    char buffer[OS_MAXSTR] = "{\"eventMessage\":\"Retrieve User by Name\",\"eventType\":\"activityCreateEvent\","
                             "\"activityIdentifier\":14076128,\"subsystem\":\"\",\"category\":\"\","
                             "\"processImagePath\":\"\\/usr\\/libexec\\/xpcproxy\","
                             "\"timestamp\":\"2026-10-14 11:29:54.969102+0000\","
                             "\"senderImagePath\":\"\\/usr\\/lib\\/system\\/libsystem_info.dylib\","
                             "\"processID\":98380,\"parentActivityIdentifier\":0}";

    assert_true(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, false));
    assert_string_equal(buffer, "2026-10-14 11:29:54.969102+0000  localhost xpcproxy[98380]: (libsystem_info.dylib) "
                                "Created Activity ID: 0xd6c8e0, Description: Retrieve User by Name");
}

void test_w_macos_log_ndjson_to_syslog_activity_missing_ids(void ** state) {

    char buffer[OS_MAXSTR] = "{\"eventMessage\":\"Retrieve User by Name\",\"eventType\":\"activityCreateEvent\","
                             "\"processImagePath\":\"\\/usr\\/libexec\\/xpcproxy\","
                             "\"timestamp\":\"2026-10-14 11:29:54.969102+0000\",\"processID\":98380}";

    assert_true(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, true));
    assert_string_equal(buffer, "2026-10-14 11:29:54.969102+0000  localhost xpcproxy[98380]: "
                                "Created Activity ID: 0x0, Description: Retrieve User by Name");
}

void test_w_macos_log_ndjson_to_syslog_state_event(void ** state) {

    char buffer[OS_MAXSTR] = "{\"eventMessage\":\"Transactions\\n   - com.apple.AppStoreFoundation.startup\\n\","
                             "\"eventType\":\"stateEvent\",\"subsystem\":\"\",\"category\":\"\","
                             "\"processImagePath\":\"\\/System\\/Library\\/PrivateFrameworks\\/AppStoreDaemon.framework\\/Support\\/appstoreagent\","
                             "\"timestamp\":\"2026-10-14 11:30:05.126915+0000\","
                             "\"senderImagePath\":\"\\/System\\/Library\\/PrivateFrameworks\\/AppStoreDaemon.framework\\/Support\\/appstoreagent\","
                             "\"processID\":98390}";

    assert_true(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, false));
    assert_string_equal(buffer, "2026-10-14 11:30:05.126915+0000  localhost appstoreagent[98390]:  statedump:\n"
                                "Transactions\n   - com.apple.AppStoreFoundation.startup\n");
}

void test_w_macos_log_ndjson_to_syslog_missing_fields(void ** state) {

    char buffer[OS_MAXSTR] = "{\"eventType\":\"logEvent\",\"processImagePath\":\"\\/usr\\/bin\\/logger\","
                             "\"timestamp\":\"2026-10-14 11:25:56.089644+0000\"}";

    assert_true(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, false));
    assert_string_equal(buffer, "2026-10-14 11:25:56.089644+0000  localhost logger[0]: ");
}

void test_w_macos_log_ndjson_to_syslog_not_a_log(void ** state) {

    char buffer[OS_MAXSTR] = "{\"count\":40,\"finished\":1}";

    assert_false(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, false));
}

void test_w_macos_log_ndjson_to_syslog_invalid_json(void ** state) {

    char buffer[OS_MAXSTR] = "2026-10-14 11:25:56.089644+0000  localhost logger[98082]: first line";

    assert_false(w_macos_log_ndjson_to_syslog(buffer, OS_MAXSTR, false));
}

void test_w_macos_log_ndjson_to_syslog_truncated(void ** state) {

    char buffer[OS_MAXSTR] = NDJSON_MULTILINE_EVENT;

    assert_true(w_macos_log_ndjson_to_syslog(buffer, 40, false));
    assert_string_equal(buffer, "2026-10-14 11:25:56.089644+0000  localh");
}

/* w_macos_log_getlog (ndjson) */

void test_w_macos_log_getlog_ndjson_header_then_log(void ** state) {

    char buffer[OS_MAXSTR + 1];
    w_macos_log_config_t macos_log_cfg = {0};
    FILE * stream = (FILE *) 1;

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, "Filtering the log data using \"process == \\\"logger\\\"\"\n");
    expect_string(__wrap__mdebug2, formatted_msg,
                  "macOS ULS: Reading other log headers or errors: 'Filtering the log data using \"process == \\\"logger\\\"\"'.");

    assert_true(w_macos_log_getlog(buffer, OS_MAXSTR, stream, &macos_log_cfg));
    assert_string_equal(buffer, "");
    assert_false(macos_log_cfg.is_header_processed);

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, NDJSON_MULTILINE_EVENT "\n");
    expect_value(__wrap_w_macos_set_is_valid_data, is_valid, true);

    assert_true(w_macos_log_getlog(buffer, OS_MAXSTR, stream, &macos_log_cfg));
    assert_string_equal(buffer, SYSLOG_MULTILINE_EVENT);
    assert_true(macos_log_cfg.is_header_processed);
    assert_string_equal(macos_log_cfg.ctxt.buffer, "");
}

void test_w_macos_log_getlog_ndjson_skips_non_log(void ** state) {

    char buffer[OS_MAXSTR + 1];
    w_macos_log_config_t macos_log_cfg = {0};
    FILE * stream = (FILE *) 1;
    macos_log_cfg.is_header_processed = true;

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, "{\"count\":40,\"finished\":1}\n");
    expect_any(__wrap__mdebug2, formatted_msg);

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, NULL);

    assert_false(w_macos_log_getlog(buffer, OS_MAXSTR, stream, &macos_log_cfg));
}

void test_w_macos_log_getlog_ndjson_incomplete_line(void ** state) {

    char buffer[OS_MAXSTR + 1];
    w_macos_log_config_t macos_log_cfg = {0};
    FILE * stream = (FILE *) 1;
    macos_log_cfg.is_header_processed = true;

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, "{\"eventMessage\":\"first line\\nsec");
    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Incomplete message.");
    will_return(__wrap_time, 1000);

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, NULL);

    assert_false(w_macos_log_getlog(buffer, OS_MAXSTR, stream, &macos_log_cfg));
    assert_string_equal(macos_log_cfg.ctxt.buffer, "{\"eventMessage\":\"first line\\nsec");

    /* The next call completes the same JSON line: still one event */
    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, "ond line\",\"eventType\":\"logEvent\","
                              "\"processImagePath\":\"\\/usr\\/bin\\/logger\",\"timestamp\":\"2026-10-14 11:58:49.021875+0000\","
                              "\"senderImagePath\":\"\\/usr\\/bin\\/logger\",\"processID\":99894}\n");

    assert_true(w_macos_log_getlog(buffer, OS_MAXSTR, stream, &macos_log_cfg));
    assert_string_equal(buffer, "2026-10-14 11:58:49.021875+0000  localhost logger[99894]: first line\n"
                                "second line");
    assert_string_equal(macos_log_cfg.ctxt.buffer, "");
}

void test_w_macos_log_getlog_ndjson_old_context_completed(void ** state) {

    char buffer[OS_MAXSTR + 1];
    w_macos_log_config_t macos_log_cfg = {0};
    FILE * stream = (FILE *) 1;
    macos_log_cfg.is_header_processed = true;
    strcpy(macos_log_cfg.ctxt.buffer, "{\"eventMessage\":\"first line\\nsec");
    macos_log_cfg.ctxt.timestamp = 1000;

    will_return_maybe(__wrap_time, 1001 + MACOS_LOG_TIMEOUT);

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, "ond line\",\"eventType\":\"logEvent\","
                              "\"processImagePath\":\"\\/usr\\/bin\\/logger\",\"timestamp\":\"2026-10-14 11:58:49.021875+0000\","
                              "\"senderImagePath\":\"\\/usr\\/bin\\/logger\",\"processID\":99894}\n");

    assert_true(w_macos_log_getlog(buffer, OS_MAXSTR, stream, &macos_log_cfg));
    assert_string_equal(buffer, "2026-10-14 11:58:49.021875+0000  localhost logger[99894]: first line\n"
                                "second line");
    assert_string_equal(macos_log_cfg.ctxt.buffer, "");
}

void test_w_macos_log_getlog_ndjson_force_send_discards_context(void ** state) {

    char buffer[OS_MAXSTR + 1];
    w_macos_log_config_t macos_log_cfg = {0};
    FILE * stream = (FILE *) 1;
    macos_log_cfg.is_header_processed = true;
    strcpy(macos_log_cfg.ctxt.buffer, "{\"eventMessage\":\"partial");
    macos_log_cfg.ctxt.force_send = true;
    macos_log_cfg.ctxt.timestamp = 1000;

    will_return_maybe(__wrap_time, 1001);
    expect_string(__wrap__mdebug2, formatted_msg, "macOS ULS: Incomplete message discarded.");

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, NDJSON_MULTILINE_EVENT "\n");

    assert_true(w_macos_log_getlog(buffer, OS_MAXSTR, stream, &macos_log_cfg));
    assert_string_equal(buffer, SYSLOG_MULTILINE_EVENT);
    assert_false(macos_log_cfg.ctxt.force_send);
}

void test_w_macos_log_getlog_ndjson_line_too_long(void ** state) {

    char buffer[OS_MAXSTR + 1];
    w_macos_log_config_t macos_log_cfg = {0};
    FILE * stream = (FILE *) 1;
    macos_log_cfg.is_header_processed = true;

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, "{\"eventMessage\":\"too long");
    will_return(__wrap_fgetc, 'x');
    will_return(__wrap_fgetc, '\n');
    expect_string(__wrap__mwarn, formatted_msg, "macOS ULS: Event longer than 25 bytes discarded.");

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, NULL);

    assert_false(w_macos_log_getlog(buffer, 26, stream, &macos_log_cfg));
    assert_string_equal(macos_log_cfg.ctxt.buffer, "");
}

void test_w_macos_log_getlog_ndjson_line_fills_buffer(void ** state) {

    char buffer[OS_MAXSTR + 1];
    w_macos_log_config_t macos_log_cfg = {0};
    FILE * stream = (FILE *) 1;
    macos_log_cfg.is_header_processed = true;

    will_return(__wrap_can_read, 1);
    expect_value(__wrap_fgets, __stream, stream);
    will_return(__wrap_fgets, NDJSON_MULTILINE_EVENT);
    will_return(__wrap_fgetc, '\n');

    assert_true(w_macos_log_getlog(buffer, sizeof(NDJSON_MULTILINE_EVENT), stream, &macos_log_cfg));
    assert_string_equal(buffer, SYSLOG_MULTILINE_EVENT);
    assert_string_equal(macos_log_cfg.ctxt.buffer, "");
}

int main(void) {

    maximum_lines = TESTING_MAXIMUM_LINES;
    const struct CMUnitTest tests[] = {
        // Test w_macos_log_ctxt_restore
        cmocka_unit_test(test_w_macos_log_ctxt_restore_false),
        cmocka_unit_test(test_w_macos_log_ctxt_restore_true),
        // Test w_macos_log_ctxt_backup
        cmocka_unit_test(test_w_macos_log_ctxt_backup_success),
        // Test w_macos_log_ctxt_clean
        cmocka_unit_test(test_w_macos_log_ctxt_clean_success),
        // Test w_macos_is_log_ctxt_expired
        cmocka_unit_test(test_w_macos_is_log_ctxt_expired_true),
        cmocka_unit_test(test_w_macos_is_log_ctxt_expired_false),
        // Test w_macos_log_get_last_valid_line
        cmocka_unit_test(test_w_macos_log_get_last_valid_line_str_null),
        cmocka_unit_test(test_w_macos_log_get_last_valid_line_str_empty),
        cmocka_unit_test(test_w_macos_log_get_last_valid_line_str_without_new_line),
        cmocka_unit_test(test_w_macos_log_get_last_valid_line_str_with_new_line_end),
        cmocka_unit_test(test_w_macos_log_get_last_valid_line_str_with_new_line_not_end),
        cmocka_unit_test(test_w_macos_log_get_last_valid_line_str_with_two_new_lines_end),
        cmocka_unit_test(test_w_macos_log_get_last_valid_line_str_with_two_new_lines_not_end),
        cmocka_unit_test(test_w_macos_log_get_last_valid_line_str_with_three_new_lines_not_end),
        // Test w_macos_is_log_header
        cmocka_unit_test(test_w_macos_is_log_header_false),
        cmocka_unit_test(test_w_macos_is_log_header_first_event_keeps_streak),
        cmocka_unit_test(test_w_macos_is_log_header_first_event_without_streak_logs_nothing),
        cmocka_unit_test(test_w_macos_is_log_header_log_stream_execution_error_after_exec),
        cmocka_unit_test(test_w_macos_is_log_header_error_after_restart_keeps_valid_data),
        cmocka_unit_test(test_w_macos_is_log_header_error_in_retry_logs_debug),
        cmocka_unit_test(test_w_macos_is_log_header_log_stream_execution_error_colon),
        cmocka_unit_test(test_w_macos_is_log_header_log_stream_execution_error_line_break),
        cmocka_unit_test(test_w_macos_is_log_header_reading_other_log),
        cmocka_unit_test(test_w_macos_is_log_header_reading_other_log_line_break),
        // Test w_macos_log_getlog
        cmocka_unit_test(test_w_macos_log_getlog_context_expired),
        cmocka_unit_test(test_w_macos_log_getlog_context_expired_new_line),
        cmocka_unit_test(test_w_macos_log_getlog_context_not_expired),
        cmocka_unit_test(test_w_macos_log_getlog_context_buffer_full),
        cmocka_unit_test(test_w_macos_log_getlog_context_buffer_full_no_endl_force_split),
        cmocka_unit_test(test_w_macos_log_getlog_context_not_endline),
        cmocka_unit_test(test_w_macos_log_getlog_context_full_buffer),
        cmocka_unit_test(test_w_macos_log_getlog_discards_irrelevant_headers),
        cmocka_unit_test(test_w_macos_log_getlog_discards_irrelevant_headers_sierra_child_processes_already_set),
        cmocka_unit_test(test_w_macos_log_getlog_discards_irrelevant_headers_sierra_stream_and_show_without_child_pid),
        cmocka_unit_test(test_w_macos_log_getlog_split_two_logs),
        cmocka_unit_test(test_w_macos_log_getlog_backup_context),
        cmocka_unit_test(test_w_macos_log_getlog_backup_context_sierra),
        cmocka_unit_test(test_w_macos_log_getlog_backup_context_sierra_multiline),
        cmocka_unit_test(test_w_macos_log_getlog_backup_context_sierra_new_line),
        cmocka_unit_test(test_w_macos_log_getlog_cannot_read),
        cmocka_unit_test(test_w_macos_log_getlog_discard_until_eof),
        cmocka_unit_test(test_w_macos_log_getlog_discard_until_null),
        cmocka_unit_test(test_w_macos_log_getlog_split_two_logs_debug),
        // Test w_macos_trim_full_timestamp
        cmocka_unit_test(test_w_macos_trim_full_timestamp_null_pointer),
        cmocka_unit_test(test_w_macos_trim_full_timestamp_empty_string),
        cmocka_unit_test(test_w_macos_trim_full_timestamp_incomplete_timestamp),
        cmocka_unit_test(test_w_macos_trim_full_timestamp_full_timestamp),
        // Test w_read_macos
        cmocka_unit_test(test_read_macos_can_read_false),
        cmocka_unit_test(test_read_macos_getlog_false),
        cmocka_unit_test(test_read_macos_empty_log),
        cmocka_unit_test(test_read_macos_incomplete_short_log),
        cmocka_unit_test(test_read_macos_single_full_log_store_timestamp_and_setting),
        cmocka_unit_test(test_read_macos_more_logs_than_maximum),
        cmocka_unit_test(test_read_macos_disable_maximum_lines),
        cmocka_unit_test(test_read_macos_toggle_correctly_ended_show_to_stream),
        cmocka_unit_test(test_read_macos_toggle_faulty_ended_show_to_stream),
        cmocka_unit_test(test_read_macos_toggle_correctly_ended_show_to_faulty_stream),
        cmocka_unit_test(test_read_macos_faulty_ended_stream),
        cmocka_unit_test(test_read_macos_faulty_ended_stream_in_restart_streak),
        cmocka_unit_test(test_read_macos_faulty_ended_stream_after_healthy_run_in_restart_streak),
        cmocka_unit_test(test_read_macos_stream_external_sigterm),
        cmocka_unit_test_teardown(test_read_macos_shutdown_before_read, teardown_macos_log_shutdown),
        cmocka_unit_test_teardown(test_read_macos_shutdown_during_read, teardown_macos_log_shutdown),
        cmocka_unit_test(test_read_macos_faulty_waitpid),
        cmocka_unit_test(test_read_macos_log_ignored),
        // Test w_macos_log_ndjson_to_syslog
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_log_event),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_embedded_newline),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_activity_parent),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_activity_parent_stream),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_activity_no_parent),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_activity_missing_ids),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_state_event),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_missing_fields),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_not_a_log),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_invalid_json),
        cmocka_unit_test(test_w_macos_log_ndjson_to_syslog_truncated),
        // Test w_macos_log_getlog (ndjson)
        cmocka_unit_test_setup_teardown(test_w_macos_log_getlog_ndjson_header_then_log, setup_macos_log_ndjson, teardown_macos_log_ndjson),
        cmocka_unit_test_setup_teardown(test_w_macos_log_getlog_ndjson_skips_non_log, setup_macos_log_ndjson, teardown_macos_log_ndjson),
        cmocka_unit_test_setup_teardown(test_w_macos_log_getlog_ndjson_incomplete_line, setup_macos_log_ndjson, teardown_macos_log_ndjson),
        cmocka_unit_test_setup_teardown(test_w_macos_log_getlog_ndjson_old_context_completed, setup_macos_log_ndjson, teardown_macos_log_ndjson),
        cmocka_unit_test_setup_teardown(test_w_macos_log_getlog_ndjson_force_send_discards_context, setup_macos_log_ndjson, teardown_macos_log_ndjson),
        cmocka_unit_test_setup_teardown(test_w_macos_log_getlog_ndjson_line_too_long, setup_macos_log_ndjson, teardown_macos_log_ndjson),
        cmocka_unit_test_setup_teardown(test_w_macos_log_getlog_ndjson_line_fills_buffer, setup_macos_log_ndjson, teardown_macos_log_ndjson),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
