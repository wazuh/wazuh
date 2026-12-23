/* Copyright (C) 2026, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>

#include "../../logcollector/logcollector.h"
#include "../../headers/shared.h"
#include "../wrappers/common.h"
#include "../wrappers/libc/stdio_wrappers.h"

extern int maximum_lines;
extern int __real_fclose(FILE *stream);

static int group_setup(void ** state) {
    test_mode = 1;
    maximum_lines = 0;
    return 0;
}

static int group_teardown(void ** state) {
    test_mode = 0;
    return 0;
}

int __wrap_can_read() {
    return mock_type(int);
}

int __wrap_w_msg_hash_queues_push(const char *str, char *file, unsigned long size, logtarget *targets, char queue_mq) {
    check_expected(str);
    return 0;
}

int __wrap_check_ignore_and_restrict(OSList * ignore_exp, OSList * restrict_exp, const char *log_line) {
    return 0;
}

/* The command output is a real pipe; the test writes to its other end */
static FILE *open_output(int *writer) {
    int fds[2];
    FILE *output;

    assert_int_equal(pipe(fds), 0);
    output = fdopen(fds[0], "r");
    assert_non_null(output);
    *writer = fds[1];
    return output;
}

static void write_output(int writer, const char *data) {
    assert_int_equal(write(writer, data, strlen(data)), (ssize_t)strlen(data));
}

void test_read_command_skips_empty_lines(void **state) {
    int writer;
    FILE *fp = open_output(&writer);
    logreader lf = { .command = "printf 'line1\\n\\nline2\\n'", .alias = "cmd-alias" };
    int rc = 0;

    write_output(writer, "line1\n\nline2\n");
    close(writer);

    expect_popen(lf.command, "r", fp);
    will_return_always(__wrap_can_read, 1);
    expect_string(__wrap_w_msg_hash_queues_push, str, "ossec: output: 'cmd-alias': line1");
    expect_string(__wrap_w_msg_hash_queues_push, str, "ossec: output: 'cmd-alias': line2");
    expect_value(__wrap_pclose, __stream, fp);
    will_return(__wrap_pclose, 0);

    read_command(&lf, &rc, 0);
    assert_null(lf.cmd_output);
    assert_null(lf.cmd_buffer);

    __real_fclose(fp);
}

void test_read_command_does_not_wait_for_output(void **state) {
    int writer;
    FILE *fp = open_output(&writer);
    logreader lf = { .command = "cmd", .alias = "cmd-alias" };
    int rc = 0;

    write_output(writer, "line1\npart");

    expect_popen(lf.command, "r", fp);
    will_return_always(__wrap_can_read, 1);
    expect_string(__wrap_w_msg_hash_queues_push, str, "ossec: output: 'cmd-alias': line1");

    read_command(&lf, &rc, 0);
    assert_ptr_equal(lf.cmd_output, fp);
    assert_int_equal(lf.cmd_length, 4);

    write_output(writer, "ial");
    close(writer);

    expect_string(__wrap_w_msg_hash_queues_push, str, "ossec: output: 'cmd-alias': partial");
    expect_value(__wrap_pclose, __stream, fp);
    will_return(__wrap_pclose, 0);

    read_command(&lf, &rc, 0);
    assert_null(lf.cmd_output);

    __real_fclose(fp);
}

void test_read_command_resumes_after_stop(void **state) {
    int writer;
    FILE *fp = open_output(&writer);
    logreader lf = { .command = "cmd", .alias = "cmd-alias" };
    int rc = 0;

    write_output(writer, "line1\nline2\n");

    expect_popen(lf.command, "r", fp);
    will_return(__wrap_can_read, 1);
    will_return(__wrap_can_read, 1);
    expect_string(__wrap_w_msg_hash_queues_push, str, "ossec: output: 'cmd-alias': line1");
    will_return(__wrap_can_read, 0);

    read_command(&lf, &rc, 0);
    assert_ptr_equal(lf.cmd_output, fp);

    close(writer);
    will_return_always(__wrap_can_read, 1);
    expect_string(__wrap_w_msg_hash_queues_push, str, "ossec: output: 'cmd-alias': line2");
    expect_value(__wrap_pclose, __stream, fp);
    will_return(__wrap_pclose, 0);

    read_command(&lf, &rc, 0);
    assert_null(lf.cmd_output);

    __real_fclose(fp);
}

void test_read_command_resumes_after_max_lines(void **state) {
    int writer;
    FILE *fp = open_output(&writer);
    logreader lf = { .command = "cmd", .alias = "cmd-alias" };
    int rc = 0;

    maximum_lines = 1;
    write_output(writer, "line1\nline2\n");
    close(writer);

    expect_popen(lf.command, "r", fp);
    will_return_always(__wrap_can_read, 1);
    expect_string(__wrap_w_msg_hash_queues_push, str, "ossec: output: 'cmd-alias': line1");

    read_command(&lf, &rc, 0);
    assert_ptr_equal(lf.cmd_output, fp);

    expect_string(__wrap_w_msg_hash_queues_push, str, "ossec: output: 'cmd-alias': line2");

    read_command(&lf, &rc, 0);
    assert_ptr_equal(lf.cmd_output, fp);

    expect_value(__wrap_pclose, __stream, fp);
    will_return(__wrap_pclose, 0);

    read_command(&lf, &rc, 0);
    assert_null(lf.cmd_output);

    maximum_lines = 0;
    __real_fclose(fp);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_read_command_skips_empty_lines),
        cmocka_unit_test(test_read_command_does_not_wait_for_output),
        cmocka_unit_test(test_read_command_resumes_after_stop),
        cmocka_unit_test(test_read_command_resumes_after_max_lines),
    };
    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
