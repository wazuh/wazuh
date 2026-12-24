/* Copyright (C) Wazuh Inc.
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
#include <string.h>

#include "logcollector.h"
#include "shared.h"
#include "../wrappers/common.h"
#include "../wrappers/libc/stdio_wrappers.h"

#define MAX_READ (OS_MAXSTR - OS_LOG_HEADER - 256)

static char output[MAX_READ + 2];
static char expected[OS_MAXSTR + 1];

static int group_setup(void ** state) {
    test_mode = 1;
    return 0;
}

static int group_teardown(void ** state) {
    test_mode = 0;
    return 0;
}

static int test_setup(void ** state) {
    memset(output, 0, sizeof(output));
    memset(expected, 0, sizeof(expected));
    return 0;
}

int __wrap_w_msg_hash_queues_push(const char *str, char *file, unsigned long size, logtarget *targets, char queue_mq) {
    check_expected(str);
    return 0;
}

int __wrap_check_ignore_and_restrict(OSList * ignore_exp, OSList * restrict_exp, const char *log_line) {
    return 0;
}

/* Run read_fullcommand() on an output of len bytes and expect a single event */
static void run_fullcommand(char *alias, char *out, size_t len, const char *event) {
    FILE *fp = (FILE *) 1;
    logreader lf = { .command = "cmd", .alias = alias };
    int rc = 0;

    expect_popen(lf.command, "r", fp);
    expect_fread(out, len);
    expect_string(__wrap_w_msg_hash_queues_push, str, event);
    expect_value(__wrap_pclose, __stream, fp);
    will_return(__wrap_pclose, 0);

    read_fullcommand(&lf, &rc, 0);
}

void test_read_fullcommand_multiline_without_trailing_newline(void **state) {
    run_fullcommand("full-nonl", "line1\nline2", strlen("line1\nline2"), "wazuh: output: 'full-nonl':\nline1\nline2");
}

void test_read_fullcommand_single_line_without_trailing_newline(void **state) {
    run_fullcommand("full-single", "only-line", strlen("only-line"), "wazuh: output: 'full-single':\nonly-line");
}

void test_read_fullcommand_trims_trailing_newline(void **state) {
    run_fullcommand("full-nl", "line1\nline2\n", strlen("line1\nline2\n"), "wazuh: output: 'full-nl':\nline1\nline2");
}

void test_read_fullcommand_drops_trailing_blank_lines(void **state) {
    run_fullcommand("full-blank", "line1\n\n\n", strlen("line1\n\n\n"), "wazuh: output: 'full-blank':\nline1");
}

void test_read_fullcommand_drops_runs_of_empty_lines(void **state) {
    run_fullcommand("full-runs", "a\n\nb\n\n\nc\n\n\n\nd\n", strlen("a\n\nb\n\n\nc\n\n\n\nd\n"),
                    "wazuh: output: 'full-runs':\na\nb\nc\nd");
}

void test_read_fullcommand_crlf_output(void **state) {
    run_fullcommand("full-crlf", "a\r\n\r\nb\r\n", strlen("a\r\n\r\nb\r\n"), "wazuh: output: 'full-crlf':\na\nb");
}

void test_read_fullcommand_cut_output_drops_partial_line(void **state) {
    memset(output, 'a', MAX_READ + 1);
    output[9] = '\n';

    run_fullcommand("full-cut", output, MAX_READ + 1, "wazuh: output: 'full-cut':\naaaaaaaaa");
}

void test_read_fullcommand_cut_output_drops_partial_line_and_blank_lines(void **state) {
    memset(output, 'a', MAX_READ + 1);
    memcpy(output + 9, "\n\n\n", 3);

    run_fullcommand("full-cut-blank", output, MAX_READ + 1, "wazuh: output: 'full-cut-blank':\naaaaaaaaa");
}

void test_read_fullcommand_cut_output_at_line_end_keeps_last_line(void **state) {
    memset(output, 'a', MAX_READ + 1);
    output[9] = '\n';
    output[MAX_READ - 1] = '\n';
    snprintf(expected, sizeof(expected), "wazuh: output: 'full-cut-eol':\n%.*s", MAX_READ - 1, output);

    run_fullcommand("full-cut-eol", output, MAX_READ + 1, expected);
}

void test_read_fullcommand_cut_output_without_newline_keeps_truncated_line(void **state) {
    memset(output, 'a', MAX_READ + 1);
    snprintf(expected, sizeof(expected), "wazuh: output: 'full-cut-long':\n%.*s", MAX_READ, output);

    run_fullcommand("full-cut-long", output, MAX_READ + 1, expected);
}

void test_read_fullcommand_cut_output_newline_in_extra_byte_keeps_last_line(void **state) {
    memset(output, 'a', MAX_READ + 1);
    output[9] = '\n';
    output[MAX_READ] = '\n';
    snprintf(expected, sizeof(expected), "wazuh: output: 'full-cut-next':\n%.*s", MAX_READ, output);

    run_fullcommand("full-cut-next", output, MAX_READ + 1, expected);
}

void test_read_fullcommand_cut_output_crlf_across_boundary_keeps_last_line(void **state) {
    memset(output, 'a', MAX_READ + 1);
    output[9] = '\n';
    output[MAX_READ - 1] = '\r';
    output[MAX_READ] = '\n';
    snprintf(expected, sizeof(expected), "wazuh: output: 'full-cut-crlf':\n%.*s", MAX_READ - 1, output);

    run_fullcommand("full-cut-crlf", output, MAX_READ + 1, expected);
}

void test_read_fullcommand_cut_output_cr_in_extra_byte_keeps_last_line(void **state) {
    memset(output, 'a', MAX_READ + 1);
    output[9] = '\n';
    output[MAX_READ] = '\r';
    snprintf(expected, sizeof(expected), "wazuh: output: 'full-cut-cr':\n%.*s", MAX_READ, output);

    run_fullcommand("full-cut-cr", output, MAX_READ + 1, expected);
}

void test_read_fullcommand_cut_output_blank_lines_before_long_line_keeps_truncated_line(void **state) {
    memset(output, 'a', MAX_READ + 1);
    memcpy(output, "\r\n\n", 3);
    snprintf(expected, sizeof(expected), "wazuh: output: 'full-cut-lead':\n%.*s", MAX_READ - 3, output + 3);

    run_fullcommand("full-cut-lead", output, MAX_READ + 1, expected);
}

void test_read_fullcommand_output_fills_buffer_without_trailing_newline(void **state) {
    memset(output, 'a', MAX_READ);
    memcpy(output + MAX_READ - 4, "\nEND", 4);
    snprintf(expected, sizeof(expected), "wazuh: output: 'full-fill':\n%s", output);

    run_fullcommand("full-fill", output, MAX_READ, expected);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_read_fullcommand_multiline_without_trailing_newline, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_single_line_without_trailing_newline, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_trims_trailing_newline, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_drops_trailing_blank_lines, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_drops_runs_of_empty_lines, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_crlf_output, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_cut_output_drops_partial_line, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_cut_output_drops_partial_line_and_blank_lines, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_cut_output_at_line_end_keeps_last_line, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_cut_output_without_newline_keeps_truncated_line, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_cut_output_newline_in_extra_byte_keeps_last_line, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_cut_output_crlf_across_boundary_keeps_last_line, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_cut_output_cr_in_extra_byte_keeps_last_line, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_cut_output_blank_lines_before_long_line_keeps_truncated_line, test_setup),
        cmocka_unit_test_setup(test_read_fullcommand_output_fills_buffer_without_trailing_newline, test_setup),
    };
    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
