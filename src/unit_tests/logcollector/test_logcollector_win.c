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
#include <stdlib.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <sys/utime.h>

#include "shared.h"
#include "logcollector.h"

/* These tests use real files: the position where a reopened file resumes depends on its content */

#define TEST_FILE "test_logcollector_win.log"
#define MISSING_FILE "test_logcollector_win_missing.log"
#define SENT "one\ntwo\n"
#define PENDING "three\n"

extern OSHash * files_status;
extern atomic_int_t _startup_completed;

int w_update_hash_node(char * path, int64_t pos);
bool w_file_is_gone(const char * path);

/* Wraps */

void __wrap__merror(__attribute__((unused)) const char * file, __attribute__((unused)) int line,
                    __attribute__((unused)) const char * func, __attribute__((unused)) const char * msg, ...) {
}

void __wrap__mdebug1(__attribute__((unused)) const char * file, __attribute__((unused)) int line,
                     __attribute__((unused)) const char * func, __attribute__((unused)) const char * msg, ...) {
}

/* Opens the test file for any path, without the owner checks of the real one */
FILE * __wrap_w_fopen_vetted_follow(__attribute__((unused)) const char * path, const char * mode) {
    return fopen(TEST_FILE, mode);
}

/* Setup / teardown */

static void write_test_file(const char * content) {
    FILE * fp = fopen(TEST_FILE, "wb");

    assert_non_null(fp);
    assert_int_equal(fwrite(content, 1, strlen(content), fp), strlen(content));
    fclose(fp);
}

static int setup_reopen(__attribute__((unused)) void ** state) {
    files_status = OSHash_Create();
    logff = calloc(2, sizeof(logreader));

    if (files_status == NULL || logff == NULL) {
        return -1;
    }

    logff[0].file = TEST_FILE;
    logff[0].logformat = "syslog";
    logff[0].diff_max_size = DIFF_DEFAULT_SIZE;
    atomic_int_set(&_startup_completed, 1);

    write_test_file(SENT PENDING);
    return 0;
}

static int teardown_reopen(__attribute__((unused)) void ** state) {
    if (logff[0].fp) {
        fclose(logff[0].fp);
    }

    free(logff);
    logff = NULL;
    OSHash_Free(files_status);
    files_status = NULL;
    atomic_int_set(&_startup_completed, 0);
    remove(TEST_FILE);
    return 0;
}

/* handle_file */

/* The lines sent before the file could not be opened are not read again */
void test_handle_file_reopen_resumes_at_bookmark(__attribute__((unused)) void ** state) {
    assert_int_equal(w_update_hash_node(TEST_FILE, strlen(SENT)), 0);

    assert_int_equal(handle_file(0, -1, 1, 1), 0);

    assert_int_equal(w_ftell(logff[0].fp), strlen(SENT));
}

void test_handle_file_reopen_replaced_file_starts_at_beginning(__attribute__((unused)) void ** state) {
    assert_int_equal(w_update_hash_node(TEST_FILE, strlen(SENT)), 0);
    write_test_file("other\ncontent\nin it\n");

    assert_int_equal(handle_file(0, -1, 1, 1), 0);

    assert_int_equal(w_ftell(logff[0].fp), 0);
}

void test_handle_file_reopen_truncated_file_starts_at_beginning(__attribute__((unused)) void ** state) {
    assert_int_equal(w_update_hash_node(TEST_FILE, strlen(SENT)), 0);
    write_test_file("one\n");

    assert_int_equal(handle_file(0, -1, 1, 1), 0);

    assert_int_equal(w_ftell(logff[0].fp), 0);
}

void test_handle_file_reopen_without_bookmark_starts_at_beginning(__attribute__((unused)) void ** state) {
    assert_int_equal(handle_file(0, -1, 1, 1), 0);

    assert_int_equal(w_ftell(logff[0].fp), 0);
}

/* A rotated file is opened without seeking */
void test_handle_file_no_seek_ignores_bookmark(__attribute__((unused)) void ** state) {
    assert_int_equal(w_update_hash_node(TEST_FILE, strlen(SENT)), 0);

    assert_int_equal(handle_file(0, -1, 0, 1), 0);

    assert_int_equal(w_ftell(logff[0].fp), 0);
}

/* The position cannot be restored: the file is closed, not read from its start */
void test_handle_file_reopen_position_error_closes_file(__attribute__((unused)) void ** state) {
    os_file_status_t * status = calloc(1, sizeof(os_file_status_t));

    assert_non_null(status);
    status->offset = strlen(SENT);
    assert_int_equal(OSHash_Add_ex(files_status, MISSING_FILE, status), 2);
    logff[0].file = MISSING_FILE;

    assert_int_equal(handle_file(0, -1, 1, 1), -1);

    assert_null(logff[0].fp);
    assert_ptr_equal(OSHash_Get_ex(files_status, MISSING_FILE), status);
}

static void set_test_file_old(void) {
    struct _utimbuf times = {.actime = 1000000000, .modtime = 1000000000};

    assert_int_equal(_utime(TEST_FILE, &times), 0);
    logff[0].age = 60;
}

/* The reader threads would close it again: its position is kept without reading the file */
void test_handle_file_reopen_aged_file_keeps_bookmark(__attribute__((unused)) void ** state) {
    assert_int_equal(w_update_hash_node(TEST_FILE, strlen(SENT)), 0);
    os_file_status_t * status = OSHash_Get_ex(files_status, TEST_FILE);
    set_test_file_old();

    assert_int_equal(handle_file(0, -1, 1, 1), 0);

    assert_null(logff[0].fp);
    assert_ptr_equal(OSHash_Get_ex(files_status, TEST_FILE), status);
    assert_int_equal(status->offset, strlen(SENT));
}

void test_handle_file_reopen_aged_delayed_file_resumes(__attribute__((unused)) void ** state) {
    assert_int_equal(w_update_hash_node(TEST_FILE, strlen(SENT)), 0);
    os_file_status_t * status = OSHash_Get_ex(files_status, TEST_FILE);
    status->delayed = true;
    set_test_file_old();

    assert_int_equal(handle_file(0, -1, 1, 1), 0);

    assert_int_equal(w_ftell(logff[0].fp), strlen(SENT));
    assert_true(logff[0].delayed);
}

/* w_file_is_gone */

void test_w_file_is_gone_existing_file(__attribute__((unused)) void ** state) {
    assert_false(w_file_is_gone(TEST_FILE));
}

void test_w_file_is_gone_missing_file(__attribute__((unused)) void ** state) {
    assert_true(w_file_is_gone(MISSING_FILE));
}

void test_w_file_is_gone_missing_directory(__attribute__((unused)) void ** state) {
    assert_true(w_file_is_gone("missing_directory\\" TEST_FILE));
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_handle_file_reopen_resumes_at_bookmark, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_handle_file_reopen_replaced_file_starts_at_beginning, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_handle_file_reopen_truncated_file_starts_at_beginning, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_handle_file_reopen_without_bookmark_starts_at_beginning, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_handle_file_no_seek_ignores_bookmark, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_handle_file_reopen_position_error_closes_file, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_handle_file_reopen_aged_file_keeps_bookmark, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_handle_file_reopen_aged_delayed_file_resumes, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_w_file_is_gone_existing_file, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_w_file_is_gone_missing_file, setup_reopen, teardown_reopen),
        cmocka_unit_test_setup_teardown(test_w_file_is_gone_missing_directory, setup_reopen, teardown_reopen),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
