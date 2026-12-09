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

#include "shared.h"
#include "shutdown_watchdog.h"

/* Internal of shutdown_watchdog.c exposed by WAZUH_UNIT_TESTING */
void *shutdown_watchdog(void *arg);

static void *(*started_function)(void *) = NULL;
static int create_thread_result = 1;
static int expiries = 0;
static int warnings = 0;

/* The thread is not started: the tests run its function themselves */
int __wrap_CreateThread(void * (*function_pointer)(void *), __attribute__((unused)) void *data) {
    started_function = function_pointer;
    return create_thread_result;
}

void __wrap__mwarn(__attribute__((unused)) const char *file, __attribute__((unused)) int line,
                   __attribute__((unused)) const char *func, __attribute__((unused)) const char *msg, ...) {
    warnings++;
}

static void on_expiry(void) {
    expiries++;
}

static int test_setup(void **state) {
    (void) state;
    started_function = NULL;
    create_thread_result = 1;
    expiries = 0;
    warnings = 0;
    return 0;
}

static void test_start_runs_the_watchdog_in_a_thread(void **state) {
    (void) state;

    assert_true(w_start_shutdown_watchdog(27, on_expiry));
    assert_ptr_equal(started_function, shutdown_watchdog);
    assert_int_equal(expiries, 0);
}

static void test_start_reports_a_thread_that_did_not_start(void **state) {
    (void) state;
    create_thread_result = 0;

    assert_false(w_start_shutdown_watchdog(27, on_expiry));
}

/* The watchdog waits for the limit, warns and hands over to the caller's function */
static void test_watchdog_calls_back_at_the_time_limit(void **state) {
    time_t started = w_get_monotonic_time();

    (void) state;
    assert_true(w_start_shutdown_watchdog(2, on_expiry));

    assert_null(started_function(NULL));

    assert_true(w_get_monotonic_time() - started >= 1);
    assert_int_equal(warnings, 1);
    assert_int_equal(expiries, 1);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_start_runs_the_watchdog_in_a_thread, test_setup),
        cmocka_unit_test_setup(test_start_reports_a_thread_that_did_not_start, test_setup),
        cmocka_unit_test_setup(test_watchdog_calls_back_at_the_time_limit, test_setup),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
