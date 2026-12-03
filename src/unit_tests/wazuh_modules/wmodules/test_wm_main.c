/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Tests for the wazuh-modulesd signal handler, the shutdown wait, the shutdown sequence and the
 * setup under a configuration test.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#define main wm_main
#include "../../../wazuh_modules/src/main.c"
#undef main

#include "../../wrappers/wazuh/shared/debug_op_wrappers.h"

/* exit() and nanosleep() are wrapped so the shutdown sequence returns to the test. exit() never returns, so its
   wrapper jumps back to the test instead of returning into the caller. */

static jmp_buf exit_jump;

static bool grace_wait_done = false;
static int shutdown_flag_during_grace_wait = -1;
static bool stopped_before_grace_wait = false;

void __wrap_exit(int code) {
    check_expected(code);
    longjmp(exit_jump, 1);
}

int __wrap_nanosleep(const struct timespec * req, struct timespec * rem) {
    const long seconds = (long)req->tv_sec;
    const long nanoseconds = req->tv_nsec;
    check_expected(seconds);
    check_expected(nanoseconds);

    shutdown_flag_during_grace_wait = wm_shutdown_requested;
    grace_wait_done = true;

    const long left_ns = mock_type(long);

    if (left_ns > 0) {
        // Interrupted by a signal with left_ns still to wait
        rem->tv_sec = left_ns / 1000000000L;
        rem->tv_nsec = left_ns % 1000000000L;
        errno = EINTR;
        return -1;
    }
    return 0;
}

static void expect_nanosleep(long seconds, long nanoseconds, long left_ns) {
    expect_value(__wrap_nanosleep, seconds, seconds);
    expect_value(__wrap_nanosleep, nanoseconds, nanoseconds);
    will_return(__wrap_nanosleep, left_ns);
}

static void run_shutdown(int signum) {
    if (setjmp(exit_jump) == 0) {
        wm_shutdown(signum);
        fail_msg("wm_shutdown() returned instead of calling exit()");
    }
}

// wm_setup() collaborators: a configuration test must stop before the PID file and the children pool.
int __wrap_wm_config(void) {
    return 0;
}

int __wrap_wm_check(void) {
    return 0;
}

void __wrap_w_read_agent_batch(__attribute__((unused)) const char *cfgfile,
                               __attribute__((unused)) const char *sharedcfg,
                               __attribute__((unused)) agent_batch *batch) {
}

int __wrap_getDefine_Int_default(__attribute__((unused)) const char *high_name,
                                 __attribute__((unused)) const char *low_name,
                                 __attribute__((unused)) int min,
                                 __attribute__((unused)) int max,
                                 int default_val) {
    return default_val;
}

gid_t __wrap_Privsep_GetGroup(__attribute__((unused)) const char *name) {
    return getgid();
}

int __wrap_Privsep_SetGroup(__attribute__((unused)) gid_t gid) {
    return 0;
}

int __wrap_CreatePID(__attribute__((unused)) const char *name, __attribute__((unused)) int pid) {
    fail_msg("CreatePID() must not run under -t");
    return -1;
}

void __wrap_wm_children_pool_init(void) {
    fail_msg("wm_children_pool_init() must not run under -t");
}

/* Two fake modules: one with a stop() callback and one without. */

static int stop_calls = 0;
static void * stop_data = NULL;

static void fake_stop(void * data) {
    stop_calls++;
    stop_data = data;
    if (!grace_wait_done) {
        stopped_before_grace_wait = true;
    }
}

static wm_context ctx_with_stop = { .name = "with_stop", .stop = fake_stop };
static wm_context ctx_without_stop = { .name = "without_stop" };
static int module_data = 0;
static wmodule module_without_stop = { .context = &ctx_without_stop };
static wmodule module_with_stop = { .context = &ctx_with_stop, .data = &module_data, .next = &module_without_stop };

static int setup(void ** state) {
    (void)state;
    wm_shutdown_signum = 0;
    wm_shutdown_returned = false;
    wm_shutdown_requested = 0;
    grace_wait_done = false;
    shutdown_flag_during_grace_wait = -1;
    stopped_before_grace_wait = false;
    wm_shutdown_pipe[0] = wm_shutdown_pipe[1] = -1;
    flag_foreground = 0;
    stop_calls = 0;
    stop_data = NULL;
    wmodules = &module_with_stop;
    wm_signals_configure();
    return 0;
}

static int teardown(void ** state) {
    (void)state;
    struct sigaction action = { .sa_handler = SIG_DFL };
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, NULL);

    for (int i = 0; i < 2; i++) {
        if (wm_shutdown_pipe[i] >= 0) {
            close(wm_shutdown_pipe[i]);
        }
        wm_shutdown_pipe[i] = -1;
    }
    wm_shutdown_signum = 0;
    wm_shutdown_requested = 0;
    wmodules = NULL;
    return 0;
}

static int pending_bytes(void) {
    char buf[64];
    int total = 0;
    ssize_t n;

    while ((n = read(wm_shutdown_pipe[0], buf, sizeof(buf))) > 0) {
        total += (int)n;
    }
    assert_int_equal(n, -1);
    assert_true(errno == EAGAIN || errno == EWOULDBLOCK);
    return total;
}

/* Tests */

static void test_signals_configure_pipe_flags(void ** state) {
    (void)state;

    for (int i = 0; i < 2; i++) {
        assert_true(wm_shutdown_pipe[i] >= 0);
        assert_true(fcntl(wm_shutdown_pipe[i], F_GETFL) & O_NONBLOCK);
        assert_true(fcntl(wm_shutdown_pipe[i], F_GETFD) & FD_CLOEXEC);
    }

    struct sigaction current;
    assert_int_equal(sigaction(SIGTERM, NULL, &current), 0);
    assert_ptr_equal(current.sa_handler, wm_handler);
    assert_true(current.sa_flags & SA_RESTART);
}

static void test_handler_records_first_signal_and_keeps_errno(void ** state) {
    (void)state;

    errno = EIO;
    wm_handler(SIGTERM);
    assert_int_equal(errno, EIO);
    assert_int_equal(wm_shutdown_signum, SIGTERM);
    assert_int_equal(wm_shutdown_requested, 1);

    // A later signal still wakes the main thread, but the first one is kept
    wm_handler(SIGINT);
    assert_int_equal(wm_shutdown_signum, SIGTERM);

    assert_int_equal(pending_bytes(), 2);
}

static void test_handler_full_pipe_does_not_block(void ** state) {
    (void)state;

    // Fill the pipe: the handler must return instead of blocking on it
    char buf[512] = {0};
    while (write(wm_shutdown_pipe[1], buf, sizeof(buf)) > 0);
    assert_true(errno == EAGAIN || errno == EWOULDBLOCK);

    errno = EBADF;
    wm_handler(SIGTERM);
    assert_int_equal(errno, EBADF);
    assert_int_equal(wm_shutdown_signum, SIGTERM);
}

static void test_wait_returns_signal_and_drains_pipe(void ** state) {
    (void)state;

    wm_handler(SIGTERM);
    wm_handler(SIGTERM);
    wm_handler(SIGTERM);

    assert_int_equal(wm_wait_shutdown_signal(), SIGTERM);
    assert_int_equal(pending_bytes(), 0);
}

static void test_wait_real_signal(void ** state) {
    (void)state;

    // The handler installed by wm_signals_configure() wakes the wait
    assert_int_equal(kill(getpid(), SIGTERM), 0);
    assert_int_equal(wm_wait_shutdown_signal(), SIGTERM);
}

static void test_shutdown_stops_modules_and_exits(void ** state) {
    (void)state;

    static char msg[64];
    snprintf(msg, sizeof(msg), "Signal received: %d, handling.", SIGTERM);

    expect_string(__wrap__mdebug2, formatted_msg, msg);
    expect_nanosleep(1, 0, 0);
    expect_string(__wrap__mdebug1, formatted_msg, "Shutting down Wazuh modules.");
    expect_value(__wrap_exit, code, EXIT_SUCCESS);

    run_shutdown(SIGTERM);

    assert_int_equal(stop_calls, 1);
    assert_ptr_equal(stop_data, &module_data);
}

static void test_shutdown_grace_resumes_after_signal(void ** state) {
    (void)state;

    static char msg[64];
    snprintf(msg, sizeof(msg), "Signal received: %d, handling.", SIGTERM);

    // A second signal interrupts the 1 s wait twice: it resumes with the time left each time
    expect_string(__wrap__mdebug2, formatted_msg, msg);
    expect_nanosleep(1, 0, 700000000L);
    expect_nanosleep(0, 700000000L, 200000000L);
    expect_nanosleep(0, 200000000L, 0);
    expect_string(__wrap__mdebug1, formatted_msg, "Shutting down Wazuh modules.");
    expect_value(__wrap_exit, code, EXIT_SUCCESS);

    run_shutdown(SIGTERM);

    assert_int_equal(stop_calls, 1);
}

static void test_shutdown_unknown_signal_returns(void ** state) {
    (void)state;

    static char msg[64];
    snprintf(msg, sizeof(msg), "unknown signal (%d)", SIGUSR1);

    expect_string(__wrap__merror, formatted_msg, msg);

    wm_shutdown(SIGUSR1);

    assert_int_equal(stop_calls, 0);
}

// The flag is raised by the handler, so it is up during the grace wait (wm_fim_query_json() and
// modulesSync() read it there), and the stop() callbacks still run after the wait.
static void test_sigterm_raises_shutdown_flag_before_grace_wait(void ** state) {
    (void)state;

    static char msg[64];
    snprintf(msg, sizeof(msg), "Signal received: %d, handling.", SIGTERM);

    wm_handler(SIGTERM);
    assert_int_equal(wm_shutdown_requested, 1);

    expect_string(__wrap__mdebug2, formatted_msg, msg);
    expect_nanosleep(1, 0, 0);
    expect_string(__wrap__mdebug1, formatted_msg, "Shutting down Wazuh modules.");
    expect_value(__wrap_exit, code, EXIT_SUCCESS);

    run_shutdown(wm_wait_shutdown_signal());

    assert_int_equal(shutdown_flag_during_grace_wait, 1);
    assert_int_equal(stop_calls, 1);
    assert_false(stopped_before_grace_wait);
}

// -t (configuration test) reads and validates only: it must neither write a PID file nor start the
// children pool, so a configuration check writes nothing under var/run.
static void test_setup_in_test_mode_creates_no_pid_file(void ** state) {
    (void)state;

    flag_test_config = 1;
    flag_foreground = 1;

    wm_setup();

    flag_test_config = 0;
    flag_foreground = 0;
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_setup_in_test_mode_creates_no_pid_file),
        cmocka_unit_test_setup_teardown(test_signals_configure_pipe_flags, setup, teardown),
        cmocka_unit_test_setup_teardown(test_handler_records_first_signal_and_keeps_errno, setup, teardown),
        cmocka_unit_test_setup_teardown(test_handler_full_pipe_does_not_block, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wait_returns_signal_and_drains_pipe, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wait_real_signal, setup, teardown),
        cmocka_unit_test_setup_teardown(test_shutdown_stops_modules_and_exits, setup, teardown),
        cmocka_unit_test_setup_teardown(test_shutdown_grace_resumes_after_signal, setup, teardown),
        cmocka_unit_test_setup_teardown(test_shutdown_unknown_signal_returns, setup, teardown),
        cmocka_unit_test_setup_teardown(test_sigterm_raises_shutdown_flag_before_grace_wait, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
