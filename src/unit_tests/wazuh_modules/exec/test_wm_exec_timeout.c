/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Test corresponding to how wm_exec() stops a command that outlives its timeout. These tests
 * run real commands: only kill() is wrapped, to record the signals sent before delivering them,
 * setpgid(), to make a child block or get a signal before exec, and clock_gettime(), to step
 * the wall clock.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include <sys/stat.h>

#include "shared.h"
#include "../../../wazuh_modules/wmodules.h"

#define MAX_KILLS 8

int __real_kill(pid_t pid, int sig);

static struct {
    pid_t pid;
    int sig;
} kills[MAX_KILLS];
static size_t kills_count;

int __wrap_kill(pid_t pid, int sig) {
    // Signal 0 only probes whether the process still exists
    if (sig != 0 && kills_count < MAX_KILLS) {
        kills[kills_count].pid = pid;
        kills[kills_count].sig = sig;
        kills_count++;
    }

    return __real_kill(pid, sig);
}

int __real_setpgid(pid_t pid, pid_t pgid);

// Locked by the test across fork(), so a child that locks it blocks forever, as one does when it
// inherits a lock that another thread was holding.
static pthread_mutex_t inherited_lock = PTHREAD_MUTEX_INITIALIZER;
static bool block_before_exec;

// Signal that the child raises on itself before exec, or 0
static int raise_before_exec;

int __wrap_setpgid(pid_t pid, pid_t pgid) {
    // Only the child calls it on itself
    if (pid == 0) {
        if (raise_before_exec != 0) {
            raise(raise_before_exec);
        }

        if (block_before_exec) {
            pthread_mutex_lock(&inherited_lock);
        }
    }

    return __real_setpgid(pid, pgid);
}

int __real_clock_gettime(clockid_t clock_id, struct timespec *tp);

// Seconds added to the CLOCK_REALTIME reads made from user space: always (skew), or from a given
// moment on (step). The kernel's own clock is not shifted, so a deadline handed to
// pthread_cond_timedwait() sees a skew as a step made right after the deadline was read: a
// negative skew is a forward step, a positive one a backward step. A step reaches the deadlines
// compared in user space.
static time_t realtime_skew;
static time_t realtime_step;
static struct timespec realtime_step_at;    // CLOCK_MONOTONIC time the step applies from, or zero

int __wrap_clock_gettime(clockid_t clock_id, struct timespec *tp) {
    const int ret = __real_clock_gettime(clock_id, tp);

    if (ret == 0 && clock_id == CLOCK_REALTIME) {
        tp->tv_sec += realtime_skew;

        if (realtime_step_at.tv_sec != 0) {
            struct timespec now;
            __real_clock_gettime(CLOCK_MONOTONIC, &now);

            if (now.tv_sec > realtime_step_at.tv_sec ||
                (now.tv_sec == realtime_step_at.tv_sec && now.tv_nsec >= realtime_step_at.tv_nsec)) {
                tp->tv_sec += realtime_step;
            }
        }
    }

    return ret;
}

static struct timespec monotonic_now(void) {
    struct timespec now;
    __real_clock_gettime(CLOCK_MONOTONIC, &now);
    return now;
}

static long elapsed_ms_since(const struct timespec *start) {
    const struct timespec now = monotonic_now();
    return (now.tv_sec - start->tv_sec) * 1000 + (now.tv_nsec - start->tv_nsec) / 1000000;
}

// Step the wall clock by seconds, ms milliseconds from now
static void step_realtime_in(long ms, time_t seconds) {
    struct timespec at = monotonic_now();

    at.tv_sec += ms / 1000;
    at.tv_nsec += (ms % 1000) * 1000000;

    if (at.tv_nsec >= 1000000000) {
        at.tv_sec++;
        at.tv_nsec -= 1000000000;
    }

    realtime_step = seconds;
    realtime_step_at = at;
}

static void reset_realtime(void) {
    realtime_skew = 0;
    realtime_step = 0;
    memset(&realtime_step_at, 0, sizeof(realtime_step_at));
}

static int setup(void **state) {
    (void)state;
    kills_count = 0;
    wm_kill_timeout = 1;
    reset_realtime();
    return 0;
}

static int teardown(void **state) {
    (void)state;
    wm_kill_timeout = 0;
    reset_realtime();
    return 0;
}

static int setup_blocked_child(void **state) {
    block_before_exec = true;
    pthread_mutex_lock(&inherited_lock);
    return setup(state);
}

static int teardown_blocked_child(void **state) {
    block_before_exec = false;
    pthread_mutex_unlock(&inherited_lock);
    return teardown(state);
}

#define HANDLER_EXIT_CODE 42

// Stands for the shutdown handler of wazuh-modulesd: a child that runs it exits with this code
static void exit_handler(int signum) {
    (void)signum;
    _exit(HANDLER_EXIT_CODE);
}

static struct sigaction previous_sigterm;

static int setup_blocked_child_with_handler(void **state) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = exit_handler;
    sigemptyset(&action.sa_mask);
    sigaction(SIGTERM, &action, &previous_sigterm);
    return setup_blocked_child(state);
}

static int teardown_blocked_child_with_handler(void **state) {
    sigaction(SIGTERM, &previous_sigterm, NULL);
    return teardown_blocked_child(state);
}

static struct sigaction previous_sigalrm;

// wazuh-execd also handles SIGQUIT and SIGALRM
static int setup_child_raising_sigalrm(void **state) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = exit_handler;
    sigemptyset(&action.sa_mask);
    sigaction(SIGALRM, &action, &previous_sigalrm);
    raise_before_exec = SIGALRM;
    return setup(state);
}

static int teardown_child_raising_sigalrm(void **state) {
    raise_before_exec = 0;
    sigaction(SIGALRM, &previous_sigalrm, NULL);
    return teardown(state);
}

static time_t elapsed_since(time_t start) {
    return time(NULL) - start;
}

// The output may carry more than the command wrote: a coverage build dumps its counters in the
// child right before exec and can print a notice to the captured stderr. Only the last line is
// the command's own.
static const char * last_line(const char *output) {
    const size_t len = strlen(output);
    const char *end = (len > 0 && output[len - 1] == '\n') ? output + len - 1 : output + len;
    const char *line = end;

    while (line > output && line[-1] != '\n') {
        line--;
    }

    return line;
}

// Both signals must go to the command's whole process group, SIGTERM first.
static void assert_group_terminated_then_killed(void) {
    assert_int_equal(kills_count, 2);
    assert_true(kills[0].pid < 0);
    assert_int_equal(kills[0].sig, SIGTERM);
    assert_int_equal(kills[1].pid, kills[0].pid);
    assert_int_equal(kills[1].sig, SIGKILL);
}

// The group, child included, ended with the SIGTERM.
static void assert_group_terminated(void) {
    assert_int_equal(kills_count, 1);
    assert_true(kills[0].pid < 0);
    assert_int_equal(kills[0].sig, SIGTERM);
}

// A command that ignores SIGTERM while holding its output pipe must be killed, not waited for.
static void test_wm_exec_kills_command_ignoring_sigterm(void **state) {
    (void)state;
    char command[] = "sh -c \"trap '' TERM; echo started; sleep 60\"";
    char *output = NULL;
    int status = 0;
    const time_t start = time(NULL);

    expect_any(__wrap__mdebug1, formatted_msg); // Did not stop after SIGTERM

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_since(start) < 10);
    assert_non_null(output);
    assert_string_equal(last_line(output), "started\n");
    assert_int_equal(status, 128 + SIGKILL);
    assert_group_terminated_then_killed();

    os_free(output);
}

// Same, for a command run without capturing its output.
static void test_wm_exec_kills_command_ignoring_sigterm_without_output(void **state) {
    (void)state;
    char command[] = "sh -c \"trap '' TERM; sleep 60\"";
    int status = 0;
    const time_t start = time(NULL);

    expect_any(__wrap__mdebug1, formatted_msg); // Did not stop after SIGTERM

    const int ret = wm_exec(command, NULL, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_since(start) < 10);
    assert_int_equal(status, 128 + SIGKILL);
    assert_group_terminated_then_killed();
}

// A process that left the command's process group keeps the output pipe open after the group
// is gone. wm_exec() must stop reading and return instead of waiting for it.
static void test_wm_exec_abandons_pipe_held_outside_group(void **state) {
    (void)state;
    // setsid moves sleep to a new session, out of reach of the signals sent to the group. It
    // execs in place, so $! is the pid of the sleep that holds the pipe. w_strtok() only
    // understands double quotes, hence the quoting of every command here.
    char command[] = "sh -c \"setsid sleep 60 & echo $!\"";
    char *output = NULL;
    int status = 0;
    const time_t start = time(NULL);

    wm_kill_timeout = 0;

    expect_any(__wrap__mdebug1, formatted_msg); // Did not stop after SIGTERM
    expect_any(__wrap__mdebug1, formatted_msg); // Pipe still open: abandoning it

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_since(start) < 10);
    assert_non_null(output);

    const pid_t escaped = (pid_t)strtol(last_line(output), NULL, 10);
    assert_true(escaped > 0);
    __real_kill(escaped, SIGKILL);

    os_free(output);
}

// Same, when the process holding the pipe keeps writing to it: the pipe is never idle, and
// wm_exec() must still stop reading.
static void test_wm_exec_abandons_pipe_written_outside_group(void **state) {
    (void)state;
    // The detached shell prints its own pid every 0.2 s, so the last line read is its pid.
    char command[] = "sh -c \"setsid sh -c 'while :; do echo $$; sleep 0.2; done' &\"";
    char *output = NULL;
    int status = 0;
    const time_t start = time(NULL);

    wm_kill_timeout = 0;

    expect_any(__wrap__mdebug1, formatted_msg); // Did not stop after SIGTERM
    expect_any(__wrap__mdebug1, formatted_msg); // Pipe still open: abandoning it

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_since(start) < 10);
    assert_non_null(output);

    const pid_t escaped = (pid_t)strtol(last_line(output), NULL, 10);
    assert_true(escaped > 0);
    __real_kill(escaped, SIGKILL);

    os_free(output);
}

// A command that sends its output elsewhere closes the pipe right away, and the reader sees end
// of file long before the command exits. Its timeout must still apply.
static void test_wm_exec_kills_command_that_closed_its_output(void **state) {
    (void)state;
    char command[] = "sh -c \"exec >/dev/null 2>&1; trap '' TERM; sleep 60\"";
    char *output = NULL;
    int status = 0;
    const time_t start = time(NULL);

    expect_any(__wrap__mdebug1, formatted_msg); // Did not stop after SIGTERM

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_since(start) < 10);
    assert_int_equal(status, 128 + SIGKILL);
    assert_group_terminated_then_killed();

    os_free(output);
}

// On timeout, SIGTERM can end the only processes holding the pipe while the command itself
// ignores it. End of file then comes without SIGKILL, and the command must not be waited for.
static void test_wm_exec_kills_command_ignoring_sigterm_after_pipe_closed(void **state) {
    (void)state;
    // The background sleep is started before the trap, so SIGTERM ends it and closes the pipe.
    char command[] = "sh -c \"sleep 60 & trap '' TERM; exec >/dev/null 2>&1; while :; do sleep 1; done\"";
    char *output = NULL;
    int status = 0;
    const time_t start = time(NULL);

    expect_any(__wrap__mdebug1, formatted_msg); // Did not stop after SIGTERM

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_since(start) < 10);
    assert_int_equal(status, 128 + SIGKILL);
    assert_int_equal(kills_count, 3);
    assert_true(kills[0].pid < 0);
    assert_int_equal(kills[0].sig, SIGTERM);
    assert_int_equal(kills[1].pid, kills[0].pid);
    assert_int_equal(kills[1].sig, SIGTERM);
    assert_int_equal(kills[2].pid, kills[0].pid);
    assert_int_equal(kills[2].sig, SIGKILL);

    os_free(output);
}

// A command that finishes in time is not signalled at all.
static void test_wm_exec_does_not_signal_command_finishing_in_time(void **state) {
    (void)state;
    char command[] = "echo done";
    char *output = NULL;
    int status = -1;

    const int ret = wm_exec(command, &output, &status, 5, NULL);

    assert_int_equal(ret, 0);
    assert_string_equal(last_line(output), "done\n");
    assert_int_equal(status, 0);
    assert_int_equal(kills_count, 0);

    os_free(output);
}

// A child that blocks before exec is already in the command's process group, and still holds the
// write end of the output pipe. The timeout must stop it and wm_exec() must return.
static void test_wm_exec_stops_child_blocked_before_exec(void **state) {
    (void)state;
    char command[] = "echo never";
    char *output = NULL;
    int status = 0;
    const time_t start = time(NULL);

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_since(start) < 10);
    assert_int_equal(status, 128 + SIGTERM);
    assert_group_terminated();

    os_free(output);
}

// Same, for a command run without capturing its output.
static void test_wm_exec_stops_child_blocked_before_exec_without_output(void **state) {
    (void)state;
    char command[] = "echo never";
    int status = 0;
    const time_t start = time(NULL);

    const int ret = wm_exec(command, NULL, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_since(start) < 10);
    assert_int_equal(status, 128 + SIGTERM);
    assert_group_terminated();
}

// The parent's SIGTERM handler is not the child's: the timeout's SIGTERM ends the child.
static void test_wm_exec_child_does_not_run_parent_sigterm_handler(void **state) {
    (void)state;
    char command[] = "echo never";
    char *output = NULL;
    int status = 0;

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_int_equal(status, 128 + SIGTERM);
    assert_group_terminated();

    os_free(output);
}

// Any signal the parent handles, not only SIGTERM, ends a child that gets it before exec.
static void test_wm_exec_child_does_not_run_parent_sigalrm_handler(void **state) {
    (void)state;
    char command[] = "echo never";
    char *output = NULL;
    int status = 0;

    const int ret = wm_exec(command, &output, &status, 5, NULL);

    assert_int_equal(ret, 0);
    assert_int_equal(status, 128 + SIGALRM);
    assert_int_equal(kills_count, 0);

    os_free(output);
}

// The command runs from the directory it is given.
static void test_wm_exec_in_dir_runs_command_there(void **state) {
    (void)state;
    char command[] = "pwd";
    char *output = NULL;
    int status = -1;

    const int ret = wm_exec_in_dir(command, &output, &status, 5, NULL, "/");

    assert_int_equal(ret, 0);
    assert_string_equal(last_line(output), "/\n");
    assert_int_equal(status, 0);

    os_free(output);
}

// A command that cannot change to its directory is not run from another one, and the reason is logged.
// The exit code is the one of a command that cannot be run.
static void test_wm_exec_in_dir_does_not_run_command_elsewhere(void **state) {
    (void)state;
    char command[] = "echo ran";
    char *output = NULL;
    int status = -1;

    expect_string(__wrap__merror, formatted_msg, "Unable to change working directory to '/nonexistent/wm_exec_dir': No such file or directory (2)");

    const int ret = wm_exec_in_dir(command, &output, &status, 5, NULL, "/nonexistent/wm_exec_dir");

    assert_int_equal(ret, -1);
    assert_null(output);
    assert_int_equal(status, EXECVE_ERROR);
    assert_int_equal(kills_count, 0);
}

// The same, for a work_dir that is a file.
static void test_wm_exec_in_dir_does_not_run_command_from_a_file(void **state) {
    (void)state;
    char command[] = "echo ran";
    char *output = NULL;
    int status = -1;

    expect_string(__wrap__merror, formatted_msg, "Unable to change working directory to '/bin/sh': Not a directory (20)");

    const int ret = wm_exec_in_dir(command, &output, &status, 5, NULL, "/bin/sh");

    assert_int_equal(ret, -1);
    assert_null(output);
    assert_int_equal(status, EXECVE_ERROR);
    assert_int_equal(kills_count, 0);
}

// A command with no program is rejected without running anything, with the exit code of a command
// that cannot be run.
static void test_wm_exec_rejects_empty_command(void **state) {
    (void)state;
    char command[] = "";
    char *output = NULL;
    int status = -1;

    expect_string(__wrap__mdebug1, formatted_msg, "Invalid command: ''");

    const int ret = wm_exec(command, &output, &status, 5, NULL);

    assert_int_equal(ret, -1);
    assert_null(output);
    assert_int_equal(status, EXECVE_ERROR);
}

// A command run from a thread that blocks SIGTERM does not inherit that: the timeout's SIGTERM
// stops it, with no need for SIGKILL.
static void test_wm_exec_command_does_not_inherit_blocked_signals(void **state) {
    (void)state;
    char command[] = "sleep 30";
    char *output = NULL;
    int status = 0;
    sigset_t blocked;
    sigset_t previous;

    sigemptyset(&blocked);
    sigaddset(&blocked, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &blocked, &previous);

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    pthread_sigmask(SIG_SETMASK, &previous, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_int_equal(status, 128 + SIGTERM);
    assert_group_terminated();

    os_free(output);
}

// A forward step of the wall clock while a command runs does not cut it short.
static void test_wm_exec_forward_clock_step_does_not_time_out_command(void **state) {
    (void)state;
    char command[] = "sh -c \"sleep 1; echo done\"";
    char *output = NULL;
    int status = -1;

    realtime_skew = -120;

    const int ret = wm_exec(command, &output, &status, 60, NULL);

    assert_int_equal(ret, 0);
    assert_non_null(output);
    assert_string_equal(last_line(output), "done\n");
    assert_int_equal(status, 0);
    assert_int_equal(kills_count, 0);

    os_free(output);
}

// Same while the command is reaped: one that closed its output early is waited for until its
// timeout, whatever the wall clock does meanwhile.
static void test_wm_exec_forward_clock_step_does_not_time_out_command_being_reaped(void **state) {
    (void)state;
    char command[] = "sh -c \"exec >/dev/null 2>&1; sleep 2\"";
    char *output = NULL;
    int status = -1;

    step_realtime_in(500, 120);

    const int ret = wm_exec(command, &output, &status, 60, NULL);

    assert_int_equal(ret, 0);
    assert_int_equal(status, 0);
    assert_int_equal(kills_count, 0);

    os_free(output);
}

// A backward step of the wall clock does not let a hung command run past its timeout.
static void test_wm_exec_backward_clock_step_does_not_extend_timeout(void **state) {
    (void)state;
    char command[] = "sleep 30";
    char *output = NULL;
    int status = 0;
    const struct timespec start = monotonic_now();

    realtime_skew = 8;

    const int ret = wm_exec(command, &output, &status, 1, NULL);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed_ms_since(&start) < 5000);
    assert_int_equal(status, 128 + SIGTERM);
    assert_group_terminated();

    os_free(output);
}

// A forward step does not shorten the time a command gets between SIGTERM and SIGKILL.
static void test_wm_exec_forward_clock_step_keeps_kill_timeout(void **state) {
    (void)state;
    char command[] = "sh -c \"trap '' TERM; echo started; sleep 60\"";
    char *output = NULL;
    int status = 0;
    const struct timespec start = monotonic_now();

    wm_kill_timeout = 2;
    realtime_skew = -120;

    expect_any(__wrap__mdebug1, formatted_msg); // Did not stop after SIGTERM

    const int ret = wm_exec(command, &output, &status, 1, NULL);
    const long elapsed = elapsed_ms_since(&start);

    assert_int_equal(ret, WM_ERROR_TIMEOUT);
    assert_true(elapsed >= 2500);   // 1 s timeout, then 2 s before SIGKILL
    assert_true(elapsed < 10000);
    assert_non_null(output);
    assert_string_equal(last_line(output), "started\n");
    assert_int_equal(status, 128 + SIGKILL);
    assert_group_terminated_then_killed();

    os_free(output);
}

// add_path goes before PATH for the command only: the caller's environment does not change.
static void test_wm_exec_add_path_only_for_command(void **state) {
    (void)state;
    char dir[] = "/tmp/wm_exec_add_path_XXXXXX";
    char script[PATH_MAX];
    char expected_path[OS_SIZE_6144];
    char expected_msg[OS_SIZE_6144 + 64];
    char command[] = "wm_exec_add_path_test";
    char *output = NULL;
    int status = -1;

    assert_non_null(mkdtemp(dir));
    snprintf(script, sizeof(script), "%s/%s", dir, command);

    FILE *fp = fopen(script, "w");
    assert_non_null(fp);
    fprintf(fp, "#!/bin/sh\necho \"$PATH\"\n");
    fclose(fp);
    assert_int_equal(chmod(script, 0755), 0);

    const char *env_path = getenv("PATH");
    char *path_before = env_path ? strdup(env_path) : NULL;

    if (path_before) {
        snprintf(expected_path, sizeof(expected_path), "%s:%s", dir, path_before);
    } else {
        snprintf(expected_path, sizeof(expected_path), "%s", dir);
    }

    snprintf(expected_msg, sizeof(expected_msg), "New 'PATH' environment variable set: '%s'", expected_path);
    expect_string(__wrap__mdebug1, formatted_msg, expected_msg);

    const int ret = wm_exec(command, &output, &status, 5, dir);

    assert_int_equal(ret, 0);
    assert_int_equal(status, 0);
    assert_non_null(output);
    assert_int_equal(strncmp(last_line(output), expected_path, strlen(expected_path)), 0);
    assert_string_equal(last_line(output) + strlen(expected_path), "\n");

    if (path_before) {
        assert_string_equal(getenv("PATH"), path_before);
    } else {
        assert_null(getenv("PATH"));
    }

    os_free(output);
    os_free(path_before);
    unlink(script);
    rmdir(dir);
}

// A PATH too large to extend is left as it is, and the command still runs.
static void test_wm_exec_add_path_keeps_environment_if_too_large(void **state) {
    (void)state;
    char command[] = "/bin/sh -c \"echo ran\"";
    char *output = NULL;
    int status = -1;
    char large_path[OS_SIZE_6144 + 1];

    const char *env_path = getenv("PATH");
    char *path_before = env_path ? strdup(env_path) : NULL;

    memset(large_path, 'a', sizeof(large_path) - 1);
    large_path[sizeof(large_path) - 1] = '\0';
    assert_int_equal(setenv("PATH", large_path, 1), 0);

    expect_string(__wrap__merror, formatted_msg, "Unable to add '/opt/unused' to PATH: PATH environment variable too large.");

    const int ret = wm_exec(command, &output, &status, 5, "/opt/unused");

    if (path_before) {
        setenv("PATH", path_before, 1);
    } else {
        unsetenv("PATH");
    }

    assert_int_equal(ret, 0);
    assert_int_equal(status, 0);
    assert_string_equal(last_line(output), "ran\n");

    os_free(output);
    os_free(path_before);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_wm_exec_kills_command_ignoring_sigterm, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_kills_command_ignoring_sigterm_without_output, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_abandons_pipe_held_outside_group, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_abandons_pipe_written_outside_group, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_kills_command_that_closed_its_output, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_kills_command_ignoring_sigterm_after_pipe_closed, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_does_not_signal_command_finishing_in_time, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_stops_child_blocked_before_exec, setup_blocked_child, teardown_blocked_child),
        cmocka_unit_test_setup_teardown(test_wm_exec_stops_child_blocked_before_exec_without_output, setup_blocked_child, teardown_blocked_child),
        cmocka_unit_test_setup_teardown(test_wm_exec_in_dir_runs_command_there, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_child_does_not_run_parent_sigterm_handler, setup_blocked_child_with_handler, teardown_blocked_child_with_handler),
        cmocka_unit_test_setup_teardown(test_wm_exec_child_does_not_run_parent_sigalrm_handler, setup_child_raising_sigalrm, teardown_child_raising_sigalrm),
        cmocka_unit_test_setup_teardown(test_wm_exec_in_dir_does_not_run_command_elsewhere, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_in_dir_does_not_run_command_from_a_file, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_rejects_empty_command, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_command_does_not_inherit_blocked_signals, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_forward_clock_step_does_not_time_out_command, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_forward_clock_step_does_not_time_out_command_being_reaped, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_backward_clock_step_does_not_extend_timeout, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_forward_clock_step_keeps_kill_timeout, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_add_path_only_for_command, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wm_exec_add_path_keeps_environment_if_too_large, setup, teardown),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
