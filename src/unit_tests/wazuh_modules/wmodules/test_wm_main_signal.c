/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * A SIGTERM delivered to a thread that holds the child process list lock must not stop wazuh-modulesd from exiting,
 * and a second SIGTERM must not cut the shutdown's grace wait short. They run in child processes with the real exit(),
 * its atexit cleanup, the real sleep and the real signal delivery, in a binary of their own so that exit() and
 * nanosleep() are not wrapped.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <pthread.h>
#include <unistd.h>
#include <sys/wait.h>

#define main wm_main
#include "../../../wazuh_modules/main.c"
#undef main

#include "../../wrappers/wazuh/shared/debug_op_wrappers.h"

#define CHILD_TIMEOUT_MS 10000

/* OSList_AddData() runs inside wm_append_sid() with the child process list lock held. The wrapper parks the calling
   thread there until the test releases it, so a signal can be delivered while the lock is held. */

static pthread_mutex_t park_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t park_cond = PTHREAD_COND_INITIALIZER;
static bool parked = false;
static bool released = false;

void * __real_OSList_AddData(OSList * list, void * data);

void * __wrap_OSList_AddData(OSList * list, void * data) {
    pthread_mutex_lock(&park_mutex);
    parked = true;
    pthread_cond_broadcast(&park_cond);
    while (!released) {
        pthread_cond_wait(&park_cond, &park_mutex);
    }
    pthread_mutex_unlock(&park_mutex);

    return __real_OSList_AddData(list, data);
}

static void * append_sid_thread(__attribute__((unused)) void * arg) {
    wm_append_sid(12345);
    return NULL;
}

static void child_main(void) {
    pthread_t thread;
    static char msg[64];

    snprintf(msg, sizeof(msg), "Signal received: %d, handling.", SIGTERM);
    expect_string(__wrap__mdebug2, formatted_msg, msg);
    expect_string(__wrap__minfo, formatted_msg, "Shutting down Wazuh modules.");

    // The same steps that wm_setup() and main() take
    wm_children_pool_init();
    atexit(wm_cleanup);
    wm_signals_configure();

    if (pthread_create(&thread, NULL, append_sid_thread, NULL) != 0) {
        _exit(10);
    }

    pthread_mutex_lock(&park_mutex);
    while (!parked) {
        pthread_cond_wait(&park_cond, &park_mutex);
    }
    pthread_mutex_unlock(&park_mutex);

    // The thread holds the child process list lock: deliver the service manager's SIGTERM to it
    if (pthread_kill(thread, SIGTERM) != 0) {
        _exit(11);
    }

    const int signum = wm_wait_shutdown_signal();

    // The interrupted thread resumes and releases the lock
    pthread_mutex_lock(&park_mutex);
    released = true;
    pthread_cond_broadcast(&park_cond);
    pthread_mutex_unlock(&park_mutex);
    pthread_join(thread, NULL);

    // Drop the fake sid so that the cleanup never signals a real process group
    wm_remove_sid(12345);

    // Shut down as the main thread does: the real exit() runs wm_cleanup(), which takes the same lock
    wm_shutdown(signum);
    _exit(12);
}

/* A second SIGTERM 300 ms into the 1 s grace wait of the shutdown. The module's stop() callback checks that the
   handler ran and that the whole wait elapsed. */

#define GRACE_MIN_MS 950

static struct timespec grace_start;

static void grace_stop(__attribute__((unused)) void * data) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    const long elapsed_ms = (now.tv_sec - grace_start.tv_sec) * 1000 + (now.tv_nsec - grace_start.tv_nsec) / 1000000;

    if (wm_shutdown_signum != SIGTERM) {
        _exit(13);
    }
    _exit(elapsed_ms >= GRACE_MIN_MS ? EXIT_SUCCESS : 14);
}

static wm_context grace_ctx = { .name = "grace", .stop = grace_stop };
static wmodule grace_module = { .context = &grace_ctx };

static void * second_signal_thread(__attribute__((unused)) void * arg) {
    // Only the main thread can take the signal, so it interrupts the grace wait
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &set, NULL);

    usleep(300000);
    kill(getpid(), SIGTERM);
    return NULL;
}

static void grace_child_main(void) {
    pthread_t thread;
    static char msg[64];

    snprintf(msg, sizeof(msg), "Signal received: %d, handling.", SIGTERM);
    expect_string(__wrap__mdebug2, formatted_msg, msg);
    expect_string(__wrap__minfo, formatted_msg, "Shutting down Wazuh modules.");

    wm_signals_configure();
    wmodules = &grace_module;

    clock_gettime(CLOCK_MONOTONIC, &grace_start);

    if (pthread_create(&thread, NULL, second_signal_thread, NULL) != 0) {
        _exit(10);
    }

    wm_shutdown(SIGTERM);
    _exit(12);
}

static void run_child(void (*child)(void)) {
    fflush(NULL);
    const pid_t pid = fork();
    assert_int_not_equal(pid, -1);

    if (pid == 0) {
        child();
    }

    int status = 0;
    pid_t rc = 0;

    for (int waited = 0; waited < CHILD_TIMEOUT_MS; waited += 10) {
        rc = waitpid(pid, &status, WNOHANG);
        if (rc != 0) {
            break;
        }
        usleep(10000);
    }

    if (rc == 0) {
        kill(pid, SIGKILL);
        waitpid(pid, &status, 0);
        fail_msg("wazuh-modulesd did not exit within %d ms after SIGTERM", CHILD_TIMEOUT_MS);
    }

    assert_int_equal(rc, pid);
    assert_true(WIFEXITED(status));
    assert_int_equal(WEXITSTATUS(status), EXIT_SUCCESS);
}

static void test_sigterm_on_thread_holding_children_lock(__attribute__((unused)) void ** state) {
    run_child(child_main);
}

static void test_second_sigterm_keeps_grace_wait(__attribute__((unused)) void ** state) {
    run_child(grace_child_main);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_sigterm_on_thread_holding_children_lock),
        cmocka_unit_test(test_second_sigterm_keeps_grace_wait),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
