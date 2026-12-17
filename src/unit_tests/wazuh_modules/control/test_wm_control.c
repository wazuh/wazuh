/*
 * Wazuh Module for Agent control - Unit Tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <poll.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "../../wrappers/common.h"
#include "../../wrappers/libc/stdio_wrappers.h"
#include "../../wrappers/posix/stat_wrappers.h"
#include "../../wrappers/posix/unistd_wrappers.h"
#include "../../wrappers/wazuh/wazuh_modules/wm_control_wrappers.h"
#include "wm_control.h"

/* WM_CONTROL_LOGTAG expands to ARGV0 ":control".
 * For the manager build ARGV0 is "wazuh-manager-modulesd". */
#define WM_CONTROL_TEST_LOGTAG "wazuh-manager-modulesd:control"
#define WM_CONTROL_TEST_PROCESS_UID 1000

static int received_commands;
static int sent_responses;
static int closed_fds[2];
static size_t closed_fds_count;
static bool shutdown_after_credentials;
static int recv_errno_on_empty;
/* Off by default: gcov writes its coverage files through open() at exit. */
static bool open_mocked;

/* ------------------------------------------------------------------ */
/* Setup / teardown                                                     */
/* ------------------------------------------------------------------ */

static int setup_test_mode(void **state) {
    test_mode = 1;
    wm_shutdown_requested = 0;
    received_commands = 0;
    sent_responses = 0;
    closed_fds_count = 0;
    shutdown_after_credentials = false;
    recv_errno_on_empty = 0;
    return 0;
}

static int teardown_test_mode(void **state) {
    test_mode = 0;
    wm_shutdown_requested = 0;
    open_mocked = false;
    return 0;
}

int __wrap_OS_BindUnixDomainWithPerms(const char *path, int type, int max_msg_size, uid_t uid, gid_t gid, mode_t perm) {
    check_expected(path);
    check_expected(type);
    check_expected(max_msg_size);
    check_expected(uid);
    check_expected(gid);
    check_expected(perm);
    return mock_type(int);
}

uid_t __wrap_getuid(void) {
    return WM_CONTROL_TEST_PROCESS_UID;
}

int __wrap_wm_select_interruptible(int sock, fd_set *fdset) {
    check_expected(sock);
    assert_non_null(fdset);
    return mock_type(int);
}

int __wrap_accept(int sock, struct sockaddr *address, socklen_t *address_len) {
    check_expected(sock);
    assert_null(address);
    assert_null(address_len);
    return mock_type(int);
}

int __wrap_getsockopt(int socket, int level, int option, void *value, socklen_t *value_size) {
    check_expected(socket);
    check_expected(level);
    check_expected(option);
    assert_int_equal(*value_size, sizeof(struct ucred));

    struct ucred *credentials = value;
    credentials->uid = mock_type(uid_t);

    if (shutdown_after_credentials) {
        wm_shutdown_requested = 1;
    }

    return mock_type(int);
}

int __wrap_OS_RecvUnix(int socket, int size, char *buffer) {
    check_expected(socket);
    check_expected(size);

    const char *message = mock_type(const char *);
    const int length = mock_type(int);
    if (length > 0) {
        memcpy(buffer, message, length);
    } else if (length == -1) {
        errno = ECONNRESET;
    } else if (length == 0 && recv_errno_on_empty != 0) {
        errno = recv_errno_on_empty;
    }
    received_commands++;
    wm_shutdown_requested = 1;
    return length;
}

int __wrap_OS_SetRecvTimeout(int socket, long seconds, long useconds) {
    check_expected(socket);
    check_expected(seconds);
    check_expected(useconds);
    return mock_type(int);
}

int __wrap_OS_SendUnix(int socket, const char *message, int size) {
    check_expected(socket);
    check_expected(message);
    check_expected(size);
    sent_responses++;
    return mock_type(int);
}

int __wrap_close(int fd) {
    if (closed_fds_count < sizeof(closed_fds) / sizeof(closed_fds[0])) {
        closed_fds[closed_fds_count++] = fd;
    }
    return 0;
}

int __wrap_pipe(int pipefd[2]) {
    pipefd[0] = mock_type(int);
    pipefd[1] = mock_type(int);
    return mock_type(int);
}

int __wrap_poll(struct pollfd *fds, nfds_t nfds, int timeout) {
    check_expected(fds[0].fd);
    check_expected(fds[0].events);
    check_expected(nfds);
    check_expected(timeout);
    return mock_type(int);
}

int __wrap_CreateThread(void *(*function_pointer)(void *), void *data) {
    const int outcome = mock_type(int);
    if (outcome != 0) {
        function_pointer(data);
    }
    return outcome == 1;
}

extern int __real_open(const char *path, int flags, ...);

int __wrap_open(const char *path, int flags, ...) {
    if (!open_mocked) {
        va_list args;
        va_start(args, flags);
        const mode_t mode = (flags & O_CREAT) ? va_arg(args, mode_t) : 0;
        va_end(args);
        return __real_open(path, flags, mode);
    }
    check_expected(path);
    check_expected(flags);
    const int fd = mock_type(int);
    if (fd < 0) {
        errno = EACCES;
    }
    return fd;
}

extern int __real_close(int fd);

extern int __real_prctl(int option, ...);

int __wrap_prctl(int option, ...) {
    va_list args;
    va_start(args, option);
    const unsigned long arg2 = va_arg(args, unsigned long);
    const unsigned long arg3 = va_arg(args, unsigned long);
    const unsigned long arg4 = va_arg(args, unsigned long);
    const unsigned long arg5 = va_arg(args, unsigned long);
    va_end(args);
    if (!test_mode) {
        return __real_prctl(option, arg2, arg3, arg4, arg5);
    }
    check_expected(option);
    return mock_type(int);
}

static void expect_no_new_privs(bool no_new_privs) {
    expect_value(__wrap_prctl, option, PR_GET_NO_NEW_PRIVS);
    will_return(__wrap_prctl, no_new_privs ? 1 : 0);
}

/* state is the output of systemctl is-active for the action's path unit; NULL for none. */
static void expect_request_watched(const char *action, const char *state) {
    static char command[128];
    snprintf(command, sizeof(command), "systemctl is-active wazuh-manager-service-control-%s.path 2>/dev/null", action);
    FILE *fp = (FILE *)2;
    expect_popen(command, "r", fp);
    will_return(__wrap_fgets, state);
    expect_value(__wrap_fgets, __stream, fp);
    expect_value(__wrap_pclose, __stream, fp);
    will_return(__wrap_pclose, 0);
}

/* Without NoNewPrivileges the request file is used when the helper has no set-user-ID bit. */
static void expect_helper_stat(int result, mode_t mode) {
    static struct stat helper;
    helper.st_mode = mode;
    expect_string(__wrap_stat, __file, "bin/wazuh-manager-service-control");
    will_return(__wrap_stat, result == 0 ? &helper : NULL);
    will_return(__wrap_stat, result);
}

/* A real descriptor, so the fstat on it is real too. */
static int open_regular_file(void) {
    char path[] = "/tmp/test_wm_control_XXXXXX";
    const int fd = mkstemp(path);
    assert_true(fd >= 0);
    unlink(path);
    return fd;
}

static void expect_service_control_accepted(pid_t pid, int thread_outcome) {
    expect_no_new_privs(false);
    expect_helper_stat(0, S_IFREG | S_ISUID | 0750);
    will_return(__wrap_pipe, 10);
    will_return(__wrap_pipe, 11);
    will_return(__wrap_pipe, 0);
    will_return(__wrap_fork, pid);

    expect_value(__wrap_poll, fds[0].fd, 10);
    expect_value(__wrap_poll, fds[0].events, POLLIN | POLLHUP);
    expect_value(__wrap_poll, nfds, 1);
    expect_value(__wrap_poll, timeout, 5000);
    will_return(__wrap_poll, 1);
    will_return(__wrap_read, "1");
    will_return(__wrap_read, 1);
    will_return(__wrap_CreateThread, thread_outcome);

    if (thread_outcome != 0) {
        expect_value(__wrap_waitpid, __pid, pid);
        expect_value(__wrap_waitpid, __options, 0);
        will_return(__wrap_waitpid, 0);
        will_return(__wrap_waitpid, pid);
    }

    if (thread_outcome != 1) {
        expect_value(__wrap_waitpid, __pid, pid);
        expect_value(__wrap_waitpid, __options, WNOHANG);
        will_return(__wrap_waitpid, 0);
        will_return(__wrap_waitpid, thread_outcome == 0 ? 0 : -1);
    }
}

static void expect_control_peer(uid_t peer_uid, int socket, int peer) {
    expect_string(__wrap__mtinfo, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Starting control thread.");

    expect_string(__wrap_OS_BindUnixDomainWithPerms, path, CONTROL_SOCK);
    expect_value(__wrap_OS_BindUnixDomainWithPerms, type, SOCK_STREAM);
    expect_value(__wrap_OS_BindUnixDomainWithPerms, max_msg_size, OS_MAXSTR);
    expect_value(__wrap_OS_BindUnixDomainWithPerms, uid, getuid());
    expect_any(__wrap_OS_BindUnixDomainWithPerms, gid);
    expect_value(__wrap_OS_BindUnixDomainWithPerms, perm, 0660);
    will_return(__wrap_OS_BindUnixDomainWithPerms, socket);

    expect_value(__wrap_wm_select_interruptible, sock, socket);
    will_return(__wrap_wm_select_interruptible, 1);

    expect_value(__wrap_accept, sock, socket);
    will_return(__wrap_accept, peer);

    expect_value(__wrap_getsockopt, socket, peer);
    expect_value(__wrap_getsockopt, level, SOL_SOCKET);
    expect_value(__wrap_getsockopt, option, SO_PEERCRED);
    will_return(__wrap_getsockopt, peer_uid);
    will_return(__wrap_getsockopt, 0);
}

/* An accepted peer gets a receive timeout, so a client that sends nothing cannot hold the socket. */
static void expect_peer_recv_timeout(int peer) {
    expect_value(__wrap_OS_SetRecvTimeout, socket, peer);
    expect_value(__wrap_OS_SetRecvTimeout, seconds, 3);
    expect_value(__wrap_OS_SetRecvTimeout, useconds, 0);
    will_return(__wrap_OS_SetRecvTimeout, 0);
}

/* ------------------------------------------------------------------ */
/* process_control peer authorization tests                            */
/* ------------------------------------------------------------------ */

static void test_control_peer_uid_matches_process_uid(void **state) {
    const int socket = 100;
    const int peer = 101;
    const char command[] = "unknown";

    expect_control_peer(getuid(), socket, peer);
    expect_peer_recv_timeout(peer);

    expect_value(__wrap_OS_RecvUnix, socket, peer);
    expect_value(__wrap_OS_RecvUnix, size, OS_MAXSTR);
    will_return(__wrap_OS_RecvUnix, command);
    will_return(__wrap_OS_RecvUnix, strlen(command));

    expect_string(__wrap__mtdebug2, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtdebug2, formatted_msg, "Dispatching command: 'unknown'");
    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, "Unknown command: 'unknown'");

    expect_value(__wrap_OS_SendUnix, socket, peer);
    expect_string(__wrap_OS_SendUnix, message, "Err");
    expect_value(__wrap_OS_SendUnix, size, 0);
    will_return(__wrap_OS_SendUnix, 0);

    WM_CONTROL_CONTEXT.start(NULL);

    assert_int_equal(received_commands, 1);
    assert_int_equal(sent_responses, 1);
    assert_int_equal(closed_fds_count, 2);
    assert_int_equal(closed_fds[0], peer);
    assert_int_equal(closed_fds[1], socket);
}

/* The command is the whole message: one cut short by a NUL byte is not the command before the NUL. */
static void assert_control_refuses_embedded_nul(const char *message, int length, const char *expected_log) {
    const int socket = 100;
    const int peer = 101;

    expect_control_peer(getuid(), socket, peer);
    expect_peer_recv_timeout(peer);

    expect_value(__wrap_OS_RecvUnix, socket, peer);
    expect_value(__wrap_OS_RecvUnix, size, OS_MAXSTR);
    will_return(__wrap_OS_RecvUnix, message);
    will_return(__wrap_OS_RecvUnix, length);

    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, expected_log);

    expect_value(__wrap_OS_SendUnix, socket, peer);
    expect_string(__wrap_OS_SendUnix, message, "Err");
    expect_value(__wrap_OS_SendUnix, size, 0);
    will_return(__wrap_OS_SendUnix, 0);

    WM_CONTROL_CONTEXT.start(NULL);

    assert_int_equal(received_commands, 1);
    assert_int_equal(sent_responses, 1);
    assert_int_equal(closed_fds_count, 2);
    assert_int_equal(closed_fds[0], peer);
    assert_int_equal(closed_fds[1], socket);
}

static void test_control_command_with_trailing_nul_is_unknown(void **state) {
    const char message[] = "restart";

    assert_control_refuses_embedded_nul(message, sizeof(message), "Unknown command: 'restart' followed by a NUL byte");
}

static void test_control_command_with_text_after_nul_is_unknown(void **state) {
    const char message[] = "reload\0junk";

    assert_control_refuses_embedded_nul(message, sizeof(message) - 1, "Unknown command: 'reload' followed by a NUL byte");
}

static void test_control_peer_unrelated_uid_is_rejected(void **state) {
    const int socket = 100;
    const int peer = 101;

    shutdown_after_credentials = true;
    expect_control_peer(getuid() + 1, socket, peer);

    expect_string(__wrap__mtwarn, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Rejected unauthorized control socket peer.");

    WM_CONTROL_CONTEXT.start(NULL);

    assert_int_equal(received_commands, 0);
    assert_int_equal(sent_responses, 0);
    assert_int_equal(closed_fds_count, 2);
    assert_int_equal(closed_fds[0], peer);
    assert_int_equal(closed_fds[1], socket);
}

static void test_control_peer_closed_on_receive_error(void **state) {
    const int socket = 100;
    const int peer = 101;
    char expected_msg[OS_SIZE_256];

    expect_control_peer(getuid(), socket, peer);
    expect_peer_recv_timeout(peer);

    expect_value(__wrap_OS_RecvUnix, socket, peer);
    expect_value(__wrap_OS_RecvUnix, size, OS_MAXSTR);
    will_return(__wrap_OS_RecvUnix, NULL);
    will_return(__wrap_OS_RecvUnix, -1);

    snprintf(expected_msg, sizeof(expected_msg), "At process_control(): OS_RecvUnix(): %s", strerror(ECONNRESET));
    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, expected_msg);

    WM_CONTROL_CONTEXT.start(NULL);

    assert_int_equal(received_commands, 1);
    assert_int_equal(sent_responses, 0);
    assert_int_equal(closed_fds_count, 2);
    assert_int_equal(closed_fds[0], peer);
    assert_int_equal(closed_fds[1], socket);
}

static void test_control_peer_closed_on_empty_message(void **state) {
    const int socket = 100;
    const int peer = 101;

    expect_control_peer(getuid(), socket, peer);
    expect_peer_recv_timeout(peer);

    expect_value(__wrap_OS_RecvUnix, socket, peer);
    expect_value(__wrap_OS_RecvUnix, size, OS_MAXSTR);
    will_return(__wrap_OS_RecvUnix, NULL);
    will_return(__wrap_OS_RecvUnix, 0);

    expect_string(__wrap__mtinfo, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Empty message from local client.");

    WM_CONTROL_CONTEXT.start(NULL);

    assert_int_equal(received_commands, 1);
    assert_int_equal(sent_responses, 0);
    assert_int_equal(closed_fds_count, 2);
    assert_int_equal(closed_fds[0], peer);
    assert_int_equal(closed_fds[1], socket);
}

static void test_control_peer_closed_on_receive_timeout(void **state) {
    const int socket = 100;
    const int peer = 101;

    expect_control_peer(getuid(), socket, peer);
    expect_peer_recv_timeout(peer);

    expect_value(__wrap_OS_RecvUnix, socket, peer);
    expect_value(__wrap_OS_RecvUnix, size, OS_MAXSTR);
    will_return(__wrap_OS_RecvUnix, NULL);
    will_return(__wrap_OS_RecvUnix, 0);
    recv_errno_on_empty = EAGAIN;

    expect_string(__wrap__mtwarn, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "A local client sent no command within 3 seconds; connection closed.");

    WM_CONTROL_CONTEXT.start(NULL);

    assert_int_equal(received_commands, 1);
    assert_int_equal(sent_responses, 0);
    assert_int_equal(closed_fds_count, 2);
    assert_int_equal(closed_fds[0], peer);
    assert_int_equal(closed_fds[1], socket);
}

/* ------------------------------------------------------------------ */
/* wm_control_dispatch tests                                            */
/* ------------------------------------------------------------------ */

static void test_dispatch_restart(void **state) {
    char command[] = "restart";
    char *output = NULL;

    expect_string(__wrap__mtdebug2, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtdebug2, formatted_msg, "Dispatching command: 'restart'");
    expect_service_control_accepted(1234, true);

    size_t ret = wm_control_dispatch(command, &output);

    assert_non_null(output);
    assert_string_equal(output, "ok accepted");
    assert_int_equal(ret, strlen("ok accepted"));

    free(output);
}

static void test_dispatch_reload(void **state) {
    char command[] = "reload";
    char *output = NULL;

    expect_string(__wrap__mtdebug2, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtdebug2, formatted_msg, "Dispatching command: 'reload'");
    expect_service_control_accepted(5678, true);

    size_t ret = wm_control_dispatch(command, &output);

    assert_non_null(output);
    assert_string_equal(output, "ok accepted");
    assert_int_equal(ret, strlen("ok accepted"));

    free(output);
}

static void test_dispatch_restart_with_args(void **state) {
    /* Manager commands must contain only the allowlisted action. */
    char command[] = "restart somearg";
    char *output = NULL;

    expect_string(__wrap__mtwarn, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Unexpected arguments for command: 'restart'");

    size_t ret = wm_control_dispatch(command, &output);

    assert_non_null(output);
    assert_string_equal(output, "err Unexpected arguments");
    assert_int_equal(ret, strlen("err Unexpected arguments"));

    free(output);
}

static void test_dispatch_leading_space_is_unknown_command(void **state) {
    /* Nothing before the space: there is no command for the rest to be the arguments of. */
    const char *const inputs[] = {" ", " restart", NULL};

    for (int i = 0; inputs[i]; i++) {
        char command[16];
        char expected_debug[64];
        char expected_error[64];
        char *output = NULL;

        snprintf(command, sizeof(command), "%s", inputs[i]);
        snprintf(expected_debug, sizeof(expected_debug), "Dispatching command: '%s'", inputs[i]);
        snprintf(expected_error, sizeof(expected_error), "Unknown command: '%s'", inputs[i]);

        expect_string(__wrap__mtdebug2, tag, WM_CONTROL_TEST_LOGTAG);
        expect_string(__wrap__mtdebug2, formatted_msg, expected_debug);
        expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
        expect_string(__wrap__mterror, formatted_msg, expected_error);

        size_t ret = wm_control_dispatch(command, &output);

        assert_non_null(output);
        assert_string_equal(output, "Err");
        assert_int_equal(ret, strlen("Err"));

        free(output);
    }
}

static void test_dispatch_unknown_command(void **state) {
    char command[] = "unknowncmd";
    char *output = NULL;

    expect_string(__wrap__mtdebug2, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtdebug2, formatted_msg, "Dispatching command: 'unknowncmd'");

    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, "Unknown command: 'unknowncmd'");

    size_t ret = wm_control_dispatch(command, &output);

    assert_non_null(output);
    assert_string_equal(output, "Err");
    assert_int_equal(ret, strlen("Err"));

    free(output);
}

static void test_dispatch_unknown_command_newline_is_escaped(void **state) {
    /* A newline in client input must not start a new (forged) log line. No space: the first one ends the command. */
    char command[] = "bogus\nwazuh-manager-modulesd:INFO:forged";
    char *output = NULL;

    expect_string(__wrap__mtdebug2, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtdebug2, formatted_msg,
                  "Dispatching command: 'bogus\\nwazuh-manager-modulesd:INFO:forged'");

    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg,
                  "Unknown command: 'bogus\\nwazuh-manager-modulesd:INFO:forged'");

    size_t ret = wm_control_dispatch(command, &output);

    assert_non_null(output);
    assert_string_equal(output, "Err");
    assert_int_equal(ret, strlen("Err"));

    free(output);
}

static void test_dispatch_unknown_command_long_is_truncated(void **state) {
    char command[1024];
    char logged[200];
    char expected_debug[256];
    char expected_error[256];
    char *output = NULL;

    memset(command, 'a', sizeof(command) - 1);
    command[sizeof(command) - 1] = '\0';
    memset(logged, 'a', 128);
    logged[128] = '\0';
    snprintf(expected_debug, sizeof(expected_debug), "Dispatching command: '%s...[truncated]'", logged);
    snprintf(expected_error, sizeof(expected_error), "Unknown command: '%s...[truncated]'", logged);

    expect_string(__wrap__mtdebug2, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtdebug2, formatted_msg, expected_debug);

    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, expected_error);

    size_t ret = wm_control_dispatch(command, &output);

    assert_non_null(output);
    assert_string_equal(output, "Err");
    assert_int_equal(ret, strlen("Err"));

    free(output);
}

static void test_dispatch_with_args_control_chars_are_escaped(void **state) {
    char command[] = "re\rstart\x01 arg";
    char *output = NULL;

    expect_string(__wrap__mtwarn, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Unexpected arguments for command: 're\\rstart\\x01'");

    size_t ret = wm_control_dispatch(command, &output);

    assert_non_null(output);
    assert_string_equal(output, "err Unexpected arguments");
    assert_int_equal(ret, strlen("err Unexpected arguments"));

    free(output);
}

/* ------------------------------------------------------------------ */
/* wm_control_log_input tests                                           */
/* ------------------------------------------------------------------ */

static void test_log_input_escapes_bytes(void **state) {
    char dst[600];
    const char input[] = "a\\b\tc\x7f\xff'd";

    assert_string_equal(wm_control_log_input(input, dst, sizeof(dst)), "a\\\\b\\tc\\x7f\\xff'd");
}

static void test_log_input_exact_limit_not_truncated(void **state) {
    char input[129];
    char dst[600];

    memset(input, 'x', 128);
    input[128] = '\0';

    assert_string_equal(wm_control_log_input(input, dst, sizeof(dst)), input);
}

static void test_log_input_small_buffer_and_null(void **state) {
    char dst[4];

    /* The rendering stops before an escape that would not fit, and stays terminated. */
    assert_string_equal(wm_control_log_input("ab\n", dst, sizeof(dst)), "ab");
    assert_string_equal(wm_control_log_input(NULL, dst, sizeof(dst)), "");
    assert_string_equal(wm_control_log_input("ab", NULL, 0), "");
}

/* ------------------------------------------------------------------ */
/* wm_control_execute_action tests                                      */
/* ------------------------------------------------------------------ */

static void test_execute_action_fork_fails(void **state) {
    char *output = NULL;

    expect_no_new_privs(false);
    /* A helper that cannot be examined is still run. */
    expect_helper_stat(-1, 0);
    will_return(__wrap_pipe, 10);
    will_return(__wrap_pipe, 11);
    will_return(__wrap_pipe, 0);
    will_return(__wrap_fork, -1);
    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_any(__wrap__mterror, formatted_msg);

    size_t ret = __real_wm_control_execute_action("restart", "wazuh-manager", &output);

    assert_non_null(output);
    assert_string_equal(output, "err Cannot fork");
    assert_int_equal(ret, strlen("err Cannot fork"));

    free(output);
}

static void test_execute_action_restart_accepted(void **state) {
    char *output = NULL;

    expect_service_control_accepted(1234, true);

    size_t ret = __real_wm_control_execute_action("restart", "wazuh-manager", &output);

    assert_non_null(output);
    assert_string_equal(output, "ok accepted");
    assert_int_equal(ret, strlen("ok accepted"));

    free(output);
}

static void test_execute_action_reload_accepted(void **state) {
    char *output = NULL;

    expect_service_control_accepted(5678, true);

    size_t ret = __real_wm_control_execute_action("reload", "wazuh-manager", &output);

    assert_non_null(output);
    assert_string_equal(output, "ok accepted");
    assert_int_equal(ret, strlen("ok accepted"));

    free(output);
}

static void test_execute_action_reaper_thread_fails(void **state) {
    char *output = NULL;

    expect_service_control_accepted(9012, false);
    expect_string(__wrap__mtwarn, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Cannot create service control reaper thread for PID '9012'");

    size_t ret = __real_wm_control_execute_action("restart", "wazuh-manager", &output);

    assert_non_null(output);
    assert_string_equal(output, "ok accepted");
    assert_int_equal(ret, strlen("ok accepted"));

    free(output);
}

static void test_execute_action_reaper_detach_fails(void **state) {
    char *output = NULL;

    /* Outcome 2 models a thread that ran even though CreateThread returned 0. */
    expect_service_control_accepted(3456, 2);
    expect_string(__wrap__mtwarn, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Cannot create service control reaper thread for PID '3456'");

    size_t ret = __real_wm_control_execute_action("restart", "wazuh-manager", &output);

    assert_non_null(output);
    assert_string_equal(output, "ok accepted");
    assert_int_equal(ret, strlen("ok accepted"));

    free(output);
}

/* The helper cannot gain root under NoNewPrivileges, nor without its set-user-ID bit: the request is written. */
static void assert_request_written(const char *action, bool no_new_privs) {
    char *output = NULL;
    char request[64];
    char message[128];
    snprintf(request, sizeof(request), "var/service-control/%s", action);
    snprintf(message, sizeof(message), "Requested '%s' from systemd (request '%s')", action, request);
    closed_fds_count = 0;
    const int fd = open_regular_file();

    open_mocked = true;
    expect_no_new_privs(no_new_privs);
    if (!no_new_privs) {
        expect_helper_stat(0, S_IFREG | 0750);
    }
    expect_request_watched(action, "active\n");
    expect_string(__wrap_open, path, request);
    expect_value(__wrap_open, flags, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    will_return(__wrap_open, fd);
    expect_string(__wrap__mtinfo, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, message);

    size_t ret = __real_wm_control_execute_action(action, "wazuh-manager", &output);
    open_mocked = false;

    assert_string_equal(output, "ok accepted");
    assert_int_equal(ret, strlen("ok accepted"));
    assert_int_equal(closed_fds_count, 1);
    assert_int_equal(closed_fds[0], fd);

    __real_close(fd);
    free(output);
}

static void test_execute_action_no_new_privs_writes_request(void **state) {
    assert_request_written("restart", true);
    assert_request_written("reload", true);
}

static void test_execute_action_helper_not_setuid_writes_request(void **state) {
    assert_request_written("restart", false);
}

/* With the path unit inactive (the manager started without systemd), failed or unknown, nothing would run it. */
static void test_execute_action_request_unit_not_active(void **state) {
    const char *states[] = {"inactive\n", "failed\n", NULL};

    for (size_t i = 0; i < sizeof(states) / sizeof(states[0]); i++) {
        char *output = NULL;

        expect_no_new_privs(true);
        expect_request_watched("restart", states[i]);
        expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
        expect_string(__wrap__mterror, formatted_msg,
                      "Cannot request 'restart' from systemd: unit 'wazuh-manager-service-control-restart.path' "
                      "is not active (start the manager with systemctl)");

        size_t ret = __real_wm_control_execute_action("restart", "wazuh-manager", &output);

        assert_string_equal(output, "err Service control request unit not active");
        assert_int_equal(ret, strlen("err Service control request unit not active"));

        free(output);
    }
}

static void test_execute_action_systemd_request_fails(void **state) {
    char *output = NULL;

    open_mocked = true;
    expect_no_new_privs(true);
    expect_request_watched("restart", "active\n");
    expect_string(__wrap_open, path, "var/service-control/restart");
    expect_value(__wrap_open, flags, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    will_return(__wrap_open, -1);
    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg,
                  "Cannot create service control request 'var/service-control/restart': "
                  "Permission denied (13)");

    size_t ret = __real_wm_control_execute_action("restart", "wazuh-manager", &output);

    assert_string_equal(output, "err Cannot write service control request");
    assert_int_equal(ret, strlen("err Cannot write service control request"));
    assert_int_equal(closed_fds_count, 0);

    free(output);
}

static void test_execute_action_systemd_request_not_regular(void **state) {
    char *output = NULL;
    const int fd = open("/dev/null", O_WRONLY);
    assert_true(fd >= 0);

    open_mocked = true;
    expect_no_new_privs(true);
    expect_request_watched("reload", "active\n");
    expect_string(__wrap_open, path, "var/service-control/reload");
    expect_value(__wrap_open, flags, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    will_return(__wrap_open, fd);
    expect_string(__wrap__mterror, tag, WM_CONTROL_TEST_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg,
                  "Service control request 'var/service-control/reload' is not a regular file");

    size_t ret = __real_wm_control_execute_action("reload", "wazuh-manager", &output);
    open_mocked = false;

    assert_string_equal(output, "err Cannot write service control request");
    assert_int_equal(ret, strlen("err Cannot write service control request"));
    assert_int_equal(closed_fds_count, 1);
    assert_int_equal(closed_fds[0], fd);

    __real_close(fd);
    free(output);
}

/* ------------------------------------------------------------------ */
/* wm_control_check_systemd tests                                       */
/* ------------------------------------------------------------------ */

static void test_check_systemd_no_run_dir(void **state) {
    expect_string(__wrap_access, __name, "/run/systemd/system");
    expect_value(__wrap_access, __type, F_OK);
    will_return(__wrap_access, -1);

    bool result = __real_wm_control_check_systemd();

    assert_false(result);
}

static void test_check_systemd_fopen_fails(void **state) {
    expect_string(__wrap_access, __name, "/run/systemd/system");
    expect_value(__wrap_access, __type, F_OK);
    will_return(__wrap_access, 0);

    expect_string(__wrap_fopen, path, "/proc/1/comm");
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, NULL);

    bool result = __real_wm_control_check_systemd();

    assert_false(result);
}

static void test_check_systemd_is_systemd(void **state) {
    FILE *fp = (FILE *)1;

    expect_string(__wrap_access, __name, "/run/systemd/system");
    expect_value(__wrap_access, __type, F_OK);
    will_return(__wrap_access, 0);

    expect_string(__wrap_fopen, path, "/proc/1/comm");
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, fp);

    will_return(__wrap_fgets, "systemd\n");
    expect_value(__wrap_fgets, __stream, fp);

    expect_value(__wrap_fclose, _File, fp);
    will_return(__wrap_fclose, 0);

    bool result = __real_wm_control_check_systemd();

    assert_true(result);
}

static void test_check_systemd_not_systemd(void **state) {
    FILE *fp = (FILE *)1;

    expect_string(__wrap_access, __name, "/run/systemd/system");
    expect_value(__wrap_access, __type, F_OK);
    will_return(__wrap_access, 0);

    expect_string(__wrap_fopen, path, "/proc/1/comm");
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, fp);

    will_return(__wrap_fgets, "init\n");
    expect_value(__wrap_fgets, __stream, fp);

    expect_value(__wrap_fclose, _File, fp);
    will_return(__wrap_fclose, 0);

    bool result = __real_wm_control_check_systemd();

    assert_false(result);
}

static void test_check_systemd_fgets_null(void **state) {
    FILE *fp = (FILE *)1;

    expect_string(__wrap_access, __name, "/run/systemd/system");
    expect_value(__wrap_access, __type, F_OK);
    will_return(__wrap_access, 0);

    expect_string(__wrap_fopen, path, "/proc/1/comm");
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, fp);

    will_return(__wrap_fgets, NULL);
    expect_value(__wrap_fgets, __stream, fp);

    expect_value(__wrap_fclose, _File, fp);
    will_return(__wrap_fclose, 0);

    bool result = __real_wm_control_check_systemd();

    assert_false(result);
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

int main(void) {
    const struct CMUnitTest tests[] = {
        /* process_control peer authorization */
        cmocka_unit_test_setup_teardown(test_control_peer_uid_matches_process_uid,       setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_control_command_with_trailing_nul_is_unknown, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_control_command_with_text_after_nul_is_unknown, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_control_peer_unrelated_uid_is_rejected,     setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_control_peer_closed_on_receive_error,       setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_control_peer_closed_on_empty_message,       setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_control_peer_closed_on_receive_timeout,     setup_test_mode, teardown_test_mode),
        /* wm_control_dispatch */
        cmocka_unit_test_setup_teardown(test_dispatch_restart,            setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_dispatch_reload,             setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_dispatch_restart_with_args,  setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_dispatch_leading_space_is_unknown_command, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_dispatch_unknown_command,    setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_dispatch_unknown_command_newline_is_escaped, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_dispatch_unknown_command_long_is_truncated,  setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_dispatch_with_args_control_chars_are_escaped, setup_test_mode, teardown_test_mode),
        /* wm_control_log_input */
        cmocka_unit_test(test_log_input_escapes_bytes),
        cmocka_unit_test(test_log_input_exact_limit_not_truncated),
        cmocka_unit_test(test_log_input_small_buffer_and_null),
        /* wm_control_execute_action */
        cmocka_unit_test_setup_teardown(test_execute_action_fork_fails,          setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_restart_accepted,     setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_reload_accepted,      setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_reaper_thread_fails,  setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_reaper_detach_fails,  setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_no_new_privs_writes_request, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_helper_not_setuid_writes_request, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_request_unit_not_active, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_systemd_request_fails,  setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_execute_action_systemd_request_not_regular, setup_test_mode, teardown_test_mode),
        /* wm_control_check_systemd */
        cmocka_unit_test_setup_teardown(test_check_systemd_no_run_dir,    setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_check_systemd_fopen_fails,   setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_check_systemd_is_systemd,    setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_check_systemd_not_systemd,   setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_check_systemd_fgets_null,    setup_test_mode, teardown_test_mode),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
