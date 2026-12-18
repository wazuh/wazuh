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
#include <stdio.h>
#include <string.h>

#include "shared.h"
#include "../../os_auth/auth.h"

#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/os_net/os_net_wrappers.h"
#include "../wrappers/posix/select_wrappers.h"

// Globals and authd_sigblock() from main-server.o, which is not linked into the tests
volatile int running = 1;
volatile int write_pending = 0;
pthread_mutex_t mutex_keys = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t cond_pending = PTHREAD_COND_INITIALIZER;

void authd_sigblock() {
}

void* run_local_server(void *arg);

static int closed_fds[2];
static size_t closed_fds_count;

// Setup / Teardown

static int test_setup(void **state) {
    running = 1;
    closed_fds_count = 0;
    return 0;
}

// Wrappers

int __wrap_accept() {
    return mock();
}

// Counts every close, so an extra one fails the assertion; only the first two are kept.
// Closing the client ends the server loop after the first request.
int __wrap_close(int fd) {
    if (closed_fds_count < sizeof(closed_fds) / sizeof(closed_fds[0])) {
        closed_fds[closed_fds_count] = fd;
    }

    closed_fds_count++;
    running = 0;
    return 0;
}

static void assert_closed_fds(int peer, int socket) {
    assert_int_equal(closed_fds_count, 2);
    assert_int_equal(closed_fds[0], peer);
    assert_int_equal(closed_fds[1], socket);
}

static void expect_request(int socket, int peer, char *input, int length) {
    expect_string(__wrap__mdebug1, formatted_msg, "Local server thread ready.");

    expect_string(__wrap_OS_BindUnixDomain, path, AUTH_LOCAL_SOCK);
    expect_value(__wrap_OS_BindUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_BindUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_BindUnixDomain, socket);

    will_return(__wrap_select, 1);
    will_return(__wrap_accept, peer);
    will_return(__wrap_OS_SetRecvTimeout, 0);

    expect_value(__wrap_OS_RecvSecureTCP, sock, peer);
    expect_value(__wrap_OS_RecvSecureTCP, size, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureTCP, input);
    will_return(__wrap_OS_RecvSecureTCP, length);
}

// Tests

void test_run_local_server_full_size_request(void **state) {
    int socket = 3;
    int peer = 1111;
    char *input = NULL;
    const char *response = "{\"error\":9002,\"message\":\"Parsing JSON input\"}";

    // The receive fills the whole buffer with no terminator, as a request of exactly OS_MAXSTR
    // bytes does. The JSON string is never closed, so the parser reads up to the terminator:
    // without the extra byte, it reads past the buffer.
    os_calloc(OS_MAXSTR + 1, sizeof(char), input);
    memset(input, 'x', OS_MAXSTR);
    memcpy(input, "{\"a\":\"", 6);

    expect_request(socket, peer, input, OS_MAXSTR);

    expect_string(__wrap__merror, formatted_msg, "ERROR 9002: Parsing JSON input.");

    expect_value(__wrap_OS_SendSecureTCP, sock, peer);
    expect_value(__wrap_OS_SendSecureTCP, size, strlen(response));
    expect_string(__wrap_OS_SendSecureTCP, msg, response);
    will_return(__wrap_OS_SendSecureTCP, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Local server thread finished");

    run_local_server(NULL);

    assert_closed_fds(peer, socket);
    os_free(input);
}

void test_run_local_server_empty_request(void **state) {
    int socket = 3;
    int peer = 1111;

    expect_request(socket, peer, "", 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Empty message from local client.");

    expect_string(__wrap__mdebug1, formatted_msg, "Local server thread finished");

    run_local_server(NULL);

    // The client is closed once
    assert_closed_fds(peer, socket);
}

void test_run_local_server_receive_error(void **state) {
    int socket = 3;
    int peer = 1111;

    expect_request(socket, peer, "", OS_SOCKTERR);

    expect_string(__wrap__merror, formatted_msg, "OS_RecvSecureTCP(): response size is bigger than expected");

    expect_string(__wrap__mdebug1, formatted_msg, "Local server thread finished");

    run_local_server(NULL);

    assert_closed_fds(peer, socket);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_run_local_server_full_size_request, test_setup),
        cmocka_unit_test_setup(test_run_local_server_empty_request, test_setup),
        cmocka_unit_test_setup(test_run_local_server_receive_error, test_setup),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
