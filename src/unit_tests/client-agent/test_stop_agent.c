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
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../client-agent/agentd.h"

#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

int drain_until_closed(int sock);
int wait_server_close(int sock, time_t deadline);
extern unsigned int stop_deadline_s;

/* Whether the mocked stop message send leaves the connection dead, as send_msg() does on a broken socket */
static bool send_kills_socket;
/* What the mocked stop message send returns: 0 when sent, as send_msg() */
static int send_result;

void __wrap_send_mutex_lock(void) {
    function_called();
}

int __wrap_try_send_agent_stopped_message(void) {
    function_called();
    if (send_kills_socket) {
        atomic_int_set(&agt->sock, -1);
    }
    return send_result;
}

static agent_server servers[1];
static agent global_config;
/* [0] is the agent's end, [1] plays the manager */
static int pair[2];

static int setup(void **state) {
    memset(&global_config, 0, sizeof(global_config));
    memset(servers, 0, sizeof(servers));
    agt = &global_config;
    agt->server = servers;
    agt->rip_id = 0;
    agt->server[0].protocol = IPPROTO_TCP;
    w_mutex_init(&agt->sock.mutex, NULL);

    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0) {
        return -1;
    }
    atomic_int_set(&agt->sock, pair[0]);
    stop_deadline_s = 25;
    agt->max_time_reconnect_try = 60;
    available_server = time(NULL);
    send_kills_socket = false;
    send_result = 0;
    return 0;
}

static int teardown(void **state) {
    close(pair[0]);
    if (pair[1] >= 0) {
        close(pair[1]);
    }
    return 0;
}

static void close_manager_end(void) {
    close(pair[1]);
    pair[1] = -1;
}

static void set_nonblocking(int sock) {
    fcntl(sock, F_SETFL, fcntl(sock, F_GETFL, 0) | O_NONBLOCK);
}

static time_t in_one_second(void) {
    return w_get_monotonic_time() + 1;
}

/* wait_for_stop_to_exit */

static void test_wait_for_stop_returns_when_not_stopping(void **state) {
    alarm(5);
    wait_for_stop_to_exit();
    alarm(0);
}

/* drain_until_closed */

static void test_drain_until_closed_data_then_close(void **state) {
    assert_int_equal(write(pair[1], "ack", 3), 3);
    close_manager_end();

    assert_int_equal(drain_until_closed(pair[0]), 1);
}

static void test_drain_until_closed_still_open(void **state) {
    assert_int_equal(write(pair[1], "ack", 3), 3);
    set_nonblocking(pair[0]);

    assert_int_equal(drain_until_closed(pair[0]), 0);
}

/* wait_server_close */

static void test_wait_server_close_manager_closes(void **state) {
    close_manager_end();

    assert_int_equal(wait_server_close(pair[0], in_one_second()), 1);
}

/* The manager keeps the connection: give up at the deadline, having sent EOF */
static void test_wait_server_close_deadline(void **state) {
    char byte;

    assert_int_equal(wait_server_close(pair[0], in_one_second()), 0);
    assert_int_equal(read(pair[1], &byte, 1), 0);
}

/* A deadline already in the past still gets one look at the socket */
static void test_wait_server_close_deadline_passed(void **state) {
    close_manager_end();

    assert_int_equal(wait_server_close(pair[0], w_get_monotonic_time() - 1), 1);
}

static void test_wait_server_close_invalid_socket(void **state) {
    expect_any(__wrap__mdebug1, formatted_msg);

    assert_int_equal(wait_server_close(-1, in_one_second()), -1);
}

/* notify_server_of_agent_stop */

/* UDP has no connection to wait on: only the message, with nothing logged and no wait */
static void test_stop_udp_sends_plain_message(void **state) {
    agt->server[0].protocol = IPPROTO_UDP;
    expect_function_call(__wrap_send_mutex_lock);
    expect_function_call(__wrap_try_send_agent_stopped_message);

    notify_server_of_agent_stop();
}

/* The mutex is taken before the message, and the stop ends when the manager closes */
static void test_stop_manager_closes(void **state) {
    expect_function_call(__wrap_send_mutex_lock);
    expect_function_call(__wrap_try_send_agent_stopped_message);
    close_manager_end();
    expect_string(__wrap__mdebug1, formatted_msg, "The server closed the connection after the agent stop message.");

    notify_server_of_agent_stop();
}

/* A manager that keeps the connection open gets the deadline warning */
static void test_stop_manager_keeps_connection(void **state) {
    stop_deadline_s = 1;
    expect_function_call(__wrap_send_mutex_lock);
    expect_function_call(__wrap_try_send_agent_stopped_message);
    expect_string(__wrap__mwarn, formatted_msg,
                  "The server did not close the connection within 1 seconds of the stop: "
                  "the agent stop message may not reach it.");

    notify_server_of_agent_stop();
}

/* The send found the connection broken and closed it: a warning, and nothing to wait for */
static void test_stop_send_leaves_no_connection(void **state) {
    send_kills_socket = true;
    send_result = -1;
    expect_function_call(__wrap_send_mutex_lock);
    expect_function_call(__wrap_try_send_agent_stopped_message);
    expect_string(__wrap__mwarn, formatted_msg, "The agent stop message could not be sent to the server.");

    notify_server_of_agent_stop();
}

/* The agent was already offline: nothing to send on, nothing to wait for, nothing logged */
static void test_stop_without_connection(void **state) {
    atomic_int_set(&agt->sock, -1);
    send_result = -1;
    expect_function_call(__wrap_send_mutex_lock);
    expect_function_call(__wrap_try_send_agent_stopped_message);

    notify_server_of_agent_stop();
}

/* The send failed on a connection that stays open: a warning, and the manager closing is not reported as delivery */
static void test_stop_send_fails_on_open_connection(void **state) {
    send_result = -1;
    expect_function_call(__wrap_send_mutex_lock);
    expect_function_call(__wrap_try_send_agent_stopped_message);
    expect_string(__wrap__mwarn, formatted_msg, "The agent stop message could not be sent to the server.");
    close_manager_end();

    notify_server_of_agent_stop();
}

/* The wait ends in an error, not at the deadline: the warning says so */
static void test_stop_close_fails(void **state) {
    /* Not a socket, so the half-close fails */
    int not_a_socket = open("/dev/null", O_RDONLY);

    assert_true(not_a_socket >= 0);
    atomic_int_set(&agt->sock, not_a_socket);
    expect_function_call(__wrap_send_mutex_lock);
    expect_function_call(__wrap_try_send_agent_stopped_message);
    expect_any(__wrap__mdebug1, formatted_msg);
    expect_string(__wrap__mwarn, formatted_msg,
                  "The connection to the server failed after the agent stop message: it may not reach the server.");

    notify_server_of_agent_stop();
    close(not_a_socket);
}

/* The server stopped answering before the stop: no wait for it, and a warning that says why */
static void test_stop_server_stopped_answering(void **state) {
    available_server = time(NULL) - 61;
    expect_function_call(__wrap_send_mutex_lock);
    expect_function_call(__wrap_try_send_agent_stopped_message);
    expect_string(__wrap__mwarn, formatted_msg,
                  "The server has not answered for over 60 seconds: the agent stops without waiting for it to read "
                  "the agent stop message.");

    alarm(5);
    notify_server_of_agent_stop();
    alarm(0);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_wait_for_stop_returns_when_not_stopping, setup, teardown),
        cmocka_unit_test_setup_teardown(test_drain_until_closed_data_then_close, setup, teardown),
        cmocka_unit_test_setup_teardown(test_drain_until_closed_still_open, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wait_server_close_manager_closes, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wait_server_close_deadline, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wait_server_close_deadline_passed, setup, teardown),
        cmocka_unit_test_setup_teardown(test_wait_server_close_invalid_socket, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stop_udp_sends_plain_message, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stop_manager_closes, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stop_manager_keeps_connection, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stop_send_leaves_no_connection, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stop_without_connection, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stop_send_fails_on_open_connection, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stop_close_fails, setup, teardown),
        cmocka_unit_test_setup_teardown(test_stop_server_stopped_answering, setup, teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
