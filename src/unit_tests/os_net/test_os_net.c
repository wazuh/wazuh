/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <setjmp.h>
#include <stdio.h>
#include <cmocka.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>

#include "shared.h"
#include "os_err.h"
#include "sym_load.h"
#include "../../data_provider/include/sysInfo.h"
#include "../../headers/shared.h"
#include "../../os_net/os_net.h"

#include "../wrappers/common.h"
#include "../wrappers/linux/socket_wrappers.h"
#include "../wrappers/posix/stat_wrappers.h"
#include "../wrappers/wazuh/shared/validate_op_wrappers.h"

#define IPV4 "127.0.0.1"
#define IPV6 "::1"
#define IPV6_LINK_LOCAL "FE80:0000:0000:0000:ABCD:ABCD:ABCD:ABCD"
#define PORT 4321
#define SENDSTRING "Hello World!\n"
#define BUFFERSIZE 1024

int __wrap_getuid(void) {
    return mock();
}

int __wrap_getgid(void) {
    return mock();
}

/* errno set by the next __wrap_poll() calls when it fails; 0 leaves errno untouched */
static int wrap_poll_errno = 0;

int __wrap_poll(struct pollfd *fds, __attribute__((unused)) nfds_t nfds, int timeout) {
    check_expected(fds->events);
    check_expected(timeout);

    if (wrap_poll_errno) {
        errno = wrap_poll_errno;
    }

    return mock();
}

time_t __wrap_w_get_monotonic_time(void) {
    return mock_type(time_t);
}

/* Expect a poll() call waiting `timeout_ms` that returns `ret` */
static void expect_poll(short events, int timeout_ms, int ret) {
    expect_value(__wrap_poll, fds->events, events);
    expect_value(__wrap_poll, timeout, timeout_ms);
    will_return(__wrap_poll, ret);
}

static void will_monotonic(time_t now) {
    will_return(__wrap_w_get_monotonic_time, now);
}

// Structs

typedef struct test_struct {
    int server_root_socket;
    int server_client_socket;
    int client_socket;
    int server_socket;
    int timeout;
    char *ret;
    char *msg;
    char socket_path[256];
    struct addrinfo *addr;
} test_struct_t;

// Setup / Teardown

static int test_setup(void **state) {
    test_struct_t *init_data = NULL;
    os_calloc(1,sizeof(test_struct_t),init_data);

    os_calloc(1, sizeof(struct addrinfo), init_data->addr);
    os_calloc(1, sizeof(struct sockaddr), init_data->addr->ai_addr);
    init_data->timeout = 1;

    strncpy(init_data->socket_path, "/tmp/tmp_file-XXXXXX", 256);

    *state = init_data;

    test_mode = 1;
    wrap_send_errno = 0;
    wrap_poll_errno = 0;

    return OS_SUCCESS;
}

static int test_teardown(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    unlink(data->socket_path);

    os_free(data->addr->ai_addr);
    os_free(data->addr);

    os_free(data->msg);
    os_free(data->ret);
    os_free(data);

    test_mode = 0;
    wrap_send_errno = 0;
    wrap_poll_errno = 0;
    wrap_send_capture = NULL;
    wrap_send_capture_size = 0;
    wrap_send_captured = 0;

    return OS_SUCCESS;
}

// Tests

void test_bind_TCP_port_ipv4(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 1);
    will_return(__wrap_setsockopt, 0);
    will_return(__wrap_listen, 0);

    data->server_root_socket = OS_Bindporttcp(PORT, IPV4, 0);
    assert_return_code(data->server_root_socket, 0);
}

void test_bind_TCP_port_null(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 1);
    will_return(__wrap_setsockopt, 0);
    will_return(__wrap_listen, 0);

    data->server_root_socket = OS_Bindporttcp(PORT, NULL, 0);
    assert_return_code(data->server_root_socket, 0);
}

void test_bind_TCP_port_ipv6(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 1);
    will_return(__wrap_setsockopt, 0);
    will_return(__wrap_listen, 0);

    data->server_root_socket = OS_Bindporttcp(PORT, IPV6, 1);
    assert_return_code(data->server_root_socket, 0);
}

void test_connect_TCP_ipv4(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 4);
    will_return(__wrap_bind, 0);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_getsockopt, 0);

    data->client_socket = OS_ConnectTCP(PORT, IPV4, 0, 0);
    assert_return_code(data->client_socket , 0);
}

void test_connect_TCP_ipv6(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 0);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_getsockopt, 0);

    data->client_socket = OS_ConnectTCP(PORT, IPV6, 1, 0);
    assert_return_code(data->client_socket , 0);
}

void test_connect_TCP_ipv6_link_local_no_interface(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 0);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_getsockopt, 0);

    expect_string(__wrap__minfo, formatted_msg, "No network interface provided to use with link-local IPv6 address.");

    data->client_socket = OS_ConnectTCP(PORT, IPV6_LINK_LOCAL, 1, 0);
    assert_return_code(data->client_socket , 0);
}

void test_connect_TCP_ipv6_link_local_with_interface(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 0);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_getsockopt, 0);

    data->client_socket = OS_ConnectTCP(PORT, IPV6_LINK_LOCAL, 1, 1);
    assert_return_code(data->client_socket , 0);
}

void test_accept_TCP(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    char ipbuffer[BUFFERSIZE];

    data->server_root_socket = 0;
    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, 0);

    data->server_client_socket = OS_AcceptTCP(data->server_root_socket, ipbuffer, BUFFERSIZE);
    assert_return_code(data->server_client_socket, 0);

    assert_string_equal(ipbuffer, "0.0.0.0");
}

void test_invalid_accept_TCP(void **state) {
    char buffer[BUFFERSIZE];

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, -1);

    assert_int_equal(OS_AcceptTCP(-1, buffer, BUFFERSIZE), -1);
}

void test_send_TCP(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    data->client_socket = 3;
    will_return(__wrap_send, 1);

    assert_int_equal(OS_SendTCP(data->client_socket, SENDSTRING), 0);
}

void test_invalid_send_TCP(void **state) {
    will_return(__wrap_send, -6);
    assert_int_equal(OS_SendTCP(-1, SENDSTRING), OS_SOCKTERR);
}

void test_send_secure_TCP(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    char ipbuffer[BUFFERSIZE];

    data->client_socket = 3;
    will_return(__wrap_send, 17);

    assert_int_equal(OS_SendSecureTCP(data->client_socket, strlen(SENDSTRING), SENDSTRING), 0);
}

void test_send_TCP_by_size(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    data->server_client_socket = 4;
    will_return(__wrap_send, 6);

    assert_int_equal(OS_SendTCPbySize(data->server_client_socket, 5, SENDSTRING), 0);
}

void test_invalid_send_TCP_by_size(void **state) {
    will_return(__wrap_send, -6);

    assert_int_equal(OS_SendTCPbySize(-1, strlen(SENDSTRING), SENDSTRING), OS_SOCKTERR);
}

void test_recv_TCP_buffer(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    char buffer[BUFFERSIZE];

    data->server_client_socket = 4;
    will_return(__wrap_recv, 13);

    assert_int_equal(OS_RecvTCPBuffer(data->server_client_socket, buffer, BUFFERSIZE), 13);
    assert_string_equal(buffer, SENDSTRING);
}

void test_invalid_recv_TCP_buffer(void **state) {
    char buffer[BUFFERSIZE];
    will_return(__wrap_recv, -1);

    assert_int_equal(OS_RecvTCPBuffer(-1, buffer, BUFFERSIZE), -1);
}

void test_recv_TCP(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    data->client_socket = 3;
    will_return(__wrap_recv, 1);

    data->msg = OS_RecvTCP(data->client_socket, BUFFERSIZE);
    assert_non_null(data->msg);

    assert_string_equal(data->msg, SENDSTRING);
}

void test_invalid_recv_TCP(void **state) {
    will_return(__wrap_recv, NULL);
    assert_null(OS_RecvTCP(-1, BUFFERSIZE));
}

void test_recv_secure_TCP(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    char buffer[BUFFERSIZE];

    data->client_socket = 5;
    will_return(__wrap_recv, 4);
    will_return(__wrap_recv, 13);

    assert_int_equal(OS_RecvSecureTCP(data->client_socket, buffer, BUFFERSIZE), 13);

    assert_string_equal(buffer, SENDSTRING);
}

/* On error, the buffer is left empty: it never keeps stale data or part of a message */
void test_recv_secure_TCP_header_disconnected_empties_buffer(void **state) {
    char buffer[BUFFERSIZE] = "previous data";

    will_return(__wrap_recv, 0);

    assert_int_equal(OS_RecvSecureTCP(5, buffer, BUFFERSIZE), 0);
    assert_string_equal(buffer, "");
}

void test_recv_secure_TCP_header_error_empties_buffer(void **state) {
    char buffer[BUFFERSIZE] = "previous data";

    will_return(__wrap_recv, -1);

    assert_int_equal(OS_RecvSecureTCP(5, buffer, BUFFERSIZE), -1);
    assert_string_equal(buffer, "");
}

void test_recv_secure_TCP_too_long_empties_buffer(void **state) {
    char buffer[BUFFERSIZE] = "previous data";

    // The header announces 13 bytes, one more than the limit
    will_return(__wrap_recv, 4);

    assert_int_equal(OS_RecvSecureTCP(5, buffer, 12), OS_SOCKTERR);
    assert_string_equal(buffer, "");
}

void test_recv_secure_TCP_payload_disconnected_empties_buffer(void **state) {
    char buffer[BUFFERSIZE];

    // The payload read stores data, then the connection is closed before the whole message arrives
    will_return(__wrap_recv, 4);
    will_return(__wrap_recv, 0);

    assert_int_equal(OS_RecvSecureTCP(5, buffer, BUFFERSIZE), 0);
    assert_string_equal(buffer, "");
}

void test_recv_secure_TCP_payload_error_empties_buffer(void **state) {
    char buffer[BUFFERSIZE];

    will_return(__wrap_recv, 4);
    will_return(__wrap_recv, -1);

    assert_int_equal(OS_RecvSecureTCP(5, buffer, BUFFERSIZE), -1);
    assert_string_equal(buffer, "");
}

void test_recv_secure_TCP_zero_size(void **state) {
    char buffer[1] = { 'x' };

    // A zero-size buffer is never written
    will_return(__wrap_recv, 4);

    assert_int_equal(OS_RecvSecureTCP(5, buffer, 0), OS_SOCKTERR);
    assert_int_equal(buffer[0], 'x');
}

void test_send_secure_TCP_timeout_zero_is_plain_send(void **state) {
    will_return(__wrap_send, 17);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 0), 0);
}

/* The send timeout tests use a 5 seconds timeout and a monotonic clock starting at 100.
 * The first clock reading sets the deadline, one more is taken before each poll(). */

void test_send_secure_TCP_timeout_success(void **state) {
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 17);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), 0);
}

void test_send_secure_TCP_timeout_partial_send(void **state) {
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 5);
    will_monotonic(101);
    expect_poll(POLLOUT, 4000, 1);
    will_return(__wrap_send, 12);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), 0);
}

/* The time left shrinks across chunks: the timeout bounds the whole message, not each chunk */
void test_send_secure_TCP_timeout_chunks(void **state) {
    char msg[2500];

    memset(msg, 'a', sizeof(msg));

    /* 4-byte header + 2500 bytes in chunks of at most 1024 bytes */
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 1024);
    will_monotonic(102);
    expect_poll(POLLOUT, 3000, 1);
    will_return(__wrap_send, 1024);
    will_monotonic(104);
    expect_poll(POLLOUT, 1000, 1);
    will_return(__wrap_send, 456);

    assert_int_equal(OS_SendSecureTCPTimeout(3, sizeof(msg), msg, 5), 0);
}

void test_send_secure_TCP_timeout_expired(void **state) {
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 0);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EAGAIN);
}

void test_send_secure_TCP_timeout_deadline_reached_before_poll(void **state) {
    will_monotonic(100);
    will_monotonic(105);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EAGAIN);
}

void test_send_secure_TCP_timeout_expired_after_partial_send(void **state) {
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 5);
    will_monotonic(101);
    expect_poll(POLLOUT, 4000, 0);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EAGAIN);
}

/* A huge timeout must not overflow the milliseconds argument of poll() */
void test_send_secure_TCP_timeout_clamps_poll_timeout(void **state) {
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, (INT_MAX / 1000) * 1000, 1);
    will_return(__wrap_send, 17);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 4000000), 0);
}

void test_send_secure_TCP_timeout_socket_error(void **state) {
    wrap_send_errno = ECONNRESET;
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, -1);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, ECONNRESET);
}

/* Part of the message is already written: the framing is broken, report a dead socket */
void test_send_secure_TCP_timeout_socket_error_after_partial_send(void **state) {
    wrap_send_errno = ENOMEM;
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 5);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, -1);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EPIPE);
}

void test_send_secure_TCP_timeout_send_returns_zero(void **state) {
    wrap_send_errno = ENOMEM;
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 0);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EPIPE);
}

void test_send_secure_TCP_timeout_eintr_on_send(void **state) {
    wrap_send_errno = EINTR;
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, -1);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 17);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), 0);
}

void test_send_secure_TCP_timeout_eintr_on_poll(void **state) {
    wrap_poll_errno = EINTR;
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, -1);
    will_monotonic(101);
    expect_poll(POLLOUT, 4000, 1);
    will_return(__wrap_send, 17);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), 0);
}

void test_send_secure_TCP_timeout_poll_error(void **state) {
    wrap_poll_errno = EBADF;
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, -1);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EBADF);
}

void test_send_secure_TCP_timeout_poll_error_after_partial_send(void **state) {
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 5);
    wrap_poll_errno = EBADF;
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, -1);

    assert_int_equal(OS_SendSecureTCPTimeout(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EPIPE);
}

/* OS_SendSecureTCPComplete() tests: a 5 seconds timeout and a monotonic clock starting at 100. One clock reading
 * before the first send(), one more after an interrupted send() to get the time left, then the readings of
 * OS_SendSecureTCPTimeout() for the rest of the message. */

void test_send_secure_TCP_complete_success(void **state) {
    will_monotonic(100);
    will_return(__wrap_send, 17);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), 0);
}

/* A signal interrupts the send() after part of the message: the rest is written in the time left */
void test_send_secure_TCP_complete_short_write_finished(void **state) {
    will_monotonic(100);
    will_return(__wrap_send, 5);
    will_monotonic(101);
    will_monotonic(101);
    will_monotonic(101);
    expect_poll(POLLOUT, 4000, 1);
    will_return(__wrap_send, 12);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), 0);
}

/* A signal interrupts the send() before it wrote anything: the whole message is written in the time left */
void test_send_secure_TCP_complete_eintr_finished(void **state) {
    wrap_send_errno = EINTR;
    will_monotonic(100);
    will_return(__wrap_send, -1);
    will_monotonic(100);
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 17);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), 0);
}

/* The rest goes out from where the interrupted send() stopped: the stream holds the whole frame once, in order */
void test_send_secure_TCP_complete_short_write_sends_rest_in_order(void **state) {
    static char captured[64];
    char expected[sizeof(uint32_t) + sizeof(SENDSTRING) - 1];
    uint32_t header = wnet_order(strlen(SENDSTRING));

    memcpy(expected, &header, sizeof(header));
    memcpy(expected + sizeof(header), SENDSTRING, strlen(SENDSTRING));
    wrap_send_capture = captured;
    wrap_send_capture_size = sizeof(captured);

    will_monotonic(100);
    will_return(__wrap_send, 5);
    will_monotonic(100);
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    will_return(__wrap_send, 12);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), 0);
    assert_int_equal(wrap_send_captured, sizeof(expected));
    assert_memory_equal(captured, expected, sizeof(expected));
}

/* A signal handler that changes errno during a short write must not hide the broken framing */
void test_send_secure_TCP_complete_short_write_no_time_left_dirty_errno(void **state) {
    wrap_send_errno = ENOENT;
    will_monotonic(100);
    will_return(__wrap_send, 5);
    will_monotonic(105);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, 0);
}

/* SO_SNDTIMEO expired after part of the message: no time left, the short write is reported as before (errno 0) */
void test_send_secure_TCP_complete_short_write_no_time_left(void **state) {
    will_monotonic(100);
    will_return(__wrap_send, 5);
    will_monotonic(105);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, 0);
}

void test_send_secure_TCP_complete_eintr_no_time_left(void **state) {
    wrap_send_errno = EINTR;
    will_monotonic(100);
    will_return(__wrap_send, -1);
    will_monotonic(105);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EINTR);
}

/* Without a timeout an interrupted send() is not finished, as in OS_SendSecureTCP() */
void test_send_secure_TCP_complete_no_timeout(void **state) {
    will_monotonic(100);
    will_return(__wrap_send, 5);
    will_monotonic(100);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 0), OS_SOCKTERR);
    assert_int_equal(errno, 0);
}

/* Errors other than EINTR are not retried */
void test_send_secure_TCP_complete_socket_error(void **state) {
    wrap_send_errno = ECONNRESET;
    will_monotonic(100);
    will_return(__wrap_send, -1);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, ECONNRESET);
}

/* SO_SNDTIMEO expired before anything was written: EAGAIN, as before */
void test_send_secure_TCP_complete_timeout_nothing_written(void **state) {
    wrap_send_errno = EAGAIN;
    will_monotonic(100);
    will_return(__wrap_send, -1);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EAGAIN);
}

/* Part of the message is already written and the rest fails: the framing is broken, report a dead socket */
void test_send_secure_TCP_complete_rest_fails_after_short_write(void **state) {
    will_monotonic(100);
    will_return(__wrap_send, 5);
    will_monotonic(100);
    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLOUT, 5000, 1);
    wrap_send_errno = ENOMEM;
    will_return(__wrap_send, -1);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EPIPE);
}

void test_send_secure_TCP_complete_rest_times_out_after_short_write(void **state) {
    will_monotonic(100);
    will_return(__wrap_send, 5);
    will_monotonic(101);
    will_monotonic(101);
    will_monotonic(101);
    expect_poll(POLLOUT, 4000, 0);

    assert_int_equal(OS_SendSecureTCPComplete(3, strlen(SENDSTRING), SENDSTRING, 5), OS_SOCKTERR);
    assert_int_equal(errno, EAGAIN);
}

void test_recv_secure_TCP_timeout_zero_is_plain_recv(void **state) {
    char buffer[BUFFERSIZE];

    will_return(__wrap_recv, 4);
    will_return(__wrap_recv, 13);

    assert_int_equal(OS_RecvSecureTCPTimeout(5, buffer, BUFFERSIZE, 0), 13);
    assert_string_equal(buffer, SENDSTRING);
}

/* The receive deadline covers the header and the payload together */
void test_recv_secure_TCP_timeout_success(void **state) {
    char buffer[BUFFERSIZE];

    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLIN, 5000, 1);
    will_return(__wrap_recv, 4);
    will_monotonic(102);
    expect_poll(POLLIN, 3000, 1);
    will_return(__wrap_recv, 13);

    assert_int_equal(OS_RecvSecureTCPTimeout(5, buffer, BUFFERSIZE, 5), 13);
    assert_string_equal(buffer, SENDSTRING);
}

void test_recv_secure_TCP_timeout_header_expired(void **state) {
    char buffer[BUFFERSIZE];

    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLIN, 5000, 0);

    assert_int_equal(OS_RecvSecureTCPTimeout(5, buffer, BUFFERSIZE, 5), -1);
    assert_int_equal(errno, EAGAIN);
}

void test_recv_secure_TCP_timeout_payload_expired(void **state) {
    char buffer[BUFFERSIZE];

    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLIN, 5000, 1);
    will_return(__wrap_recv, 4);
    will_monotonic(105);

    assert_int_equal(OS_RecvSecureTCPTimeout(5, buffer, BUFFERSIZE, 5), -1);
    assert_int_equal(errno, EAGAIN);
}

void test_recv_secure_TCP_timeout_payload_poll_expired(void **state) {
    char buffer[BUFFERSIZE];

    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLIN, 5000, 1);
    will_return(__wrap_recv, 4);
    will_monotonic(102);
    expect_poll(POLLIN, 3000, 0);

    assert_int_equal(OS_RecvSecureTCPTimeout(5, buffer, BUFFERSIZE, 5), -1);
    assert_int_equal(errno, EAGAIN);
    assert_string_equal(buffer, "");
}

void test_recv_secure_TCP_timeout_disconnected(void **state) {
    char buffer[BUFFERSIZE];

    will_monotonic(100);
    will_monotonic(100);
    expect_poll(POLLIN, 5000, 1);
    will_return(__wrap_recv, 0);

    assert_int_equal(OS_RecvSecureTCPTimeout(5, buffer, BUFFERSIZE, 5), 0);
}

void test_tcp_invalid_sockets(void **state) {
    char buffer[BUFFERSIZE];
    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, -1);

    assert_int_equal(OS_AcceptTCP(-1, buffer, BUFFERSIZE), -1);
}

void test_bind_UDP_port_ipv4(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 1);

    data->server_socket = OS_Bindportudp(PORT, IPV4, 0);
    assert_return_code(data->server_socket, 0);
}

void test_bind_UDP_port_ipv6(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 1);

    data->server_socket = OS_Bindportudp(PORT, IPV6, 1);
    assert_return_code(data->server_socket, 0);
}

void test_connect_UDP_ipv4(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 4);
    will_return(__wrap_bind, 0);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_getsockopt, 0);

    data->client_socket = OS_ConnectUDP(PORT, IPV4, 0, 0);
    assert_return_code(data->client_socket , 0);
}

void test_connect_UDP_ipv6(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 4);
    will_return(__wrap_bind, 0);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_getsockopt, 0);

    data->client_socket = OS_ConnectUDP(PORT, IPV6, 1, 0);
    assert_return_code(data->client_socket , 0);
}

void test_connect_UDP_ipv6_link_local_no_interface(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 0);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_getsockopt, 0);

    expect_string(__wrap__minfo, formatted_msg, "No network interface provided to use with link-local IPv6 address.");

    data->client_socket = OS_ConnectUDP(PORT, IPV6_LINK_LOCAL, 1, 0);
    assert_return_code(data->client_socket , 0);
}

void test_connect_UDP_ipv6_link_local_with_interface(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    will_return(__wrap_socket, 3);
    will_return(__wrap_bind, 0);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_getsockopt, 0);

    data->client_socket = OS_ConnectUDP(PORT, IPV6_LINK_LOCAL, 1, 1);
    assert_return_code(data->client_socket , 0);
}

void test_send_UDP_by_size(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    data->server_client_socket = 4;
    will_return(__wrap_send, 1);

    assert_int_equal(OS_SendUDPbySize(data->client_socket, strlen(SENDSTRING), SENDSTRING), 0);
}

void test_recv_conn_UDP(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    char buffer[BUFFERSIZE + 1];

    data->server_client_socket = 4;
    will_return(__wrap_recv, 13);

    assert_int_equal(OS_RecvConnUDP(data->server_socket, buffer, BUFFERSIZE), strlen(SENDSTRING));
}

void test_recv_UDP(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    data->server_client_socket = 4;
    will_return(__wrap_recv, 1);

    data->msg = OS_RecvUDP(data->server_client_socket, BUFFERSIZE);
    assert_non_null(data->msg);

    assert_string_equal(data->msg, SENDSTRING);
}

void test_udp_recv_conn_invalid_sockets(void **state) {
    char buffer[BUFFERSIZE + 1];
    will_return(__wrap_recv, -1);

    assert_int_equal(OS_RecvConnUDP(-1, buffer, BUFFERSIZE), 0);
}

void test_udp_send_invalid_sockets(void **state) {
    will_return(__wrap_send, -1);
    assert_int_equal(OS_SendUDPbySize(-1, strlen(SENDSTRING), SENDSTRING), OS_SOCKTERR);
}

void test_udp_recv_invalid_sockets(void **state) {
    will_return(__wrap_recv, -1);
    assert_null(OS_RecvUDP(-1, BUFFERSIZE));
}

void test_recv_unix_invalid_sockets(void **state) {
    char buffer[BUFFERSIZE];
    will_return(__wrap_recvfrom, 0);

    assert_int_equal(OS_RecvUnix(-1, BUFFERSIZE - 1, buffer), 0);
}

void test_send_unix_invalid_sockets(void **state) {
    will_return(__wrap_send, -1);
    assert_int_equal(OS_SendUnix(-1, SENDSTRING, strlen(SENDSTRING)), OS_SOCKTERR);
}

void test_gethost_success(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    char *hostname = "google-public-dns-a.google.com";

    data->addr->ai_family = AF_INET;
    struct sockaddr_in *ipv4 = (struct sockaddr_in *)data->addr->ai_addr;
    ipv4->sin_addr.s_addr = 134744072;

    expect_string(__wrap_getaddrinfo, node, hostname);
    will_return(__wrap_getaddrinfo, data->addr);
    will_return(__wrap_getaddrinfo, 0);

    data->ret = OS_GetHost(hostname, 2);

    assert_non_null(data->ret);
    assert_string_equal(data->ret, "8.8.8.8");
}

void test_gethost_null(void **state) {
    assert_null(OS_GetHost(NULL, 2));
}

void test_gethost_not_exists(void **state) {
    char *hostname = "this.should.not.exist";

    expect_string_count(__wrap_getaddrinfo, node, hostname, 3);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);

    expect_value_count(__wrap_sleep, seconds, 1, 3);

    assert_null(OS_GetHost(hostname, 2));
}

void test_getsocketsize(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    const int msg_size = 1;

    will_return(__wrap_getsockopt, 0);

    assert_return_code(OS_getsocketsize(data->server_socket), msg_size);
}

void test_connect_unix_domain(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    const int msg_size = 1;

    will_return(__wrap_socket, 4);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_fcntl, 0);

    data->client_socket = OS_ConnectUnixDomain(data->socket_path, SOCK_DGRAM, msg_size);
    assert_return_code(data->client_socket , 0);
}

void test_send_unix(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    data->client_socket = 3;
    will_return(__wrap_send, 15);

    assert_int_equal(OS_SendUnix(data->client_socket, SENDSTRING, 0), 0);
}

void test_recv_unix(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    char buffer[BUFFERSIZE];

    data->server_client_socket = 4;
    will_return(__wrap_recvfrom, 14);

    assert_int_equal(OS_RecvUnix(data->server_socket, BUFFERSIZE - 1, buffer), strlen(SENDSTRING) + 1);
    assert_string_equal(buffer, SENDSTRING);
}

void test_send_secure_TCP_cluster_success(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    char req[] = "command";
    data->client_socket = 3;

    will_return(__wrap_send, 5);
    assert_int_equal(OS_SendSecureTCPCluster(data->client_socket, req , SENDSTRING, strlen(SENDSTRING)) , OS_SOCKTERR);
}

void test_send_secure_TCP_cluster_command_null(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    data->client_socket = 3;

    expect_string(__wrap__merror, formatted_msg, "Empty command, not sending message to cluster");
    assert_int_equal(OS_SendSecureTCPCluster(data->client_socket, NULL , SENDSTRING, strlen(SENDSTRING)), -1);
}

void test_send_secure_TCP_cluster_max_payload_exceeded(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    const unsigned MAX_PAYLOAD_SIZE = 1000001;

    char req[] = "command";
    data->client_socket = 3;

    expect_string(__wrap__merror, formatted_msg, "Data of length 1000001 exceeds maximum allowed 1000000");
    assert_int_equal(OS_SendSecureTCPCluster(data->client_socket, req, SENDSTRING, MAX_PAYLOAD_SIZE), -1);
}

void test_send_secure_TCP_cluster_command_size_exceeded(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;

    const unsigned COMMAND_SIZE = 12;

    char req[] = "command size exceeded";
    data->client_socket = 3;

    expect_string(__wrap__merror, formatted_msg, "Command of length 21 exceeds maximum allowed 12");
    assert_int_equal(OS_SendSecureTCPCluster(data->client_socket, req, SENDSTRING, strlen(SENDSTRING)), -1);
}

void test_recv_secure_cluster_TCP_socket_error(void **state) {
	test_struct_t *data  = (test_struct_t *)*state;
	char ret [BUFFERSIZE];

	will_return(__wrap_recv, -1);
	data->client_socket = -1;

	assert_int_equal(OS_RecvSecureClusterTCP(data->client_socket, ret, sizeof(ret)), -1);
}

void test_recv_secure_cluster_TCP_socket_disconected_or_timeout(void **state) {
	test_struct_t *data  = (test_struct_t *)*state;
	char ret [BUFFERSIZE];

	will_return(__wrap_recv, 0);
	data->client_socket = -1;

	assert_int_equal(OS_RecvSecureClusterTCP(data->client_socket, ret, sizeof(ret)), 0);
}

void test_recv_secure_cluster_TCP_wrong_header(void **state) {
	test_struct_t *data  = (test_struct_t *)*state;
	char ret [BUFFERSIZE];

	will_return_always(__wrap_recv, 7);
	data->client_socket = -1;

	assert_int_equal(OS_RecvSecureClusterTCP(data->client_socket, ret, sizeof(ret)), -1);
}

void test_recv_secure_cluster_TCP_cmd_error(void **state) {
	test_struct_t *data  = (test_struct_t *)*state;
	char ret [BUFFERSIZE];

	will_return_always(__wrap_recv, 20);
	data->client_socket = 7;

	assert_int_equal(OS_RecvSecureClusterTCP(data->client_socket, ret, sizeof(ret)), -2);
}

void test_resolve_hostname_success(void ** state){
    test_struct_t *data  = (test_struct_t *)*state;

    data->addr->ai_family = AF_INET;
    struct sockaddr_in *ipv4 = (struct sockaddr_in *)data->addr->ai_addr;
    ipv4->sin_addr.s_addr = 134744072;

    os_strdup("localhost", data->ret);

    expect_string(__wrap_getaddrinfo, node, "localhost");
    will_return(__wrap_getaddrinfo, data->addr);
    will_return(__wrap_getaddrinfo, 0);

    expect_string(__wrap_OS_IsValidIP, ip_address, data->ret);
    expect_value(__wrap_OS_IsValidIP, final_ip, NULL);
    will_return(__wrap_OS_IsValidIP, 0);

    resolve_hostname(&data->ret, 5);

    assert_string_equal(data->ret, "localhost/8.8.8.8");
}

void test_resolve_hostname_valid_ip(void ** state){
    char *hostname = "8.8.8.8";

    expect_string(__wrap_OS_IsValidIP, ip_address, hostname);
    expect_value(__wrap_OS_IsValidIP, final_ip, NULL);
    will_return(__wrap_OS_IsValidIP, 1);

    resolve_hostname(&hostname, 5);
}

void test_resolve_hostname_not_resolved(void ** state){
    test_struct_t *data  = (test_struct_t *)*state;

    os_strdup("localhost", data->ret);

    expect_string(__wrap_OS_IsValidIP, ip_address, data->ret);
    expect_value(__wrap_OS_IsValidIP, final_ip, NULL);
    will_return(__wrap_OS_IsValidIP, 0);

    expect_string_count(__wrap_getaddrinfo, node, "localhost", 6);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);
    will_return(__wrap_getaddrinfo, NULL);
    will_return(__wrap_getaddrinfo, -1);

    expect_value_count(__wrap_sleep, seconds, 1, 6);

    resolve_hostname(&data->ret, 5);

    assert_string_equal(data->ret, "localhost/");
}

void test_get_ip_from_resolved_hostname_ip(void ** state){
    const char *resolved_hostname = "localhost/8.8.8.8";

    const char *ret = get_ip_from_resolved_hostname(resolved_hostname);

    assert_string_equal(ret, "8.8.8.8");
}

void test_get_ip_from_resolved_hostname_no_ip(void ** state){
    const char *resolved_hostname = "localhost/";

    const char *ret = get_ip_from_resolved_hostname(resolved_hostname);

    assert_string_equal(ret, "");
}

// Tests external_socket_connect

void test_external_socket_connect_success(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    const int msg_size = 1;

    will_return(__wrap_socket, 4);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_fcntl, 0);
    will_return(__wrap_setsockopt, 0);
    will_return(__wrap_setsockopt, 0);

    int ret = external_socket_connect(data->socket_path, data->timeout);
    assert_int_equal(ret, 4);
}


void test_external_socket_connect_failed_sent_timeout(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    const int msg_size = 1;

    will_return(__wrap_socket, 4);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_fcntl, 0);
    will_return(__wrap_setsockopt, -1);

    int ret = external_socket_connect(data->socket_path, data->timeout);
    assert_int_equal(ret, -1);
}

void test_external_socket_connect_failed_receive_timeout(void **state) {
    test_struct_t *data  = (test_struct_t *)*state;
    const int msg_size = 1;

    will_return(__wrap_socket, 4);
    will_return(__wrap_connect, 0);
    will_return(__wrap_getsockopt, 0);
    will_return(__wrap_fcntl, 0);
    will_return(__wrap_setsockopt, 0);
    will_return(__wrap_setsockopt, -1);

    int ret = external_socket_connect(data->socket_path, data->timeout);
    assert_int_equal(ret, -1);
}

void get_ipv4_string_fail_size(void ** state) {

    char address[IPSIZE] = {0};
    struct in_addr addr;

#ifndef WIN32
    addr.s_addr = 0x0F0F0F0F;
#else
    addr.u.Byte = 0x0F0F0F0F;
#endif

    int ret = get_ipv4_string(addr, address, 1);

    assert_string_equal(address, "");
    assert_int_equal(ret, OS_INVALID);
}

void get_ipv4_string_success(void ** state) {

    char address[IPSIZE] = {0};
    struct in_addr addr;

#ifndef WIN32
    addr.s_addr = 0x0F0F0F0F;
#else
    addr.u.Byte = 0x0F0F0F0F;
#endif

    int ret = get_ipv4_string(addr, address, IPSIZE);

    assert_string_equal(address, "15.15.15.15");
    assert_int_equal(ret, OS_SUCCESS);
}

void get_ipv6_string_fail_size(void ** state) {

    char address[IPSIZE] = {0};
    struct in6_addr addr6;

    for(unsigned int i = 0; i < 16 ; i++) {
#ifndef WIN32
        addr6.s6_addr[i] = 0x00;
#else
        addr6.u.Byte[i] = 0x00;
#endif
    }

    int ret = get_ipv6_string(addr6, address, 1);

    assert_string_equal(address, "");
    assert_int_equal(ret, OS_INVALID);
}

void get_ipv6_string_success(void ** state) {

    char address[IPSIZE] = {0};
    struct in6_addr addr6;

    for(unsigned int i = 0; i < 16 ; i++) {
#ifndef WIN32
        addr6.s6_addr[i] = 0x10;
#else
        addr6.u.Byte[i] = 0x10;
#endif

    }

    expect_string(__wrap_OS_GetIPv4FromIPv6, ip_address, "1010:1010:1010:1010:1010:1010:1010:1010");
    expect_value(__wrap_OS_GetIPv4FromIPv6, size, IPSIZE);
    will_return(__wrap_OS_GetIPv4FromIPv6, 0);

    expect_string(__wrap_OS_ExpandIPv6, ip_address, "1010:1010:1010:1010:1010:1010:1010:1010");
    expect_value(__wrap_OS_ExpandIPv6, size, IPSIZE);
    will_return(__wrap_OS_ExpandIPv6, 0);

    int ret = get_ipv6_string(addr6, address, IPSIZE);

    assert_string_equal(address, "1010:1010:1010:1010:1010:1010:1010:1010");
    assert_int_equal(ret, OS_SUCCESS);
}

void get_ipv4_numeric_fail(void ** state) {

    const char *address = "Not a valid IP";
    struct in_addr addr;

#ifndef WIN32
    addr.s_addr = 0;
#else
    addr.u.Byte = 0;
#endif

    int ret = get_ipv4_numeric(address, &addr);

    assert_int_equal(ret, OS_INVALID);
}

void get_ipv4_numeric_success(void ** state) {

    const char *address = "15.15.15.15";
    struct in_addr addr;

#ifndef WIN32
    addr.s_addr = 0;
#else
    addr.u.Byte = 0;
#endif

    int ret = get_ipv4_numeric(address, &addr);

    assert_int_equal(ret, OS_SUCCESS);

#ifndef WIN32
    assert_int_equal(addr.s_addr, 0x0F0F0F0F);
#else
    assert_int_equal(addr.u.Byte, 0x0F0F0F0F);
#endif
}

void get_ipv6_numeric_fail(void ** state) {

    const char *address = "Not a valid IP";
    struct in6_addr addr6;

    for(unsigned int i = 0; i < 16 ; i++) {
#ifndef WIN32
        addr6.s6_addr[i] = 0;
#else
        addr6.u.Byte[i] = 0;
#endif
    }

    int ret = get_ipv6_numeric(address, &addr6);

    assert_int_equal(ret, OS_INVALID);

    for(unsigned int i = 0; i < 16 ; i++) {
#ifndef WIN32
        assert_int_equal(addr6.s6_addr[i], 0);
#else
        assert_int_equal(addr6.u.Byte[i], 0);
#endif
    }
}

void get_ipv6_numeric_success(void ** state) {

    const char *address = "1010:1010:1010:1010:1010:1010:1010:1010";
    struct in6_addr addr6;

    for(unsigned int i = 0; i < 16 ; i++) {
#ifndef WIN32
        addr6.s6_addr[i] = 0;
#else
        addr6.u.Byte[i] = 0;
#endif
    }

    int ret = get_ipv6_numeric(address, &addr6);

    assert_int_equal(ret, OS_SUCCESS);

    for(unsigned int i = 0; i < 16 ; i++) {
#ifndef WIN32
        assert_int_equal(addr6.s6_addr[i], 0x10);
#else
        assert_int_equal(addr6.u.Byte[i], 0x10);
#endif
    }
}

void get_ipv6_numeric_compare_compres_ipv6(void ** state) {

    const char *address = "fd17:625c:f037::45ea:97eb";
    const char *address2 = "fd17:625c:f037:0:0:0:45ea:97eb";

    struct in6_addr addr6;
    struct in6_addr addr6_2;

    for(unsigned int i = 0; i < 16 ; i++) {
#ifndef WIN32
        addr6.s6_addr[i] = 0;
        addr6_2.s6_addr[i] = 0;
#else
        addr6.u.Byte[i] = 0;
        addr6_2.u.Byte[i] = 0;
#endif
    }

    int ret = get_ipv6_numeric(address, &addr6);

    assert_int_equal(ret, OS_SUCCESS);

    ret = get_ipv6_numeric(address2, &addr6_2);

    assert_int_equal(ret, OS_SUCCESS);

    for(unsigned int i = 0; i < 16 ; i++) {
#ifndef WIN32
        assert_int_equal(addr6.s6_addr[i], addr6_2.s6_addr[i]);
#else
        assert_int_equal(addr6.u.Byte[i], addr6_2.u.Byte[i]);
#endif
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        /* Bind a TCP port */
        cmocka_unit_test_setup_teardown(test_bind_TCP_port_ipv4, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_bind_TCP_port_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_bind_TCP_port_ipv6, test_setup, test_teardown),

        /* Open a TCP socket */
        cmocka_unit_test_setup_teardown(test_connect_TCP_ipv4, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_connect_TCP_ipv6, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_connect_TCP_ipv6_link_local_no_interface, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_connect_TCP_ipv6_link_local_with_interface, test_setup, test_teardown),

        /* Accept a TCP connection */
        cmocka_unit_test_setup_teardown(test_accept_TCP, test_setup, test_teardown),
        cmocka_unit_test(test_invalid_accept_TCP),

        /* Send a TCP packet */
        cmocka_unit_test_setup_teardown(test_send_TCP, test_setup, test_teardown),
        cmocka_unit_test(test_invalid_send_TCP),

        /* Send secure TCP message */
        cmocka_unit_test_setup_teardown(test_send_secure_TCP, test_setup, test_teardown),

        /* Receive a TCP packet */
        cmocka_unit_test_setup_teardown(test_recv_TCP_buffer, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_TCP, test_setup, test_teardown),
        cmocka_unit_test(test_invalid_recv_TCP),
        cmocka_unit_test(test_invalid_recv_TCP_buffer),

        /* Receive secure TCP message */
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_header_disconnected_empties_buffer, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_header_error_empties_buffer, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_too_long_empties_buffer, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_payload_disconnected_empties_buffer, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_payload_error_empties_buffer, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_zero_size, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_zero_is_plain_send, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_partial_send, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_chunks, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_expired, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_deadline_reached_before_poll, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_expired_after_partial_send, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_clamps_poll_timeout, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_socket_error, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_socket_error_after_partial_send, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_send_returns_zero, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_eintr_on_send, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_eintr_on_poll, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_poll_error, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_timeout_poll_error_after_partial_send, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_short_write_finished, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_eintr_finished, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_short_write_sends_rest_in_order, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_short_write_no_time_left, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_short_write_no_time_left_dirty_errno, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_eintr_no_time_left, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_no_timeout, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_socket_error, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_timeout_nothing_written, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_rest_fails_after_short_write, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_complete_rest_times_out_after_short_write, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_timeout_zero_is_plain_recv, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_timeout_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_timeout_header_expired, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_timeout_payload_expired, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_timeout_payload_poll_expired, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_TCP_timeout_disconnected, test_setup, test_teardown),

        /* Send a TCP packet of a specific size */
        cmocka_unit_test_setup_teardown(test_send_TCP_by_size, test_setup, test_teardown),
        cmocka_unit_test(test_invalid_send_TCP_by_size),
        cmocka_unit_test(test_tcp_invalid_sockets),

        /* Bind a UDP port */
        cmocka_unit_test_setup_teardown(test_bind_UDP_port_ipv4, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_bind_UDP_port_ipv6, test_setup, test_teardown),

        /* Open a UDP socket */
        cmocka_unit_test_setup_teardown(test_connect_UDP_ipv4, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_connect_UDP_ipv6, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_connect_UDP_ipv6_link_local_no_interface, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_connect_UDP_ipv6_link_local_with_interface, test_setup, test_teardown),

        /* Send a UDP packet */
        cmocka_unit_test_setup_teardown(test_send_UDP_by_size, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_udp_send_invalid_sockets, test_setup, test_teardown),

        /* Receive a UDP packet */
        cmocka_unit_test_setup_teardown(test_recv_conn_UDP, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_UDP, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_udp_recv_conn_invalid_sockets, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_udp_recv_invalid_sockets, test_setup, test_teardown),

        /* Bind a unix domain */

        /* Get current maximum size */
        cmocka_unit_test_setup_teardown(test_getsocketsize, test_setup, test_teardown),

        /* Connect unix domain */
        cmocka_unit_test_setup_teardown(test_connect_unix_domain, test_setup, test_teardown),

        /* Send a message using a Unix socket */
        cmocka_unit_test_setup_teardown(test_send_unix, test_setup, test_teardown),
        cmocka_unit_test(test_send_unix_invalid_sockets),

        /* Receive a message using a Unix socket */
        cmocka_unit_test_setup_teardown(test_recv_unix, test_setup, test_teardown),

        /* Call OS_GetHost */
        cmocka_unit_test(test_gethost_null),
        cmocka_unit_test(test_gethost_not_exists),
        cmocka_unit_test_setup_teardown(test_gethost_success, test_setup, test_teardown),

        /* Send secure TCP Cluster message */
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_cluster_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_cluster_command_null, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_cluster_max_payload_exceeded, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_send_secure_TCP_cluster_command_size_exceeded, test_setup, test_teardown),

        /* Receive secure TCP Cluster message */
        cmocka_unit_test_setup_teardown(test_recv_secure_cluster_TCP_socket_error, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_cluster_TCP_socket_disconected_or_timeout, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_cluster_TCP_wrong_header, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_recv_secure_cluster_TCP_cmd_error, test_setup, test_teardown),

        /* Test for resolve_hostname */
        cmocka_unit_test_setup_teardown(test_resolve_hostname_success, test_setup, test_teardown),
        cmocka_unit_test(test_resolve_hostname_valid_ip),
        cmocka_unit_test_setup_teardown(test_resolve_hostname_not_resolved, test_setup, test_teardown),

        /* Test for get_ip_from_resolved_hostname */
        cmocka_unit_test(test_get_ip_from_resolved_hostname_ip),
        cmocka_unit_test(test_get_ip_from_resolved_hostname_no_ip),

        /* Test for external_socket_connect */
        cmocka_unit_test_setup_teardown(test_external_socket_connect_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_external_socket_connect_failed_sent_timeout, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_external_socket_connect_failed_receive_timeout, test_setup, test_teardown),

        /* Test get_ipv4_string */
        cmocka_unit_test(get_ipv4_string_fail_size),
        cmocka_unit_test(get_ipv4_string_success),

        /* Test get_ipv6_string */
        cmocka_unit_test(get_ipv6_string_fail_size),
        cmocka_unit_test(get_ipv6_string_success),

        /* Test get_ipv4_numeric */
        cmocka_unit_test(get_ipv4_numeric_fail),
        cmocka_unit_test(get_ipv4_numeric_success),

        /* Test get_ipv6_numeric */
        cmocka_unit_test(get_ipv6_numeric_fail),
        cmocka_unit_test(get_ipv6_numeric_success),
        cmocka_unit_test(get_ipv6_numeric_compare_compres_ipv6),

    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
