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

#include "../client-agent/agentd.h"

#include "../wrappers/common.h"

#define QUEUE_FD 7
#define EVENT "1:/var/log/syslog:event"

bool __wrap_SIGShutdownRequested(void) {
    return mock_type(bool);
}

ssize_t __wrap_recv(int fd, void *buf, size_t n, __attribute__((unused)) int flags) {
    ssize_t len = mock_type(ssize_t);

    check_expected(fd);

    if (len > 0) {
        memcpy(buf, EVENT, (size_t)len < n ? (size_t)len : n);
    } else {
        errno = EAGAIN;
    }

    return len;
}

int __wrap_send_msg(const char *msg, __attribute__((unused)) ssize_t msg_length) {
    check_expected(msg);
    return mock();
}

void __wrap_w_agentd_state_update(w_agentd_state_update_t type, __attribute__((unused)) void *data) {
    check_expected(type);
}

int __wrap_buffer_append(const char *msg) {
    check_expected(msg);
    return mock();
}

static agent global_config;

static int setup(void **state) {
    memset(&global_config, 0, sizeof(global_config));
    agt = &global_config;
    agt->m_queue = QUEUE_FD;
    agt->buffer = 0;
    return 0;
}

static void will_stop_requested(bool requested) {
    will_return(__wrap_SIGShutdownRequested, requested);
}

static void will_recv_event(void) {
    expect_value(__wrap_recv, fd, QUEUE_FD);
    will_return(__wrap_recv, (ssize_t)strlen(EVENT));
}

static void expect_event_sent(void) {
    expect_value(__wrap_w_agentd_state_update, type, INCREMENT_MSG_COUNT);
    expect_string(__wrap_send_msg, msg, EVENT);
    will_return(__wrap_send_msg, 0);
}

/* With the client buffer disabled, every queued event is sent until the queue is empty */
static void test_event_forward_sends_queued_events(void **state) {
    will_stop_requested(false);
    will_recv_event();
    expect_event_sent();

    will_stop_requested(false);
    will_recv_event();
    expect_event_sent();

    will_stop_requested(false);
    expect_value(__wrap_recv, fd, QUEUE_FD);
    will_return(__wrap_recv, (ssize_t)-1);

    EventForward();
}

/* Once stopping, no event is taken from the queue: the shutdown thread gets the connection */
static void test_event_forward_stopping(void **state) {
    will_stop_requested(true);

    EventForward();
}

/* A termination signal while the queue is still full ends the loop after the event being sent */
static void test_event_forward_stop_while_forwarding(void **state) {
    will_stop_requested(false);
    will_recv_event();
    expect_event_sent();

    will_stop_requested(true);

    EventForward();
}

/* With the client buffer, events are only appended, which does not take the send mutex: they keep being read while
 * stopping. The stop flag is not even consulted (no value is queued for it). */
static void test_event_forward_buffer_keeps_appending(void **state) {
    agt->buffer = 1;

    will_recv_event();
    expect_string(__wrap_buffer_append, msg, EVENT);
    will_return(__wrap_buffer_append, 0);

    will_recv_event();
    expect_string(__wrap_buffer_append, msg, EVENT);
    will_return(__wrap_buffer_append, 0);

    expect_value(__wrap_recv, fd, QUEUE_FD);
    will_return(__wrap_recv, (ssize_t)-1);

    EventForward();
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup(test_event_forward_sends_queued_events, setup),
        cmocka_unit_test_setup(test_event_forward_stopping, setup),
        cmocka_unit_test_setup(test_event_forward_stop_while_forwarding, setup),
        cmocka_unit_test_setup(test_event_forward_buffer_keeps_appending, setup),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
