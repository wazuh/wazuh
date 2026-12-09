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
#include <string.h>

#include "../client-agent/agentd.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

#define DUMMY_VALID_SOCKET_FD 1

/* Inline wrappers for run_notify dependencies — defined here to avoid
 * pulling in file_op.c.o via __real_getuname, which transitively
 * requires __wrap__merror_exit from libwazuh_test.a. */

time_t __wrap_w_get_monotonic_time(void) {
    return mock_type(time_t);
}

int __wrap_send_msg(const char *msg, ssize_t msg_length) {
    check_expected(msg);
    return 0;
}

void __wrap_w_agentd_state_update(w_agentd_state_update_t type, void *data) {
    check_expected(type);
}

/* Reset file-scope statics in notify.c for test isolation */
extern void notify_reset_state(void);

static int setup(void **state) {
    static agent global_config;
    agt = &global_config;
    // agt->sock is this project's portable atomic_int_t (headers/atomic.h):
    // its embedded pthread_mutex_t needs a real init, not just zeroed bytes.
    w_mutex_init(&agt->sock.mutex, NULL);
    // get_agent_ip() now takes send_mutex (sendmsg.c); initialize it for real
    // too instead of relying on a zero-initialized static behaving like
    // PTHREAD_MUTEX_INITIALIZER.
    sender_init();
    // force init value on every call
    atomic_int_set(&agt->sock, DUMMY_VALID_SOCKET_FD);
    errno = 0;
    return 0;
}

static int setup_run_notify(void **state) {
    static agent global_config;
    memset(&global_config, 0, sizeof(global_config));
    agt = &global_config;
    w_mutex_init(&agt->sock.mutex, NULL);
    sender_init();
    atomic_int_set(&agt->sock, DUMMY_VALID_SOCKET_FD);
    agt->notify_time = 60;
    agt->max_time_reconnect_try = 3600;
    agt->force_reconnect_interval = 0;
    agt->main_ip_update_interval = 3600;
    agt->labels = NULL;
    available_server = 2000;
    errno = 0;
    notify_reset_state();
    clear_merged_hash_cache();
    return 0;
}

static int teardown_run_notify(void **state) {
    clear_merged_hash_cache();
    return 0;
}

#ifdef TEST_AGENT
// get_agent_ip
static void get_agent_ip_fail_to_connect(void **state) {
    char *retval;

    will_return(__wrap_getsockname, -1);
    will_return(__wrap_getsockname, AF_UNSPEC);

    errno = ENOTSOCK;
    expect_string(__wrap__mdebug2, formatted_msg, "getsockname() failed: Socket operation on non-socket");

    retval = get_agent_ip();

    assert_string_equal(retval, "");

    free(retval);
}

static void get_agent_ip_invalid_socket(void **state) {
    char *retval;

    // force bad socket id
    atomic_int_set(&agt->sock, 0);
    errno = EBADF;
    expect_string(__wrap__mdebug2, formatted_msg, "getsockname() failed: Bad file descriptor");

    retval = get_agent_ip();

    assert_string_equal(retval, "");

    free(retval);
}

static void get_agent_ip_unknown_address_family(void **state) {
    char *retval;

    will_return(__wrap_getsockname, 0);
    will_return(__wrap_getsockname, AF_UNIX);

    expect_string(__wrap__mdebug2, formatted_msg, "Unknown address family: 1");

    retval = get_agent_ip();

    assert_string_equal(retval, "");

    free(retval);
}

static void get_agent_ip_ipv4_updated_successfully(void **state) {
    char *retval;
    static const char* const IPV4_ADDRESS = "10.1.2.3";

    expect_any(__wrap_get_ipv4_string, address_size);
    will_return(__wrap_get_ipv4_string, OS_SUCCESS);
    will_return(__wrap_get_ipv4_string, IPV4_ADDRESS);

    will_return(__wrap_getsockname, 0);
    will_return(__wrap_getsockname, AF_INET);

    retval = get_agent_ip();

    assert_string_equal(retval, IPV4_ADDRESS);

    free(retval);
}

static void get_agent_ip_ipv6_updated_successfully(void **state) {
    char *retval;
    static const char* const IPV6_ADDRESS = "2001:0db8:3c4d:0015:0000:0000:1a2f:1a2b";

    expect_any(__wrap_get_ipv6_string, address_size);
    will_return(__wrap_get_ipv6_string, OS_SUCCESS);
    will_return(__wrap_get_ipv6_string, IPV6_ADDRESS);

    will_return(__wrap_getsockname, 0);
    will_return(__wrap_getsockname, AF_INET6);

    retval = get_agent_ip();

    assert_string_equal(retval, IPV6_ADDRESS);

    free(retval);
}

#endif // TEST_AGENT

#ifdef TEST_AGENT

/* run_notify scheduling tests */

#define TEST_AGENT_IP "10.1.2.3"

static int check_keepalive_has_ip(const LargestIntegralType value, const LargestIntegralType check_value) {
    const char *msg = (const char *)value;
    const char *ip_field = (const char *)check_value;
    return strstr(msg, ip_field) != NULL;
}

/* Expect run_notify() to read the agent IP and send one keep-alive carrying it. */
static void expect_keepalive_sent(void) {
    expect_string(__wrap__mdebug1, formatted_msg, "Sending agent notification.");

    will_return(__wrap_getsockname, 0);
    will_return(__wrap_getsockname, AF_INET);
    expect_any(__wrap_get_ipv4_string, address_size);
    will_return(__wrap_get_ipv4_string, OS_SUCCESS);
    will_return(__wrap_get_ipv4_string, TEST_AGENT_IP);

    expect_any(__wrap__mdebug2, formatted_msg);
    expect_check(__wrap_send_msg, msg, check_keepalive_has_ip, "#\"_agent_ip\":" TEST_AGENT_IP);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_KEEPALIVE);
}

/* Expect a keep-alive that reuses the stored IP (no IP refresh). */
static void expect_keepalive_sent_without_ip_refresh(void) {
    expect_string(__wrap__mdebug1, formatted_msg, "Sending agent notification.");
    expect_any(__wrap__mdebug2, formatted_msg);
    expect_check(__wrap_send_msg, msg, check_keepalive_has_ip, "#\"_agent_ip\":" TEST_AGENT_IP);
    expect_value(__wrap_w_agentd_state_update, type, UPDATE_KEEPALIVE);
}

static void test_run_notify_sends_first_notification(void **state) {
    /* The first call sends right away instead of waiting notify_time. */
    will_return(__wrap_w_get_monotonic_time, (time_t)1000);
    will_return(__wrap_time, (time_t)2000);
    expect_keepalive_sent();

    run_notify();
}

static void test_run_notify_sends_first_notification_right_after_boot(void **state) {
    /* The monotonic clock counts from boot: an uptime of 5 s is below both
     * notify_time (60) and main_ip_update_interval (3600). The first
     * keep-alive must still be sent, and must carry the agent IP. */
    will_return(__wrap_w_get_monotonic_time, (time_t)5);
    will_return(__wrap_time, (time_t)2000);
    expect_keepalive_sent();

    run_notify();
}

static void test_run_notify_waits_notify_time_after_first(void **state) {
    /* First keep-alive at 1000. */
    will_return(__wrap_w_get_monotonic_time, (time_t)1000);
    will_return(__wrap_time, (time_t)2000);
    expect_keepalive_sent();
    run_notify();

    /* 59 s later: below notify_time=60, nothing is sent. */
    will_return(__wrap_w_get_monotonic_time, (time_t)1059);
    will_return(__wrap_time, (time_t)2059);
    run_notify();

    /* 60 s later: the next keep-alive goes out. The IP is not re-read before
     * main_ip_update_interval=3600 elapses. */
    will_return(__wrap_w_get_monotonic_time, (time_t)1060);
    will_return(__wrap_time, (time_t)2060);
    expect_keepalive_sent_without_ip_refresh();
    run_notify();
}

static void test_run_notify_skips_on_clock_rollback(void **state) {
    /* First keep-alive at 1000. */
    will_return(__wrap_w_get_monotonic_time, (time_t)1000);
    will_return(__wrap_time, (time_t)2000);
    expect_keepalive_sent();
    run_notify();

    /* A backwards value: (mono_now - g_saved_time) = -500 < notify_time=60,
     * so nothing is sent. This proves the guard is safe against backwards
     * values. */
    will_return(__wrap_w_get_monotonic_time, (time_t)500);
    will_return(__wrap_time, (time_t)2000);
    run_notify();
}

static void test_run_notify_ignores_wall_clock_rollback(void **state) {
    /* First keep-alive at monotonic 1000, wall clock 2000. */
    will_return(__wrap_w_get_monotonic_time, (time_t)1000);
    will_return(__wrap_time, (time_t)2000);
    expect_keepalive_sent();
    run_notify();

    /* The system clock goes back 1000 s while 60 s of monotonic time pass:
     * the interval follows the monotonic clock, so the keep-alive is sent. */
    will_return(__wrap_w_get_monotonic_time, (time_t)1060);
    will_return(__wrap_time, (time_t)1000);
    expect_keepalive_sent_without_ip_refresh();
    run_notify();
}

#endif // TEST_AGENT (run_notify tests)

int main(void) {
    const struct CMUnitTest tests[] = {
#ifdef TEST_AGENT
        cmocka_unit_test_setup(get_agent_ip_fail_to_connect, setup),
        cmocka_unit_test_setup(get_agent_ip_invalid_socket, setup),
        cmocka_unit_test_setup(get_agent_ip_unknown_address_family, setup),
        cmocka_unit_test_setup(get_agent_ip_ipv4_updated_successfully, setup),
        cmocka_unit_test_setup(get_agent_ip_ipv6_updated_successfully, setup),
        cmocka_unit_test_setup_teardown(test_run_notify_sends_first_notification, setup_run_notify, teardown_run_notify),
        cmocka_unit_test_setup_teardown(test_run_notify_sends_first_notification_right_after_boot, setup_run_notify, teardown_run_notify),
        cmocka_unit_test_setup_teardown(test_run_notify_waits_notify_time_after_first, setup_run_notify, teardown_run_notify),
        cmocka_unit_test_setup_teardown(test_run_notify_skips_on_clock_rollback, setup_run_notify, teardown_run_notify),
        cmocka_unit_test_setup_teardown(test_run_notify_ignores_wall_clock_rollback, setup_run_notify, teardown_run_notify),
#endif // TEST_AGENT
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
