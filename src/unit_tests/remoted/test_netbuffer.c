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
#include <stdlib.h>

#include "../../remoted/remoted.h"

#include "../wrappers/common.h"
#include "../wrappers/linux/socket_wrappers.h"
#include "../wrappers/posix/pthread_wrappers.h"
#include "../wrappers/posix/unistd_wrappers.h"
#include "../wrappers/wazuh/os_net/os_net_wrappers.h"
#include "../wrappers/wazuh/shared/bqueue_op_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/notify_op_wrappers.h"
#include "../wrappers/wazuh/remoted/queue_wrappers.h"

extern wnotify_t * notify;
extern unsigned int send_chunk;

int sock = 15;

static netbuffer_t send_netbuffer;

// function_called() lets the tests check close() runs between the mutex lock and unlock.
int __wrap_close(int fd) {
    function_called();
    check_expected(fd);
    return mock();
}

// Message counter fence of the last closed fd. function_called() pins rem_setCounter() before close().
static int fence_fd = -1;
static size_t fence_counter = 0;

void __wrap_rem_setCounter(int fd, size_t counter) {
    function_called();
    fence_fd = fd;
    fence_counter = counter;
}

size_t __wrap_rem_getCounter(int fd) {
    return fd == fence_fd ? fence_counter : 0;
}

/* setup/teardown */

static int test_setup(void ** state) {
    test_mode = 1;

    send_buffer_size = 100;
    global_counter = 0;
    fence_fd = -1;
    fence_counter = 0;

    netbuffer_t *netbuffer;
    struct sockaddr_storage peer_info;

    memset(&peer_info, 0, sizeof(struct sockaddr_storage));

    os_calloc(1, sizeof(netbuffer_t), netbuffer);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    nb_open(netbuffer, sock, &peer_info);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    nb_open(&send_netbuffer, sock, &peer_info);

    *state = netbuffer;

    os_calloc(1, sizeof(wnotify_t), notify);

    send_chunk = 14;

    return 0;
}

static int test_teardown(void ** state) {
    test_mode = 0;

    netbuffer_t *netbuffer = *state;
    int was_unassociated = 0;

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_rem_setCounter);
    expect_function_call(__wrap_close);
    expect_value(__wrap_close, fd, sock);
    will_return(__wrap_close, 0);
    expect_function_call(__wrap_pthread_mutex_unlock);

    nb_close_socket(netbuffer, &send_netbuffer, sock, &was_unassociated);
    os_free(netbuffer->buffers);
    os_free(netbuffer);
    os_free(send_netbuffer.buffers);
    memset(&send_netbuffer, 0, sizeof(netbuffer_t));

    os_free(notify);

    return 0;
}

/* Tests */

void test_nb_queue_ok(void ** state) {
    netbuffer_t *netbuffer = *state;
    char msg[10] = {0};
    char final_msg[14] = {0};

    ssize_t size = snprintf(msg, 10, "abcdefghi");
    ssize_t final_size = snprintf(final_msg, 14, "4321abcdefghi");
    char *agent_id = "001";

    expect_value(__wrap_wnet_order, value, 9);
    will_return(__wrap_wnet_order, 0b00110001001100100011001100110100); //1234

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_push, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_memory(__wrap_bqueue_push, data, final_msg, final_size);
    expect_value(__wrap_bqueue_push, length, final_size);
    expect_value(__wrap_bqueue_push, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_push, 0);

    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, final_size);

    expect_memory(__wrap_wnotify_modify, notify, notify, sizeof(wnotify_t *));
    expect_value(__wrap_wnotify_modify, fd, sock);
    expect_value(__wrap_wnotify_modify, op, WO_READ | WO_WRITE);
    will_return(__wrap_wnotify_modify, 0);

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_queue(netbuffer, sock, msg, size, agent_id);

    assert_int_equal(retval, 0);
}

void test_nb_queue_retry_ok(void ** state) {
    netbuffer_t *netbuffer = *state;
    char msg[10] = {0};
    char final_msg[14] = {0};

    ssize_t size = snprintf(msg, 10, "abcdefghi");
    ssize_t final_size = snprintf(final_msg, 14, "4321abcdefghi");
    char *agent_id = "001";

    send_timeout_to_retry = 5;

    expect_value(__wrap_wnet_order, value, 9);
    will_return(__wrap_wnet_order, 0b00110001001100100011001100110100); //1234

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_push, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_memory(__wrap_bqueue_push, data, final_msg, final_size);
    expect_value(__wrap_bqueue_push, length, final_size);
    expect_value(__wrap_bqueue_push, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_push, -1);

    expect_string(__wrap__mdebug1, formatted_msg, "Not enough buffer space. Retrying... [buffer_size=100, used=0, msg_size=9]");

    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_value(__wrap_sleep, seconds, 5);

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_push, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_memory(__wrap_bqueue_push, data, final_msg, final_size);
    expect_value(__wrap_bqueue_push, length, final_size);
    expect_value(__wrap_bqueue_push, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_push, 0);

    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, final_size);

    expect_memory(__wrap_wnotify_modify, notify, notify, sizeof(wnotify_t *));
    expect_value(__wrap_wnotify_modify, fd, sock);
    expect_value(__wrap_wnotify_modify, op, WO_READ | WO_WRITE);
    will_return(__wrap_wnotify_modify, 0);

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_queue(netbuffer, sock, msg, size, agent_id);

    assert_int_equal(retval, 0);
}

void test_nb_queue_retry_err(void ** state) {
    netbuffer_t *netbuffer = *state;
    char msg[10] = {0};
    char final_msg[14] = {0};

    ssize_t size = snprintf(msg, 10, "abcdefghi");
    ssize_t final_size = snprintf(final_msg, 14, "4321abcdefghi");
    char *agent_id = "001";

    send_timeout_to_retry = 5;

    expect_value(__wrap_wnet_order, value, 9);
    will_return(__wrap_wnet_order, 0b00110001001100100011001100110100); //1234

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_push, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_memory(__wrap_bqueue_push, data, final_msg, final_size);
    expect_value(__wrap_bqueue_push, length, final_size);
    expect_value(__wrap_bqueue_push, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_push, -1);

    expect_string(__wrap__mdebug1, formatted_msg, "Not enough buffer space. Retrying... [buffer_size=100, used=0, msg_size=9]");

    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_value(__wrap_sleep, seconds, 5);

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_push, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_memory(__wrap_bqueue_push, data, final_msg, final_size);
    expect_value(__wrap_bqueue_push, length, final_size);
    expect_value(__wrap_bqueue_push, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_push, -1);

    expect_string(__wrap_rem_inc_send_discarded, agent_id, agent_id);

    expect_string(__wrap__mwarn, formatted_msg, "Package dropped. Could not append data into buffer.");

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_queue(netbuffer, sock, msg, size, agent_id);

    assert_int_equal(retval, -1);
}

void test_nb_send_ok(void ** state) {
    netbuffer_t *netbuffer = *state;
    char final_msg[14] = {0};

    ssize_t final_size = snprintf(final_msg, 14, "4321abcdefghi");

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_peek, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_value(__wrap_bqueue_peek, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_peek, 1);
    will_return(__wrap_bqueue_peek, final_msg);
    will_return(__wrap_bqueue_peek, final_size);

    will_return(__wrap_send, final_size);

    expect_memory(__wrap_bqueue_drop, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_value(__wrap_bqueue_drop, length, final_size);
    will_return(__wrap_bqueue_drop, final_size);

    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, 0);

    expect_memory(__wrap_wnotify_modify, notify, notify, sizeof(wnotify_t *));
    expect_value(__wrap_wnotify_modify, fd, sock);
    expect_value(__wrap_wnotify_modify, op, WO_READ);
    will_return(__wrap_wnotify_modify, 0);

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_send(netbuffer, sock);

    assert_int_equal(retval, final_size);
}

void test_nb_send_zero_ok(void ** state) {
    netbuffer_t *netbuffer = *state;
    char final_msg[14] = {0};

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_peek, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_value(__wrap_bqueue_peek, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_peek, 0);
    will_return(__wrap_bqueue_peek, 0);

    expect_memory(__wrap_wnotify_modify, notify, notify, sizeof(wnotify_t *));
    expect_value(__wrap_wnotify_modify, fd, sock);
    expect_value(__wrap_wnotify_modify, op, WO_READ);
    will_return(__wrap_wnotify_modify, 0);

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_send(netbuffer, sock);

    assert_int_equal(retval, 0);
}

void test_nb_send_would_block_ok(void ** state) {
    netbuffer_t *netbuffer = *state;
    char final_msg[14] = {0};

    ssize_t final_size = snprintf(final_msg, 14, "4321abcdefghi");

    errno = EWOULDBLOCK;

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_peek, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_value(__wrap_bqueue_peek, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_peek, 1);
    will_return(__wrap_bqueue_peek, final_msg);
    will_return(__wrap_bqueue_peek, final_size);

    will_return(__wrap_send, -1);

    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, final_size);

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_send(netbuffer, sock);

    assert_int_equal(retval, -1);
}

void test_nb_send_err(void ** state) {
    netbuffer_t *netbuffer = *state;
    char final_msg[14] = {0};

    ssize_t final_size = snprintf(final_msg, 14, "4321abcdefghi");

    errno = ECONNRESET;

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_memory(__wrap_bqueue_peek, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_value(__wrap_bqueue_peek, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_peek, 1);
    will_return(__wrap_bqueue_peek, final_msg);
    will_return(__wrap_bqueue_peek, final_size);

    will_return(__wrap_send, -1);

    expect_string(__wrap__merror, formatted_msg, "Could not send data to socket 15: Connection reset by peer (104)");

    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, 0);

    expect_memory(__wrap_wnotify_modify, notify, notify, sizeof(wnotify_t *));
    expect_value(__wrap_wnotify_modify, fd, sock);
    expect_value(__wrap_wnotify_modify, op, WO_READ);
    will_return(__wrap_wnotify_modify, 0);

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_send(netbuffer, sock);

    assert_int_equal(retval, -1);
}

void test_nb_recv_incomplete_first_message(void ** state) {
    netbuffer_t *netbuffer = *state;
    char buffer_data[14] = {0xFB,0x03,0x00,0x00,0x21,0x31,0x36,0x30,0x37,0x21,0x23,0x41,0x45,0x53};

    void *buffer = &buffer_data;
    os_calloc(14, sizeof(char*), netbuffer->buffers[sock].data);
    memcpy((char*)netbuffer->buffers[sock].data, (char*)buffer, 14);

    netbuffer->buffers[sock].data_len = 0;

    expect_function_call(__wrap_pthread_mutex_lock);

    will_return(__wrap_recv, 14);

    expect_value(__wrap_wnet_order, value, 1019);
    will_return(__wrap_wnet_order, 1019);

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_recv(netbuffer, sock);

    assert_int_equal(retval, 14);
}

void test_nb_recv_incomplete_second_message(void ** state) {
    netbuffer_t *netbuffer = *state;
    char buffer_data[26] = {0x08,0x00,0x00,0x00,0x21,0x31,0x36,0x30,0x37,0x37,0x31,0x36,0xFB,0x03,0x00,0x00,0x21,0x31,0x36,0x30,0x37,0x21,0x23,0x41,0x45,0x53};

    void *buffer = &buffer_data;
    os_calloc(26, sizeof(char*), netbuffer->buffers[sock].data);
    memcpy((char*)netbuffer->buffers[sock].data, (char*)buffer, 26);

    netbuffer->buffers[sock].data_len = 0;

    expect_function_call(__wrap_pthread_mutex_lock);

    will_return(__wrap_recv, 26);

    expect_value(__wrap_wnet_order, value, 8);
    will_return(__wrap_wnet_order, 8);

    expect_value(__wrap_rem_msgpush, size, 8);
    expect_value(__wrap_rem_msgpush, addr, (struct sockaddr_storage *)&netbuffer->buffers[sock].peer_info);
    expect_value(__wrap_rem_msgpush, sock, 15);
    will_return(__wrap_rem_msgpush, 0);

    expect_value(__wrap_wnet_order, value, 1019);
    will_return(__wrap_wnet_order, 1019);

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_recv(netbuffer, sock);

    assert_int_equal(retval, 26);
    assert_int_equal(*(uint32_t *)netbuffer->buffers[sock].data, 1019);
    assert_int_equal(netbuffer->buffers[sock].data_len, 14);
}

// Marks with a message counter newer than any fence, as a message queued by the live connection would carry.
static int mark_associated(netbuffer_t * netbuffer, int fd) {
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    return nb_mark_associated(netbuffer, fd, ++global_counter);
}

static int close_socket_ret(netbuffer_t * netbuffer, int fd, int close_ret, int * was_unassociated) {
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_rem_setCounter);
    expect_function_call(__wrap_close);
    expect_value(__wrap_close, fd, fd);
    will_return(__wrap_close, close_ret);
    expect_function_call(__wrap_pthread_mutex_unlock);

    return nb_close_socket(netbuffer, &send_netbuffer, fd, was_unassociated);
}

static int close_slot(netbuffer_t * netbuffer, int fd) {
    int was_unassociated = -1;

    assert_int_equal(close_socket_ret(netbuffer, fd, 0, &was_unassociated), 0);

    return was_unassociated;
}

// A successful claim sets the fence under the mutex; a rejected one only takes the mutex.
static int claim_close(netbuffer_t * netbuffer, int fd, size_t counter, int expected) {
    expect_function_call(__wrap_pthread_mutex_lock);

    if (expected) {
        expect_function_call(__wrap_rem_setCounter);
    }

    expect_function_call(__wrap_pthread_mutex_unlock);

    int retval = nb_claim_close(netbuffer, fd, counter);
    assert_int_equal(retval, expected);

    return retval;
}

void test_nb_claim_close_once(void ** state) {
    netbuffer_t *netbuffer = *state;

    global_counter = 9;

    claim_close(netbuffer, sock, NB_CLOSE_ANY, 1);
    assert_int_equal(netbuffer->buffers[sock].closing, 1);
    assert_int_equal(fence_fd, sock);
    assert_int_equal(fence_counter, 9);

    claim_close(netbuffer, sock, NB_CLOSE_ANY, 0);
}

void test_nb_claim_close_released_slot(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(close_slot(netbuffer, sock), 1);
    claim_close(netbuffer, sock, NB_CLOSE_ANY, 0);
}

void test_nb_claim_close_out_of_range(void ** state) {
    netbuffer_t *netbuffer = *state;

    claim_close(netbuffer, sock + 1, NB_CLOSE_ANY, 0);
}

// A message counter at or below the fence of the last close belongs to a previous connection on the fd.
void test_nb_claim_close_stale_counter(void ** state) {
    netbuffer_t *netbuffer = *state;
    struct sockaddr_storage peer_info;
    size_t stale = ++global_counter;

    memset(&peer_info, 0, sizeof(struct sockaddr_storage));

    assert_int_equal(close_slot(netbuffer, sock), 1);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    nb_open(netbuffer, sock, &peer_info);
    assert_int_equal(netbuffer->buffers[sock].closing, 0);

    claim_close(netbuffer, sock, stale, 0);
    assert_int_equal(netbuffer->buffers[sock].closing, 0);

    claim_close(netbuffer, sock, stale + 1, 1);
    assert_int_equal(netbuffer->buffers[sock].closing, 1);
}

// A failed close() keeps the slot open, so the claim must be given back for a later retry.
void test_nb_claim_close_retry_after_close_fails(void ** state) {
    netbuffer_t *netbuffer = *state;
    int was_unassociated = 7;

    claim_close(netbuffer, sock, NB_CLOSE_ANY, 1);
    assert_int_equal(close_socket_ret(netbuffer, sock, -1, &was_unassociated), -1);
    assert_int_equal(netbuffer->buffers[sock].closing, 0);

    claim_close(netbuffer, sock, NB_CLOSE_ANY, 1);
}

void test_nb_recv_not_open(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(close_slot(netbuffer, sock), 1);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    assert_int_equal(nb_recv(netbuffer, sock), NB_NOT_OPEN);
    assert_null(netbuffer->buffers[sock].data);
}

void test_nb_send_not_open(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(close_slot(netbuffer, sock), 1);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    assert_int_equal(nb_send(&send_netbuffer, sock), NB_NOT_OPEN);
}

void test_nb_mark_associated_once(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(mark_associated(netbuffer, sock), 1);
    assert_int_equal(netbuffer->buffers[sock].associated, 1);
    assert_int_equal(mark_associated(netbuffer, sock), 0);
}

void test_nb_mark_associated_closed_slot(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(close_slot(netbuffer, sock), 1);
    assert_int_equal(mark_associated(netbuffer, sock), 0);
    assert_int_equal(netbuffer->buffers[sock].associated, 0);
}

void test_nb_mark_associated_out_of_range(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(mark_associated(netbuffer, sock + 1), 0);
}

// A message queued before the fd was closed must not mark the slot of a new connection accepted on that fd.
void test_nb_mark_associated_stale_counter(void ** state) {
    netbuffer_t *netbuffer = *state;
    struct sockaddr_storage peer_info;
    size_t stale = ++global_counter;

    memset(&peer_info, 0, sizeof(struct sockaddr_storage));

    assert_int_equal(close_slot(netbuffer, sock), 1);
    assert_int_equal(fence_fd, sock);
    assert_int_equal(fence_counter, stale);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    nb_open(netbuffer, sock, &peer_info);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    assert_int_equal(nb_mark_associated(netbuffer, sock, stale), 0);
    assert_int_equal(netbuffer->buffers[sock].associated, 0);

    assert_int_equal(mark_associated(netbuffer, sock), 1);
    assert_int_equal(netbuffer->buffers[sock].associated, 1);
}

void test_nb_close_socket_unassociated(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(close_slot(netbuffer, sock), 1);
    assert_null(netbuffer->buffers[sock].bqueue);
    assert_null(send_netbuffer.buffers[sock].bqueue);
}

void test_nb_close_socket_associated(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(mark_associated(netbuffer, sock), 1);
    assert_int_equal(close_slot(netbuffer, sock), 0);
    assert_int_equal(netbuffer->buffers[sock].associated, 0);
    assert_null(netbuffer->buffers[sock].bqueue);
    assert_null(send_netbuffer.buffers[sock].bqueue);
}

void test_nb_close_socket_slot_already_released(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(close_slot(netbuffer, sock), 1);
    assert_int_equal(close_slot(netbuffer, sock), 0);
}

// close() fails: result returned as is, both slots and the output left untouched.
void test_nb_close_socket_close_fails(void ** state) {
    netbuffer_t *netbuffer = *state;
    bqueue_t * recv_queue = netbuffer->buffers[sock].bqueue;
    bqueue_t * send_queue = send_netbuffer.buffers[sock].bqueue;
    int was_unassociated = 7;

    assert_int_equal(close_socket_ret(netbuffer, sock, -1, &was_unassociated), -1);
    assert_int_equal(was_unassociated, 7);
    assert_ptr_equal(netbuffer->buffers[sock].bqueue, recv_queue);
    assert_ptr_equal(send_netbuffer.buffers[sock].bqueue, send_queue);
    assert_int_equal(mark_associated(netbuffer, sock), 1);
}

// Double close: the second close() fails and nothing changes.
void test_nb_close_socket_double_close(void ** state) {
    netbuffer_t *netbuffer = *state;
    int was_unassociated = 7;

    assert_int_equal(close_slot(netbuffer, sock), 1);
    assert_int_equal(close_socket_ret(netbuffer, sock, -1, &was_unassociated), -1);
    assert_int_equal(was_unassociated, 7);
    assert_null(netbuffer->buffers[sock].bqueue);
    assert_null(send_netbuffer.buffers[sock].bqueue);
}

void test_nb_reopen_resets_associated(void ** state) {
    netbuffer_t *netbuffer = *state;
    struct sockaddr_storage peer_info;

    memset(&peer_info, 0, sizeof(struct sockaddr_storage));

    assert_int_equal(mark_associated(netbuffer, sock), 1);
    assert_int_equal(close_slot(netbuffer, sock), 0);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    nb_open(netbuffer, sock, &peer_info);

    assert_int_equal(netbuffer->buffers[sock].associated, 0);
    assert_int_equal(close_slot(netbuffer, sock), 1);
}

// The slot is opened by the setup (+1); every -1 comes from a 1 returned by the netbuffer.

void test_nb_unassociated_seq_open_close(void ** state) {
    netbuffer_t *netbuffer = *state;
    int unassociated = 1;

    unassociated -= close_slot(netbuffer, sock);

    assert_int_equal(unassociated, 0);
}

void test_nb_unassociated_seq_open_associate_close(void ** state) {
    netbuffer_t *netbuffer = *state;
    int unassociated = 1;

    unassociated -= mark_associated(netbuffer, sock);
    unassociated -= close_slot(netbuffer, sock);

    assert_int_equal(unassociated, 0);
}

void test_nb_unassociated_seq_open_associate_twice_close(void ** state) {
    netbuffer_t *netbuffer = *state;
    int unassociated = 1;

    unassociated -= mark_associated(netbuffer, sock);
    unassociated -= mark_associated(netbuffer, sock);
    unassociated -= close_slot(netbuffer, sock);

    assert_int_equal(unassociated, 0);
}

void test_nb_unassociated_seq_associate_after_close(void ** state) {
    netbuffer_t *netbuffer = *state;
    int unassociated = 1;

    unassociated -= close_slot(netbuffer, sock);
    unassociated -= mark_associated(netbuffer, sock);
    unassociated -= close_slot(netbuffer, sock);

    assert_int_equal(unassociated, 0);
}

/* nb_queue_nowait() */

static void expect_push(netbuffer_t * netbuffer, const char * data, size_t length, int push_ret) {
    expect_memory(__wrap_bqueue_push, queue, (bqueue_t *)netbuffer->buffers[sock].bqueue, sizeof(bqueue_t *));
    expect_memory(__wrap_bqueue_push, data, data, length);
    expect_value(__wrap_bqueue_push, length, length);
    expect_value(__wrap_bqueue_push, flags, BQUEUE_NOFLAG);
    will_return(__wrap_bqueue_push, push_ret);
}

void test_nb_queue_nowait_ok(void ** state) {
    (void)state;

    expect_value(__wrap_wnet_order, value, 5);
    will_return(__wrap_wnet_order, 0b00110001001100100011001100110100); //1234

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)send_netbuffer.buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, 0);
    expect_push(&send_netbuffer, "4321#pong", 9, 0);

    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)send_netbuffer.buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, 9);

    expect_memory(__wrap_wnotify_modify, notify, notify, sizeof(wnotify_t *));
    expect_value(__wrap_wnotify_modify, fd, sock);
    expect_value(__wrap_wnotify_modify, op, WO_READ | WO_WRITE);
    will_return(__wrap_wnotify_modify, 0);

    expect_function_call(__wrap_pthread_mutex_unlock);

    assert_int_equal(nb_queue_nowait(&send_netbuffer, sock, "#pong", 5), 0);
}

// Something is already queued: the reply is dropped, so a connection holds at most one pending reply.
void test_nb_queue_nowait_pending(void ** state) {
    (void)state;

    expect_value(__wrap_wnet_order, value, 5);
    will_return(__wrap_wnet_order, 0b00110001001100100011001100110100); //1234

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)send_netbuffer.buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, 9);
    expect_function_call(__wrap_pthread_mutex_unlock);

    assert_int_equal(nb_queue_nowait(&send_netbuffer, sock, "#pong", 5), -1);
}

// A reply that does not fit is reported at once: no sleep, no retry, no discarded counter, no warning.
void test_nb_queue_nowait_full(void ** state) {
    (void)state;

    expect_value(__wrap_wnet_order, value, 5);
    will_return(__wrap_wnet_order, 0b00110001001100100011001100110100); //1234

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_memory(__wrap_bqueue_used, queue, (bqueue_t *)send_netbuffer.buffers[sock].bqueue, sizeof(bqueue_t *));
    will_return(__wrap_bqueue_used, 0);
    expect_push(&send_netbuffer, "4321#pong", 9, -1);
    expect_function_call(__wrap_pthread_mutex_unlock);

    assert_int_equal(nb_queue_nowait(&send_netbuffer, sock, "#pong", 5), -1);
}

void test_nb_queue_nowait_not_open(void ** state) {
    netbuffer_t *netbuffer = *state;

    assert_int_equal(close_slot(netbuffer, sock), 1);

    expect_value(__wrap_wnet_order, value, 5);
    will_return(__wrap_wnet_order, 0);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    assert_int_equal(nb_queue_nowait(&send_netbuffer, sock, "#pong", 5), NB_NOT_OPEN);
}

void test_nb_queue_nowait_out_of_range(void ** state) {
    (void)state;

    expect_value(__wrap_wnet_order, value, 5);
    will_return(__wrap_wnet_order, 0);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    assert_int_equal(nb_queue_nowait(&send_netbuffer, sock + 1, "#pong", 5), NB_NOT_OPEN);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_nb_queue_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_queue_retry_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_queue_retry_err, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_send_zero_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_send_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_send_would_block_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_send_err, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_recv_incomplete_first_message, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_recv_incomplete_second_message, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_claim_close_once, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_claim_close_released_slot, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_claim_close_out_of_range, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_claim_close_stale_counter, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_claim_close_retry_after_close_fails, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_recv_not_open, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_send_not_open, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_mark_associated_once, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_mark_associated_closed_slot, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_mark_associated_out_of_range, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_mark_associated_stale_counter, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_close_socket_unassociated, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_close_socket_associated, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_close_socket_slot_already_released, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_close_socket_close_fails, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_close_socket_double_close, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_reopen_resets_associated, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_unassociated_seq_open_close, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_unassociated_seq_open_associate_close, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_unassociated_seq_open_associate_twice_close, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_unassociated_seq_associate_after_close, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_queue_nowait_ok, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_queue_nowait_pending, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_queue_nowait_full, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_queue_nowait_not_open, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_nb_queue_nowait_out_of_range, test_setup, test_teardown),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
