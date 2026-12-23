/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#include <cmocka.h>

#include "../../headers/shared.h"
#include "../../remoted/remoted.h"
#include "../../remoted/secure.c"
#include "../wrappers/common.h"
#include "../wrappers/libc/stdio_wrappers.h"
#include "../wrappers/linux/socket_wrappers.h"
#include "../wrappers/posix/stat_wrappers.h"
#include "../wrappers/posix/unistd_wrappers.h"
#include "../wrappers/wazuh/os_crypto/keys_wrappers.h"
#include "../wrappers/wazuh/os_crypto/msgs_wrappers.h"
#include "../wrappers/wazuh/remoted/manager_wrappers.h"
#include "../wrappers/wazuh/remoted/netbuffer_wrappers.h"
#include "../wrappers/wazuh/remoted/netcounter_wrappers.h"
#include "../wrappers/wazuh/remoted/queue_wrappers.h"
#include "../wrappers/wazuh/remoted/state_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/hash_op_wrappers.h"
#include "../wrappers/wazuh/shared/queue_linked_op_wrappers.h"
#include "../wrappers/wazuh/shared/validate_op_wrappers.h"
#include "../wrappers/wazuh/shared_modules/router_wrappers.h"
#include "../wrappers/wazuh/wazuh_db/wdb_metadata_wrappers.h"
#include "../wrappers/wazuh/wazuh_db/wdb_wrappers.h"

typedef struct test_agent_info
{
    char* agent_id;
    char* agent_name;
    char* agent_ip;
} test_agent_info;

extern keystore keys;
extern remoted logr;
extern wnotify_t* notify;
extern char* str_family_address[FAMILY_ADDRESS_SIZE];
extern OSHash* agent_data_hash;

void tmp_HandleSecureMessage_invalid_family_address(sa_family_t sin_family);

/* Forward declarations */
void * close_fp_main(void * args);
void HandleSecureMessage(const message_t *message, w_indexed_queue_t * control_msg_queue);

/* Setup/teardown */

static int setup_config(void** state)
{
    w_linked_queue_t* queue = linked_queue_init();
    keys.opened_fp_queue = queue;
    test_mode = 1;

    // Dummy variables to simulate non-NULL handlers
    static char syscollector_dummy = 1;
    static char rsync_dummy = 1;
    static char hash_dummy = 1;

    router_syscollector_handle = (ROUTER_PROVIDER_HANDLE)&syscollector_dummy;
    router_rsync_handle = (ROUTER_PROVIDER_HANDLE)&rsync_dummy;
    agent_data_hash = (OSHash*)&hash_dummy;

    // Initialize router_forwarding_disabled to 0 (enabled by default)
    router_forwarding_disabled = 0;

    return 0;
}

static int teardown_config(void** state)
{
    linked_queue_free(keys.opened_fp_queue);
    test_mode = 0;
    router_syscollector_handle = NULL;
    router_rsync_handle = NULL;
    agent_data_hash = NULL;
    return 0;
}

static int setup_new_tcp(void** state)
{
    test_mode = 1;
    os_calloc(1, sizeof(wnotify_t), notify);
    notify->fd = 0;
    return 0;
}

static int teardown_new_tcp(void** state)
{
    test_mode = 0;
    os_free(notify);
    return 0;
}

static int setup_remoted_configuration(void** state)
{
    test_mode = 1;
    node_name = "test_node_name";
    agent_data_hash = (OSHash*)1;

    test_agent_info* agent;
    os_calloc(1, sizeof(test_agent_info), agent);
    os_strdup("001", agent->agent_id);
    os_strdup("focal", agent->agent_name);
    os_strdup("192.168.33.20", agent->agent_ip);

    *state = agent;

    return 0;
}

static int teardown_remoted_configuration(void** state)
{
    test_mode = 0;
    node_name = "";
    router_syscollector_handle = NULL;
    router_rsync_handle = NULL;

    test_agent_info* data = (test_agent_info*)*state;
    free(data->agent_id);
    free(data->agent_name);
    free(data->agent_ip);
    free(data);

    return 0;
}

/* Wrappers */

time_t __wrap_time(int time)
{
    check_expected(time);
    return mock();
}

void __wrap_key_lock_write()
{
    function_called();
}

void __wrap_key_unlock()
{
    function_called();
}

void __wrap_key_lock_read()
{
    function_called();
}

int __wrap_close(int __fd)
{
    return mock();
}

int __wrap_router_provider_send_fb_json(ROUTER_PROVIDER_HANDLE handle, const char* msg,
                                        void* agent_ctx, int schema_type) {
    check_expected_ptr(handle);
    check_expected_ptr(msg);
    check_expected_ptr(agent_ctx);
    check_expected(schema_type);
    return mock_type(int);
}

/* Helpers for rem_send_to_queue */

// Called while SendMSG() runs: set the errno of a failed send
static int check_send_errno(const LargestIntegralType value, const LargestIntegralType check_value_data)
{
    errno = ECONNREFUSED;
    return strcmp((const char *)value, (const char *)check_value_data) == 0;
}

static void expect_send_to_queue(const char * message, const char * locmsg, int ret)
{
    expect_check(__wrap_SendMSG, message, check_send_errno, cast_to_largest_integral_type(message));
    expect_string(__wrap_SendMSG, locmsg, locmsg);
    expect_value(__wrap_SendMSG, loc, SECURE_MQ);
    will_return(__wrap_SendMSG, ret);
}

static void expect_start_queue(int ret)
{
    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, ret);
}

// The tests run in a message handler thread that is already connected to the analysis queue
#define CONNECTED_QUEUE_FD 3

static int setup_group(void ** state)
{
    analysis_queue_fd = CONNECTED_QUEUE_FD;
    return 0;
}

// The checks above set errno: do not let it reach other tests
static int teardown_send_to_queue(void ** state)
{
    errno = 0;
    analysis_queue_fd = CONNECTED_QUEUE_FD;
    return 0;
}

// Runs in another thread: it starts without a connection and sets its own
static void * analysis_queue_fd_thread(void * arg)
{
    int * seen = arg;
    seen[0] = analysis_queue_fd;
    analysis_queue_fd = 9;
    seen[1] = analysis_queue_fd;
    return NULL;
}

/*****************WRAPS********************/
int __wrap_w_mutex_lock(pthread_mutex_t* mutex)
{
    check_expected_ptr(mutex);
    return 0;
}

int __wrap_w_mutex_unlock(pthread_mutex_t* mutex)
{
    check_expected_ptr(mutex);
    return 0;
}

/* Tests close_fp_main*/

void test_close_fp_main_queue_empty(void** state)
{
    logr.rids_closing_time = 10;

    // sleep
    expect_value(__wrap_sleep, seconds, 10);

    // key_lock
    expect_function_call(__wrap_key_lock_write);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 0");

    expect_string(__wrap__mdebug1, formatted_msg, "Rids closer thread started.");

    // key_unlock
    expect_function_call(__wrap_key_unlock);

    close_fp_main(&keys);
    assert_int_equal(keys.opened_fp_queue->elements, 0);
}

void test_close_fp_main_first_node_no_close_first(void** state)
{
    logr.rids_closing_time = 10;

    keyentry* first_node_key = NULL;
    os_calloc(1, sizeof(keyentry), first_node_key);

    int now = 123456789;
    first_node_key->id = strdup("001");
    first_node_key->updating_time = now - 1;

    // Queue with one element
    w_linked_queue_node_t* node1 = linked_queue_push(keys.opened_fp_queue, first_node_key);
    keys.opened_fp_queue->first = node1;

    // sleep
    expect_value(__wrap_sleep, seconds, 10);

    // key_lock
    expect_function_call(__wrap_key_lock_write);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 1");

    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, now);

    expect_string(__wrap__mdebug2, formatted_msg, "Checking rids_node of agent 001.");

    expect_string(__wrap__mdebug1, formatted_msg, "Rids closer thread started.");
    // key_unlock
    expect_function_call(__wrap_key_unlock);

    close_fp_main(&keys);
    assert_int_equal(keys.opened_fp_queue->elements, 1);
    os_free(node1);
    os_free(first_node_key->id);
    os_free(first_node_key);
}

void test_close_fp_main_close_first(void** state)
{
    logr.rids_closing_time = 10;

    keyentry* first_node_key = NULL;
    os_calloc(1, sizeof(keyentry), first_node_key);

    int now = 123456789;
    first_node_key->id = strdup("001");
    first_node_key->updating_time = now - logr.rids_closing_time - 100;

    first_node_key->fp = (FILE*)1234;

    // Queue with one element
    w_linked_queue_node_t* node1 = linked_queue_push(keys.opened_fp_queue, first_node_key);

    // sleep
    expect_value(__wrap_sleep, seconds, 10);

    // key_lock
    expect_function_call(__wrap_key_lock_write);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 1");

    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, now);

    expect_string(__wrap__mdebug2, formatted_msg, "Checking rids_node of agent 001.");

    expect_string(__wrap__mdebug2, formatted_msg, "Pop rids_node of agent 001.");

    expect_string(__wrap__mdebug2, formatted_msg, "Closing rids for agent 001.");

    expect_value(__wrap_fclose, _File, (FILE*)1234);
    will_return(__wrap_fclose, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 0");

    expect_string(__wrap__mdebug1, formatted_msg, "Rids closer thread started.");

    // key_unlock
    expect_function_call(__wrap_key_unlock);

    close_fp_main(&keys);
    assert_int_equal(keys.opened_fp_queue->elements, 0);
    os_free(first_node_key->id);
    os_free(first_node_key);
}

void test_close_fp_main_close_first_queue_2(void** state)
{
    logr.rids_closing_time = 10;

    keyentry* first_node_key = NULL;
    os_calloc(1, sizeof(keyentry), first_node_key);

    keyentry* second_node_key = NULL;
    os_calloc(1, sizeof(keyentry), second_node_key);

    int now = 123456789;
    first_node_key->id = strdup("001");
    first_node_key->updating_time = now - logr.rids_closing_time - 100;
    first_node_key->fp = (FILE*)1234;

    second_node_key->id = strdup("002");
    second_node_key->updating_time = now - 1;

    // Queue with one element
    w_linked_queue_node_t* node1 = linked_queue_push(keys.opened_fp_queue, first_node_key);
    w_linked_queue_node_t* node2 = linked_queue_push(keys.opened_fp_queue, second_node_key);

    // sleep
    expect_value(__wrap_sleep, seconds, 10);

    // key_lock
    expect_function_call(__wrap_key_lock_write);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 2");

    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, now);

    expect_string(__wrap__mdebug2, formatted_msg, "Checking rids_node of agent 001.");

    expect_string(__wrap__mdebug2, formatted_msg, "Pop rids_node of agent 001.");

    expect_string(__wrap__mdebug2, formatted_msg, "Closing rids for agent 001.");

    expect_value(__wrap_fclose, _File, (FILE*)1234);
    will_return(__wrap_fclose, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 1");

    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, now);

    expect_string(__wrap__mdebug2, formatted_msg, "Checking rids_node of agent 002.");

    expect_string(__wrap__mdebug1, formatted_msg, "Rids closer thread started.");

    // key_unlock
    expect_function_call(__wrap_key_unlock);

    close_fp_main(&keys);
    assert_int_equal(keys.opened_fp_queue->elements, 1);
    os_free(first_node_key->id);
    os_free(first_node_key);

    os_free(node2);
    os_free(second_node_key->id);
    os_free(second_node_key);
}

void test_close_fp_main_close_first_queue_2_close_2(void** state)
{
    logr.rids_closing_time = 10;

    keyentry* first_node_key = NULL;
    os_calloc(1, sizeof(keyentry), first_node_key);

    keyentry* second_node_key = NULL;
    os_calloc(1, sizeof(keyentry), second_node_key);

    int now = 123456789;
    first_node_key->id = strdup("001");
    first_node_key->updating_time = now - logr.rids_closing_time - 100;
    first_node_key->fp = (FILE*)1234;

    second_node_key->id = strdup("002");
    second_node_key->updating_time = now - logr.rids_closing_time - 99;
    second_node_key->fp = (FILE*)1234;

    // Queue with one element
    w_linked_queue_node_t* node1 = linked_queue_push(keys.opened_fp_queue, first_node_key);
    w_linked_queue_node_t* node2 = linked_queue_push(keys.opened_fp_queue, second_node_key);

    // sleep
    expect_value(__wrap_sleep, seconds, 10);

    // key_lock
    expect_function_call(__wrap_key_lock_write);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 2");

    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, now);

    expect_string(__wrap__mdebug2, formatted_msg, "Checking rids_node of agent 001.");

    expect_string(__wrap__mdebug2, formatted_msg, "Pop rids_node of agent 001.");

    expect_string(__wrap__mdebug2, formatted_msg, "Closing rids for agent 001.");

    expect_value(__wrap_fclose, _File, (FILE*)1234);
    will_return(__wrap_fclose, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 1");

    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, now);

    expect_string(__wrap__mdebug2, formatted_msg, "Checking rids_node of agent 002.");

    expect_string(__wrap__mdebug2, formatted_msg, "Pop rids_node of agent 002.");

    expect_string(__wrap__mdebug2, formatted_msg, "Closing rids for agent 002.");

    expect_value(__wrap_fclose, _File, (FILE*)1234);
    will_return(__wrap_fclose, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 0");

    expect_string(__wrap__mdebug1, formatted_msg, "Rids closer thread started.");

    // key_unlock
    expect_function_call(__wrap_key_unlock);

    close_fp_main(&keys);
    assert_int_equal(keys.opened_fp_queue->elements, 0);
    os_free(first_node_key->id);
    os_free(first_node_key);

    os_free(second_node_key->id);
    os_free(second_node_key);
}

void test_close_fp_main_close_fp_null(void** state)
{
    logr.rids_closing_time = 10;

    keyentry* first_node_key = NULL;
    os_calloc(1, sizeof(keyentry), first_node_key);

    int now = 123456789;
    first_node_key->id = strdup("001");
    first_node_key->updating_time = now - logr.rids_closing_time - 100;
    first_node_key->fp = NULL;

    // Queue with one element
    w_linked_queue_node_t* node1 = linked_queue_push(keys.opened_fp_queue, first_node_key);

    // sleep
    expect_value(__wrap_sleep, seconds, 10);

    // key_lock
    expect_function_call(__wrap_key_lock_write);

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 1");

    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, now);

    expect_string(__wrap__mdebug2, formatted_msg, "Checking rids_node of agent 001.");

    expect_string(__wrap__mdebug2, formatted_msg, "Pop rids_node of agent 001.");

    expect_string(__wrap__mdebug2, formatted_msg, "Opened rids queue size: 0");

    expect_string(__wrap__mdebug1, formatted_msg, "Rids closer thread started.");

    // key_unlock
    expect_function_call(__wrap_key_unlock);

    close_fp_main(&keys);
    assert_int_equal(keys.opened_fp_queue->elements, 0);
    os_free(first_node_key->id);
    os_free(first_node_key);
}

void tmp_HandleSecureMessage_invalid_family_address(sa_family_t sin_family)
{
    char buffer[OS_MAXSTR + 1] = "!1234!";
    message_t message = {.buffer = buffer, .size = 6, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 1;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = sin_family;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));
    char auxBuff[OS_MAXSTR + 1] = {0};

    if (peer_info.sin_family < sizeof(str_family_address) / sizeof(str_family_address[0]))
    {
        sprintf(auxBuff,
                "IP address family '%d':'%s' not supported.",
                peer_info.sin_family,
                str_family_address[peer_info.sin_family]);
        expect_string(__wrap__merror, formatted_msg, auxBuff);
    }
    else
    {
        sprintf(auxBuff, "IP address family '%d' not found.", peer_info.sin_family);
        expect_string(__wrap__merror, formatted_msg, auxBuff);
    }

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_invalid_family_address_af_unspec(void** state)
{
    tmp_HandleSecureMessage_invalid_family_address(AF_UNSPEC);
}

void test_HandleSecureMessage_invalid_family_address_af_netlink(void** state)
{
    tmp_HandleSecureMessage_invalid_family_address(AF_NETLINK);
}

void test_HandleSecureMessage_invalid_family_address_af_unix(void** state)
{
    tmp_HandleSecureMessage_invalid_family_address(AF_UNIX);
}

void test_HandleSecureMessage_invalid_family_address_af_x25(void** state)
{
    tmp_HandleSecureMessage_invalid_family_address(AF_X25);
}

void test_HandleSecureMessage_invalid_family_address_not_found(void** state)
{
    tmp_HandleSecureMessage_invalid_family_address(50);
}

void test_HandleSecureMessage_shutdown_message(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-agent shutdown ";
    message_t message = {.buffer = buffer, .size = 18, .sock = 1, .counter = 10};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("009");
    key->name = strdup("test_agent");
    key->sock = 1;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "#!-agent shutdown ");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "#!-agent shutdown ");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    // OS_DupKeyEntry
    expect_value(__wrap_OS_DupKeyEntry, key, key);
    will_return(__wrap_OS_DupKeyEntry, key);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_function_call(__wrap_key_unlock);


    expect_string(__wrap_rem_inc_recv_ctrl, agent_id, key->id);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "agent shutdown ");
    expect_value(__wrap_validate_control_msg, msg_length, 15);
    will_return(__wrap_validate_control_msg, 1);

    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue);

    // Expect the control message to be added to the queue
    w_ctrl_msg_data_t * node = indexed_queue_pop(control_msg_queue);
    assert_non_null(node);
    assert_string_equal(node->message, "agent shutdown ");
    assert_int_equal(node->key->keyid, 1);
    assert_int_equal(node->key->sock, 1);
    assert_string_equal(node->key->id, "009");

    OS_FreeKey(node->key);
    os_free(node->message);
    os_free(node);

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_shutdown_message_embedded_null(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-agent shutdown ";
    message_t message = {.buffer = buffer, .size = 18, .sock = 1, .counter = 10};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    /* Decrypted payload holding trailing bytes after its string terminator */
    char decrypted[64] = "#!-agent shutdown ";
    memset(decrypted + 19, 'A', 32);
    const size_t decrypted_length = 51;
    const size_t body_length = decrypted_length - 3;
    const size_t body_strlen = strlen("agent shutdown ");

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("009");
    key->name = strdup("test_agent");
    key->sock = 1;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "#!-agent shutdown ");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, decrypted_length);
    will_return(__wrap_ReadSecMSG, decrypted);
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    // OS_DupKeyEntry
    expect_value(__wrap_OS_DupKeyEntry, key, key);
    will_return(__wrap_OS_DupKeyEntry, key);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap_rem_inc_recv_ctrl, agent_id, key->id);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "agent shutdown ");
    expect_value(__wrap_validate_control_msg, msg_length, body_length);
    will_return(__wrap_validate_control_msg, 1);

    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue);

    // Expect the control message to be added to the queue
    w_ctrl_msg_data_t * node = indexed_queue_pop(control_msg_queue);
    assert_non_null(node);
    assert_string_equal(node->message, "agent shutdown ");

    // Only the string is copied, the trailing bytes are not
    for (size_t i = body_strlen; i < body_length; i++) {
        assert_int_equal(node->message[i], '\0');
    }

    OS_FreeKey(node->key);
    os_free(node->message);
    os_free(node);

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_HC_req_message(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-req payload";
    message_t message = {.buffer = buffer, .size = 14, .sock = 1, .counter = 11};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("009");
    key->name = strdup("test_agent");
    key->sock = 1;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "#!-req payload");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "#!-req payload");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    // OS_DupKeyEntry
    expect_value(__wrap_OS_DupKeyEntry, key, key);
    will_return(__wrap_OS_DupKeyEntry, key);

    // OS_AddSocket
    expect_value(__wrap_OS_AddSocket, keys, &keys);
    expect_value(__wrap_OS_AddSocket, i, 0);
    expect_value(__wrap_OS_AddSocket, sock, message.sock);
    will_return(__wrap_OS_AddSocket, OS_ADDSOCKET_KEY_ADDED);
    expect_value(__wrap_nb_mark_associated, sock, message.sock);
    expect_value(__wrap_nb_mark_associated, counter, message.counter);
    will_return(__wrap_nb_mark_associated, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_string(__wrap_rem_inc_recv_ctrl, agent_id, key->id);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "req payload");
    expect_value(__wrap_validate_control_msg, msg_length, 11);
    will_return(__wrap_validate_control_msg, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Control message processed directly, not queued.");


    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue);

    // Expect the control message to be added to the queue
    assert_true(indexed_queue_empty(control_msg_queue));

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}


void test_HandleSecureMessage_invalid_HC_req_message(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-req witouthCounter";
    message_t message = {.buffer = buffer, .size = 21, .sock = 1, .counter = 11};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("009");
    key->name = strdup("test_agent");
    key->sock = 1;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "#!-req witouthCounter");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "#!-req witouthCounter");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    // OS_DupKeyEntry
    expect_value(__wrap_OS_DupKeyEntry, key, key);
    will_return(__wrap_OS_DupKeyEntry, key);

    // OS_AddSocket
    expect_value(__wrap_OS_AddSocket, keys, &keys);
    expect_value(__wrap_OS_AddSocket, i, 0);
    expect_value(__wrap_OS_AddSocket, sock, message.sock);
    will_return(__wrap_OS_AddSocket, OS_ADDSOCKET_KEY_ADDED);
    expect_value(__wrap_nb_mark_associated, sock, message.sock);
    expect_value(__wrap_nb_mark_associated, counter, message.counter);
    will_return(__wrap_nb_mark_associated, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_string(__wrap_rem_inc_recv_ctrl, agent_id, key->id);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "req witouthCounter");
    expect_value(__wrap_validate_control_msg, msg_length, 18);
    will_return(__wrap_validate_control_msg, -1);

    expect_string(__wrap__mwarn, formatted_msg, "Error validating control message from agent ID '009'.");


    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue);

    // Expect the control message to be added to the queue
    assert_true(indexed_queue_empty(control_msg_queue));

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}


void test_HandleSecureMessage_NewMessage_NoShutdownMessage(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-agent startup ";
    message_t message = {.buffer = buffer, .size = 17, .sock = 1, .counter = 11};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("009");
    key->sock = 1;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "#!-agent startup ");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "#!-agent startup ");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    // OS_DupKeyEntry
    expect_value(__wrap_OS_DupKeyEntry, key, key);
    will_return(__wrap_OS_DupKeyEntry, key);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_value(__wrap_OS_AddSocket, keys, &keys);
    expect_value(__wrap_OS_AddSocket, i, 0);
    expect_value(__wrap_OS_AddSocket, sock, message.sock);
    will_return(__wrap_OS_AddSocket, 2);
    expect_value(__wrap_nb_mark_associated, sock, message.sock);
    expect_value(__wrap_nb_mark_associated, counter, message.counter);
    will_return(__wrap_nb_mark_associated, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);


    expect_string(__wrap_rem_inc_recv_ctrl, agent_id, key->id);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "agent startup ");
    expect_value(__wrap_validate_control_msg, msg_length, 14);
    will_return(__wrap_validate_control_msg, 1);

    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue);

    // Expect the control message to be added to the queue
    w_ctrl_msg_data_t * node = indexed_queue_pop(control_msg_queue);
    assert_non_null(node);
    assert_string_equal(node->message, "agent startup ");
    assert_int_equal(node->key->keyid, 1);
    assert_int_equal(node->key->sock, 1);
    assert_string_equal(node->key->id, "009");

    OS_FreeKey(node->key);
    os_free(node->message);
    os_free(node);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_OldMessage_NoShutdownMessage(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-agent startup ";
    message_t message = {.buffer = buffer, .size = 17, .sock = 1, .counter = 5};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("009");
    key->sock = 1;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "#!-agent startup ");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "#!-agent startup ");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_function_call(__wrap_key_unlock);
    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_invalid_message(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!1234!";
    message_t message = {.buffer = buffer, .size = 6, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 1;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "1234");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 0);

    expect_string(__wrap__mwarn, formatted_msg, "Received message is empty");

    expect_function_call(__wrap_key_unlock);

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, message.sock);
    expect_value(__wrap_nb_claim_close, counter, message.counter);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 1);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_different_sock(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 0);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001'");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, message.sock);
    expect_value(__wrap_nb_claim_close, counter, message.counter);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 1);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_different_sock_2(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001'");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, message.sock);
    expect_value(__wrap_nb_claim_close, counter, message.counter);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 1);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_idle_sock(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";
    key->name = strdup("name");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Idle socket [4] from agent ID '001' will be closed.");

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, key->sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, key->sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, key->sock);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 4);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [4]");

    // SendMSG
    expect_string(__wrap_SendMSG, message, "12!");
    expect_string(__wrap_SendMSG, locmsg, "[001] (name) 127.0.0.1");
    expect_any(__wrap_SendMSG, loc);
    will_return(__wrap_SendMSG, 0);

    expect_function_call(__wrap_rem_inc_recv_evt);


    expect_string(__wrap__mdebug2, formatted_msg, "001 message not recognized 12!");

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_idle_sock_2(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";
    key->name = strdup("name");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Idle socket [4] from agent ID '001' will be closed.");

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);
    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, key->sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, key->sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, key->sock);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 4);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [4]");

    // SendMSG
    expect_string(__wrap_SendMSG, message, "AAA");
    expect_string(__wrap_SendMSG, locmsg, "[001] (name) 127.0.0.1");
    expect_any(__wrap_SendMSG, loc);
    will_return(__wrap_SendMSG, 0);

    expect_function_call(__wrap_rem_inc_recv_evt);


    expect_string(__wrap__mdebug2, formatted_msg, "001 message not recognized AAA");

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_idle_sock_disabled(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 0;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 0;
    key->name = strdup("name");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001'");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, message.sock);
    expect_value(__wrap_nb_claim_close, counter, message.counter);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 1);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_idle_sock_disabled_2(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 0;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 0;
    key->name = strdup("name");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 1);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001'");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, message.sock);
    expect_value(__wrap_nb_claim_close, counter, message.counter);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 1);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_idle_sock_recv_fail(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 0, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Idle socket [4] from agent ID '001' will be closed.");

    expect_string(__wrap__mwarn, formatted_msg, "Received message is empty");

    expect_function_call(__wrap_key_unlock);

    // Close new socket
    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, message.sock);
    expect_value(__wrap_nb_claim_close, counter, message.counter);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 1);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    // Close idle socket
    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, key->sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, key->sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, key->sock);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 4);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [4]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_idle_sock_decrypt_fail(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Idle socket [4] from agent ID '001' will be closed.");

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, -1);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Decrypt the message fail, socket 1");

    // Close new socket
    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, message.sock);
    expect_value(__wrap_nb_claim_close, counter, message.counter);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 1);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    // Close idle socket
    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, key->sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, key->sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, key->sock);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 4);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [4]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_idle_sock_control_msg_succes(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-12!";
    message_t message = {.buffer = buffer, .size = 6, .sock = 1, .counter = 11};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Idle socket [4] from agent ID '001' will be closed.");

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    // OS_DupKeyEntry
    expect_value(__wrap_OS_DupKeyEntry, key, key);
    will_return(__wrap_OS_DupKeyEntry, key);

    // OS_AddSocket
    expect_value(__wrap_OS_AddSocket, keys, &keys);
    expect_value(__wrap_OS_AddSocket, i, 1);
    expect_value(__wrap_OS_AddSocket, sock, message.sock);
    will_return(__wrap_OS_AddSocket, OS_ADDSOCKET_KEY_ADDED);
    expect_value(__wrap_nb_mark_associated, sock, message.sock);
    expect_value(__wrap_nb_mark_associated, counter, message.counter);
    will_return(__wrap_nb_mark_associated, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);

    // Close idle socket
    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, key->sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, key->sock);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, key->sock);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, 4);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [4]");


    expect_string(__wrap_rem_inc_recv_ctrl, agent_id, "001");

    // Should be added to the control message queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "12!");
    expect_value(__wrap_validate_control_msg, msg_length, 3);
    will_return(__wrap_validate_control_msg, 1);
    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue);

    // Expect the control message to be added to the queue
    w_ctrl_msg_data_t * node = indexed_queue_pop(control_msg_queue);
    assert_non_null(node);
    assert_string_equal(node->message, "12!");
    assert_int_equal(node->key->keyid, 1);
    assert_string_equal(node->key->id, "001");
    assert_int_equal(node->key->sock, 1);

    OS_FreeKey(node->key);
    os_free(node->message);
    os_free(node);

    os_free(key->id);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_same_sock(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 1;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";
    key->name = strdup("name");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    // SendMSG
    expect_string(__wrap_SendMSG, message, "12!");
    expect_string(__wrap_SendMSG, locmsg, "[001] (name) 127.0.0.1");
    expect_any(__wrap_SendMSG, loc);
    will_return(__wrap_SendMSG, 0);

    expect_function_call(__wrap_rem_inc_recv_evt);


    expect_string(__wrap__mdebug2, formatted_msg, "001 message not recognized 12!");

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_close_same_sock_2(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 1;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";
    key->name = strdup("name");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 1);

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    // SendMSG
    expect_string(__wrap_SendMSG, message, "AAA");
    expect_string(__wrap_SendMSG, locmsg, "[001] (name) 127.0.0.1");
    expect_any(__wrap_SendMSG, loc);
    will_return(__wrap_SendMSG, 0);

    expect_function_call(__wrap_rem_inc_recv_evt);


    expect_string(__wrap__mdebug2, formatted_msg, "001 message not recognized AAA");

    HandleSecureMessage(&message, control_msg_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_router_forwarding_disabled(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 1;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";
    key->name = strdup("name");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    // SendMSG
    expect_string(__wrap_SendMSG, message, "12!");
    expect_string(__wrap_SendMSG, locmsg, "[001] (name) 127.0.0.1");
    expect_any(__wrap_SendMSG, loc);
    will_return(__wrap_SendMSG, 0);

    expect_function_call(__wrap_rem_inc_recv_evt);

    // Set router_forwarding_disabled to 1 to test disabled forwarding
    router_forwarding_disabled = 1;

    // Expect the debug message when router forwarding is disabled
    expect_string(__wrap__mdebug2, formatted_msg, "Router forwarding is disabled, not forwarding message from agent '001'.");

    HandleSecureMessage(&message, control_msg_queue);

    // Reset router_forwarding_disabled after test
    router_forwarding_disabled = 0;

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_HandleSecureMessage_send_fail(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    current_ts = 61;

    logr.connection_overtake_time = 60;
    analysis_queue_fd = 5;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 1;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";
    key->name = strdup("name");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 1);

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    // The message cannot be sent, not even after reconnecting: it is not counted as an event
    expect_send_to_queue("AAA", "[001] (name) 127.0.0.1", -1);
    expect_string(__wrap__merror, formatted_msg, "(1210): Queue 'queue/sockets/queue' not accessible: 'Connection refused'");
    expect_start_queue(7);
    expect_string(__wrap__minfo, formatted_msg, "Successfully reconnected to 'queue/sockets/queue'");
    expect_send_to_queue("AAA", "[001] (name) 127.0.0.1", -1);
    expect_string(__wrap__merror, formatted_msg, "(1210): Queue 'queue/sockets/queue' not accessible: 'Connection refused'");

    expect_string(__wrap__mdebug2, formatted_msg, "001 message not recognized AAA");

    HandleSecureMessage(&message, control_msg_queue);

    assert_int_equal(analysis_queue_fd, OS_INVALID);

    os_free(key->id);
    os_free(key->ip);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

/* Tests rem_send_to_queue */

void test_rem_send_to_queue_success(void** state)
{
    analysis_queue_fd = 5;

    expect_send_to_queue("1:location:message", "[001] (name) 127.0.0.1", 0);

    assert_int_equal(rem_send_to_queue("1:location:message", "[001] (name) 127.0.0.1"), 0);
    assert_int_equal(analysis_queue_fd, 5);
}

void test_rem_send_to_queue_first_message(void** state)
{
    // The first message of a thread opens its connection
    analysis_queue_fd = OS_INVALID;

    expect_start_queue(7);
    expect_send_to_queue("1:location:message", "[001] (name) 127.0.0.1", 0);

    assert_int_equal(rem_send_to_queue("1:location:message", "[001] (name) 127.0.0.1"), 0);
    assert_int_equal(analysis_queue_fd, 7);
}

void test_rem_send_to_queue_reconnect(void** state)
{
    analysis_queue_fd = 5;

    expect_send_to_queue("1:location:message", "[001] (name) 127.0.0.1", -1);
    expect_string(__wrap__merror, formatted_msg, "(1210): Queue 'queue/sockets/queue' not accessible: 'Connection refused'");
    expect_start_queue(7);
    expect_string(__wrap__minfo, formatted_msg, "Successfully reconnected to 'queue/sockets/queue'");
    expect_send_to_queue("1:location:message", "[001] (name) 127.0.0.1", 0);

    assert_int_equal(rem_send_to_queue("1:location:message", "[001] (name) 127.0.0.1"), 0);
    assert_int_equal(analysis_queue_fd, 7);
}

void test_rem_send_to_queue_reconnect_send_fail(void** state)
{
    analysis_queue_fd = 5;

    expect_send_to_queue("1:location:message", "[001] (name) 127.0.0.1", -1);
    expect_string(__wrap__merror, formatted_msg, "(1210): Queue 'queue/sockets/queue' not accessible: 'Connection refused'");
    expect_start_queue(7);
    expect_string(__wrap__minfo, formatted_msg, "Successfully reconnected to 'queue/sockets/queue'");
    expect_send_to_queue("1:location:message", "[001] (name) 127.0.0.1", -1);
    expect_string(__wrap__merror, formatted_msg, "(1210): Queue 'queue/sockets/queue' not accessible: 'Connection refused'");

    assert_int_equal(rem_send_to_queue("1:location:message", "[001] (name) 127.0.0.1"), -1);
    // SendMSG() closed the descriptor: it must not be used again
    assert_int_equal(analysis_queue_fd, OS_INVALID);
}

void test_rem_send_to_queue_descriptor_per_thread(void** state)
{
    pthread_t thread;
    int seen[2] = {0, 0};

    analysis_queue_fd = 5;

    assert_int_equal(pthread_create(&thread, NULL, analysis_queue_fd_thread, seen), 0);
    assert_int_equal(pthread_join(thread, NULL), 0);

    // The other thread had no connection, and its own does not replace this one
    assert_int_equal(seen[0], OS_INVALID);
    assert_int_equal(seen[1], 9);
    assert_int_equal(analysis_queue_fd, 5);
}

void test_handle_new_tcp_connection_success(void** state)
{
    struct sockaddr_in peer_info;
    int sock_client = 12;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, sock_client);

    // nb_open
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)&peer_info);
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)&peer_info);

    expect_function_call(__wrap_rem_inc_tcp);
    expect_function_call(__wrap_rem_inc_tcp_unassociated);

    expect_string(__wrap__mdebug1, formatted_msg, "New TCP connection [12]");

    // wnotify_add
    expect_value(__wrap_wnotify_add, notify, notify);
    expect_value(__wrap_wnotify_add, fd, sock_client);
    expect_value(__wrap_wnotify_add, op, WO_READ);
    will_return(__wrap_wnotify_add, 0);

    assert_int_equal(handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info), sock_client);
}

void test_handle_new_tcp_connection_wnotify_fail(void** state)
{
    struct sockaddr_in peer_info;
    int sock_client = 12;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, sock_client);

    // nb_open
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)&peer_info);
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)&peer_info);

    expect_function_call(__wrap_rem_inc_tcp);
    expect_function_call(__wrap_rem_inc_tcp_unassociated);

    expect_string(__wrap__mdebug1, formatted_msg, "New TCP connection [12]");

    // wnotify_add
    expect_value(__wrap_wnotify_add, notify, notify);
    expect_value(__wrap_wnotify_add, fd, sock_client);
    expect_value(__wrap_wnotify_add, op, WO_READ);
    will_return(__wrap_wnotify_add, -1);

    expect_string(__wrap__merror, formatted_msg, "wnotify_add(0, 12): Success (0)");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, sock_client);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket: the recv slot was never associated
    expect_value(__wrap_nb_close_socket, sock, sock_client);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 1);
    expect_function_call(__wrap_rem_dec_tcp_unassociated);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, sock_client);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, sock_client);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [12]");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);
}

void test_handle_new_tcp_connection_socket_fail(void** state)
{
    struct sockaddr_in peer_info;
    int sock_client = 12;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, -1);
    errno = -1;
    expect_string(__wrap__merror, formatted_msg, "(1242): Couldn't accept TCP connections: Unknown error -1 (-1)");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);
}

void test_handle_new_tcp_connection_socket_fail_err(void** state)
{
    struct sockaddr_in peer_info;
    int sock_client = 12;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, -1);
    errno = ECONNABORTED;
    expect_string(__wrap__mdebug1,
                  formatted_msg,
                  "(1242): Couldn't accept TCP connections: Software caused connection abort (103)");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);
}

/* Tests tcp_sessions_unassociated accounting */

#define UNASSOC_SOCK 12
#define UNASSOC_SOCK_STR "12"

static void expect_new_tcp_connection(struct sockaddr_in* peer_info)
{
    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, UNASSOC_SOCK);

    expect_value(__wrap_nb_open, sock, UNASSOC_SOCK);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)peer_info);
    expect_value(__wrap_nb_open, sock, UNASSOC_SOCK);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)peer_info);

    expect_function_call(__wrap_rem_inc_tcp);
    expect_function_call(__wrap_rem_inc_tcp_unassociated);

    expect_string(__wrap__mdebug1, formatted_msg, "New TCP connection [" UNASSOC_SOCK_STR "]");

    expect_value(__wrap_wnotify_add, notify, notify);
    expect_value(__wrap_wnotify_add, fd, UNASSOC_SOCK);
    expect_value(__wrap_wnotify_add, op, WO_READ);
    will_return(__wrap_wnotify_add, 0);
}

static void expect_close_sock(int recv_unassociated)
{
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, UNASSOC_SOCK);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, UNASSOC_SOCK);
    expect_value(__wrap_rem_setCounter, counter, global_counter);

    expect_function_call(__wrap_key_lock_read);
    expect_value(__wrap_OS_DeleteSocket, sock, UNASSOC_SOCK);
    will_return(__wrap_OS_DeleteSocket, 0);
    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_nb_close_socket, sock, UNASSOC_SOCK);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, recv_unassociated);
    if (recv_unassociated) {
        expect_function_call(__wrap_rem_dec_tcp_unassociated);
    }

    expect_function_call(__wrap_rem_dec_tcp);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [" UNASSOC_SOCK_STR "]");
}

/* Runs one TCP startup message for agent 009 through HandleSecureMessage.
 * mark_ret < 0 means nb_mark_associated must not be called. */
static void run_tcp_control_message(size_t counter, size_t sock_counter, int addsocket_ret, int mark_ret)
{
    char buffer[OS_MAXSTR + 1] = "#!-agent startup ";
    message_t message = {.buffer = buffer, .size = 17, .sock = UNASSOC_SOCK, .counter = counter};
    struct sockaddr_in peer_info;
    w_indexed_queue_t* control_msg_queue = indexed_queue_init(10);
    int is_new = counter > sock_counter;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);
    key->id = strdup("009");
    key->sock = UNASSOC_SOCK;
    key->keyid = 1;
    keys.keyentries[0] = key;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "#!-agent startup ");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, "#!-agent startup ");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_value(__wrap_rem_getCounter, fd, UNASSOC_SOCK);
    will_return(__wrap_rem_getCounter, sock_counter);

    if (is_new) {
        expect_value(__wrap_OS_DupKeyEntry, key, key);
        will_return(__wrap_OS_DupKeyEntry, key);

        expect_value(__wrap_rem_getCounter, fd, UNASSOC_SOCK);
        will_return(__wrap_rem_getCounter, sock_counter);

        expect_value(__wrap_OS_AddSocket, keys, &keys);
        expect_value(__wrap_OS_AddSocket, i, 0);
        expect_value(__wrap_OS_AddSocket, sock, UNASSOC_SOCK);
        will_return(__wrap_OS_AddSocket, addsocket_ret);

        if (addsocket_ret == OS_ADDSOCKET_ERROR) {
            expect_string(__wrap__merror, formatted_msg, "Couldn't add TCP socket to keystore.");
        } else if (addsocket_ret == OS_ADDSOCKET_KEY_UPDATED) {
            expect_string(
                __wrap__mdebug2, formatted_msg, "TCP socket " UNASSOC_SOCK_STR " already in keystore. Updating...");
        } else {
            expect_string(__wrap__mdebug2, formatted_msg, "TCP socket " UNASSOC_SOCK_STR " added to keystore.");
        }

        if (mark_ret >= 0) {
            expect_value(__wrap_nb_mark_associated, sock, UNASSOC_SOCK);
            expect_value(__wrap_nb_mark_associated, counter, message.counter);
            will_return(__wrap_nb_mark_associated, mark_ret);

            if (mark_ret == 1) {
                expect_function_call(__wrap_rem_dec_tcp_unassociated);
            }
        }

        expect_function_call(__wrap_key_unlock);

        expect_string(__wrap_rem_inc_recv_ctrl, agent_id, key->id);

        expect_value(__wrap_validate_control_msg, key, key);
        expect_string(__wrap_validate_control_msg, r_msg, "agent startup ");
        expect_value(__wrap_validate_control_msg, msg_length, 14);
        will_return(__wrap_validate_control_msg, 1);

        expect_value(__wrap_OS_FreeKey, key, key);
    } else {
        expect_function_call(__wrap_key_unlock);
    }

    HandleSecureMessage(&message, control_msg_queue);

    if (is_new) {
        w_ctrl_msg_data_t* node = indexed_queue_pop(control_msg_queue);
        assert_non_null(node);
        OS_FreeKey(node->key);
        os_free(node->message);
        os_free(node);
    }

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
}

void test_close_sock_unassociated(void** state)
{
    global_counter = 0;
    expect_close_sock(1);

    _close_sock(&keys, UNASSOC_SOCK, NB_CLOSE_ANY);
}

void test_close_sock_associated(void** state)
{
    global_counter = 0;
    expect_close_sock(0);

    _close_sock(&keys, UNASSOC_SOCK, NB_CLOSE_ANY);
}

void test_close_sock_close_fails(void** state)
{
    global_counter = 0;

    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, UNASSOC_SOCK);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, UNASSOC_SOCK);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_function_call(__wrap_key_lock_read);
    expect_value(__wrap_OS_DeleteSocket, sock, UNASSOC_SOCK);
    will_return(__wrap_OS_DeleteSocket, 0);
    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_nb_close_socket, sock, UNASSOC_SOCK);
    will_return(__wrap_nb_close_socket, -1);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [" UNASSOC_SOCK_STR "]");

    _close_sock(&keys, UNASSOC_SOCK, NB_CLOSE_ANY);
}

// A rejected claim closes nothing: no fence, no keystore change, no counter decrement.
void test_close_sock_claim_rejected(void** state)
{
    global_counter = 0;

    expect_value(__wrap_nb_claim_close, sock, UNASSOC_SOCK);
    expect_value(__wrap_nb_claim_close, counter, 7);
    will_return(__wrap_nb_claim_close, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Stale close ignored for socket [" UNASSOC_SOCK_STR "]");

    assert_int_equal(_close_sock(&keys, UNASSOC_SOCK, 7), 0);
}

void test_HandleSecureMessage_tcp_associate_first_time(void** state)
{
    global_counter = 0;
    run_tcp_control_message(11, 10, OS_ADDSOCKET_KEY_ADDED, 1);
}

void test_HandleSecureMessage_tcp_associate_already_associated(void** state)
{
    global_counter = 0;
    run_tcp_control_message(11, 10, OS_ADDSOCKET_KEY_ADDED, 0);
}

void test_HandleSecureMessage_tcp_associate_addsocket_error(void** state)
{
    global_counter = 0;
    run_tcp_control_message(11, 10, OS_ADDSOCKET_ERROR, -1);
}

// Each sequence expects one inc and one dec of each counter for the given netbuffer results;
// test_netbuffer.c checks the real netbuffer returns those results.

void test_tcp_unassociated_seq_accept_close(void** state)
{
    struct sockaddr_in peer_info = {0};
    global_counter = 0;

    expect_new_tcp_connection(&peer_info);
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    expect_close_sock(1);
    _close_sock(&keys, UNASSOC_SOCK, NB_CLOSE_ANY);
}

void test_tcp_unassociated_seq_accept_associate_close(void** state)
{
    struct sockaddr_in peer_info = {0};
    global_counter = 0;

    expect_new_tcp_connection(&peer_info);
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    run_tcp_control_message(11, 10, OS_ADDSOCKET_KEY_ADDED, 1);

    expect_close_sock(0);
    _close_sock(&keys, UNASSOC_SOCK, NB_CLOSE_ANY);
}

void test_tcp_unassociated_seq_accept_associate_twice_close(void** state)
{
    struct sockaddr_in peer_info = {0};
    global_counter = 0;

    expect_new_tcp_connection(&peer_info);
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    run_tcp_control_message(11, 10, OS_ADDSOCKET_KEY_ADDED, 1);
    run_tcp_control_message(12, 10, OS_ADDSOCKET_KEY_UPDATED, 0);

    expect_close_sock(0);
    _close_sock(&keys, UNASSOC_SOCK, NB_CLOSE_ANY);
}

void test_tcp_unassociated_seq_addsocket_error_close(void** state)
{
    struct sockaddr_in peer_info = {0};
    global_counter = 0;

    expect_new_tcp_connection(&peer_info);
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    run_tcp_control_message(11, 10, OS_ADDSOCKET_ERROR, -1);

    expect_close_sock(1);
    _close_sock(&keys, UNASSOC_SOCK, NB_CLOSE_ANY);
}

void test_tcp_unassociated_seq_late_message_after_close(void** state)
{
    struct sockaddr_in peer_info = {0};
    global_counter = 0;

    expect_new_tcp_connection(&peer_info);
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    global_counter = 11;
    expect_close_sock(1);
    _close_sock(&keys, UNASSOC_SOCK, NB_CLOSE_ANY);

    // Queued before the close, so its counter is not above the one _close_sock set.
    run_tcp_control_message(11, 11, OS_ADDSOCKET_KEY_ADDED, -1);

    global_counter = 0;
}

void test_handle_incoming_data_from_udp_socket_0(void** state)
{
    struct sockaddr_in peer_info;
    logr.udp_sock = 1;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_recvfrom, 0);

    handle_incoming_data_from_udp_socket((struct sockaddr_storage*)&peer_info);
}

void test_handle_incoming_data_from_udp_socket_success(void** state)
{
    struct sockaddr_in peer_info;
    logr.udp_sock = 1;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_recvfrom, 10);

    expect_value(__wrap_rem_msgpush, size, 10);
    expect_value(__wrap_rem_msgpush, addr, (struct sockaddr_storage*)&peer_info);
    expect_value(__wrap_rem_msgpush, sock, USING_UDP_NO_CLIENT_SOCKET);
    will_return(__wrap_rem_msgpush, 0);

    expect_value(__wrap_rem_add_recv, bytes, 10);

    handle_incoming_data_from_udp_socket((struct sockaddr_storage*)&peer_info);
}

void test_handle_incoming_data_from_tcp_socket_too_big_message(void** state)
{
    int sock_client = 8;

    expect_value(__wrap_nb_recv, sock, sock_client);
    will_return(__wrap_nb_recv, -2);

    expect_string(__wrap__mwarn, formatted_msg, "Too big message size from socket [8].");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, sock_client);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, sock_client);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, sock_client);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, sock_client);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [8]");

    handle_incoming_data_from_tcp_socket(sock_client);
}

void test_handle_incoming_data_from_tcp_socket_case_0(void** state)
{
    int sock_client = 7;

    expect_value(__wrap_nb_recv, sock, sock_client);
    will_return(__wrap_nb_recv, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "handle incoming close socket [7].");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, sock_client);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, sock_client);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, sock_client);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, sock_client);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [7]");

    handle_incoming_data_from_tcp_socket(sock_client);
}

void test_handle_incoming_data_from_tcp_socket_case_1(void** state)
{
    int sock_client = 7;

    expect_value(__wrap_nb_recv, sock, sock_client);
    will_return(__wrap_nb_recv, -1);

    errno = ETIMEDOUT;

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer [7]: Connection timed out (110)");

    expect_string(__wrap__mdebug1, formatted_msg, "handle incoming close socket [7].");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, sock_client);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, sock_client);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, sock_client);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, sock_client);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [7]");

    handle_incoming_data_from_tcp_socket(sock_client);
}

void test_handle_incoming_data_from_tcp_socket_success(void** state)
{
    int sock_client = 12;

    expect_value(__wrap_nb_recv, sock, sock_client);
    will_return(__wrap_nb_recv, 100);

    expect_value(__wrap_rem_add_recv, bytes, 100);

    handle_incoming_data_from_tcp_socket(sock_client);
}

// An event for a slot that is not open is dropped without closing the fd.
void test_handle_incoming_data_from_tcp_socket_not_open(void** state)
{
    int sock_client = 12;

    expect_value(__wrap_nb_recv, sock, sock_client);
    will_return(__wrap_nb_recv, NB_NOT_OPEN);

    handle_incoming_data_from_tcp_socket(sock_client);
}

void test_handle_outgoing_data_to_tcp_socket_case_1_EAGAIN(void** state)
{
    int sock_client = 10;

    expect_value(__wrap_nb_send, sock, sock_client);
    will_return(__wrap_nb_send, -1);

    errno = EAGAIN;

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer [10]: Resource temporarily unavailable (11)");

    handle_outgoing_data_to_tcp_socket(sock_client);
}

void test_handle_outgoing_data_to_tcp_socket_case_1_EPIPE(void** state)
{
    int sock_client = 10;

    expect_value(__wrap_nb_send, sock, sock_client);
    will_return(__wrap_nb_send, -1);

    errno = EPIPE;

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer [10]: Broken pipe (32)");

    expect_string(__wrap__mdebug1, formatted_msg, "handle outgoing close socket [10].");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, sock_client);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, sock_client);
    will_return(__wrap_nb_close_socket, 0);
    will_return(__wrap_nb_close_socket, 0);
    expect_function_call(__wrap_rem_dec_tcp);

    // rem_setCounter
    // nb_claim_close
    expect_value(__wrap_nb_claim_close, sock, sock_client);
    expect_value(__wrap_nb_claim_close, counter, NB_CLOSE_ANY);
    will_return(__wrap_nb_claim_close, 1);

    expect_value(__wrap_rem_setCounter, fd, sock_client);
    expect_value(__wrap_rem_setCounter, counter, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [10]");

    handle_outgoing_data_to_tcp_socket(sock_client);
}

void test_handle_outgoing_data_to_tcp_socket_success(void** state)
{
    int sock_client = 10;

    expect_value(__wrap_nb_send, sock, sock_client);
    will_return(__wrap_nb_send, 100);

    expect_value(__wrap_rem_add_send, bytes, 100);

    handle_outgoing_data_to_tcp_socket(sock_client);
}

void test_fd_accepted_in_batch(void** state)
{
    int accepted_fds[3] = {5, 9, 12};

    assert_int_equal(fd_accepted_in_batch(accepted_fds, 3, 9), 1);
    assert_int_equal(fd_accepted_in_batch(accepted_fds, 3, 7), 0);
    assert_int_equal(fd_accepted_in_batch(accepted_fds, 0, 5), 0);
}

void test_handle_outgoing_data_to_tcp_socket_not_open(void** state)
{
    int sock_client = 10;

    expect_value(__wrap_nb_send, sock, sock_client);
    will_return(__wrap_nb_send, NB_NOT_OPEN);

    handle_outgoing_data_to_tcp_socket(sock_client);
}

void test_router_message_forward_fim_syscheck_header(void** state) {
    char msg[] = "8:syscheck: test message";
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    expect_string(__wrap__mdebug2, formatted_msg, "FIM event detected, not forwarding to Inventory Harvester.");

    router_message_forward(msg, agent_id, agent_ip, agent_name);
}

void test_router_message_forward_fim_dbsync_file(void** state) {
    char msg[] = "5:fim_file: test message";
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    expect_string(__wrap__mdebug2, formatted_msg,
        "FIM event detected, not forwarding to Inventory Harvester.");

    router_message_forward(msg, agent_id, agent_ip, agent_name);
}

void test_router_message_forward_syscollector_no_handle(void** state) {
    char msg[] = "d:syscollector: test delta";
    router_syscollector_handle = NULL;
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    expect_string(__wrap__mdebug2, formatted_msg,
        "Router handle for 'syscollector' not available.");

    router_message_forward(msg, agent_id, agent_ip, agent_name);
}

void test_agent_version_dup(void** state) {
    char stored[] = "v4.14.13";

    char* copy = agent_version_dup(stored);

    assert_ptr_not_equal(copy, stored);
    assert_string_equal(copy, stored);
    assert_null(agent_version_dup(NULL));

    os_free(copy);
}

static int check_agent_version(const LargestIntegralType value, const LargestIntegralType check_value_data) {
    const char* agent_version = ((const agent_ctx*)value)->agent_version;
    return agent_version && strcmp(agent_version, (const char*)check_value_data) == 0;
}

void test_router_message_forward_syscollector_with_handle(void** state) {
    char msg[] = "d:syscollector: valid";
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    // Mock OSHash_Get_ex_dup call
    expect_any(__wrap_OSHash_Get_ex_dup, self);
    expect_string(__wrap_OSHash_Get_ex_dup, key, "001");
    will_return(__wrap_OSHash_Get_ex_dup, strdup("v4.14.13"));

    // Mock router_provider_send_fb_json call
    expect_any(__wrap_router_provider_send_fb_json, handle);
    expect_string(__wrap_router_provider_send_fb_json, msg, " valid");  // after stripping header
    expect_check(__wrap_router_provider_send_fb_json, agent_ctx, check_agent_version, "v4.14.13");
    expect_value(__wrap_router_provider_send_fb_json, schema_type, MT_SYS_DELTAS);

    will_return(__wrap_router_provider_send_fb_json, 1);

    expect_string(__wrap__mdebug2, formatted_msg,
        "Unable to forward message ' valid' for agent '001'.");

    router_message_forward(msg, agent_id, agent_ip, agent_name);
}

void test_router_message_forward_dbsync_no_handle(void** state) {
    char msg[] = "5:dbsync:syscollector sync";
    router_rsync_handle = NULL;
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    expect_string(__wrap__mdebug2, formatted_msg,
        "Router handle for 'rsync' not available.");

    router_message_forward(msg, agent_id, agent_ip, agent_name);
}

void test_router_message_forward_dbsync_with_handle(void** state) {
    char msg[64] = "5:syscollector:syscollector sync valid";
    router_rsync_handle = (ROUTER_PROVIDER_HANDLE)1;
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    expect_any(__wrap_OSHash_Get_ex_dup, self);
    expect_string(__wrap_OSHash_Get_ex_dup, key, "001");
    will_return(__wrap_OSHash_Get_ex_dup, NULL);

    expect_any(__wrap_router_provider_send_fb_json, handle);
    expect_string(__wrap_router_provider_send_fb_json, msg, "syscollector sync valid");
    expect_any(__wrap_router_provider_send_fb_json, agent_ctx);
    expect_value(__wrap_router_provider_send_fb_json, schema_type, MT_SYNC);
    will_return(__wrap_router_provider_send_fb_json, 0);

    router_message_forward(msg, agent_id, agent_ip, agent_name);
}

void test_router_message_forward_dbsync_unrecognized_subheader(void** state) {
    char msg[64] = "5:dbsync:unknown_subheader";
    router_rsync_handle = (ROUTER_PROVIDER_HANDLE)1;
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    expect_string(__wrap__mdebug2, formatted_msg,
        "DBSYNC message not recognized 5:dbsync:unknown_subheader");

    router_message_forward(msg, agent_id, agent_ip, agent_name);
}

void test_router_message_forward_unrecognized_header(void** state) {
    char msg[64] = "unknownheader: some message";
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    expect_string(__wrap__mdebug2, formatted_msg,
        "001 message not recognized unknownheader: some message");

    router_message_forward(msg, agent_id, agent_ip, agent_name);
}

void test_router_message_forward_too_large(void** state) {
    char msg[OS_MAXSTR + 32];
    memset(msg, 'A', sizeof(msg));
    memcpy(msg, SYSCOLLECTOR_HEADER, SYSCOLLECTOR_HEADER_SIZE);
    msg[sizeof(msg)-1] = '\0';
    router_syscollector_handle = (ROUTER_PROVIDER_HANDLE)1;
    const char* agent_id = "001";
    const char* agent_ip = "192.168.1.1";
    const char* agent_name = "test-agent";

    // Should NOT call router_provider_send_fb_json
    router_message_forward(msg, agent_id, agent_ip, agent_name);
}




/* Tests for the #ping reply */

#define PING_SOCK 13

static void run_ping(int sock)
{
    char buffer[OS_MAXSTR + 1] = "#ping";
    message_t message = {.buffer = buffer, .size = 5, .sock = sock, .counter = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    HandleSecureMessage(&message, control_msg_queue);

    indexed_queue_free(control_msg_queue);
}

static void expect_ping_queued(int queue_ret)
{
    expect_value(__wrap_nb_queue_nowait, socket, PING_SOCK);
    expect_string(__wrap_nb_queue_nowait, msg, "#pong");
    expect_value(__wrap_nb_queue_nowait, msg_size, 5);
    will_return(__wrap_nb_queue_nowait, queue_ret);
}

void test_HandleSecureMessage_ping_tcp_queued(void** state)
{
    expect_ping_queued(0);

    run_ping(PING_SOCK);
}

// A full send queue drops the reply: the connection is neither closed nor waited on.
void test_HandleSecureMessage_ping_tcp_queue_full(void** state)
{
    expect_ping_queued(-1);
    expect_string(__wrap__mdebug1, formatted_msg, "Ping operation could not be delivered completely (-1)");

    run_ping(PING_SOCK);
}

// The connection was closed after the ping was queued for processing.
void test_HandleSecureMessage_ping_tcp_not_open(void** state)
{
    expect_ping_queued(NB_NOT_OPEN);
    expect_string(__wrap__mdebug1, formatted_msg, "Ping operation could not be delivered completely (-3)");

    run_ping(PING_SOCK);
}

void test_HandleSecureMessage_ping_udp(void** state)
{
    will_return(__wrap_sendto, 5);

    run_ping(USING_UDP_NO_CLIENT_SOCKET);
}

void test_HandleSecureMessage_ping_udp_fail(void** state)
{
    will_return(__wrap_sendto, -1);
    expect_string(__wrap__mdebug1, formatted_msg, "Ping operation could not be delivered completely (-1)");

    run_ping(USING_UDP_NO_CLIENT_SOCKET);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        // Tests close_fp_main
        cmocka_unit_test_setup_teardown(test_close_fp_main_queue_empty, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_close_fp_main_first_node_no_close_first, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_close_fp_main_close_first, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_close_fp_main_close_first_queue_2, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_close_fp_main_close_first_queue_2_close_2, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_close_fp_main_close_fp_null, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_router_message_forward_fim_syscheck_header, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_router_message_forward_fim_dbsync_file, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_router_message_forward_syscollector_no_handle, setup_config, teardown_config),
        cmocka_unit_test(test_agent_version_dup),
        cmocka_unit_test_setup_teardown(test_router_message_forward_syscollector_with_handle, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_router_message_forward_dbsync_no_handle, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_router_message_forward_dbsync_unrecognized_subheader, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_router_message_forward_unrecognized_header, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_router_message_forward_too_large, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_router_message_forward_dbsync_with_handle, setup_config, teardown_config),
        // Tests HandleSecureMessage
        cmocka_unit_test(test_HandleSecureMessage_invalid_family_address_af_unspec),
        cmocka_unit_test(test_HandleSecureMessage_invalid_family_address_af_netlink),
        cmocka_unit_test(test_HandleSecureMessage_invalid_family_address_af_unix),
        cmocka_unit_test(test_HandleSecureMessage_invalid_family_address_af_x25),
        cmocka_unit_test(test_HandleSecureMessage_invalid_family_address_not_found),
        cmocka_unit_test(test_HandleSecureMessage_invalid_message),
        cmocka_unit_test(test_HandleSecureMessage_shutdown_message),
        cmocka_unit_test(test_HandleSecureMessage_shutdown_message_embedded_null),
        cmocka_unit_test(test_HandleSecureMessage_HC_req_message),
        cmocka_unit_test(test_HandleSecureMessage_invalid_HC_req_message),
        cmocka_unit_test(test_HandleSecureMessage_NewMessage_NoShutdownMessage),
        cmocka_unit_test(test_HandleSecureMessage_OldMessage_NoShutdownMessage),
        cmocka_unit_test(test_HandleSecureMessage_different_sock),
        cmocka_unit_test(test_HandleSecureMessage_different_sock_2),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_2),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_disabled),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_disabled_2),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_recv_fail),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_decrypt_fail),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_control_msg_succes),
        cmocka_unit_test(test_HandleSecureMessage_close_same_sock),
        cmocka_unit_test(test_HandleSecureMessage_close_same_sock_2),
        cmocka_unit_test(test_HandleSecureMessage_router_forwarding_disabled),
        cmocka_unit_test_teardown(test_HandleSecureMessage_send_fail, teardown_send_to_queue),
        // Tests rem_send_to_queue
        cmocka_unit_test_teardown(test_rem_send_to_queue_success, teardown_send_to_queue),
        cmocka_unit_test_teardown(test_rem_send_to_queue_first_message, teardown_send_to_queue),
        cmocka_unit_test_teardown(test_rem_send_to_queue_reconnect, teardown_send_to_queue),
        cmocka_unit_test_teardown(test_rem_send_to_queue_reconnect_send_fail, teardown_send_to_queue),
        cmocka_unit_test_teardown(test_rem_send_to_queue_descriptor_per_thread, teardown_send_to_queue),
        // Tests handle_new_tcp_connection
        cmocka_unit_test_setup_teardown(test_handle_new_tcp_connection_success, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(test_handle_new_tcp_connection_wnotify_fail, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(test_handle_new_tcp_connection_socket_fail, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_socket_fail_err, setup_new_tcp, teardown_new_tcp),
        // Tests tcp_sessions_unassociated accounting
        cmocka_unit_test(test_close_sock_unassociated),
        cmocka_unit_test(test_close_sock_associated),
        cmocka_unit_test(test_close_sock_close_fails),
        cmocka_unit_test(test_close_sock_claim_rejected),
        cmocka_unit_test(test_HandleSecureMessage_tcp_associate_first_time),
        cmocka_unit_test(test_HandleSecureMessage_tcp_associate_already_associated),
        cmocka_unit_test(test_HandleSecureMessage_tcp_associate_addsocket_error),
        cmocka_unit_test_setup_teardown(test_tcp_unassociated_seq_accept_close, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(
            test_tcp_unassociated_seq_accept_associate_close, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(
            test_tcp_unassociated_seq_accept_associate_twice_close, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(
            test_tcp_unassociated_seq_addsocket_error_close, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(
            test_tcp_unassociated_seq_late_message_after_close, setup_new_tcp, teardown_new_tcp),
        // Tests handle_incoming_data_from_udp_socket
        cmocka_unit_test(test_handle_incoming_data_from_udp_socket_0),
        cmocka_unit_test(test_handle_incoming_data_from_udp_socket_success),
        // Tests handle_incoming_data_from_tcp_socket
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_too_big_message),
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_case_0),
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_case_1),
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_success),
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_not_open),
        // Tests handle_outgoing_data_to_tcp_socket
        cmocka_unit_test(test_handle_outgoing_data_to_tcp_socket_case_1_EAGAIN),
        cmocka_unit_test(test_handle_outgoing_data_to_tcp_socket_case_1_EPIPE),
        cmocka_unit_test(test_handle_outgoing_data_to_tcp_socket_success),
        cmocka_unit_test(test_handle_outgoing_data_to_tcp_socket_not_open),
        // Tests the main-loop same-batch rule
        cmocka_unit_test(test_fd_accepted_in_batch),
        // Tests the #ping reply
        cmocka_unit_test(test_HandleSecureMessage_ping_tcp_queued),
        cmocka_unit_test(test_HandleSecureMessage_ping_tcp_queue_full),
        cmocka_unit_test(test_HandleSecureMessage_ping_tcp_not_open),
        cmocka_unit_test(test_HandleSecureMessage_ping_udp),
        cmocka_unit_test(test_HandleSecureMessage_ping_udp_fail)};
    return cmocka_run_group_tests(tests, setup_group, NULL);
}
