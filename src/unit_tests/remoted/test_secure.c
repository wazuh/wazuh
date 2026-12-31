/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <limits.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <cmocka.h>

#include "shared.h"
#include "remoted.h"
#include "secure.c"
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
#include "../wrappers/wazuh/remoted/agent_metadata_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/hash_op_wrappers.h"
#include "../wrappers/wazuh/shared/queue_linked_op_wrappers.h"
#include "../wrappers/wazuh/shared/validate_op_wrappers.h"
#include "../wrappers/wazuh/shared/batch_queue_op_wrappers.h"
#include "../wrappers/wazuh/shared/http_op_wrappers.h"
#include "../wrappers/wazuh/wazuh_db/wdb_metadata_wrappers.h"
#include "../wrappers/wazuh/wazuh_db/wdb_wrappers.h"
#include "../wrappers/wazuh/config/mconf-config_wrappers.h"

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

/* Descriptor reserve and legacy TCP listener state (STATIC in secure.c, which expands to nothing under
 * WAZUH_UNIT_TESTING). rem_set_descriptor_reserve() is declared in remoted.h. */
extern int tcp_descriptor_ceiling;
extern long descriptor_limit, descriptor_reserve;
extern size_t ceiling_refused;
extern time_t ceiling_refused_warned;
extern size_t accept_failures;
extern int accept_failure_errno;
extern time_t accept_failures_warned;
extern size_t pause_failures;
extern time_t pause_started, pause_last_failure, recovery_warned;
extern bool tcp_listener_paused;

void tmp_HandleSecureMessage_invalid_family_address(sa_family_t sin_family);

/* Forward declarations */
void * close_fp_main(void * args);
void HandleSecureMessage(const message_t *message, w_indexed_queue_t * control_msg_queue, w_rr_queue_t * batch_queue);
// STATIC in secure.c, which expands to nothing under WAZUH_UNIT_TESTING.
bool discard_legacy_agent_message(const char* msg, const char* agent_id);
void remoted_module_control_config(remoted_module_config_t *rm_config);
void w_remoted_check_tls_files(const remoted_module_config_t *rm_config);
void w_remoted_check_tls_material(const remoted_module_config_t *rm_config);

/* Setup/teardown */

static int setup_config(void** state)
{
    w_linked_queue_t* queue = linked_queue_init();
    keys.opened_fp_queue = queue;
    test_mode = 1;


    return 0;
}

static int teardown_config(void** state)
{
    linked_queue_free(keys.opened_fp_queue);
    test_mode = 0;
    return 0;
}

static int setup_new_tcp(void** state)
{
    test_mode = 1;
    os_calloc(1, sizeof(wnotify_t), notify);
    notify->fd = 0;
    unauthenticated_max = 16384;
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

void __wrap_OS_SetCounterFdCeiling(int ceiling)
{
    check_expected(ceiling);
}

/* remoted_enrollment_config() reads authd's own `auth` section of the effective document through
 * w_mconf_section() (wrapped) and Read_Authd_JSON() (real). Only the fields the bridge reads are set
 * here; the reader fills the rest with its defaults. */
static cJSON *mock_auth_section(int disabled, int remote_enrollment, int use_password, int use_source_ip,
                                int allow_higher_versions)
{
    char json[320];

    snprintf(json, sizeof(json),
             "{\"disabled\":%s,\"remote_enrollment\":%s,\"use_password\":%s,\"use_source_ip\":%s,"
             "\"agents\":{\"allow_higher_versions\":%s}}",
             disabled ? "true" : "false", remote_enrollment ? "true" : "false", use_password ? "true" : "false",
             use_source_ip ? "true" : "false", allow_higher_versions ? "true" : "false");

    return cJSON_Parse(json);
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
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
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
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    agent_meta_t *mocked_meta_ptr = NULL;
    os_calloc(1, sizeof(*mocked_meta_ptr), mocked_meta_ptr);
    mocked_meta_ptr->agent_id = 1;
    mocked_meta_ptr->agent_name = strdup("test-agent");
    mocked_meta_ptr->agent_version = strdup("5.0.0");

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    // OS_DupKeyEntry
    expect_value(__wrap_OS_DupKeyEntry, key, key);
    will_return(__wrap_OS_DupKeyEntry, key);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_function_call(__wrap_key_unlock);


    expect_function_call(__wrap_rem_inc_recv_ctrl);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "agent shutdown ");
    expect_value(__wrap_validate_control_msg, msg_length, 15);
    will_return(__wrap_validate_control_msg, 1);

    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    /* __wrap_agent_meta_from_agent_info */
    expect_string(__wrap_agent_meta_from_agent_info, id_str, "009");
    expect_any(__wrap_agent_meta_from_agent_info, agent_name);
    expect_any(__wrap_agent_meta_from_agent_info, ai);
    will_return(__wrap_agent_meta_from_agent_info, mocked_meta_ptr);

    /* __wrap_agent_meta_upsert_locked */
    expect_string(__wrap_agent_meta_upsert_locked, agent_id_str, "009");
    expect_value(__wrap_agent_meta_upsert_locked, fresh, mocked_meta_ptr);
    will_return(__wrap_agent_meta_upsert_locked, 0);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    // Expect the control message to be added to the queue
    w_ctrl_msg_data_t * node = indexed_queue_pop(control_msg_queue);
    assert_non_null(node);
    assert_string_equal(node->message, "agent shutdown ");
    assert_int_equal('\0', node->message[strlen("agent shutdown ")]);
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
    batch_queue_free(events_queue);
    agent_meta_clear(mocked_meta_ptr);
    agent_meta_free(mocked_meta_ptr);
}

void test_HandleSecureMessage_shutdown_message_embedded_null(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-agent shutdown ";
    message_t message = {.buffer = buffer, .size = 18, .sock = 1, .counter = 10};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    /* Decrypted payload holding trailing bytes after its string terminator */
    char decrypted[64] = "#!-agent shutdown ";
    memset(decrypted + 19, 'A', 32);
    const size_t decrypted_length = 51;
    const size_t body_length = decrypted_length - 3;
    const size_t body_strlen = strlen("agent shutdown ");

    agent_meta_t *mocked_meta_ptr = NULL;
    os_calloc(1, sizeof(*mocked_meta_ptr), mocked_meta_ptr);
    mocked_meta_ptr->agent_id = 1;
    mocked_meta_ptr->agent_name = strdup("test-agent");
    mocked_meta_ptr->agent_version = strdup("5.0.0");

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    // OS_DupKeyEntry
    expect_value(__wrap_OS_DupKeyEntry, key, key);
    will_return(__wrap_OS_DupKeyEntry, key);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_function_call(__wrap_key_unlock);

    expect_function_call(__wrap_rem_inc_recv_ctrl);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "agent shutdown ");
    expect_value(__wrap_validate_control_msg, msg_length, body_length);
    will_return(__wrap_validate_control_msg, 1);

    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    /* __wrap_agent_meta_from_agent_info */
    expect_string(__wrap_agent_meta_from_agent_info, id_str, "009");
    expect_any(__wrap_agent_meta_from_agent_info, agent_name);
    expect_any(__wrap_agent_meta_from_agent_info, ai);
    will_return(__wrap_agent_meta_from_agent_info, mocked_meta_ptr);

    /* __wrap_agent_meta_upsert_locked */
    expect_string(__wrap_agent_meta_upsert_locked, agent_id_str, "009");
    expect_value(__wrap_agent_meta_upsert_locked, fresh, mocked_meta_ptr);
    will_return(__wrap_agent_meta_upsert_locked, 0);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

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
    batch_queue_free(events_queue);
    agent_meta_clear(mocked_meta_ptr);
    agent_meta_free(mocked_meta_ptr);
}

void test_HandleSecureMessage_HC_req_message(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-req payload";
    message_t message = {.buffer = buffer, .size = 14, .sock = 1, .counter = 11};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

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

    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_function_call(__wrap_rem_inc_recv_ctrl);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "req payload");
    expect_value(__wrap_validate_control_msg, msg_length, 11);
    will_return(__wrap_validate_control_msg, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Control message processed directly, not queued.");


    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    // Expect the control message to be added to the queue
    assert_true(indexed_queue_empty(control_msg_queue));

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}


void test_HandleSecureMessage_invalid_HC_req_message(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-req witouthCounter";
    message_t message = {.buffer = buffer, .size = 21, .sock = 1, .counter = 11};

    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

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

    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_function_call(__wrap_rem_inc_recv_ctrl);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "req witouthCounter");
    expect_value(__wrap_validate_control_msg, msg_length, 18);
    will_return(__wrap_validate_control_msg, -1);

    expect_string(__wrap__mwarn, formatted_msg, "Error validating control message from agent ID '009'.");


    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    // Expect the control message to be added to the queue
    assert_true(indexed_queue_empty(control_msg_queue));

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}


void test_HandleSecureMessage_NewMessage_NoShutdownMessage(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-agent startup ";
    message_t message = {.buffer = buffer, .size = 17, .sock = 1, .counter = 11};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    agent_meta_t *mocked_meta_ptr = NULL;
    os_calloc(1, sizeof(*mocked_meta_ptr), mocked_meta_ptr);
    mocked_meta_ptr->agent_id = 1;
    mocked_meta_ptr->agent_name = strdup("test-agent");
    mocked_meta_ptr->agent_version = strdup("5.0.0");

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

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

    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);


    expect_function_call(__wrap_rem_inc_recv_ctrl);

    // Should be added to the queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "agent startup ");
    expect_value(__wrap_validate_control_msg, msg_length, 14);
    will_return(__wrap_validate_control_msg, 1);

    /* __wrap_agent_meta_from_agent_info */
    expect_string(__wrap_agent_meta_from_agent_info, id_str, "009");
    expect_any(__wrap_agent_meta_from_agent_info, agent_name);
    expect_any(__wrap_agent_meta_from_agent_info, ai);
    will_return(__wrap_agent_meta_from_agent_info, mocked_meta_ptr);

    /* __wrap_agent_meta_upsert_locked */
    expect_string(__wrap_agent_meta_upsert_locked, agent_id_str, "009");
    expect_value(__wrap_agent_meta_upsert_locked, fresh, mocked_meta_ptr);
    will_return(__wrap_agent_meta_upsert_locked, 0);

    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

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
    batch_queue_free(events_queue);
    agent_meta_clear(mocked_meta_ptr);
    agent_meta_free(mocked_meta_ptr);
}

void test_HandleSecureMessage_OldMessage_NoShutdownMessage(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-agent startup ";
    message_t message = {.buffer = buffer, .size = 17, .sock = 1, .counter = 5};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    // Read once to bind the session and once to let the frame through: neither happens
    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);
    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, 10);

    expect_function_call(__wrap_key_unlock);
    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_invalid_message(void** state)
{
    rem_reject_log_reset(); // a quiet log: the rejection is the first of its kind

    char buffer[OS_MAXSTR + 1] = "!1234!";
    message_t message = {.buffer = buffer, .size = 6, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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

    expect_string(__wrap__mwarn, formatted_msg, "Received message is empty from '127.0.0.1'");

    expect_function_call(__wrap_key_unlock);

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_different_sock(void** state)
{
    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 200;         // not idle, no overtake
    key->conflict_ts = 100;  // conflict older than the window -> warn

    keys.keyentries[0] = key;

    global_counter = 0;
    current_ts = 200;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 0);

    // ReadSecMSG: the frame authenticates, so the conflict is real
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001' (source IP: 127.0.0.1)");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

/* A frame that decrypts but is not ahead of the stored counters (a replay) never takes over the
 * agent's session, even when that session has been idle longer than the overtake window. */
void test_HandleSecureMessage_stale_frame_does_not_take_over(void** state)
{
    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 100;         // idle beyond the window: a fresh frame would take over
    key->conflict_ts = 0;

    keys.keyentries[0] = key;

    global_counter = 0;
    current_ts = 200;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 0);

    // ReadSecMSG: the frame authenticates, but its counters are not ahead of the stored ones
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_STALE);

    expect_string(__wrap__mwarn, formatted_msg,
                  "Frame for agent ID '001' from '127.0.0.1' is not newer than the last one accepted from that agent: "
                  "it cannot take over the agent's current connection.");

    expect_function_call(__wrap_key_unlock);

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket: only the replaying connection is closed
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    // The session is untouched: same socket, same last-received time, no conflict recorded
    assert_int_equal(key->sock, 4);
    assert_int_equal(key->rcvd, 100);
    assert_int_equal(key->conflict_ts, 0);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_different_sock_2(void** state)
{
    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 200;         // not idle, no overtake
    key->conflict_ts = 100;  // conflict older than the window -> warn

    keys.keyentries[0] = key;

    global_counter = 0;
    current_ts = 200;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedDynamicID
    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 0);

    // ReadSecMSG: the frame authenticates, so the conflict is real
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001' (source IP: 127.0.0.1)");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_conflict_first_seen(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    logr.connection_overtake_time = 60;
    current_ts = 100;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 100;        // not idle, no overtake
    key->conflict_ts = 0;   // first conflict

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

    // ReadSecMSG: the frame authenticates, so the conflict is real
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mdebug2, formatted_msg, "Agent ID '001' reconnected from '127.0.0.1' before its previous session was closed.");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    assert_int_equal(key->conflict_ts, 100); // conflict recorded

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_conflict_persists(void** state)
{
    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    logr.connection_overtake_time = 60;
    current_ts = 200;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 200;         // not idle, no overtake
    key->conflict_ts = 100;  // conflict older than the window -> warn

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

    // ReadSecMSG: the frame authenticates, so the conflict is real
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001' (source IP: 127.0.0.1)");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

/* One authenticated duplicate-session frame, with the throttled key-in-use line expected at the given level. */
static void expect_authenticated_conflict(message_t *message, bool warning)
{
    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 0);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    if (warning) {
        expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001' (source IP: 127.0.0.1)");
    } else {
        expect_string(__wrap__mdebug1, formatted_msg, "Agent key already in use: agent ID '001' (source IP: 127.0.0.1)");
    }

    expect_function_call(__wrap_key_lock_read);

    expect_value(__wrap_OS_DeleteSocket, sock, message->sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_nb_close_socket, sock, message->sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);
}

/* Two hosts sharing one key keep producing the conflict at their send rate: the WARNING is throttled
 * like the other rejections, the repeat inside the window goes to debug level. */
void test_HandleSecureMessage_conflict_warning_is_throttled(void** state)
{
    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    logr.connection_overtake_time = 60;
    current_ts = 200;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 200;         // not idle, no overtake
    key->conflict_ts = 100;  // conflict older than the window -> warn

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_authenticated_conflict(&message, true);
    HandleSecureMessage(&message, control_msg_queue, events_queue);

    strcpy(buffer, "!12!AAA");
    expect_authenticated_conflict(&message, false);
    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

/* A frame ahead of the counters, on a connection other than the agent's, takes the session over and the
 * old connection is closed. */
static void fresh_frame_takes_over(time_t last_received, bool session_stale, const char * takeover_log)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    key->rcvd = last_received;
    key->session_stale = session_stale;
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

    expect_string(__wrap__mdebug2, formatted_msg, takeover_log);

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    // An event frame binds the connection too: the session is the agent's from its first frame
    expect_value(__wrap_OS_AddSocket, keys, &keys);
    expect_value(__wrap_OS_AddSocket, i, 1);
    expect_value(__wrap_OS_AddSocket, sock, message.sock);
    will_return(__wrap_OS_AddSocket, OS_ADDSOCKET_KEY_ADDED);
    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);

    expect_function_call(__wrap_key_lock_read);

    // The connection taken over is shut down only while the keystore still binds it to the agent
    expect_value(__wrap_OS_DeleteSocketOwnedBy, sock, 4);
    expect_string(__wrap_OS_DeleteSocketOwnedBy, id, key->id);
    will_return(__wrap_OS_DeleteSocketOwnedBy, 0);

    expect_function_call(__wrap_key_unlock);
    expect_string(__wrap__mdebug1, formatted_msg, "Stripped 1 trailing null byte(s) from event payload of agent '001'");

    /* enqueue */
    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_any(__wrap_batch_queue_enqueue_ex, data);
    will_return(__wrap_batch_queue_enqueue_ex, -1);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 0);
    expect_function_call(__wrap_rem_inc_recv_events_failed);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    assert_false(key->session_stale);

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_close_idle_sock(void** state)
{
    fresh_frame_takes_over(0, false, "Idle socket [4] from agent ID '001' will be closed.");
}

/* A session that a stale frame opened (a replay, or an agent whose counter was reset) is taken over at
 * once, although it is not idle: it must not keep the holder of the newer counters out. */
void test_HandleSecureMessage_close_unproven_sock(void** state)
{
    fresh_frame_takes_over(61, true, "Unproven socket [4] from agent ID '001' will be closed.");
}

void test_HandleSecureMessage_close_idle_sock_2(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    // An event frame binds the connection too: the session is the agent's from its first frame
    expect_value(__wrap_OS_AddSocket, keys, &keys);
    expect_value(__wrap_OS_AddSocket, i, 1);
    expect_value(__wrap_OS_AddSocket, sock, message.sock);
    will_return(__wrap_OS_AddSocket, OS_ADDSOCKET_KEY_ADDED);
    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);
    expect_function_call(__wrap_key_lock_read);

    // The connection taken over is shut down only while the keystore still binds it to the agent
    expect_value(__wrap_OS_DeleteSocketOwnedBy, sock, 4);
    expect_string(__wrap_OS_DeleteSocketOwnedBy, id, key->id);
    will_return(__wrap_OS_DeleteSocketOwnedBy, 0);

    expect_function_call(__wrap_key_unlock);

    /* enqueue */
    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_any(__wrap_batch_queue_enqueue_ex, data);
    will_return(__wrap_batch_queue_enqueue_ex, -1);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 0);
    expect_function_call(__wrap_rem_inc_recv_events_failed);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_close_idle_sock_disabled(void** state)
{
    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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

    // ReadSecMSG: the frame authenticates, so the conflict is real
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001' (source IP: 127.0.0.1)");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_close_idle_sock_disabled_2(void** state)
{
    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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

    // ReadSecMSG: the frame authenticates, so the conflict is real
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Agent key already in use: agent ID '001' (source IP: 127.0.0.1)");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

/* An empty frame never authenticates: the agent's quiet session must survive it untouched. */
void test_HandleSecureMessage_idle_sock_kept_on_empty_frame(void** state)
{
    rem_reject_log_reset(); // a quiet log: the rejection is the first of its kind

    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 0, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    key->rcvd = 0;          // idle past the overtake window
    key->conflict_ts = 7;
    key->ip->ip = "127.0.0.1";

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_string(__wrap__mwarn, formatted_msg, "Received message is empty from '127.0.0.1'");

    expect_function_call(__wrap_key_unlock);

    // Only the new socket is closed
    expect_function_call(__wrap_key_lock_read);

    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    assert_int_equal(key->sock, 4);
    assert_int_equal(key->rcvd, 0);
    assert_int_equal(key->conflict_ts, 7);

    os_free(key->id);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

/* A frame that claims a quiet agent's ID but does not decrypt proves nothing about its sender: it is
 * rejected like any bad frame, and the agent's session (socket, rcvd, conflict_ts) is left as it was. */
void test_HandleSecureMessage_idle_sock_kept_on_decrypt_fail(void** state)
{
    rem_reject_log_reset(); // a quiet log: the rejection is the first of its kind

    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    key->rcvd = 0;          // idle past the overtake window
    key->conflict_ts = 7;
    key->ip->ip = "127.0.0.1";

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 1);

    // ReadSecMSG: the frame does not decrypt
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_ENCKEY);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Decrypt the message fail from '127.0.0.1', socket 1");

    // Only the new socket is closed
    expect_function_call(__wrap_key_lock_read);

    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    assert_int_equal(key->sock, 4);
    assert_int_equal(key->rcvd, 0);
    assert_int_equal(key->conflict_ts, 7);

    os_free(key->id);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

/* A frame that does not decrypt while the agent's session is active is no evidence of a shared key:
 * no "Agent key already in use" warning, no conflict recorded, and the active session stays. */
static void run_active_sock_decrypt_fail_test(time_t conflict_ts)
{
    rem_reject_log_reset(); // a quiet log: the rejection is the first of its kind

    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    logr.connection_overtake_time = 60;
    current_ts = 200;

    keyentry** keyentries;
    os_calloc(1, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = 4;
    key->keyid = 1;
    key->rcvd = 200;                // not idle
    key->conflict_ts = conflict_ts;
    key->ip->ip = "127.0.0.1";

    keys.keyentries[0] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedDynamicID, id, "12");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, 0);

    // ReadSecMSG: the frame does not decrypt
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, "AAA");
    expect_value(__wrap_ReadSecMSG, id, 0);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, 3);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_ENCKEY);

    expect_function_call(__wrap_key_unlock);

    // The only warning is the throttled pre-authentication rejection
    expect_string(__wrap__mwarn, formatted_msg, "Decrypt the message fail from '127.0.0.1', socket 1");

    expect_function_call(__wrap_key_lock_read);

    expect_value(__wrap_OS_DeleteSocket, sock, message.sock);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_nb_close_socket, sock, message.sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [1]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    assert_int_equal(key->sock, 4);
    assert_int_equal(key->rcvd, 200);
    assert_int_equal(key->conflict_ts, conflict_ts);

    os_free(key->id);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

// A conflict already older than the window: an authenticated frame would warn, this one must not.
void test_HandleSecureMessage_active_sock_decrypt_fail_no_key_in_use_warning(void** state)
{
    run_active_sock_decrypt_fail_test(100);
}

// No conflict yet: an unauthenticated frame must not open one.
void test_HandleSecureMessage_active_sock_decrypt_fail_records_no_conflict(void** state)
{
    run_active_sock_decrypt_fail_test(0);
}

/* UDP has no connection to close, but a frame that does not decrypt is still a pre-authentication
 * rejection: the same throttled line, naming the source address and never the claimed agent. */
void test_HandleSecureMessage_udp_decrypt_fail(void** state)
{
    rem_reject_log_reset(); // a quiet log: the rejection is the first of its kind

    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = USING_UDP_NO_CLIENT_SOCKET};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = -1;
    key->keyid = 1;
    key->rcvd = 0;
    key->ip->ip = "127.0.0.1";

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    // ReadSecMSG
    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_string(__wrap_ReadSecMSG, buffer, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, message.size);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_ENCKEY);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn, formatted_msg, "Decrypt the message fail from '127.0.0.1'");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_close_idle_sock_control_msg_succes(void** state)
{
    char buffer[OS_MAXSTR + 1] = "#!-12!";
    message_t message = {.buffer = buffer, .size = 6, .sock = 1, .counter = 11};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    agent_meta_t *mocked_meta_ptr = NULL;
    os_calloc(1, sizeof(*mocked_meta_ptr), mocked_meta_ptr);
    mocked_meta_ptr->agent_id = 1;
    mocked_meta_ptr->agent_name = strdup("test-agent");
    mocked_meta_ptr->agent_version = strdup("5.0.0");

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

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

    expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");

    expect_function_call(__wrap_key_unlock);

    // Close idle socket
    expect_function_call(__wrap_key_lock_read);

    // The connection taken over is shut down only while the keystore still binds it to the agent
    expect_value(__wrap_OS_DeleteSocketOwnedBy, sock, 4);
    expect_string(__wrap_OS_DeleteSocketOwnedBy, id, key->id);
    will_return(__wrap_OS_DeleteSocketOwnedBy, 0);

    expect_function_call(__wrap_key_unlock);


    expect_function_call(__wrap_rem_inc_recv_ctrl);

    // Should be added to the control message queue
    expect_value(__wrap_validate_control_msg, key, key);
    expect_string(__wrap_validate_control_msg, r_msg, "12!");
    expect_value(__wrap_validate_control_msg, msg_length, 3);
    will_return(__wrap_validate_control_msg, 1);

    /* __wrap_agent_meta_from_agent_info */
    expect_string(__wrap_agent_meta_from_agent_info, id_str, "001");
    expect_any(__wrap_agent_meta_from_agent_info, agent_name);
    expect_any(__wrap_agent_meta_from_agent_info, ai);
    will_return(__wrap_agent_meta_from_agent_info, mocked_meta_ptr);

    /* __wrap_agent_meta_upsert_locked */
    expect_string(__wrap_agent_meta_upsert_locked, agent_id_str, "001");
    expect_value(__wrap_agent_meta_upsert_locked, fresh, mocked_meta_ptr);
    will_return(__wrap_agent_meta_upsert_locked, 0);

    // OS_FreeKey
    expect_value(__wrap_OS_FreeKey, key, key);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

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
    batch_queue_free(events_queue);
    agent_meta_clear(mocked_meta_ptr);
    agent_meta_free(mocked_meta_ptr);
}

/* An event frame on a connection the agent is not bound to yet: bound when the frame belongs to the
 * live connection (its counter is past the fence the last close left on the descriptor), not otherwise. */
static void run_event_frame_binding_test(size_t counter, size_t fence, bool binds)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1, .counter = counter};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

    current_ts = 61;

    logr.connection_overtake_time = 60;

    keyentry** keyentries;
    os_calloc(2, sizeof(keyentry*), keyentries);
    keys.keyentries = keyentries;

    keyentry* key = NULL;
    os_calloc(1, sizeof(keyentry), key);

    os_calloc(1, sizeof(os_ip), key->ip);

    key->id = strdup("001");
    key->sock = -1;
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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_value(__wrap_rem_getCounter, fd, 1);
    will_return(__wrap_rem_getCounter, fence);

    if (binds) {
        expect_value(__wrap_OS_AddSocket, keys, &keys);
        expect_value(__wrap_OS_AddSocket, i, 1);
        expect_value(__wrap_OS_AddSocket, sock, message.sock);
        will_return(__wrap_OS_AddSocket, OS_ADDSOCKET_KEY_ADDED);
        expect_string(__wrap__mdebug2, formatted_msg, "TCP socket 1 added to keystore.");
    }

    expect_function_call(__wrap_key_unlock);
    expect_string(__wrap__mdebug1, formatted_msg, "Stripped 1 trailing null byte(s) from event payload of agent '001'");

    /* enqueue */
    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_any(__wrap_batch_queue_enqueue_ex, data);
    will_return(__wrap_batch_queue_enqueue_ex, -1);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 0);
    expect_function_call(__wrap_rem_inc_recv_events_failed);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    assert_int_equal(key->sock, binds ? 1 : -1);

    if (binds) {
        assert_int_equal(key->net_protocol, REMOTED_NET_PROTOCOL_TCP);
    }

    os_free(key->id);
    os_free(key->ip);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_event_frame_binds_the_session(void** state)
{
    run_event_frame_binding_test(11, 10, true);
}

void test_HandleSecureMessage_event_frame_of_a_closed_connection_binds_nothing(void** state)
{
    // Queued by the connection that had this descriptor number before the last close
    run_event_frame_binding_test(10, 10, false);
}

void test_close_agent_sock_leaves_a_socket_that_changed_hands(void** state)
{
    expect_function_call(__wrap_key_lock_read);
    expect_value(__wrap_OS_DeleteSocketOwnedBy, sock, 4);
    expect_string(__wrap_OS_DeleteSocketOwnedBy, id, "001");
    will_return(__wrap_OS_DeleteSocketOwnedBy, -1);
    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mdebug2,
                  formatted_msg,
                  "TCP peer [4] is no longer the connection of agent ID '001'. Leaving it.");

    close_agent_sock("001", 4);
}

void test_handle_incoming_data_from_tcp_socket_already_closed(void** state)
{
    int sock_client = 7;

    // The event was fetched before the connection was closed: nothing is read and nothing is closed
    expect_value(__wrap_nb_recv, sock, sock_client);
    will_return(__wrap_nb_recv, -3);

    expect_string(__wrap__mdebug2,
                  formatted_msg,
                  "TCP peer [7] was closed before its pending event was handled.");

    handle_incoming_data_from_tcp_socket(sock_client);
}

void test_HandleSecureMessage_close_same_sock(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);
    expect_string(__wrap__mdebug1, formatted_msg, "Stripped 1 trailing null byte(s) from event payload of agent '001'");

    /* enqueue */
    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_any(__wrap_batch_queue_enqueue_ex, data);
    will_return(__wrap_batch_queue_enqueue_ex, -1);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 0);
    expect_function_call(__wrap_rem_inc_recv_events_failed);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_close_same_sock_2(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12!AAA";
    message_t message = {.buffer = buffer, .size = 7, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    will_return(__wrap_ReadSecMSG, 4);
    will_return(__wrap_ReadSecMSG, "AAA");
    will_return(__wrap_ReadSecMSG, KS_VALID);
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);
    expect_string(__wrap__mdebug1, formatted_msg, "Stripped 1 trailing null byte(s) from event payload of agent '001'");

    /* enqueue */
    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_any(__wrap_batch_queue_enqueue_ex, data);
    will_return(__wrap_batch_queue_enqueue_ex, -1);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 0);
    expect_function_call(__wrap_rem_inc_recv_events_failed);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->ip);
    os_free(key->name);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

/* legacy_task_process_upgrade_ack() (legacy_task_delivery.c) owns parsing the ack and replying
 * with clear_upgrade_result; discard_legacy_agent_message() only needs to call it and then still let
 * the message fall through to the normal event path. Mocked here so this file only asserts that
 * call happens (with the right agent id and the ack body, header stripped) -- not the reply's
 * wire mechanics, which belong to test_legacy_task_delivery.c. */
bool __wrap_legacy_task_process_upgrade_ack(const char *agent_id, const char *ack_json) {
    check_expected(agent_id);
    check_expected(ack_json);
    return mock_type(bool);
}

/* The agent's upgrade ack must now fall through to the normal event path (like any other
 * agent message) instead of being discarded. Covers all three known ack shapes -- the interception
 * in discard_legacy_agent_message() is header-prefix-only, so all three must behave identically. */
/* When batch_queue_enqueue_ex is mocked as successful the production code
 * relinquishes ownership of the evt_item; capture it here so the test can
 * dispose it after HandleSecureMessage returns. */
static evt_item_t *g_captured_evt_item;

static int check_evt_item_matches_ack(const LargestIntegralType value,
                                      const LargestIntegralType check_value_data) {
    evt_item_t *e = (evt_item_t *)(uintptr_t)value;
    const char *expected = (const char *)(uintptr_t)check_value_data;
    assert_non_null(e);
    assert_non_null(e->raw);
    assert_int_equal(e->len, strlen(expected));
    assert_memory_equal(e->raw, expected, e->len);
    g_captured_evt_item = e;
    return 1;
}

static void run_upgrade_ack_forwarded_test(const char *ack_json, int enqueue_rc) {
    char buffer[OS_MAXSTR + 1];
    snprintf(buffer, sizeof(buffer), "u:upgrade_module:%s", ack_json);
    message_t message = {.buffer = buffer, .size = strlen(buffer), .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    key->name = strdup("test_agent");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedIP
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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap_legacy_task_process_upgrade_ack, agent_id, "001");
    expect_string(__wrap_legacy_task_process_upgrade_ack, ack_json, ack_json);
    will_return(__wrap_legacy_task_process_upgrade_ack, true);

    expect_function_call(__wrap_rem_inc_recv_upgrade_ack);

    expect_string(__wrap__mdebug2, formatted_msg,
                  "Upgrade acknowledgment from agent '001' routed to the normal event path");

    // discard_legacy_agent_message() returns false for this header -> falls through to the
    // ordinary batch_queue_enqueue_ex path, with the exact raw message unmodified.
    g_captured_evt_item = NULL;
    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_check(__wrap_batch_queue_enqueue_ex, data, check_evt_item_matches_ack,
                 (LargestIntegralType)(uintptr_t)buffer);
    will_return(__wrap_batch_queue_enqueue_ex, enqueue_rc);
    if (enqueue_rc < 0) {
        expect_value(__wrap_time, time, NULL);
        will_return(__wrap_time, 0);
        expect_function_call(__wrap_rem_inc_recv_events_failed);
    } else {
        expect_function_call(__wrap_rem_inc_recv_events);
    }

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    /* The mocked queue did not actually take ownership; release the item. */
    if (enqueue_rc >= 0 && g_captured_evt_item) {
        dispose_evt_item(g_captured_evt_item);
        g_captured_evt_item = NULL;
    }

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_upgrade_ack_success_forwarded(void** state)
{
    (void) state;
    run_upgrade_ack_forwarded_test(
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":0,"
        "\"message\":\"Upgrade was successful\",\"status\":\"Done\"}}", -1);
}

void test_HandleSecureMessage_upgrade_ack_missing_dependency_forwarded(void** state)
{
    (void) state;
    run_upgrade_ack_forwarded_test(
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":1,"
        "\"message\":\"Upgrade failed due missing dependency\",\"status\":\"Failed\"}}", -1);
}

void test_HandleSecureMessage_upgrade_ack_failed_forwarded(void** state)
{
    (void) state;
    run_upgrade_ack_forwarded_test(
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":2,"
        "\"message\":\"Upgrade failed\",\"status\":\"Failed\"}}", -1);
}

/* The ack is counted twice on purpose: once as an upgrade ack, and once as an event, because after
 * being processed it travels the ordinary event path. This is the enqueue-succeeds side of it. */
void test_HandleSecureMessage_upgrade_ack_enqueued_counted_as_event(void** state)
{
    (void) state;
    run_upgrade_ack_forwarded_test(
        "{\"command\":\"upgrade_update_status\",\"parameters\":{\"error\":0,"
        "\"message\":\"Upgrade was successful\",\"status\":\"Done\"}}", 0);
}

/* Companion test: discard_legacy_agent_message() itself must return false for this header (callers
 * key behavior off the return value), not just "the message happens to end up enqueued". */
void test_discard_legacy_agent_message_upgrade_ack_returns_false(void** state)
{
    (void) state;
    char msg[] = "u:upgrade_module:{\"command\":\"upgrade_update_status\",\"parameters\":"
                 "{\"error\":0,\"message\":\"Upgrade was successful\",\"status\":\"Done\"}}";

    expect_string(__wrap_legacy_task_process_upgrade_ack, agent_id, "001");
    expect_string(__wrap_legacy_task_process_upgrade_ack, ack_json,
                  "{\"command\":\"upgrade_update_status\",\"parameters\":"
                  "{\"error\":0,\"message\":\"Upgrade was successful\",\"status\":\"Done\"}}");
    will_return(__wrap_legacy_task_process_upgrade_ack, true);

    expect_function_call(__wrap_rem_inc_recv_upgrade_ack);

    expect_string(__wrap__mdebug2, formatted_msg,
                  "Upgrade acknowledgment from agent '001' routed to the normal event path");

    assert_false(discard_legacy_agent_message(msg, "001"));
}

/* A message carrying the ack header but not a well-formed upgrade_update_status must not be
 * counted. No expectation is set on the counter wrapper, so cmocka fails if it fires. */
void test_discard_legacy_agent_message_upgrade_ack_malformed_not_counted(void** state)
{
    (void) state;
    char msg[] = "u:upgrade_module:{\"command\":\"not_an_upgrade_ack\"}";

    expect_string(__wrap_legacy_task_process_upgrade_ack, agent_id, "001");
    expect_string(__wrap_legacy_task_process_upgrade_ack, ack_json, "{\"command\":\"not_an_upgrade_ack\"}");
    will_return(__wrap_legacy_task_process_upgrade_ack, false);

    expect_string(__wrap__mdebug2, formatted_msg,
                  "Upgrade acknowledgment from agent '001' routed to the normal event path");

    assert_false(discard_legacy_agent_message(msg, "001"));
}

void test_HandleSecureMessage_event_enqueue_failed(void** state)
{
    char buffer[OS_MAXSTR + 1] = "12!";
    message_t message = {.buffer = buffer, .size = 4, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mdebug1, formatted_msg, "Stripped 1 trailing null byte(s) from event payload of agent '001'");

    /* enqueue failure path: the event is disposed and the failure metric bumped */
    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_any(__wrap_batch_queue_enqueue_ex, data);
    will_return(__wrap_batch_queue_enqueue_ex, -1);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 0);
    expect_function_call(__wrap_rem_inc_recv_events_failed);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_discard_dbsync_message(void** state)
{
    char buffer[OS_MAXSTR + 1] = "5:dbsync_data_from_4x_agent";
    message_t message = {.buffer = buffer, .size = strlen(buffer), .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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
    key->name = strdup("test_agent");

    keys.keyentries[1] = key;

    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = inet_addr("127.0.0.1");
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);

    // OS_IsAllowedIP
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
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);

    // Expect debug message about discarding DBSYNC message
    expect_string(__wrap__mdebug2, formatted_msg, "Discarding DBSYNC message from 4.x agent '001' (not supported in 5.0)");

    // Message should be discarded

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

static int check_evt_item_sentinel(const LargestIntegralType value,
                                   const LargestIntegralType check_value_data) {
    (void)check_value_data;
    evt_item_t *e = (evt_item_t *)(uintptr_t)value;
    assert_non_null(e);
    assert_non_null(e->raw);
    assert_int_equal('\0', e->raw[e->len]);
    return 1;
}

static int check_evt_item_capture(const LargestIntegralType value,
                                  const LargestIntegralType check_value_data) {
    (void)check_value_data;
    g_captured_evt_item = (evt_item_t *)(uintptr_t)value;
    assert_non_null(g_captured_evt_item);
    assert_non_null(g_captured_evt_item->raw);
    return 1;
}

void test_HandleSecureMessage_event_without_trailing_null(void** state)
{
    const char *payload = "Apr 23 12:34:56 host dpkg[1]: status installed foo:amd64 1.0.0";
    size_t payload_len = strlen(payload);

    char buffer[OS_MAXSTR + 1];
    memset(buffer, 0xAA, sizeof(buffer));
    memcpy(buffer, payload, payload_len);

    message_t message = {.buffer = buffer, .size = payload_len, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_any(__wrap_ReadSecMSG, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, payload_len);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_check(__wrap_batch_queue_enqueue_ex, data, check_evt_item_sentinel, NULL);
    will_return(__wrap_batch_queue_enqueue_ex, -1);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 0);
    expect_function_call(__wrap_rem_inc_recv_events_failed);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_HandleSecureMessage_event_enqueue_success(void** state)
{
    const char *payload = "Apr 23 12:34:56 host dpkg[1]: status installed foo:amd64 1.0.0";
    size_t payload_len = strlen(payload);

    char buffer[OS_MAXSTR + 1];
    memset(buffer, 0xAA, sizeof(buffer));
    memcpy(buffer, payload, payload_len);

    message_t message = {.buffer = buffer, .size = payload_len, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_any(__wrap_ReadSecMSG, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, payload_len);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);

    g_captured_evt_item = NULL;
    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_check(__wrap_batch_queue_enqueue_ex, data, check_evt_item_capture, NULL);
    will_return(__wrap_batch_queue_enqueue_ex, 0);
    expect_function_call(__wrap_rem_inc_recv_events);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    /* The mocked queue did not actually take ownership; release the item. */
    if (g_captured_evt_item) {
        dispose_evt_item(g_captured_evt_item);
        g_captured_evt_item = NULL;
    }

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

static int check_evt_item_trimmed(const LargestIntegralType value,
                                  const LargestIntegralType check_value_data) {
    (void)check_value_data;
    evt_item_t *e = (evt_item_t *)(uintptr_t)value;
    assert_non_null(e);
    assert_non_null(e->raw);
    assert_int_equal(62, e->len);
    assert_int_not_equal('\0', e->raw[e->len - 1]);
    assert_int_equal('\0', e->raw[e->len]);
    return 1;
}

void test_HandleSecureMessage_event_with_trailing_null(void** state)
{
    const char *payload = "Apr 23 12:34:56 host dpkg[1]: status installed foo:amd64 1.0.0";
    size_t payload_len = strlen(payload);
    assert_int_equal(62, payload_len);

    char buffer[OS_MAXSTR + 1];
    memset(buffer, 0xAA, sizeof(buffer));
    memcpy(buffer, payload, payload_len);
    buffer[payload_len] = '\0';

    message_t message = {.buffer = buffer, .size = payload_len + 1, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_any(__wrap_ReadSecMSG, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, payload_len + 1);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mdebug1, formatted_msg,
                  "Stripped 1 trailing null byte(s) from event payload of agent '001'");

    expect_value(__wrap_batch_queue_enqueue_ex, sched, events_queue);
    expect_string(__wrap_batch_queue_enqueue_ex, agent_key, "001");
    expect_check(__wrap_batch_queue_enqueue_ex, data, check_evt_item_trimmed, NULL);
    will_return(__wrap_batch_queue_enqueue_ex, -1);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 0);
    expect_function_call(__wrap_rem_inc_recv_events_failed);

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

// The legacy inventory_sync module retired, `s:`-headed stateful-sync messages are
// DISCARDED (the only stateful ingress is the module's POST /stateful)
void test_HandleSecureMessage_discard_legacy_stateful_sync(void** state)
{
    const char prefix[] = "s:fim:";
    const size_t prefix_len = sizeof(prefix) - 1; /* exclude the C-string NUL */
    const unsigned char legacy_flatbuf[] = {0xAB, 0xCD, 0x12, 0x34, 0x56, 0x78, 0x00, 0x00, 0x00};

    char buffer[OS_MAXSTR + 1];
    memset(buffer, 0xAA, sizeof(buffer));
    memcpy(buffer, prefix, prefix_len);
    memcpy(buffer + prefix_len, legacy_flatbuf, sizeof(legacy_flatbuf));
    size_t total_len = prefix_len + sizeof(legacy_flatbuf);

    message_t message = {.buffer = buffer, .size = total_len, .sock = 1};
    struct sockaddr_in peer_info;
    w_indexed_queue_t * control_msg_queue = indexed_queue_init(10);
    w_rr_queue_t * events_queue = batch_queue_init(10);
    batch_queue_set_dispose(events_queue, (void (*)(void *))dispose_evt_item);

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

    expect_string(__wrap_OS_IsAllowedIP, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedIP, 1);

    expect_value(__wrap_ReadSecMSG, keys, &keys);
    expect_any(__wrap_ReadSecMSG, buffer);
    expect_value(__wrap_ReadSecMSG, id, 1);
    expect_string(__wrap_ReadSecMSG, srcip, "127.0.0.1");
    will_return(__wrap_ReadSecMSG, total_len);
    will_return(__wrap_ReadSecMSG, buffer);
    will_return(__wrap_ReadSecMSG, KS_VALID);
    expect_value(__wrap_nb_set_authenticated, sock, 1);

    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mdebug2,
                  formatted_msg,
                  "Discarding legacy stateful-sync message from agent '001' (since 5.x the manager only accepts "
                  "whole sessions over POST /stateful)");

    HandleSecureMessage(&message, control_msg_queue, events_queue);

    os_free(key->id);
    os_free(key->name);
    os_free(key->ip);
    os_free(key);
    os_free(keyentries);
    indexed_queue_free(control_msg_queue);
    batch_queue_free(events_queue);
}

void test_handle_new_tcp_connection_success(void** state)
{
    struct sockaddr_in peer_info;
    int sock_client = 12;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, sock_client);

    will_return(__wrap_nb_unauthenticated_count, 0);

    // nb_open
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)&peer_info);
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)&peer_info);

    expect_function_call(__wrap_rem_inc_tcp);

    expect_string(__wrap__mdebug1, formatted_msg, "New TCP connection [12]");

    // wnotify_add
    expect_value(__wrap_wnotify_add, notify, notify);
    expect_value(__wrap_wnotify_add, fd, sock_client);
    expect_value(__wrap_wnotify_add, op, WO_READ);
    will_return(__wrap_wnotify_add, 0);

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);
}

void test_handle_new_tcp_connection_wnotify_fail(void** state)
{
    struct sockaddr_in peer_info;
    int sock_client = 12;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, sock_client);

    will_return(__wrap_nb_unauthenticated_count, 0);

    // nb_open
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)&peer_info);
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)&peer_info);

    expect_function_call(__wrap_rem_inc_tcp);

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

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, sock_client);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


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

void test_handle_new_tcp_connection_refused_at_unauthenticated_cap(void** state)
{
    struct sockaddr_in peer_info;
    int sock_client = 12;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, sock_client);

    will_return(__wrap_nb_unauthenticated_count, 16384);

    unauthenticated_refused = 0;
    unauthenticated_refused_warned = 0;

    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, 1000);

    // Closed before nb_open(): no buffers, no TCP counter to undo
    will_return(__wrap_close, 0);

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Refused 1 legacy TCP connection(s): 16384 connections are already waiting to authenticate "
                  "(remoted.unauthenticated_max).");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);
}

/* _close_sock() over a socket, as the reaper and the ping path drive it. cmocka keeps the pointer
 * expect_string() is given, so the disconnect message must outlive this frame: callers pass a literal. */
static void expect_close_sock(int sock, const char* disconnected_msg)
{

    expect_function_call(__wrap_key_lock_read);
    expect_value(__wrap_OS_DeleteSocket, sock, sock);
    will_return(__wrap_OS_DeleteSocket, 0);
    expect_function_call(__wrap_key_unlock);

    expect_value(__wrap_nb_close_socket, sock, sock);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);

    expect_string(__wrap__mdebug1, formatted_msg, disconnected_msg);
}

void test_reap_unauthenticated_connections_closes_expired(void** state)
{
    int socks[] = {7, 9};

    global_counter = 0;
    unauthenticated_timeout = 60;
    unauthenticated_refused = 0;

    expect_value(__wrap_nb_collect_unauthenticated, deadline, 1940);
    will_return(__wrap_nb_collect_unauthenticated, 2);
    will_return(__wrap_nb_collect_unauthenticated, socks);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer [7] sent no authenticated message within 60 seconds. Closing.");
    expect_close_sock(7, "TCP peer disconnected [7]");
    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer [9] sent no authenticated message within 60 seconds. Closing.");
    expect_close_sock(9, "TCP peer disconnected [9]");

    reap_unauthenticated_connections(2000);

    // A second call within the same second does not sweep again
    reap_unauthenticated_connections(2000);
}

void test_reap_unauthenticated_connections_none_expired(void** state)
{
    unauthenticated_timeout = 60;
    unauthenticated_refused = 0;

    expect_value(__wrap_nb_collect_unauthenticated, deadline, 2940);
    will_return(__wrap_nb_collect_unauthenticated, 0);
    will_return(__wrap_nb_collect_unauthenticated, NULL);

    reap_unauthenticated_connections(3000);
}

void test_handle_new_tcp_connection_refusal_within_window_not_reported(void** state)
{
    struct sockaddr_in peer_info;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0A00A8C0;

    unauthenticated_refused = 0;
    unauthenticated_refused_warned = 1000;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, 12);
    will_return(__wrap_nb_unauthenticated_count, 16384);
    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, 1010);
    will_return(__wrap_close, 0);

    // Under a minute since the last warning: counted, not logged
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(unauthenticated_refused, 1);
}

void test_reap_unauthenticated_connections_reports_pending_refusals(void** state)
{
    // Refusals that stopped after the last warning are reported by the sweep once the minute is up
    unauthenticated_refused = 3;
    unauthenticated_refused_warned = 1000;
    unauthenticated_timeout = 60;
    unauthenticated_max = 16384;

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Refused 3 legacy TCP connection(s): 16384 connections are already waiting to authenticate "
                  "(remoted.unauthenticated_max).");

    expect_value(__wrap_nb_collect_unauthenticated, deadline, 1000);
    will_return(__wrap_nb_collect_unauthenticated, 0);
    will_return(__wrap_nb_collect_unauthenticated, NULL);

    reap_unauthenticated_connections(1060);

    assert_int_equal(unauthenticated_refused, 0);
    assert_int_equal(unauthenticated_refused_warned, 1060);
}

/* Descriptor reserve and legacy TCP listener pause */

static int saved_tcp_sock;

static void reset_descriptor_state(void)
{
    tcp_descriptor_ceiling = INT_MAX;
    descriptor_limit = 0;
    descriptor_reserve = 0;
    ceiling_refused = 0;
    ceiling_refused_warned = 0;
    accept_failures = 0;
    accept_failure_errno = 0;
    accept_failures_warned = 0;
    pause_failures = 0;
    pause_started = 0;
    pause_last_failure = 0;
    recovery_warned = 0;
    tcp_listener_paused = false;
    unauthenticated_refused = 0;
    unauthenticated_refused_warned = 0;
}

static int setup_descriptor(void** state)
{
    setup_new_tcp(state);
    reset_descriptor_state();
    saved_tcp_sock = logr.tcp_sock;
    logr.tcp_sock = 5;
    return 0;
}

static int teardown_descriptor(void** state)
{
    logr.tcp_sock = saved_tcp_sock;
    reset_descriptor_state();
    teardown_new_tcp(state);
    return 0;
}

/* Ceiling 100, limit 200, reserve 100 */
static void set_ceiling_state(void)
{
    tcp_descriptor_ceiling = 100;
    descriptor_limit = 200;
    descriptor_reserve = 100;
}

static void expect_time(time_t t)
{
    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, t);
}

static void expect_accept_fail(void)
{
    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, -1);
}

static void expect_wnotify_delete(int ret)
{
    expect_value(__wrap_wnotify_delete, notify, notify);
    expect_value(__wrap_wnotify_delete, fd, logr.tcp_sock);
    expect_value(__wrap_wnotify_delete, op, WO_READ);
    will_return(__wrap_wnotify_delete, ret);
}

static void expect_wnotify_add_listener(int ret)
{
    expect_value(__wrap_wnotify_add, notify, notify);
    expect_value(__wrap_wnotify_add, fd, logr.tcp_sock);
    expect_value(__wrap_wnotify_add, op, WO_READ);
    will_return(__wrap_wnotify_add, ret);
}

/* The complete success path of test_handle_new_tcp_connection_success, for a given descriptor */
static void expect_accept_success(int sock_client, struct sockaddr_in* peer_info, const char* new_conn_msg)
{
    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, sock_client);

    will_return(__wrap_nb_unauthenticated_count, 0);

    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)peer_info);
    expect_value(__wrap_nb_open, sock, sock_client);
    expect_value(__wrap_nb_open, peer_info, (struct sockaddr_storage*)peer_info);

    expect_function_call(__wrap_rem_inc_tcp);

    expect_string(__wrap__mdebug1, formatted_msg, new_conn_msg);

    expect_value(__wrap_wnotify_add, notify, notify);
    expect_value(__wrap_wnotify_add, fd, sock_client);
    expect_value(__wrap_wnotify_add, op, WO_READ);
    will_return(__wrap_wnotify_add, 0);
}

/* A sweep that finds nothing to close */
static void expect_empty_collect(int deadline)
{
    expect_value(__wrap_nb_collect_unauthenticated, deadline, deadline);
    will_return(__wrap_nb_collect_unauthenticated, 0);
    will_return(__wrap_nb_collect_unauthenticated, NULL);
}

static void init_peer(struct sockaddr_in* peer_info)
{
    memset(peer_info, 0, sizeof(*peer_info));
    peer_info->sin_family = AF_INET;
    peer_info->sin_addr.s_addr = 0x0A00A8C0;
}

void test_rem_set_descriptor_reserve_default(void** state)
{
    will_return(__wrap_getDefine_Int_default, 256);
    expect_value(__wrap_OS_SetCounterFdCeiling, ceiling, 64768);
    expect_string(__wrap__minfo,
                  formatted_msg,
                  "File descriptor limit: 65536. Reserve: 768. Legacy TCP connections and message counter files are "
                  "not kept open from descriptor 64768 on.");

    rem_set_descriptor_reserve(65536);

    assert_int_equal(tcp_descriptor_ceiling, 64768);
    assert_int_equal(descriptor_limit, 65536);
    assert_int_equal(descriptor_reserve, 768);
}

void test_rem_set_descriptor_reserve_small_limit(void** state)
{
    will_return(__wrap_getDefine_Int_default, 1);
    expect_value(__wrap_OS_SetCounterFdCeiling, ceiling, 766);
    expect_string(__wrap__minfo,
                  formatted_msg,
                  "File descriptor limit: 1024. Reserve: 258. Legacy TCP connections and message counter files are "
                  "not kept open from descriptor 766 on.");

    rem_set_descriptor_reserve(1024);

    assert_int_equal(tcp_descriptor_ceiling, 766);
    assert_int_equal(descriptor_limit, 1024);
    assert_int_equal(descriptor_reserve, 258);
}

void test_rem_set_descriptor_reserve_capped_at_half_the_limit(void** state)
{
    will_return(__wrap_getDefine_Int_default, 2000);
    expect_value(__wrap_OS_SetCounterFdCeiling, ceiling, 2048);
    expect_string(__wrap__minfo,
                  formatted_msg,
                  "File descriptor limit: 4096. Reserve: 2048. Legacy TCP connections and message counter files are "
                  "not kept open from descriptor 2048 on.");

    rem_set_descriptor_reserve(4096);

    assert_int_equal(tcp_descriptor_ceiling, 2048);
    assert_int_equal(descriptor_limit, 4096);
    assert_int_equal(descriptor_reserve, 2048);
}

void test_rem_set_descriptor_reserve_unknown_limit(void** state)
{
    // From a set ceiling, so the reset to INT_MAX is observed
    set_ceiling_state();

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "The file descriptor limit could not be determined: no descriptor reserve is kept.");

    rem_set_descriptor_reserve(-1);

    assert_int_equal(tcp_descriptor_ceiling, INT_MAX);
}

void test_handle_new_tcp_connection_closed_at_descriptor_ceiling(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    set_ceiling_state();

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, 100);
    will_return(__wrap_close, 0);
    expect_time(1000);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Closed 1 legacy TCP connection(s) at accept: the descriptor reserve was reached (limit 200, "
                  "reserve 100).");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(ceiling_refused, 0);
    assert_int_equal(ceiling_refused_warned, 1000);
    assert_int_equal(unauthenticated_refused, 0);
}

void test_handle_new_tcp_connection_below_descriptor_ceiling(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    set_ceiling_state();

    expect_accept_success(99, &peer_info, "New TCP connection [99]");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(ceiling_refused, 0);
}

void test_handle_new_tcp_connection_ceiling_refusal_within_window_not_reported(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    set_ceiling_state();
    ceiling_refused_warned = 1000;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, 100);
    will_return(__wrap_close, 0);
    expect_time(1059);

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(ceiling_refused, 1);
    assert_int_equal(ceiling_refused_warned, 1000);
}

void test_handle_new_tcp_connection_ceiling_refusal_reported_when_clock_steps_back(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    set_ceiling_state();
    ceiling_refused_warned = 1000;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, 100);
    will_return(__wrap_close, 0);
    expect_time(900);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Closed 1 legacy TCP connection(s) at accept: the descriptor reserve was reached (limit 200, "
                  "reserve 100).");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(ceiling_refused, 0);
    assert_int_equal(ceiling_refused_warned, 900);
}

void test_reap_unauthenticated_connections_reports_pending_ceiling_refusals(void** state)
{
    set_ceiling_state();
    ceiling_refused = 3;
    ceiling_refused_warned = 4000;
    unauthenticated_timeout = 60;

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Closed 3 legacy TCP connection(s) at accept: the descriptor reserve was reached (limit 200, "
                  "reserve 100).");
    expect_empty_collect(4000);

    reap_unauthenticated_connections(4060);

    assert_int_equal(ceiling_refused, 0);
    assert_int_equal(ceiling_refused_warned, 4060);
}

static void run_accept_failure_pauses_listener(int err, const char* m5)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);

    expect_accept_fail();
    expect_time(1000);
    expect_string(__wrap__merror, formatted_msg, m5);
    expect_wnotify_delete(0);

    errno = err;
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_true(tcp_listener_paused);
    assert_int_equal(pause_failures, 1);
    assert_int_equal(pause_started, 1000);
    assert_int_equal(pause_last_failure, 1000);
}

void test_handle_new_tcp_connection_emfile_pauses_listener(void** state)
{
    run_accept_failure_pauses_listener(
        EMFILE,
        "Legacy TCP listener: 1 failed attempt(s) to accept connections since the last report; last error: Too many "
        "open files (24). The listener is retried once a second.");
}

void test_handle_new_tcp_connection_enfile_pauses_listener(void** state)
{
    run_accept_failure_pauses_listener(
        ENFILE,
        "Legacy TCP listener: 1 failed attempt(s) to accept connections since the last report; last error: Too many "
        "open files in system (23). The listener is retried once a second.");
}

void test_handle_new_tcp_connection_emfile_report_is_throttled(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);

    // 1000: reported
    expect_accept_fail();
    expect_time(1000);
    expect_string(__wrap__merror,
                  formatted_msg,
                  "Legacy TCP listener: 1 failed attempt(s) to accept connections since the last report; last error: "
                  "Too many open files (24). The listener is retried once a second.");
    expect_wnotify_delete(0);
    errno = EMFILE;
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    // 1059: counted, not reported
    expect_accept_fail();
    expect_time(1059);
    expect_wnotify_delete(0);
    errno = EMFILE;
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    // 1060: reported with the two failures since the last report
    expect_accept_fail();
    expect_time(1060);
    expect_string(__wrap__merror,
                  formatted_msg,
                  "Legacy TCP listener: 2 failed attempt(s) to accept connections since the last report; last error: "
                  "Too many open files (24). The listener is retried once a second.");
    expect_wnotify_delete(0);
    errno = EMFILE;
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(pause_failures, 3);
    assert_int_equal(pause_started, 1000);
    assert_int_equal(pause_last_failure, 1060);
    assert_true(tcp_listener_paused);
}

void test_handle_new_tcp_connection_emfile_delete_fails(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    unauthenticated_timeout = 60;

    expect_accept_fail();
    expect_time(1000);
    expect_string(__wrap__merror,
                  formatted_msg,
                  "Legacy TCP listener: 1 failed attempt(s) to accept connections since the last report; last error: "
                  "Too many open files (24). The listener is retried once a second.");
    expect_wnotify_delete(-1);

    errno = EMFILE;
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_false(tcp_listener_paused);

    // The listener was never taken out of the poll set: the sweep does not add it back
    expect_empty_collect(7940);

    reap_unauthenticated_connections(8000);

    assert_false(tcp_listener_paused);
}

void test_handle_new_tcp_connection_emfile_reported_when_clock_steps_back(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    accept_failures_warned = 1000;

    expect_accept_fail();
    expect_time(900);
    expect_string(__wrap__merror,
                  formatted_msg,
                  "Legacy TCP listener: 1 failed attempt(s) to accept connections since the last report; last error: "
                  "Too many open files (24). The listener is retried once a second.");
    expect_wnotify_delete(0);

    errno = EMFILE;
    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(accept_failures_warned, 900);
    assert_int_equal(pause_started, 900);
    assert_int_equal(pause_last_failure, 900);
}

void test_handle_new_tcp_connection_reports_recovery_after_pause(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    pause_failures = 7;
    pause_started = 1000;
    pause_last_failure = 1020;
    accept_failures = 2;
    accept_failure_errno = EMFILE;

    expect_time(1030);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Legacy TCP listener: accepting connections again; 7 attempt(s) failed over 20 s; last error: Too "
                  "many open files (24).");
    expect_accept_success(12, &peer_info, "New TCP connection [12]");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(pause_failures, 0);
    assert_int_equal(accept_failures, 0);
    assert_int_equal(accept_failures_warned, 1030);
    assert_int_equal(recovery_warned, 1030);

    // A second connection reports nothing and does not read the clock
    expect_accept_success(13, &peer_info, "New TCP connection [13]");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(recovery_warned, 1030);
}

void test_handle_new_tcp_connection_recovery_report_clamps_negative_duration(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    pause_failures = 2;
    pause_started = 1000;
    pause_last_failure = 900;

    expect_time(1030);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Legacy TCP listener: accepting connections again; 2 attempt(s) failed over 0 s; last error: "
                  "Success (0).");
    expect_accept_success(12, &peer_info, "New TCP connection [12]");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(pause_failures, 0);
}

void test_handle_new_tcp_connection_recovery_report_is_throttled(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    recovery_warned = 1000;
    pause_failures = 3;

    // 1059: inside the minute, the episode keeps accumulating
    expect_time(1059);
    expect_accept_success(12, &peer_info, "New TCP connection [12]");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(pause_failures, 3);

    // 1060: reported
    expect_time(1060);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Legacy TCP listener: accepting connections again; 3 attempt(s) failed over 0 s; last error: "
                  "Success (0).");
    expect_accept_success(13, &peer_info, "New TCP connection [13]");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(pause_failures, 0);
    assert_int_equal(recovery_warned, 1060);
}

void test_handle_new_tcp_connection_recovery_reported_before_ceiling_refusal(void** state)
{
    struct sockaddr_in peer_info;

    init_peer(&peer_info);
    set_ceiling_state();
    pause_failures = 2;

    will_return(__wrap_accept, AF_INET);
    will_return(__wrap_accept, 100);
    expect_time(2000);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Legacy TCP listener: accepting connections again; 2 attempt(s) failed over 0 s; last error: "
                  "Success (0).");
    will_return(__wrap_close, 0);
    expect_time(2000);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Closed 1 legacy TCP connection(s) at accept: the descriptor reserve was reached (limit 200, "
                  "reserve 100).");

    handle_new_tcp_connection(notify, (struct sockaddr_storage*)&peer_info);

    assert_int_equal(pause_failures, 0);
    assert_int_equal(ceiling_refused, 0);
}

void test_reap_unauthenticated_connections_resumes_paused_listener(void** state)
{
    unauthenticated_timeout = 60;
    tcp_listener_paused = true;

    expect_wnotify_add_listener(0);
    expect_empty_collect(4940);

    reap_unauthenticated_connections(5000);

    assert_false(tcp_listener_paused);

    // Resumed: the next sweep does not call wnotify_add()
    expect_empty_collect(4941);

    reap_unauthenticated_connections(5001);

    assert_false(tcp_listener_paused);
}

void test_reap_unauthenticated_connections_retries_listener_until_added(void** state)
{
    unauthenticated_timeout = 60;
    tcp_listener_paused = true;

    // 6000: wnotify_add() fails, the listener stays paused
    expect_wnotify_add_listener(-1);
    expect_empty_collect(5940);

    errno = ENOMEM;
    reap_unauthenticated_connections(6000);

    assert_true(tcp_listener_paused);
    assert_int_equal(accept_failures, 1);
    assert_int_equal(pause_failures, 1);
    assert_int_equal(accept_failure_errno, ENOMEM);
    assert_int_equal(pause_started, 6000);
    assert_int_equal(pause_last_failure, 6000);

    // The same second: no sweep, no call
    reap_unauthenticated_connections(6000);

    assert_true(tcp_listener_paused);

    // 6001: the failure is reported, then the listener is added back
    expect_string(__wrap__merror,
                  formatted_msg,
                  "Legacy TCP listener: 1 failed attempt(s) to accept connections since the last report; last error: "
                  "Cannot allocate memory (12). The listener is retried once a second.");
    expect_wnotify_add_listener(0);
    expect_empty_collect(5941);

    reap_unauthenticated_connections(6001);

    assert_false(tcp_listener_paused);
    assert_int_equal(accept_failures_warned, 6001);
    assert_int_equal(pause_failures, 1);
}

void test_reap_unauthenticated_connections_listener_already_registered(void** state)
{
    unauthenticated_timeout = 60;
    tcp_listener_paused = true;

    expect_wnotify_add_listener(-1);
    expect_empty_collect(6940);

    errno = EEXIST;
    reap_unauthenticated_connections(7000);

    assert_false(tcp_listener_paused);
    assert_int_equal(accept_failures, 0);
    assert_int_equal(pause_failures, 0);
}

void test_reap_unauthenticated_connections_reports_pending_accept_failures(void** state)
{
    unauthenticated_timeout = 60;
    accept_failures = 4;
    accept_failure_errno = ENFILE;
    accept_failures_warned = 9000;

    expect_string(__wrap__merror,
                  formatted_msg,
                  "Legacy TCP listener: 4 failed attempt(s) to accept connections since the last report; last error: "
                  "Too many open files in system (23). The listener is retried once a second.");
    expect_empty_collect(9000);

    reap_unauthenticated_connections(9060);

    assert_int_equal(accept_failures, 0);
    assert_int_equal(accept_failures_warned, 9060);
}

/* _close_sock() up to nb_close_socket(): the keystore */
static void expect_close_sock_until_close(int sock)
{

    expect_function_call(__wrap_key_lock_read);
    expect_value(__wrap_OS_DeleteSocket, sock, sock);
    will_return(__wrap_OS_DeleteSocket, 0);
    expect_function_call(__wrap_key_unlock);
}

void test_close_sock_released_slots_decrement_tcp(void** state)
{
    global_counter = 0;

    expect_close_sock_until_close(5);

    // nb_close_socket() released the slots (close() succeeded, or failed with anything but EBADF, since
    // Linux frees the descriptor anyway): the session is gone
    expect_value(__wrap_nb_close_socket, sock, 5);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [5]");

    _close_sock(&keys, 5);
}

void test_close_sock_ebadf_leaves_slots_alone(void** state)
{
    global_counter = 0;

    expect_close_sock_until_close(5);

    // EBADF: another _close_sock() already closed it and released the slots, and the number may
    // already belong to a newly accepted connection. nb_close_socket() leaves its slots alone, and the
    // counter does not change.
    expect_value(__wrap_nb_close_socket, sock, 5);
    will_return(__wrap_nb_close_socket, false);

    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [5]");

    _close_sock(&keys, 5);
}

void test_rem_check_unauthenticated_cap_within_limit(void** state)
{
    nofile_effective = 65536;
    unauthenticated_max = 32768; // exactly half: no warning

    rem_check_unauthenticated_cap();
}

void test_rem_check_unauthenticated_cap_above_half_warns(void** state)
{
    nofile_effective = 1024;
    unauthenticated_max = 16384;

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "remoted.unauthenticated_max (16384) is above half the file descriptor limit (1024): connections "
                  "that never authenticate could take the descriptors registered agents need.");

    rem_check_unauthenticated_cap();
}

/* A "#ping" frame from 127.0.0.1 over the given socket */
static void make_ping_message(message_t* message, char* buffer, int sock)
{
    struct sockaddr_in peer_info = {0};

    snprintf(buffer, OS_MAXSTR + 1, "#ping");
    memset(message, 0, sizeof(*message));
    message->buffer = buffer;
    message->size = 5;
    message->sock = sock;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message->addr, &peer_info, sizeof(peer_info));
}

static void expect_pong_queued(int sock, int retval)
{
    expect_value(__wrap_nb_queue_nowait, socket, sock);
    expect_string(__wrap_nb_queue_nowait, msg, "#pong");
    expect_value(__wrap_nb_queue_nowait, msg_size, 5);
    will_return(__wrap_nb_queue_nowait, retval);
}

void test_HandleSecureMessage_ping_tcp_reply_queued(void** state)
{
    char buffer[OS_MAXSTR + 1];
    message_t message;
    make_ping_message(&message, buffer, 1);

    expect_pong_queued(1, 0);

    HandleSecureMessage(&message, NULL, NULL);
}

void test_HandleSecureMessage_ping_tcp_peer_not_reading(void** state)
{
    char buffer[OS_MAXSTR + 1];
    message_t message;
    make_ping_message(&message, buffer, 1);

    global_counter = 0;

    expect_pong_queued(1, -1);
    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer [1] from '127.0.0.1' is not reading its ping replies. Closing.");
    expect_close_sock(1, "TCP peer disconnected [1]");

    HandleSecureMessage(&message, NULL, NULL);
}

void test_HandleSecureMessage_ping_tcp_socket_gone(void** state)
{
    char buffer[OS_MAXSTR + 1];
    message_t message;
    make_ping_message(&message, buffer, 1);

    // Nothing to close: the connection was released before the worker got the message
    expect_pong_queued(1, -2);

    HandleSecureMessage(&message, NULL, NULL);
}

void test_HandleSecureMessage_ping_udp(void** state)
{
    char buffer[OS_MAXSTR + 1];
    message_t message;
    make_ping_message(&message, buffer, USING_UDP_NO_CLIENT_SOCKET);

    will_return(__wrap_sendto, 5);

    HandleSecureMessage(&message, NULL, NULL);
}

void test_HandleSecureMessage_ping_udp_send_fails(void** state)
{
    char buffer[OS_MAXSTR + 1];
    message_t message;
    make_ping_message(&message, buffer, USING_UDP_NO_CLIENT_SOCKET);

    will_return(__wrap_sendto, -1);
    errno = EAGAIN;
    expect_string(__wrap__mdebug1,
                  formatted_msg,
                  "Ping reply to '127.0.0.1' could not be sent: Resource temporarily unavailable (11)");

    HandleSecureMessage(&message, NULL, NULL);
}

/* Rejections of unauthenticated frames: one WARNING per reason and window, the rest at debug level
 * and counted into the next WARNING, which names the real period it covers. */
void test_rem_log_rejected_frame_throttles_per_reason(void** state)
{
    rem_reject_log_reset();

    current_ts = 1000;
    expect_string(__wrap__mwarn, formatted_msg, "Received message is empty from '192.0.2.1'");
    rem_log_rejected_frame(REM_REJECT_EMPTY, "Received message is empty from '%s'", "192.0.2.1");

    // Same reason inside the window: debug level only
    current_ts = 1010;
    expect_string(__wrap__mdebug1, formatted_msg, "Received message is empty from '192.0.2.2'");
    rem_log_rejected_frame(REM_REJECT_EMPTY, "Received message is empty from '%s'", "192.0.2.2");

    // Another reason is not hidden by the first one's window
    expect_string(__wrap__mwarn, formatted_msg, "Decrypt the message fail from '192.0.2.3', socket 7");
    rem_log_rejected_frame(REM_REJECT_DECRYPT, "Decrypt the message fail from '%s', socket %d", "192.0.2.3", 7);

    // Past the window: a WARNING that reports the suppressed one and the real period
    current_ts = 1100;
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Received message is empty from '192.0.2.4' (and 1 more like it in the last 100 s)");
    rem_log_rejected_frame(REM_REJECT_EMPTY, "Received message is empty from '%s'", "192.0.2.4");
}

/* A message that ends its own sentence gets the count before that full stop, not after it. */
void test_rem_log_rejected_frame_summary_has_one_full_stop(void** state)
{
    rem_reject_log_reset();

    current_ts = 1000;
    expect_string(__wrap__mwarn, formatted_msg, "Too big message size from '192.0.2.1', socket 39.");
    rem_log_rejected_frame(REM_REJECT_SIZE, "Too big message size from '%s', socket %d.", "192.0.2.1", 39);

    current_ts = 1010;
    expect_string(__wrap__mdebug1, formatted_msg, "Too big message size from '192.0.2.1', socket 39.");
    rem_log_rejected_frame(REM_REJECT_SIZE, "Too big message size from '%s', socket %d.", "192.0.2.1", 39);

    current_ts = 1100;
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Too big message size from '192.0.2.1', socket 39 (and 1 more like it in the last 100 s)");
    rem_log_rejected_frame(REM_REJECT_SIZE, "Too big message size from '%s', socket %d.", "192.0.2.1", 39);
}

/* An event drained while the engine is unreachable: every one is counted, but the warning comes at
 * most once per window and reports how many it covers. */
static evt_item_t *new_evt_item(const char *raw)
{
    evt_item_t *e = NULL;
    os_calloc(1, sizeof(*e), e);
    os_strdup(raw, e->raw);
    e->len = strlen(raw);
    return e;
}

void test_drop_consumer_throttles_warning(void** state)
{
    atomic_store(&s_engine_drop_log.last, 0);
    atomic_store(&s_engine_drop_log.pending, 0);
    atomic_store(&s_engine_drop_log.since, 0);

    // First drop: a warning at once
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1000);
    expect_string(__wrap__mwarn, formatted_msg, "Dropped 1 event(s) so far: unable to connect with analysisd.");
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 1"), NULL);

    // Inside the window: counted, no line
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1010);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 2"), NULL);

    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1050);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 3"), NULL);

    // Past the window: one warning covering the suppressed drops and the period they span (from 1010)
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1100);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Dropped 3 event(s) in the last 90 s: unable to connect with analysisd.");
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 4"), NULL);

    // Two more inside the new window, then the engine is back: the tail is reported at once
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1110);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 5"), NULL);

    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1120);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 6"), NULL);

    // The period is the one the two drops span (1110 to 1130), not the time since the last warning
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1130);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Dropped 2 event(s) in the last 20 s: unable to connect with analysisd.");
    rem_flush_events_dropped(&s_engine_drop_log, "Dropped", ": unable to connect with analysisd");

    // Nothing left to report: silent
    rem_flush_events_dropped(&s_engine_drop_log, "Dropped", ": unable to connect with analysisd");

    // A new outage right after: the report above did not restart the window, so the warning comes 90 s
    // after the previous one (1100), counting only the new drops and the period they span (from 1140)
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1140);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 7"), NULL);

    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1190);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Dropped 2 event(s) in the last 50 s: unable to connect with analysisd.");
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 8"), NULL);

    // A lone drop long after: the period is its own, not the hour since the previous line
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 4790);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Dropped 1 event(s) in the last 1 s: unable to connect with analysisd.");
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 9"), NULL);

    // The events queue's own throttle is a separate cause, not held shut by this one
    atomic_store(&s_events_queue_drop_log.last, 0);
    atomic_store(&s_events_queue_drop_log.pending, 0);
    atomic_store(&s_events_queue_drop_log.since, 0);
    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1101);
    expect_string(__wrap__mwarn, formatted_msg, "Events queue discarded 1 event(s) so far.");
    maybe_log_events_queue_drop();

    // Leave the events queue quiet for the tests that rely on time() returning 0
    atomic_store(&s_events_queue_drop_log.last, 0);
    atomic_store(&s_events_queue_drop_log.pending, 0);
    atomic_store(&s_events_queue_drop_log.since, 0);
}

/* A frame claiming an ID that is not registered for its source address names the address and the
 * claim, never an agent: nothing has decrypted yet. */
void test_HandleSecureMessage_unregistered_id_names_no_agent(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!009!payload";
    message_t message = {.buffer = buffer, .size = 12, .sock = USING_UDP_NO_CLIENT_SOCKET};
    struct sockaddr_in peer_info = {0};

    rem_reject_log_reset();
    current_ts = 61;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "009");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, -1);
    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Message from '127.0.0.1' claims agent ID '009', which is not registered for that source address.");
    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, NULL, NULL);
}

/* Over TCP, a frame claiming an unregistered ID closes its connection at once, like every other
 * rejection before decryption, instead of leaving it to the unauthenticated timeout. */
void test_HandleSecureMessage_unregistered_id_closes_tcp_connection(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!009!payload";
    message_t message = {.buffer = buffer, .size = 12, .sock = 7};
    struct sockaddr_in peer_info = {0};

    rem_reject_log_reset();
    current_ts = 61;
    global_counter = 0;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_function_call(__wrap_key_lock_read);
    expect_string(__wrap_OS_IsAllowedDynamicID, id, "009");
    expect_string(__wrap_OS_IsAllowedDynamicID, srcip, "127.0.0.1");
    will_return(__wrap_OS_IsAllowedDynamicID, -1);
    expect_function_call(__wrap_key_unlock);

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Message from '127.0.0.1' claims agent ID '009', which is not registered for that source address.");

    // _close_sock
    expect_function_call(__wrap_key_lock_read);
    expect_value(__wrap_OS_DeleteSocket, sock, 7);
    will_return(__wrap_OS_DeleteSocket, 0);
    expect_function_call(__wrap_key_unlock);
    expect_value(__wrap_nb_close_socket, sock, 7);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);
    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [7]");

    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, NULL, NULL);
}

/* An unterminated "!<id>!" header is a WARNING naming the source address only. */
void test_HandleSecureMessage_unterminated_id_header(void** state)
{
    char buffer[OS_MAXSTR + 1] = "!12abc";
    message_t message = {.buffer = buffer, .size = 6, .sock = USING_UDP_NO_CLIENT_SOCKET};
    struct sockaddr_in peer_info = {0};

    rem_reject_log_reset();
    current_ts = 61;

    peer_info.sin_family = AF_INET;
    peer_info.sin_addr.s_addr = 0x0100007F;
    memcpy(&message.addr, &peer_info, sizeof(peer_info));

    expect_string(__wrap__mwarn, formatted_msg, "Incorrectly formatted message from '127.0.0.1'.");
    expect_function_call(__wrap_rem_inc_recv_unknown);

    HandleSecureMessage(&message, NULL, NULL);
}

/* send_msg_nowait() as send_control_ack() drives it: full_sock is set only on SEND_MSG_QUEUE_FULL */
int __wrap_send_msg_nowait(const char* agent_id, const char* msg, ssize_t msg_length, int* full_sock)
{
    check_expected(agent_id);
    check_expected(msg);
    check_expected(msg_length);

    int retval = mock_type(int);

    if (retval == SEND_MSG_QUEUE_FULL) {
        *full_sock = mock_type(int);
    }

    return retval;
}

static void expect_ack_sent(int retval)
{
    expect_string(__wrap_send_msg_nowait, agent_id, "001");
    expect_string(__wrap_send_msg_nowait, msg, "#!-agent ack ");
    expect_value(__wrap_send_msg_nowait, msg_length, -1);
    will_return(__wrap_send_msg_nowait, retval);
}

void test_send_control_ack_queued(void** state)
{
    expect_ack_sent(OS_SUCCESS);
    expect_function_call(__wrap_rem_inc_send_ack);

    send_control_ack("001");
}

void test_send_control_ack_agent_not_reading(void** state)
{
    global_counter = 0;

    // The agent's send queue is full: the ACK is dropped and the connection closed, without waiting
    expect_ack_sent(SEND_MSG_QUEUE_FULL);
    will_return(__wrap_send_msg_nowait, 4);
    expect_function_call(__wrap_rem_inc_send_discarded);
    expect_string(__wrap__mdebug1,
                  formatted_msg,
                  "Agent '001' is not reading the messages sent to it on TCP peer [4]. Closing.");
    expect_function_call(__wrap_key_lock_read);
    expect_value(__wrap_OS_DeleteSocketOwnedBy, sock, 4);
    expect_string(__wrap_OS_DeleteSocketOwnedBy, id, "001");
    will_return(__wrap_OS_DeleteSocketOwnedBy, 0);
    expect_function_call(__wrap_key_unlock);

    send_control_ack("001");
}

void test_send_control_ack_not_sent(void** state)
{
    // Unknown or disconnected agent, closed socket, encryption failure: logged by send_msg_nowait()
    expect_ack_sent(OS_INVALID);

    send_control_ack("001");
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
    expect_value(__wrap_rem_msgpush, authenticated, true);
    will_return(__wrap_rem_msgpush, 0);

    expect_value(__wrap_rem_add_recv, bytes, 10);

    handle_incoming_data_from_udp_socket((struct sockaddr_storage*)&peer_info);
}

void test_handle_incoming_data_from_tcp_socket_too_big_message(void** state)
{
    int sock_client = 8;
    sockbuffer_t slots[9];
    sockbuffer_t *saved_slots = netbuffer_recv.buffers;
    struct sockaddr_in *peer = (struct sockaddr_in *)&slots[sock_client].peer_info;

    rem_reject_log_reset(); // a quiet log: the rejection is the first of its kind

    // The length prefix comes before any authentication: the line names the peer's address (kept
    // in the connection's netbuffer slot since accept()) and goes through the per-reason throttle.
    memset(slots, 0, sizeof(slots));
    peer->sin_family = AF_INET;
    peer->sin_addr.s_addr = inet_addr("192.0.2.8");
    netbuffer_recv.buffers = slots;

    expect_value(__wrap_nb_recv, sock, sock_client);
    will_return(__wrap_nb_recv, -2);

    expect_string(__wrap__mwarn, formatted_msg, "Too big message size from '192.0.2.8', socket 8.");

    expect_function_call(__wrap_key_lock_read);

    // OS_DeleteSocket
    expect_value(__wrap_OS_DeleteSocket, sock, sock_client);
    will_return(__wrap_OS_DeleteSocket, 0);

    expect_function_call(__wrap_key_unlock);

    // nb_close_socket
    expect_value(__wrap_nb_close_socket, sock, sock_client);
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


    expect_string(__wrap__mdebug1, formatted_msg, "TCP peer disconnected [8]");

    handle_incoming_data_from_tcp_socket(sock_client);

    netbuffer_recv.buffers = saved_slots;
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
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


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
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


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
    will_return(__wrap_nb_close_socket, true);
    expect_function_call(__wrap_rem_dec_tcp);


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

// Tests remoted_module_https_config
//
// getDefine_Int_default() is wrapped as a plain FIFO mock (see
// validate_op_wrappers.c), so these tests only verify that each internal option's
// value lands in the right remoted_module_config_t field, in the fixed call order
// remoted_module_https_config() uses. The "invalid value -> process exits" behavior
// itself lives entirely in the real (unwrapped) getDefine_Int_default()/
// parse_define_int_value() and is not reachable through this mock.

/* remote.https.max_body_size at or below remoted.auth_max_body_size warns; above it, or 0 (the module's
 * 10 MiB default), says nothing. */
void test_w_remoted_check_body_caps(void** state)
{
    remoted_module_config_t rm_config;
    memset(&rm_config, 0, sizeof(rm_config));
    rm_config.auth_max_body_size = 5242880;

    rm_config.http_max_body_size = 0;
    w_remoted_check_body_caps(&rm_config);

    rm_config.http_max_body_size = 10485760;
    w_remoted_check_body_caps(&rm_config);

    rm_config.http_max_body_size = 1024;
    expect_string(__wrap__mwarn, formatted_msg,
                  "'remote.https.max_body_size' (1024 bytes) is not above 'remoted.auth_max_body_size' (5242880 bytes): "
                  "an agent request between the two is closed with no answer instead of being refused with 413, and the "
                  "agent keeps resending it. Set 'remote.https.max_body_size' above 5242880 bytes.");
    w_remoted_check_body_caps(&rm_config);

    rm_config.http_max_body_size = 5242880;
    expect_any(__wrap__mwarn, formatted_msg);
    w_remoted_check_body_caps(&rm_config);
}

// The engine's ingest cap is read last, through getDefine_Int_nonfatal() with the engine's own range:
// result 1 (valid, value used), 0 (absent) or -1 (invalid).
static void expect_engine_cap_read(int result, int value)
{
    expect_string(__wrap_getDefine_Int_nonfatal, high_name, "analysisd");
    expect_string(__wrap_getDefine_Int_nonfatal, low_name, "server_enriched_events_max_body_bytes");
    expect_value(__wrap_getDefine_Int_nonfatal, min, 33554432);
    expect_value(__wrap_getDefine_Int_nonfatal, max, 1073741824);
    will_return(__wrap_getDefine_Int_nonfatal, result);
    if (result == 1) {
        will_return(__wrap_getDefine_Int_nonfatal, value);
    }
}

void test_remoted_module_https_config_defaults(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};

    // __wrap_getDefine_Int_default is a plain FIFO mock(), so these MUST stay in the same order
    // as the getDefine_Int_default() calls in remoted_module_https_config(): 14 http_*, then
    // 6 memory-management, then 7 downstream_*, then 4 auth_*. Adding an option there without
    // adding a value here makes the queue run dry and cmocka aborts the test.
    // http_*
    will_return(__wrap_getDefine_Int_default, 0); // http_io_threads (0 = auto, cpp_get_nproc())
    will_return(__wrap_getDefine_Int_default, 0); // http_worker_threads (0 = auto)
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 30);
    will_return(__wrap_getDefine_Int_default, 2048);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 8192);
    will_return(__wrap_getDefine_Int_default, 64);
    will_return(__wrap_getDefine_Int_default, 4);
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 8192);
    will_return(__wrap_getDefine_Int_default, 65536); // http_stream_chunk_size
    will_return(__wrap_getDefine_Int_default, 1);     // http_content_encoding_enabled (1 = enabled)
    will_return(__wrap_getDefine_Int_default, 1);     // http_response_content_encoding_enabled (1 = enabled)
    // memory-management. These mirror secure.c's own defaults deliberately: the wrapper is a plain
    // FIFO that ignores the default_val argument, so this test cannot VERIFY a default -- carrying
    // the real numbers at least stops it reading as if 512/256 were still the ones in force.
    will_return(__wrap_getDefine_Int_default, 268435456);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 32); // max_handshakes_per_source
    will_return(__wrap_getDefine_Int_default, 128);
    will_return(__wrap_getDefine_Int_default, 6); // max_requests_per_agent
    will_return(__wrap_getDefine_Int_default, 0); // max_inflight_bytes_per_agent (0 = half the budget)
    // downstream_*
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 5);
    will_return(__wrap_getDefine_Int_default, 5);
    will_return(__wrap_getDefine_Int_default, 20); // downstream_stateful_response_timeout
    will_return(__wrap_getDefine_Int_default, 20); // downstream_stateful_retry_after
    will_return(__wrap_getDefine_Int_default, 0); // downstream_io_threads (0 = auto)
    will_return(__wrap_getDefine_Int_default, 0); // downstream_post_process_threads (0 = auto)
    will_return(__wrap_getDefine_Int_default, 10485760);
    // jwt_* / auth_*
    will_return(__wrap_getDefine_Int_default, 60); // jwt_max_age
    will_return(__wrap_getDefine_Int_default, 30); // jwt_clock_skew
    will_return(__wrap_getDefine_Int_default, 5242880); // auth_max_body_size
    will_return(__wrap_getDefine_Int_default, 33554432); // auth_max_decoded_body_size
    expect_engine_cap_read(0, 0); // analysisd.server_enriched_events_max_body_bytes

    remoted_module_https_config(&rm_config);

    // port and http_max_body_size are not read here -- they come from
    // wazuh-manager.conf (<remote>), not internal options; untouched means 0.
    assert_int_equal(rm_config.port, 0);
    assert_int_equal(rm_config.io_threads, 0);
    assert_int_equal(rm_config.http_worker_threads, 0);
    assert_int_equal(rm_config.http_max_body_size, 0);
    assert_int_equal(rm_config.http_read_timeout, 10);
    assert_int_equal(rm_config.http_write_timeout, 10);
    assert_int_equal(rm_config.http_request_timeout, 30);
    assert_int_equal(rm_config.http_max_url_size, 2048);
    assert_int_equal(rm_config.http_max_header_name_size, 256);
    assert_int_equal(rm_config.http_max_header_value_size, 8192);
    assert_int_equal(rm_config.http_max_header_count, 64);
    assert_int_equal(rm_config.http_max_pipelined_requests, 4);
    assert_int_equal(rm_config.http_concurrent_accepts, 2);
    assert_int_equal(rm_config.http_buffer_size, 8192);
    assert_int_equal(rm_config.max_inflight_bytes, 268435456);
    assert_int_equal(rm_config.max_parallel_connections, 256);
    assert_int_equal(rm_config.max_handshakes_per_source, 32);
    assert_int_equal(rm_config.max_handshakes_per_source_set, 1);
    assert_int_equal(rm_config.max_deferred_requests, 128);
    assert_int_equal(rm_config.max_requests_per_agent, 6);
    assert_int_equal(rm_config.max_inflight_bytes_per_agent, 0);
    assert_int_equal(rm_config.downstream_connect_timeout, 2);
    assert_int_equal(rm_config.downstream_write_timeout, 5);
    assert_int_equal(rm_config.downstream_response_timeout, 5);
    assert_int_equal(rm_config.downstream_stateful_response_timeout, 20);
    assert_int_equal(rm_config.downstream_stateful_retry_after, 20);
    assert_int_equal(rm_config.downstream_io_threads, 0);
    assert_int_equal(rm_config.downstream_post_process_threads, 0);
    assert_int_equal(rm_config.downstream_max_response_body_size, 10485760);
    assert_int_equal(rm_config.jwt_max_age, 60);
    assert_int_equal(rm_config.jwt_clock_skew, 30);
    assert_int_equal(rm_config.jwt_clock_skew_set, 1);
    assert_int_equal(rm_config.auth_max_body_size, 5242880);
    assert_int_equal(rm_config.auth_max_decoded_body_size, 33554432);
    assert_true(rm_config.http_content_encoding_enabled);
    assert_true(rm_config.http_response_content_encoding_enabled);
}

void test_remoted_module_https_config_custom_values(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};

    // Same FIFO ordering constraint as the defaults test above. Every value is distinct from
    // that option's built-in default, so a field wired to the wrong queue slot shows up as a
    // mismatched assert instead of silently passing.
    // http_*
    will_return(__wrap_getDefine_Int_default, 8);
    will_return(__wrap_getDefine_Int_default, 16);
    will_return(__wrap_getDefine_Int_default, 20);
    will_return(__wrap_getDefine_Int_default, 15);
    will_return(__wrap_getDefine_Int_default, 60);
    will_return(__wrap_getDefine_Int_default, 4096);
    will_return(__wrap_getDefine_Int_default, 512);
    will_return(__wrap_getDefine_Int_default, 16384);
    will_return(__wrap_getDefine_Int_default, 128);
    will_return(__wrap_getDefine_Int_default, 8);
    will_return(__wrap_getDefine_Int_default, 4);
    will_return(__wrap_getDefine_Int_default, 16384);
    will_return(__wrap_getDefine_Int_default, 131072); // http_stream_chunk_size
    will_return(__wrap_getDefine_Int_default, 0);       // http_content_encoding_enabled: 0 = disabled, the
                                                       // opposite of its default, so a field wired to the
                                                       // wrong queue slot fails the assert below
    will_return(__wrap_getDefine_Int_default, 1);       // http_response_content_encoding_enabled: enabled
                                                       // while the request flag is off, so the two
                                                       // slots cannot be swapped unnoticed
    // memory-management
    will_return(__wrap_getDefine_Int_default, 33554432);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 16); // max_handshakes_per_source
    will_return(__wrap_getDefine_Int_default, 128);
    will_return(__wrap_getDefine_Int_default, 12); // max_requests_per_agent
    will_return(__wrap_getDefine_Int_default, 100663296); // max_inflight_bytes_per_agent
    // downstream_*
    will_return(__wrap_getDefine_Int_default, 7);
    will_return(__wrap_getDefine_Int_default, 11);
    will_return(__wrap_getDefine_Int_default, 13);
    will_return(__wrap_getDefine_Int_default, 45); // downstream_stateful_response_timeout
    will_return(__wrap_getDefine_Int_default, 35); // downstream_stateful_retry_after
    will_return(__wrap_getDefine_Int_default, 6);
    will_return(__wrap_getDefine_Int_default, 9);
    will_return(__wrap_getDefine_Int_default, 20971520);
    // jwt_* / auth_* (in-range, non-default values: the profile caps jwt_max_age and skew at 43200)
    will_return(__wrap_getDefine_Int_default, 45); // jwt_max_age
    will_return(__wrap_getDefine_Int_default, 20); // jwt_clock_skew
    will_return(__wrap_getDefine_Int_default, 31457280);
    will_return(__wrap_getDefine_Int_default, 67108864); // auth_max_decoded_body_size
    expect_engine_cap_read(1, 67108864); // analysisd.server_enriched_events_max_body_bytes

    remoted_module_https_config(&rm_config);

    // port and http_max_body_size are not read here -- they come from
    // wazuh-manager.conf (<remote>), not internal options; untouched means 0.
    assert_int_equal(rm_config.port, 0);
    assert_int_equal(rm_config.io_threads, 8);
    assert_int_equal(rm_config.http_worker_threads, 16);
    assert_int_equal(rm_config.http_max_body_size, 0);
    assert_int_equal(rm_config.http_read_timeout, 20);
    assert_int_equal(rm_config.http_write_timeout, 15);
    assert_int_equal(rm_config.http_request_timeout, 60);
    assert_int_equal(rm_config.http_max_url_size, 4096);
    assert_int_equal(rm_config.http_max_header_name_size, 512);
    assert_int_equal(rm_config.http_max_header_value_size, 16384);
    assert_int_equal(rm_config.http_max_header_count, 128);
    assert_int_equal(rm_config.http_max_pipelined_requests, 8);
    assert_int_equal(rm_config.http_concurrent_accepts, 4);
    assert_int_equal(rm_config.http_buffer_size, 16384);
    assert_int_equal(rm_config.max_inflight_bytes, 33554432);
    assert_int_equal(rm_config.max_parallel_connections, 256);
    assert_int_equal(rm_config.max_handshakes_per_source, 16);
    assert_int_equal(rm_config.max_handshakes_per_source_set, 1);
    assert_int_equal(rm_config.max_deferred_requests, 128);
    assert_int_equal(rm_config.max_requests_per_agent, 12);
    assert_int_equal(rm_config.max_inflight_bytes_per_agent, 100663296);
    assert_int_equal(rm_config.downstream_connect_timeout, 7);
    assert_int_equal(rm_config.downstream_write_timeout, 11);
    assert_int_equal(rm_config.downstream_response_timeout, 13);
    assert_int_equal(rm_config.downstream_stateful_response_timeout, 45);
    assert_int_equal(rm_config.downstream_stateful_retry_after, 35);
    assert_int_equal(rm_config.downstream_io_threads, 6);
    assert_int_equal(rm_config.downstream_post_process_threads, 9);
    assert_int_equal(rm_config.downstream_max_response_body_size, 20971520);
    assert_int_equal(rm_config.jwt_max_age, 45);
    assert_int_equal(rm_config.jwt_clock_skew, 20);
    assert_int_equal(rm_config.jwt_clock_skew_set, 1);
    assert_int_equal(rm_config.auth_max_body_size, 31457280);
    assert_int_equal(rm_config.auth_max_decoded_body_size, 67108864);
    assert_false(rm_config.http_content_encoding_enabled);
    assert_true(rm_config.http_response_content_encoding_enabled);
}

void test_remoted_module_https_config_decoded_cap_below_wire_cap(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};

    // A decoded cap below the wire cap would refuse, once decoded, a body the wire cap accepted:
    // it is raised to the wire cap with a warning. Same FIFO order as the tests above.
    for (int i = 0; i < 13; ++i) {
        will_return(__wrap_getDefine_Int_default, 1); // http_*
    }
    will_return(__wrap_getDefine_Int_default, 1); // http_content_encoding_enabled
    will_return(__wrap_getDefine_Int_default, 1); // http_response_content_encoding_enabled
    for (int i = 0; i < 6; ++i) {
        will_return(__wrap_getDefine_Int_default, 1); // memory-management
    }
    for (int i = 0; i < 8; ++i) {
        will_return(__wrap_getDefine_Int_default, 1); // downstream_*
    }
    will_return(__wrap_getDefine_Int_default, 60);       // jwt_max_age
    will_return(__wrap_getDefine_Int_default, 30);       // jwt_clock_skew
    will_return(__wrap_getDefine_Int_default, 8388608);  // auth_max_body_size: 8 MiB
    will_return(__wrap_getDefine_Int_default, 2097152);  // auth_max_decoded_body_size: 2 MiB
    expect_engine_cap_read(1, 67108864); // analysisd.server_enriched_events_max_body_bytes

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "'remoted.auth_max_decoded_body_size' (2097152) is below 'remoted.auth_max_body_size' (8388608); "
                  "using 8388608.");

    remoted_module_https_config(&rm_config);

    assert_int_equal(rm_config.auth_max_body_size, 8388608);
    assert_int_equal(rm_config.auth_max_decoded_body_size, 8388608);
}

// Queues the getDefine_Int_default() values of remoted_module_https_config() up to and including the
// decoded cap, in its FIFO order; the engine's ingest cap follows with expect_engine_cap_read().
static void queue_https_config_caps(int wire_cap, int decoded_cap)
{
    for (int i = 0; i < 13; ++i) {
        will_return(__wrap_getDefine_Int_default, 1); // http_*
    }
    will_return(__wrap_getDefine_Int_default, 1); // http_content_encoding_enabled
    will_return(__wrap_getDefine_Int_default, 1); // http_response_content_encoding_enabled
    for (int i = 0; i < 6; ++i) {
        will_return(__wrap_getDefine_Int_default, 1); // memory-management
    }
    for (int i = 0; i < 8; ++i) {
        will_return(__wrap_getDefine_Int_default, 1); // downstream_*
    }
    will_return(__wrap_getDefine_Int_default, 60);          // jwt_max_age
    will_return(__wrap_getDefine_Int_default, 30);          // jwt_clock_skew
    will_return(__wrap_getDefine_Int_default, wire_cap);    // auth_max_body_size
    will_return(__wrap_getDefine_Int_default, decoded_cap); // auth_max_decoded_body_size
}

// A decoded cap above the engine's ingest cap would let remoted accept a batch the engine refuses before
// reading it, and the agent would get a 503 instead of the 413 that makes it split the batch: lowered to the
// engine's cap, with a warning.
void test_remoted_module_https_config_decoded_cap_above_engine_cap(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};
    queue_https_config_caps(5242880, 134217728); // 5 MiB wire, 128 MiB decoded
    expect_engine_cap_read(1, 67108864); // 64 MiB engine

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "'remoted.auth_max_decoded_body_size' (134217728) is above "
                  "'analysisd.server_enriched_events_max_body_bytes' (67108864), the largest batch the engine accepts; "
                  "using 67108864.");

    remoted_module_https_config(&rm_config);

    assert_int_equal(rm_config.auth_max_body_size, 5242880);
    assert_int_equal(rm_config.auth_max_decoded_body_size, 67108864);
}

// The engine's key absent: the engine runs with its 64 MiB default, so that is the cap compared.
void test_remoted_module_https_config_engine_cap_absent_uses_the_engine_default(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};
    queue_https_config_caps(5242880, 134217728); // 5 MiB wire, 128 MiB decoded
    expect_engine_cap_read(0, 0);

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "'remoted.auth_max_decoded_body_size' (134217728) is above "
                  "'analysisd.server_enriched_events_max_body_bytes' (67108864), the largest batch the engine accepts; "
                  "using 67108864.");

    remoted_module_https_config(&rm_config);

    assert_int_equal(rm_config.auth_max_body_size, 5242880);
    assert_int_equal(rm_config.auth_max_decoded_body_size, 67108864);
}

// An engine value remoted cannot use skips the check with a warning: no default stands in for it, remoted
// keeps its own caps and keeps running.
void test_remoted_module_https_config_engine_cap_invalid_is_reported_and_skipped(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};
    queue_https_config_caps(67108864, 134217728); // 64 MiB wire, 128 MiB decoded
    expect_engine_cap_read(-1, 0);

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "'analysisd.server_enriched_events_max_body_bytes' is not an integer between 33554432 and 1073741824; "
                  "remoted's body caps are not checked against the engine's ingest cap.");

    remoted_module_https_config(&rm_config);

    assert_int_equal(rm_config.auth_max_body_size, 67108864);
    assert_int_equal(rm_config.auth_max_decoded_body_size, 134217728);
}

// A wire cap above the engine's ingest cap: the decoded cap is lowered only down to the wire cap, and the wire
// cap is reported but kept, since it applies to every authenticated route.
void test_remoted_module_https_config_wire_cap_above_engine_cap(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};
    queue_https_config_caps(67108864, 134217728); // 64 MiB wire, 128 MiB decoded
    expect_engine_cap_read(1, 33554432); // 32 MiB engine

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "'remoted.auth_max_decoded_body_size' (134217728) is above "
                  "'analysisd.server_enriched_events_max_body_bytes' (33554432), the largest batch the engine accepts; "
                  "using 67108864.");
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "'remoted.auth_max_body_size' (67108864) is above 'analysisd.server_enriched_events_max_body_bytes' "
                  "(33554432): the engine refuses an uncompressed batch larger than that. Lower the first or raise the "
                  "second.");

    remoted_module_https_config(&rm_config);

    assert_int_equal(rm_config.auth_max_body_size, 67108864);
    assert_int_equal(rm_config.auth_max_decoded_body_size, 67108864);
}

// Tests remoted_enrollment_config
//
// Reads authd's own `auth` section of the document -- deliberately NOT logr's
// <remote> settings -- so /enroll and legacy port 1515 can never disagree on whether
// password auth is required or which agent versions are acceptable.

void test_remoted_enrollment_config_enabled_and_flags_passed_through(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};

    expect_string(__wrap_w_mconf_section, section, "auth");
    will_return(__wrap_w_mconf_section, mock_auth_section(0, 1, 1, 0, 1)); // disabled, remote_enrollment, use_password, use_source_ip, allow_higher_versions
    will_return(__wrap_getDefine_Int_default, 20);  // enroll_password_refresh_interval
    will_return(__wrap_getDefine_Int_default, 3);   // authd_connect_timeout
    will_return(__wrap_getDefine_Int_default, 15);  // authd_response_timeout
    will_return(__wrap_getDefine_Int_default, 128); // authd_max_queue_size
    will_return(__wrap_getDefine_Int_default, 4);   // authd_worker_threads

    remoted_enrollment_config(&rm_config);

    assert_true(rm_config.enrollment_enabled);
    assert_true(rm_config.enroll_use_password);
    assert_false(rm_config.enroll_use_source_ip);
    assert_true(rm_config.enroll_allow_higher_versions);
    assert_int_equal(rm_config.enroll_password_refresh_interval, 20);
    assert_int_equal(rm_config.authd_connect_timeout, 3);
    assert_int_equal(rm_config.authd_response_timeout, 15);
    assert_int_equal(rm_config.authd_max_queue_size, 128);
    assert_int_equal(rm_config.authd_worker_threads, 4);
}

void test_remoted_enrollment_config_authd_disabled_wins(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};

    // flags.disabled=1 must disable enrollment even though remote_enrollment=1 --
    // <disabled> is authd's global kill switch, taking precedence over everything else.
    expect_string(__wrap_w_mconf_section, section, "auth");
    will_return(__wrap_w_mconf_section, mock_auth_section(1, 1, 0, 0, 0)); // disabled, remote_enrollment, use_password, use_source_ip, allow_higher_versions
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 8);

    remoted_enrollment_config(&rm_config);

    assert_false(rm_config.enrollment_enabled);
}

void test_remoted_enrollment_config_remote_enrollment_off(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};

    // remote_enrollment=0 (the broadened master switch) disables /enroll even though authd
    // itself is not <disabled> -- legacy_enrollment plays no part in this decision.
    expect_string(__wrap_w_mconf_section, section, "auth");
    will_return(__wrap_w_mconf_section, mock_auth_section(0, 0, 0, 0, 0)); // disabled, remote_enrollment, use_password, use_source_ip, allow_higher_versions
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 8);

    remoted_enrollment_config(&rm_config);

    assert_false(rm_config.enrollment_enabled);
}

void test_remoted_enrollment_config_read_config_fails_closed(void** state)
{
    (void) state;
    remoted_module_config_t rm_config = {0};
    // Poison the field with a value ReadConfig() succeeding would never produce, so a bug
    // that skips the fail-closed assignment shows up as a mismatched assert.
    rm_config.enrollment_enabled = true;

    expect_string(__wrap_w_mconf_section, section, "auth");
    will_return(__wrap_w_mconf_section, NULL); // no `auth` section: fail closed
    // The operational knobs are read unconditionally, regardless of ReadConfig()'s outcome.
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 8);

    remoted_enrollment_config(&rm_config);

    assert_false(rm_config.enrollment_enabled);
    assert_int_equal(rm_config.enroll_password_refresh_interval, 10);
    assert_int_equal(rm_config.authd_connect_timeout, 2);
    assert_int_equal(rm_config.authd_response_timeout, 0);
    assert_int_equal(rm_config.authd_max_queue_size, 256);
    assert_int_equal(rm_config.authd_worker_threads, 8);
}

/* Tests w_remoted_build_module_config */
//
// w_remoted_build_module_config() calls remoted_module_https_config() internally, so
// each test below must queue the same __wrap_getDefine_Int_default return values
// (14 http_*, then 6 memory-management, then 7 downstream_*, then 4 auth_*, in that
// fixed order) as the remoted_module_https_config tests above, even though these
// tests assert on the <https>-driven fields instead. Each also queues one
// __wrap_w_mconf_section scenario (see remoted_enrollment_config tests above) plus its 5
// getDefine_Int_default calls.

void test_w_remoted_build_module_config_all_fields_populated(void** state)
{
    (void) state;
    remoted test_logr;
    memset(&test_logr, 0, sizeof(test_logr));
    test_logr.worker_node = true;
    test_logr.https.port = 9443;
    test_logr.https.bind_addr = "0.0.0.0";
    test_logr.https.global_prefix = "/wazuh-manager/";
    test_logr.https.certificate = "/etc/remoted-https/server.crt";
    test_logr.https.key = "/etc/remoted-https/server.key";
    test_logr.https.ca = "/etc/remoted-https/ca.crt";
    test_logr.https.ca_certificate = "/etc/remoted-https/listener-ca.crt";
    test_logr.https.ciphers = "HIGH:!ADH";
    test_logr.https.groups = "X25519:P-256";
    test_logr.https.verification_mode = REMOTED_HTTPS_VERIFY_CERTIFICATE;
    test_logr.https.max_body_size = 12345;
    test_logr.https.dual_stack = REMOTED_HTTPS_DUAL_STACK_YES;
    test_logr.https.enroll_rate_limit = 12;
    // 0 is a real setting ("no limit"), not an absent one: it must survive the crossing as 0 and
    // arrive with rate_limit_set, or the module would read it as "apply your default" instead.
    test_logr.https.cacerts_rate_limit = 0;

    // http_*
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 30);
    will_return(__wrap_getDefine_Int_default, 2048);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 8192);
    will_return(__wrap_getDefine_Int_default, 64);
    will_return(__wrap_getDefine_Int_default, 4);
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 8192);
    will_return(__wrap_getDefine_Int_default, 65536); // http_stream_chunk_size
    will_return(__wrap_getDefine_Int_default, 1);     // http_content_encoding_enabled (1 = enabled)
    will_return(__wrap_getDefine_Int_default, 1);     // http_response_content_encoding_enabled (1 = enabled)
    // memory-management
    will_return(__wrap_getDefine_Int_default, 268435456);
    will_return(__wrap_getDefine_Int_default, 512);
    will_return(__wrap_getDefine_Int_default, 32); // max_handshakes_per_source
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 6); // max_requests_per_agent
    will_return(__wrap_getDefine_Int_default, 0); // max_inflight_bytes_per_agent (0 = half the budget)
    // downstream_*
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 5);
    will_return(__wrap_getDefine_Int_default, 5);
    will_return(__wrap_getDefine_Int_default, 20); // downstream_stateful_response_timeout
    will_return(__wrap_getDefine_Int_default, 20); // downstream_stateful_retry_after
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 10485760);
    // jwt_* / auth_*
    will_return(__wrap_getDefine_Int_default, 60); // jwt_max_age
    will_return(__wrap_getDefine_Int_default, 30); // jwt_clock_skew
    will_return(__wrap_getDefine_Int_default, 10485760);
    will_return(__wrap_getDefine_Int_default, 33554432); // auth_max_decoded_body_size
    expect_engine_cap_read(1, 67108864); // analysisd.server_enriched_events_max_body_bytes

    // remoted_enrollment_config(): the `auth` section is a "normally enabled" authd config, then
    // its own getDefine_Int_default calls.
    expect_string(__wrap_w_mconf_section, section, "auth");
    will_return(__wrap_w_mconf_section, mock_auth_section(0, 1, 1, 1, 1)); // disabled, remote_enrollment, use_password, use_source_ip, allow_higher_versions
    will_return(__wrap_getDefine_Int_default, 10);  // enroll_password_refresh_interval
    will_return(__wrap_getDefine_Int_default, 2);   // authd_connect_timeout
    will_return(__wrap_getDefine_Int_default, 0);   // authd_response_timeout (0 = worker-aware default)
    will_return(__wrap_getDefine_Int_default, 256); // authd_max_queue_size
    will_return(__wrap_getDefine_Int_default, 8);   // authd_worker_threads

    // max_body_size (12345) is not above auth_max_body_size (10485760): the configuration warns
    expect_string(__wrap__mwarn, formatted_msg,
                  "'remote.https.max_body_size' (12345 bytes) is not above 'remoted.auth_max_body_size' (10485760 "
                  "bytes): an agent request between the two is closed with no answer instead of being refused with "
                  "413, and the agent keeps resending it. Set 'remote.https.max_body_size' above 10485760 bytes.");

    remoted_module_config_t rm_config;
    w_remoted_build_module_config(&test_logr, &rm_config);

    assert_int_equal(rm_config.port, 9443);
    assert_true(rm_config.worker_node);
    assert_int_equal(rm_config.verification_mode, REMOTED_HTTPS_VERIFY_CERTIFICATE);
    assert_int_equal(rm_config.http_max_body_size, 12345);
    assert_int_equal(rm_config.dual_stack, REMOTED_HTTPS_DUAL_STACK_YES);
    assert_string_equal(rm_config.bind_address, "0.0.0.0");
    // Copied verbatim, like every other https string: no getDefine involved (global_prefix is a
    // regular <remote><https> setting, not an internal option), so the strict will_return
    // ordering above is untouched.
    assert_string_equal(rm_config.global_prefix, "/wazuh-manager/");
    assert_string_equal(rm_config.certificate_path, "/etc/remoted-https/server.crt");
    assert_string_equal(rm_config.private_key_path, "/etc/remoted-https/server.key");
    assert_string_equal(rm_config.ca_path, "/etc/remoted-https/ca.crt");
    assert_string_equal(rm_config.ca_certificate_path, "/etc/remoted-https/listener-ca.crt");
    assert_string_equal(rm_config.ciphers, "HIGH:!ADH");
    assert_string_equal(rm_config.groups, "X25519:P-256");
    // cluster_name is populated by HandleSecure() itself, not this helper.
    assert_string_equal(rm_config.cluster_name, "");

    assert_true(rm_config.enrollment_enabled);
    assert_true(rm_config.enroll_use_password);
    assert_true(rm_config.enroll_use_source_ip);
    assert_true(rm_config.enroll_allow_higher_versions);
    assert_int_equal(rm_config.enroll_password_refresh_interval, 10);
    assert_int_equal(rm_config.authd_connect_timeout, 2);
    assert_int_equal(rm_config.authd_response_timeout, 0);
    assert_int_equal(rm_config.authd_max_queue_size, 256);
    assert_int_equal(rm_config.authd_worker_threads, 8);

    // The two rate fields cross verbatim, explicit 0 included, and rate_limit_set says they are
    // real values -- that flag is what stops a zeroed struct from reading as "unlimited" on the
    // module side. The bucket depth is not in the ABI: the module derives it from the rate.
    assert_int_equal(rm_config.rate_limit_set, 1);
    assert_int_equal(rm_config.enroll_rate_limit, 12);
    assert_int_equal(rm_config.cacerts_rate_limit, 0);
}

/* Tests remoted_module_control_config: the nine control_* options plus the two vd_scan_*
 * timeouts, in read order. */

static void queue_control_config_defines(int keepalive_throttle)
{
    will_return(__wrap_getDefine_Int_default, 1);     // control_groups_refresh_interval
    will_return(__wrap_getDefine_Int_default, 4);     // control_wdb_request_connections
    will_return(__wrap_getDefine_Int_default, 5000);  // control_wdb_roundtrip_deadline
    will_return(__wrap_getDefine_Int_default, 5000);  // control_wdb_request_deadline
    will_return(__wrap_getDefine_Int_default, 10000); // control_wdb_max_queue_size
    will_return(__wrap_getDefine_Int_default, 4);     // control_tm_concurrency
    will_return(__wrap_getDefine_Int_default, 2000);  // control_tm_deadline
    will_return(__wrap_getDefine_Int_default, 10000); // control_tm_max_queue_size
    will_return(__wrap_getDefine_Int_default, keepalive_throttle);
    will_return(__wrap_getDefine_Int_default, 5);     // vd_scan_read_timeout
    will_return(__wrap_getDefine_Int_default, 5);     // vd_scan_write_timeout
}

void test_remoted_module_control_config_warns_when_throttle_reaches_disconnection_time(void** state)
{
    (void) state;
    logr.global.agents_disconnection_time = 900;

    // 450 = exactly half: the smallest value the guard must catch (throttle + notify interval can
    // cross the threshold from here up).
    queue_control_config_defines(450);
    expect_string(__wrap__mwarn, formatted_msg,
                  "'remoted.control_keepalive_throttle' (450 s) is at or above half of <agents_disconnection_time> "
                  "(900 s): once the throttle plus the agent's notify interval crosses the threshold, agents that "
                  "are answering normally are marked disconnected. Keep it below half.");

    remoted_module_config_t rm_config;
    memset(&rm_config, 0, sizeof(rm_config));
    remoted_module_control_config(&rm_config);

    assert_int_equal(rm_config.keepalive_throttle_sec, 450);
    assert_int_equal(rm_config.vd_scan_read_timeout_sec, 5);
    assert_int_equal(rm_config.vd_scan_write_timeout_sec, 5);
}

void test_remoted_module_control_config_silent_below_disconnection_time(void** state)
{
    (void) state;
    logr.global.agents_disconnection_time = 900;

    // No expect_string for __wrap__mwarn: an unexpected warning fails the test. 449 sits just
    // under half of 900.
    queue_control_config_defines(449);

    remoted_module_config_t rm_config;
    memset(&rm_config, 0, sizeof(rm_config));
    remoted_module_control_config(&rm_config);

    assert_int_equal(rm_config.wdb_roundtrip_deadline_ms, 5000);
    assert_int_equal(rm_config.wdb_request_deadline_ms, 5000);
    assert_int_equal(rm_config.wdb_max_queue_size, 10000);
    assert_int_equal(rm_config.keepalive_throttle_sec, 449);
    assert_int_equal(rm_config.vd_scan_read_timeout_sec, 5);
    assert_int_equal(rm_config.vd_scan_write_timeout_sec, 5);
}

/* Tests w_remoted_validate_module_config: what `remoted -t` resolves of the module configuration,
 * ending with the HTTPS listener's TLS material loaded through the module (wrapped here; the loading
 * itself is pinned by remotedModule_test.cpp's RemotedModuleValidateTls cases). */

// Every getDefine_Int_default the builder makes, in its fixed order (same queue as the
// w_remoted_build_module_config test above), plus its `auth` section.
static void queue_validate_module_config_build(void)
{
    // http_*
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 30);
    will_return(__wrap_getDefine_Int_default, 2048);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 8192);
    will_return(__wrap_getDefine_Int_default, 64);
    will_return(__wrap_getDefine_Int_default, 4);
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 8192);
    will_return(__wrap_getDefine_Int_default, 65536); // http_stream_chunk_size
    will_return(__wrap_getDefine_Int_default, 1);     // http_content_encoding_enabled
    will_return(__wrap_getDefine_Int_default, 1);     // http_response_content_encoding_enabled
    // memory-management
    will_return(__wrap_getDefine_Int_default, 268435456);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 32);
    will_return(__wrap_getDefine_Int_default, 128);
    will_return(__wrap_getDefine_Int_default, 6);
    will_return(__wrap_getDefine_Int_default, 0);
    // downstream_*
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 5);
    will_return(__wrap_getDefine_Int_default, 5);
    will_return(__wrap_getDefine_Int_default, 20);
    will_return(__wrap_getDefine_Int_default, 20);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 10485760);
    // jwt_* / auth_*
    will_return(__wrap_getDefine_Int_default, 60);
    will_return(__wrap_getDefine_Int_default, 30);
    will_return(__wrap_getDefine_Int_default, 5242880);
    will_return(__wrap_getDefine_Int_default, 33554432);
    expect_engine_cap_read(1, 67108864); // analysisd.server_enriched_events_max_body_bytes

    expect_string(__wrap_w_mconf_section, section, "auth");
    will_return(__wrap_w_mconf_section, mock_auth_section(0, 1, 1, 1, 1));
    will_return(__wrap_getDefine_Int_default, 10);  // enroll_password_refresh_interval
    will_return(__wrap_getDefine_Int_default, 2);   // authd_connect_timeout
    will_return(__wrap_getDefine_Int_default, 0);   // authd_response_timeout
    will_return(__wrap_getDefine_Int_default, 256); // authd_max_queue_size
    will_return(__wrap_getDefine_Int_default, 8);   // authd_worker_threads
}

void test_w_remoted_validate_module_config_tls_loads(void** state)
{
    (void) state;
    logr.global.agents_disconnection_time = 900;

    queue_validate_module_config_build();
    queue_control_config_defines(60);
    will_return(__wrap_remoted_module_validate_tls, NULL);
    will_return(__wrap_remoted_module_validate_tls, 0);

    // No expect_string for __wrap__merror_exit: exiting here fails the test.
    w_remoted_validate_module_config();
}

void test_w_remoted_validate_module_config_tls_refused(void** state)
{
    (void) state;
    logr.global.agents_disconnection_time = 900;

    queue_validate_module_config_build();
    queue_control_config_defines(60);
    will_return(__wrap_remoted_module_validate_tls,
                "The configured TLS CA 'certs/remoted-key.pem' holds no certificate the listener can load (load_verify_file)");
    will_return(__wrap_remoted_module_validate_tls, -1);
    expect_string(__wrap__merror_exit, formatted_msg,
                  "Cannot start the HTTPS agent listener: The configured TLS CA 'certs/remoted-key.pem' holds no "
                  "certificate the listener can load (load_verify_file).");

    expect_assert_failure(w_remoted_validate_module_config());
}

/* Tests w_remoted_check_tls_files: the preflight that fails closed before remoted writes its PID file. The
 * five messages are pinned verbatim (the integration test test_https_cert_missing matches them in the log). */

#define TLS_FILES_TEST_CERT "/etc/wazuh-manager/certs/remoted.pem"
#define TLS_FILES_TEST_KEY "/etc/wazuh-manager/certs/remoted-key.pem"
#define TLS_FILES_TEST_HINT                                                                                  \
    " The pair is issued at installation and is never reissued at start: if the files are present, "      \
    "check that they are root:wazuh-manager and mode 0640, since remoted opens them after "               \
    "dropping privileges; otherwise provision remoted.pem, remoted-key.pem and root-ca.pem under "        \
    "/etc/wazuh-manager/certs (see 'Credentials' in the installation guide)."

static void tls_files_config(remoted_module_config_t *rm_config)
{
    memset(rm_config, 0, sizeof(*rm_config));
    snprintf(rm_config->certificate_path, sizeof(rm_config->certificate_path), "%s", TLS_FILES_TEST_CERT);
    snprintf(rm_config->private_key_path, sizeof(rm_config->private_key_path), "%s", TLS_FILES_TEST_KEY);
}

// Both files are probed with R_OK, certificate first, whatever the outcome of the first probe.
static void expect_tls_files_access(int certificate_result, int key_result)
{
    expect_string(__wrap_access, __name, TLS_FILES_TEST_CERT);
    expect_value(__wrap_access, __type, R_OK);
    will_return(__wrap_access, certificate_result);
    expect_string(__wrap_access, __name, TLS_FILES_TEST_KEY);
    expect_value(__wrap_access, __type, R_OK);
    will_return(__wrap_access, key_result);
}

// The CA certificate published on /cacerts is always probed last, R_OK too: only the cases that get
// past every earlier check reach it.
static void expect_tls_ca_certificate_access(const char *ca_certificate, int ca_certificate_result)
{
    expect_string(__wrap_access, __name, ca_certificate);
    expect_value(__wrap_access, __type, R_OK);
    will_return(__wrap_access, ca_certificate_result);
}

void test_w_remoted_check_tls_files_ok(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);

    // No expect_string for __wrap__merror_exit: exiting here fails the test. An empty
    // ca_certificate_path probes the module's default, never access("").
    expect_tls_files_access(0, 0);
    expect_tls_ca_certificate_access(REMOTED_MODULE_DEFAULT_CA_CERTIFICATE_PATH, 0);

    w_remoted_check_tls_files(&rm_config);
}

/* Tests w_remoted_check_tls_material: files that are readable but do not load stop remoted before the
 * PID file is written, with the message of the configuration test. */

void test_w_remoted_check_tls_material_loads(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);

    will_return(__wrap_remoted_module_validate_tls, NULL);
    will_return(__wrap_remoted_module_validate_tls, 0);

    // No expect_string for __wrap__merror_exit: exiting here fails the test.
    w_remoted_check_tls_material(&rm_config);
}

void test_w_remoted_check_tls_material_refused(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);

    will_return(__wrap_remoted_module_validate_tls,
                "The configured TLS private key '" TLS_FILES_TEST_KEY "' cannot be loaded (key values mismatch)");
    will_return(__wrap_remoted_module_validate_tls, -1);
    expect_string(__wrap__merror_exit, formatted_msg,
                  "Cannot start the HTTPS agent listener: The configured TLS private key '" TLS_FILES_TEST_KEY
                  "' cannot be loaded (key values mismatch).");

    expect_assert_failure(w_remoted_check_tls_material(&rm_config));
}

// Paths are taken as configured: an absolute host path is probed and reported verbatim, like a relative one.
void test_w_remoted_check_tls_files_absolute_paths(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    memset(&rm_config, 0, sizeof(rm_config));
    snprintf(rm_config.certificate_path, sizeof(rm_config.certificate_path), "%s", "/etc/pki/wazuh/remoted.pem");
    snprintf(rm_config.private_key_path, sizeof(rm_config.private_key_path), "%s", "/etc/pki/wazuh/remoted-key.pem");

    expect_string(__wrap_access, __name, "/etc/pki/wazuh/remoted.pem");
    expect_value(__wrap_access, __type, R_OK);
    will_return(__wrap_access, -1);
    expect_string(__wrap_access, __name, "/etc/pki/wazuh/remoted-key.pem");
    expect_value(__wrap_access, __type, R_OK);
    will_return(__wrap_access, 0);
    expect_string(__wrap__merror_exit, formatted_msg,
                  "Cannot start the HTTPS agent listener: the TLS certificate '/etc/pki/wazuh/remoted.pem' is missing "
                  "or unreadable by the service user." TLS_FILES_TEST_HINT);

    expect_assert_failure(w_remoted_check_tls_files(&rm_config));
}

void test_w_remoted_check_tls_files_cert_missing(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);

    expect_tls_files_access(-1, 0);
    expect_string(__wrap__merror_exit, formatted_msg,
                  "Cannot start the HTTPS agent listener: the TLS certificate '/etc/wazuh-manager/certs/remoted.pem' is missing or "
                  "unreadable by the service user." TLS_FILES_TEST_HINT);

    expect_assert_failure(w_remoted_check_tls_files(&rm_config));
}

void test_w_remoted_check_tls_files_key_missing(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);

    expect_tls_files_access(0, -1);
    expect_string(__wrap__merror_exit, formatted_msg,
                  "Cannot start the HTTPS agent listener: the TLS private key '/etc/wazuh-manager/certs/remoted-key.pem' is missing "
                  "or unreadable by the service user." TLS_FILES_TEST_HINT);

    expect_assert_failure(w_remoted_check_tls_files(&rm_config));
}

void test_w_remoted_check_tls_files_both_missing(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);

    expect_tls_files_access(-1, -1);
    expect_string(__wrap__merror_exit, formatted_msg,
                  "Cannot start the HTTPS agent listener: the TLS certificate '/etc/wazuh-manager/certs/remoted.pem' and private key "
                  "'/etc/wazuh-manager/certs/remoted-key.pem' are missing or unreadable by the service user." TLS_FILES_TEST_HINT);

    expect_assert_failure(w_remoted_check_tls_files(&rm_config));
}

// With client-certificate verification on, the CA is probed after the pair, R_OK too.
static void expect_tls_ca_access(const char *ca, int ca_result)
{
    expect_string(__wrap_access, __name, ca);
    expect_value(__wrap_access, __type, R_OK);
    will_return(__wrap_access, ca_result);
}

void test_w_remoted_check_tls_files_ca_explicit_unreadable(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);
    snprintf(rm_config.ca_path, sizeof(rm_config.ca_path), "%s", "etc/x.pem");
    rm_config.verification_mode = REMOTED_HTTPS_VERIFY_CERTIFICATE;

    expect_tls_files_access(0, 0);
    expect_tls_ca_access("etc/x.pem", -1);
    expect_string(__wrap__merror_exit, formatted_msg,
                  "Cannot start the HTTPS agent listener: the CA certificate 'etc/x.pem', which verifies agent "
                  "client certificates, is missing or unreadable by the service user. remote.https.verification_mode "
                  "requires it: if the file is present, check that it is readable by the service user, since "
                  "remoted opens it after dropping privileges; otherwise point remote.https.ca at the CA that "
                  "signs the agents' client certificates.");

    expect_assert_failure(w_remoted_check_tls_files(&rm_config));
}

void test_w_remoted_check_tls_files_ca_default_full(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);
    rm_config.verification_mode = REMOTED_HTTPS_VERIFY_FULL;

    // An empty ca_path probes the module's default, never access(""). No expect_string for
    // __wrap__merror_exit: exiting here fails the test.
    expect_tls_files_access(0, 0);
    expect_tls_ca_access(REMOTED_MODULE_DEFAULT_CA_PATH, 0);
    expect_tls_ca_certificate_access(REMOTED_MODULE_DEFAULT_CA_CERTIFICATE_PATH, 0);

    w_remoted_check_tls_files(&rm_config);
}

void test_w_remoted_check_tls_files_ca_none(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);
    rm_config.verification_mode = REMOTED_HTTPS_VERIFY_NONE;

    // The pair and the published CA certificate are probed, never the verification CA: a fourth
    // access() call would find no expectation and fail the test.
    expect_tls_files_access(0, 0);
    expect_tls_ca_certificate_access(REMOTED_MODULE_DEFAULT_CA_CERTIFICATE_PATH, 0);

    w_remoted_check_tls_files(&rm_config);
}

void test_w_remoted_check_tls_files_ca_unset(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);
    rm_config.verification_mode = REMOTED_HTTPS_VERIFY_UNSET;

    // UNSET resolves to no verification in the module, so the CA is not probed either; the published
    // CA certificate still is.
    expect_tls_files_access(0, 0);
    expect_tls_ca_certificate_access(REMOTED_MODULE_DEFAULT_CA_CERTIFICATE_PATH, 0);

    w_remoted_check_tls_files(&rm_config);
}

// The published CA certificate is required in every verification mode: 5.x agents bootstrap their
// trust from GET /cacerts. It is reported as configured.
void test_w_remoted_check_tls_files_ca_certificate_unreadable(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);
    snprintf(rm_config.ca_certificate_path, sizeof(rm_config.ca_certificate_path), "%s", "etc/certs/publish.pem");
    rm_config.verification_mode = REMOTED_HTTPS_VERIFY_NONE;

    expect_tls_files_access(0, 0);
    expect_tls_ca_certificate_access("etc/certs/publish.pem", -1);
    expect_string(__wrap__merror_exit, formatted_msg,
                  "Cannot start the HTTPS agent listener: the CA certificate 'etc/certs/publish.pem' that remoted "
                  "publishes on /cacerts for agent enrollment is missing or unreadable by the service user. If the "
                  "file is present, check that it is readable by the service user, since remoted opens it after "
                  "dropping privileges; otherwise provision it, or point remote.https.ca_certificate at the CA "
                  "certificate 5.x agents must trust (see 'Credentials' in the installation guide).");

    expect_assert_failure(w_remoted_check_tls_files(&rm_config));
}

// An explicit, readable ca_certificate_path is probed as configured, after the verification CA.
void test_w_remoted_check_tls_files_ca_certificate_ok(void** state)
{
    (void) state;
    remoted_module_config_t rm_config;
    tls_files_config(&rm_config);
    snprintf(rm_config.ca_certificate_path, sizeof(rm_config.ca_certificate_path), "%s", "/etc/pki/wazuh/ca.pem");
    rm_config.verification_mode = REMOTED_HTTPS_VERIFY_CERTIFICATE;

    // No expect_string for __wrap__merror_exit: exiting here fails the test.
    expect_tls_files_access(0, 0);
    expect_tls_ca_access(REMOTED_MODULE_DEFAULT_CA_PATH, 0);
    expect_tls_ca_certificate_access("/etc/pki/wazuh/ca.pem", 0);

    w_remoted_check_tls_files(&rm_config);
}

void test_w_remoted_build_module_config_null_https_strings_leave_buffers_empty(void** state)
{
    (void) state;
    remoted test_logr;
    memset(&test_logr, 0, sizeof(test_logr));
    test_logr.https.verification_mode = REMOTED_HTTPS_VERIFY_UNSET;
    // bind_addr/global_prefix/certificate/key/ca/ca_certificate/ciphers left NULL, as when <https> is
    // entirely absent. For global_prefix the empty buffer IS the compatibility contract: an upgraded conf
    // without the tag keeps serving unprefixed endpoints (the module resolves "" to "/").

    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 10);
    will_return(__wrap_getDefine_Int_default, 30);
    will_return(__wrap_getDefine_Int_default, 2048);
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 8192);
    will_return(__wrap_getDefine_Int_default, 64);
    will_return(__wrap_getDefine_Int_default, 4);
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 8192);
    will_return(__wrap_getDefine_Int_default, 65536); // http_stream_chunk_size
    will_return(__wrap_getDefine_Int_default, 1);      // http_content_encoding_enabled
    will_return(__wrap_getDefine_Int_default, 1);      // http_response_content_encoding_enabled
    will_return(__wrap_getDefine_Int_default, 268435456);
    will_return(__wrap_getDefine_Int_default, 512);
    will_return(__wrap_getDefine_Int_default, 32); // max_handshakes_per_source
    will_return(__wrap_getDefine_Int_default, 256);
    will_return(__wrap_getDefine_Int_default, 6); // max_requests_per_agent
    will_return(__wrap_getDefine_Int_default, 0); // max_inflight_bytes_per_agent (0 = half the budget)
    will_return(__wrap_getDefine_Int_default, 2);
    will_return(__wrap_getDefine_Int_default, 5);
    will_return(__wrap_getDefine_Int_default, 5);
    will_return(__wrap_getDefine_Int_default, 20); // downstream_stateful_response_timeout
    will_return(__wrap_getDefine_Int_default, 20); // downstream_stateful_retry_after
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 0);
    will_return(__wrap_getDefine_Int_default, 10485760);
    will_return(__wrap_getDefine_Int_default, 300);
    will_return(__wrap_getDefine_Int_default, 30);
    will_return(__wrap_getDefine_Int_default, 10485760);
    will_return(__wrap_getDefine_Int_default, 33554432); // auth_max_decoded_body_size
    expect_engine_cap_read(1, 67108864); // analysisd.server_enriched_events_max_body_bytes

    // remoted_enrollment_config(): no `auth` section available (document not loaded) --
    // enrollment_enabled must fail closed, not default to enabled.
    expect_string(__wrap_w_mconf_section, section, "auth");
    will_return(__wrap_w_mconf_section, NULL); // no `auth` section: fail closed
    will_return(__wrap_getDefine_Int_default, 10);  // enroll_password_refresh_interval
    will_return(__wrap_getDefine_Int_default, 2);   // authd_connect_timeout
    will_return(__wrap_getDefine_Int_default, 0);   // authd_response_timeout
    will_return(__wrap_getDefine_Int_default, 256); // authd_max_queue_size
    will_return(__wrap_getDefine_Int_default, 8);   // authd_worker_threads

    remoted_module_config_t rm_config;
    w_remoted_build_module_config(&test_logr, &rm_config);

    assert_int_equal(rm_config.port, 0);
    assert_int_equal(rm_config.verification_mode, REMOTED_HTTPS_VERIFY_UNSET);
    assert_int_equal(rm_config.dual_stack, REMOTED_HTTPS_DUAL_STACK_UNSET);
    assert_string_equal(rm_config.bind_address, "");
    assert_string_equal(rm_config.global_prefix, "");
    assert_string_equal(rm_config.certificate_path, "");
    assert_string_equal(rm_config.private_key_path, "");
    assert_string_equal(rm_config.ca_path, "");
    assert_string_equal(rm_config.ca_certificate_path, "");
    assert_string_equal(rm_config.ciphers, "");
    assert_string_equal(rm_config.groups, "");

    assert_false(rm_config.enrollment_enabled);
}

/* canonical_agent_id: the spelling the manager gives every agent id, zero-padded to three digits */

void test_canonical_agent_id_pads_and_keeps_wide_ids(void **state) {
    const char *in[]  = {"0", "0000000000", "1", "001", "0001", "1000", "4294967295"};
    const char *out[] = {"000", "000", "001", "001", "001", "1000", "4294967295"};
    char buf[16];

    for (size_t i = 0; i < sizeof(in) / sizeof(in[0]); i++) {
        assert_int_equal(canonical_agent_id(in[i], buf, sizeof(buf)), 0);
        assert_string_equal(buf, out[i]);
    }
}

void test_canonical_agent_id_rejects_what_is_not_an_agent_id(void **state) {
    const char *in[] = {"", "abc", "12x", "-1", "12345678901", "4294967296"};
    char buf[16];

    for (size_t i = 0; i < sizeof(in) / sizeof(in[0]); i++) {
        assert_int_equal(canonical_agent_id(in[i], buf, sizeof(buf)), -1);
    }
    assert_int_equal(canonical_agent_id(NULL, buf, sizeof(buf)), -1);
    assert_int_equal(canonical_agent_id("1", NULL, sizeof(buf)), -1);
    assert_int_equal(canonical_agent_id("1", buf, 0), -1);
    assert_int_equal(canonical_agent_id("1", buf, 3), -1);
    assert_int_equal(canonical_agent_id("1", buf, 4), 0);
    assert_string_equal(buf, "001");
}

/* append_header: the H line names the agent with its canonical id */

void test_append_header_writes_canonical_id(void **state) {
    dispatch_ctx_t ctx = {.agent_id = "7"};
    bulk_init(&ctx.bulk, 256);

    expect_string(__wrap_agent_meta_snapshot_str, agent_id_str, "7");
    expect_any(__wrap_agent_meta_snapshot_str, out);
    will_return(__wrap_agent_meta_snapshot_str, -1); // no metadata: the id alone

    assert_int_equal(append_header(&ctx), 0);
    assert_string_equal(ctx.canonical_id, "007");
    assert_int_equal(ctx.drop, 0);
    // The bulk is a length-delimited buffer, not a C string: assert on a terminated copy.
    char *line = strndup(ctx.bulk.buf, ctx.bulk.len);
    assert_non_null(line);
    assert_true(strncmp(line, "H {", 3) == 0);
    assert_non_null(strstr(line, "\"id\":\"007\""));
    assert_null(strstr(line, "\"id\":\"7\""));
    free(line);

    bulk_free(&ctx.bulk);
}

void test_append_header_marks_non_numeric_id_for_drop(void **state) {
    dispatch_ctx_t ctx = {.agent_id = "x1"};
    bulk_init(&ctx.bulk, 256);

    atomic_store(&s_last_invalid_id_warn, 0);
    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, 1000);
    expect_string(__wrap__mwarn, formatted_msg, "Discarding events of agent 'x1': its id is not a valid agent id.");

    assert_int_equal(append_header(&ctx), -1);
    assert_int_equal(ctx.drop, 1);
    assert_int_equal(ctx.bulk.len, 0);

    bulk_free(&ctx.bulk);
}

void test_invalid_agent_batches_are_dropped_with_throttled_warnings(void **state) {
    const time_t times[] = {1000, 1089, 1090};
    atomic_store(&s_last_invalid_id_warn, 0);

    for (size_t i = 0; i < sizeof(times) / sizeof(times[0]); i++) {
        dispatch_ctx_t ctx = {.agent_id = "x1"};
        bulk_init(&ctx.bulk, 256);
        expect_value(__wrap_time, time, 0);
        will_return(__wrap_time, times[i]);
        if (i != 1) {
            expect_string(__wrap__mwarn, formatted_msg,
                          "Discarding events of agent 'x1': its id is not a valid agent id.");
        }
        for (size_t j = 0; j < 2; j++) {
            evt_item_t *event = calloc(1, sizeof(*event));
            assert_non_null(event);
            event->raw = strdup("test event");
            assert_non_null(event->raw);
            event->len = strlen(event->raw);
            expect_function_call(__wrap_rem_inc_recv_events_failed);
            rr_collect_one(event, &ctx);
        }
        assert_int_equal(ctx.drop, 1);
        assert_int_equal(ctx.bulk.len, 0);
        bulk_free(&ctx.bulk);
    }
    atomic_store(&s_last_invalid_id_warn, 0);
}

/* set_batch_identity: the reused client starts each batch from its own headers, plus the agent's */

void test_batch_without_agent_identity_is_dropped(void **state) {
    dispatch_ctx_t ctx = {0};
    bulk_init(&ctx.bulk, 256);
    evt_item_t *event = calloc(1, sizeof(*event));
    assert_non_null(event);
    event->raw = strdup("test event");
    assert_non_null(event->raw);
    event->len = strlen(event->raw);

    expect_string(__wrap__mwarn, formatted_msg, "Unable to append header for agent '?'");
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    rr_collect_one(event, &ctx);
    assert_int_equal(ctx.drop, 1);
    assert_int_equal(ctx.header_added, 0);
    assert_int_equal(ctx.bulk.len, 0);
    bulk_free(&ctx.bulk);
}

void test_set_batch_identity_resets_then_adds_the_header(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 0);
    expect_function_call(__wrap_uhttp_client_add_header);
    expect_string(__wrap_uhttp_client_add_header, header_line, "X-Wazuh-Agent-Id: 042");
    will_return(__wrap_uhttp_client_add_header, 0);

    assert_int_equal(set_batch_identity(cli, "042"), 0);
}

void test_set_batch_identity_reports_a_header_failure(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 0);
    expect_function_call(__wrap_uhttp_client_add_header);
    expect_string(__wrap_uhttp_client_add_header, header_line, "X-Wazuh-Agent-Id: 042");
    will_return(__wrap_uhttp_client_add_header, 1);

    assert_int_equal(set_batch_identity(cli, "042"), -1);
}

void test_set_batch_identity_resets_between_agents(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;
    const char *ids[] = {"001", "042"};
    const char *headers[] = {"X-Wazuh-Agent-Id: 001", "X-Wazuh-Agent-Id: 042"};
    for (size_t i = 0; i < 2; i++) {
        expect_function_call(__wrap_uhttp_client_reset_headers);
        will_return(__wrap_uhttp_client_reset_headers, 0);
        expect_function_call(__wrap_uhttp_client_add_header);
        expect_string(__wrap_uhttp_client_add_header, header_line, headers[i]);
        will_return(__wrap_uhttp_client_add_header, 0);
        assert_int_equal(set_batch_identity(cli, ids[i]), 0);
    }
}

void test_set_batch_identity_reports_a_reset_failure(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 1);

    assert_int_equal(set_batch_identity(cli, "042"), -1);
}

/* flush_batch: a batch is sent only with its identity header; otherwise it is discarded and counted */

static void fill_batch(dispatch_ctx_t *ctx, size_t events) {
    bulk_init(&ctx->bulk, 256);
    bulk_append_fmt(&ctx->bulk, "H {\"wazuh\":{\"agent\":{\"id\":\"007\"}}}\n");
    for (size_t i = 0; i < events; i++) {
        bulk_append_fmt(&ctx->bulk, "E event %zu\n", i);
    }
    ctx->events = events;
    snprintf(ctx->canonical_id, sizeof(ctx->canonical_id), "%s", "007");
}

void test_flush_batch_sends_after_setting_the_identity_header(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;
    dispatch_ctx_t ctx = {.agent_id = "7"};
    uhttp_result_t res = {0};
    fill_batch(&ctx, 2);

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 0);
    expect_function_call(__wrap_uhttp_client_add_header);
    expect_string(__wrap_uhttp_client_add_header, header_line, "X-Wazuh-Agent-Id: 007");
    will_return(__wrap_uhttp_client_add_header, 0);
    will_return(__wrap_uhttp_post, NULL);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    assert_int_equal(flush_batch(cli, &ctx, &res), 0);
    assert_int_equal(res.http_status, 200);
    assert_int_equal(ctx.drop, 0);

    bulk_free(&ctx.bulk);
}

void test_flush_batch_discards_and_counts_when_the_header_fails(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;
    dispatch_ctx_t ctx = {.agent_id = "7"};
    uhttp_result_t res = {0};
    fill_batch(&ctx, 3);
    atomic_store(&s_last_identity_header_warn, 0);

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 0);
    expect_function_call(__wrap_uhttp_client_add_header);
    expect_string(__wrap_uhttp_client_add_header, header_line, "X-Wazuh-Agent-Id: 007");
    will_return(__wrap_uhttp_client_add_header, 1);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, 1000);
    expect_string(__wrap__mwarn, formatted_msg, "Discarding a batch of agent '7': unable to set its identity header.");
    // No uhttp_post is queued: a call would fail the test.

    assert_int_equal(flush_batch(cli, &ctx, &res), 0);
    assert_int_equal(ctx.drop, 1);

    bulk_free(&ctx.bulk);
}

void test_flush_batch_skips_a_dropped_batch(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;
    dispatch_ctx_t ctx = {.agent_id = "x1", .drop = 1};
    uhttp_result_t res = {0};
    bulk_init(&ctx.bulk, 64);
    bulk_append_fmt(&ctx.bulk, "E stray\n");

    // No header call and no post are queued: any of them would fail the test.
    assert_int_equal(flush_batch(cli, &ctx, &res), 0);

    bulk_free(&ctx.bulk);
}

/* split_full_batch: a turn with more events than the engine accepts in one batch is sent in several */

void test_split_full_batch_sends_and_starts_a_new_batch(void **state) {
    dispatch_ctx_t ctx = {.agent_id = "7", .cli = (uhttp_client_t *)0x1, .max_events = 2};
    fill_batch(&ctx, 2);
    ctx.header_added = 1;

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 0);
    expect_function_call(__wrap_uhttp_client_add_header);
    expect_string(__wrap_uhttp_client_add_header, header_line, "X-Wazuh-Agent-Id: 007");
    will_return(__wrap_uhttp_client_add_header, 0);
    will_return(__wrap_uhttp_post, NULL);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    split_full_batch(&ctx);

    assert_int_equal(ctx.batches_sent, 1);
    assert_int_equal(ctx.bulk.len, 0);
    assert_int_equal(ctx.header_added, 0);
    assert_int_equal(ctx.events, 0);
    assert_int_equal(ctx.drop, 0);
    assert_int_equal(ctx.split_rc, 0);
    // The turn reached the engine although nothing is left to send.
    assert_true(batch_was_sent(&ctx));

    bulk_free(&ctx.bulk);
}

void test_split_full_batch_leaves_a_batch_below_the_cap(void **state) {
    dispatch_ctx_t ctx = {.agent_id = "7", .cli = (uhttp_client_t *)0x1, .max_events = 3};
    fill_batch(&ctx, 2);
    const size_t len = ctx.bulk.len;

    split_full_batch(&ctx);

    assert_int_equal(ctx.batches_sent, 0);
    assert_int_equal(ctx.bulk.len, len);
    assert_int_equal(ctx.events, 2);

    bulk_free(&ctx.bulk);
}

void test_split_full_batch_never_splits_without_a_cap_or_a_client(void **state) {
    dispatch_ctx_t no_cap = {.agent_id = "7", .cli = (uhttp_client_t *)0x1};
    fill_batch(&no_cap, 2);
    split_full_batch(&no_cap);
    assert_int_equal(no_cap.batches_sent, 0);
    assert_int_equal(no_cap.events, 2);
    bulk_free(&no_cap.bulk);

    dispatch_ctx_t no_client = {.agent_id = "7", .max_events = 1};
    fill_batch(&no_client, 2);
    split_full_batch(&no_client);
    assert_int_equal(no_client.batches_sent, 0);
    assert_int_equal(no_client.events, 2);
    bulk_free(&no_client.bulk);
}

void test_split_full_batch_drops_the_rest_of_the_turn_when_the_post_fails(void **state) {
    dispatch_ctx_t ctx = {.agent_id = "7", .cli = (uhttp_client_t *)0x1, .max_events = 2};
    fill_batch(&ctx, 2);

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 0);
    expect_function_call(__wrap_uhttp_client_add_header);
    expect_string(__wrap_uhttp_client_add_header, header_line, "X-Wazuh-Agent-Id: 007");
    will_return(__wrap_uhttp_client_add_header, 0);
    will_return(__wrap_uhttp_post, NULL);
    will_return(__wrap_uhttp_post, 7);
    will_return(__wrap_uhttp_post, 0);

    split_full_batch(&ctx);

    assert_int_equal(ctx.split_rc, 7);
    assert_int_equal(ctx.drop, 1);
    assert_int_equal(ctx.batches_sent, 0);
    assert_false(batch_was_sent(&ctx));

    // The events that follow in the turn are not sent: each is counted as failed and added to the drop
    // report (inside its window here, so no line yet).
    const time_t last = atomic_load(&s_engine_drop_log.last);
    const size_t pending = atomic_load(&s_engine_drop_log.pending);
    const time_t since = atomic_load(&s_engine_drop_log.since);
    atomic_store(&s_engine_drop_log.last, 1000);
    atomic_store(&s_engine_drop_log.pending, 0);
    atomic_store(&s_engine_drop_log.since, 0);

    for (size_t i = 0; i < 3; i++) {
        evt_item_t *event = calloc(1, sizeof(*event));
        assert_non_null(event);
        event->raw = strdup("test event");
        assert_non_null(event->raw);
        event->len = strlen(event->raw);
        expect_value(__wrap_time, time, NULL);
        will_return(__wrap_time, 1010);
        expect_function_call(__wrap_rem_inc_recv_events_failed);
        rr_collect_one(event, &ctx);
    }
    assert_int_equal(atomic_load(&s_engine_drop_log.pending), 3);

    // With the batch that failed, the whole turn is in the report.
    for (size_t i = 0; i < 2; i++) {
        expect_value(__wrap_time, time, NULL);
        will_return(__wrap_time, 1010);
        expect_function_call(__wrap_rem_inc_recv_events_failed);
    }
    count_failed_batch(&ctx);
    assert_int_equal(atomic_load(&s_engine_drop_log.pending), 5);

    atomic_store(&s_engine_drop_log.last, last);
    atomic_store(&s_engine_drop_log.pending, pending);
    atomic_store(&s_engine_drop_log.since, since);
    bulk_free(&ctx.bulk);
}

/* batch_was_sent: after flush_batch, only a batch that reached uhttp_post counts as an engine answer */

void test_batch_was_sent_is_false_for_an_empty_batch(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;
    dispatch_ctx_t ctx = {.agent_id = "7"};
    uhttp_result_t res = {0};
    bulk_init(&ctx.bulk, 64);
    assert_int_equal(ctx.bulk.len, 0);

    // No header call and no post are queued: any of them would fail the test.
    assert_int_equal(flush_batch(cli, &ctx, &res), 0);
    assert_false(batch_was_sent(&ctx));

    bulk_free(&ctx.bulk);
}

void test_batch_was_sent_is_false_for_a_dropped_batch(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;
    dispatch_ctx_t ctx = {.agent_id = "x1", .drop = 1};
    uhttp_result_t res = {0};
    bulk_init(&ctx.bulk, 64);
    bulk_append_fmt(&ctx.bulk, "E stray\n");
    assert_true(ctx.bulk.len > 0);

    // No header call and no post are queued: any of them would fail the test.
    assert_int_equal(flush_batch(cli, &ctx, &res), 0);
    assert_false(batch_was_sent(&ctx));

    bulk_free(&ctx.bulk);
}

void test_batch_was_sent_is_false_when_the_identity_header_fails(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;
    dispatch_ctx_t ctx = {.agent_id = "7"};
    uhttp_result_t res = {0};
    fill_batch(&ctx, 3);
    atomic_store(&s_last_identity_header_warn, 0);

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 0);
    expect_function_call(__wrap_uhttp_client_add_header);
    expect_string(__wrap_uhttp_client_add_header, header_line, "X-Wazuh-Agent-Id: 007");
    will_return(__wrap_uhttp_client_add_header, 1);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    expect_value(__wrap_time, time, 0);
    will_return(__wrap_time, 1000);
    expect_string(__wrap__mwarn, formatted_msg, "Discarding a batch of agent '7': unable to set its identity header.");
    // No uhttp_post is queued: a call would fail the test.

    assert_int_equal(flush_batch(cli, &ctx, &res), 0);
    assert_false(batch_was_sent(&ctx));

    bulk_free(&ctx.bulk);
}

void test_batch_was_sent_is_true_after_a_post(void **state) {
    uhttp_client_t *cli = (uhttp_client_t *)0x1;
    dispatch_ctx_t ctx = {.agent_id = "7"};
    uhttp_result_t res = {0};
    fill_batch(&ctx, 2);

    expect_function_call(__wrap_uhttp_client_reset_headers);
    will_return(__wrap_uhttp_client_reset_headers, 0);
    expect_function_call(__wrap_uhttp_client_add_header);
    expect_string(__wrap_uhttp_client_add_header, header_line, "X-Wazuh-Agent-Id: 007");
    will_return(__wrap_uhttp_client_add_header, 0);
    will_return(__wrap_uhttp_post, NULL);
    will_return(__wrap_uhttp_post, 0);
    will_return(__wrap_uhttp_post, 200);

    assert_int_equal(flush_batch(cli, &ctx, &res), 0);
    assert_int_equal(res.http_status, 200);
    assert_true(batch_was_sent(&ctx));

    bulk_free(&ctx.bulk);
}

/* note_engine_answer: only a batch that was sent ends the outage and reports the pending drops */

typedef struct {
    time_t last;
    size_t pending;
    time_t since;
} engine_drop_log_snapshot_t;

static engine_drop_log_snapshot_t save_engine_drop_log(void) {
    engine_drop_log_snapshot_t snap = {
        .last = atomic_load(&s_engine_drop_log.last),
        .pending = atomic_load(&s_engine_drop_log.pending),
        .since = atomic_load(&s_engine_drop_log.since),
    };
    return snap;
}

static void restore_engine_drop_log(const engine_drop_log_snapshot_t *snap) {
    atomic_store(&s_engine_drop_log.last, snap->last);
    atomic_store(&s_engine_drop_log.pending, snap->pending);
    atomic_store(&s_engine_drop_log.since, snap->since);
}

/* Two drops inside the warning window (opened at 1000): counted, no line yet (pending 2, since 1010). */
static void leave_two_engine_drops_pending(void) {
    atomic_store(&s_engine_drop_log.last, 1000);
    atomic_store(&s_engine_drop_log.pending, 0);
    atomic_store(&s_engine_drop_log.since, 0);

    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1010);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 1"), NULL);

    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1020);
    expect_function_call(__wrap_rem_inc_recv_events_failed);
    drop_consumer(new_evt_item("event 2"), NULL);
}

/* A sent batch after an ignored one: the drops are still there, all of them, with their period. */
static void expect_the_pending_drops_are_still_reported(void) {
    dispatch_ctx_t sent = {.agent_id = "7"};
    bool engine_offline = true;
    bulk_init(&sent.bulk, 64);
    bulk_append_fmt(&sent.bulk, "E event\n");

    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1030);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Dropped 2 event(s) in the last 20 s: unable to connect with analysisd.");
    note_engine_answer(&sent, &engine_offline);
    assert_false(engine_offline);

    bulk_free(&sent.bulk);
}

void test_note_engine_answer_ignores_a_dropped_batch(void **state) {
    engine_drop_log_snapshot_t snap = save_engine_drop_log();
    leave_two_engine_drops_pending();

    dispatch_ctx_t ctx = {.agent_id = "x1", .drop = 1};
    bool engine_offline = true;
    bulk_init(&ctx.bulk, 64);
    bulk_append_fmt(&ctx.bulk, "E stray\n");
    assert_true(ctx.bulk.len > 0);

    // No time and no mwarn are queued: a report would fail the test.
    note_engine_answer(&ctx, &engine_offline);
    assert_true(engine_offline);
    assert_int_equal(atomic_load(&s_engine_drop_log.pending), 2);

    bulk_free(&ctx.bulk);
    expect_the_pending_drops_are_still_reported();
    restore_engine_drop_log(&snap);
}

void test_note_engine_answer_ignores_an_empty_batch(void **state) {
    engine_drop_log_snapshot_t snap = save_engine_drop_log();
    leave_two_engine_drops_pending();

    dispatch_ctx_t ctx = {.agent_id = "7"};
    bool engine_offline = true;
    bulk_init(&ctx.bulk, 64);
    assert_int_equal(ctx.bulk.len, 0);

    // No time and no mwarn are queued: a report would fail the test.
    note_engine_answer(&ctx, &engine_offline);
    assert_true(engine_offline);
    assert_int_equal(atomic_load(&s_engine_drop_log.pending), 2);

    bulk_free(&ctx.bulk);
    expect_the_pending_drops_are_still_reported();
    restore_engine_drop_log(&snap);
}

void test_note_engine_answer_recovers_after_a_posted_batch(void **state) {
    engine_drop_log_snapshot_t snap = save_engine_drop_log();
    leave_two_engine_drops_pending();

    dispatch_ctx_t ctx = {.agent_id = "7"};
    bool engine_offline = true;
    bulk_init(&ctx.bulk, 64);
    bulk_append_fmt(&ctx.bulk, "E event\n");

    expect_value(__wrap_time, time, NULL);
    will_return(__wrap_time, 1030);
    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Dropped 2 event(s) in the last 20 s: unable to connect with analysisd.");
    note_engine_answer(&ctx, &engine_offline);
    assert_false(engine_offline);
    assert_int_equal(atomic_load(&s_engine_drop_log.pending), 0);

    // Nothing left to report: a second answer is silent (no time and no mwarn are queued)
    note_engine_answer(&ctx, &engine_offline);
    assert_false(engine_offline);

    bulk_free(&ctx.bulk);
    restore_engine_drop_log(&snap);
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
        cmocka_unit_test(test_HandleSecureMessage_stale_frame_does_not_take_over),
        cmocka_unit_test(test_HandleSecureMessage_different_sock_2),
        cmocka_unit_test(test_HandleSecureMessage_conflict_first_seen),
        cmocka_unit_test(test_HandleSecureMessage_conflict_persists),
        cmocka_unit_test(test_HandleSecureMessage_conflict_warning_is_throttled),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock),
        cmocka_unit_test(test_HandleSecureMessage_close_unproven_sock),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_2),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_disabled),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_disabled_2),
        cmocka_unit_test(test_HandleSecureMessage_idle_sock_kept_on_empty_frame),
        cmocka_unit_test(test_HandleSecureMessage_idle_sock_kept_on_decrypt_fail),
        cmocka_unit_test(test_HandleSecureMessage_active_sock_decrypt_fail_no_key_in_use_warning),
        cmocka_unit_test(test_HandleSecureMessage_active_sock_decrypt_fail_records_no_conflict),
        cmocka_unit_test(test_HandleSecureMessage_udp_decrypt_fail),
        cmocka_unit_test(test_HandleSecureMessage_close_idle_sock_control_msg_succes),
        cmocka_unit_test(test_HandleSecureMessage_close_same_sock),
        cmocka_unit_test(test_HandleSecureMessage_event_frame_binds_the_session),
        cmocka_unit_test(test_HandleSecureMessage_event_frame_of_a_closed_connection_binds_nothing),
        cmocka_unit_test(test_close_agent_sock_leaves_a_socket_that_changed_hands),
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_already_closed),
        cmocka_unit_test(test_HandleSecureMessage_close_same_sock_2),
        cmocka_unit_test(test_HandleSecureMessage_upgrade_ack_success_forwarded),
        cmocka_unit_test(test_HandleSecureMessage_upgrade_ack_missing_dependency_forwarded),
        cmocka_unit_test(test_HandleSecureMessage_upgrade_ack_failed_forwarded),
        cmocka_unit_test(test_HandleSecureMessage_upgrade_ack_enqueued_counted_as_event),
        cmocka_unit_test(test_discard_legacy_agent_message_upgrade_ack_returns_false),
        cmocka_unit_test(test_discard_legacy_agent_message_upgrade_ack_malformed_not_counted),
        cmocka_unit_test(test_HandleSecureMessage_event_enqueue_failed),
        cmocka_unit_test(test_HandleSecureMessage_discard_dbsync_message),
        cmocka_unit_test(test_HandleSecureMessage_event_without_trailing_null),
        cmocka_unit_test(test_HandleSecureMessage_event_enqueue_success),
        cmocka_unit_test(test_HandleSecureMessage_event_with_trailing_null),
        cmocka_unit_test(test_HandleSecureMessage_discard_legacy_stateful_sync),
        // Tests handle_new_tcp_connection
        cmocka_unit_test_setup_teardown(test_handle_new_tcp_connection_success, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(test_handle_new_tcp_connection_wnotify_fail, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(test_handle_new_tcp_connection_socket_fail, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_socket_fail_err, setup_new_tcp, teardown_new_tcp),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_refused_at_unauthenticated_cap, setup_new_tcp, teardown_new_tcp),
        // Tests the descriptor reserve and the legacy TCP listener pause
        cmocka_unit_test_setup_teardown(test_rem_set_descriptor_reserve_default, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_rem_set_descriptor_reserve_small_limit, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_rem_set_descriptor_reserve_capped_at_half_the_limit, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_rem_set_descriptor_reserve_unknown_limit, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_closed_at_descriptor_ceiling, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_below_descriptor_ceiling, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_ceiling_refusal_within_window_not_reported, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_ceiling_refusal_reported_when_clock_steps_back, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_reap_unauthenticated_connections_reports_pending_ceiling_refusals, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_emfile_pauses_listener, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_enfile_pauses_listener, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_emfile_report_is_throttled, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_emfile_delete_fails, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_emfile_reported_when_clock_steps_back, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_reports_recovery_after_pause, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(test_handle_new_tcp_connection_recovery_report_clamps_negative_duration,
                                        setup_descriptor,
                                        teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_recovery_report_is_throttled, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_recovery_reported_before_ceiling_refusal, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_reap_unauthenticated_connections_resumes_paused_listener, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_reap_unauthenticated_connections_retries_listener_until_added, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_reap_unauthenticated_connections_listener_already_registered, setup_descriptor, teardown_descriptor),
        cmocka_unit_test_setup_teardown(
            test_reap_unauthenticated_connections_reports_pending_accept_failures, setup_descriptor, teardown_descriptor),
        // Tests reap_unauthenticated_connections
        cmocka_unit_test(test_reap_unauthenticated_connections_closes_expired),
        cmocka_unit_test(test_reap_unauthenticated_connections_none_expired),
        cmocka_unit_test(test_reap_unauthenticated_connections_reports_pending_refusals),
        cmocka_unit_test_setup_teardown(
            test_handle_new_tcp_connection_refusal_within_window_not_reported, setup_new_tcp, teardown_new_tcp),
        // Tests _close_sock
        cmocka_unit_test(test_close_sock_released_slots_decrement_tcp),
        cmocka_unit_test(test_close_sock_ebadf_leaves_slots_alone),
        // Tests rem_check_unauthenticated_cap
        cmocka_unit_test(test_rem_check_unauthenticated_cap_within_limit),
        cmocka_unit_test(test_rem_check_unauthenticated_cap_above_half_warns),
        // Tests HandleSecureMessage #ping
        cmocka_unit_test(test_HandleSecureMessage_ping_tcp_reply_queued),
        cmocka_unit_test(test_HandleSecureMessage_ping_tcp_peer_not_reading),
        cmocka_unit_test(test_HandleSecureMessage_ping_tcp_socket_gone),
        cmocka_unit_test(test_HandleSecureMessage_ping_udp),
        cmocka_unit_test(test_HandleSecureMessage_ping_udp_send_fails),
        // Tests the throttled rejections of unauthenticated legacy frames
        cmocka_unit_test(test_rem_log_rejected_frame_throttles_per_reason),
        cmocka_unit_test(test_rem_log_rejected_frame_summary_has_one_full_stop),
        // Tests the throttled warning for events dropped while the engine is unreachable
        cmocka_unit_test(test_drop_consumer_throttles_warning),
        cmocka_unit_test(test_HandleSecureMessage_unregistered_id_names_no_agent),
        cmocka_unit_test(test_HandleSecureMessage_unregistered_id_closes_tcp_connection),
        cmocka_unit_test(test_HandleSecureMessage_unterminated_id_header),
        // Tests send_control_ack
        cmocka_unit_test(test_send_control_ack_queued),
        cmocka_unit_test(test_send_control_ack_agent_not_reading),
        cmocka_unit_test(test_send_control_ack_not_sent),
        // Tests handle_incoming_data_from_udp_socket
        cmocka_unit_test(test_handle_incoming_data_from_udp_socket_0),
        cmocka_unit_test(test_handle_incoming_data_from_udp_socket_success),
        // Tests handle_incoming_data_from_tcp_socket
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_too_big_message),
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_case_0),
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_case_1),
        cmocka_unit_test(test_handle_incoming_data_from_tcp_socket_success),
        // Tests handle_outgoing_data_to_tcp_socket
        cmocka_unit_test(test_handle_outgoing_data_to_tcp_socket_case_1_EAGAIN),
        cmocka_unit_test(test_handle_outgoing_data_to_tcp_socket_case_1_EPIPE),
        cmocka_unit_test(test_handle_outgoing_data_to_tcp_socket_success),
        // Tests remoted_module_https_config
        cmocka_unit_test(test_w_remoted_check_body_caps),
        cmocka_unit_test(test_remoted_module_https_config_defaults),
        cmocka_unit_test(test_remoted_module_https_config_custom_values),
        cmocka_unit_test(test_remoted_module_https_config_decoded_cap_below_wire_cap),
        cmocka_unit_test(test_remoted_module_https_config_decoded_cap_above_engine_cap),
        cmocka_unit_test(test_remoted_module_https_config_engine_cap_absent_uses_the_engine_default),
        cmocka_unit_test(test_remoted_module_https_config_engine_cap_invalid_is_reported_and_skipped),
        cmocka_unit_test(test_remoted_module_https_config_wire_cap_above_engine_cap),
        // Tests remoted_enrollment_config
        cmocka_unit_test(test_remoted_enrollment_config_enabled_and_flags_passed_through),
        cmocka_unit_test(test_remoted_enrollment_config_authd_disabled_wins),
        cmocka_unit_test(test_remoted_enrollment_config_remote_enrollment_off),
        cmocka_unit_test(test_remoted_enrollment_config_read_config_fails_closed),
        // Tests w_remoted_build_module_config
        cmocka_unit_test(test_w_remoted_build_module_config_all_fields_populated),
        cmocka_unit_test(test_w_remoted_build_module_config_null_https_strings_leave_buffers_empty),
        // Tests remoted_module_control_config
        cmocka_unit_test(test_remoted_module_control_config_warns_when_throttle_reaches_disconnection_time),
        cmocka_unit_test(test_remoted_module_control_config_silent_below_disconnection_time),
        // Tests w_remoted_validate_module_config
        cmocka_unit_test(test_w_remoted_validate_module_config_tls_loads),
        cmocka_unit_test(test_w_remoted_validate_module_config_tls_refused),
        cmocka_unit_test(test_w_remoted_check_tls_material_loads),
        cmocka_unit_test(test_w_remoted_check_tls_material_refused),
        // Tests w_remoted_check_tls_files
        cmocka_unit_test(test_w_remoted_check_tls_files_ok),
        cmocka_unit_test(test_w_remoted_check_tls_files_cert_missing),
        cmocka_unit_test(test_w_remoted_check_tls_files_key_missing),
        cmocka_unit_test(test_w_remoted_check_tls_files_both_missing),
        cmocka_unit_test(test_w_remoted_check_tls_files_ca_explicit_unreadable),
        cmocka_unit_test(test_w_remoted_check_tls_files_ca_default_full),
        cmocka_unit_test(test_w_remoted_check_tls_files_ca_none),
        cmocka_unit_test(test_w_remoted_check_tls_files_ca_unset),
        cmocka_unit_test(test_w_remoted_check_tls_files_ca_certificate_unreadable),
        cmocka_unit_test(test_w_remoted_check_tls_files_ca_certificate_ok),
        cmocka_unit_test(test_w_remoted_check_tls_files_absolute_paths),
        cmocka_unit_test(test_canonical_agent_id_pads_and_keeps_wide_ids),
        cmocka_unit_test(test_canonical_agent_id_rejects_what_is_not_an_agent_id),
        cmocka_unit_test(test_append_header_writes_canonical_id),
        cmocka_unit_test(test_append_header_marks_non_numeric_id_for_drop),
        cmocka_unit_test(test_invalid_agent_batches_are_dropped_with_throttled_warnings),
        cmocka_unit_test(test_batch_without_agent_identity_is_dropped),
        cmocka_unit_test(test_set_batch_identity_resets_then_adds_the_header),
        cmocka_unit_test(test_set_batch_identity_resets_between_agents),
        cmocka_unit_test(test_set_batch_identity_reports_a_header_failure),
        cmocka_unit_test(test_set_batch_identity_reports_a_reset_failure),
        cmocka_unit_test(test_flush_batch_sends_after_setting_the_identity_header),
        cmocka_unit_test(test_flush_batch_discards_and_counts_when_the_header_fails),
        cmocka_unit_test(test_flush_batch_skips_a_dropped_batch),
        cmocka_unit_test(test_split_full_batch_sends_and_starts_a_new_batch),
        cmocka_unit_test(test_split_full_batch_leaves_a_batch_below_the_cap),
        cmocka_unit_test(test_split_full_batch_never_splits_without_a_cap_or_a_client),
        cmocka_unit_test(test_split_full_batch_drops_the_rest_of_the_turn_when_the_post_fails),
        // Tests batch_was_sent
        cmocka_unit_test(test_batch_was_sent_is_false_for_an_empty_batch),
        cmocka_unit_test(test_batch_was_sent_is_false_for_a_dropped_batch),
        cmocka_unit_test(test_batch_was_sent_is_false_when_the_identity_header_fails),
        cmocka_unit_test(test_batch_was_sent_is_true_after_a_post),
        // Tests note_engine_answer
        cmocka_unit_test(test_note_engine_answer_ignores_a_dropped_batch),
        cmocka_unit_test(test_note_engine_answer_ignores_an_empty_batch),
        cmocka_unit_test(test_note_engine_answer_recovers_after_a_posted_batch)};
    return cmocka_run_group_tests(tests, NULL, NULL);
}
