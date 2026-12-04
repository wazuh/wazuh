/*
 * Copyright (C) Wazuh Inc.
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

#include "os_err.h"
#include "shared.h"
#include "auth.h"
#include "sec.h"

#include "../wrappers/posix/dirent_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/os_auth/os_auth_wrappers.h"
#include "../wrappers/wazuh/shared/wazuhdb_queries_op_wrappers.h"

#define EXISTENT_AGENT1 "ExistentAgent1"
#define EXISTENT_AGENT2 "ExistentAgent2"
#define EXISTENT_AGENT3 "ExistentAgent3"
#define NEW_AGENT1      "Agent1"
#define NEW_AGENT2      "Agent2"
#define EXISTENT_IP1    "192.0.0.255"
#define EXISTENT_IP2    "192.0.0.254"
#define NEW_IP1         "192.0.0.0"
#define NEW_IP2         "192.0.0.1"
#define ANY_IP          "any"
#define EXISTENT_GROUP1 "ExistentGroup1"
#define EXISTENT_GROUP2 "ExistentGroup2"
#define UNKNOWN_GROUP   "UnknownGroup"
#define AGENT1_ID       "001"

double __wrap_difftime (time_t __time1, time_t __time0) {
    return mock();
}

void keys_init(keystore *keys, key_mode_t key_mode, int save_removed) {
    /* Initialize hashes */
    keys->keytree_id = rbtree_init();
    keys->keytree_ip = rbtree_init();
    keys->keytree_sock = rbtree_init();

    if (!(keys->keytree_id && keys->keytree_ip && keys->keytree_sock)) {
        merror_exit(MEM_ERROR, errno, strerror(errno));
    }

    /* Initialize structure */
    os_calloc(1, sizeof(keyentry*), keys->keyentries);
    keys->keysize = 0;
    keys->id_counter = 0;
    keys->flags.key_mode = key_mode;
    keys->flags.save_removed = save_removed;

    /* Add additional entry for sender == keysize */
    os_calloc(1, sizeof(keyentry), keys->keyentries[keys->keysize]);
    w_mutex_init(&keys->keyentries[keys->keysize]->mutex, NULL);
}

void keyentry_init (keyentry *key, char *name, char *id, char *ip, char *raw_key) {
    os_calloc(1, sizeof(os_ip), key->ip);
    key->ip->ip = ip ? strdup(ip) : NULL;
    key->name = name ? strdup(name) : NULL;
    key->id = id ? strdup(id) : NULL;
    key->raw_key = raw_key ? strdup(raw_key) : NULL;
}

void free_keyentry (keyentry *key) {
    os_free(key->ip->ip);
    os_free(key->ip);
    os_free(key->name);
    os_free(key->id);
    os_free(key->raw_key);
}

//Params used on enrollment
typedef struct _enrollment_param {
    char* ip;
    char* name;
    char* groups;
} enrollment_param;

//Error responses
typedef struct _enrollment_response {
    w_err_t err;
    char* response;
} enrollment_response;

extern struct keynode *queue_insert;
extern struct keynode *queue_remove;
extern struct keynode * volatile *insert_tail;
extern struct keynode * volatile *remove_tail;

/* setup/teardowns */
static int setup_group(void **state) {

    for (unsigned int a = 0; a < 3; a++) {
        expect_any(__wrap_OS_IsValidIP, ip_address);
        expect_any(__wrap_OS_IsValidIP, final_ip);
        will_return(__wrap_OS_IsValidIP, -1);
    }

    keys_init(&keys, 0, !config.flags.clear_removed);
    OS_AddNewAgent(&keys, NULL, EXISTENT_AGENT1, EXISTENT_IP1, NULL, 0);
    OS_AddNewAgent(&keys, NULL, EXISTENT_AGENT2, EXISTENT_IP2, NULL, 0);
    OS_AddNewAgent(&keys, NULL, EXISTENT_AGENT3, ANY_IP, NULL, 0);

    if (gethostname(shost, sizeof(shost) - 1) < 0) {
        strncpy(shost, "localhost", sizeof(shost) - 1);
        shost[sizeof(shost) - 1] = '\0';
    }

    /* Initialize queues */
    insert_tail = &queue_insert;
    remove_tail = &queue_remove;

    return 0;
}

static int teardown_group(void **state) {
    OS_FreeKeys(&keys);

    struct keynode *cur = NULL;
    struct keynode *next = NULL;

    for (cur = queue_remove; cur; cur = next) {
        next = cur->next;
        os_free(cur->id);
        os_free(cur->name);
        os_free(cur->ip);
        os_free(cur);
    }

    /* Cleanup compiled regex to prevent memory leaks in tests */
    w_auth_validate_groups_cleanup();

    return 0;
}

int setup_validate_force_disabled(void **state) {
    config.force_options.enabled = 0;
    w_auth_client_rejection_log_reset(); // rejections are throttled per reason
    return 0;
}

int setup_validate_force_enabled(void **state) {
    config.force_options.enabled = 1;
    w_auth_client_rejection_log_reset(); // rejections are throttled per reason
    return 0;
}

/* The validation as its callers run it: validate, read the row it asked for, validate again. Callers do
 * the read with the keystore lock released; this binary has no lock, so only the sequence is exercised. */
/* peer_ip is the address the request comes from; NULL for a request with no network peer. */
static w_err_t validate_from(const char *peer_ip, char *response, const char *ip, const char *agentname, const char *groups, const char *key_hash) {
    w_auth_holders_t holders;
    w_err_t err;

    memset(&holders, 0, sizeof(holders));
    holders.peer_ip = peer_ip;

    while (err = w_auth_validate_data(response, ip, agentname, groups, key_hash, &holders), err == OS_NOTFOUND) {
        w_auth_holders_read(&holders);
    }

    return err;
}

static w_err_t validate(char *response, const char *ip, const char *agentname, const char *groups, const char *key_hash) {
    return validate_from(NULL, response, ip, agentname, groups, key_hash);
}

/* The verdict on one agent, with its row read first, as its callers hand it over. A disabled force never
 * asks for the row. */
static w_err_t check_replace(keyentry *key, const char *key_hash, authd_force_options_t *force_options,
                             char **str_result, bool *warn) {
    w_auth_holders_t holders;

    memset(&holders, 0, sizeof(holders));

    if (force_options->enabled) {
        snprintf(holders.wanted, sizeof(holders.wanted), "%s", key->id);
        holders.wanted_role = W_AUTH_HOLDER_IP;
        w_auth_holders_read(&holders);
    }

    return w_auth_check_replace_agent(key, key_hash, force_options,
                                      force_options->enabled ? &holders.row[W_AUTH_HOLDER_IP] : NULL, str_result, warn);
}

/* tests */
static void test_w_auth_validate_data(void **state) {
    char response[2048] = {0};
    w_err_t err;

    /* New agent / IP*/
    response[0] = '\0';
    err = validate(response, NEW_IP1, NEW_AGENT1, NULL, NULL);
    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(response, "");

    /* any IP*/
    response[0] = '\0';
    err = validate(response, ANY_IP, NEW_AGENT1, NULL, NULL);
    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(response, "");

    /* Existent IP */
    response[0] = '\0';
    expect_string(__wrap__minfo, formatted_msg, "Duplicate IP '"EXISTENT_IP1"', rejecting enrollment. "
                                                "Agent '001' won't be removed because the force option is disabled.");
    err = validate(response, EXISTENT_IP1, NEW_AGENT1, NULL, NULL);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate IP: "EXISTENT_IP1"");

    /* Existent Agent Name */
    response[0] = '\0';
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name '"EXISTENT_AGENT1"', rejecting enrollment. "
                                                "Agent '001' won't be removed because the force option is disabled.");
    err = validate(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate agent name: "EXISTENT_AGENT1"");

   /* Manager name (allowed) */
   char host_name[512];
    if (gethostname(host_name, sizeof(shost) - 1) < 0) {
        strncpy(host_name, "localhost", sizeof(host_name) - 1);
        host_name[sizeof(host_name) - 1] = '\0';
    }
    response[0] = '\0';
    err = validate(response, NEW_IP1, host_name, NULL, NULL);
    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(response, "");

    /* Check no agent was deleted*/
    assert_true(keys.keysize == 3);
    int index = 0;
    index = OS_IsAllowedName(&keys, EXISTENT_AGENT1);
    assert_true(index >= 0);
    index = OS_IsAllowedName(&keys, EXISTENT_AGENT2);
    assert_true(index >= 0);
}

static cJSON *agent_info_row(const char *connection_status) {
    cJSON *j_agent_info_array = cJSON_CreateArray();
    cJSON *j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", 0);
    cJSON_AddNumberToObject(j_agent_info, "date_add", 1632255744);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);
    return j_agent_info_array;
}

static void test_w_auth_validate_data_refused_name_removes_no_agent(void **state) {
    /* The IP of one agent and the name of another: the IP holder (001) is replaceable, the name holder
     * (002) is not. The enrollment is refused for the name, and the IP holder must survive it -- judging
     * and removing it before the name check ran deleted it with nothing enrolled in its place. */
    char response[2048] = {0};
    w_err_t err;

    config.force_options.disconnected_time_enabled = false;
    config.force_options.after_registration_time = 0;

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, agent_info_row("active"));
    expect_value(__wrap_wdb_get_agent_info, id, 2);
    will_return(__wrap_wdb_get_agent_info, NULL);

    expect_string(__wrap__minfo, formatted_msg, "Duplicate name '"EXISTENT_AGENT2"', rejecting enrollment. "
                                                "Failed to get agent-info for agent '002'");
    err = validate(response, EXISTENT_IP1, EXISTENT_AGENT2, NULL, NULL);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate agent name: "EXISTENT_AGENT2"");

    assert_int_equal(keys.keysize, 3);
    assert_true(OS_IsAllowedIP(&keys, EXISTENT_IP1) >= 0);
    assert_true(OS_IsAllowedName(&keys, EXISTENT_AGENT1) >= 0);
    assert_true(OS_IsAllowedName(&keys, EXISTENT_AGENT2) >= 0);
    assert_null(queue_remove);
}

static void test_w_auth_validate_data_same_holder_is_judged_and_removed_once(void **state) {
    /* One agent holding both the IP and the name: one verdict (a second wazuh-db query would have no
     * mock), one removal. */
    char response[2048] = {0};
    w_err_t err;

    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    int index = OS_AddNewAgent(&keys, NULL, NEW_AGENT1, NEW_IP1, NULL, 0);
    assert_true(index >= 0);
    char id[16];
    snprintf(id, sizeof(id), "%s", keys.keyentries[index]->id);
    const unsigned int keysize = keys.keysize;

    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_info_row("never_connected"));

    char expected[256];
    snprintf(expected, sizeof(expected), "Duplicate IP '"NEW_IP1"'. Removing old agent '"NEW_AGENT1"' (id '%s').", id);
    expect_string(__wrap__minfo, formatted_msg, expected);
    err = validate(response, NEW_IP1, NEW_AGENT1, NULL, NULL);
    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(response, "");

    assert_int_equal(keys.keysize, keysize - 1);
    assert_true(OS_IsAllowedID(&keys, id) < 0);
}

/* Networks are not indexed in the host-IP tree: a host equal to a network's base address is no duplicate
 * of it, and neither is an identical network; removing one of two identical networks leaves the other. */
static void test_networks_are_not_indexed_as_hosts(void **state) {
    /* -2: the wrapper allocates an IPv4 part with a zero netmask, i.e. the network "<address>/0" */
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -2);
    int first = OS_AddNewAgent(&keys, NULL, "NetAgent1", "10.1.0.0/0", NULL, 0);
    assert_true(first >= 0);
    char first_id[16];
    snprintf(first_id, sizeof(first_id), "%s", keys.keyentries[first]->id);

    assert_int_equal(OS_IsAllowedIP(&keys, "10.1.0.0"), -1);
    assert_int_equal(OS_IsAllowedIP(&keys, "10.1.0.0/0"), -1);

    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -2);
    int second = OS_AddNewAgent(&keys, NULL, "NetAgent2", "10.1.0.0/0", NULL, 0);
    assert_true(second >= 0);
    char second_id[16];
    snprintf(second_id, sizeof(second_id), "%s", keys.keyentries[second]->id);

    /* A host with the network's base address is free to enroll, and is indexed on its own */
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    int host = OS_AddNewAgent(&keys, NULL, "HostAgent", "10.1.0.0", NULL, 0);
    assert_true(host >= 0);
    char host_id[16];
    snprintf(host_id, sizeof(host_id), "%s", keys.keyentries[host]->id);
    assert_string_equal(keys.keyentries[OS_IsAllowedIP(&keys, "10.1.0.0")]->id, host_id);

    /* Removing the networks never takes the host's entry out of the tree */
    assert_true(OS_DeleteKey(&keys, second_id, 1) >= 0);
    assert_true(OS_DeleteKey(&keys, first_id, 1) >= 0);
    assert_string_equal(keys.keyentries[OS_IsAllowedIP(&keys, "10.1.0.0")]->id, host_id);

    assert_true(OS_DeleteKey(&keys, host_id, 1) >= 0);
    assert_int_equal(OS_IsAllowedIP(&keys, "10.1.0.0"), -1);
}

static void test_w_auth_validate_data_replace_agent(void **state) {
    char response[2048] = {0};
    w_err_t err;
    char *connection_status = "active";
    time_t date_add = 1632255744;
    time_t disconnection_time = 0;
    cJSON *j_agent_info_array = NULL;
    cJSON *j_agent_info = NULL;

    /* Duplicate IP*/
    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    response[0] = '\0';
    expect_string(__wrap__minfo, formatted_msg, "Duplicate IP '"EXISTENT_IP1"'. "
                                                "Removing old agent '"EXISTENT_AGENT1"' (id '001').");
    err = validate(response, EXISTENT_IP1, NEW_AGENT1, NULL, NULL);
    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(response, "");

    /* Duplicate Name*/
    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 2);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    response[0] = '\0';
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name. "
                                                "Removing old agent '"EXISTENT_AGENT2"' (id '002').");
    err = validate(response, NEW_IP2, EXISTENT_AGENT2, NULL, NULL);
    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(response, "");

    /* Check agents were deleted*/
    int index = 0;
    index = OS_IsAllowedIP(&keys, EXISTENT_IP1);
    assert_true(index < 0);
    index = OS_IsAllowedName(&keys, EXISTENT_AGENT2);
    assert_true(index < 0);
}

static void test_w_auth_validate_groups(void **state) {
    w_err_t err;
    char response[2048] = {0};

    /* Existent group */
    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);
    response[0] = '\0';
    err = w_auth_validate_groups(EXISTENT_GROUP1, response);
    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(response, "");

    /* Non existent group*/
    will_return(__wrap_opendir, 0);
    w_auth_client_rejection_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid group: "UNKNOWN_GROUP);
    response[0] = '\0';
    err = w_auth_validate_groups(UNKNOWN_GROUP, response);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Invalid group: "UNKNOWN_GROUP"");

    /* Existent multigroups */
    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);
    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);
    response[0] = '\0';
    err = w_auth_validate_groups(EXISTENT_GROUP1","EXISTENT_GROUP2, response);
    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(response, "");

    /* One Non Existent on multigroups */
    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);
    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);
    will_return(__wrap_opendir, 0);
    w_auth_client_rejection_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid group: "UNKNOWN_GROUP);
    response[0] = '\0';
    err = w_auth_validate_groups(EXISTENT_GROUP1","EXISTENT_GROUP2","UNKNOWN_GROUP, response);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Invalid group: "UNKNOWN_GROUP"");
}

/* Tests w_auth_validate_groups */

static void test_w_auth_validate_groups_parent_directory(void **state) {
    w_err_t err;
    char response[2048] = {0};

    /* Group name ".." should be rejected (explicit check after regex) */
    w_auth_client_rejection_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid group name '..': directory reference not allowed");
    response[0] = '\0';
    err = w_auth_validate_groups("..", response);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Invalid group name: ..");
}

static void test_w_auth_validate_groups_current_directory(void **state) {
    w_err_t err;
    char response[2048] = {0};

    /* Group name "." should be rejected (explicit check after regex) */
    w_auth_client_rejection_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid group name '.': directory reference not allowed");
    response[0] = '\0';
    err = w_auth_validate_groups(".", response);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Invalid group name: .");
}

static void test_w_auth_validate_groups_multigroup_with_parent_dir(void **state) {
    w_err_t err;
    char response[2048] = {0};

    /* Multigroup "..,default" should be rejected (explicit check after regex) */
    w_auth_client_rejection_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid group name '..': directory reference not allowed");
    response[0] = '\0';
    err = w_auth_validate_groups("..,default", response);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Invalid group name: ..");
}

static void test_w_auth_validate_groups_invalid_characters(void **state) {
    w_err_t err;
    char response[2048] = {0};

    /* Group name with slash should be rejected */
    w_auth_client_rejection_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid group name 'group/subgroup': contains forbidden characters");
    response[0] = '\0';
    err = w_auth_validate_groups("group/subgroup", response);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Invalid group name: group/subgroup");
}

static void test_w_auth_validate_groups_special_characters(void **state) {
    w_err_t err;
    char response[2048] = {0};

    /* Group name with special characters should be rejected */
    w_auth_client_rejection_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid group name 'group@test': contains forbidden characters");
    response[0] = '\0';
    err = w_auth_validate_groups("group@test", response);
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: Invalid group name: group@test");
}

static void test_w_auth_check_replace_agent_force_disabled(void **state) {
    w_err_t err;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, NULL);
    char* str_result = NULL;

    err = check_replace(&key, NULL, &config.force_options, &str_result, NULL);

    assert_int_equal(err, OS_INVALID);
    assert_string_equal(str_result, "Agent '001' won't be removed because the force option is disabled.");
    free_keyentry(&key);
    os_free(str_result);
}

static void test_w_auth_check_replace_agent_agent_info_failed(void **state) {
    w_err_t err;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, NULL);
    char* str_result = NULL;

    config.force_options.enabled = 1;
    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, NULL);

    err = check_replace(&key, NULL, &config.force_options, &str_result, NULL);

    config.force_options.enabled = 0;
    assert_int_equal(err, OS_INVALID);
    assert_string_equal(str_result, "Failed to get agent-info for agent '001'");
    free_keyentry(&key);
    os_free(str_result);
}

static void test_w_auth_check_replace_agent_not_disconnected(void **state) {
    w_err_t err;
    bool warn = false;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, NULL);
    char *connection_status = "active";
    char* str_result = NULL;
    time_t date_add = 1632255744;
    time_t disconnection_time = 0;
    cJSON *j_agent_info_array = NULL;
    cJSON *j_agent_info = NULL;

    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    // time since disconnected
    will_return(__wrap_difftime, 10);

    config.force_options.disconnected_time_enabled = true;
    config.force_options.disconnected_time = 100;

    err = check_replace(&key, NULL, &config.force_options, &str_result, &warn);

    assert_int_equal(err, OS_INVALID);
    assert_true(warn);
    assert_string_equal(str_result, "Agent '001' can't be replaced since it is not disconnected.");
    free_keyentry(&key);
    os_free(str_result);
}

static void assert_replace_refused_with_stale_disconnection_time(char *connection_status) {
    w_err_t err;
    bool warn = false;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, NULL);
    char* str_result = NULL;
    time_t date_add = 1632255744;
    time_t disconnection_time = 1632258049;
    cJSON *j_agent_info_array = NULL;
    cJSON *j_agent_info = NULL;

    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    // time since disconnected: well past the threshold
    will_return(__wrap_difftime, 1000);

    config.force_options.disconnected_time_enabled = true;
    config.force_options.disconnected_time = 100;

    err = check_replace(&key, NULL, &config.force_options, &str_result, &warn);

    config.force_options.disconnected_time_enabled = false;
    config.force_options.disconnected_time = 0;

    assert_int_equal(err, OS_INVALID);
    assert_true(warn);
    assert_string_equal(str_result, "Agent '001' can't be replaced since it is not disconnected.");
    free_keyentry(&key);
    os_free(str_result);
}

static void test_w_auth_check_replace_agent_active_with_stale_disconnection_time(void **state) {
    /* remoted stamps every agent disconnected on start; a live agent that is set active again by a
     * write that does not clear disconnection_time must still not be replaceable. */
    assert_replace_refused_with_stale_disconnection_time("active");
}

static void test_w_auth_check_replace_agent_pending_with_stale_disconnection_time(void **state) {
    assert_replace_refused_with_stale_disconnection_time("pending");
}

static void test_w_auth_check_replace_agent_not_disconnected_long_enough(void **state) {
    w_err_t err;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, NULL);
    char *connection_status = "disconnected";
    char* str_result = NULL;
    time_t date_add = 1632255744;
    time_t disconnection_time = 1632258049;
    cJSON *j_agent_info_array = NULL;
    cJSON *j_agent_info = NULL;

    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    // time since disconnected
    will_return(__wrap_difftime, 10);

    config.force_options.disconnected_time_enabled = true;
    config.force_options.disconnected_time = 100;

    err = check_replace(&key, NULL, &config.force_options, &str_result, NULL);

    config.force_options.disconnected_time_enabled = false;
    config.force_options.disconnected_time = 0;

    assert_int_equal(err, OS_INVALID);
    assert_string_equal(str_result, "Agent '001' has not been disconnected long enough to be replaced.");
    free_keyentry(&key);
    os_free(str_result);
}

static void test_w_auth_check_replace_agent_not_old_enough(void **state) {
    w_err_t err;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, NULL);
    char *connection_status = "active";
    char* str_result = NULL;
    time_t date_add = 1632255744;
    time_t disconnection_time = 0;
    cJSON *j_agent_info_array = NULL;
    cJSON *j_agent_info = NULL;

    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    config.force_options.disconnected_time_enabled = false;

    // time since registration
    will_return(__wrap_difftime, 10);

    config.force_options.after_registration_time = 100;

    err = check_replace(&key, NULL, &config.force_options, &str_result, NULL);

    config.force_options.after_registration_time = 0;

    assert_int_equal(err, OS_INVALID);
    assert_string_equal(str_result, "Agent '001' doesn't comply with the registration time to be removed.");
    free_keyentry(&key);
    os_free(str_result);
}

static void test_w_auth_check_replace_agent_existent_key_hash(void **state) {
    w_err_t err;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, "1234");
    // This is the SHA1 hash of the string: IdNameKey
    char *key_hash = "15153d246b71789195b48778875af94f9378ecf9";
    char *connection_status = "never_connected";
    char* str_result = NULL;
    time_t date_add = 1632255744;
    time_t disconnection_time = 0;
    cJSON *j_agent_info_array = NULL;
    cJSON *j_agent_info = NULL;

    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    config.force_options.disconnected_time_enabled = false;
    config.force_options.after_registration_time = 0;
    config.force_options.key_mismatch = true;

    err = check_replace(&key, key_hash, &config.force_options, &str_result, NULL);

    config.force_options.key_mismatch = false;

    assert_int_equal(err, OS_INVALID);
    assert_string_equal(str_result, "Agent '001' key already exists on the manager.");
    free_keyentry(&key);
    os_free(str_result);
}

static void test_w_auth_check_replace_agent_success(void **state) {
    w_err_t err;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, NULL);
    char *connection_status = "disconnected";
    char* str_result = NULL;
    time_t date_add = 1632255744;
    time_t disconnection_time = 1632258049;
    cJSON *j_agent_info_array = NULL;
    cJSON *j_agent_info = NULL;

    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    will_return(__wrap_difftime, 10);

    config.force_options.disconnected_time_enabled = false;
    config.force_options.after_registration_time = 1;

    err = check_replace(&key, NULL, &config.force_options, &str_result, NULL);

    config.force_options.after_registration_time = 0;

    assert_int_equal(err, OS_SUCCESS);
    assert_string_equal(str_result, "Removing old agent '"NEW_AGENT1"' (id '001').");
    free_keyentry(&key);
    os_free(str_result);
}

static void test_w_auth_check_replace_agent_backlog_full(void **state) {
    /* A replacement IS a deletion, so it takes phase 0 like any other. It is also the higher-volume
     * one -- a mass re-enrollment produces one per agent -- and the gate has to be HERE, before
     * add_remove() and OS_DeleteKey(): one line further down the agent is out of the keystore and
     * the enrollment has been answered, so there is nothing left to refuse.
     *
     * Every guard below is set exactly as the success case sets them, so the only difference is the
     * backlog -- which is what makes the refusal attributable to it. */
    w_err_t err;
    keyentry key;
    keyentry_init(&key, NEW_AGENT1, AGENT1_ID, NEW_IP1, NULL);
    char *connection_status = "disconnected";
    char* str_result = NULL;
    time_t date_add = 1632255744;
    time_t disconnection_time = 1632258049;
    cJSON *j_agent_info_array = NULL;
    cJSON *j_agent_info = NULL;

    j_agent_info_array = cJSON_CreateArray();
    j_agent_info = cJSON_CreateObject();
    cJSON_AddStringToObject(j_agent_info, "connection_status", connection_status);
    cJSON_AddNumberToObject(j_agent_info, "disconnection_time", disconnection_time);
    cJSON_AddNumberToObject(j_agent_info, "date_add", date_add);
    cJSON_AddItemToArray(j_agent_info_array, j_agent_info);

    expect_value(__wrap_wdb_get_agent_info, id, 1);
    will_return(__wrap_wdb_get_agent_info, j_agent_info_array);

    will_return(__wrap_difftime, 10);

    config.force_options.disconnected_time_enabled = false;
    config.force_options.after_registration_time = 1;

    config.max_pending_deletes = 1;
    purge_pending_rows_update(1);

    expect_any(__wrap__mwarn, formatted_msg); // phase 0 refusing

    err = check_replace(&key, NULL, &config.force_options, &str_result, NULL);

    purge_pending_rows_update(0);
    config.max_pending_deletes = 0;
    config.force_options.after_registration_time = 0;

    assert_int_equal(err, OS_INVALID);
    assert_string_equal(str_result, "Agent '001' can't be replaced: too many deletions are in progress.");
    free_keyentry(&key);
    os_free(str_result);
}

/* ---- The holder's row is read between two validations, and the holder may change meanwhile ---- */

static void drain_queue_remove(void) {
    struct keynode *cur = NULL;
    struct keynode *next = NULL;

    for (cur = queue_remove; cur; cur = next) {
        next = cur->next;
        os_free(cur->id);
        os_free(cur->name);
        os_free(cur->ip);
        os_free(cur);
    }
    queue_remove = NULL;
    remove_tail = &queue_remove;
}

static void add_agent(const char *id, const char *name, const char *ip) {
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    assert_true(OS_AddNewAgent(&keys, id, name, ip, NULL, 0) >= 0);
}

/* What the hook does to the keystore while a row is being "read", and how many rows were read. */
static int rows_read = 0;
static void (*while_reading)(int id, int nth) = NULL;

static void reading_hook(int id) {
    rows_read++;
    if (while_reading) {
        while_reading(id, rows_read);
    }
}

/* Its own keystore: 001 holds EXISTENT_AGENT1 + EXISTENT_IP1, 002 holds EXISTENT_AGENT2 + EXISTENT_IP2.
 * Every guard but the row itself is off, so a readable row means "replaceable". */
static int setup_holders(void **state) {
    OS_FreeKeys(&keys);
    keys_init(&keys, 0, !config.flags.clear_removed);
    add_agent(NULL, EXISTENT_AGENT1, EXISTENT_IP1);
    add_agent(NULL, EXISTENT_AGENT2, EXISTENT_IP2);
    drain_queue_remove();

    config.force_options.enabled = 1;
    config.force_options.disconnected_time_enabled = false;
    config.force_options.after_registration_time = 0;
    w_auth_client_rejection_log_reset();

    rows_read = 0;
    while_reading = NULL;
    wdb_get_agent_info_hook = reading_hook;
    return 0;
}

static int teardown_holders(void **state) {
    wdb_get_agent_info_hook = NULL;
    while_reading = NULL;
    drain_queue_remove();
    return 0;
}

static void expect_row(int id, cJSON *row) {
    expect_value(__wrap_wdb_get_agent_info, id, id);
    will_return(__wrap_wdb_get_agent_info, row);
}

static void assert_removed_ids(const char *first, const char *second) {
    struct keynode *node = queue_remove;

    if (first) {
        assert_non_null(node);
        assert_string_equal(node->id, first);
        node = node->next;
    }
    if (second) {
        assert_non_null(node);
        assert_string_equal(node->id, second);
        node = node->next;
    }
    assert_null(node);
}

/* Another request took the name over: the holder is deleted and a new agent holds its name. */
static void replace_name_holder(const char *name, const char *ip) {
    int index = OS_IsAllowedName(&keys, name);
    char id[16];

    assert_true(index >= 0);
    snprintf(id, sizeof(id), "%s", keys.keyentries[index]->id);
    assert_true(OS_DeleteKey(&keys, id, 1) >= 0);
    add_agent(NULL, name, ip);
}

static void test_validate_replacement_queues_the_replaced_agent(void **state) {
    /* The positive control of every "nothing was removed" below: a replacement that does happen leaves
     * the replaced agent's id in the removal queue. */
    char response[2048] = {0};

    expect_row(1, agent_info_row("never_connected"));
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name. Removing old agent '"EXISTENT_AGENT1"' (id '001').");

    assert_int_equal(validate(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL), OS_SUCCESS);
    assert_int_equal(rows_read, 1);
    assert_removed_ids("001", NULL);
    assert_true(OS_IsAllowedID(&keys, "001") < 0);
}

static void test_validate_replacement_without_an_id_left_removes_nothing(void **state) {
    /* The new agent could not be given an id, so the one it would replace stays. */
    char response[2048] = {0};
    int id_counter = keys.id_counter;
    w_err_t err;

    keys.id_counter = AGENT_ID_MAX;

    expect_row(1, agent_info_row("never_connected"));
    expect_string(__wrap__merror, formatted_msg,
                  "Unable to add agent: "EXISTENT_AGENT1". No automatic agent ID is left (the last one is 99999999).");

    err = validate(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL);
    keys.id_counter = id_counter;

    assert_int_equal(err, OS_INVALID);
    assert_string_equal(response, "ERROR: No agent ID left");
    assert_removed_ids(NULL, NULL);
    assert_true(OS_IsAllowedID(&keys, "001") >= 0);
}

static void test_validate_missing_rows_leave_response_and_keystore_untouched(void **state) {
    /* Every byte of the buffer is set beforehand: "untouched" has to mean not even cleared. */
    char response[2048];
    char untouched[2048];
    w_auth_holders_t holders;

    memset(response, 'x', sizeof(response));
    memset(untouched, 'x', sizeof(untouched));
    memset(&holders, 0, sizeof(holders));

    assert_int_equal(w_auth_validate_data(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL, &holders), OS_NOTFOUND);

    assert_memory_equal(response, untouched, sizeof(response));
    assert_string_equal(holders.wanted, "001");
    assert_int_equal(holders.wanted_role, W_AUTH_HOLDER_NAME);
    assert_int_equal(rows_read, 0);
    assert_int_equal(keys.keysize, 2);
    assert_string_equal(keys.keyentries[OS_IsAllowedName(&keys, EXISTENT_AGENT1)]->id, "001");
    assert_removed_ids(NULL, NULL);
}

static void test_validate_unreadable_row_refuses_and_removes_nothing(void **state) {
    char response[2048] = {0};

    expect_row(1, NULL);
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name '"EXISTENT_AGENT1"', rejecting enrollment. "
                                                "Failed to get agent-info for agent '001'");

    assert_int_equal(validate(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL), OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate agent name: "EXISTENT_AGENT1"");
    assert_int_equal(rows_read, 1);
    assert_int_equal(keys.keysize, 2);
    assert_removed_ids(NULL, NULL);
}

static void replace_agent1_on_first_read(int id, int nth) {
    if (nth == 1) {
        replace_name_holder(EXISTENT_AGENT1, EXISTENT_IP1);
    }
}

static void test_validate_holder_replaced_once_is_judged_again(void **state) {
    /* The row of 001 arrives, but 001 is gone: another agent (003) holds the name now. The row read for
     * 001 says nothing about 003, so 003's is read and 003 is the one judged and removed. */
    char response[2048] = {0};

    while_reading = replace_agent1_on_first_read;
    expect_row(1, agent_info_row("never_connected"));
    expect_row(3, agent_info_row("never_connected"));
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name. Removing old agent '"EXISTENT_AGENT1"' (id '003').");

    assert_int_equal(validate(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL), OS_SUCCESS);
    assert_int_equal(rows_read, 2);
    assert_removed_ids("003", NULL);
}

static void replace_agent1_always(int id, int nth) {
    replace_name_holder(EXISTENT_AGENT1, EXISTENT_IP1);
}

static void test_validate_holder_replaced_every_time_is_refused(void **state) {
    /* The first read and AUTH_HOLDER_RETRIES more, each answered for an agent that no longer holds the
     * name; then the request is refused as the duplicate it is, with nothing removed by it. */
    char response[2048] = {0};

    while_reading = replace_agent1_always;
    expect_row(1, agent_info_row("never_connected"));
    expect_row(3, agent_info_row("never_connected"));
    expect_row(4, agent_info_row("never_connected"));
    expect_row(5, agent_info_row("never_connected"));
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name '"EXISTENT_AGENT1"', rejecting enrollment. "
                                                "The agent holding it could not be confirmed while it was being checked.");

    assert_int_equal(validate(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL), OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate agent name: "EXISTENT_AGENT1"");
    assert_int_equal(rows_read, 1 + AUTH_HOLDER_RETRIES);
    assert_true(OS_IsAllowedName(&keys, EXISTENT_AGENT1) >= 0);
    assert_removed_ids(NULL, NULL);
}

static void remove_agent1(int id, int nth) {
    assert_true(OS_DeleteKey(&keys, "001", 1) >= 0);
}

static void test_validate_holder_removed_meanwhile_is_admitted(void **state) {
    char response[2048] = {0};

    while_reading = remove_agent1;
    expect_row(1, agent_info_row("never_connected"));

    assert_int_equal(validate(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL), OS_SUCCESS);
    assert_string_equal(response, "");
    assert_int_equal(rows_read, 1);
    assert_removed_ids(NULL, NULL);
}

static void replace_agent2_on_second_read(int id, int nth) {
    if (nth == 2) {
        replace_name_holder(EXISTENT_AGENT2, EXISTENT_IP2);
    }
}

static void test_validate_stable_ip_holder_is_not_read_again(void **state) {
    /* 001 holds the IP and stays; 002 holds the name and is replaced by 003 while its row is read. Only
     * the name holder's row is read again: an expectation for a second read of 001 does not exist. */
    char response[2048] = {0};

    while_reading = replace_agent2_on_second_read;
    expect_row(1, agent_info_row("never_connected"));
    expect_row(2, agent_info_row("never_connected"));
    expect_row(3, agent_info_row("never_connected"));
    expect_string(__wrap__minfo, formatted_msg, "Duplicate IP '"EXISTENT_IP1"'. Removing old agent '"EXISTENT_AGENT1"' (id '001').");
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name. Removing old agent '"EXISTENT_AGENT2"' (id '003').");

    assert_int_equal(validate(response, EXISTENT_IP1, EXISTENT_AGENT2, NULL, NULL), OS_SUCCESS);
    assert_int_equal(rows_read, 3);
    assert_removed_ids("001", "003");
}

#define OTHER_PEER_IP "198.51.100.7"

static void test_validate_claimed_ip_does_not_replace_another_agent(void **state) {
    /* 001 holds the IP, 002 the name, and the request comes from neither address: the IP is only a claim,
     * so 001 is not replaced, and it is refused before any row is read. */
    char response[2048] = {0};

    expect_string(__wrap__minfo, formatted_msg, "Duplicate IP '"EXISTENT_IP1"', rejecting enrollment. "
                                                "Agent '001' can't be replaced by its IP: the request does not come from that address.");

    assert_int_equal(validate_from(OTHER_PEER_IP, response, EXISTENT_IP1, EXISTENT_AGENT2, NULL, NULL), OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate IP: "EXISTENT_IP1"");
    assert_int_equal(rows_read, 0);
    assert_removed_ids(NULL, NULL);
}

static void test_validate_source_ip_replaces_another_agent(void **state) {
    /* The same request from the address it names: the force rules decide, as before. */
    char response[2048] = {0};

    expect_row(1, agent_info_row("never_connected"));
    expect_row(2, agent_info_row("never_connected"));
    expect_string(__wrap__minfo, formatted_msg, "Duplicate IP '"EXISTENT_IP1"'. Removing old agent '"EXISTENT_AGENT1"' (id '001').");
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name. Removing old agent '"EXISTENT_AGENT2"' (id '002').");

    assert_int_equal(validate_from(EXISTENT_IP1, response, EXISTENT_IP1, EXISTENT_AGENT2, NULL, NULL), OS_SUCCESS);
    assert_int_equal(rows_read, 2);
    assert_removed_ids("001", "002");
}

static void test_validate_claimed_ip_replaces_the_agent_of_that_name(void **state) {
    /* 001 holds both the name and the IP: an agent re-enrolling under its own name may keep the address it
     * is registered with, wherever its connection comes from (a NAT, a load balancer). */
    char response[2048] = {0};

    expect_row(1, agent_info_row("never_connected"));
    expect_string(__wrap__minfo, formatted_msg, "Duplicate IP '"EXISTENT_IP1"'. Removing old agent '"EXISTENT_AGENT1"' (id '001').");

    assert_int_equal(validate_from(OTHER_PEER_IP, response, EXISTENT_IP1, EXISTENT_AGENT1, NULL, NULL), OS_SUCCESS);
    assert_int_equal(rows_read, 1);
}

static void replace_ip_holder_on_second_read(int id, int nth) {
    if (nth == 2) {
        assert_true(OS_DeleteKey(&keys, "001", 1) >= 0);
        add_agent(NULL, "TookTheIp", EXISTENT_IP1);
    }
}

static void test_validate_pending_ip_row_defers_the_name_verdict(void **state) {
    /* 002's row is already in hand and refuses the name. Then the IP changes hands (001 -> 003). The
     * cached refusal must not be answered while the new IP holder is unjudged: 003's row is read, it
     * refuses, and the answer is the IP's -- the order a request has always been refused in. */
    char response[2048] = {0};

    while_reading = replace_ip_holder_on_second_read;
    expect_row(1, agent_info_row("never_connected"));
    expect_row(2, NULL);
    expect_row(3, NULL);
    expect_string(__wrap__minfo, formatted_msg, "Duplicate IP '"EXISTENT_IP1"', rejecting enrollment. "
                                                "Failed to get agent-info for agent '003'");

    assert_int_equal(validate(response, EXISTENT_IP1, EXISTENT_AGENT2, NULL, NULL), OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate IP: "EXISTENT_IP1"");
    assert_int_equal(rows_read, 3);
    assert_removed_ids(NULL, NULL);
}

static void test_validate_refused_ip_never_reads_the_name_row(void **state) {
    /* The IP holder is refused: the name holder's row is not needed, and asking wazuh-db for it would
     * make the refusal wait for a second round trip. No expectation for 002 exists. */
    char response[2048] = {0};

    expect_row(1, NULL);
    expect_string(__wrap__minfo, formatted_msg, "Duplicate IP '"EXISTENT_IP1"', rejecting enrollment. "
                                                "Failed to get agent-info for agent '001'");

    assert_int_equal(validate(response, EXISTENT_IP1, EXISTENT_AGENT2, NULL, NULL), OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate IP: "EXISTENT_IP1"");
    assert_int_equal(rows_read, 1);
    assert_removed_ids(NULL, NULL);
}

static void reinsert_agent1_under_its_id(int id, int nth) {
    if (nth == 1) {
        assert_true(OS_DeleteKey(&keys, "001", 1) >= 0);
        add_agent("001", EXISTENT_AGENT1, EXISTENT_IP1);
        w_auth_id_reuse_note();
    }
}

static void test_validate_reused_id_discards_the_row_read_before(void **state) {
    /* 001 is deleted and an agent is inserted under that same id and name while 001's row is read. The
     * id matches, the agent does not: the row describes the one that is gone. It is read again, and the
     * agent that holds the id now is judged on its own row -- here unreadable, so it is not replaced. */
    char response[2048] = {0};

    while_reading = reinsert_agent1_under_its_id;
    expect_row(1, agent_info_row("never_connected"));
    expect_row(1, NULL);
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name '"EXISTENT_AGENT1"', rejecting enrollment. "
                                                "Failed to get agent-info for agent '001'");

    assert_int_equal(validate(response, NEW_IP1, EXISTENT_AGENT1, NULL, NULL), OS_INVALID);
    assert_int_equal(rows_read, 2);
    assert_true(OS_IsAllowedID(&keys, "001") >= 0);
    assert_removed_ids(NULL, NULL);
}

static void mixed_churn(int id, int nth) {
    switch (nth) {
    case 1: /* the IP changes hands: 001 -> 003 */
        assert_true(OS_DeleteKey(&keys, "001", 1) >= 0);
        add_agent(NULL, "TookTheIp1", EXISTENT_IP1);
        break;
    case 2: /* and again: 003 -> 004, which stays */
        assert_true(OS_DeleteKey(&keys, "003", 1) >= 0);
        add_agent(NULL, "TookTheIp2", EXISTENT_IP1);
        break;
    case 3: /* an id is reused somewhere: every row in hand is discarded */
        w_auth_id_reuse_note();
        break;
    case 5: /* the name changes hands while its first row is read */
        replace_name_holder(EXISTENT_AGENT2, EXISTENT_IP2);
        break;
    }
}

static void test_validate_mixed_holder_churn_ends_within_the_read_bound(void **state) {
    /* Both holders move, a row is discarded for an id reuse, and the counters survive all of it: the
     * first read of each holder plus AUTH_HOLDER_RETRIES, never more. The request ends refused for the
     * holder it could not pin down, with nothing removed by it. */
    char response[2048] = {0};

    while_reading = mixed_churn;
    expect_row(1, agent_info_row("never_connected")); /* IP, first read */
    expect_row(3, agent_info_row("never_connected")); /* IP, re-read 1 */
    expect_row(4, agent_info_row("never_connected")); /* IP, re-read 2 */
    expect_row(4, agent_info_row("never_connected")); /* IP, re-read 3: the row was discarded */
    expect_row(2, agent_info_row("never_connected")); /* name, first read */
    expect_string(__wrap__minfo, formatted_msg, "Duplicate name '"EXISTENT_AGENT2"', rejecting enrollment. "
                                                "The agent holding it could not be confirmed while it was being checked.");

    assert_int_equal(validate(response, EXISTENT_IP1, EXISTENT_AGENT2, NULL, NULL), OS_INVALID);
    assert_string_equal(response, "ERROR: Duplicate agent name: "EXISTENT_AGENT2"");
    assert_int_equal(rows_read, 2 + AUTH_HOLDER_RETRIES);
    assert_removed_ids(NULL, NULL);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_w_auth_validate_groups),
        cmocka_unit_test(test_w_auth_validate_groups_parent_directory),
        cmocka_unit_test(test_w_auth_validate_groups_current_directory),
        cmocka_unit_test(test_w_auth_validate_groups_multigroup_with_parent_dir),
        cmocka_unit_test(test_w_auth_validate_groups_invalid_characters),
        cmocka_unit_test(test_w_auth_validate_groups_special_characters),
        cmocka_unit_test_setup(test_w_auth_validate_data, setup_validate_force_disabled),
        cmocka_unit_test(test_networks_are_not_indexed_as_hosts),
        cmocka_unit_test_setup(test_w_auth_validate_data_refused_name_removes_no_agent, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_validate_data_replace_agent, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_validate_data_same_holder_is_judged_and_removed_once, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_force_disabled, setup_validate_force_disabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_agent_info_failed, setup_validate_force_disabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_not_disconnected_long_enough, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_not_disconnected, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_active_with_stale_disconnection_time, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_pending_with_stale_disconnection_time, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_not_old_enough, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_existent_key_hash, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_success, setup_validate_force_enabled),
        cmocka_unit_test_setup(test_w_auth_check_replace_agent_backlog_full, setup_validate_force_enabled),
        cmocka_unit_test_setup_teardown(test_validate_replacement_queues_the_replaced_agent, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_replacement_without_an_id_left_removes_nothing, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_missing_rows_leave_response_and_keystore_untouched, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_unreadable_row_refuses_and_removes_nothing, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_holder_replaced_once_is_judged_again, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_holder_replaced_every_time_is_refused, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_holder_removed_meanwhile_is_admitted, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_stable_ip_holder_is_not_read_again, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_claimed_ip_does_not_replace_another_agent, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_source_ip_replaces_another_agent, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_claimed_ip_replaces_the_agent_of_that_name, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_pending_ip_row_defers_the_name_verdict, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_refused_ip_never_reads_the_name_row, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_reused_id_discards_the_row_read_before, setup_holders, teardown_holders),
        cmocka_unit_test_setup_teardown(test_validate_mixed_holder_churn_ends_within_the_read_bound, setup_holders, teardown_holders),
    };

    return cmocka_run_group_tests(tests, setup_group, teardown_group);
}
