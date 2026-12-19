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
#include <stdlib.h>

#include "shared.h"
#include "sec.h"
#include "../../wrappers/common.h"
#include "../../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../../wrappers/wazuh/shared/rbtree_op_wrappers.h"
#include "../../wrappers/libc/stdio_wrappers.h"
#include "../../wrappers/wazuh/shared/file_op_wrappers.h"


int OS_IsAllowedID(keystore *keys, const char *id);
int w_get_agent_net_protocol_from_keystore(keystore * keys, const char * agent_id);
void move_netdata(keystore *keys, const keystore *old_keys);

extern unsigned int counter_open_failures;
extern time_t counter_open_last_report;
extern time_t keys_reload_last_report;
extern rb_tree *__real_rbtree_init();

// Setup / Teardown

static int setup_config(void **state)
{
    /*
     * 001 agent1 1.1.1.1 NULL
     * 002 agent2 2.2.2.2 1628683533
     */
    keystore *keys;

    os_calloc(1, sizeof(keystore), keys);
    os_calloc(3, sizeof(keyentry *), keys->keyentries);
    keys->keysize = 2;

    os_calloc(3, sizeof(keyentry), keys->keyentries[0]);
    keys->keyentries[0]->keyid = 0;
    keys->keyentries[0]->id = "001";
    keys->keyentries[0]->name = "agent1";
    os_calloc(1, sizeof(os_ip), keys->keyentries[0]->ip);
    os_calloc(1, sizeof(os_ipv4), keys->keyentries[0]->ip->ipv4);
    keys->keyentries[0]->ip->ipv4->netmask = 0xFFFFFFFF;
    keys->keyentries[0]->ip->ip = "1.1.1.1";

    os_calloc(3, sizeof(keyentry), keys->keyentries[1]);
    keys->keyentries[1]->keyid = 1;
    keys->keyentries[1]->id = "002";
    keys->keyentries[1]->name = "agent2";
    os_calloc(1, sizeof(os_ip), keys->keyentries[1]->ip);
    os_calloc(1, sizeof(os_ipv4), keys->keyentries[1]->ip->ipv4);
    keys->keyentries[1]->ip->ipv4->netmask = 0xFFFFFFFF;
    keys->keyentries[1]->ip->ip = "2.2.2.2";
    keys->keyentries[1]->time_added = 1628683533;

    *state = keys;
    test_mode = 1;

    return 0;
}

static int teardown_config(void **state)
{
    keystore *keys = *(keystore **)state;

    for (int i = 0; i < keys->keysize; i++) {
        free(keys->keyentries[i]->ip->ipv4);
        free(keys->keyentries[i]->ip);
        free(keys->keyentries[i]);
    }

    free(keys->keyentries);
    free(keys);

    test_mode = 0;

    return 0;
}

// Wraps

int __wrap_TempFile(File *file, const char *source, int copy) {
    file->name = mock_type(char *);
    file->fp = mock_type(FILE *);
    check_expected(source);
    check_expected(copy);
    return mock_type(int);
}

ino_t __wrap_File_Inode(const char *file) {
    check_expected(file);
    return mock_type(ino_t);
}

/* When set, rbtree_init() leaves this errno behind. A reload calls it between opening the keys file and
 * opening the counter files, which lets a test give each open its own errno. */
static int errno_after_rbtree_init = 0;

rb_tree *__wrap_rbtree_init() {
    rb_tree *tree = __real_rbtree_init();

    if (errno_after_rbtree_init) {
        errno = errno_after_rbtree_init;
    }

    return tree;
}

// Test OS_IsAllowedID
void test_OS_IsAllowedID_id_NULL(void **state)
{
    keystore keys;

    const char * id = NULL;

    int ret = OS_IsAllowedID(&keys, id);

    assert_int_equal(ret, -1);

}

void test_OS_IsAllowedID_entry_NULL(void **state)
{
    test_mode = 1;

    keystore *keys = NULL;
    os_calloc(1, sizeof(keystore), keys);
    keys->keytree_id = (rb_tree*)1;

    keyentry * data = NULL;

    const char * id = "12345";

    expect_value(__wrap_rbtree_get, tree, keys->keytree_id);
    expect_string(__wrap_rbtree_get, key, id);
    will_return(__wrap_rbtree_get, data);

    int ret = OS_IsAllowedID(keys, id);

    assert_int_equal(ret, -1);

    os_free(keys);

}

void test_OS_IsAllowedID_entry_OK(void **state)
{
    test_mode = 1;

    keystore *keys = NULL;
    os_calloc(1, sizeof(keystore), keys);
    keys->keytree_id = (rb_tree*)1;

    keyentry * data = NULL;
    os_calloc(1, sizeof(keyentry), data);
    data->keyid = 0;

    const char * id = "12345";

    expect_value(__wrap_rbtree_get, tree, keys->keytree_id);
    expect_string(__wrap_rbtree_get, key, id);
    will_return(__wrap_rbtree_get, data);


    int ret = OS_IsAllowedID(keys, id);

    assert_int_equal(ret, 0);

    os_free(keys);

    os_free(data);

}

// Test w_get_agent_net_protocol_from_keystore
void test_w_get_agent_net_protocol_from_keystore_uninitialized_keystore(void **state)
{
    test_mode = 1;

    keystore *keys = NULL;
    os_calloc(1, sizeof(keystore), keys);
    keys->keytree_id = NULL;

    const char * id = "12345";

    int ret = w_get_agent_net_protocol_from_keystore(keys, id);

    assert_int_equal(ret, -1);

    os_free(keys);
}

void test_w_get_agent_net_protocol_from_keystore_key_NULL(void **state)
{
    test_mode = 1;

    //test_OS_IsAllowedID_entry_NULL
    keystore *keys = NULL;
    os_calloc(1, sizeof(keystore), keys);
    keys->keytree_id = (rb_tree*)1;

    keyentry * data = NULL;

    const char * id = "12345";

    expect_value(__wrap_rbtree_get, tree, keys->keytree_id);
    expect_string(__wrap_rbtree_get, key, id);
    will_return(__wrap_rbtree_get, data);

    int ret = w_get_agent_net_protocol_from_keystore(keys, id);

    assert_int_equal(ret, -1);

    os_free(keys);

}

void test_w_get_agent_net_protocol_from_keystore_OK(void **state)
{
    test_mode = 1;

    //test_OS_IsAllowedID_entry_OK
    keystore *keys = NULL;
    os_calloc(1, sizeof(keystore), keys);
    keys->keytree_id = (rb_tree*)1;
    os_calloc(1, sizeof(keyentry *), keys->keyentries);
    os_calloc(1, sizeof(keyentry), keys->keyentries[0]);
    keys->keyentries[0]->net_protocol = 1;

    keyentry * data = NULL;
    os_calloc(1, sizeof(keyentry), data);
    data->keyid = 0;

    const char * id = "12345";

    expect_value(__wrap_rbtree_get, tree, keys->keytree_id);
    expect_string(__wrap_rbtree_get, key, id);
    will_return(__wrap_rbtree_get, data);

    int ret = w_get_agent_net_protocol_from_keystore(keys, id);

    assert_int_equal(ret, 1);

    os_free(keys->keyentries[0])
    os_free(keys->keyentries)
    os_free(keys);

    os_free(data);

}

// Test OS_ReadTimestamps

void test_OS_ReadTimestamps_file_missing(void **state)
{
    keystore *keys = *(keystore **)state;

    expect_wfopen(TIMESTAMP_FILE, "r", NULL);
    errno = ENOENT;

    int r = OS_ReadTimestamps(keys);
    assert_int_equal(r, 0);
}

void test_OS_ReadTimestamps_file_error(void **state)
{
    keystore *keys = *(keystore **)state;

    expect_wfopen(TIMESTAMP_FILE, "r", NULL);
    errno = EACCES;

    int r = OS_ReadTimestamps(keys);
    assert_int_equal(r, -1);
}

void test_OS_ReadTimestamps_wrong_line(void **state)
{
    keystore *keys = *(keystore **)state;
    expect_wfopen(TIMESTAMP_FILE, "r", (FILE *)1);

    expect_fclose((FILE *)1, 0);
    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, "000 wrong line\n");
    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, NULL);

    int r = OS_ReadTimestamps(keys);
    assert_int_equal(r, 0);
}

void test_OS_ReadTimestamps_valid_line(void **state)
{
    keystore *keys = *(keystore **)state;

    struct tm tm = {
        .tm_sec = 11,
        .tm_min = 36,
        .tm_hour = 14,
        .tm_mday = 11,
        .tm_mon = 7,
        .tm_year = 121,
        .tm_isdst = -1
    };

    expect_wfopen(TIMESTAMP_FILE, "r", (FILE *)1);
    expect_fclose((FILE *)1, 0);
    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, "001 agent1 1.1.1.1 2021-08-11 14:36:11\n");
    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, NULL);
    expect_value(__wrap_rbtree_get, tree, NULL);
    expect_string(__wrap_rbtree_get, key, "001");
    will_return(__wrap_rbtree_get, keys->keyentries[0]);

    int r = OS_ReadTimestamps(keys);
    assert_int_equal(r, 0);

    assert_int_equal(keys->keyentries[0]->time_added, mktime(&tm));
    assert_int_equal(keys->keyentries[1]->time_added, 1628683533);
}

// Test OS_ReadKeys

#define TEST_RAW_KEY "6dd186d1740f6c80d4d380ebe72c8061db175881e07e809eb44404c836a7ef96"

static void expect_key_added(void)
{
    expect_string(__wrap_OS_IsValidIP, ip_address, "any");
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
}

void test_OS_ReadKeys_name_length(void **state)
{
    keystore keys;
    char longest_name[KEYSIZE + 1];
    char too_long_name[KEYSIZE + 2];
    char too_long_id[KEYSIZE + 2];
    char longest_name_line[OS_SIZE_512];
    char too_long_name_line[OS_SIZE_512];
    char too_long_id_line[OS_SIZE_512];
    char error[OS_SIZE_512];

    memset(&keys, 0, sizeof(keys));
    memset(longest_name, 'a', KEYSIZE);
    longest_name[KEYSIZE] = '\0';
    memset(too_long_name, 'b', KEYSIZE + 1);
    too_long_name[KEYSIZE + 1] = '\0';
    memset(too_long_id, '9', KEYSIZE + 1);
    too_long_id[KEYSIZE + 1] = '\0';

    OS_PassEmptyKeyfile();
    test_mode = 1;

    expect_string(__wrap_File_DateofChange, file, KEYS_FILE);
    will_return(__wrap_File_DateofChange, 1);
    expect_string(__wrap_File_Inode, file, KEYS_FILE);
    will_return(__wrap_File_Inode, 1);
    expect_wfopen(KEYS_FILE, "r", (FILE *)1);

    // The longest name an agent may have is read whole
    snprintf(longest_name_line, sizeof(longest_name_line), "001 %s any " TEST_RAW_KEY "\n", longest_name);
    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, longest_name_line);
    expect_key_added();

    // A longer one is not loaded as a shorter name
    snprintf(too_long_name_line, sizeof(too_long_name_line), "002 %s any " TEST_RAW_KEY "\n", too_long_name);
    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, too_long_name_line);
    expect_string(__wrap__merror, formatted_msg, "(1401): Error reading authentication key: '002'.");

    // Neither is an entry whose ID does not fit
    snprintf(too_long_id_line, sizeof(too_long_id_line), "%s agent3 any " TEST_RAW_KEY "\n", too_long_id);
    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, too_long_id_line);
    snprintf(error, sizeof(error), "(1401): Error reading authentication key: '%.*s'.", KEYSIZE, too_long_id);
    expect_string(__wrap__merror, formatted_msg, error);

    // An ordinary entry after them is loaded
    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, "004 agent4 any " TEST_RAW_KEY "\n");
    expect_key_added();

    expect_value(__wrap_fgets, __stream, 1);
    will_return(__wrap_fgets, NULL);
    expect_fclose((FILE *)1, 0);

    OS_ReadKeys(&keys, W_RAW_KEY, 0);

    assert_int_equal(keys.keysize, 2);
    assert_string_equal(keys.keyentries[0]->id, "001");
    assert_int_equal(strlen(keys.keyentries[0]->name), KEYSIZE);
    assert_string_equal(keys.keyentries[0]->name, longest_name);
    assert_string_equal(keys.keyentries[1]->id, "004");
    assert_string_equal(keys.keyentries[1]->name, "agent4");

    test_mode = 0;
    OS_FreeKeys(&keys);
}

// Test OS_WriteTimestamps

void test_OS_WriteTimestamps_file_error(void **state)
{
    keystore *keys = *(keystore **)state;

    expect_string(__wrap_TempFile, source, TIMESTAMP_FILE);
    expect_value(__wrap_TempFile, copy, 0);
    will_return(__wrap_TempFile, NULL);
    will_return(__wrap_TempFile, NULL);
    will_return(__wrap_TempFile, -1);
    expect_string(__wrap__merror, formatted_msg, "Couldn't open timestamp file for writing.");

    int r = OS_WriteTimestamps(keys);
    assert_int_equal(r, -1);
}

void test_OS_WriteTimestamps_file_write(void **state)
{
    keystore *keys = *(keystore **)state;
    char timestamp[40];
    struct tm tm = { .tm_sec = 0 };

    strftime(timestamp, 40, "002 agent2 2.2.2.2 %Y-%m-%d %H:%M:%S\n", localtime_r(&keys->keyentries[1]->time_added, &tm));

    expect_string(__wrap_TempFile, source, TIMESTAMP_FILE);
    expect_value(__wrap_TempFile, copy, 0);
    will_return(__wrap_TempFile, strdup(TIMESTAMP_FILE ".bak"));
    will_return(__wrap_TempFile, (FILE *)1);
    will_return(__wrap_TempFile, 0);
    expect_fprintf((FILE *)1, timestamp, 0);
    expect_fclose((FILE *)1, 0);
    expect_string(__wrap_OS_MoveFile, src, TIMESTAMP_FILE ".bak");
    expect_string(__wrap_OS_MoveFile, dst, TIMESTAMP_FILE);
    will_return(__wrap_OS_MoveFile, 0);

    int r = OS_WriteTimestamps(keys);
    assert_int_equal(r, 0);
}

void test_OS_WriteTimestamps_write_error(void **state)
{
    keystore *keys = *(keystore **)state;
    char timestamp[40];
    struct tm tm = { .tm_sec = 0 };

    strftime(timestamp, 40, "002 agent2 2.2.2.2 %Y-%m-%d %H:%M:%S\n", localtime_r(&keys->keyentries[1]->time_added, &tm));

    expect_string(__wrap_TempFile, source, TIMESTAMP_FILE);
    expect_value(__wrap_TempFile, copy, 0);
    will_return(__wrap_TempFile, strdup(TIMESTAMP_FILE ".bak"));
    will_return(__wrap_TempFile, (FILE *)1);
    will_return(__wrap_TempFile, 0);
    expect_fprintf((FILE *)1, timestamp, -1);
    expect_fclose((FILE *)1, 0);
    expect_string(__wrap_unlink, file, "queue/agents-timestamp.bak");
    will_return(__wrap_unlink, 0);
    expect_string(__wrap__merror, formatted_msg, "(1110): Could not write file 'queue/agents-timestamp.bak' due to [(28)-(No space left on device)].");
    errno = ENOSPC;

    int r = OS_WriteTimestamps(keys);
    assert_int_equal(r, -1);
}

void test_OS_WriteTimestamps_close_error(void **state)
{
    keystore *keys = *(keystore **)state;
    char timestamp[40];
    struct tm tm = { .tm_sec = 0 };

    strftime(timestamp, 40, "002 agent2 2.2.2.2 %Y-%m-%d %H:%M:%S\n", localtime_r(&keys->keyentries[1]->time_added, &tm));

    expect_string(__wrap_TempFile, source, TIMESTAMP_FILE);
    expect_value(__wrap_TempFile, copy, 0);
    will_return(__wrap_TempFile, strdup(TIMESTAMP_FILE ".bak"));
    will_return(__wrap_TempFile, (FILE *)1);
    will_return(__wrap_TempFile, 0);
    expect_fprintf((FILE *)1, timestamp, 0);
    expect_fclose((FILE *)1, -1);
    expect_string(__wrap_unlink, file, "queue/agents-timestamp.bak");
    will_return(__wrap_unlink, 0);
    expect_string(__wrap__merror, formatted_msg, "(1140): Could not close file 'queue/agents-timestamp.bak' due to [(28)-(No space left on device)].");
    errno = ENOSPC;

    int r = OS_WriteTimestamps(keys);
    assert_int_equal(r, -1);
}

void test_OS_WriteTimestamps_move_error(void **state)
{
    keystore *keys = *(keystore **)state;
    char timestamp[40];
    struct tm tm = { .tm_sec = 0 };

    strftime(timestamp, 40, "002 agent2 2.2.2.2 %Y-%m-%d %H:%M:%S\n", localtime_r(&keys->keyentries[1]->time_added, &tm));

    expect_string(__wrap_TempFile, source, TIMESTAMP_FILE);
    expect_value(__wrap_TempFile, copy, 0);
    will_return(__wrap_TempFile, strdup(TIMESTAMP_FILE ".bak"));
    will_return(__wrap_TempFile, (FILE *)1);
    will_return(__wrap_TempFile, 0);
    expect_fprintf((FILE *)1, timestamp, 0);
    expect_fclose((FILE *)1, 0);
    expect_string(__wrap_OS_MoveFile, src, TIMESTAMP_FILE ".bak");
    expect_string(__wrap_OS_MoveFile, dst, TIMESTAMP_FILE);
    will_return(__wrap_OS_MoveFile, -1);
    expect_string(__wrap_unlink, file, "queue/agents-timestamp.bak");
    will_return(__wrap_unlink, 0);

    int r = OS_WriteTimestamps(keys);
    assert_int_equal(r, -1);
}

// Test w_get_key_hash

void test_w_get_key_hash_empty_parameters(void **state){
    keyentry *keys = NULL;
    os_sha1 output = {0};
    int ret;

    expect_string(__wrap__mdebug2, formatted_msg, "Unable to hash agent's key due to empty parameters.");
    ret = w_get_key_hash(keys, output);

    assert_int_equal(ret, OS_INVALID);
}

void test_w_get_key_hash_empty_value(void **state){
    keyentry *keys = NULL;
    os_sha1 output = {0};
    int ret;
    os_calloc(1, sizeof (keyentry), keys);
    keys->id = "001";
    keys->name = "debian10";
    keys->raw_key = NULL;

    expect_string(__wrap__mdebug2, formatted_msg, "Unable to hash agent's key due to empty value.");
    ret = w_get_key_hash(keys, output);
    assert_int_equal(ret, OS_INVALID);

    os_free(keys);
}

void test_w_get_key_hash_success(void **state){
    keyentry *keys = NULL;
    os_sha1 output = {0};
    int ret;
    os_calloc(1, sizeof (keyentry), keys);
    keys->id = "001";
    keys->name = "debian10";
    keys->raw_key = "6dd186d1740f6c80d4d380ebe72c8061db175881e07e809eb44404c836a7ef96";

    ret = w_get_key_hash(keys, output);

    assert_string_equal(output, "e0735a4a2c9bf633bac9b58f194cc8649537b394");
    assert_int_equal(ret, OS_SUCCESS);

    os_free(keys);
}

// Test move_netdata

/* Agent 001 as a client.keys reload leaves it: the counters the reload read from its rids file, and
 * its key material. */
typedef struct {
    keystore keys;
    keyentry *entries[2];
    keyentry entry;
    os_ip ip;
} netdata_store;

static void netdata_store_init(netdata_store *store, const char *encryption_key, unsigned int global,
                               unsigned int local, int sock)
{
    memset(store, 0, sizeof(*store));
    store->ip.ip = "1.1.1.1";
    store->entry.id = "001";
    store->entry.ip = &store->ip;
    store->entry.keyid = 0;
    store->entry.encryption_key = (char *)encryption_key;
    store->entry.global = global;
    store->entry.local = local;
    store->entry.sock = sock;
    store->entries[0] = &store->entry;
    store->keys.keyentries = store->entries;
    store->keys.keysize = 1;
    store->keys.keytree_id = (rb_tree *)1;
    store->keys.keytree_sock = rbtree_init();
}

static void netdata_move(netdata_store *reloaded, netdata_store *old)
{
    expect_value(__wrap_rbtree_get, tree, reloaded->keys.keytree_id);
    expect_string(__wrap_rbtree_get, key, "001");
    will_return(__wrap_rbtree_get, &reloaded->entry);

    move_netdata(&reloaded->keys, &old->keys);

    rbtree_destroy(reloaded->keys.keytree_sock);
    rbtree_destroy(old->keys.keytree_sock);
}

void test_move_netdata_carries_counters_ahead_of_rids(void **state)
{
    netdata_store old;
    netdata_store reloaded;

    /* In memory the agent reached 1000:20; the rids file was last flushed at 990:3. A frame captured at
     * 995:0 would be ahead of the file's counters, but not of the carried ones. */
    netdata_store_init(&old, "key-a", 1000, 20, 7);
    netdata_store_init(&reloaded, "key-a", 990, 3, -1);

    netdata_move(&reloaded, &old);

    assert_int_equal(reloaded.entry.global, 1000);
    assert_int_equal(reloaded.entry.local, 20);
    assert_int_equal(reloaded.entry.sock, 7);
}

void test_move_netdata_carries_local_counter_ahead_of_rids(void **state)
{
    netdata_store old;
    netdata_store reloaded;

    netdata_store_init(&old, "key-a", 990, 20, 7);
    netdata_store_init(&reloaded, "key-a", 990, 3, -1);

    netdata_move(&reloaded, &old);

    assert_int_equal(reloaded.entry.global, 990);
    assert_int_equal(reloaded.entry.local, 20);
}

void test_move_netdata_keeps_rids_counters_ahead_of_memory(void **state)
{
    netdata_store old;
    netdata_store reloaded;

    netdata_store_init(&old, "key-a", 1000, 20, 7);
    netdata_store_init(&reloaded, "key-a", 1001, 0, -1);

    netdata_move(&reloaded, &old);

    assert_int_equal(reloaded.entry.global, 1001);
    assert_int_equal(reloaded.entry.local, 0);
    assert_int_equal(reloaded.entry.sock, 7);
}

void test_move_netdata_replaced_key_keeps_rids_counters(void **state)
{
    netdata_store old;
    netdata_store reloaded;

    /* The agent enrolled again with a new key: it starts a new sequence, so the old counters must not
     * hold its messages back. */
    netdata_store_init(&old, "key-a", 1000, 20, 7);
    netdata_store_init(&reloaded, "key-b", 0, 0, -1);

    netdata_move(&reloaded, &old);

    assert_int_equal(reloaded.entry.global, 0);
    assert_int_equal(reloaded.entry.local, 0);
    assert_int_equal(reloaded.entry.sock, 7);
}

/* OS_DeleteSocketOwnedBy(): a socket number is deleted only while the map binds it to the agent */

static int owned_calls = 0;
static int owned_sock = -1;

static void owned_callback(int sock)
{
    owned_calls++;
    owned_sock = sock;
}

static void socket_store_init(netdata_store *store, int sock)
{
    netdata_store_init(store, "key", 0, 0, sock);
    w_mutex_init(&store->keys.keytree_sock_mutex, NULL);
    w_mutex_init(&store->entry.mutex, NULL);
    store->entry.conflict_ts = 5;
    assert_non_null(rbtree_insert(store->keys.keytree_sock, "7", &store->entry));
    owned_calls = 0;
    owned_sock = -1;
}

static void expect_socket_lookup(netdata_store *store, const char *strsock, keyentry *found)
{
    expect_value(__wrap_rbtree_get, tree, store->keys.keytree_sock);
    expect_string(__wrap_rbtree_get, key, strsock);
    will_return(__wrap_rbtree_get, found);
}

void test_OS_DeleteSocketOwnedBy_deletes_the_agents_socket(void **state)
{
    (void)state;
    netdata_store store;

    socket_store_init(&store, 7);
    expect_socket_lookup(&store, "7", &store.entry);

    assert_int_equal(OS_DeleteSocketOwnedBy(&store.keys, 7, "001", owned_callback), 0);

    // The callback ran once, for that socket, and the entry no longer names it
    assert_int_equal(owned_calls, 1);
    assert_int_equal(owned_sock, 7);
    assert_int_equal(store.entry.sock, -1);
    assert_int_equal(store.entry.conflict_ts, 0);
    assert_int_equal(rbtree_delete(store.keys.keytree_sock, "7"), 0);

    rbtree_destroy(store.keys.keytree_sock);
}

void test_OS_DeleteSocketOwnedBy_keeps_the_entry_bound_to_another_socket(void **state)
{
    (void)state;
    netdata_store store;

    // The agent already moved to socket 9: socket 7 is its previous connection, still in the map
    socket_store_init(&store, 9);
    expect_socket_lookup(&store, "7", &store.entry);

    assert_int_equal(OS_DeleteSocketOwnedBy(&store.keys, 7, "001", owned_callback), 0);

    assert_int_equal(owned_calls, 1);
    assert_int_equal(store.entry.sock, 9);
    assert_int_equal(store.entry.conflict_ts, 5);

    rbtree_destroy(store.keys.keytree_sock);
}

void test_OS_DeleteSocketOwnedBy_leaves_another_agents_socket(void **state)
{
    (void)state;
    netdata_store store;

    socket_store_init(&store, 7);
    expect_socket_lookup(&store, "7", &store.entry);

    // The number was closed and taken by agent 001 since it was read from agent 002's entry
    assert_int_equal(OS_DeleteSocketOwnedBy(&store.keys, 7, "002", owned_callback), -1);

    assert_int_equal(owned_calls, 0);
    assert_int_equal(store.entry.sock, 7);
    assert_int_equal(rbtree_delete(store.keys.keytree_sock, "7"), 1);

    rbtree_destroy(store.keys.keytree_sock);
}

void test_OS_DeleteSocketOwnedBy_unknown_socket(void **state)
{
    (void)state;
    netdata_store store;

    socket_store_init(&store, 7);
    expect_socket_lookup(&store, "8", NULL);

    assert_int_equal(OS_DeleteSocketOwnedBy(&store.keys, 8, "001", owned_callback), -1);

    assert_int_equal(owned_calls, 0);
    assert_int_equal(store.entry.sock, 7);

    rbtree_destroy(store.keys.keytree_sock);
}

// Test OS_UpdateKeys

static int setup_reload(void **state)
{
    test_mode = 1;
    errno_after_rbtree_init = 0;
    counter_open_failures = 0;
    counter_open_last_report = 0;
    keys_reload_last_report = 0;
    return 0;
}

static int teardown_reload(void **state)
{
    test_mode = 0;
    errno_after_rbtree_init = 0;
    return 0;
}

/* A key store with the agent '001' (counters 9:9 in memory) and the sender entry, as a started manager
 * has it. The keys file was last seen with change time 123 and inode 7. */
static void reload_keys_init(keystore *keys)
{
    keyentry *entry;

    memset(keys, 0, sizeof(*keys));
    os_calloc(2, sizeof(keyentry *), keys->keyentries);
    keys->keysize = 1;
    keys->flags.key_mode = W_RAW_KEY;
    keys->file_change = 123;
    keys->inode = 7;
    keys->keytree_id = rbtree_init();
    keys->keytree_ip = rbtree_init();
    keys->keytree_sock = rbtree_init();
    keys->opened_fp_queue = linked_queue_init();
    w_mutex_init(&keys->keytree_sock_mutex, NULL);

    os_calloc(1, sizeof(keyentry), entry);
    entry->id = strdup("001");
    entry->name = strdup("agent1");
    entry->raw_key = strdup("key");
    os_calloc(1, sizeof(os_ip), entry->ip);
    entry->ip->ip = strdup("1.1.1.1");
    os_calloc(1, sizeof(os_ipv4), entry->ip->ipv4);
    entry->keyid = 0;
    entry->sock = -1;
    entry->global = 9;
    entry->local = 9;
    w_mutex_init(&entry->mutex, NULL);
    keys->keyentries[0] = entry;

    os_calloc(1, sizeof(keyentry), keys->keyentries[1]);
    w_mutex_init(&keys->keyentries[1]->mutex, NULL);
}

static const char *keys_message(const char *format, const char *path, int err, unsigned int failures)
{
    static char messages[4][OS_MAXSTR];
    static unsigned int next = 0;
    char *message = messages[next++ % 4];

    snprintf(message, OS_MAXSTR, format, path, strerror(err), err, failures);
    return message;
}

static const char *reload_deferred_message(void)
{
    return keys_message("Could not open '%s' to reload the agent keys: %s (%d). Keeping the current keys; the reload will be retried.",
                        KEYS_FILE, EMFILE, 0);
}

static const char *counter_open_message(const char *path, int err, unsigned int failures)
{
    return keys_message("Could not open message counter file '%s': %s (%d). Counter not saved; %u such failures since the last report.",
                        path, err, failures);
}

static void expect_keys_file_state(time_t change, ino_t inode)
{
    expect_string(__wrap_File_DateofChange, file, KEYS_FILE);
    will_return(__wrap_File_DateofChange, change);
    expect_string(__wrap_File_Inode, file, KEYS_FILE);
    will_return(__wrap_File_Inode, inode);
}

static void expect_counter_open_fails(const char *path, ino_t inode)
{
    expect_wfopen(path, "r+", NULL);
    expect_string(__wrap_File_Inode, file, path);
    will_return(__wrap_File_Inode, inode);
}

/* The debug lines of a reload, in order */
static void expect_reload_debug_lines(void)
{
    expect_string(__wrap__mdebug2, formatted_msg, "OS_DupKeys");
    expect_string(__wrap__mdebug2, formatted_msg, "Freekeys");
    expect_string(__wrap__mdebug2, formatted_msg, "OS_ReadKeys");
    expect_string(__wrap__minfo, formatted_msg, ENC_READ);
    expect_string(__wrap__mdebug2, formatted_msg, "OS_StartCounter");
    expect_string(__wrap__mdebug2, formatted_msg, "Stored counter.");
    expect_string(__wrap__mdebug2, formatted_msg, "move_netdata");
}

void test_OS_UpdateKeys_defers_when_keys_file_cannot_be_opened(void **state)
{
    keystore keys;

    reload_keys_init(&keys);
    keyentry **entries = keys.keyentries;
    keyentry *entry = keys.keyentries[0];

    /* The keys file changed (456:8) but cannot be opened */
    expect_keys_file_state(456, 8);
    expect_wfopen(KEYS_FILE, "r", NULL);
    expect_string(__wrap__merror, formatted_msg, reload_deferred_message());

    errno = EMFILE;
    assert_int_equal(OS_UpdateKeys(&keys), -1);

    assert_ptr_equal(keys.keyentries, entries);
    assert_ptr_equal(keys.keyentries[0], entry);
    assert_int_equal(keys.keysize, 1);
    assert_int_equal(keys.file_change, 123);
    assert_int_equal(keys.inode, 7);
    assert_int_equal(keys.keyentries[0]->global, 9);
    assert_int_equal(keys.keyentries[0]->local, 9);

    /* Right away again: the same attempt, and no second line */
    expect_keys_file_state(456, 8);
    expect_wfopen(KEYS_FILE, "r", NULL);

    errno = EMFILE;
    assert_int_equal(OS_UpdateKeys(&keys), -1);

    assert_int_equal(keys.file_change, 123);
    assert_int_equal(keys.inode, 7);

    /* The change is still reported, so the reload is retried */
    expect_string(__wrap_File_DateofChange, file, KEYS_FILE);
    will_return(__wrap_File_DateofChange, 456);
    assert_int_not_equal(OS_CheckUpdateKeys(&keys), 0);

    OS_FreeKeys(&keys);
}

void test_OS_UpdateKeys_reloads_with_a_single_open(void **state)
{
    keystore keys;
    keyentry surrogate;

    memset(&surrogate, 0, sizeof(surrogate));
    surrogate.keyid = 0;

    reload_keys_init(&keys);

    expect_keys_file_state(456, 8);
    expect_wfopen(KEYS_FILE, "r", (FILE *)1234);

    expect_reload_debug_lines();

    /* The one keys file: the same key, then the end of the file */
    expect_value(__wrap_fgets, __stream, 1234);
    will_return(__wrap_fgets, "001 agent1 1.1.1.1 key\n");
    expect_string(__wrap_OS_IsValidIP, ip_address, "1.1.1.1");
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -3);
    expect_value(__wrap_fgets, __stream, 1234);
    will_return(__wrap_fgets, NULL);
    expect_fclose((FILE *)1234, 0);

    /* The counter files of the agent and of the sender cannot be opened */
    expect_counter_open_fails("queue/rids/001", 0);
    expect_counter_open_fails("queue/rids/sender_counter", 0);
    expect_string(__wrap__merror, formatted_msg, counter_open_message("queue/rids/001", EMFILE, 2));

    expect_any(__wrap_rbtree_get, tree);
    expect_string(__wrap_rbtree_get, key, "001");
    will_return(__wrap_rbtree_get, &surrogate);

    errno_after_rbtree_init = EMFILE;
    assert_int_equal(OS_UpdateKeys(&keys), 0);

    assert_int_equal(keys.keysize, 1);
    assert_string_equal(keys.keyentries[0]->id, "001");
    assert_int_equal(keys.keyentries[0]->global, 9);
    assert_int_equal(keys.keyentries[0]->local, 9);
    assert_int_equal(keys.file_change, 456);
    assert_int_equal(keys.inode, 8);
    assert_non_null(keys.opened_fp_queue);

    OS_FreeKeys(&keys);
}

/* A line whose address does not parse is left out with a warning, the other agents load, and the line
 * is kept as it was for a later rewrite of the file */
void test_OS_UpdateKeys_skips_an_entry_with_an_invalid_address(void **state)
{
    keystore keys;
    keyentry surrogate;
    char warning[OS_MAXSTR];

    memset(&surrogate, 0, sizeof(surrogate));
    surrogate.keyid = 0;

    reload_keys_init(&keys);

    expect_keys_file_state(456, 8);
    expect_wfopen(KEYS_FILE, "r", (FILE *)1234);

    expect_reload_debug_lines();

    expect_value(__wrap_fgets, __stream, 1234);
    will_return(__wrap_fgets, "002 agent2 not-an-address key2\n");
    expect_string(__wrap_OS_IsValidIP, ip_address, "not-an-address");
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, 0);
    snprintf(warning, sizeof(warning),
             "%s line 1: the address 'not-an-address' registered for agent '002' is not a valid address or range; "
             "the agent is ignored until it is fixed.", KEYS_FILE);
    expect_string(__wrap__mwarn, formatted_msg, warning);

    expect_value(__wrap_fgets, __stream, 1234);
    will_return(__wrap_fgets, "001 agent1 1.1.1.1 key\n");
    expect_string(__wrap_OS_IsValidIP, ip_address, "1.1.1.1");
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -3);
    expect_value(__wrap_fgets, __stream, 1234);
    will_return(__wrap_fgets, NULL);
    expect_fclose((FILE *)1234, 0);

    expect_counter_open_fails("queue/rids/001", 0);
    expect_counter_open_fails("queue/rids/sender_counter", 0);
    expect_string(__wrap__merror, formatted_msg, counter_open_message("queue/rids/001", EMFILE, 2));

    expect_any(__wrap_rbtree_get, tree);
    expect_string(__wrap_rbtree_get, key, "001");
    will_return(__wrap_rbtree_get, &surrogate);

    errno_after_rbtree_init = EMFILE;
    assert_int_equal(OS_UpdateKeys(&keys), 0);

    assert_int_equal(keys.keysize, 1);
    assert_string_equal(keys.keyentries[0]->id, "001");
    assert_int_equal(keys.id_counter, 2);
    assert_int_equal(keys.removed_keys_size, 1);
    assert_string_equal(keys.removed_keys[0], "002 agent2 not-an-address key2");

    /* The agent left out still owns its id and its name; a removed entry owns neither */
    os_realloc(keys.removed_keys, 2 * sizeof(char *), keys.removed_keys);
    keys.removed_keys[keys.removed_keys_size++] = strdup("003 !agent3 any key3");

    assert_int_equal(OS_IsSkippedKey(&keys, "002", NULL), 1);
    assert_int_equal(OS_IsSkippedKey(&keys, NULL, "agent2"), 1);
    assert_int_equal(OS_IsSkippedKey(&keys, "001", "agent1"), 0);
    assert_int_equal(OS_IsSkippedKey(&keys, "00", "agent"), 0);
    assert_int_equal(OS_IsSkippedKey(&keys, "0021", "agent22"), 0);
    assert_int_equal(OS_IsSkippedKey(&keys, "003", "!agent3"), 0);
    assert_int_equal(OS_IsSkippedKey(&keys, NULL, NULL), 0);

    /* Deleting it takes its line away and hands back what the line said; a loaded or a removed entry
     * is not this function's */
    char name[32];
    char ip[32];

    assert_int_equal(OS_DeleteSkippedKey(&keys, "001", 1, name, sizeof(name), ip, sizeof(ip)), -1);
    assert_int_equal(OS_DeleteSkippedKey(&keys, "003", 1, name, sizeof(name), ip, sizeof(ip)), -1);
    assert_int_equal(OS_DeleteSkippedKey(&keys, "002", 1, name, sizeof(name), ip, sizeof(ip)), 0);
    assert_string_equal(name, "agent2");
    assert_string_equal(ip, "not-an-address");
    assert_int_equal(keys.removed_keys_size, 1);
    assert_string_equal(keys.removed_keys[0], "003 !agent3 any key3");
    assert_int_equal(OS_IsSkippedKey(&keys, "002", "agent2"), 0);

    OS_FreeKeys(&keys);
}

/* Last of the three: the keys file may be missing from now on (there is no way back) */
void test_OS_UpdateKeys_missing_keys_file_empties_keystore(void **state)
{
    keystore keys;

    reload_keys_init(&keys);
    OS_PassEmptyKeyfile();

    expect_keys_file_state(-1, 0);
    expect_wfopen(KEYS_FILE, "r", NULL);

    expect_reload_debug_lines();

    /* Only the sender's counter file is left to open, and it cannot be */
    expect_counter_open_fails("queue/rids/sender_counter", 0);
    expect_string(__wrap__merror, formatted_msg, counter_open_message("queue/rids/sender_counter", EMFILE, 1));

    /* The old key '001' is not in the empty keystore */
    expect_any(__wrap_rbtree_get, tree);
    expect_string(__wrap_rbtree_get, key, "001");
    will_return(__wrap_rbtree_get, NULL);

    errno_after_rbtree_init = EMFILE;
    errno = ENOENT;
    assert_int_equal(OS_UpdateKeys(&keys), 0);

    assert_int_equal(keys.keysize, 0);
    /* the shared wrapper returns an int, so only the low 32 bits are defined */
    assert_int_equal((int) keys.file_change, -1);
    assert_int_equal(keys.inode, 0);

    OS_FreeKeys(&keys);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        // Tests OS_DeleteSocketOwnedBy
        cmocka_unit_test(test_OS_DeleteSocketOwnedBy_deletes_the_agents_socket),
        cmocka_unit_test(test_OS_DeleteSocketOwnedBy_keeps_the_entry_bound_to_another_socket),
        cmocka_unit_test(test_OS_DeleteSocketOwnedBy_leaves_another_agents_socket),
        cmocka_unit_test(test_OS_DeleteSocketOwnedBy_unknown_socket),
        // Tests OS_IsAllowedID
        cmocka_unit_test(test_OS_IsAllowedID_id_NULL),
        cmocka_unit_test(test_OS_IsAllowedID_entry_NULL),
        cmocka_unit_test(test_OS_IsAllowedID_entry_OK),
        // Tests w_get_agent_net_protocol_from_keystore
        cmocka_unit_test(test_w_get_agent_net_protocol_from_keystore_uninitialized_keystore),
        cmocka_unit_test(test_w_get_agent_net_protocol_from_keystore_key_NULL),
        cmocka_unit_test(test_w_get_agent_net_protocol_from_keystore_OK),
        // Test OS_ReadTimestamps
        cmocka_unit_test_setup_teardown(test_OS_ReadTimestamps_file_missing, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_OS_ReadTimestamps_file_error, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_OS_ReadTimestamps_wrong_line, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_OS_ReadTimestamps_valid_line, setup_config, teardown_config),
        // Test OS_WriteTimestamps
        cmocka_unit_test_setup_teardown(test_OS_WriteTimestamps_file_error, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_OS_WriteTimestamps_file_write, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_OS_WriteTimestamps_write_error, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_OS_WriteTimestamps_close_error, setup_config, teardown_config),
        cmocka_unit_test_setup_teardown(test_OS_WriteTimestamps_move_error, setup_config, teardown_config),
        // Test w_get_key_hash
        cmocka_unit_test(test_w_get_key_hash_empty_parameters),
        cmocka_unit_test(test_w_get_key_hash_empty_value),
        cmocka_unit_test(test_w_get_key_hash_success),
        // Test move_netdata
        cmocka_unit_test(test_move_netdata_carries_counters_ahead_of_rids),
        cmocka_unit_test(test_move_netdata_carries_local_counter_ahead_of_rids),
        cmocka_unit_test(test_move_netdata_keeps_rids_counters_ahead_of_memory),
        cmocka_unit_test(test_move_netdata_replaced_key_keeps_rids_counters),
        cmocka_unit_test(test_OS_ReadKeys_name_length),

        cmocka_unit_test_setup_teardown(test_OS_UpdateKeys_defers_when_keys_file_cannot_be_opened, setup_reload, teardown_reload),
        cmocka_unit_test_setup_teardown(test_OS_UpdateKeys_reloads_with_a_single_open, setup_reload, teardown_reload),
        cmocka_unit_test_setup_teardown(test_OS_UpdateKeys_skips_an_entry_with_an_invalid_address, setup_reload, teardown_reload),
        cmocka_unit_test_setup_teardown(test_OS_UpdateKeys_missing_keys_file_empties_keystore, setup_reload, teardown_reload)
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
