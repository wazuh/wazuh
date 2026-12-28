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
#include <sys/stat.h>

#include "../wrappers/common.h"
#include "../wrappers/wazuh/os_crypto/sha256_op_wrappers.h"
#include "../wrappers/wazuh/shared/hash_op_wrappers.h"
#include "../wrappers/wazuh/shared/agent_op_wrappers.h"
#include "../wrappers/posix/dirent_wrappers.h"
#include "../wrappers/posix/unistd_wrappers.h"
#include "../wrappers/wazuh/remoted/request_wrappers.h"
#include "../wrappers/wazuh/remoted/remoted_op_wrappers.h"
#include "../wrappers/wazuh/shared/wazuhdb_queries_op_wrappers.h"
#include "../wrappers/wazuh/shared/hash_op_wrappers.h"

#ifdef TEST_SERVER
#define ARGV0 "wazuh-manager-remoted"
#endif

#include "wdb.h"
#include "remoted.h"
#include "module_limits.h"
#include "manager.c"

int lookfor_agent_group(const char *agent_id, char *msg, char **r_group, int* wdb_sock);
void rem_reject_log_reset(void);

/* Wrapper for get_cluster_name */
char* __wrap_get_cluster_name(void) {
    return mock_ptr_type(char *);
}

/* Wrapper for get_node_name */
char* __wrap_get_node_name(void) {
    return mock_ptr_type(char *);
}

/* legacy_ar_conf_load() is reached by every c_files() test: it stays quiet (no ar.conf, so no 4.x
 * sums are computed) unless a test sets mock_legacy_ar_conf_load. */
static bool mock_legacy_ar_conf_load = false;

int __wrap_legacy_ar_conf_load(const char *path, char **content, size_t *length, os_md5 sum, char *reason,
                               size_t reason_size) {
    if (!mock_legacy_ar_conf_load) {
        *content = NULL;
        *length = 0;
        reason[0] = '\0';
        return LEGACY_AR_CONF_ABSENT;
    }

    check_expected(path);

    const char *mocked = mock_ptr_type(const char *);
    *content = mocked ? strdup(mocked) : NULL;
    *length = mocked ? strlen(mocked) : 0;
    snprintf(sum, sizeof(os_md5), "%s", mock_ptr_type(const char *));
    snprintf(reason, reason_size, "%s", mock_ptr_type(const char *));

    return mock_type(int);
}

/* One mocked legacy_ar_conf_load() answer */
static void will_load_ar_conf(const char *content, const char *sum, const char *reason, int state) {
    expect_string(__wrap_legacy_ar_conf_load, path, LEGACY_AR_CONF_FILE);
    will_return(__wrap_legacy_ar_conf_load, content);
    will_return(__wrap_legacy_ar_conf_load, sum);
    will_return(__wrap_legacy_ar_conf_load, reason);
    will_return(__wrap_legacy_ar_conf_load, state);
}

int __wrap_legacy_merged_sum(const char *merged_path, __attribute__((unused)) const char *ar_conf,
                             __attribute__((unused)) size_t ar_conf_length, os_md5 current, os_md5 legacy) {
    check_expected(merged_path);

    snprintf(current, sizeof(os_md5), "%s", mock_ptr_type(const char *));
    snprintf(legacy, sizeof(os_md5), "%s", mock_ptr_type(const char *));

    return mock_type(int);
}

static void reset_legacy_ar_conf(void) {
    os_free(legacy_ar_conf);
    legacy_ar_conf_len = 0;
    memset(legacy_ar_conf_sum, 0, sizeof(os_md5));
    legacy_ar_conf_state = LEGACY_AR_CONF_NOT_LOADED;
    legacy_ar_conf_reason[0] = '\0';
    mock_legacy_ar_conf_load = false;
}

static void set_legacy_ar_conf(const char *content, const char *sum) {
    os_free(legacy_ar_conf);
    legacy_ar_conf = strdup(content);
    legacy_ar_conf_len = strlen(content);
    snprintf(legacy_ar_conf_sum, sizeof(os_md5), "%s", sum);
}

/* tests */

#define LONG_PATH "214-characters-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

void keyentry_init(keyentry *key, char *name, char *id, char *ip, char *raw_key) {
    os_calloc(1, sizeof(os_ip), key->ip);
    key->ip->ip = ip ? strdup(ip) : NULL;
    key->name = name ? strdup(name) : NULL;
    key->id = id ? strdup(id) : NULL;
    key->raw_key = raw_key ? strdup(raw_key) : NULL;
}

void free_keyentry(keyentry *key) {
    os_free(key->ip->ip);
    os_free(key->ip);
    os_free(key->name);
    os_free(key->id);
    os_free(key->raw_key);
}

static void free_group(void *data) {
    if (data) {
        group_t *group = (group_t *)data;
        if (group->f_time) {
            OSHash_Clean(group->f_time, free_file_time);
        }
        os_free(group->name);
        os_free(group);
    }
}

static void free_group_c_group(void *data) {
    if (data) {
        group_t *group = (group_t *)data;
        os_free(group->name);
        os_free(group);
    }
}

static int setup_globals(void ** state) {
    test_mode = 1;

    return 0;
}

static int setup_globals_no_test_mode(void ** state) {
    test_mode = 0;

    return 0;
}

static int teardown_globals(void ** state) {
    test_mode = 0;

    return 0;
}

static int setup_test_mode(void ** state) {
    test_mode = 1;

    return 0;
}

static int teardown_test_mode(void ** state) {
    test_mode = 0;

    return 0;
}

int __wrap_send_msg(const char *agent_id, const char *msg, ssize_t msg_length) {
    check_expected(agent_id);
    check_expected(msg);
    return 0;
}

static int test_setup_group(void ** state) {
    test_mode = 1;
    return 0;
}

static int test_teardown_group(void ** state) {
    test_mode = 0;
    return 0;
}

static int test_c_group_setup(void ** state) {
    group_t *group = NULL;

    test_mode = 0;

    groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), group);
    group->name = strdup("test_default");
    OSHash_Add_ex(groups, "test_default", group);

    test_mode = 1;

    state[0] = group;

    return 0;
}

static int test_find_group_setup(void ** state) {
    group_t *group1 = NULL;
    group_t *group2 = NULL;

    test_mode = 0;

    groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), group1);
    group1->name = strdup("test_default");
    snprintf(group1->merged_sum, 17, "ABCDEF1234567890");
    OSHash_Add_ex(groups, "test_default", group1);

    os_calloc(1, sizeof(group_t), group2);
    group2->name = strdup("test_test_default");
    snprintf(group2->merged_sum, 17, "ABCDEF1234567809");
    OSHash_Add_ex(groups, "test_test_default", group2);

    test_mode = 1;

    state[0] = group1;
    state[1] = group2;

    return 0;
}

static int test_process_deleted_groups_setup(void ** state) {
    group_t *group1 = NULL;
    group_t *group2 = NULL;

    test_mode = 0;

    os_calloc(1, sizeof(group_t), group1);
    group1->name = strdup("test_default");

    os_calloc(1, sizeof(group_t), group2);
    group2->name = strdup("test_test_default");

    test_mode = 1;

    state[0] = group1;
    state[1] = group2;

    return 0;
}

static int test_find_multi_group_setup(void ** state) {
    group_t *multigroup1 = NULL;
    group_t *multigroup2 = NULL;

    test_mode = 0;

    multi_groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), multigroup1);
    multigroup1->name = strdup("test_default2");
    snprintf(multigroup1->merged_sum, 17, "1234567890ABCDEF");
    OSHash_Add_ex(multi_groups, "test_default2", multigroup1);

    os_calloc(1, sizeof(group_t), multigroup2);
    multigroup2->name = strdup("test_test_default2");
    snprintf(multigroup2->merged_sum, 17, "1234567890ABCDFE");
    OSHash_Add_ex(multi_groups, "test_test_default2", multigroup2);

    test_mode = 1;

    state[0] = multigroup1;
    state[1] = multigroup2;

    return 0;
}

static int test_process_deleted_multi_groups_setup(void ** state) {
    group_t *multigroup1 = NULL;
    group_t *multigroup2 = NULL;

    test_mode = 0;

    os_calloc(1, sizeof(group_t), multigroup1);
    multigroup1->name = strdup("test_default2");

    os_calloc(1, sizeof(group_t), multigroup2);
    multigroup2->name = strdup("test_test_default2");

    test_mode = 1;

    state[0] = multigroup1;
    state[1] = multigroup2;

    return 0;
}

static int test_ftime_changed_setup(void ** state) {
    file_time *file1 = NULL;
    file_time *file2 = NULL;
    file_time *file3 = NULL;
    file_time *file4 = NULL;

    test_mode = 0;

    os_calloc(1, sizeof(file_time), file1);
    file1->name = strdup("file1");
    file1->stamp.m_time.tv_sec = 123456789;

    os_calloc(1, sizeof(file_time), file2);
    file2->name = strdup("file2");
    file2->stamp.m_time.tv_sec = 123456798;

    test_mode = 1;

    state[0] = file1;
    state[1] = file2;

    return 0;
}

static int test_process_group_setup(void ** state) {
    group_t *group = NULL;
    file_time *file = NULL;

    test_mode = 0;

    groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), group);
    group->name = strdup("test_default");
    group->f_time = OSHash_Create();
    os_calloc(1, sizeof(file_time), file);
    file->name = strdup("merged.mg");
    file->stamp.m_time.tv_sec = 123456789;
    OSHash_Add_ex(group->f_time, "merged.mg", file);
    strncpy(group->merged_sum, "AAAAAAAAAAAAAAAA", 32);
    OSHash_Add_ex(groups, "test_default", group);

    if (setup_hashmap(state) != 0) {
        return 1;
    }

    test_mode = 1;

    state[0] = group->f_time;
    state[1] = group;

    merge_shared = 1;

    return 0;
}

static int test_process_multi_groups_setup(void ** state) {
    group_t *multigroup = NULL;
    file_time *file = NULL;

    test_mode = 0;

    multi_groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), multigroup);
    multigroup->name = strdup("groupA,groupB");
    multigroup->f_time = OSHash_Create();
    os_calloc(1, sizeof(file_time), file);
    file->name = strdup("test_file2");
    file->stamp.m_time.tv_sec = 123456789;
    OSHash_Add_ex(multigroup->f_time, "test_file2", file);
    OSHash_Add_ex(multi_groups, "groupA,groupB", multigroup);

    if (setup_hashmap(state) != 0) {
        return 1;
    }

    test_mode = 1;

    return 0;
}

static int test_process_multi_groups_groups_setup(void ** state) {
    group_t *group1 = NULL;
    group_t *group2 = NULL;
    group_t *multigroup = NULL;
    file_time *file = NULL;

    test_mode = 0;

    multi_groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), multigroup);
    multigroup->name = strdup("group1,group2");
    multigroup->f_time = OSHash_Create();
    os_calloc(1, sizeof(file_time), file);
    file->name = strdup("test_file2");
    file->stamp.m_time.tv_sec = 123456789;
    OSHash_Add_ex(multigroup->f_time, "test_file2", file);
    OSHash_Add_ex(multi_groups, "group1,group2", multigroup);

    groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), group1);
    group1->name = strdup("group1");
    group1->has_changed = true;
    group1->exists = true;
    OSHash_Add_ex(groups, "group1", group1);

    os_calloc(1, sizeof(group_t), group2);
    group2->name = strdup("group2");
    group2->has_changed = false;
    group2->exists = true;
    OSHash_Add_ex(groups, "group2", group2);

    if (setup_hashmap(state) != 0) {
        return 1;
    }

    test_mode = 1;

    state[0] = group1;
    state[1] = multigroup;

    return 0;
}

static int test_c_files_setup(void ** state) {
    group_t *group1 = NULL;
    group_t *group2 = NULL;
    group_t *multigroup1 = NULL;
    group_t *multigroup2 = NULL;
    file_time *file1 = NULL;
    file_time *file2 = NULL;
    file_time *file3 = NULL;
    file_time *file4 = NULL;

    test_mode = 0;

    groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), group1);
    group1->name = strdup("test_default");
    group1->f_time = OSHash_Create();
    os_calloc(1, sizeof(file_time), file1);
    file1->name = strdup("test_file");
    file1->stamp.m_time.tv_sec = 123456789;
    OSHash_Add_ex(group1->f_time, "test_file", file1);
    OSHash_Add_ex(groups, "test_default", group1);

    os_calloc(1, sizeof(group_t), group2);
    group2->name = strdup("test_test_default");
    group2->f_time = OSHash_Create();
    os_calloc(1, sizeof(file_time), file2);
    file2->name = strdup("test_test_file");
    file2->stamp.m_time.tv_sec = 123456798;
    OSHash_Add_ex(group2->f_time, "test_test_file", file2);
    OSHash_Add_ex(groups, "test_test_default", group2);

    multi_groups = OSHash_Create();

    os_calloc(1, sizeof(group_t), multigroup1);
    multigroup1->name = strdup("test_default2");
    multigroup1->f_time = OSHash_Create();
    os_calloc(1, sizeof(file_time), file3);
    file3->name = strdup("test_file2");
    file3->stamp.m_time.tv_sec = 123456789;
    OSHash_Add_ex(multigroup1->f_time, "test_file2", file3);
    OSHash_Add_ex(multi_groups, "test_default2", multigroup1);

    os_calloc(1, sizeof(group_t), multigroup2);
    multigroup2->name = strdup("test_test_default2");
    multigroup2->f_time = OSHash_Create();
    os_calloc(1, sizeof(file_time), file4);
    file4->name = strdup("test_test_file2");
    file4->stamp.m_time.tv_sec = 123456798;
    OSHash_Add_ex(multigroup2->f_time, "test_test_file2", file4);
    OSHash_Add_ex(multi_groups, "test_test_default2", multigroup2);

    test_mode = 1;

    return 0;
}

static int test_c_group_teardown(void ** state) {
    test_mode = 0;

    if (groups) {
        OSHash_Clean(groups, free_group_c_group);
    }

    test_mode = 1;

    return 0;
}

static int test_c_multi_group_teardown(void ** state) {
    test_mode = 0;

    if (multi_groups) {
        OSHash_Clean(multi_groups, free_group);
    }

    test_mode = 1;

    return 0;
}

static int test_process_deleted_groups_teardown(void ** state) {
    group_t *group = (group_t *)state[1];

    test_mode = 0;

    free_group_c_group(group);

    test_mode = 1;

    return 0;
}

static int test_ftime_changed_teardown(void ** state) {
    file_time *file1 = (file_time *)state[0];
    file_time *file2 = (file_time *)state[1];

    test_mode = 0;

    free_file_time(file1);
    free_file_time(file2);

    test_mode = 1;

    return 0;
}

static int test_process_groups_teardown(void ** state) {
    OSHash *f_time = (OSHash *)state[0];

    test_mode = 0;

    OSHash_Clean(f_time, free_file_time);

    if (groups) {
        OSHash_Clean(groups, free_group_c_group);
    }

    if (teardown_hashmap(NULL) != 0) {
        return -1;
    }

    test_mode = 1;

    return 0;
}

static int test_process_multi_groups_teardown(void ** state) {
    test_mode = 0;

    if (multi_groups) {
        OSHash_Clean(multi_groups, free_group);
    }

    if (teardown_hashmap(NULL) != 0) {
        return -1;
    }

    test_mode = 1;

    return 0;
}

static int test_process_multi_groups_groups_teardown(void ** state) {
    OSHash *f_time = (OSHash *)state[0];

    test_mode = 0;

    OSHash_Clean(f_time, free_file_time);

    if (multi_groups) {
        OSHash_Clean(multi_groups, free_group_c_group);
    }

    if (groups) {
        OSHash_Clean(groups, free_group);
    }

    if (teardown_hashmap(NULL) != 0) {
        return -1;
    }

    test_mode = 1;

    return 0;
}

static int test_c_files_teardown(void ** state) {
    test_mode = 0;

    if (groups) {
        OSHash_Clean(groups, free_group);
    }

    if (multi_groups) {
        OSHash_Clean(multi_groups, free_group);
    }

    test_mode = 1;

    return 0;
}

/* Tests lookfor_agent_group */

void test_lookfor_agent_group_with_group()
{
    const int agent_id = 1;
    const char agent_id_str[] = "001";
    char *msg = "Linux |localhost.localdomain |4.18.0-240.22.1.el8_3.x86_64 |#1 SMP Thu Apr 8 19:01:30 UTC 2021 |x86_64 [CentOS Linux|centos: 8.3] - Wazuh v4.2.0 / ab73af41699f13fdd81903b5f23d8d00\nc2305e0ac17e7176e924294c69cc7a24 merged.mg\n#\"_agent_ip\":10.0.2.4";
    char *r_group = NULL;
    char *test_group = strdup("TESTGROUP");

    expect_value(__wrap_wdb_get_agent_group, id, agent_id);
    will_return(__wrap_wdb_get_agent_group, test_group);

    expect_string(__wrap__mdebug2, formatted_msg, "Agent '001' group is 'TESTGROUP'");

    int ret = lookfor_agent_group(agent_id_str, msg, &r_group, NULL);
    assert_int_equal(OS_SUCCESS, ret);
    assert_string_equal(r_group, test_group);

    os_free(test_group);
}

void test_lookfor_agent_group_set_default_group()
{
    const int agent_id = 1;
    const char agent_id_str[] = "001";
    char *msg = "Linux |localhost.localdomain |4.18.0-240.22.1.el8_3.x86_64 |#1 SMP Thu Apr 8 19:01:30 UTC 2021 |x86_64 [CentOS Linux|centos: 8.3] - Wazuh v4.2.0 / ab73af41699f13fdd81903b5f23d8d00\nc2305e0ac17e7176e924294c69cc7a24 merged.mg\n#\"_agent_ip\":10.0.2.4";
    char *r_group = NULL;

    expect_value(__wrap_wdb_get_agent_group, id, agent_id);
    will_return(__wrap_wdb_get_agent_group, NULL);

    expect_string(__wrap__mdebug2, formatted_msg, "Agent '001' with file 'merged.mg' MD5 'c2305e0ac17e7176e924294c69cc7a24'");

    will_return(__wrap_w_is_single_node, 0);

    expect_value(__wrap_wdb_set_agent_groups_csv, id, agent_id);
    will_return(__wrap_wdb_set_agent_groups_csv, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Group assigned: 'default'");

    int ret = lookfor_agent_group(agent_id_str, msg, &r_group, NULL);
    assert_int_equal(OS_SUCCESS, ret);
    assert_string_equal(r_group, "default");

    os_free(r_group);
}

void test_lookfor_agent_group_set_group_worker()
{
    const int agent_id = 1;
    const char agent_id_str[] = "001";
    char *msg = "Linux |localhost.localdomain |4.18.0-240.22.1.el8_3.x86_64 |#1 SMP Thu Apr 8 19:01:30 UTC 2021 |x86_64 [CentOS Linux|centos: 8.3] - Wazuh v4.2.0 / ab73af41699f13fdd81903b5f23d8d00\nc2305e0ac17e7176e924294c69cc7a24 merged.mg\n#\"_agent_ip\":10.0.2.4";
    char *r_group = NULL;

    cJSON *input = cJSON_CreateObject();

    cJSON *parameters = cJSON_CreateObject();

    cJSON_AddStringToObject(parameters, "agent", "001");
    cJSON_AddStringToObject(parameters, "md5", "c2305e0ac17e7176e924294c69cc7a24");

    cJSON_AddStringToObject(input, "command", "assigngroup");
    cJSON_AddItemToObject(input, "parameters", parameters);

    cJSON * cluster_request = cJSON_CreateObject();

    cJSON_AddStringToObject(cluster_request, "daemon_name", "remoted");
    cJSON_AddItemToObject(cluster_request, "message", input);

    char *message = "{\"daemon_name\":\"remoted\","
                     "\"message\":{\"command\":\"assigngroup\","
                                  "\"parameters\":{\"agent\":\"001\","
                                                  "\"md5\":\"c2305e0ac17e7176e924294c69cc7a24\"}}}";

    char *response = "{\"error\":0,\"data\":{\"group\":\"test1\"}}";

    expect_value(__wrap_wdb_get_agent_group, id, agent_id);
    will_return(__wrap_wdb_get_agent_group, NULL);

    expect_string(__wrap_w_create_sendsync_payload, daemon_name, "remoted");
    will_return(__wrap_w_create_sendsync_payload, 1);
    will_return(__wrap_w_create_sendsync_payload, cluster_request);

    expect_string(__wrap__mdebug2, formatted_msg, "Sending message to master node: '{\"daemon_name\":\"remoted\","
                                                                                    "\"message\":{\"command\":\"assigngroup\","
                                                                                                 "\"parameters\":{\"agent\":\"001\","
                                                                                                                 "\"md5\":\"c2305e0ac17e7176e924294c69cc7a24\"}}}'");

    expect_string(__wrap_w_send_clustered_message, command, "sendsync");
    expect_string(__wrap_w_send_clustered_message, payload, message);
    will_return(__wrap_w_send_clustered_message, response);
    will_return(__wrap_w_send_clustered_message, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Message received from master node: '{\"error\":0,\"data\":{\"group\":\"test1\"}}'");

    logr.worker_node = 1;
    int ret = lookfor_agent_group(agent_id_str, msg, &r_group, NULL);
    logr.worker_node = 0;

    assert_int_equal(OS_SUCCESS, ret);
    assert_string_equal(r_group, "test1");

    os_free(r_group);
}

void test_lookfor_agent_group_set_group_worker_error()
{
    const int agent_id = 1;
    const char agent_id_str[] = "001";
    char *msg = "Linux |localhost.localdomain |4.18.0-240.22.1.el8_3.x86_64 |#1 SMP Thu Apr 8 19:01:30 UTC 2021 |x86_64 [CentOS Linux|centos: 8.3] - Wazuh v4.2.0 / ab73af41699f13fdd81903b5f23d8d00\nc2305e0ac17e7176e924294c69cc7a24 merged.mg\n#\"_agent_ip\":10.0.2.4";
    char *r_group = NULL;

    cJSON *input = cJSON_CreateObject();

    cJSON *parameters = cJSON_CreateObject();

    cJSON_AddStringToObject(parameters, "agent", "001");
    cJSON_AddStringToObject(parameters, "md5", "c2305e0ac17e7176e924294c69cc7a24");

    cJSON_AddStringToObject(input, "command", "assigngroup");
    cJSON_AddItemToObject(input, "parameters", parameters);

    cJSON * cluster_request = cJSON_CreateObject();

    cJSON_AddStringToObject(cluster_request, "daemon_name", "remoted");
    cJSON_AddItemToObject(cluster_request, "message", input);

    char *message = "{\"daemon_name\":\"remoted\","
                     "\"message\":{\"command\":\"assigngroup\","
                                  "\"parameters\":{\"agent\":\"001\","
                                                  "\"md5\":\"c2305e0ac17e7176e924294c69cc7a24\"}}}";

    char *response = "{\"error\":1,\"data\":{}}";

    expect_value(__wrap_wdb_get_agent_group, id, agent_id);
    will_return(__wrap_wdb_get_agent_group, NULL);

    expect_string(__wrap_w_create_sendsync_payload, daemon_name, "remoted");
    will_return(__wrap_w_create_sendsync_payload, 1);
    will_return(__wrap_w_create_sendsync_payload, cluster_request);

    expect_string(__wrap__mdebug2, formatted_msg, "Sending message to master node: '{\"daemon_name\":\"remoted\","
                                                                                    "\"message\":{\"command\":\"assigngroup\","
                                                                                                 "\"parameters\":{\"agent\":\"001\","
                                                                                                                 "\"md5\":\"c2305e0ac17e7176e924294c69cc7a24\"}}}'");

    expect_string(__wrap_w_send_clustered_message, command, "sendsync");
    expect_string(__wrap_w_send_clustered_message, payload, message);
    will_return(__wrap_w_send_clustered_message, response);
    will_return(__wrap_w_send_clustered_message, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Message received from master node: '{\"error\":1,\"data\":{}}'");

    expect_string(__wrap__merror, formatted_msg, "Agent '001' invalid or empty group assigned.");

    logr.worker_node = 1;
    int ret = lookfor_agent_group(agent_id_str, msg, &r_group, NULL);
    logr.worker_node = 0;

    assert_int_equal(OS_INVALID, ret);
    assert_null(r_group);
}

void test_lookfor_agent_group_msg_without_enter()
{
    const int agent_id = 2;
    const char agent_id_str[] = "002";
    char *msg = "Linux |localhost.localdomain |4.18.0-240.22.1.el8_3.x86_64 |#1 SMP Thu Apr 8 19:01:30 UTC 2021 |x86_64 [CentOS Linux|centos: 8.3] - Wazuh v4.2.0 / ab73af41699f13fdd81903b5f23d8d00c2305e0ac17e7176e924294c69cc7a24 merged.mg";
    char *r_group = NULL;

    expect_value(__wrap_wdb_get_agent_group, id, agent_id);
    will_return(__wrap_wdb_get_agent_group, NULL);

    expect_string(__wrap__merror, formatted_msg, "Invalid message from agent ID '002' (strchr \\n)");

    int ret = lookfor_agent_group(agent_id_str, msg, &r_group, NULL);
    assert_int_equal(OS_INVALID, ret);
    assert_null(r_group);
}

void test_lookfor_agent_group_bad_message()
{
    const int agent_id = 3;
    const char agent_id_str[] = "003";
    char *msg = "Linux |localhost.localdomain\n#c2305e0ac17e7176e924294c69cc7a24 merged.mg\nc2305e0ac17e7176e924294c69cc7a24merged.mg\n#\"_agent_ip\":10.0.2.4";
    char *r_group = NULL;

    expect_value(__wrap_wdb_get_agent_group, id, agent_id);
    will_return(__wrap_wdb_get_agent_group, NULL);

     expect_string(__wrap__merror, formatted_msg, "Invalid message from agent ID '003' (strchr ' ')");

    int ret = lookfor_agent_group(agent_id_str, msg, &r_group, NULL);
    assert_int_equal(OS_INVALID, ret);
    assert_null(r_group);
}

void test_lookfor_agent_group_message_without_second_enter()
{
    const int agent_id = 4;
    const char agent_id_str[] = "004";
    char *msg = "Linux |localhost.localdomain \n#\"_agent_ip\":10.0.2.4";
    char *r_group = NULL;

    expect_value(__wrap_wdb_get_agent_group, id, agent_id);
    will_return(__wrap_wdb_get_agent_group, NULL);

    expect_string(__wrap__merror, formatted_msg, "Invalid message from agent ID '004' (strchr \\n)");

    int ret = lookfor_agent_group(agent_id_str, msg, &r_group, NULL);
    assert_int_equal(OS_INVALID, ret);
    assert_null(r_group);
}

void test_c_group_no_changes(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_stat, 0);
    will_return(__wrap_stat, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->name, "test_default");
    assert_string_equal(group->merged_sum, "md5_test");
    assert_non_null(group->f_time);
}

void test_c_group_no_changes_disk(void **state)
{
    disk_storage = 1;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_unlink, file, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_stat, 0);
    will_return(__wrap_stat, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->name, "test_default");
    assert_string_equal(group->merged_sum, "md5_test");
    assert_non_null(group->f_time);
}

void test_c_group_changes(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test2");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)2);

    will_return(__wrap_fwrite, 1);

    expect_value(__wrap_fclose, _File, (FILE *)2);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MoveFile, src, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_OS_MoveFile, dst, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_OS_MoveFile, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test2");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_stat, 0);
    will_return(__wrap_stat, -1);

    expect_string(__wrap__merror, formatted_msg, "Unable to get entry attributes '" SHAREDCFG_DIR "/test_default/merged.mg'");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->name, "test_default");
    assert_string_equal(group->merged_sum, "md5_test2");
    assert_non_null(group->f_time);
}

void test_c_group_changes_disk(void **state)
{
    disk_storage = 1;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test2");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_OS_MoveFile, src, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_OS_MoveFile, dst, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_OS_MoveFile, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test2");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_stat, 0);
    will_return(__wrap_stat, -1);

    expect_string(__wrap__merror, formatted_msg, "Unable to get entry attributes '" SHAREDCFG_DIR "/test_default/merged.mg'");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->name, "test_default");
    assert_string_equal(group->merged_sum, "md5_test2");
    assert_non_null(group->f_time);
}

void test_c_group_fail(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, -1);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)2);

    will_return(__wrap_fwrite, 1);

    expect_value(__wrap_fclose, _File, (FILE *)2);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MoveFile, src, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_OS_MoveFile, dst, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_OS_MoveFile, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, -1);

    expect_string(__wrap__merror, formatted_msg, "Accessing file '" SHAREDCFG_DIR "/test_default/merged.mg'");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->name, "test_default");
    assert_string_equal(group->merged_sum, "");
    assert_non_null(group->f_time);
}

void test_c_group_fail_disk(void **state)
{
    disk_storage = 1;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, -1);

    expect_string(__wrap__merror, formatted_msg, "Accessing file '" SHAREDCFG_DIR "/test_default/merged.mg.tmp'");

    expect_string(__wrap_unlink, file, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_old");
    will_return(__wrap_OS_MD5_File, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->name, "test_default");
    assert_string_equal(group->merged_sum, "md5_old");
    assert_non_null(group->f_time);
}

void test_c_group_invalid_share_file(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, -1);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    errno = 0;
    will_return(__wrap_wfopen, NULL);

    will_return(__wrap_strerror, "No such file or directory");

    expect_string(__wrap__merror, formatted_msg, "Unable to open file: '" SHAREDCFG_DIR "/test_default/merged.mg.tmp' due to [(0)-(No such file or directory)].");

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_old");
    will_return(__wrap_OS_MD5_File, -1);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "");
}

void test_c_group_append_file_error(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf2 = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf2);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    expect_value(__wrap_MergeAppendFile, finalfp, (FILE *)1);
    expect_value(__wrap_MergeAppendFile, path_offset, sizeof(SHAREDCFG_DIR "/test_default/") - 1);
    will_return(__wrap_MergeAppendFile, 0);
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_old");
    will_return(__wrap_OS_MD5_File, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "md5_old");
}

void test_c_group_append_file_error_disk(void **state)
{
    disk_storage = 1;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf2 = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf2);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    expect_value(__wrap_MergeAppendFile, finalfp, (FILE *)1);
    expect_value(__wrap_MergeAppendFile, path_offset, sizeof(SHAREDCFG_DIR "/test_default/") - 1);
    will_return(__wrap_MergeAppendFile, 0);
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_unlink, file, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_old");
    will_return(__wrap_OS_MD5_File, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "md5_old");
}

void test_c_group_truncate_error(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, NULL);

    will_return(__wrap_strerror, "No such file or directory");

    expect_string(__wrap__merror, formatted_msg, "Unable to open memory stream due to [(0)-(No such file or directory)].");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);
}

void test_c_group_truncate_error_disk(void **state)
{
    disk_storage = 1;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, NULL);

    will_return(__wrap_strerror, "No such file or directory");

    expect_string(__wrap__merror, formatted_msg, "Unable to create merged file: '" SHAREDCFG_DIR "/test_default/merged.mg.tmp' due to [(0)-(No such file or directory)].");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);
}

void test_c_group_close_error(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    snprintf(group->merged_sum, sizeof(group->merged_sum), "md5_old");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, -1);

    will_return(__wrap_strerror, "No space left on device");

    expect_string(__wrap__merror, formatted_msg, "Unable to write the merged file of group 'test_default' due to [(0)-(No space left on device)].");

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "md5_old");
}

void test_c_group_close_error_disk(void **state)
{
    disk_storage = 1;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    snprintf(group->merged_sum, sizeof(group->merged_sum), "md5_old");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, -1);

    will_return(__wrap_strerror, "No space left on device");

    expect_string(__wrap__merror, formatted_msg, "Unable to write the merged file of group 'test_default' due to [(0)-(No space left on device)].");

    expect_string(__wrap_unlink, file, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    will_return(__wrap_unlink, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "md5_old");
}

void test_c_group_write_error(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    snprintf(group->merged_sum, sizeof(group->merged_sum), "md5_old");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_old");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)2);

    will_return(__wrap_fwrite, 0);

    expect_value(__wrap_fclose, _File, (FILE *)2);
    will_return(__wrap_fclose, 0);

    will_return(__wrap_strerror, "No space left on device");

    expect_string(__wrap__merror, formatted_msg, "Unable to write file: '" SHAREDCFG_DIR "/test_default/merged.mg.tmp' due to [(0)-(No space left on device)].");

    expect_string(__wrap_unlink, file, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    will_return(__wrap_unlink, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "md5_old");
}

void test_c_group_move_error(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    snprintf(group->merged_sum, sizeof(group->merged_sum), "md5_old");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_old");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)2);

    will_return(__wrap_fwrite, 1);

    expect_value(__wrap_fclose, _File, (FILE *)2);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MoveFile, src, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_OS_MoveFile, dst, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_OS_MoveFile, -1);

    expect_string(__wrap__merror, formatted_msg, "Unable to replace file: '" SHAREDCFG_DIR "/test_default/merged.mg'.");

    expect_string(__wrap_unlink, file, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    will_return(__wrap_unlink, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "md5_old");
}

void test_c_group_move_error_disk(void **state)
{
    disk_storage = 1;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    snprintf(group->merged_sum, sizeof(group->merged_sum), "md5_old");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test2");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_OS_MoveFile, src, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_OS_MoveFile, dst, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_OS_MoveFile, -1);

    expect_string(__wrap__merror, formatted_msg, "Unable to replace file: '" SHAREDCFG_DIR "/test_default/merged.mg'.");

    expect_string(__wrap_unlink, file, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    will_return(__wrap_unlink, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "md5_old");
}

void test_c_group_write_close_error(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    snprintf(group->merged_sum, sizeof(group->merged_sum), "md5_old");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_old");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, (FILE *)2);

    will_return(__wrap_fwrite, 1);

    expect_value(__wrap_fclose, _File, (FILE *)2);
    will_return(__wrap_fclose, -1);

    will_return(__wrap_strerror, "No space left on device");

    expect_string(__wrap__merror, formatted_msg, "Unable to write file: '" SHAREDCFG_DIR "/test_default/merged.mg.tmp' due to [(0)-(No space left on device)].");

    expect_string(__wrap_unlink, file, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    will_return(__wrap_unlink, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    assert_string_equal(group->merged_sum, "md5_old");
}

void test_c_multi_group_hash_multigroup_null(void **state)
{
    char *multi_group = NULL;
    OSHash *_f_time = (OSHash *)10;
    os_md5 sum;
    char *hash_multigroup = NULL;

    c_multi_group(multi_group, &_f_time, &sum, hash_multigroup, true);
}

void test_c_multi_group_open_directory_fail(void **state)
{
    char *multi_group = NULL;
    OSHash *_f_time = (OSHash *)10;
    os_md5 sum;
    char *hash_multigroup = NULL;

    os_strdup("multi_group_test", multi_group);
    os_strdup("multi_group_hash", hash_multigroup);

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/multi_group_hash");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 0);

    will_return(__wrap_strerror, "No such file or directory");

    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: '" SHAREDCFG_DIR "': No such file or directory");

    c_multi_group(multi_group, &_f_time, &sum, hash_multigroup, true);

    os_free(hash_multigroup);
    os_free(multi_group);
}

/* A group of a multigroup that cannot be a directory name is left out; the others are copied. */
void test_c_multi_group_invalid_group_is_skipped(void **state)
{
    char *multi_group = NULL;
    OSHash *_f_time = (OSHash *)10;
    os_md5 sum;
    char *hash_multigroup = NULL;

    os_strdup("..,multi_group_test", multi_group);
    os_strdup("multi_group_hash", hash_multigroup);

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/multi_group_hash");
    will_return(__wrap_cldir_ex_ignore, 0);

    rem_reject_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid group name in a multigroup. Skipping it.");

    will_return(__wrap_opendir, 1);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/multi_group_test");
    will_return(__wrap_wreaddir, NULL);
    will_return(__wrap_closedir, 0);

    expect_string(__wrap__mwarn, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/multi_group_test'. Group folder was deleted.");

    /* Open the multi-group files and generate merged */
    will_return(__wrap_opendir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: 'var/multigroups': No such file or directory");

    c_multi_group(multi_group, &_f_time, &sum, hash_multigroup, true);

    os_free(hash_multigroup);
    os_free(multi_group);
}

void test_rem_valid_group_names(void **state)
{
    char long_group[MAX_GROUP_NAME + 2];
    memset(long_group, 'g', MAX_GROUP_NAME + 1);
    long_group[MAX_GROUP_NAME + 1] = '\0';

    assert_true(rem_valid_group_token("default", 7));
    assert_true(rem_valid_group_token("Group_1.test-2", 14));
    assert_true(rem_valid_group_token("...", 3));
    assert_true(rem_valid_group_token(long_group, MAX_GROUP_NAME));
    assert_false(rem_valid_group_token(long_group, MAX_GROUP_NAME + 1));
    assert_false(rem_valid_group_token(NULL, 0));
    assert_false(rem_valid_group_token("", 0));
    assert_false(rem_valid_group_token(".", 1));
    assert_false(rem_valid_group_token("..", 2));
    assert_false(rem_valid_group_token("a/b", 3));
    assert_false(rem_valid_group_token("a b", 3));
    assert_false(rem_valid_group_token("a\nb", 3));

    assert_true(rem_valid_group_list("group1,group2"));
    assert_true(rem_valid_group_list("group1"));
    assert_false(rem_valid_group_list(NULL));
    assert_false(rem_valid_group_list("group1,"));
    assert_false(rem_valid_group_list(",group1"));
    assert_false(rem_valid_group_list("group1,,group2"));
    assert_false(rem_valid_group_list("group1,../../etc"));
    assert_false(rem_valid_group_list("group1,.."));

    assert_true(rem_valid_group_hash("ef48b4cd"));
    assert_true(rem_valid_group_hash("0123456789abcdefABCDEF0123456789"));
    assert_false(rem_valid_group_hash("0123456789abcdefABCDEF01234567890"));
    assert_false(rem_valid_group_hash(NULL));
    assert_false(rem_valid_group_hash(""));
    assert_false(rem_valid_group_hash("../ef48"));
    assert_false(rem_valid_group_hash("ef48b4cg"));
}

void test_c_multi_group_call_copy_directory(void **state)
{
    char *multi_group = NULL;
    OSHash *_f_time = (OSHash *)10;
    os_md5 sum;
    char *hash_multigroup = NULL;

    os_strdup("multi_group_test", multi_group);
    os_strdup("multi_group_hash", hash_multigroup);

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/multi_group_hash");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 1);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/multi_group_test");
    will_return(__wrap_wreaddir, NULL);
    will_return(__wrap_closedir, 0);

    expect_string(__wrap__mwarn, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/multi_group_test'. Group folder was deleted.");

    /* Open the multi-group files and generate merged */
    will_return(__wrap_opendir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: 'var/multigroups': No such file or directory");

    c_multi_group(multi_group, &_f_time, &sum, hash_multigroup, true);

    os_free(hash_multigroup);
    os_free(multi_group);
}

void test_c_multi_group_read_dir_fail_no_entry(void **state)
{
    char *multi_group = NULL;
    OSHash *_f_time = (OSHash *)10;
    os_md5 sum;
    char *hash_multigroup = NULL;

    os_strdup("multi_group_test", multi_group);
    os_strdup("multi_group_hash", hash_multigroup);

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/multi_group_hash");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 1);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/multi_group_test");
    will_return(__wrap_wreaddir, NULL);

    // Open the multi-group files and generate merged //
    will_return(__wrap_opendir, 0);
    will_return(__wrap_closedir, 0);
    will_return(__wrap_strerror, "Not a directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: 'var/multigroups': Not a directory");

    errno = ENOTDIR;

    c_multi_group(multi_group, &_f_time, &sum, hash_multigroup, true);

    errno = 0;

    os_free(hash_multigroup);
    os_free(multi_group);
}

void test_c_multi_group_Ignore_hidden_files(void **state)
{
    char *multi_group = NULL;
    OSHash *_f_time = (OSHash *)10;
    os_md5 sum;
    char *hash_multigroup = NULL;

    os_strdup("multi_group_test", multi_group);
    os_strdup("multi_group_hash", hash_multigroup);

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/multi_group_hash");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 1);

    char** files = NULL;
    os_malloc(5 * sizeof(char *), files);
    os_strdup(".file_1", files[0]);
    os_strdup("file_2", files[1]);
    os_strdup("agent.conf", files[2]);
    os_strdup("ignore_file", files[3]);
    files[4] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/multi_group_test");
    will_return(__wrap_wreaddir, files);

    will_return(__wrap_opendir, 0);

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/multi_group_test/file_2");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, SHAREDCFG_DIR "/multi_group_test/file_2");
    expect_string(__wrap_w_copy_file, dst, "var/multigroups/multi_group_hash/file_2");
    expect_value(__wrap_w_copy_file, mode, 0x63);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    will_return(__wrap_opendir, 0);

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/multi_group_test/agent.conf");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, SHAREDCFG_DIR "/multi_group_test/agent.conf");
    expect_string(__wrap_w_copy_file, dst, "var/multigroups/multi_group_hash/agent.conf");
    expect_value(__wrap_w_copy_file, mode, 0x61);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    file_stamp *last_modify;
    os_calloc(1, sizeof(file_stamp), last_modify);
    last_modify->m_time.tv_sec = 10000;

    will_return(__wrap_opendir, 0);

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/multi_group_test/ignore_file");
    will_return(__wrap_OSHash_Get, last_modify);

    // Open the multi-group files and generate merged //
    will_return(__wrap_opendir, 0);
    will_return(__wrap_closedir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: 'var/multigroups': No such file or directory");

    c_multi_group(multi_group, &_f_time, &sum, hash_multigroup, true);

    os_free(last_modify);
    os_free(hash_multigroup);
    os_free(multi_group);
}

void test_c_multi_group_subdir_fail(void **state)
{
    char *multi_group = NULL;
    OSHash *_f_time = (OSHash *)10;
    os_md5 sum;
    char *hash_multigroup = NULL;

    os_strdup("multi_group_test", multi_group);
    os_strdup("hash_multi_group_test",hash_multigroup);

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/hash_multi_group_test");
    will_return(__wrap_cldir_ex_ignore, 0);

    // Open the multi-group files and generate merged //
    will_return(__wrap_opendir, 1);

    // Start copy_directory function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/multi_group_test");
    will_return(__wrap_wreaddir, NULL);

    errno = 1;
    expect_string(__wrap__mwarn, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/multi_group_test'. Group folder was deleted.");

    // End copy_directory function

    will_return(__wrap_opendir, 0);
    will_return(__wrap_closedir, 0);
    will_return(__wrap_strerror, "ERROR");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: 'var/multigroups': ERROR");

    c_multi_group(multi_group, &_f_time, &sum, hash_multigroup, true);

    errno = 0;
    os_free(hash_multigroup);
    os_free(multi_group);
}

void test_c_multi_group_call_c_group(void **state)
{
    disk_storage = 0;

    char *multi_group = NULL;
    OSHash *_f_time = (OSHash *)10;
    os_md5 sum;
    char *hash_multigroup = NULL;

    os_strdup("multi_group_test", multi_group);
    os_strdup("hash_multi_group_test",hash_multigroup);

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/hash_multi_group_test");
    will_return(__wrap_cldir_ex_ignore, 0);

    // Open the multi-group files and generate merged //
    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);

    // Start copy_directory function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/multi_group_test");
    will_return(__wrap_wreaddir, NULL);

    errno = 1;
    expect_string(__wrap__mwarn, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/multi_group_test'. Group folder was deleted.");

    // End copy_directory function

    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);

    // Start c_group function
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, NULL);

    will_return(__wrap_strerror, "No such file or directory");

    expect_string(__wrap__merror, formatted_msg, "Unable to open memory stream due to [(1)-(No such file or directory)].");
    // End c_group function

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/hash_multi_group_test");
    will_return(__wrap_cldir_ex_ignore, 0);

    c_multi_group(multi_group, &_f_time, &sum, hash_multigroup, true);

    errno = 0;

    os_free(hash_multigroup);
    os_free(multi_group);
}

void test_ftime_changed_same_fsum(void **state)
{
    file_time *file1 = (file_time *)state[0];

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->data = file1;

    OSHash *hash1 = (OSHash *)10;
    OSHash *hash2 = (OSHash *)11;

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash1);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash2);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Begin, self, hash1);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Get_ex, self, hash2);
    expect_string(__wrap_OSHash_Get_ex, key, "file1");
    will_return(__wrap_OSHash_Get_ex, file1);

    expect_value(__wrap_OSHash_Next, self, hash1);
    will_return(__wrap_OSHash_Next, NULL);

    assert_false(ftime_changed(hash1, hash2));

    os_free(node1);
}

void test_ftime_changed_different_fsum_sum(void **state)
{
    file_time *file1 = (file_time *)state[0];
    file_time *file2 = (file_time *)state[1];

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->data = file1;

    OSHash *hash1 = (OSHash *)10;
    OSHash *hash2 = (OSHash *)11;

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash1);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash2);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Begin, self, hash1);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Get_ex, self, hash2);
    expect_string(__wrap_OSHash_Get_ex, key, "file1");
    will_return(__wrap_OSHash_Get_ex, file2);

    assert_true(ftime_changed(hash1, hash2));

    os_free(node1);
}

void test_ftime_changed_different_fsum_name(void **state)
{
    file_time *file1 = (file_time *)state[0];

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->data = file1;

    OSHash *hash1 = (OSHash *)10;
    OSHash *hash2 = (OSHash *)11;

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash1);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash2);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Begin, self, hash1);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Get_ex, self, hash2);
    expect_string(__wrap_OSHash_Get_ex, key, "file1");
    will_return(__wrap_OSHash_Get_ex, NULL);

    assert_true(ftime_changed(hash1, hash2));

    os_free(node1);
}

/* Runs ftime_changed() on two one-file tables that hold the same file name with the given stamps */
static bool ftime_changed_with_stamps(file_time *file_old, file_stamp stamp_old, file_stamp stamp_new)
{
    file_time file_new = { .name = file_old->name, .stamp = stamp_new };
    OSHashNode node = { .data = file_old };
    bool changed;

    file_old->stamp = stamp_old;

    OSHash *hash1 = (OSHash *)10;
    OSHash *hash2 = (OSHash *)11;

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash1);
    will_return(__wrap_OSHash_Get_Elem_ex, 1);

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash2);
    will_return(__wrap_OSHash_Get_Elem_ex, 1);

    expect_value(__wrap_OSHash_Begin, self, hash1);
    will_return(__wrap_OSHash_Begin, &node);

    expect_value(__wrap_OSHash_Get_ex, self, hash2);
    expect_string(__wrap_OSHash_Get_ex, key, "file1");
    will_return(__wrap_OSHash_Get_ex, &file_new);

    changed = ftime_changed(hash1, hash2);

    return changed;
}

void test_ftime_changed_same_second_different_nanosecond(void **state)
{
    file_stamp stamp_old = { .m_time = { .tv_sec = 123456789, .tv_nsec = 22000000 }, .size = 100, .inode = 7 };
    file_stamp stamp_new = stamp_old;
    stamp_new.m_time.tv_nsec = 945000000;

    assert_true(ftime_changed_with_stamps((file_time *)state[0], stamp_old, stamp_new));
}

void test_ftime_changed_same_time_different_file_size(void **state)
{
    file_stamp stamp_old = { .m_time = { .tv_sec = 123456789, .tv_nsec = 22000000 }, .size = 100, .inode = 7 };
    file_stamp stamp_new = stamp_old;
    stamp_new.size = 101;

    assert_true(ftime_changed_with_stamps((file_time *)state[0], stamp_old, stamp_new));
}

void test_ftime_changed_same_time_different_inode(void **state)
{
    file_stamp stamp_old = { .m_time = { .tv_sec = 123456789, .tv_nsec = 22000000 }, .size = 100, .inode = 7 };
    file_stamp stamp_new = stamp_old;
    stamp_new.inode = 8;

    assert_true(ftime_changed_with_stamps((file_time *)state[0], stamp_old, stamp_new));
}

void test_ftime_changed_same_stamp(void **state)
{
    file_stamp stamp = { .m_time = { .tv_sec = 123456789, .tv_nsec = 22000000 }, .size = 100, .inode = 7 };

    expect_value(__wrap_OSHash_Next, self, (OSHash *)10);
    will_return(__wrap_OSHash_Next, NULL);

    assert_false(ftime_changed_with_stamps((file_time *)state[0], stamp, stamp));
}

void test_ftime_changed_different_size(void **state)
{
    OSHash *hash1 = (OSHash *)10;
    OSHash *hash2 = (OSHash *)11;

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash1);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Get_Elem_ex, self, hash2);
    will_return(__wrap_OSHash_Get_Elem_ex, 1);

    assert_true(ftime_changed(hash1, hash2));
}

void test_ftime_changed_one_null(void **state)
{
    OSHash *hash1 = (OSHash *)10;
    OSHash *hash2 = NULL;

    assert_true(ftime_changed(hash1, hash2));
}

void test_ftime_changed_both_null(void **state)
{
    OSHash *hash1 = NULL;
    OSHash *hash2 = NULL;

    assert_false(ftime_changed(hash1, hash2));
}

void test_group_changed_not_changed(void **state)
{
    group_t *group1 = (group_t *)state[0];
    group_t *group2 = (group_t *)state[1];

    group1->exists = true;
    group1->has_changed = false;
    group2->exists = true;
    group2->has_changed = false;

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_default");
    will_return(__wrap_OSHash_Get_ex, group1);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_test_default");
    will_return(__wrap_OSHash_Get_ex, group2);

    assert_false(group_changed("test_default,test_test_default"));
}

void test_group_changed_has_changed(void **state)
{
    group_t *group1 = (group_t *)state[0];
    group_t *group2 = (group_t *)state[1];

    group1->exists = true;
    group1->has_changed = false;
    group2->exists = true;
    group2->has_changed = true;

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_default");
    will_return(__wrap_OSHash_Get_ex, group1);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_test_default");
    will_return(__wrap_OSHash_Get_ex, group2);

    assert_true(group_changed("test_default,test_test_default"));
}

void test_group_changed_not_exists(void **state)
{
    group_t *group1 = (group_t *)state[0];
    group_t *group2 = (group_t *)state[1];

    group1->exists = true;
    group1->has_changed = false;
    group2->exists = false;
    group2->has_changed = false;

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_default");
    will_return(__wrap_OSHash_Get_ex, group1);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_test_default");
    will_return(__wrap_OSHash_Get_ex, group2);

    assert_true(group_changed("test_default,test_test_default"));
}

void test_group_changed_invalid_group(void **state)
{
    group_t *group1 = (group_t *)state[0];
    group_t *group2 = (group_t *)state[1];

    group1->exists = true;
    group1->has_changed = false;
    group2->exists = true;
    group2->has_changed = false;

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_default");
    will_return(__wrap_OSHash_Get_ex, group1);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_test_default");
    will_return(__wrap_OSHash_Get_ex, group2);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "invalid_group");
    will_return(__wrap_OSHash_Get_ex, NULL);

    assert_true(group_changed("test_default,test_test_default,invalid_group"));
}

void test_process_deleted_groups_delete(void **state)
{
    group_t *group1 = (group_t *)state[0];
    group_t *group2 = (group_t *)state[1];

    group1->exists = false;
    group1->has_changed = false;
    group2->exists = true;
    group2->has_changed = false;

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->key = "test_default";
    node1->data = group1;

    OSHashNode* node2 = NULL;
    os_calloc(1, sizeof(OSHashNode), node2);
    node2->key = "test_test_default";
    node2->data = group2;

    expect_value(__wrap_OSHash_Begin, self, groups);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Next, self, groups);
    will_return(__wrap_OSHash_Next, node2);

    expect_value(__wrap_OSHash_Delete_ex, self, groups);
    expect_string(__wrap_OSHash_Delete_ex, key, "test_default");
    will_return(__wrap_OSHash_Delete_ex, NULL);

    will_return(__wrap_OSHash_Clean, 0);

    expect_value(__wrap_OSHash_Next, self, groups);
    will_return(__wrap_OSHash_Next, NULL);

    process_deleted_groups();

    assert_non_null(group2);
    assert_string_equal(group2->name, "test_test_default");
    assert_false(group2->has_changed);
    assert_false(group2->exists);

    os_free(node1);
    os_free(node2);
}

void test_process_deleted_groups_no_changes(void **state)
{
    group_t *group1 = (group_t *)state[0];
    group_t *group2 = (group_t *)state[1];

    group1->exists = true;
    group1->has_changed = false;
    group2->exists = true;
    group2->has_changed = false;

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->key = "test_default";
    node1->data = group1;

    OSHashNode* node2 = NULL;
    os_calloc(1, sizeof(OSHashNode), node2);
    node2->key = "test_test_default";
    node2->data = group2;

    expect_value(__wrap_OSHash_Begin, self, groups);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Next, self, groups);
    will_return(__wrap_OSHash_Next, node2);

    expect_value(__wrap_OSHash_Next, self, groups);
    will_return(__wrap_OSHash_Next, NULL);

    process_deleted_groups();

    assert_non_null(group1);
    assert_string_equal(group1->name, "test_default");
    assert_false(group1->has_changed);
    assert_false(group1->exists);
    assert_non_null(group2);
    assert_string_equal(group2->name, "test_test_default");
    assert_false(group2->has_changed);
    assert_false(group2->exists);

    os_free(node1);
    os_free(node2);
}

void test_process_deleted_multi_groups_delete(void **state)
{
    group_t *multigroup1 = (group_t *)state[0];
    group_t *multigroup2 = (group_t *)state[1];

    multigroup1->exists = false;
    multigroup1->has_changed = false;
    multigroup2->exists = true;
    multigroup2->has_changed = false;

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->key = "test_default2";
    node1->data = multigroup1;

    OSHashNode* node2 = NULL;
    os_calloc(1, sizeof(OSHashNode), node2);
    node2->key = "test_test_default2";
    node2->data = multigroup2;

    will_return(__wrap_OSHash_Clean, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_value(__wrap_OSHash_Begin, self, multi_groups);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Next, self, multi_groups);
    will_return(__wrap_OSHash_Next, node2);

    expect_value(__wrap_OSHash_Delete_ex, self, multi_groups);
    expect_string(__wrap_OSHash_Delete_ex, key, "test_default2");
    will_return(__wrap_OSHash_Delete_ex, NULL);

    will_return(__wrap_OSHash_Clean, 0);

    expect_value(__wrap_OSHash_Next, self, multi_groups);
    will_return(__wrap_OSHash_Next, NULL);

    expect_any(__wrap_OS_SHA256_String, str);
    will_return(__wrap_OS_SHA256_String, "6e3a107738e7d0fc85241f04ed9686d37738e7d08086fb46e3a100fc85241f04");

    expect_string(__wrap_rmdir_ex, name, "var/multigroups/6e3a107738e7d0fc85241f04ed9686d3");
    will_return(__wrap_rmdir_ex, 0);

    process_deleted_multi_groups(false);

    assert_non_null(multigroup2);
    assert_string_equal(multigroup2->name, "test_test_default2");
    assert_false(multigroup2->has_changed);
    assert_false(multigroup2->exists);

    os_free(node1);
    os_free(node2);
}

void test_process_deleted_multi_groups_no_changes(void **state)
{
    group_t *multigroup1 = (group_t *)state[0];
    group_t *multigroup2 = (group_t *)state[1];

    multigroup1->exists = true;
    multigroup1->has_changed = false;
    multigroup2->exists = true;
    multigroup2->has_changed = false;

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->key = "test_default2";
    node1->data = multigroup1;

    OSHashNode* node2 = NULL;
    os_calloc(1, sizeof(OSHashNode), node2);
    node2->key = "test_test_default2";
    node2->data = multigroup2;

    will_return(__wrap_OSHash_Clean, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_value(__wrap_OSHash_Begin, self, multi_groups);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Next, self, multi_groups);
    will_return(__wrap_OSHash_Next, node2);

    expect_value(__wrap_OSHash_Next, self, multi_groups);
    will_return(__wrap_OSHash_Next, NULL);

    process_deleted_multi_groups(false);

    assert_non_null(multigroup1);
    assert_string_equal(multigroup1->name, "test_default2");
    assert_false(multigroup1->has_changed);
    assert_false(multigroup1->exists);
    assert_non_null(multigroup2);
    assert_string_equal(multigroup2->name, "test_test_default2");
    assert_false(multigroup2->has_changed);
    assert_false(multigroup2->exists);

    os_free(node1);
    os_free(node2);
}

void test_process_deleted_multi_groups_no_changes_initial_scan(void **state)
{
    group_t *multigroup1 = (group_t *)state[0];
    group_t *multigroup2 = (group_t *)state[1];

    multigroup1->exists = true;
    multigroup1->has_changed = false;
    multigroup2->exists = true;
    multigroup2->has_changed = false;

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->key = "test_default2";
    node1->data = multigroup1;

    OSHashNode* node2 = NULL;
    os_calloc(1, sizeof(OSHashNode), node2);
    node2->key = "test_test_default2";
    node2->data = multigroup2;

    OSHashNode* node3 = NULL;
    os_calloc(1, sizeof(OSHashNode), node3);
    node3->key = "ignore";
    node3->data = "ignore_hash";

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, node3);

    expect_value(__wrap_OSHash_Next, self, m_hash);
    will_return(__wrap_OSHash_Next, NULL);

    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_OSHash_Clean, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_value(__wrap_OSHash_Begin, self, multi_groups);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Next, self, multi_groups);
    will_return(__wrap_OSHash_Next, node2);

    expect_value(__wrap_OSHash_Next, self, multi_groups);
    will_return(__wrap_OSHash_Next, NULL);

    process_deleted_multi_groups(true);

    assert_non_null(multigroup1);
    assert_string_equal(multigroup1->name, "test_default2");
    assert_false(multigroup1->has_changed);
    assert_false(multigroup1->exists);
    assert_non_null(multigroup2);
    assert_string_equal(multigroup2->name, "test_test_default2");
    assert_false(multigroup2->has_changed);
    assert_false(multigroup2->exists);

    os_free(node1);
    os_free(node2);
    os_free(node3);
}

void test_process_groups_open_directory_fail(void **state)
{
    will_return(__wrap_opendir, 0);

    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug1, formatted_msg, "Opening directory: '" SHAREDCFG_DIR "': No such file or directory");

    process_groups();
}

void test_process_groups_readdir_fail(void **state)
{
    will_return(__wrap_opendir, 1);
    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);

    process_groups();
}

void test_process_groups_subdir_null(void **state)
{
    struct dirent *entry;
    os_calloc(1, sizeof(struct dirent), entry);
    strcpy(entry->d_name, "test");

    will_return(__wrap_opendir, 1);

    will_return(__wrap_readdir, entry);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test'");

    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);

    process_groups();

    os_free(entry);
}

void test_process_groups_skip(void **state)
{
    struct dirent *entry;
    os_calloc(1, sizeof(struct dirent), entry);
    strcpy(entry->d_name, ".");

    will_return(__wrap_opendir, 1);
    will_return(__wrap_readdir, entry);
    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);

    process_groups();

    os_free(entry);
}

void test_process_groups_skip_2(void **state)
{
    struct dirent *entry;
    os_calloc(1, sizeof(struct dirent), entry);
    strcpy(entry->d_name, "..");

    will_return(__wrap_opendir, 1);
    will_return(__wrap_readdir, entry);
    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);

    process_groups();

    os_free(entry);
}

void test_process_groups_find_group_null(void **state)
{
    disk_storage = 0;

    struct dirent *entry;
    os_calloc(1, sizeof(struct dirent), entry);
    strcpy(entry->d_name, "test");

    char** subdir = NULL;
    os_malloc(2 * sizeof(char *), subdir);
    os_strdup("file_1", subdir[0]);
    subdir[1] = NULL;

    __real_OSHash_SetFreeDataPointer(mock_hashmap, (void (*)(void *))free_group_c_group);

    will_return(__wrap_opendir, 1);

    will_return(__wrap_readdir, entry);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test");
    will_return(__wrap_wreaddir, subdir);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, NULL);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, groups);
    expect_string(__wrap_OSHash_Add_ex, key, "test");
    will_return(__wrap_OSHash_Add_ex, 2);

    // Start c_group function
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, -1);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    errno = 0;
    will_return(__wrap_wfopen, NULL);

    will_return(__wrap_strerror, "No such file or directory");

    expect_string(__wrap__merror, formatted_msg, "Unable to open file: '" SHAREDCFG_DIR "/test/merged.mg.tmp' due to [(0)-(No such file or directory)].");

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, -1);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");
    // End c_group function

    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);

    process_groups();

    os_free(entry);
}

static void process_groups_find_group_changed(void **state, bool built)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[1];

    struct dirent *entry;
    os_calloc(1, sizeof(struct dirent), entry);
    strcpy(entry->d_name, "test_default");

    char** subdir = NULL;
    os_malloc(2 * sizeof(char *), subdir);
    os_strdup("test_file_change", subdir[0]);
    subdir[1] = NULL;

    will_return(__wrap_opendir, 1);

    will_return(__wrap_readdir, entry);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, subdir);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_default");
    will_return(__wrap_OSHash_Get_ex, group);

    // Start c_group function
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "1212121212121");
    will_return(__wrap_OS_MD5_File, -1);
    // End c_group function

    // Start ftime_changed
    expect_value(__wrap_OSHash_Get_Elem_ex, self, group->f_time);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Get_Elem_ex, self, (OSHash *)10);
    will_return(__wrap_OSHash_Get_Elem_ex, 1);
    // End ftime_changed

    will_return(__wrap_OSHash_Clean, NULL);

    // Start c_group function
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)11);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, -1);

    expect_string(__wrap_wfopen, path, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
    expect_string(__wrap_wfopen, mode, "w");

    if (built) {
        will_return(__wrap_wfopen, (FILE *)2);

        will_return(__wrap_fwrite, 1);

        expect_value(__wrap_fclose, _File, (FILE *)2);
        will_return(__wrap_fclose, 0);

        expect_string(__wrap_OS_MoveFile, src, SHAREDCFG_DIR "/test_default/merged.mg.tmp");
        expect_string(__wrap_OS_MoveFile, dst, SHAREDCFG_DIR "/test_default/merged.mg");
        will_return(__wrap_OS_MoveFile, 0);

        expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
        expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
        will_return(__wrap_OS_MD5_File, "md5_test");
        will_return(__wrap_OS_MD5_File, 0);

        expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/merged.mg");
        will_return(__wrap_stat, 0);
        will_return(__wrap_stat, 0);
    } else {
        errno = 0;
        will_return(__wrap_wfopen, NULL);

        will_return(__wrap_strerror, "No such file or directory");

        expect_string(__wrap__merror, formatted_msg, "Unable to open file: '" SHAREDCFG_DIR "/test_default/merged.mg.tmp' due to [(0)-(No such file or directory)].");
    }

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)11);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add file 'merged.mg' to group hash table.");
    // End c_group function

    expect_string(__wrap__mdebug2, formatted_msg, "Group 'test_default' has changed.");

    will_return(__wrap_OSHash_Clean, NULL);

    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);

    process_groups();

    // Multigroups copy the source files of the group, so they are rebuilt even if the group build failed
    assert_true(group->has_changed);

    os_free(entry);
}

void test_process_groups_find_group_changed(void **state)
{
    process_groups_find_group_changed(state, true);
}

void test_process_groups_find_group_changed_build_failed(void **state)
{
    process_groups_find_group_changed(state, false);
}

void test_process_groups_find_group_not_changed(void **state)
{
    group_t *group = (group_t *)state[1];

    struct dirent *entry;
    os_calloc(1, sizeof(struct dirent), entry);
    strcpy(entry->d_name, "test_default");

    char** subdir = NULL;
    os_malloc(4 * sizeof(char *), subdir);
    os_strdup("merged.mg", subdir[0]);
    os_strdup("test_file", subdir[1]);
    os_strdup("agent.conf", subdir[2]);
    subdir[3] = NULL;

    OSHashNode* node1 = NULL;
    os_calloc(1, sizeof(OSHashNode), node1);
    node1->data = group->f_time;

    will_return(__wrap_opendir, 1);

    will_return(__wrap_readdir, entry);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, subdir);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_default");
    will_return(__wrap_OSHash_Get_ex, group);

    // Start c_group function
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "1212121212121");
    will_return(__wrap_OS_MD5_File, -1);
    // End c_group function

    // Start ftime_changed
    expect_value(__wrap_OSHash_Get_Elem_ex, self, group->f_time);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Get_Elem_ex, self, (OSHash *)10);
    will_return(__wrap_OSHash_Get_Elem_ex, 2);

    expect_value(__wrap_OSHash_Begin, self, group->f_time);
    will_return(__wrap_OSHash_Begin, node1);

    expect_value(__wrap_OSHash_Get_ex, self, (OSHash *)10);
    expect_any(__wrap_OSHash_Get_ex, key);
    will_return(__wrap_OSHash_Get_ex, group->f_time);

    expect_value(__wrap_OSHash_Next, self, group->f_time);
    will_return(__wrap_OSHash_Next, NULL);
    // End ftime_changed

    will_return(__wrap_OSHash_Clean, NULL);

    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);

    process_groups();

    os_free(entry);
    os_free(node1);
}

void test_process_multi_groups_no_groups(void **state)
{
    will_return(__wrap_wdb_get_distinct_agent_groups, NULL);

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, NULL);

    process_multi_groups();
}

void test_process_multi_groups_single_group(void **state)
{
    cJSON* j_agent_info = cJSON_Parse("[{\"group\":\"group1\",\"group_hash\":\"ec282560\"}]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, NULL);

    process_multi_groups();
}

/* A multigroup whose hash or whose groups cannot be directory names is not taken: nothing is added
 * to m_hash (no OSHash_Add_ex is expected), so no directory is made for it. */
void test_process_multi_groups_invalid_values_are_skipped(void **state)
{
    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"../../tmp\"},"
                                      "{\"group\":\"group1,../../etc\",\"group_hash\":\"ef48b4cd\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    rem_reject_log_reset();
    expect_string(__wrap__mwarn, formatted_msg, "Invalid multigroup or multigroup hash. Skipping it.");
    expect_string(__wrap__mdebug1, formatted_msg, "Invalid multigroup or multigroup hash. Skipping it.");

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, NULL);

    process_multi_groups();
}

void test_process_multi_groups_OSHash_Add_fail(void **state)
{
    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Couldn't add multigroup 'group1,group2' to hash table 'm_hash'");

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, NULL);

    process_multi_groups();
}

void test_process_multi_groups_OSHash_Add_fail_multi_chunk_empty_first(void **state)
{
    cJSON* j_agent_info = cJSON_Parse("[[],[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Couldn't add multigroup 'group1,group2' to hash table 'm_hash'");

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, NULL);

    process_multi_groups();
}

void test_process_multi_groups_OSHash_Add_fail_multi_chunk_empty_second(void **state)
{
    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}],[]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Couldn't add multigroup 'group1,group2' to hash table 'm_hash'");

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, NULL);

    process_multi_groups();
}

void test_process_multi_groups_OSHash_Add_fail_multi_chunk(void **state)
{
    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}], [{\"group\":\"group3,group4\",\"group_hash\":\"abcdef\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Couldn't add multigroup 'group1,group2' to hash table 'm_hash'");

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group3,group4");
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Couldn't add multigroup 'group3,group4' to hash table 'm_hash'");

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, NULL);

    process_multi_groups();
}

void test_process_multi_groups_open_fail(void **state)
{
    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    __real_OSHash_SetFreeDataPointer(mock_hashmap, (void (*)(void *))cleaner);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 2);

    OSHashNode * hash_node;
    os_calloc(1, sizeof(OSHashNode), hash_node);
    w_strdup("group1,group2", hash_node->key);
    hash_node->data = "ef48b4cd";

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, hash_node);

    expect_string(__wrap_wreaddir, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_wreaddir, NULL);
    errno = EACCES;
    will_return(__wrap_strerror, "Permission denied");
    expect_string(__wrap__merror, formatted_msg, "Cannot open multigroup directory 'var/multigroups/ef48b4cd': Permission denied (13)");

    expect_value(__wrap_OSHash_Next, self, m_hash);
    will_return(__wrap_OSHash_Next, NULL);

    process_multi_groups();

    errno = 0;

    os_free(hash_node->key);
    os_free(hash_node);
}

void test_process_multi_groups_find_multi_group_null(void **state)
{
    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    __real_OSHash_SetFreeDataPointer(mock_hashmap, (void (*)(void *))free_group_c_group);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Couldn't add multigroup 'group1,group2' to hash table 'm_hash'");

    OSHashNode * hash_node;
    os_calloc(1, sizeof(OSHashNode), hash_node);
    w_strdup("group1,group2", hash_node->key);
    hash_node->data = "ef48b4cd";

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, hash_node);

    char** subdir = NULL;
    os_malloc(2 * sizeof(char *), subdir);
    os_strdup("merged.mg", subdir[0]);
    subdir[1] = NULL;

    expect_string(__wrap_wreaddir, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_wreaddir, subdir);

    expect_value(__wrap_OSHash_Get_ex, self, multi_groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Get_ex, NULL);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, multi_groups);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 2);

    // Start c_multi_group
    // Open the multi-group files and generate merged
    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: '" SHAREDCFG_DIR "': No such file or directory");

    expect_value(__wrap_OSHash_Next, self, m_hash);
    will_return(__wrap_OSHash_Next, NULL);

    process_multi_groups();

    os_free(hash_node->key);
    os_free(hash_node);
}

void test_process_multi_groups_group_changed(void **state)
{
    group_t *group = (group_t *)state[0];
    group_t *multigroup = (group_t *)state[1];

    state[0] = multigroup->f_time;

    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    __real_OSHash_SetFreeDataPointer(mock_hashmap, (void (*)(void *))cleaner);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 2);

    OSHashNode * hash_node;
    os_calloc(1, sizeof(OSHashNode), hash_node);
    w_strdup("group1,group2", hash_node->key);
    hash_node->data = "ef48b4cd";

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, hash_node);

    char** subdir = NULL;
    os_malloc(2 * sizeof(char *), subdir);
    os_strdup("merged.mg", subdir[0]);
    subdir[1] = NULL;

    expect_string(__wrap_wreaddir, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_wreaddir, subdir);

    expect_value(__wrap_OSHash_Get_ex, self, multi_groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Get_ex, multigroup);

    // Start group_changed
    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group1");
    will_return(__wrap_OSHash_Get_ex, group);
    // End group_changed

    will_return(__wrap_OSHash_Clean, NULL);

    // Start c_multi_group
    // Open the multi-group files and generate merged
    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: '" SHAREDCFG_DIR "': No such file or directory");

    expect_string(__wrap__mdebug2, formatted_msg, "Multigroup 'group1,group2' has changed.");

    expect_value(__wrap_OSHash_Next, self, m_hash);
    will_return(__wrap_OSHash_Next, NULL);

    process_multi_groups();

    os_free(hash_node->key);
    os_free(hash_node);
}

void test_process_multi_groups_changed_outside(void **state)
{
    group_t *group = (group_t *)state[0];
    group_t *multigroup = (group_t *)state[1];

    group->has_changed = false;

    state[0] = multigroup->f_time;

    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    __real_OSHash_SetFreeDataPointer(mock_hashmap, (void (*)(void *))cleaner);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 2);

    OSHashNode * hash_node;
    os_calloc(1, sizeof(OSHashNode), hash_node);
    w_strdup("group1,group2", hash_node->key);
    hash_node->data = "ef48b4cd";

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, hash_node);

    char** subdir = NULL;
    os_malloc(2 * sizeof(char *), subdir);
    os_strdup("merged.mg", subdir[0]);
    subdir[1] = NULL;

    expect_string(__wrap_wreaddir, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_wreaddir, subdir);

    expect_value(__wrap_OSHash_Get_ex, self, multi_groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Get_ex, multigroup);

    // Start group_changed
    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group1");
    will_return(__wrap_OSHash_Get_ex, group);
    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group2");
    will_return(__wrap_OSHash_Get_ex, group);
    // End group_changed

    will_return(__wrap_OSHash_Clean, NULL);

    // Start c_multi_group
    // Open the multi-group files, no generate merged
    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: 'var/multigroups': No such file or directory");

    // Open the multi-group files and generate merged
    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: '" SHAREDCFG_DIR "': No such file or directory");

    expect_string(__wrap__mdebug2, formatted_msg, "Multigroup 'group1,group2' was modified from outside, so it was regenerated.");

    expect_value(__wrap_OSHash_Next, self, m_hash);
    will_return(__wrap_OSHash_Next, NULL);

    will_return(__wrap_OSHash_Clean, NULL);

    process_multi_groups();

    os_free(hash_node->key);
    os_free(hash_node);
}

void test_process_multi_groups_changed_outside_nocmerged(void **state)
{
    group_t *group = (group_t *)state[0];
    group_t *multigroup = (group_t *)state[1];

    group->has_changed = false;

    state[0] = multigroup->f_time;

    cJSON* j_agent_info = cJSON_Parse("[[{\"group\":\"group1,group2\",\"group_hash\":\"ef48b4cd\"}]]");

    will_return(__wrap_wdb_get_distinct_agent_groups, j_agent_info);

    __real_OSHash_SetFreeDataPointer(mock_hashmap, (void (*)(void *))cleaner);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, m_hash);
    expect_string(__wrap_OSHash_Add_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Add_ex, 2);

    OSHashNode * hash_node;
    os_calloc(1, sizeof(OSHashNode), hash_node);
    w_strdup("group1,group2", hash_node->key);
    hash_node->data = "ef48b4cd";

    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, hash_node);

    char** subdir = NULL;
    os_malloc(2 * sizeof(char *), subdir);
    os_strdup("merged.mg", subdir[0]);
    subdir[1] = NULL;

    expect_string(__wrap_wreaddir, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_wreaddir, subdir);

    expect_value(__wrap_OSHash_Get_ex, self, multi_groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group1,group2");
    will_return(__wrap_OSHash_Get_ex, multigroup);

    // Start group_changed
    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group1");
    will_return(__wrap_OSHash_Get_ex, group);
    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "group2");
    will_return(__wrap_OSHash_Get_ex, group);
    // End group_changed

    will_return(__wrap_OSHash_Clean, NULL);

    // Start c_multi_group
    // Open the multi-group files, no generate merged
    expect_string(__wrap_cldir_ex_ignore, name, "var/multigroups/ef48b4cd");
    will_return(__wrap_cldir_ex_ignore, 0);

    will_return(__wrap_opendir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug2, formatted_msg, "Opening directory: 'var/multigroups': No such file or directory");

    expect_string(__wrap__mdebug2, formatted_msg, "Multigroup 'group1,group2' was modified from outside.");
    merge_shared = 0;
    expect_value(__wrap_OSHash_Next, self, m_hash);
    will_return(__wrap_OSHash_Next, NULL);

    process_multi_groups();

    merge_shared = 1;

    os_free(hash_node->key);
    os_free(hash_node);
}

void test_c_files(void **state)
{
    expect_string(__wrap__mdebug2, formatted_msg, "Updating shared files.");

    expect_function_call(__wrap_pthread_mutex_lock);

    will_return(__wrap_opendir, 0);
    will_return(__wrap_strerror, "No such file or directory");
    expect_string(__wrap__mdebug1, formatted_msg, "Opening directory: '" SHAREDCFG_DIR "': No such file or directory");

    will_return(__wrap_wdb_get_distinct_agent_groups, NULL);

    m_hash = (OSHash *)1;
    expect_value(__wrap_OSHash_Begin, self, m_hash);
    will_return(__wrap_OSHash_Begin, NULL);

    expect_value(__wrap_OSHash_Begin, self, groups);
    will_return(__wrap_OSHash_Begin, NULL);

    will_return(__wrap_OSHash_Clean, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    expect_value(__wrap_OSHash_Begin, self, multi_groups);
    will_return(__wrap_OSHash_Begin, NULL);

    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug2, formatted_msg, "End updating shared files.");

    c_files(false);
}

void test_validate_shared_files_files_null(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_hidden_file(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup(".hidden_file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_merged_file(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("merged.mg");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_max_path_size_warning(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;
    char log_str[PATH_MAX + 1] = {0};

    snprintf(log_str, PATH_MAX, "Path too long '%s/test-file'", LONG_PATH);

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-files");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, LONG_PATH);
    will_return(__wrap_wreaddir, files);

    expect_string(__wrap__mwarn, formatted_msg, log_str);

    reported_path_size_exceeded = 0;

    validate_shared_files(LONG_PATH, finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_max_path_size_debug(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;
    char log_str[PATH_MAX + 1] = {0};

    snprintf(log_str, PATH_MAX, "Path too long '%s/test-file'", LONG_PATH);

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-files");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, LONG_PATH);
    will_return(__wrap_wreaddir, files);

    expect_string(__wrap__mdebug2, formatted_msg, log_str);

    reported_path_size_exceeded = 1;

    validate_shared_files(LONG_PATH, finalfp, &_f_time, false, false, -1);

    reported_path_size_exceeded = 0;
}

void test_validate_shared_files_valid_file_limite_size(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;
    char file_str[PATH_MAX + 1] = {0};
    snprintf(file_str, PATH_MAX, "%s/test-file", LONG_PATH);

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, LONG_PATH);
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, file_str);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, file_str);
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, file_str);
    will_return(__wrap_checkBinaryFile, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, file_str);
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    validate_shared_files(LONG_PATH, finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_still_invalid(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG, .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 }, .st_size = 20, .st_ino = 7 };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    file_stamp *last_modify;
    os_calloc(1, sizeof(file_stamp), last_modify);
    last_modify->m_time.tv_sec = 10000;

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, last_modify);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 1);

    expect_any(__wrap_OSHash_Set, self);
    expect_string(__wrap_OSHash_Set, key, SHAREDCFG_DIR "/test_default/test-file");
    expect_any(__wrap_OSHash_Set, data);
    will_return(__wrap_OSHash_Set, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "File '" SHAREDCFG_DIR "/test_default/test-file' modified but still invalid.");

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);

    // The stamp kept for the next scan is the one of the version just rejected
    assert_int_equal(last_modify->m_time.tv_sec, 10000);
    assert_int_equal(last_modify->m_time.tv_nsec, 500);
    assert_int_equal(last_modify->size, 20);
    assert_int_equal(last_modify->inode, 7);

    os_free(last_modify);
}

void test_validate_shared_files_valid_now(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    file_stamp *last_modify;
    os_calloc(1, sizeof(file_stamp), last_modify);
    last_modify->m_time.tv_sec = 10000;

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, last_modify);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    expect_any(__wrap_OSHash_Delete, self);
    expect_string(__wrap_OSHash_Delete, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Delete, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "File '" SHAREDCFG_DIR "/test_default/test-file' is valid after last modification.");

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

/* A file recorded as invalid with the stamp `recorded` is found valid once stat reports `current`. */
static void validate_shared_files_valid_after_change(file_stamp recorded, struct stat current)
{
    FILE * finalfp = (FILE *)5;
    // Another table than the one of invalid files, to tell which of the two each call is made on
    OSHash *_f_time = (OSHash *)11;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = current;
    stat_buf.st_mode = S_IFREG;
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    file_stamp *last_modify;
    os_calloc(1, sizeof(file_stamp), last_modify);
    *last_modify = recorded;

    expect_value(__wrap_OSHash_Get, self, invalid_files);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, last_modify);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    expect_value(__wrap_OSHash_Delete, self, invalid_files);
    expect_string(__wrap_OSHash_Delete, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Delete, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "File '" SHAREDCFG_DIR "/test_default/test-file' is valid after last modification.");

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)11);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_valid_now_same_second(void **state)
{
    // Rewritten within the second the invalid version was recorded in
    file_stamp recorded = { .m_time = { .tv_sec = 10000, .tv_nsec = 0 }, .size = 20, .inode = 7 };
    struct stat current = { .st_mtim = { .tv_sec = 10000, .tv_nsec = 500000000 }, .st_size = 20, .st_ino = 7 };

    validate_shared_files_valid_after_change(recorded, current);
}

void test_validate_shared_files_valid_now_same_time_different_size(void **state)
{
    file_stamp recorded = { .m_time = { .tv_sec = 10000, .tv_nsec = 500 }, .size = 20, .inode = 7 };
    struct stat current = { .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 }, .st_size = 21, .st_ino = 7 };

    validate_shared_files_valid_after_change(recorded, current);
}

void test_validate_shared_files_valid_now_same_time_different_inode(void **state)
{
    file_stamp recorded = { .m_time = { .tv_sec = 10000, .tv_nsec = 500 }, .size = 20, .inode = 7 };
    struct stat current = { .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 }, .st_size = 20, .st_ino = 8 };

    validate_shared_files_valid_after_change(recorded, current);
}

void test_file_stamp_from_stat(void **state)
{
    struct stat attrib = { .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 }, .st_size = 20, .st_ino = 7 };

    file_stamp stamp = file_stamp_from_stat(&attrib);

    assert_int_equal(stamp.m_time.tv_sec, 10000);
    assert_int_equal(stamp.m_time.tv_nsec, 500);
    assert_int_equal(stamp.size, 20);
    assert_int_equal(stamp.inode, 7);
}

void test_validate_shared_files_invalid_not_modified(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG, .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 }, .st_size = 20, .st_ino = 7 };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    file_stamp last_modify = { .m_time = { .tv_sec = 10000, .tv_nsec = 500 }, .size = 20, .inode = 7 };

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, &last_modify);

    // The file is neither read again nor added to the group's files
    assert_int_equal(validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1), 1);
}

static file_time *added_file;

/* For expect_check() on the data of a hash table insertion: keeps it for the test to look at */
static int keep_added_file(const LargestIntegralType value, const LargestIntegralType check_data) {
    (void) check_data;
    added_file = (file_time *)(uintptr_t) value;
    return 1;
}

void test_validate_shared_files_valid_file(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG,
                             .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 },
                             .st_size = 20,
                             .st_ino = 7 };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    added_file = NULL;
    OSHash_Add_ex_check_data = 1;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-file");
    expect_check(__wrap_OSHash_Add_ex, data, keep_added_file, 0);
    will_return(__wrap_OSHash_Add_ex, 2);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);

    OSHash_Add_ex_check_data = 0;

    // The group's file is recorded with the whole stamp the next scan compares
    assert_non_null(added_file);
    assert_string_equal(added_file->name, SHAREDCFG_DIR "/test_default/test-file");
    assert_int_equal(added_file->stamp.m_time.tv_sec, 10000);
    assert_int_equal(added_file->stamp.m_time.tv_nsec, 500);
    assert_int_equal(added_file->stamp.size, 20);
    assert_int_equal(added_file->stamp.inode, 7);

    os_free(added_file->name);
    os_free(added_file);
}

void test_validate_shared_files_stat_error(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((3) * sizeof(char *), files);
    files[0] = strdup("stat-error-file");
    files[1] = strdup("test-file");
    files[2] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf_err = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/stat-error-file");
    will_return(__wrap_stat, &stat_buf_err);
    will_return(__wrap_stat, -1);

    expect_string(__wrap__merror, formatted_msg, "Unable to get entry attributes '" SHAREDCFG_DIR "/test_default/stat-error-file'");

    struct stat stat_buf = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_merge_file(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    expect_value(__wrap_MergeAppendFile, finalfp, finalfp);
    expect_value(__wrap_MergeAppendFile, path_offset, sizeof(SHAREDCFG_DIR "/test_default/") - 1);
    will_return(__wrap_MergeAppendFile, 1);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, true, false, -1);
}

void test_validate_shared_files_merge_file_append_fail(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    expect_value(__wrap_MergeAppendFile, finalfp, finalfp);
    expect_value(__wrap_MergeAppendFile, path_offset, sizeof(SHAREDCFG_DIR "/test_default/") - 1);
    will_return(__wrap_MergeAppendFile, 0);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, true, false, -1);
}

void test_validate_shared_files_fail_add(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 1);

    expect_string(__wrap_OSHash_Add, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Add, 0);

    expect_string(__wrap__merror, formatted_msg, "Unable to add file '" SHAREDCFG_DIR "/test_default/test-file' to hash table of invalid files.");

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_invalid_file_recorded(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG, .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 }, .st_size = 20, .st_ino = 7 };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 1);

    // Keep what is stored, to look at it
    assert_int_equal(setup_hashmap(NULL), 0);
    expect_string(__wrap_OSHash_Add, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Add, 2);

    expect_string(__wrap__merror, formatted_msg, "Invalid shared file '" SHAREDCFG_DIR "/test_default/test-file'. Ignoring it.");

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);

    file_stamp *recorded = __real_OSHash_Get(mock_hashmap, SHAREDCFG_DIR "/test_default/test-file");
    assert_non_null(recorded);
    assert_int_equal(recorded->m_time.tv_sec, 10000);
    assert_int_equal(recorded->m_time.tv_nsec, 500);
    assert_int_equal(recorded->size, 20);
    assert_int_equal(recorded->inode, 7);

    os_free(recorded);
    teardown_hashmap(NULL);
}

void test_ftime_add_stores_name_and_stamp(void **state)
{
    OSHash *_f_time = (OSHash *)10;
    struct stat attrib = { .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 }, .st_size = 20, .st_ino = 7 };

    added_file = NULL;
    OSHash_Add_ex_check_data = 1;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "test-file");
    expect_check(__wrap_OSHash_Add_ex, data, keep_added_file, 0);
    will_return(__wrap_OSHash_Add_ex, 2);

    ftime_add(&_f_time, "test-file", &attrib);

    OSHash_Add_ex_check_data = 0;

    assert_non_null(added_file);
    assert_string_equal(added_file->name, "test-file");
    assert_int_equal(added_file->stamp.m_time.tv_sec, 10000);
    assert_int_equal(added_file->stamp.m_time.tv_nsec, 500);
    assert_int_equal(added_file->stamp.size, 20);
    assert_int_equal(added_file->stamp.inode, 7);

    os_free(added_file->name);
    os_free(added_file);
}

void test_c_group_records_merged_file_stamp(void **state)
{
    disk_storage = 0;

    group_t *group = (group_t *)state[0];

    const char *group_name = "test_default";

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, (OSHash *)10);

    will_return(__wrap_open_memstream, strdup("buffer stream"));
    will_return(__wrap_open_memstream, 13);
    will_return(__wrap_open_memstream, (FILE *)1);

    expect_value(__wrap_fprintf, __stream, (FILE *)1);
    expect_string(__wrap_fprintf, formatted_msg, "#test_default\n");
    will_return(__wrap_fprintf, 0);

    // Start validate_shared_files function
    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default'");
    // End validate_shared_files function

    expect_value(__wrap_fclose, _File, (FILE *)1);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_OS_MD5_Str, str, "buffer stream");
    expect_value(__wrap_OS_MD5_Str, length, 13);
    will_return(__wrap_OS_MD5_Str, "md5_test");
    will_return(__wrap_OS_MD5_Str, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    expect_string(__wrap_OS_MD5_File, fname, SHAREDCFG_DIR "/test_default/merged.mg");
    expect_value(__wrap_OS_MD5_File, mode, OS_TEXT);
    will_return(__wrap_OS_MD5_File, "md5_test");
    will_return(__wrap_OS_MD5_File, 0);

    struct stat stat_buf = { .st_mode = S_IFREG, .st_mtim = { .tv_sec = 10000, .tv_nsec = 500 }, .st_size = 20, .st_ino = 7 };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/merged.mg");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    added_file = NULL;
    OSHash_Add_ex_check_data = 1;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, "merged.mg");
    expect_check(__wrap_OSHash_Add_ex, data, keep_added_file, 0);
    will_return(__wrap_OSHash_Add_ex, 2);

    c_group(group_name, &group->f_time, &group->merged_sum, SHAREDCFG_DIR, true, false);

    OSHash_Add_ex_check_data = 0;

    // merged.mg is one more file of the group: replacing it from outside is noticed the same way
    assert_non_null(added_file);
    assert_string_equal(added_file->name, "merged.mg");
    assert_int_equal(added_file->stamp.m_time.tv_sec, 10000);
    assert_int_equal(added_file->stamp.m_time.tv_nsec, 500);
    assert_int_equal(added_file->stamp.size, 20);
    assert_int_equal(added_file->stamp.inode, 7);

    os_free(added_file->name);
    os_free(added_file);

    assert_string_equal(group->name, "test_default");
    assert_string_equal(group->merged_sum, "md5_test");
    assert_non_null(group->f_time);
}

void test_validate_shared_files_subfolder_empty(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-subfolder");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = 0040000 };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default/test-subfolder'");

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_subfolder_append_fail(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-subfolder");
    files[1] = NULL;
    char ** files2 = NULL;
    os_malloc((2) * sizeof(char *), files2);
    files2[0] = strdup("test-file");
    files2[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = 0040000 };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_wreaddir, files2);

    struct stat stat_buf2 = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_stat, &stat_buf2);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    expect_value(__wrap_MergeAppendFile, finalfp, finalfp);
    expect_value(__wrap_MergeAppendFile, path_offset, sizeof(SHAREDCFG_DIR "/test_default/") - 1);
    will_return(__wrap_MergeAppendFile, 0);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, true, false, -1);
}

void test_validate_shared_files_valid_file_subfolder_empty(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((3) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = strdup("test-subfolder");
    files[2] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-file");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    struct stat stat_buf_2 = { .st_mode = S_IFDIR };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_stat, &stat_buf_2);
    will_return(__wrap_stat, 0);

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_wreaddir, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "Could not open directory '" SHAREDCFG_DIR "/test_default/test-subfolder'");

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_subfolder_valid_file(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-subfolder");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFDIR };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    // Initialize files structure
    char ** files2 = NULL;
    os_malloc((2) * sizeof(char *), files2);
    files2[0] = strdup("test-file");
    files2[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_wreaddir, files2);

    struct stat stat_buf_2 = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_stat, &stat_buf_2);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_valid_file_subfolder_valid_file(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((3) * sizeof(char *), files);
    files[0] = strdup("test-subfolder");
    files[1] = strdup("test-file-main-folder");
    files[2] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFDIR };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    // Initialize files structure
    char ** files2 = NULL;
    os_malloc((2) * sizeof(char *), files2);
    files2[0] = strdup("test-file");
    files2[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_wreaddir, files2);

    struct stat stat_buf_2 = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_stat, &stat_buf_2);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-subfolder/test-file");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    struct stat stat_buf_3 = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-file-main-folder");
    will_return(__wrap_stat, &stat_buf_3);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-file-main-folder");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-file-main-folder");
    will_return(__wrap_checkBinaryFile, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-file-main-folder");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_validate_shared_files_sub_subfolder_valid_file(void **state)
{
    FILE * finalfp = (FILE *)5;
    OSHash *_f_time = (OSHash *)10;

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-subfolder");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default");
    will_return(__wrap_wreaddir, files);

    struct stat stat_buf = { .st_mode = S_IFDIR };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    // Initialize files structure
    char ** files2 = NULL;
    os_malloc((2) * sizeof(char *), files2);
    files2[0] = strdup("test-subfolder2");
    files2[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default/test-subfolder");
    will_return(__wrap_wreaddir, files2);

    struct stat stat_buf_2 = { .st_mode = S_IFDIR };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder/test-subfolder2");
    will_return(__wrap_stat, &stat_buf_2);
    will_return(__wrap_stat, 0);

    // Initialize files structure
    char ** files3 = NULL;
    os_malloc((2) * sizeof(char *), files3);
    files3[0] = strdup("test-file");
    files3[1] = NULL;

    expect_string(__wrap_wreaddir, name, SHAREDCFG_DIR "/test_default/test-subfolder/test-subfolder2");
    will_return(__wrap_wreaddir, files3);

    struct stat stat_buf_3 = { .st_mode = S_IFREG };
    expect_string(__wrap_stat, __file, SHAREDCFG_DIR "/test_default/test-subfolder/test-subfolder2/test-file");
    will_return(__wrap_stat, &stat_buf_3);
    will_return(__wrap_stat, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, SHAREDCFG_DIR "/test_default/test-subfolder/test-subfolder2/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_checkBinaryFile, f_name, SHAREDCFG_DIR "/test_default/test-subfolder/test-subfolder2/test-file");
    will_return(__wrap_checkBinaryFile, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, (OSHash *)10);
    expect_string(__wrap_OSHash_Add_ex, key, SHAREDCFG_DIR "/test_default/test-subfolder/test-subfolder2/test-file");
    will_return(__wrap_OSHash_Add_ex, 1);

    expect_any(__wrap__merror, formatted_msg);

    validate_shared_files(SHAREDCFG_DIR "/test_default", finalfp, &_f_time, false, false, -1);
}

void test_copy_directory_files_null(void **state)
{
    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, NULL);

    errno = 1;
    expect_string(__wrap__mwarn, formatted_msg, "Could not open directory 'src_path'. Group folder was deleted.");

    copy_directory("src_path", "dst_path", "group_test");

}

void test_copy_directory_hidden_file(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup(".hidden_file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    copy_directory("src_path", "dst_path", "group_test");
}

void test_copy_directory_merged_file(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("merged.mg");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    copy_directory("src_path", "dst_path", "group_test");
}

void test_copy_directory_source_path_too_long_warning(void **state)
{
    char log_str[PATH_MAX + 1] = {0};
    snprintf(log_str, PATH_MAX, "Source path too long '%s/test-file'", LONG_PATH);

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-files");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, LONG_PATH);
    will_return(__wrap_wreaddir, files);

    expect_string(__wrap__mwarn, formatted_msg, log_str);

    reported_path_size_exceeded = 0;

    copy_directory(LONG_PATH, "dst_path", "group_test");
}

void test_copy_directory_source_path_too_long_debug(void **state)
{
    char log_str[PATH_MAX + 1] = {0};
    snprintf(log_str, PATH_MAX, "Source path too long '%s/test-file'", LONG_PATH);

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-files");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, LONG_PATH);
    will_return(__wrap_wreaddir, files);

    expect_string(__wrap__mdebug2, formatted_msg, log_str);

    reported_path_size_exceeded = 1;

    copy_directory(LONG_PATH, "dst_path", "group_test");

    reported_path_size_exceeded = 0;
}

void test_copy_directory_destination_path_too_long_warning(void **state)
{
    char log_str[PATH_MAX + 1] = {0};
    snprintf(log_str, PATH_MAX, "Destination path too long '%s/test-file'", LONG_PATH);

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-files");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    expect_string(__wrap__mwarn, formatted_msg, log_str);

    reported_path_size_exceeded = 0;

    copy_directory("src_path", LONG_PATH, "group_test");
}

void test_copy_directory_destination_path_too_long_debug(void **state)
{
    char log_str[PATH_MAX + 1] = {0};
    snprintf(log_str, PATH_MAX, "Destination path too long '%s/test-file'", LONG_PATH);

    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-files");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    expect_string(__wrap__mdebug2, formatted_msg, log_str);

    reported_path_size_exceeded = 1;

    copy_directory("src_path", LONG_PATH, "group_test");

    reported_path_size_exceeded = 0;
}

void test_copy_directory_invalid_file(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    will_return(__wrap_opendir, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    file_stamp *last_modify;
    os_calloc(1, sizeof(file_stamp), last_modify);
    last_modify->m_time.tv_sec = 10000;

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, "src_path/test-file");
    will_return(__wrap_OSHash_Get, last_modify);

    copy_directory("src_path", "dst_path", "group_test");

    os_free(last_modify);
}

void test_copy_directory_agent_conf_file(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("agent.conf");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    will_return(__wrap_opendir, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, "src_path/agent.conf");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, "src_path/agent.conf");
    expect_string(__wrap_w_copy_file, dst, "dst_path/agent.conf");
    expect_value(__wrap_w_copy_file, mode, 0x61);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    copy_directory("src_path", "dst_path", "group_test");
}

void test_copy_directory_valid_file(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    will_return(__wrap_opendir, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, "src_path/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, "src_path/test-file");
    expect_string(__wrap_w_copy_file, dst, "dst_path/test-file");
    expect_value(__wrap_w_copy_file, mode, 0x63);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    copy_directory("src_path", "dst_path", "group_test");
}

void test_copy_directory_valid_file_subfolder_file(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((3) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = strdup("subfolder");
    files[2] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    will_return(__wrap_opendir, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, "src_path/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, "src_path/test-file");
    expect_string(__wrap_w_copy_file, dst, "dst_path/test-file");
    expect_value(__wrap_w_copy_file, mode, 0x63);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    will_return(__wrap_opendir, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Making new directory: subfolder");

    expect_string(__wrap_mkdir, __path, "dst_path/subfolder");
    expect_value(__wrap_mkdir, __mode, 0770);
    will_return(__wrap_mkdir, 0);

    // Initialize files structure
    char ** files2 = NULL;
    os_malloc((2) * sizeof(char *), files2);
    files2[0] = strdup("test-file");
    files2[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path/subfolder");
    will_return(__wrap_wreaddir, files2);

    will_return(__wrap_opendir, 0);
    will_return(__wrap_closedir, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, "src_path/subfolder/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, "src_path/subfolder/test-file");
    expect_string(__wrap_w_copy_file, dst, "dst_path/subfolder/test-file");
    expect_value(__wrap_w_copy_file, mode, 0x63);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    copy_directory("src_path", "dst_path", "group_test");
}

void test_copy_directory_mkdir_fail(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("subfolder");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Making new directory: subfolder");

    expect_string(__wrap_mkdir, __path, "dst_path/subfolder");
    expect_value(__wrap_mkdir, __mode, 0770);
    will_return(__wrap_mkdir, -1);

    errno = 10;
    will_return(__wrap_strerror, "ERROR");
    expect_string(__wrap__merror, formatted_msg, "Cannot create directory 'dst_path/subfolder': ERROR (10)");

    copy_directory("src_path", "dst_path", "group_test");
    errno = 0;
}

void test_copy_directory_mkdir_exist(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((2) * sizeof(char *), files);
    files[0] = strdup("subfolder");
    files[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    will_return(__wrap_opendir, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "Making new directory: subfolder");

    expect_string(__wrap_mkdir, __path, "dst_path/subfolder");
    expect_value(__wrap_mkdir, __mode, 0770);
    will_return(__wrap_mkdir, -1);

    errno = 17;
    expect_string(__wrap_wreaddir, name, "src_path/subfolder");
    will_return(__wrap_wreaddir, NULL);
    will_return(__wrap_closedir, 0);

    expect_string(__wrap__mwarn, formatted_msg, "Could not open directory 'src_path/subfolder'. Group folder was deleted.");

    copy_directory("src_path", "dst_path", "group_test");
    errno = 0;
}

void test_copy_directory_file_subfolder_file(void **state)
{
    // Initialize files structure
    char ** files = NULL;
    os_malloc((4) * sizeof(char *), files);
    files[0] = strdup("test-file");
    files[1] = strdup("subfolder");
    files[2] = strdup("test-file-2");
    files[3] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path");
    will_return(__wrap_wreaddir, files);

    will_return(__wrap_opendir, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, "src_path/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, "src_path/test-file");
    expect_string(__wrap_w_copy_file, dst, "dst_path/test-file");
    expect_value(__wrap_w_copy_file, mode, 0x63);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    will_return(__wrap_opendir, 1);
    will_return(__wrap_closedir, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Making new directory: subfolder");

    expect_string(__wrap_mkdir, __path, "dst_path/subfolder");
    expect_value(__wrap_mkdir, __mode, 0770);
    will_return(__wrap_mkdir, 0);

    // Initialize files structure
    char ** files2 = NULL;
    os_malloc((2) * sizeof(char *), files2);
    files2[0] = strdup("test-file");
    files2[1] = NULL;

    expect_string(__wrap_wreaddir, name, "src_path/subfolder");
    will_return(__wrap_wreaddir, files2);

    will_return(__wrap_opendir, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 10);
    invalid_files = OSHash_Create();

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, "src_path/subfolder/test-file");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, "src_path/subfolder/test-file");
    expect_string(__wrap_w_copy_file, dst, "dst_path/subfolder/test-file");
    expect_value(__wrap_w_copy_file, mode, 0x63);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    will_return(__wrap_opendir, 0);

    expect_any(__wrap_OSHash_Get, self);
    expect_string(__wrap_OSHash_Get, key, "src_path/test-file-2");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_w_copy_file, src, "src_path/test-file-2");
    expect_string(__wrap_w_copy_file, dst, "dst_path/test-file-2");
    expect_value(__wrap_w_copy_file, mode, 0x63);
    expect_value(__wrap_w_copy_file, silent, 1);
    will_return(__wrap_w_copy_file, 0);

    copy_directory("src_path", "dst_path", "group_test");
}


/* Tests validate_control_msg */

void test_validate_control_msg_hc_request_success(void** state)
{
    keyentry key;
    char* r_msg = strdup("req 5 test_payload");
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 99, is_shutdown = 99;
    bool send_ack = true;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");

    expect_string(__wrap_req_save, agent_id, "001");
    expect_string(__wrap_req_save, counter, "5");
    expect_string(__wrap_req_save, buffer, "test_payload");
    expect_value(__wrap_req_save, length, 12);
    will_return(__wrap_req_save, 0);

    expect_function_call(__wrap_rem_inc_recv_ctrl_request);

    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    assert_int_equal(result, 0); // Should not be queued
    assert_false(send_ack);
    assert_int_equal(is_startup, 0);
    assert_int_equal(is_shutdown, 0);
    assert_null(cleaned_msg);

    os_free(r_msg);
    free_keyentry(&key);
}

void test_validate_control_msg_hc_request_error(void** state)
{
    keyentry key;
    char* r_msg = strdup("req ");
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 0, is_shutdown = 0;
    bool send_ack = true;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");

    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    expect_string(__wrap__mwarn, formatted_msg, "Request control format error from agent ID '001'.");
    expect_string(__wrap__mdebug2, formatted_msg, "r_msg = \"req \"");

    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    assert_int_equal(result, -1); // Error
    assert_false(send_ack);
    assert_int_equal(is_startup, 0);
    assert_int_equal(is_shutdown, 0);
    assert_null(cleaned_msg);

    free_keyentry(&key);
    os_free(r_msg);
}

void test_validate_control_msg_shutdown_success(void** state)
{
    keyentry key;
    char* r_msg = strdup(HC_SHUTDOWN);
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 99, is_shutdown = 99;
    bool send_ack = true;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");
    key.peer_info.ss_family = AF_INET;
    ((struct sockaddr_in*)&key.peer_info)->sin_addr.s_addr = inet_addr("192.168.1.1");

    expect_any(__wrap_get_ipv4_string, address_size);
    will_return(__wrap_get_ipv4_string, OS_SUCCESS);
    will_return(__wrap_get_ipv4_string, "192.168.1.1");

    expect_string(__wrap__mdebug1, formatted_msg, "Agent agent1 sent HC_SHUTDOWN from '192.168.1.1'");
    expect_function_call(__wrap_rem_inc_recv_ctrl_shutdown);

    // Expect mdebug1 to be called with OS_AG_STOPPED format
    expect_string(__wrap__mdebug1, formatted_msg, "wazuh: Agent stopped: [001] (agent1).");

    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    assert_int_equal(result, 1); // Should be queued
    assert_false(send_ack);
    assert_int_equal(is_startup, 0);
    assert_int_equal(is_shutdown, 1);
    assert_non_null(cleaned_msg);

    os_free(cleaned_msg);
    free_keyentry(&key);
    free(r_msg);
}

void test_validate_control_msg_startup_success(void** state)
{
    keyentry key;
    char* r_msg = strdup("agent startup {\"version\":\"v4.6.0\"}");
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 99, is_shutdown = 99;
    bool send_ack = true;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");
    key.peer_info.ss_family = AF_INET;
    ((struct sockaddr_in*)&key.peer_info)->sin_addr.s_addr = inet_addr("192.168.1.1");

    expect_any(__wrap_get_ipv4_string, address_size);
    will_return(__wrap_get_ipv4_string, OS_SUCCESS);
    will_return(__wrap_get_ipv4_string, "192.168.1.1");

    expect_string(__wrap__mdebug1, formatted_msg, "Agent agent1 sent HC_STARTUP from '192.168.1.1'");

    expect_string(__wrap_compare_wazuh_versions, version1, __wazuh_version);
    expect_string(__wrap_compare_wazuh_versions, version2, "v4.6.0");
    expect_value(__wrap_compare_wazuh_versions, compare_patch, false);
    will_return(__wrap_compare_wazuh_versions, -1);

    expect_function_call(__wrap_rem_inc_recv_ctrl_startup);

    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    assert_int_equal(result, 1);
    assert_false(send_ack);
    assert_int_equal(is_startup, 1);
    assert_int_equal(is_shutdown, 0);
    assert_non_null(cleaned_msg);

    os_free(cleaned_msg);
    free_keyentry(&key);
    free(r_msg);
}

void test_validate_control_msg_keepalive_success(void** state)
{
    keyentry key;
    char* r_msg = strdup("agent keepalive\nrandom_string\n");
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 0, is_shutdown = 0;
    bool send_ack = false;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");

    expect_function_call(__wrap_rem_inc_recv_ctrl_keepalive);

    // The ACK is only requested here: the caller sends it once it releases the key lock
    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    assert_int_equal(result, 1); // Should be queued
    assert_true(send_ack);
    assert_int_equal(is_startup, 0);
    assert_int_equal(is_shutdown, 0);
    assert_non_null(cleaned_msg);

    os_free(cleaned_msg);
    os_free(r_msg);
    free_keyentry(&key);
}

void test_validate_control_msg_invalid_msg(void** state)
{
    keyentry key;
    char* r_msg = "#!-agent invalid_no_newline";
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 0, is_shutdown = 0;
    bool send_ack = true;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");

    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    expect_string(__wrap__mwarn, formatted_msg, "Invalid message from agent: 'agent1' (001)");

    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    assert_int_equal(result, -1); // Error
    assert_false(send_ack);
    assert_int_equal(is_startup, 0);
    assert_int_equal(is_shutdown, 0);
    assert_non_null(cleaned_msg);

    os_free(cleaned_msg);
    free_keyentry(&key);
}

void test_validate_control_msg_invalid_msg_2(void** state)
{
    keyentry key;
    char* r_msg = "Invalid message";
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 0, is_shutdown = 0;
    bool send_ack = true;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");

    rem_reject_log_reset(); // the warning is throttled per reason: start from a quiet log
    expect_string(__wrap__mwarn, formatted_msg, "Invalid message from agent: 'agent1' (001)");

    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    assert_int_equal(result, -1); // Error
    assert_false(send_ack);
    assert_int_equal(is_startup, 0);
    assert_int_equal(is_shutdown, 0);
    assert_non_null(cleaned_msg);

    os_free(cleaned_msg);
    free_keyentry(&key);
}

void test_validate_control_msg_invalid_agent_version(void** state)
{
    keyentry key;
    char* r_msg = strdup("agent startup {\"version\":\"v4.6.0\"}");
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 99, is_shutdown = 99;
    bool send_ack = true;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");

    expect_string(__wrap__mdebug1, formatted_msg, "Agent agent1 sent HC_STARTUP from ''");

    expect_string(__wrap_compare_wazuh_versions, version1, __wazuh_version);
    expect_string(__wrap_compare_wazuh_versions, version2, "v4.6.0");
    expect_value(__wrap_compare_wazuh_versions, compare_patch, false);
    will_return(__wrap_compare_wazuh_versions, -1);

    expect_function_call(__wrap_rem_inc_recv_ctrl_startup);

    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    assert_int_equal(result, 1); // We need to queue this message, for saving later
    assert_false(send_ack);
    assert_int_equal(is_startup, 1);
    assert_non_null(cleaned_msg);

    assert_string_equal(cleaned_msg, "agent startup {\"version\":\"v4.6.0\"}");

    os_free(cleaned_msg);
    free_keyentry(&key);
    free(r_msg);
}

void test_validate_control_msg_get_agent_version_fail(void** state)
{
    keyentry key;
    char* r_msg = strdup("agent startup {\"test\":\"fail\"}");
    size_t msg_length = strlen(r_msg);
    char* cleaned_msg = NULL;
    int is_startup = 99, is_shutdown = 99;
    bool send_ack = true;

    keyentry_init(&key, "agent1", "001", "192.168.1.1", "test_key");

    expect_string(__wrap__mdebug1, formatted_msg, "Agent agent1 sent HC_STARTUP from ''");
    expect_function_call(__wrap_rem_inc_recv_ctrl_startup);

    int result = validate_control_msg(&key, r_msg, msg_length, &cleaned_msg, &is_startup, &is_shutdown, &send_ack);

    // We store the message for later processing, if the version cannot be retrieved
    // but we need to queue it for wazuh-manager-db processing
    assert_int_equal(result, 1);
    assert_false(send_ack);
    assert_int_equal(is_startup, 1);
    assert_int_equal(is_shutdown, 0);
    assert_non_null(cleaned_msg);

    assert_string_equal(cleaned_msg, "agent startup {\"test\":\"fail\"}");

    os_free(cleaned_msg);
    free_keyentry(&key);
    free(r_msg);
}

/* Test save_controlmsg function */

void test_save_controlmsg_agent_invalid_version(void** state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    char s_msg[OS_FLSIZE + 1] = {0};

    bool is_startup = true;
    bool is_shutdown = false;
    bool post_startup; // Output parameter for save_controlmsg
    strcpy(r_msg, "agent startup {\"version\":\"v4.6.0\"}");
    snprintf(s_msg,
             OS_FLSIZE,
             "%s%s%s%s%s",
             CONTROL_HEADER,
             HC_ERROR,
             "{\"message\":\"",
             HC_INVALID_VERSION_RESPONSE,
             "\"}");

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");
    memset(&key.peer_info, 0, sizeof(struct sockaddr_storage));

    expect_string(__wrap_compare_wazuh_versions, version1, __wazuh_version);
    expect_string(__wrap_compare_wazuh_versions, version2, "v4.6.0");
    expect_value(__wrap_compare_wazuh_versions, compare_patch, false);
    will_return(__wrap_compare_wazuh_versions, -1);

    expect_string(__wrap__mdebug2, formatted_msg, "Unable to connect agent: '001': 'Incompatible version'");

    expect_value(__wrap_wdb_update_agent_status_code, id, 1);
    expect_value(__wrap_wdb_update_agent_status_code, status_code, INVALID_VERSION);
    expect_string(__wrap_wdb_update_agent_status_code, version, "v4.6.0");
    expect_string(__wrap_wdb_update_agent_status_code, sync_status, "synced");
    will_return(__wrap_wdb_update_agent_status_code, OS_SUCCESS);

    expect_string(__wrap_send_msg, agent_id, "001");
    expect_string(__wrap_send_msg, msg, s_msg);

    expect_function_call(__wrap_rem_inc_send_ack);

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    free_keyentry(&key);
}

void test_save_controlmsg_get_agent_version_fail(void** state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    char s_msg[OS_FLSIZE + 1] = {0};

    bool is_startup = true;
    bool is_shutdown = false;
    bool post_startup; // Output parameter for save_controlmsg
    strcpy(r_msg, "agent startup {\"test\":\"fail\"}");
    snprintf(s_msg, OS_FLSIZE, "%s%s%s%s%s", CONTROL_HEADER, HC_ERROR, "{\"message\":\"", HC_RETRIEVE_VERSION, "\"}");

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");

    memset(&key.peer_info, 0, sizeof(struct sockaddr_storage));

    expect_string(__wrap__mwarn, formatted_msg, "Unable to get version from agent '001' on startup message");

    expect_string(__wrap_send_msg, agent_id, "001");
    expect_string(__wrap_send_msg, msg, s_msg);
    expect_string(__wrap__mdebug2, formatted_msg, "Unable to connect agent: '001': 'Couldn't retrieve version'");

    expect_value(__wrap_wdb_update_agent_status_code, id, 1);
    expect_value(__wrap_wdb_update_agent_status_code, status_code, ERR_VERSION_RECV);
    expect_string(__wrap_wdb_update_agent_status_code, sync_status, "synced");
    will_return(__wrap_wdb_update_agent_status_code, OS_INVALID);

    expect_string(__wrap__mwarn, formatted_msg, "Unable to set status code for agent: '001'");
    expect_function_call(__wrap_rem_inc_send_ack);

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    free_keyentry(&key);
}

void test_save_controlmsg_could_not_add_pending_data(void** state)
{

    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, "Invalid message \n with enter");

    bool is_startup = false;
    bool is_shutdown = false;
    bool post_startup; // Output parameter for save_controlmsg

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, NULL);

    expect_string(__wrap_OSHash_Add, key, "001");
    will_return(__wrap_OSHash_Add, 0);

    expect_string(__wrap__merror, formatted_msg, "Couldn't add pending data into hash table.");

    expect_function_call(__wrap_pthread_mutex_unlock);

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    free_keyentry(&key);
}

void test_save_controlmsg_unable_to_save_last_keepalive(void** state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, "Invalid message \n with enter");

    bool is_startup = false;
    bool is_shutdown = false;
    bool post_startup; // Output parameter for save_controlmsg

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");
    memset(&key.peer_info, 0, sizeof(struct sockaddr_storage));

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    pending_data_t data;
    char* message = strdup("Invalid message \n");
    data.changed = true;
    data.message = message;

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, &data);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_value(__wrap_wdb_update_agent_keepalive, id, 1);
    expect_string(__wrap_wdb_update_agent_keepalive, connection_status, AGENT_CS_ACTIVE);
    expect_string(__wrap_wdb_update_agent_keepalive, sync_status, "synced");
    will_return(__wrap_wdb_update_agent_keepalive, OS_INVALID);

    expect_string(__wrap__mwarn,
                  formatted_msg,
                  "Unable to save last keepalive and set connection status as active for agent: 001");

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    free_keyentry(&key);
    os_free(data.message);
}

void test_save_controlmsg_update_msg_error_parsing(void** state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, "valid message \n with enter");

    bool is_startup = false;
    bool is_shutdown = false;
    bool post_startup; // Output parameter for save_controlmsg

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    pending_data_t* data;
    os_calloc(1, sizeof(struct pending_data_t), data);
    char* message = strdup("different message");
    data->changed = true;
    data->message = message;

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, data);

    expect_string(__wrap__mdebug2, formatted_msg, "save_controlmsg(): inserting 'valid message \n'");

    groups = (OSHash*)10;
    multi_groups = (OSHash*)10;

    char* group = NULL;
    w_strdup("test_group", group);
    expect_value(__wrap_wdb_get_agent_group, id, 1);
    will_return(__wrap_wdb_get_agent_group, group);

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_string(__wrap__mdebug2, formatted_msg, "Agent '001' group is 'test_group'");

    expect_string(__wrap_agent_meta_set_groups, agent_id_str, "001");
    expect_string(__wrap_agent_meta_set_groups, groups_csv, "test_group");
    will_return(__wrap_agent_meta_set_groups, 0);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_group");
    will_return(__wrap_OSHash_Get_ex, NULL);

    expect_value(__wrap_OSHash_Get_ex, self, multi_groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_group");
    will_return(__wrap_OSHash_Get_ex, NULL);

    expect_string(__wrap__mdebug1, formatted_msg, "No such group 'test_group' for agent '001'");

    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    agent_info_data* agent_data;
    os_calloc(1, sizeof(agent_info_data), agent_data);
    agent_data->id = 1;

    expect_string(__wrap_parse_agent_update_msg, msg, "valid message \n");
    will_return(__wrap_parse_agent_update_msg, agent_data);
    will_return(__wrap_parse_agent_update_msg, OS_INVALID);

    expect_string(__wrap__merror, formatted_msg, "Error parsing message for agent '001'");

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    os_free(agent_data);
    free_keyentry(&key);
    os_free(data->message);
    os_free(data->group);
    os_free(data);
}

void test_save_controlmsg_update_msg_unable_to_update_information(void** state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, "valid message \n with enter");

    bool is_startup = false;
    bool is_shutdown = false;
    bool post_startup; // Output parameter for save_controlmsg

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    pending_data_t* data;
    os_calloc(1, sizeof(struct pending_data_t), data);
    char* message = strdup("different message");
    data->changed = false;
    data->message = message;

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, data);

    expect_string(__wrap__mdebug2, formatted_msg, "save_controlmsg(): inserting 'valid message \n'");

    groups = (OSHash*)10;
    multi_groups = (OSHash*)10;

    group_t* group = NULL;
    os_calloc(1, sizeof(group_t), group);
    group->name = strdup("test_group");
    memset(&group->merged_sum, 0, sizeof(os_md5));
    snprintf(group->merged_sum, 7, "112359");

    expect_function_call(__wrap_pthread_mutex_lock);

    char* group_name = NULL;
    w_strdup("test_group", group_name);
    expect_value(__wrap_wdb_get_agent_group, id, 1);
    will_return(__wrap_wdb_get_agent_group, group_name);

    expect_string(__wrap__mdebug2, formatted_msg, "Agent '001' group is 'test_group'");

    expect_string(__wrap_agent_meta_set_groups, agent_id_str, "001");
    expect_string(__wrap_agent_meta_set_groups, groups_csv, "test_group");
    will_return(__wrap_agent_meta_set_groups, 0);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_group");
    will_return(__wrap_OSHash_Get_ex, group);

    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    agent_info_data* agent_data;
    os_calloc(1, sizeof(agent_info_data), agent_data);
    agent_data->id = 1;
    os_strdup("10.2.2.2", agent_data->agent_ip);
    os_strdup("version 4.3", agent_data->version);
    os_strdup("112358", agent_data->merged_sum);

    expect_string(__wrap_parse_agent_update_msg, msg, "valid message \n");
    will_return(__wrap_parse_agent_update_msg, agent_data);
    will_return(__wrap_parse_agent_update_msg, OS_SUCCESS);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_any(__wrap_wdb_update_agent_data, agent_data);
    will_return(__wrap_wdb_update_agent_data, OS_INVALID);

    os_calloc(1, sizeof(w_linked_queue_t), pending_queue);

    expect_any(__wrap_linked_queue_push_ex, queue);
    expect_any(__wrap_linked_queue_push_ex, data);

    expect_string(__wrap__mdebug1, formatted_msg, "Unable to update information in global.db for agent: 001");

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    os_free(group->name);
    os_free(group);

    os_free(agent_data);

    free_keyentry(&key);
    os_free(data->message);
    os_free(data->group);
    os_free(data);
}

void test_save_controlmsg_update_msg_lookfor_agent_group_fail(void **state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, "valid message \n with enter");

    bool is_startup = false;
    bool is_shutdown = false;
    bool post_startup; // Output parameter for save_controlmsg

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    pending_data_t *data;
    os_calloc(1, sizeof(struct pending_data_t), data);
    char * message = strdup("different message");
    data->changed = false;
    data->message = message;

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, data);

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_string(__wrap__mdebug2, formatted_msg, "save_controlmsg(): inserting 'valid message \n'");

    expect_value(__wrap_wdb_get_agent_group, id, 1);
    will_return(__wrap_wdb_get_agent_group, NULL);

    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__merror, formatted_msg, "Error getting group for agent '001'");

    agent_info_data *agent_data;
    os_calloc(1, sizeof(agent_info_data), agent_data);
    agent_data->id = 1;
    os_strdup("10.2.2.2", agent_data->agent_ip);
    os_strdup("version 4.3", agent_data->version);
    os_strdup("112358", agent_data->merged_sum);

    expect_string(__wrap_parse_agent_update_msg, msg, "valid message \n");
    will_return(__wrap_parse_agent_update_msg, agent_data);
    will_return(__wrap_parse_agent_update_msg, OS_SUCCESS);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_any(__wrap_wdb_update_agent_data, agent_data);
    will_return(__wrap_wdb_update_agent_data, OS_INVALID);

    expect_string(__wrap__mdebug1, formatted_msg, "Unable to update information in global.db for agent: 001");

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    os_free(agent_data);

    free_keyentry(&key);
    os_free(data->message);
    os_free(data->group);
    os_free(data);
}


void test_save_controlmsg_startup(void **state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, "agent startup {\"version\":\"v5.0.0\"}");

    bool is_startup = true;
    bool is_shutdown = false;
    bool post_startup; // Output parameter for save_controlmsg

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");

    expect_string(__wrap_compare_wazuh_versions, version1, "v5.0.0");
    expect_string(__wrap_compare_wazuh_versions, version2, "v5.0.0");
    expect_value(__wrap_compare_wazuh_versions, compare_patch, false);
    will_return(__wrap_compare_wazuh_versions, 0);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    pending_data_t data;
    char * message = strdup("startup message \n");
    data.changed = false;
    data.message = message;

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, &data);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_value(__wrap_wdb_update_agent_keepalive, id, 1);
    expect_string(__wrap_wdb_update_agent_keepalive, connection_status, AGENT_CS_PENDING);
    expect_string(__wrap_wdb_update_agent_keepalive, sync_status, "synced");
    will_return(__wrap_wdb_update_agent_keepalive, OS_INVALID);

    expect_string(__wrap__mwarn, formatted_msg, "Unable to save last keepalive and set connection status as pending for agent: 001");


    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    free_keyentry(&key);
    os_free(message);

}

void test_save_controlmsg_shutdown(void **state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, HC_SHUTDOWN);

    bool is_startup = false;
    bool is_shutdown = true;
    bool post_startup; // Output parameter for save_controlmsg

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "10.2.2.5", NULL);
    memset(&key.peer_info, 0, sizeof(struct sockaddr_storage));
    key.peer_info.ss_family = AF_INET;


    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    pending_data_t data;
    char * message = strdup("shutdown message \n");
    data.changed = false;
    data.message = message;

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, &data);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_value(__wrap_wdb_update_agent_connection_status, id, 1);
    expect_string(__wrap_wdb_update_agent_connection_status, connection_status, AGENT_CS_DISCONNECTED);
    expect_string(__wrap_wdb_update_agent_connection_status, sync_status, "synced");
    will_return(__wrap_wdb_update_agent_connection_status, OS_SUCCESS);

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    free_keyentry(&key);
    os_free(message);
}

void test_save_controlmsg_shutdown_wdb_fail(void **state)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, HC_SHUTDOWN);

    bool is_startup = false;
    bool is_shutdown = true;
    bool post_startup; // Output parameter for save_controlmsg

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "10.2.2.5", NULL);
    memset(&key.peer_info, 0, sizeof(struct sockaddr_storage));
    key.peer_info.ss_family = AF_INET6;

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    pending_data_t data;
    char * message = strdup("shutdown message \n");
    data.changed = false;
    data.message = message;

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, &data);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    expect_value(__wrap_wdb_update_agent_connection_status, id, 1);
    expect_string(__wrap_wdb_update_agent_connection_status, connection_status, AGENT_CS_DISCONNECTED);
    expect_string(__wrap_wdb_update_agent_connection_status, sync_status, "synced");
    will_return(__wrap_wdb_update_agent_connection_status, OS_INVALID);

    expect_string(__wrap__mwarn, formatted_msg, "Unable to set connection status as disconnected for agent: 001");

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, is_startup, is_shutdown);

    free_keyentry(&key);
    os_free(message);
}

/* refresh_legacy_ar_conf */

void test_refresh_legacy_ar_conf_default(void **state)
{
    mock_legacy_ar_conf_load = true;

    will_load_ar_conf("default ar.conf\n", "aaaa", "", LEGACY_AR_CONF_ABSENT);
    expect_string(__wrap__mdebug1, formatted_msg, "4.x agents' shared configuration is compared using the default 4.x ar.conf.");

    refresh_legacy_ar_conf();

    assert_string_equal(legacy_ar_conf, "default ar.conf\n");
    assert_int_equal(legacy_ar_conf_len, strlen("default ar.conf\n"));
    assert_string_equal(legacy_ar_conf_sum, "aaaa");
    assert_int_equal(legacy_ar_conf_state, LEGACY_AR_CONF_ABSENT);

    /* Same content on the next scan: nothing is logged */
    will_load_ar_conf("default ar.conf\n", "aaaa", "", LEGACY_AR_CONF_ABSENT);

    refresh_legacy_ar_conf();

    assert_string_equal(legacy_ar_conf_sum, "aaaa");

    reset_legacy_ar_conf();
}

void test_refresh_legacy_ar_conf_staged(void **state)
{
    mock_legacy_ar_conf_load = true;
    set_legacy_ar_conf("default ar.conf\n", "aaaa");
    legacy_ar_conf_state = LEGACY_AR_CONF_ABSENT;

    will_load_ar_conf("staged ar.conf\n", "bbbb", "", LEGACY_AR_CONF_STAGED);
    expect_string(__wrap__minfo, formatted_msg, "4.x agents' shared configuration is compared using '" LEGACY_AR_CONF_FILE "'.");

    refresh_legacy_ar_conf();

    assert_string_equal(legacy_ar_conf, "staged ar.conf\n");
    assert_string_equal(legacy_ar_conf_sum, "bbbb");
    assert_int_equal(legacy_ar_conf_state, LEGACY_AR_CONF_STAGED);

    reset_legacy_ar_conf();
}

void test_refresh_legacy_ar_conf_unusable_warns_once(void **state)
{
    mock_legacy_ar_conf_load = true;
    set_legacy_ar_conf("staged ar.conf\n", "bbbb");
    legacy_ar_conf_state = LEGACY_AR_CONF_STAGED;

    /* The staged file becomes unreadable: one warning naming the reason */
    will_load_ar_conf("default ar.conf\n", "aaaa", "cannot open it: Permission denied (13)", LEGACY_AR_CONF_UNUSABLE);
    expect_string(__wrap__mwarn, formatted_msg,
                  "Cannot use '" LEGACY_AR_CONF_FILE "': cannot open it: Permission denied (13). "
                  "4.x agents' shared configuration is compared using the default 4.x ar.conf.");

    refresh_legacy_ar_conf();

    assert_string_equal(legacy_ar_conf, "default ar.conf\n");
    assert_int_equal(legacy_ar_conf_state, LEGACY_AR_CONF_UNUSABLE);

    /* Same reason on the next scan: nothing is logged */
    will_load_ar_conf("default ar.conf\n", "aaaa", "cannot open it: Permission denied (13)", LEGACY_AR_CONF_UNUSABLE);

    refresh_legacy_ar_conf();

    /* Another reason: warned again */
    will_load_ar_conf("default ar.conf\n", "aaaa", "it is not a regular file", LEGACY_AR_CONF_UNUSABLE);
    expect_string(__wrap__mwarn, formatted_msg,
                  "Cannot use '" LEGACY_AR_CONF_FILE "': it is not a regular file. "
                  "4.x agents' shared configuration is compared using the default 4.x ar.conf.");

    refresh_legacy_ar_conf();

    /* Fixed: back to the staged file, with the info line */
    will_load_ar_conf("staged ar.conf\n", "bbbb", "", LEGACY_AR_CONF_STAGED);
    expect_string(__wrap__minfo, formatted_msg, "4.x agents' shared configuration is compared using '" LEGACY_AR_CONF_FILE "'.");

    refresh_legacy_ar_conf();

    assert_string_equal(legacy_ar_conf, "staged ar.conf\n");
    assert_string_equal(legacy_ar_conf_reason, "");

    reset_legacy_ar_conf();
}

void test_refresh_legacy_ar_conf_no_content_keeps_previous(void **state)
{
    mock_legacy_ar_conf_load = true;
    set_legacy_ar_conf("default ar.conf\n", "aaaa");

    will_load_ar_conf(NULL, "", "", LEGACY_AR_CONF_ABSENT);

    refresh_legacy_ar_conf();

    assert_string_equal(legacy_ar_conf, "default ar.conf\n");
    assert_string_equal(legacy_ar_conf_sum, "aaaa");

    reset_legacy_ar_conf();
}

/* refresh_legacy_merged_sum */

void test_refresh_legacy_merged_sum_no_ar_conf(void **state)
{
    group_t group = {0};
    snprintf(group.merged_sum, sizeof(os_md5), "1111");
    snprintf(group.legacy_merged_sum, sizeof(os_md5), "2222");

    refresh_legacy_merged_sum(&group, SHAREDCFG_DIR, "default");

    assert_string_equal(group.legacy_merged_sum, "");
    assert_string_equal(group.legacy_basis_sum, "");
}

void test_refresh_legacy_merged_sum_no_merged_sum(void **state)
{
    group_t group = {0};
    snprintf(group.legacy_merged_sum, sizeof(os_md5), "2222");
    set_legacy_ar_conf("ar\n", "aaaa");

    refresh_legacy_merged_sum(&group, SHAREDCFG_DIR, "default");

    assert_string_equal(group.legacy_merged_sum, "");

    reset_legacy_ar_conf();
}

void test_refresh_legacy_merged_sum_computes(void **state)
{
    group_t group = {0};
    snprintf(group.merged_sum, sizeof(os_md5), "1111");
    set_legacy_ar_conf("ar\n", "aaaa");

    expect_string(__wrap_legacy_merged_sum, merged_path, SHAREDCFG_DIR "/default/merged.mg");
    will_return(__wrap_legacy_merged_sum, "1111");
    will_return(__wrap_legacy_merged_sum, "2222");
    will_return(__wrap_legacy_merged_sum, 0);

    refresh_legacy_merged_sum(&group, SHAREDCFG_DIR, "default");

    assert_string_equal(group.legacy_merged_sum, "2222");
    assert_string_equal(group.legacy_basis_sum, "1111");
    assert_string_equal(group.legacy_basis_ar_sum, "aaaa");

    /* Neither merged.mg nor ar.conf changed: the file is not read again */
    refresh_legacy_merged_sum(&group, SHAREDCFG_DIR, "default");

    assert_string_equal(group.legacy_merged_sum, "2222");

    reset_legacy_ar_conf();
}

void test_refresh_legacy_merged_sum_multigroup(void **state)
{
    group_t group = {0};
    snprintf(group.merged_sum, sizeof(os_md5), "1111");
    set_legacy_ar_conf("ar\n", "aaaa");

    expect_string(__wrap_legacy_merged_sum, merged_path, MULTIGROUPS_DIR "/abcd1234/merged.mg");
    will_return(__wrap_legacy_merged_sum, "1111");
    will_return(__wrap_legacy_merged_sum, "3333");
    will_return(__wrap_legacy_merged_sum, 0);

    refresh_legacy_merged_sum(&group, MULTIGROUPS_DIR, "abcd1234");

    assert_string_equal(group.legacy_merged_sum, "3333");

    reset_legacy_ar_conf();
}

void test_refresh_legacy_merged_sum_ar_conf_changed(void **state)
{
    group_t group = {0};
    snprintf(group.merged_sum, sizeof(os_md5), "1111");
    snprintf(group.legacy_merged_sum, sizeof(os_md5), "2222");
    snprintf(group.legacy_basis_sum, sizeof(os_md5), "1111");
    snprintf(group.legacy_basis_ar_sum, sizeof(os_md5), "aaaa");
    set_legacy_ar_conf("staged\n", "bbbb");

    expect_string(__wrap_legacy_merged_sum, merged_path, SHAREDCFG_DIR "/default/merged.mg");
    will_return(__wrap_legacy_merged_sum, "1111");
    will_return(__wrap_legacy_merged_sum, "4444");
    will_return(__wrap_legacy_merged_sum, 0);

    refresh_legacy_merged_sum(&group, SHAREDCFG_DIR, "default");

    assert_string_equal(group.legacy_merged_sum, "4444");
    assert_string_equal(group.legacy_basis_ar_sum, "bbbb");

    reset_legacy_ar_conf();
}

void test_refresh_legacy_merged_sum_file_replaced(void **state)
{
    group_t group = {0};
    snprintf(group.merged_sum, sizeof(os_md5), "1111");
    snprintf(group.legacy_merged_sum, sizeof(os_md5), "2222");
    set_legacy_ar_conf("ar\n", "aaaa");

    expect_string(__wrap_legacy_merged_sum, merged_path, SHAREDCFG_DIR "/default/merged.mg");
    will_return(__wrap_legacy_merged_sum, "9999");
    will_return(__wrap_legacy_merged_sum, "8888");
    will_return(__wrap_legacy_merged_sum, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "Could not compute the 4.x layout sum of '" SHAREDCFG_DIR "/default/merged.mg'.");

    refresh_legacy_merged_sum(&group, SHAREDCFG_DIR, "default");

    assert_string_equal(group.legacy_merged_sum, "");
    assert_string_equal(group.legacy_basis_sum, "");

    reset_legacy_ar_conf();
}

void test_refresh_legacy_merged_sum_error(void **state)
{
    group_t group = {0};
    snprintf(group.merged_sum, sizeof(os_md5), "1111");
    set_legacy_ar_conf("ar\n", "aaaa");

    expect_string(__wrap_legacy_merged_sum, merged_path, SHAREDCFG_DIR "/default/merged.mg");
    will_return(__wrap_legacy_merged_sum, "");
    will_return(__wrap_legacy_merged_sum, "");
    will_return(__wrap_legacy_merged_sum, -1);

    expect_string(__wrap__mdebug2, formatted_msg, "Could not compute the 4.x layout sum of '" SHAREDCFG_DIR "/default/merged.mg'.");

    refresh_legacy_merged_sum(&group, SHAREDCFG_DIR, "default");

    assert_string_equal(group.legacy_merged_sum, "");

    reset_legacy_ar_conf();
}

/* save_controlmsg: a 4.x keepalive against a group's current and 4.x-layout sums */

static void run_keepalive_against_group(const char *agent_sum, const char *group_legacy_sum, bool expect_push)
{
    int wdb_sock = -1;
    char r_msg[OS_SIZE_128] = {0};
    strcpy(r_msg, "valid message \n with enter");
    bool post_startup = false;

    keyentry key;
    keyentry_init(&key, "NEW_AGENT", "001", "192.168.1.1", "test_key");

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);
    pending_data = OSHash_Create();

    pending_data_t *data;
    os_calloc(1, sizeof(struct pending_data_t), data);
    data->message = strdup("different message");

    expect_function_call(__wrap_pthread_mutex_lock);

    expect_value(__wrap_OSHash_Get, self, pending_data);
    expect_string(__wrap_OSHash_Get, key, "001");
    will_return(__wrap_OSHash_Get, data);

    expect_string(__wrap__mdebug2, formatted_msg, "save_controlmsg(): inserting 'valid message \n'");

    groups = (OSHash *)10;
    multi_groups = (OSHash *)10;

    group_t *group = NULL;
    os_calloc(1, sizeof(group_t), group);
    group->name = strdup("test_group");
    snprintf(group->merged_sum, sizeof(os_md5), "%s", "5555");
    if (group_legacy_sum) {
        snprintf(group->legacy_merged_sum, sizeof(os_md5), "%s", group_legacy_sum);
    }

    expect_function_call(__wrap_pthread_mutex_lock);

    char *group_name = NULL;
    w_strdup("test_group", group_name);
    expect_value(__wrap_wdb_get_agent_group, id, 1);
    will_return(__wrap_wdb_get_agent_group, group_name);

    expect_string(__wrap__mdebug2, formatted_msg, "Agent '001' group is 'test_group'");

    expect_string(__wrap_agent_meta_set_groups, agent_id_str, "001");
    expect_string(__wrap_agent_meta_set_groups, groups_csv, "test_group");
    will_return(__wrap_agent_meta_set_groups, 0);

    expect_value(__wrap_OSHash_Get_ex, self, groups);
    expect_string(__wrap_OSHash_Get_ex, key, "test_group");
    will_return(__wrap_OSHash_Get_ex, group);

    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    agent_info_data *agent_data;
    os_calloc(1, sizeof(agent_info_data), agent_data);
    agent_data->id = 1;
    os_strdup("v4.14.9", agent_data->version);
    os_strdup(agent_sum, agent_data->merged_sum);

    expect_string(__wrap_parse_agent_update_msg, msg, "valid message \n");
    will_return(__wrap_parse_agent_update_msg, agent_data);
    will_return(__wrap_parse_agent_update_msg, OS_SUCCESS);

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);

    /* A queue of its own: the global one may still hold an earlier test's queue */
    w_linked_queue_t *saved_queue = pending_queue;
    os_calloc(1, sizeof(w_linked_queue_t), pending_queue);

    if (expect_push) {
        expect_any(__wrap_linked_queue_push_ex, queue);
        expect_any(__wrap_linked_queue_push_ex, data);
    }

    expect_any(__wrap_wdb_update_agent_data, agent_data);
    will_return(__wrap_wdb_update_agent_data, OS_SUCCESS);

    save_controlmsg(&key, r_msg, &wdb_sock, &post_startup, false, false);

    assert_string_equal(data->merged_sum, "5555");
    assert_string_equal(data->legacy_merged_sum, group_legacy_sum ? group_legacy_sum : "");
    assert_int_equal(data->changed, expect_push ? 1 : 0);

    os_free(group->name);
    os_free(group);
    os_free(agent_data);

    /* Free what save_controlmsg() queued: each node and the agent id it carries */
    w_linked_queue_node_t *node = pending_queue->first;
    while (node) {
        w_linked_queue_node_t *next = node->next;
        os_free(node->data);
        os_free(node);
        node = next;
    }
    os_free(pending_queue);
    pending_queue = saved_queue;

    free_keyentry(&key);
    os_free(data->message);
    os_free(data->group);
    os_free(data);
}

void test_save_controlmsg_legacy_sum_matches_no_push(void **state)
{
    run_keepalive_against_group("6666", "6666", false);
}

void test_save_controlmsg_current_sum_matches_no_push(void **state)
{
    run_keepalive_against_group("5555", "6666", false);
}

void test_save_controlmsg_no_sum_matches_push(void **state)
{
    run_keepalive_against_group("7777", "6666", true);
}

void test_save_controlmsg_no_legacy_sum_push(void **state)
{
    run_keepalive_against_group("6666", NULL, true);
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        // Tests lookfor_agent_group
        cmocka_unit_test(test_lookfor_agent_group_with_group),
        cmocka_unit_test(test_lookfor_agent_group_set_default_group),
        cmocka_unit_test(test_lookfor_agent_group_set_group_worker),
        cmocka_unit_test(test_lookfor_agent_group_set_group_worker_error),
        cmocka_unit_test(test_lookfor_agent_group_msg_without_enter),
        cmocka_unit_test(test_lookfor_agent_group_bad_message),
        cmocka_unit_test(test_lookfor_agent_group_message_without_second_enter),
        // Tests c_group
        cmocka_unit_test_setup_teardown(test_c_group_no_changes, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_no_changes_disk, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_changes, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_changes_disk, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_fail, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_fail_disk, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_invalid_share_file, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_append_file_error, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_append_file_error_disk, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_truncate_error, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_truncate_error_disk, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_close_error, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_close_error_disk, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_write_error, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_move_error, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_move_error_disk, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_c_group_write_close_error, test_c_group_setup, test_c_group_teardown),
        // Tests c_multi_group
        cmocka_unit_test(test_c_multi_group_hash_multigroup_null),
        cmocka_unit_test(test_c_multi_group_open_directory_fail),
        cmocka_unit_test(test_c_multi_group_call_copy_directory),
        cmocka_unit_test(test_c_multi_group_invalid_group_is_skipped),
        cmocka_unit_test(test_rem_valid_group_names),
        cmocka_unit_test(test_c_multi_group_read_dir_fail_no_entry),
        cmocka_unit_test(test_c_multi_group_Ignore_hidden_files),
        cmocka_unit_test(test_c_multi_group_subdir_fail),
        cmocka_unit_test(test_c_multi_group_call_c_group),
        // Test ftime_changed
        cmocka_unit_test_setup_teardown(test_ftime_changed_same_fsum, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test_setup_teardown(test_ftime_changed_different_fsum_sum, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test_setup_teardown(test_ftime_changed_different_fsum_name, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test_setup_teardown(test_ftime_changed_same_second_different_nanosecond, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test_setup_teardown(test_ftime_changed_same_time_different_file_size, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test_setup_teardown(test_ftime_changed_same_time_different_inode, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test_setup_teardown(test_ftime_changed_same_stamp, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test_setup_teardown(test_ftime_changed_different_size, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test_setup_teardown(test_ftime_changed_one_null, test_ftime_changed_setup, test_ftime_changed_teardown),
        cmocka_unit_test(test_ftime_changed_both_null),
        // Test group_changed
        cmocka_unit_test_setup_teardown(test_group_changed_not_changed, test_find_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_group_changed_has_changed, test_find_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_group_changed_not_exists, test_find_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_group_changed_invalid_group, test_find_group_setup, test_c_group_teardown),
        // Test process_deleted_groups
        cmocka_unit_test_setup_teardown(test_process_deleted_groups_delete, test_process_deleted_groups_setup, test_process_deleted_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_deleted_groups_no_changes, test_find_group_setup, test_c_group_teardown),
        // Test process_deleted_multi_groups
        cmocka_unit_test_setup_teardown(test_process_deleted_multi_groups_delete, test_process_deleted_multi_groups_setup, test_process_deleted_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_deleted_multi_groups_no_changes, test_find_multi_group_setup, test_c_multi_group_teardown),
        cmocka_unit_test_setup_teardown(test_process_deleted_multi_groups_no_changes_initial_scan, test_find_multi_group_setup, test_c_multi_group_teardown),
        // Test process_groups
        cmocka_unit_test(test_process_groups_open_directory_fail),
        cmocka_unit_test(test_process_groups_readdir_fail),
        cmocka_unit_test(test_process_groups_subdir_null),
        cmocka_unit_test(test_process_groups_skip),
        cmocka_unit_test(test_process_groups_skip_2),
        cmocka_unit_test_setup_teardown(test_process_groups_find_group_null, test_process_group_setup, test_process_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_groups_find_group_changed, test_process_group_setup, test_process_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_groups_find_group_changed_build_failed, test_process_group_setup, test_process_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_groups_find_group_not_changed, test_process_group_setup, test_process_groups_teardown),
        // Test process_multi_groups
        cmocka_unit_test(test_process_multi_groups_no_groups),
        cmocka_unit_test(test_process_multi_groups_single_group),
        cmocka_unit_test(test_process_multi_groups_invalid_values_are_skipped),
        cmocka_unit_test(test_process_multi_groups_OSHash_Add_fail),
        cmocka_unit_test(test_process_multi_groups_OSHash_Add_fail_multi_chunk_empty_first),
        cmocka_unit_test(test_process_multi_groups_OSHash_Add_fail_multi_chunk_empty_second),
        cmocka_unit_test(test_process_multi_groups_OSHash_Add_fail_multi_chunk),
        cmocka_unit_test_setup_teardown(test_process_multi_groups_open_fail, test_process_multi_groups_setup, test_process_multi_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_multi_groups_find_multi_group_null, test_process_multi_groups_setup, test_process_multi_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_multi_groups_group_changed, test_process_multi_groups_groups_setup, test_process_multi_groups_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_multi_groups_changed_outside, test_process_multi_groups_groups_setup, test_process_multi_groups_groups_teardown),
        cmocka_unit_test_setup_teardown(test_process_multi_groups_changed_outside_nocmerged, test_process_multi_groups_groups_setup, test_process_multi_groups_groups_teardown),
        // Test c_files
        cmocka_unit_test_setup_teardown(test_c_files, test_c_files_setup, test_c_files_teardown),
        // Test validate_shared_files
        cmocka_unit_test_setup_teardown(test_validate_shared_files_files_null, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_hidden_file, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_merged_file, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_max_path_size_warning, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_max_path_size_debug, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_valid_file_limite_size, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_still_invalid, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_valid_now, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_valid_now_same_second, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_valid_now_same_time_different_size, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_valid_now_same_time_different_inode, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test(test_file_stamp_from_stat),
        cmocka_unit_test(test_ftime_add_stores_name_and_stamp),
        cmocka_unit_test_setup_teardown(test_c_group_records_merged_file_stamp, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_invalid_file_recorded, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_invalid_not_modified, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_valid_file, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_fail_add, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_stat_error, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_merge_file, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_merge_file_append_fail, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_subfolder_empty, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_subfolder_append_fail, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_valid_file_subfolder_empty, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_subfolder_valid_file, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_valid_file_subfolder_valid_file, test_c_group_setup, test_c_group_teardown),
        cmocka_unit_test_setup_teardown(test_validate_shared_files_sub_subfolder_valid_file, test_c_group_setup, test_c_group_teardown),
        // Test copy_directory
        cmocka_unit_test(test_copy_directory_files_null),
        cmocka_unit_test(test_copy_directory_hidden_file),
        cmocka_unit_test(test_copy_directory_merged_file),
        cmocka_unit_test(test_copy_directory_source_path_too_long_warning),
        cmocka_unit_test(test_copy_directory_source_path_too_long_debug),
        cmocka_unit_test(test_copy_directory_destination_path_too_long_warning),
        cmocka_unit_test(test_copy_directory_destination_path_too_long_debug),
        cmocka_unit_test(test_copy_directory_invalid_file),
        cmocka_unit_test(test_copy_directory_agent_conf_file),
        cmocka_unit_test(test_copy_directory_valid_file),
        cmocka_unit_test(test_copy_directory_valid_file_subfolder_file),
        cmocka_unit_test(test_copy_directory_mkdir_fail),
        cmocka_unit_test(test_copy_directory_mkdir_exist),
        cmocka_unit_test(test_copy_directory_file_subfolder_file),
        // Tests validate_control_msg
        cmocka_unit_test(test_validate_control_msg_hc_request_success),
        cmocka_unit_test(test_validate_control_msg_hc_request_error),
        cmocka_unit_test_setup_teardown(test_validate_control_msg_shutdown_success, setup_globals, teardown_globals),
        cmocka_unit_test_setup_teardown(test_validate_control_msg_startup_success, setup_globals, teardown_globals),
        cmocka_unit_test(test_validate_control_msg_keepalive_success),
        cmocka_unit_test(test_validate_control_msg_invalid_msg),
        cmocka_unit_test(test_validate_control_msg_invalid_msg_2),
        cmocka_unit_test_setup_teardown(test_validate_control_msg_invalid_agent_version, setup_globals, teardown_globals),
        cmocka_unit_test_setup_teardown(test_validate_control_msg_get_agent_version_fail, setup_globals, teardown_globals),
        // Tests save_controlmsg
        cmocka_unit_test_setup_teardown(test_save_controlmsg_agent_invalid_version, setup_globals_no_test_mode, teardown_globals),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_get_agent_version_fail, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_could_not_add_pending_data, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_unable_to_save_last_keepalive, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_update_msg_error_parsing, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_update_msg_unable_to_update_information, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_update_msg_lookfor_agent_group_fail, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_startup, setup_globals, teardown_globals),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_shutdown, setup_globals, teardown_globals),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_shutdown_wdb_fail, setup_globals, teardown_globals),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_legacy_sum_matches_no_push, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_current_sum_matches_no_push, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_no_sum_matches_push, setup_test_mode, teardown_test_mode),
        cmocka_unit_test_setup_teardown(test_save_controlmsg_no_legacy_sum_push, setup_test_mode, teardown_test_mode),
        // Tests refresh_legacy_ar_conf
        cmocka_unit_test(test_refresh_legacy_ar_conf_default),
        cmocka_unit_test(test_refresh_legacy_ar_conf_staged),
        cmocka_unit_test(test_refresh_legacy_ar_conf_unusable_warns_once),
        cmocka_unit_test(test_refresh_legacy_ar_conf_no_content_keeps_previous),
        // Tests refresh_legacy_merged_sum
        cmocka_unit_test(test_refresh_legacy_merged_sum_no_ar_conf),
        cmocka_unit_test(test_refresh_legacy_merged_sum_no_merged_sum),
        cmocka_unit_test(test_refresh_legacy_merged_sum_computes),
        cmocka_unit_test(test_refresh_legacy_merged_sum_multigroup),
        cmocka_unit_test(test_refresh_legacy_merged_sum_ar_conf_changed),
        cmocka_unit_test(test_refresh_legacy_merged_sum_file_replaced),
        cmocka_unit_test(test_refresh_legacy_merged_sum_error),
    };
    return cmocka_run_group_tests(tests, test_setup_group, test_teardown_group);
}
