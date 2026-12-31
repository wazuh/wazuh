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
#include <limits.h>

#include "../wrappers/common.h"
#include "../wrappers/posix/dirent_wrappers.h"
#include "../wrappers/posix/pthread_wrappers.h"
#include "../wrappers/posix/stat_wrappers.h"
#include "../wrappers/wazuh/config/syscheck_config_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/hash_op_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/wazuh/shared/fs_op_wrappers.h"
#include "../wrappers/wazuh/shared/syscheck_op_wrappers.h"
#include "../wrappers/wazuh/syscheckd/fim_db_wrappers.h"
#include "../wrappers/wazuh/syscheckd/create_db_wrappers.h"
#include "../wrappers/wazuh/syscheckd/run_check_wrappers.h"
#include "../wrappers/wazuh/syscheckd/run_realtime_wrappers.h"
#include "../wrappers/wazuh/syscheckd/fim_diff_changes_wrappers.h"
#include "../wrappers/wazuh/syscheckd/registry.h"
#include "../wrappers/wazuh/os_crypto/md5_op_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/wazuh/shared_modules/schema_validator_wrappers.h"
#include "../wrappers/wazuh/shared_modules/agent_sync_protocol_wrappers.h"
#ifdef TEST_WINAGENT
#include "../wrappers/windows/fileapi_wrappers.h"
#include "../wrappers/wazuh/syscheckd/win_whodata_wrappers.h"
#endif

#include "syscheck.h"
#include "file/file.h"
#include "syscheck-config.h"
#include "db/include/db.h"

#include "test_fim.h"

fim_state_db _files_db_state = FIM_STATE_DB_NORMAL;

void transaction_callback(ReturnTypeCallback resultType, const cJSON* result_json, void* user_data);
void reconcile_failed_paths_with_pending_sync(OSList *failed_paths, OSList *pending_sync_updates);
void create_unix_who_data_events(void * data, void * ctx);
void fim_db_remove_entry(void * data, void * ctx);
#ifdef TEST_WINAGENT
void fim_db_remove_link_entry(void * data, void * ctx);
#endif
void fim_db_process_missing_entry(void * data, void * ctx);

/* auxiliary structs */
typedef struct __fim_data_s {
    event_data_t *evt_data;
    whodata_evt *w_evt;
    fim_entry *fentry;
    fim_file_data *new_data;
    fim_file_data *old_data;
    fim_file_data *local_data; // Used on certain tests, not affected by group setup/teardown
    struct dirent *entry;       // Used on fim_directory tests, not affected by group setup/teardown
    cJSON *json;
    OSList *list;
    rb_tree *tree;
} fim_data_t;

typedef struct _txn_data_s {
    callback_ctx *txn_context;
    char *diff;
    cJSON *dbsync_event;
} txn_data_t;

typedef struct _json_struct_s {
    cJSON *json1;
    cJSON *json2;
} json_struct_t;

const struct stat DEFAULT_STATBUF = { .st_mode = S_IFREG | 00444,
                                      .st_size = 1000,
                                      .st_uid = 0,
                                      .st_gid = 0,
                                      .st_ino = 1234,
                                      .st_dev = 2345,
                                      .st_mtime = 3456 };

static OSList *removed_entries;

fim_file_data DEFAULT_FILE_DATA = {
    // Checksum attributes
    .size = 0,
    .path = "/var/test",
    .attributes = NULL,
    .uid = "1000",
    .gid = "1000",
    .owner = "root",
    .group = "root",
    .mtime = 123456789,
    .inode = 1,
    .hash_md5 = "0123456789abcdef0123456789abcdef",
    .hash_sha1 = "0123456789abcdef0123456789abcdef01234567",
    .hash_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    #ifdef TEST_WINAGENT
    .permissions = "{\"S-1-5-32-544\":{\"name\":\"Administrators\",\"allowed\":[\"delete\",\"read_control\",\"write_dac\",\"write_owner\",\"synchronize\",\"read_data\",\"write_data\",\"append_data\",\"read_ea\",\"write_ea\",\"execute\",\"read_attributes\",\"write_attributes\"]},\"S-1-5-18\":{\"name\":\"SYSTEM\",\"allowed\":[\"delete\",\"read_control\",\"write_dac\",\"write_owner\",\"synchronize\",\"read_data\",\"write_data\",\"append_data\",\"read_ea\",\"write_ea\",\"execute\",\"read_attributes\",\"write_attributes\"]},\"S-1-5-32-545\":{\"name\":\"Users\",\"allowed\":[\"read_control\",\"synchronize\",\"read_data\",\"read_ea\",\"execute\",\"read_attributes\"]},\"S-1-5-11\":{\"name\":\"Authenticated Users\",\"allowed\":[\"delete\",\"read_control\",\"synchronize\",\"read_data\",\"write_data\",\"append_data\",\"read_ea\",\"write_ea\",\"execute\",\"read_attributes\",\"write_attributes\"]}}",
    #else
    .permissions = "rw-rw-r--",
    #endif
    // Options
    .device = 100,
    .checksum = "0123456789abcdef0123456789abcdef01234567",
};

/* redefinitons/wrapping */

#ifdef TEST_WINAGENT
void __wrap_decode_win_attributes(char *str, unsigned int attrs) {
    check_expected(str);
    check_expected(attrs);
}
#endif

extern int __real_process_pending_sync_updates(char* table_name, OSList *pending_items);

/* Snapshot of mutex_unlock_call_count taken inside the wrap below, used by the
 * regression test for issue #37824 (fim_scan_mutex must stay held through
 * process_pending_sync_updates(), not just through the db transaction). */
static unsigned int unlock_count_at_pending_sync_updates = 0;

int __wrap_process_pending_sync_updates(char* table_name, OSList *pending_items) {
    function_called();
    unlock_count_at_pending_sync_updates = mutex_unlock_call_count;
    return __real_process_pending_sync_updates(table_name, pending_items);
}

static int setup_fim_data(void **state) {
    fim_data_t *fim_data = calloc(1, sizeof(fim_data_t));

    test_mode = 0;

    if(fim_data == NULL)
        return -1;

    if (fim_data->evt_data = calloc(1, sizeof(event_data_t)), fim_data->evt_data == NULL)
        return -1;

    if(fim_data->w_evt = calloc(1, sizeof(whodata_evt)), fim_data->w_evt == NULL)
        return -1;

    if(fim_data->new_data = calloc(1, sizeof(fim_file_data)), fim_data->new_data == NULL)
        return -1;

    if(fim_data->old_data = calloc(1, sizeof(fim_file_data)), fim_data->old_data == NULL)
        return -1;

    // Setup mock whodata event
    fim_data->w_evt->user_id = strdup("100");
    fim_data->w_evt->user_name = strdup("test");
    fim_data->w_evt->process_name = strdup("test_proc");
    fim_data->w_evt->path = strdup("./test/test.file");
#ifndef TEST_WINAGENT
    fim_data->w_evt->group_id = strdup("1000");
    fim_data->w_evt->group_name = strdup("testing");
    fim_data->w_evt->audit_uid = strdup("99");
    fim_data->w_evt->audit_name = strdup("audit_user");
    fim_data->w_evt->effective_uid = strdup("999");
    fim_data->w_evt->effective_name = strdup("effective_user");
    fim_data->w_evt->inode = strdup("606060");
    fim_data->w_evt->dev = strdup("12345678");
    fim_data->w_evt->parent_name = strdup("parent_name");
    fim_data->w_evt->parent_cwd = strdup("parent_cwd");
    fim_data->w_evt->ppid = 1000;
    fim_data->w_evt->cwd = strdup("process_cwd");
#endif
    fim_data->w_evt->process_id = 1001;

    // Setup mock old fim_entry
    fim_data->old_data->size = 1500;
    fim_data->old_data->permissions = strdup("0664");
#ifdef TEST_WINAGENT
    fim_data->old_data->perm_json = cJSON_CreateObject();
#endif
    fim_data->old_data->attributes = strdup("r--r--r--");
    fim_data->old_data->uid = strdup("100");
    fim_data->old_data->gid = strdup("1000");
    fim_data->old_data->owner = strdup("test");
    fim_data->old_data->group = strdup("testing");
    fim_data->old_data->mtime = 1570184223;
    fim_data->old_data->inode = 606060;
    strcpy(fim_data->old_data->hash_md5, "3691689a513ace7e508297b583d7050d");
    strcpy(fim_data->old_data->hash_sha1, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");
    strcpy(fim_data->old_data->hash_sha256, "672a8ceaea40a441f0268ca9bbb33e99f9643c6262667b61fbe57694df224d40");
    fim_data->old_data->device = 12345678;
    strcpy(fim_data->old_data->checksum, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");

    // Setup mock new fim_entry
    fim_data->new_data->size = 1501;
    fim_data->new_data->permissions = strdup("0666");
#ifdef TEST_WINAGENT
    fim_data->new_data->perm_json = create_win_permissions_object();
#endif
    fim_data->new_data->attributes = strdup("rw-rw-rw-");
    fim_data->new_data->uid = strdup("101");
    fim_data->new_data->gid = strdup("1001");
    fim_data->new_data->owner = strdup("test1");
    fim_data->new_data->group = strdup("testing1");
    fim_data->new_data->mtime = 1570184224;
    fim_data->new_data->inode = 1152921500312810881;
    strcpy(fim_data->new_data->hash_md5, "3691689a513ace7e508297b583d7550d");
    strcpy(fim_data->new_data->hash_sha1, "07f05add1049244e7e75ad0f54f24d8094cd8f8b");
    strcpy(fim_data->new_data->hash_sha256, "672a8ceaea40a441f0268ca9bbb33e9959643c6262667b61fbe57694df224d40");
    fim_data->new_data->device = 12345678;
    strcpy(fim_data->new_data->checksum, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");

    fim_data->json = NULL;

    *state = fim_data;

    return 0;
}

static int teardown_fim_data(void **state) {
    fim_data_t *fim_data = *state;

    free(fim_data->evt_data);
    free_whodata_event(fim_data->w_evt);
    free_file_data(fim_data->new_data);
    free_file_data(fim_data->old_data);
    free(fim_data);

    return 0;
}

static int setup_group(void **state) {
    if(setup_fim_data(state) != 0)
        return -1;

    test_mode = 0;
    expect_any_always(__wrap__mdebug1, formatted_msg);

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    // Read and setup global values.
    Read_Syscheck_Config("test_syscheck.conf");

    syscheck.rt_delay = 1;
    syscheck.max_depth = 256;
    syscheck.file_max_size = 1024;

    test_mode = 1;

    removed_entries = OSList_Create();
    if (removed_entries == NULL) {
        merror(MEM_ERROR, errno, strerror(errno));
        return -1;
    }
    OSList_SetFreeDataPointer(removed_entries, (void (*)(void *))free_directory);

#ifdef TEST_WINAGENT
    char *path = "C:\\a\\random\\path";
#else
    char *path = "/a/random/path";
#endif
    directory_t *directory0 = fim_create_directory(path, WHODATA_ACTIVE, NULL, 512, NULL, 1024, 1);

    OSList_InsertData(removed_entries, NULL, directory0);

    return 0;
}

static int setup_fim_regex_group(void **state) {
    if (setup_fim_data(state) != 0)
        return -1;

    test_mode = 0;
    expect_any_always(__wrap__mdebug1, formatted_msg);

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    // Read and setup global values.
    Read_Syscheck_Config("test_syscheck4.conf");

    syscheck.rt_delay = 1;
    syscheck.max_depth = 256;
    syscheck.file_max_size = 1024;

    test_mode = 1;

    return 0;
}

static int setup_wildcards(void **state) {
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    // Wildcards list
    syscheck.wildcards = OSList_Create();
    if (syscheck.wildcards == NULL) {
        return -1;
    }
    OSList_SetFreeDataPointer(syscheck.wildcards, (void (*)(void *))free_directory);

#ifndef TEST_WINAGENT
    expect_string(__wrap_realpath, path, "/testdir?");
    will_return(__wrap_realpath, NULL);
    expect_string(__wrap_realpath, path, "/*/path");
    will_return(__wrap_realpath, NULL);

    char buffer1[20] = "/testdir?";
    char buffer2[20] = "/*/path";
    int options = WHODATA_ACTIVE | CHECK_FOLLOW;
#else
    char buffer1[20] = "c:\\testdir?";
    char buffer2[20] = "c:\\*\\path";
    int options = WHODATA_ACTIVE;
#endif

    directory_t *wildcard0 = fim_create_directory(buffer1, options, NULL, 512,
                                                  NULL, -1, 1);

    directory_t *wildcard1 = fim_create_directory(buffer2, options, NULL, 512,
                                                  NULL, -1, 1);

    OSList_InsertData(syscheck.wildcards, NULL, wildcard0);
    OSList_InsertData(syscheck.wildcards, NULL, wildcard1);

    // Directories list
    syscheck.directories = OSList_Create();
    if (syscheck.directories == NULL) {
        return -1;
    }

    return 0;
}

static int setup_root_group(void **state) {
    if(setup_fim_data(state) != 0)
        return -1;

    test_mode = 0;
    expect_any_always(__wrap__mdebug1, formatted_msg);

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    // Read and setup global values.
    Read_Syscheck_Config("test_syscheck_top_level.conf");

    syscheck.rt_delay = 1;
    syscheck.max_depth = 256;
    syscheck.file_max_size = 1024;

    test_mode = 1;

    return 0;
}

static int teardown_group(void **state) {
    test_mode = 0;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    if(teardown_fim_data(state) != 0)
        return -1;

    Free_Syscheck(&syscheck);

    syscheck.audit_key = NULL;

#ifdef TEST_WINAGENT
    syscheck.key_ignore = NULL;
    syscheck.key_ignore_regex = NULL;
#endif

    return 0;
}

static int teardown_wildcards(void **state) {
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    if (syscheck.wildcards) {
        OSList_SetFreeDataPointer(syscheck.wildcards, (void (*)(void *))free_directory);
        OSList_Destroy(syscheck.wildcards);
        syscheck.wildcards = NULL;
    }

    if (syscheck.directories) {
        OSList_SetFreeDataPointer(syscheck.directories, (void (*)(void *))free_directory);
        OSList_Destroy(syscheck.directories);
        syscheck.directories = NULL;
    }

    return 0;
}

static int teardown_delete_json(void **state) {
    fim_data_t *fim_data = *state;
    cJSON_Delete(fim_data->json);
    return 0;
}

static int setup_fim_entry(void **state) {
    fim_data_t *fim_data = *state;

    if(fim_data->fentry = calloc(1, sizeof(fim_entry)), fim_data->fentry == NULL)
        return -1;

    fim_data->fentry->type = FIM_TYPE_FILE;

    if(fim_data->local_data = calloc(1, sizeof(fim_file_data)), fim_data->local_data == NULL)
        return -1;

    fim_data->fentry->file_entry.path = NULL;

    fim_data->fentry->file_entry.data = fim_data->local_data;

    fim_data->local_data->size = 1500;
    fim_data->local_data->mtime = 1570184223;
    fim_data->local_data->inode = 606060;
    fim_data->local_data->device = 12345678;
    return 0;
}

static int teardown_fim_entry(void **state) {
    fim_data_t *fim_data = *state;
    if(fim_data->fentry != NULL) {
        if (fim_data->fentry->file_entry.path != NULL) {
                free(fim_data->fentry->file_entry.path);
        }
        free(fim_data->fentry);
    }
    if (fim_data != NULL) {
        free(fim_data->local_data->permissions);
        free(fim_data->local_data->uid);
        free(fim_data->local_data->gid);
        free(fim_data->local_data->attributes);
        free(fim_data->local_data->owner);
        free(fim_data->local_data->group);
        free(fim_data->local_data);
    }
    return 0;
}

static int teardown_local_data(void **state) {
    fim_data_t *fim_data = *state;

    free_file_data(fim_data->local_data);
    return 0;
}

static int setup_struct_dirent(void **state) {
    fim_data_t *fim_data = *state;

    if(fim_data->entry = calloc(1, sizeof(struct dirent)), fim_data->entry == NULL)
        return -1;

    return 0;
}

static int teardown_struct_dirent(void **state) {
    fim_data_t *fim_data = *state;

    free(fim_data->entry);

    return 0;
}

static int setup_file_limit(void **state) {
    syscheck.file_limit_enabled = false;
    syscheck.file_entry_limit = 0;
#ifdef TEST_WINAGENT
    syscheck.registry_limit_enabled = false;
    syscheck.db_entry_registry_limit = 0;
#endif
    return 0;
}

static int teardown_file_limit(void **state) {
    syscheck.file_limit_enabled = true;
    syscheck.file_entry_limit = 50000;
#ifdef TEST_WINAGENT
    syscheck.registry_limit_enabled = true;
    syscheck.db_entry_registry_limit = 100000;
#endif
    return 0;
}

static int setup_fim_double_scan(void **state) {
    activate_full_db = true;
    struct dirent *dirent_st = calloc(1, sizeof(struct dirent));
    syscheck.database = calloc (1, sizeof(fdb_t));

    if (!dirent_st || !syscheck.database ) {
        return -1;
    }

    strcpy(dirent_st->d_name, "test_file");

#ifndef TEST_WINAGENT
    dirent_st->d_type = DT_REG;
    dirent_st->d_ino = 1;
#else
    dirent_st->d_ino = 0;
    dirent_st->d_reclen = 0;
    dirent_st->d_namlen = 9;
#endif
    *state = dirent_st;

    return 0;
}

static int teardown_fim_double_scan(void **state) {
    struct dirent *sd = state[0];
    free(sd);
    free(syscheck.database);
    syscheck.database = NULL;
    sd = NULL;
    activate_full_db = false;
    // A test that fails before the deleted-rows stage would leave its stack buffer behind
    mock_deleted_rows_max_rows_path = NULL;

#ifdef TEST_WINAGENT
    char *file = state[1];
    free(file);
#endif

    return 0;
}

static int setup_fim_not_double_scan(void **state) {
    syscheck.database = calloc (1, sizeof(fdb_t));

    if(!syscheck.database ) {
        return -1;
    }
    syscheck.database->full = true;
    return 0;
}

static int teardown_fim_not_double_scan(void **state) {
    free(syscheck.database);
    syscheck.database = NULL;
    mock_deleted_rows_max_rows_path = NULL;
    return 0;
}

#ifndef TEST_WINAGENT
static int setup_fim_scan_realtime(void **state) {

    syscheck.database = calloc (1, sizeof(fdb_t));

    if (!syscheck.database) {
        return -1;
    }

    syscheck.database->full = true;
    return 0;
}

static int teardown_fim_scan_realtime(void **state) {
    os_free(syscheck.database);

    syscheck.realtime = NULL; // Used with local variables in some tests

    return 0;
}

#endif

static int setup_transaction_callback(void **state) {
    txn_data_t *txn_data = calloc(1, sizeof(txn_data_t));

    if (txn_data == NULL) {
        return 1;
    }

    txn_data->txn_context = calloc(1, sizeof(callback_ctx));
    if (txn_data->txn_context == NULL) {
        return 1;
    }
    txn_data->txn_context->event = calloc(1, sizeof(event_data_t));
    txn_data->txn_context->event->report_event = true;
    txn_data->txn_context->event->mode = FIM_SCHEDULED;
    txn_data->txn_context->event->type = FIM_DELETE;

    // Enable notify_scan so send_syscheck_msg is called instead of persist_syscheck_msg
    notify_scan = 1;

    *state = txn_data;
    return 0;
}

static int teardown_transaction_callback(void **state) {
    txn_data_t *txn_data = (txn_data_t *) *state;
    cJSON_Delete (txn_data->dbsync_event);

    if (txn_data->diff != NULL) {
        free(txn_data->diff);
    }

    if (txn_data->txn_context != NULL) {
        if (txn_data->txn_context->event != NULL) {
            free(txn_data->txn_context->event);
        }
        free(txn_data->txn_context);
    }

    // Restore notify_scan to default state
    notify_scan = 0;

    free(txn_data);
    return 0;
}

static int setup_json_event_attributes(void **state) {
    json_struct_t *data = calloc(1, sizeof(json_struct_t));
    if (data == NULL) {
        return 1;
    }

    *state = data;
    return 0;
}

static int teardown_json_event_attributes(void **state) {
    json_struct_t *data = *state;

    cJSON_Delete(data->json1);
    cJSON_Delete(data->json2);

    free(data);

    return 0;
}

/* Auxiliar functions */
void expect_get_data (char *user, char *group, char *file_path, int calculate_checksums) {
#ifndef TEST_WINAGENT
    expect_get_user(0, user);
    expect_get_group(0, group);
#else
    cJSON *perms = cJSON_CreateObject();

    expect_get_file_user(file_path, "0", user);
    expect_w_get_file_permissions(file_path, perms, 0);

    expect_value(__wrap_decode_win_acl_json, perms, perms);

    expect_string(__wrap_get_UTC_modification_time, file_path, file_path);
    will_return(__wrap_get_UTC_modification_time, 123456);
#endif
    if (calculate_checksums) {
        expect_OS_MD5_SHA1_SHA256_File_call(file_path,
                                            "d41d8cd98f00b204e9800998ecf8427e",
                                            "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                                            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                            OS_BINARY,
                                            0x400,
                                            0);
    }
}

/* tests */

/* fim_epoch_to_iso8601 */
static void test_fim_epoch_to_iso8601_known_date(void **state) {
    (void)state;
    char buffer[25];
    // 2019-10-04T10:17:03 UTC
    assert_true(fim_epoch_to_iso8601(1570184223, buffer, sizeof(buffer)));
    assert_string_equal(buffer, "2019-10-04T10:17:03.000Z");
}

static void test_fim_epoch_to_iso8601_epoch_zero(void **state) {
    (void)state;
    char buffer[25];
    assert_true(fim_epoch_to_iso8601(0, buffer, sizeof(buffer)));
    assert_string_equal(buffer, "1970-01-01T00:00:00.000Z");
}

static void test_fim_epoch_to_iso8601_buffer_too_small(void **state) {
    (void)state;
    char buffer[5];
    assert_false(fim_epoch_to_iso8601(1570184223, buffer, sizeof(buffer)));
}

/* fim_add_mtime_json / fim_add_mtime_json_item */
#ifdef WIN32
// time_t is 32 bits in the Windows agent and gmtime_s() rejects negative values.
#define UNCONVERTIBLE_MTIME     ((time_t)-1)
#define UNCONVERTIBLE_MTIME_STR "-1"
#else
// The year does not fit in struct tm, so gmtime_r() fails. Exact as a double, like a cJSON number.
#define UNCONVERTIBLE_MTIME     ((time_t)100000000000000000LL)
#define UNCONVERTIBLE_MTIME_STR "100000000000000000"
#endif

static void test_fim_add_mtime_json_converted(void **state) {
    (void)state;
    cJSON *object = cJSON_CreateObject();

    assert_true(fim_add_mtime_json(object, 1570184223));
    assert_string_equal(cJSON_GetStringValue(cJSON_GetObjectItem(object, "mtime")), "2019-10-04T10:17:03.000Z");

    cJSON_Delete(object);
}

static void test_fim_add_mtime_json_not_converted(void **state) {
    (void)state;
    cJSON *object = cJSON_CreateObject();

    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6385): The modification time '" UNCONVERTIBLE_MTIME_STR "' cannot be written as a date, so it is not sent.");

    assert_false(fim_add_mtime_json(object, UNCONVERTIBLE_MTIME));
    assert_null(cJSON_GetObjectItem(object, "mtime"));

    cJSON_Delete(object);
}

static void test_fim_add_mtime_json_item_number(void **state) {
    (void)state;
    cJSON *object = cJSON_CreateObject();
    cJSON *mtime = cJSON_CreateNumber(123456789);

    assert_true(fim_add_mtime_json_item(object, mtime));
    assert_string_equal(cJSON_GetStringValue(cJSON_GetObjectItem(object, "mtime")), "1973-11-29T21:33:09.000Z");

    cJSON_Delete(mtime);
    cJSON_Delete(object);
}

static void test_fim_add_mtime_json_item_string(void **state) {
    (void)state;
    cJSON *object = cJSON_CreateObject();
    cJSON *mtime = cJSON_CreateString("2019-10-04T10:17:03.000Z");

    assert_true(fim_add_mtime_json_item(object, mtime));
    assert_string_equal(cJSON_GetStringValue(cJSON_GetObjectItem(object, "mtime")), "2019-10-04T10:17:03.000Z");

    cJSON_Delete(mtime);
    cJSON_Delete(object);
}

static void test_fim_add_mtime_json_item_null(void **state) {
    (void)state;
    cJSON *object = cJSON_CreateObject();
    cJSON *mtime = cJSON_CreateNull();

    assert_false(fim_add_mtime_json_item(object, mtime));
    assert_null(cJSON_GetObjectItem(object, "mtime"));

    cJSON_Delete(mtime);
    cJSON_Delete(object);
}

static void test_fim_attributes_json(void **state) {
    fim_data_t *fim_data = *state;
    directory_t configuration = { .options = -1 };

    fim_data->json = fim_attributes_json(NULL, fim_data->old_data, &configuration);

    assert_non_null(fim_data->json);
#ifndef TEST_WINAGENT
    assert_int_equal(cJSON_GetArraySize(fim_data->json), 10);
#else
    assert_int_equal(cJSON_GetArraySize(fim_data->json), 11);
#endif

    cJSON *size = cJSON_GetObjectItem(fim_data->json, "size");
    assert_non_null(size);
    assert_int_equal(size->valueint, 1500);
    cJSON *permissions = cJSON_GetObjectItem(fim_data->json, "permissions");
    cJSON *permission_item = cJSON_GetArrayItem(permissions, 0);
    assert_non_null(permission_item);
#ifndef TEST_WINAGENT
    assert_string_equal(permission_item->valuestring, "0664");
#endif
    cJSON *uid = cJSON_GetObjectItem(fim_data->json, "uid");
    assert_string_equal(cJSON_GetStringValue(uid), "100");
    cJSON *gid = cJSON_GetObjectItem(fim_data->json, "gid");
    assert_string_equal(cJSON_GetStringValue(gid), "1000");
    cJSON *owner = cJSON_GetObjectItem(fim_data->json, "owner");
    assert_string_equal(cJSON_GetStringValue(owner), "test");
    cJSON *group = cJSON_GetObjectItem(fim_data->json, "group");
    assert_string_equal(cJSON_GetStringValue(group), "testing");
    cJSON *inode = cJSON_GetObjectItem(fim_data->json, "inode");
    assert_non_null(inode);
    assert_string_equal(inode->valuestring, "606060");
    cJSON *mtime = cJSON_GetObjectItem(fim_data->json, "mtime");
    assert_non_null(mtime);
    assert_string_equal(mtime->valuestring, "2019-10-04T10:17:03.000Z");
    cJSON *hash = cJSON_GetObjectItem(fim_data->json, "hash");
    assert_non_null(hash);
    cJSON *hash_md5 = cJSON_GetObjectItem(hash, "md5");
    assert_string_equal(cJSON_GetStringValue(hash_md5), "3691689a513ace7e508297b583d7050d");
    cJSON *hash_sha1 = cJSON_GetObjectItem(hash, "sha1");
    assert_string_equal(cJSON_GetStringValue(hash_sha1), "07f05add1049244e7e71ad0f54f24d8094cd8f8b");
    cJSON *hash_sha256 = cJSON_GetObjectItem(hash, "sha256");
    assert_string_equal(cJSON_GetStringValue(hash_sha256), "672a8ceaea40a441f0268ca9bbb33e99f9643c6262667b61fbe57694df224d40");
#ifdef TEST_WINAGENT
    cJSON *attributes = cJSON_GetObjectItem(fim_data->json, "attributes");
    cJSON *attribute_item = cJSON_GetArrayItem(attributes, 0);
    assert_non_null(attribute_item);
    assert_string_equal(attribute_item->valuestring, "r--r--r--");
#endif
}

static void test_fim_audit_json(void **state) {
    fim_data_t *fim_data = *state;

    fim_data->json = fim_audit_json(fim_data->w_evt);

    assert_non_null(fim_data->json);
#ifdef TEST_WINAGENT
    assert_int_equal(cJSON_GetArraySize(fim_data->json), 4);
#else
    assert_int_equal(cJSON_GetArraySize(fim_data->json), 14);
#endif

    cJSON *user_id = cJSON_GetObjectItem(fim_data->json, "user_id");
    assert_string_equal(cJSON_GetStringValue(user_id), "100");
    cJSON *user_name = cJSON_GetObjectItem(fim_data->json, "user_name");
    assert_string_equal(cJSON_GetStringValue(user_name), "test");
    cJSON *process_name = cJSON_GetObjectItem(fim_data->json, "process_name");
    assert_string_equal(cJSON_GetStringValue(process_name), "test_proc");
    cJSON *process_id = cJSON_GetObjectItem(fim_data->json, "process_id");
    assert_non_null(process_id);
    assert_int_equal(process_id->valueint, 1001);

#ifndef TEST_WINAGENT
    cJSON *cwd = cJSON_GetObjectItem(fim_data->json, "cwd");
    assert_string_equal(cJSON_GetStringValue(cwd), "process_cwd");
    cJSON *group_id = cJSON_GetObjectItem(fim_data->json, "group_id");
    assert_string_equal(cJSON_GetStringValue(group_id), "1000");
    cJSON *group_name = cJSON_GetObjectItem(fim_data->json, "group_name");
    assert_string_equal(cJSON_GetStringValue(group_name), "testing");
    cJSON *audit_uid = cJSON_GetObjectItem(fim_data->json, "audit_uid");
    assert_string_equal(cJSON_GetStringValue(audit_uid), "99");
    cJSON *audit_name = cJSON_GetObjectItem(fim_data->json, "audit_name");
    assert_string_equal(cJSON_GetStringValue(audit_name), "audit_user");
    cJSON *effective_uid = cJSON_GetObjectItem(fim_data->json, "effective_uid");
    assert_string_equal(cJSON_GetStringValue(effective_uid), "999");
    cJSON *effective_name = cJSON_GetObjectItem(fim_data->json, "effective_name");
    assert_string_equal(cJSON_GetStringValue(effective_name), "effective_user");
    cJSON *ppid = cJSON_GetObjectItem(fim_data->json, "ppid");
    assert_non_null(ppid);
    assert_int_equal(ppid->valueint, 1000);
    cJSON *parent_cwd = cJSON_GetObjectItem(fim_data->json, "parent_cwd");
    assert_string_equal(cJSON_GetStringValue(parent_cwd), "parent_cwd");
    cJSON *parent_name = cJSON_GetObjectItem(fim_data->json, "parent_name");
    assert_string_equal(cJSON_GetStringValue(parent_name), "parent_name");
#endif
}

#ifndef TEST_WINAGENT
static void test_fim_check_ignore_strncasecmp(void **state) {
    int ret;
    char debug_msg[OS_MAXSTR];

    snprintf(debug_msg, OS_MAXSTR, FIM_IGNORE_ENTRY, "/EtC/dumPDateS", "/etc/dumpdates");

    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    ret = fim_check_ignore("/EtC/dumPDateS", FIM_REGULAR);

    assert_int_equal(ret, 1);
}
#else
static void test_fim_check_ignore_strncasecmp(void **state) {
    int ret;
    char *path = "%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup\\DeskTop.ini";
    char expanded_path[OS_MAXSTR];
    char debug_msg[OS_MAXSTR];

    if(!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR))
        fail();

    snprintf(debug_msg, OS_MAXSTR, FIM_IGNORE_ENTRY, expanded_path, syscheck.ignore[0]);

    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);


    ret = fim_check_ignore(expanded_path, FIM_REGULAR);

    assert_int_equal(ret, 1);
}
#endif

static void test_fim_check_ignore_regex_file(void **state) {
    int ret;
    char debug_msg[OS_MAXSTR];


#ifndef TEST_WINAGENT
    snprintf(debug_msg, OS_MAXSTR, FIM_IGNORE_SREGEX, "/test/files/test.swp", ".log$|.swp$");
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
#else
    snprintf(debug_msg, OS_MAXSTR, FIM_IGNORE_SREGEX, "/test/files/test.swp", ".log$|.htm$|.jpg$|.png$|.chm$|.pnf$|.evtx$|.swp$");
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
#endif

    ret = fim_check_ignore("/test/files/test.swp", FIM_REGULAR);

    assert_int_equal(ret, 1);
}

static void test_fim_check_ignore_regex_directory(void **state) {
    int ret;
    char debug_msg[OS_MAXSTR];


#ifndef TEST_WINAGENT
    snprintf(debug_msg, OS_MAXSTR, FIM_IGNORE_SREGEX, "/test/test_directory", "test_dir");
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
#else
    snprintf(debug_msg, OS_MAXSTR, FIM_IGNORE_SREGEX, "/test/test_directory", "test_dir");
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
#endif

    ret = fim_check_ignore("/test/test_directory", FIM_DIRECTORY);

    assert_int_equal(ret, 1);
}


static void test_fim_check_ignore_failure(void **state) {
   int ret;

    ret = fim_check_ignore("/test/files/test.sp", FIM_REGULAR);

    assert_int_equal(ret, 0);
}


static void test_fim_check_restrict_success(void **state) {
   int ret;

    OSMatch *restriction;
    restriction = calloc(1, sizeof(OSMatch));
    OSMatch_Compile("test$", restriction, 0);

    ret = fim_check_restrict("my_test", restriction);
    OSMatch_FreePattern(restriction);
    free(restriction);

    assert_int_equal(ret, 0);
}


static void test_fim_check_restrict_failure(void **state) {
   int ret;

    OSMatch *restriction;
    restriction = calloc(1, sizeof(OSMatch));
    OSMatch_Compile("test$", restriction, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6203): Ignoring entry 'my_test_' due to restriction 'test$'");

    ret = fim_check_restrict("my_test_", restriction);
    OSMatch_FreePattern(restriction);
    free(restriction);

    assert_int_equal(ret, 1);
}

static void test_fim_check_restrict_null_filename(void **state) {
   int ret;

    OSMatch *restriction;
    restriction = calloc(1, sizeof(OSMatch));
    OSMatch_Compile("test$", restriction, 0);

    expect_string(__wrap__merror, formatted_msg, "(1105): Attempted to use null string.");

    ret = fim_check_restrict(NULL, restriction);
    OSMatch_FreePattern(restriction);
    free(restriction);

    assert_int_equal(ret, 1);
}

static void test_fim_check_restrict_null_restriction(void **state) {
   int ret;

    ret = fim_check_restrict("my_test", NULL);

    assert_int_equal(ret, 0);
}


static void test_fim_get_checksum(void **state) {
    fim_entry entry = {.file_entry.path = "/media/test", .file_entry.data=&DEFAULT_FILE_DATA};

    fim_get_checksum(entry.file_entry.data);
#ifdef TEST_WINAGENT
    assert_string_equal(entry.file_entry.data->checksum, "579e3e74428e3926ea6952ff6945d43582d9eb95");
#else
    assert_string_equal(entry.file_entry.data->checksum, "6d10f63e2dc5d0d398ca53063d84e8ca3a3366f1");
#endif
}


static void test_fim_get_checksum_wrong_size(void **state) {
    fim_data_t *fim_data = *state;
    fim_data->local_data = calloc(1, sizeof(fim_file_data));

    fim_data->local_data->size = -1;
    fim_data->local_data->path = strdup("/var/test");
    fim_data->local_data->permissions = strdup("0664");
    fim_data->local_data->attributes = strdup("r--r--r--");
    fim_data->local_data->uid = strdup("100");
    fim_data->local_data->gid = strdup("1000");
    fim_data->local_data->owner = strdup("test");
    fim_data->local_data->group = strdup("testing");
    fim_data->local_data->mtime = 1570184223;
    fim_data->local_data->inode = 606060;
    strcpy(fim_data->local_data->hash_md5, "3691689a513ace7e508297b583d7050d");
    strcpy(fim_data->local_data->hash_sha1, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");
    strcpy(fim_data->local_data->hash_sha256, "672a8ceaea40a441f0268ca9bbb33e99f9643c6262667b61fbe57694df224d40");
    fim_data->local_data->device = 12345678;
    strcpy(fim_data->local_data->checksum, "");

    fim_get_checksum(fim_data->local_data);

    assert_string_equal(fim_data->local_data->checksum, "cabc9a9c81819b011164c0f908127b9f56b4c666");
}

static void test_fim_check_depth_success(void **state) {
#ifndef TEST_WINAGENT
    char * path = "/usr/bin/folder1/folder2/folder3/file";
    directory_t configuration = { .path = "/usr/bin", .recursion_level = 4 };

    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#else

    char *aux_path = "c:\\windows\\System32\\wbem\\folder1\\folder2\\folder3\\path.exe";
    directory_t configuration = { .path = "c:\\windows\\System32\\wbem", .recursion_level = 4 };
    char path[OS_MAXSTR];

    if(!ExpandEnvironmentStrings(aux_path, path, OS_MAXSTR))
        fail();
#endif
    int ret;

    ret = fim_check_depth(path, &configuration);

    assert_int_equal(ret, 3);
}


static void test_fim_check_depth_failure_strlen(void **state) {
    char * path = "fl/fd";
    directory_t configuration = { .path = "/usr/bin", .recursion_level = 4 };
    int ret;

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    ret = fim_check_depth(path, &configuration);

    assert_int_equal(ret, -1);

}

static void test_fim_check_depth_failure_null_directory(void **state) {
    char * path = "/usr/bin";
    directory_t configuration = { .path = "/usr/bin", .recursion_level = 6 };
    int ret;

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    ret = fim_check_depth(path, &configuration);

    assert_int_equal(ret, -1);

}

static void test_fim_configuration_directory_no_path(void **state) {
    directory_t *ret;

    ret = fim_configuration_directory(NULL, true, syscheck.directories);

    assert_null(ret);
}


#ifndef TEST_WINAGENT
static void test_fim_configuration_directory_file(void **state) {
    directory_t *ret;

    const char * path = "/media";

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    ret = fim_configuration_directory(path, true, syscheck.directories);

    assert_non_null(ret);
    assert_ptr_equal(ret, ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3)));
}
#else
static void test_fim_configuration_directory_file(void **state) {
    char *aux_path = "%WINDIR%\\System32\\drivers\\etc";
    char path[OS_MAXSTR];
    directory_t *ret;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if(!ExpandEnvironmentStrings(aux_path, path, OS_MAXSTR))
        fail();

    str_lowercase(path);

    ret = fim_configuration_directory(path, true, syscheck.directories);

    assert_ptr_equal(ret, ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3)));
}
#endif


static void test_fim_configuration_directory_not_found(void **state) {
    const char *path = "/invalid";
    directory_t *ret;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'/invalid'");

    ret = fim_configuration_directory(path, true, syscheck.directories);

    assert_null(ret);
}

static void test_fim_configuration_directory_not_found_not_debug(void **state) {
    const char *path = "/invalid";
    directory_t *ret;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    ret = fim_configuration_directory(path, false, syscheck.directories);

    assert_null(ret);
}

static void test_init_fim_data_entry(void **state) {
    fim_file_data entry;
    init_fim_data_entry(&entry);

    assert_int_equal(entry.size, 0);
    assert_null(entry.permissions);
    assert_null(entry.attributes);
    assert_null(entry.uid);
    assert_null(entry.gid);
    assert_null(entry.owner);
    assert_null(entry.group);
    assert_int_equal(entry.mtime, 0);
    assert_int_equal(entry.inode, 0);
    assert_int_equal(entry.hash_md5[0], 0);
    assert_int_equal(entry.hash_sha1[0], 0);
    assert_int_equal(entry.hash_sha256[0], 0);
}

static void test_fim_file_add(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true, .statbuf = DEFAULT_STATBUF };
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MD5SUM |
                                             CHECK_SHA1SUM | CHECK_MTIME | CHECK_SHA256SUM | CHECK_SEECHANGES };
#ifdef TEST_WINAGENT
    char file_path[OS_SIZE_256] = "c:\\windows\\system32\\cmd.exe";
#else
    char file_path[OS_SIZE_256] = "/etc/a_test_file_38522.txt";
#endif

    // Ignore trying to match the exact pthread calls since OSList operations make this hard and these tests verify FIM file handling behavior, not locking implementation.
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);

    expect_get_data(strdup("user"), strdup("group"), file_path, 1);

    will_return(__wrap_fim_db_file_update, FIMDB_OK);

    fim_file(file_path, &configuration, &evt_data, NULL, NULL);
}

// Regression test for #38522, end-to-end through fim_file()'s non-transactional (realtime/
// whodata) path itself — not through transaction_callback() called directly. The other tests in
// this file only prove process_pending_sync_updates() gets called with whatever list fim_file()
// built; since __wrap_fim_db_file_update() never drives its callback, that list is always empty,
// so they can't tell a correctly-wired callback_ctx.pending_sync_updates apart from a NULL one
// silently dropped by transaction_callback's own NULL guard — the exact regression this issue was
// about. This test drives the mocked callback for real, so fim_file()'s own local
// pending_sync_updates list gets genuinely populated by the same code fim_file() constructs,
// and asserts process_pending_sync_updates() reports 1 processed item, not 0.
// Saved/restored around test_fim_file_add_queues_sync_flag_update_end_to_end via cmocka
// setup/teardown (not inline in the test body) so a failed assert/expectation mid-test still
// restores global state instead of leaking it into the next test.
typedef struct {
    int original_notify_scan;
    int original_synced_docs_files;
} end_to_end_saved_state_t;

static int setup_fim_file_add_queues_sync_flag_update_end_to_end(void **state) {
    end_to_end_saved_state_t *saved = calloc(1, sizeof(end_to_end_saved_state_t));
    if (saved == NULL) {
        return -1;
    }
    saved->original_notify_scan = notify_scan;
    saved->original_synced_docs_files = synced_docs_files;
    *state = saved;
    return 0;
}

static int teardown_fim_file_add_queues_sync_flag_update_end_to_end(void **state) {
    end_to_end_saved_state_t *saved = *state;
    if (saved != NULL) {
        notify_scan = saved->original_notify_scan;
        synced_docs_files = saved->original_synced_docs_files;
        free(saved);
    }
    // Guards against a leftover one-shot flag if this test aborted before
    // __wrap_fim_db_file_update() consumed it.
    reset_fim_db_file_update_invoking_callback();
    return 0;
}

static void test_fim_file_add_queues_sync_flag_update_end_to_end(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true, .statbuf = DEFAULT_STATBUF };
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MD5SUM |
                                             CHECK_SHA1SUM | CHECK_MTIME | CHECK_SHA256SUM };
#ifdef TEST_WINAGENT
    char file_path[OS_SIZE_256] = "c:\\windows\\system32\\cmd.exe";
#else
    char file_path[OS_SIZE_256] = "/etc/a_test_file_38522.txt";
#endif

    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);

    // send_syscheck_msg() only fires when notify_scan is set — true on a live agent past its
    // first scan (this file's OTHER tests never reach this check, so nothing else in this group
    // sets it; only the separate test_transaction_callback_* fixture does, for its own tests).
    notify_scan = 1;

    expect_get_data(strdup("user"), strdup("group"), file_path, 1);

#ifdef TEST_WINAGENT
    cJSON *result = cJSON_Parse(
        "{\"attributes\":\"\",\"checksum\":\"d0e2e27875639745261c5d1365eb6c9fb7319247\",\"device\":64768,"
        "\"gid\":0,\"group_\":\"root\",\"hash_md5\":\"d41d8cd98f00b204e9800998ecf8427e\","
        "\"hash_sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\","
        "\"hash_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\","
        "\"inode\":\"801978\",\"mtime\":1645001030,\"path\":\"c:\\\\windows\\\\system32\\\\cmd.exe\","
        "\"permissions\":\"rw-r--r--\",\"size\":0,\"uid\":0,\"owner\":\"root\",\"version\":1}");
#else
    cJSON *result = cJSON_Parse(
        "{\"attributes\":\"\",\"checksum\":\"d0e2e27875639745261c5d1365eb6c9fb7319247\",\"device\":64768,"
        "\"gid\":0,\"group_\":\"root\",\"hash_md5\":\"d41d8cd98f00b204e9800998ecf8427e\","
        "\"hash_sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\","
        "\"hash_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\","
        "\"inode\":\"801978\",\"mtime\":1645001030,\"path\":\"/etc/a_test_file_38522.txt\","
        "\"permissions\":\"rw-r--r--\",\"size\":0,\"uid\":0,\"owner\":\"root\",\"version\":1}");
#endif
    assert_non_null(result);

    expect_fim_db_file_update_invoking_callback();
    will_return(__wrap_fim_db_file_update, FIMDB_OK);
    will_return(__wrap_fim_db_file_update, INSERTED);
    will_return(__wrap_fim_db_file_update, result);

    // Inside transaction_callback's INSERTED branch (file_limit=0/unlimited in this test group).
    expect_function_call(__wrap_send_syscheck_msg);
    will_return(__wrap_validate_and_persist_fim_event, true);
#ifdef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "INSERTED: file_limit=0 (unlimited), sync_flag=1, path=c:\\windows\\system32\\cmd.exe");
    expect_string(__wrap__mdebug2, formatted_msg, "Added item to pending sync list: c:\\windows\\system32\\cmd.exe (version: 1, sync: 1)");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "INSERTED: file_limit=0 (unlimited), sync_flag=1, path=/etc/a_test_file_38522.txt");
    expect_string(__wrap__mdebug2, formatted_msg, "Added item to pending sync list: /etc/a_test_file_38522.txt (version: 1, sync: 1)");
#endif

    // process_pending_sync_updates() now genuinely has 1 item to process. No "Processed N
    // pending sync flag updates" log is expected here: that summary is only logged by callers
    // that run once per full scan (fim_file_scan(), fim_registry_scan()) — logging it from this
    // realtime/whodata call site too would flood debug=1 on a mass create/modify (#38537 review).
    expect_function_call(__wrap_process_pending_sync_updates);
#ifdef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "Setting sync=1 for path: c:\\windows\\system32\\cmd.exe");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "Setting sync=1 for path: /etc/a_test_file_38522.txt");
#endif

    fim_file(file_path, &configuration, &evt_data, NULL, NULL);

    cJSON_Delete(result);
}

static void test_fim_file_modify_transaction(void **state) {
    fim_data_t *fim_data = *state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .statbuf = DEFAULT_STATBUF };
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MD5SUM |
                                             CHECK_SHA1SUM | CHECK_SHA256SUM };
    TXN_HANDLE mock_handle = (TXN_HANDLE)1;

    callback_ctx mock_context = {0};

#ifdef TEST_WINAGENT
    char file_path[OS_SIZE_256] = "c:\\windows\\system32\\cmd.exe";
    cJSON *permissions = create_win_permissions_object();
#else
    char file_path[OS_SIZE_256] = "/etc/a_test_file_38522.txt";
#endif

    fim_data->fentry->file_entry.path = strdup("file");
    fim_data->fentry->file_entry.data = fim_data->local_data;

    fim_data->local_data->size = 1500;
    fim_data->local_data->permissions = strdup("0664");
    fim_data->local_data->attributes = strdup("r--r--r--");
    fim_data->local_data->uid = strdup("100");
    fim_data->local_data->gid = strdup("1000");
    fim_data->local_data->owner = strdup("test");
    fim_data->local_data->group = strdup("testing");
    fim_data->local_data->mtime = 1570184223;
    fim_data->local_data->inode = 606060;
    strcpy(fim_data->local_data->hash_md5, "3691689a513ace7e508297b583d7050d");
    strcpy(fim_data->local_data->hash_sha1, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");
    strcpy(fim_data->local_data->hash_sha256, "672a8ceaea40a441f0268ca9bbb33e99f9643c6262667b61fbe57694df224d40");
    fim_data->local_data->device = 12345678;
    strcpy(fim_data->local_data->checksum, "");

    // Inside fim_get_data
#ifndef TEST_WINAGENT
    expect_get_user(0, strdup("user"));

    expect_get_group(0, strdup("group"));
#else

    expect_get_file_user(file_path, "0", strdup("user"));
    expect_w_get_file_permissions(file_path, permissions, 0);

    expect_value(__wrap_decode_win_acl_json, perms, permissions);
#endif

    expect_OS_MD5_SHA1_SHA256_File_call(file_path, "d41d8cd98f00b204e9800998ecf8427e",
                                        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", OS_BINARY,
                                        0x400, 0);

    will_return(__wrap_fim_db_transaction_sync_row, FIMDB_OK);

    fim_file(file_path, &configuration, &evt_data, mock_handle, &mock_context);
}

static void test_fim_file_modify(void **state) {
    fim_data_t *fim_data = *state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true, .statbuf = DEFAULT_STATBUF };
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MD5SUM |
                                             CHECK_SHA1SUM | CHECK_SHA256SUM };

    // Ignore trying to match the exact pthread calls since OSList operations make this hard and these tests verify FIM file handling behavior, not locking implementation.
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);

#ifdef TEST_WINAGENT
    char file_path[OS_SIZE_256] = "c:\\windows\\system32\\cmd.exe";
    cJSON *permissions = create_win_permissions_object();
#else
    char file_path[OS_SIZE_256] = "/etc/a_test_file_38522.txt";
#endif

    fim_data->fentry->file_entry.path = strdup("file");
    fim_data->fentry->file_entry.data = fim_data->local_data;

    fim_data->local_data->size = 1500;
    fim_data->local_data->permissions = strdup("0664");
    fim_data->local_data->attributes = strdup("r--r--r--");
    fim_data->local_data->uid = strdup("100");
    fim_data->local_data->gid = strdup("1000");
    fim_data->local_data->owner = strdup("test");
    fim_data->local_data->group = strdup("testing");
    fim_data->local_data->mtime = 1570184223;
    fim_data->local_data->inode = 606060;
    strcpy(fim_data->local_data->hash_md5, "3691689a513ace7e508297b583d7050d");
    strcpy(fim_data->local_data->hash_sha1, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");
    strcpy(fim_data->local_data->hash_sha256, "672a8ceaea40a441f0268ca9bbb33e99f9643c6262667b61fbe57694df224d40");
    fim_data->local_data->device = 12345678;
    strcpy(fim_data->local_data->checksum, "");

    // Inside fim_get_data
#ifndef TEST_WINAGENT
    expect_get_user(0, strdup("user"));

    expect_get_group(0, strdup("group"));
#else

    expect_get_file_user(file_path, "0", strdup("user"));
    expect_w_get_file_permissions(file_path, permissions, 0);

    expect_value(__wrap_decode_win_acl_json, perms, permissions);
#endif

    expect_OS_MD5_SHA1_SHA256_File_call(file_path, "d41d8cd98f00b204e9800998ecf8427e",
                                        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", OS_BINARY,
                                        0x400, 0);

    will_return(__wrap_fim_db_file_update, FIMDB_OK);

    fim_file(file_path, &configuration, &evt_data, NULL, NULL);
}

// Regression tests for #38608: reconcile_failed_paths_with_pending_sync() must remove, from
// pending_sync_updates, only the items whose path also failed schema validation this scan
// (failed_paths), compensating synced_docs_files for any that had sync_value == 1 — and must
// leave every other pending item (and the counter, when nothing matches) untouched.

static void test_reconcile_failed_paths_with_pending_sync_no_overlap(void **state) {
    expect_any_always(__wrap__mdebug2, formatted_msg);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);

    OSList *failed_paths = OSList_Create();
    OSList_SetFreeDataPointer(failed_paths, (void (*)(void *))free);
    OSList_AddData(failed_paths, strdup("/etc/unrelated_failed.txt"));

    OSList *pending_sync_updates = OSList_Create();
    OSList_SetFreeDataPointer(pending_sync_updates, free_pending_sync_item);
    cJSON *item_json = cJSON_CreateObject();
    cJSON_AddStringToObject(item_json, "path", "/etc/a_test_file.txt");
    cJSON_AddNumberToObject(item_json, "version", 1);
    add_pending_sync_item(pending_sync_updates, item_json, 1);
    cJSON_Delete(item_json);

    int original_synced_docs_files = synced_docs_files;
    synced_docs_files = 5;

    reconcile_failed_paths_with_pending_sync(failed_paths, pending_sync_updates);

    assert_int_equal(synced_docs_files, 5);
    assert_int_equal(pending_sync_updates->currently_size, 1);
    pending_sync_item_t *item = (pending_sync_item_t *)OSList_GetFirstNode(pending_sync_updates)->data;
    assert_string_equal(cJSON_GetStringValue(cJSON_GetObjectItem(item->json, "path")), "/etc/a_test_file.txt");

    synced_docs_files = original_synced_docs_files;
    OSList_Destroy(failed_paths);
    OSList_Destroy(pending_sync_updates);
}

static void test_reconcile_failed_paths_with_pending_sync_removes_match_and_compensates(void **state) {
    expect_any_always(__wrap__mdebug2, formatted_msg);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);

    OSList *failed_paths = OSList_Create();
    OSList_SetFreeDataPointer(failed_paths, (void (*)(void *))free);
    OSList_AddData(failed_paths, strdup("/etc/a_test_file.txt"));

    OSList *pending_sync_updates = OSList_Create();
    OSList_SetFreeDataPointer(pending_sync_updates, free_pending_sync_item);
    cJSON *item_json = cJSON_CreateObject();
    cJSON_AddStringToObject(item_json, "path", "/etc/a_test_file.txt");
    cJSON_AddNumberToObject(item_json, "version", 1);
    add_pending_sync_item(pending_sync_updates, item_json, 1);
    cJSON_Delete(item_json);

    int original_synced_docs_files = synced_docs_files;
    synced_docs_files = 5;

    reconcile_failed_paths_with_pending_sync(failed_paths, pending_sync_updates);

    // The matching item (and the count it had already added to synced_docs_files) is gone.
    assert_int_equal(synced_docs_files, 4);
    assert_int_equal(pending_sync_updates->currently_size, 0);

    synced_docs_files = original_synced_docs_files;
    OSList_Destroy(failed_paths);
    OSList_Destroy(pending_sync_updates);
}

static void test_reconcile_failed_paths_with_pending_sync_match_with_sync_value_zero(void **state) {
    expect_any_always(__wrap__mdebug2, formatted_msg);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);

    OSList *failed_paths = OSList_Create();
    OSList_SetFreeDataPointer(failed_paths, (void (*)(void *))free);
    OSList_AddData(failed_paths, strdup("/etc/a_test_file.txt"));

    OSList *pending_sync_updates = OSList_Create();
    OSList_SetFreeDataPointer(pending_sync_updates, free_pending_sync_item);
    cJSON *item_json = cJSON_CreateObject();
    cJSON_AddStringToObject(item_json, "path", "/etc/a_test_file.txt");
    cJSON_AddNumberToObject(item_json, "version", 1);
    add_pending_sync_item(pending_sync_updates, item_json, 0);
    cJSON_Delete(item_json);

    int original_synced_docs_files = synced_docs_files;
    synced_docs_files = 5;

    reconcile_failed_paths_with_pending_sync(failed_paths, pending_sync_updates);

    // Removed from the pending list either way (its row is about to be deleted), but nothing
    // to compensate: transaction_callback() never counted a sync_value == 0 item in the first
    // place.
    assert_int_equal(synced_docs_files, 5);
    assert_int_equal(pending_sync_updates->currently_size, 0);

    synced_docs_files = original_synced_docs_files;
    OSList_Destroy(failed_paths);
    OSList_Destroy(pending_sync_updates);
}

static void test_reconcile_failed_paths_with_pending_sync_multiple_items_partial_match(void **state) {
    expect_any_always(__wrap__mdebug2, formatted_msg);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);

    OSList *failed_paths = OSList_Create();
    OSList_SetFreeDataPointer(failed_paths, (void (*)(void *))free);
    OSList_AddData(failed_paths, strdup("/etc/b_failed.txt"));

    OSList *pending_sync_updates = OSList_Create();
    OSList_SetFreeDataPointer(pending_sync_updates, free_pending_sync_item);

    const char *paths[3] = {"/etc/a_ok.txt", "/etc/b_failed.txt", "/etc/c_ok.txt"};
    for (int i = 0; i < 3; i++) {
        cJSON *item_json = cJSON_CreateObject();
        cJSON_AddStringToObject(item_json, "path", paths[i]);
        cJSON_AddNumberToObject(item_json, "version", 1);
        add_pending_sync_item(pending_sync_updates, item_json, 1);
        cJSON_Delete(item_json);
    }

    int original_synced_docs_files = synced_docs_files;
    synced_docs_files = 5;

    reconcile_failed_paths_with_pending_sync(failed_paths, pending_sync_updates);

    assert_int_equal(synced_docs_files, 4);
    assert_int_equal(pending_sync_updates->currently_size, 2);

    // Both surviving items keep their own data intact, in original relative order — proves
    // OSList_DeleteThisNode() on the middle node didn't corrupt the remaining links.
    OSListNode *node_it;
    int found_a = 0, found_c = 0;
    OSList_foreach(node_it, pending_sync_updates) {
        pending_sync_item_t *item = (pending_sync_item_t *)node_it->data;
        const char *path = cJSON_GetStringValue(cJSON_GetObjectItem(item->json, "path"));
        if (strcmp(path, "/etc/a_ok.txt") == 0) {
            found_a = 1;
        } else if (strcmp(path, "/etc/c_ok.txt") == 0) {
            found_c = 1;
        } else {
            fail_msg("Unexpected surviving item: %s", path);
        }
    }
    assert_int_equal(found_a, 1);
    assert_int_equal(found_c, 1);

    synced_docs_files = original_synced_docs_files;
    OSList_Destroy(failed_paths);
    OSList_Destroy(pending_sync_updates);
}

static void test_reconcile_failed_paths_with_pending_sync_empty_lists_are_noop(void **state) {
    expect_any_always(__wrap__mdebug2, formatted_msg);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);

    OSList *failed_paths = OSList_Create();
    OSList_SetFreeDataPointer(failed_paths, (void (*)(void *))free);

    OSList *pending_sync_updates = OSList_Create();
    OSList_SetFreeDataPointer(pending_sync_updates, free_pending_sync_item);

    int original_synced_docs_files = synced_docs_files;
    synced_docs_files = 5;

    // Both lists empty.
    reconcile_failed_paths_with_pending_sync(failed_paths, pending_sync_updates);
    assert_int_equal(synced_docs_files, 5);

    // failed_paths empty, pending_sync_updates non-empty: nothing to reconcile against.
    cJSON *item_json = cJSON_CreateObject();
    cJSON_AddStringToObject(item_json, "path", "/etc/a_test_file.txt");
    cJSON_AddNumberToObject(item_json, "version", 1);
    add_pending_sync_item(pending_sync_updates, item_json, 1);
    cJSON_Delete(item_json);

    reconcile_failed_paths_with_pending_sync(failed_paths, pending_sync_updates);
    assert_int_equal(synced_docs_files, 5);
    assert_int_equal(pending_sync_updates->currently_size, 1);

    synced_docs_files = original_synced_docs_files;
    OSList_Destroy(failed_paths);
    OSList_Destroy(pending_sync_updates);
}

static void test_fim_file_no_attributes(void **state) {
    char buffer1[OS_SIZE_256];
    char buffer2[OS_SIZE_256];
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .statbuf = DEFAULT_STATBUF };
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MD5SUM |
                                             CHECK_SHA1SUM | CHECK_SHA256SUM };
#ifdef TEST_WINAGENT
    char file_path[] = "c:\\windows\\system32\\cmd.exe";
    cJSON *permissions = create_win_permissions_object();
#else
    char file_path[] = "/etc/a_test_file_38522.txt";
#endif

    // Inside fim_get_data
#ifndef TEST_WINAGENT
    expect_get_user(0, strdup("user"));
    expect_get_group(0, strdup("group"));
#else
    expect_get_file_user(file_path, "0", strdup("user"));

    expect_w_get_file_permissions(file_path, permissions, 0);

    expect_value(__wrap_decode_win_acl_json, perms, permissions);
#endif

    expect_OS_MD5_SHA1_SHA256_File_call(file_path,
                                        "d41d8cd98f00b204e9800998ecf8427e",
                                        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
                                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                                        OS_BINARY,
                                        0x400,
                                        -1);

    snprintf(buffer1, OS_SIZE_256, FIM_HASHES_FAIL, file_path);
    snprintf(buffer2, OS_SIZE_256, FIM_GET_ATTRIBUTES, file_path);

    expect_string(__wrap__mdebug1, formatted_msg, buffer1);
    expect_string(__wrap__mdebug1, formatted_msg, buffer2);


    fim_file(file_path, &configuration, &evt_data, NULL, NULL);
}

static void test_fim_file_error_on_insert(void **state) {
    fim_data_t *fim_data = *state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .statbuf = DEFAULT_STATBUF };
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MD5SUM |
                                             CHECK_SHA1SUM | CHECK_SHA256SUM };

    // Ignore trying to match the exact pthread calls since OSList operations make this hard and these tests verify FIM file handling behavior, not locking implementation.
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);

#ifdef TEST_WINAGENT
    char file_path[OS_SIZE_256] = "c:\\windows\\system32\\cmd.exe";
    cJSON *permissions = create_win_permissions_object();
#else
    char file_path[OS_SIZE_256] = "/etc/a_test_file_38522.txt";
#endif

    fim_data->fentry->file_entry.path = strdup(file_path);
    fim_data->fentry->file_entry.data = fim_data->local_data;

    fim_data->local_data->size = 1500;
    fim_data->local_data->permissions = strdup("0664");
    fim_data->local_data->attributes = strdup("r--r--r--");
    fim_data->local_data->uid = strdup("100");
    fim_data->local_data->gid = strdup("1000");
    fim_data->local_data->owner = strdup("test");
    fim_data->local_data->group = strdup("testing");
    fim_data->local_data->mtime = 1570184223;
    fim_data->local_data->inode = 606060;
    strcpy(fim_data->local_data->hash_md5, "3691689a513ace7e508297b583d7050d");
    strcpy(fim_data->local_data->hash_sha1, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");
    strcpy(fim_data->local_data->hash_sha256, "672a8ceaea40a441f0268ca9bbb33e99f9643c6262667b61fbe57694df224d40");
    fim_data->local_data->device = 12345678;
    strcpy(fim_data->local_data->checksum, "");

    // Inside fim_get_data
#ifndef TEST_WINAGENT
    expect_get_user(0, strdup("user"));
    expect_get_group(0, strdup("group"));
#else
    expect_get_file_user(file_path, "0", strdup("user"));
    expect_w_get_file_permissions(file_path, permissions, 0);

    expect_value(__wrap_decode_win_acl_json, perms, permissions);
#endif
    expect_string(__wrap_OS_MD5_SHA1_SHA256_File, fname, file_path);
    expect_string(__wrap_OS_MD5_SHA1_SHA256_File, md5output, "d41d8cd98f00b204e9800998ecf8427e");
    expect_string(__wrap_OS_MD5_SHA1_SHA256_File, sha1output, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    expect_string(__wrap_OS_MD5_SHA1_SHA256_File, sha256output, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect_value(__wrap_OS_MD5_SHA1_SHA256_File, mode, OS_BINARY);
    expect_value(__wrap_OS_MD5_SHA1_SHA256_File, max_size, 0x400);
    will_return(__wrap_OS_MD5_SHA1_SHA256_File, 0);

    will_return(__wrap_fim_db_file_update, FIMDB_OK);

    fim_file(file_path, &configuration, &evt_data, NULL, NULL);
}

static void test_fim_checker_scheduled_configuration_directory_error(void **state) {
    char * path = "/not/found/test.file";
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true };
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'/not/found/test.file'");

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_not_scheduled_configuration_directory_error(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    const char *path = "/not/found/test.file";

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'/not/found/test.file'");

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

#ifdef TEST_WINAGENT
static void test_fim_checker_recycle_bin(void **state) {
    event_data_t scheduled_evt = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true };
    event_data_t realtime_evt = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };

    // Discarded before the configuration lookup, so no lock or log call is expected.
    fim_checker("c:\\$recycle.bin\\s-1-5-21\\$r123456.txt", &scheduled_evt, NULL, NULL, NULL);
    fim_checker("c:\\$recycle.bin\\s-1-5-21\\$r123456.txt", &realtime_evt, NULL, NULL, NULL);
}

static void test_fim_checker_recycle_bin_prefix_folder(void **state) {
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true };

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'c:\\$recycle.bin2\\test.file'");

    fim_checker("c:\\$recycle.bin2\\test.file", &evt_data, NULL, NULL, NULL);
}
#endif

// Makes the next deleted-rows stage report a row below a monitored directory (without report_changes) as refused
static void expect_refused_row(char *path, size_t size) {
    OSListNode *node_it;
    directory_t *dir_it;
    // cmocka keeps the pointer of an expected string, so it must outlive this call
    static char msg[OS_SIZE_512];

    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        if ((dir_it->options & CHECK_SEECHANGES) == 0) {
#ifndef TEST_WINAGENT
            snprintf(path, size, "%s/refused_file", dir_it->path);
#else
            snprintf(path, size, "%s\\refused_file", dir_it->path);
#endif
            mock_deleted_rows_max_rows_path = path;
            snprintf(msg, sizeof(msg), "Couldn't insert '%s' entry into DB. The DB is full, please check your configuration.", path);
            expect_string(__wrap__mdebug1, formatted_msg, msg);
            return;
        }
    }
    fail_msg("No monitored directory without report_changes");
}

#ifndef TEST_WINAGENT
static void test_fim_checker_over_max_recursion_level(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    const char *path = "/media/a/test.file";

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->recursion_level = 0;

    expect_string(__wrap__mdebug2, formatted_msg,
        "(6217): Maximum level of recursion reached. Depth:1 recursion_level:0 '/media/a/test.file'");

    fim_checker(path, &evt_data, NULL, NULL, NULL);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->recursion_level = 50;
}

static void test_fim_checker_deleted_file(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    struct stat statbuf = DEFAULT_STATBUF;
    const char *path = "/media/test.file";

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap__mdebug1, formatted_msg,
                  "(6222): Stat() function failed on: '/media/test.file' due to [(1)-(Operation not permitted)]");

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, -1);

    errno = 1;

    fim_checker(path, &evt_data, NULL, NULL, NULL);

    errno = 0;
}

static void test_fim_checker_deleted_file_enoent(void **state) {
    fim_data_t *fim_data = *state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    struct stat statbuf = DEFAULT_STATBUF;
    const char *path = "/media/test.file";

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->options |= CHECK_SEECHANGES;

    fim_data->fentry->file_entry.path = strdup("/media/test.file");
    fim_data->fentry->file_entry.data = fim_data->local_data;

    fim_data->local_data->size = 1500;
    fim_data->local_data->permissions = strdup("0664");
    fim_data->local_data->attributes = strdup("r--r--r--");
    fim_data->local_data->uid = strdup("100");
    fim_data->local_data->gid = strdup("1000");
    fim_data->local_data->owner = strdup("test");
    fim_data->local_data->group = strdup("testing");
    fim_data->local_data->mtime = 1570184223;
    fim_data->local_data->inode = 606060;
    strcpy(fim_data->local_data->hash_md5, "3691689a513ace7e508297b583d7050d");
    strcpy(fim_data->local_data->hash_sha1, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");
    strcpy(fim_data->local_data->hash_sha256, "672a8ceaea40a441f0268ca9bbb33e99f9643c6262667b61fbe57694df224d40");
    fim_data->local_data->device = 12345678;
    strcpy(fim_data->local_data->checksum, "");

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, -1);
    errno = ENOENT;

    expect_fim_db_get_path("/media/test.file", FIMDB_ERR);

    fim_checker(path, &evt_data, NULL, NULL, NULL);

    errno = 0;
    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->options &= ~CHECK_SEECHANGES;
}

static void test_fim_checker_no_file_system(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    struct stat statbuf = DEFAULT_STATBUF;
    const char *path = "/media/test.file";
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/media/test.file");
    will_return(__wrap_HasFilesystem, -1);

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_regular(void **state) {
    const char *path = "/media/test.file";
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    struct stat statbuf = { .st_mode = S_IFREG,
                            .st_dev = 1,
                            .st_ino = 999,
                            .st_uid = 0,
                            .st_gid = 0,
                            .st_mtime = 1433395216,
                            .st_size = 1500 };

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, path);
    will_return(__wrap_HasFilesystem, 0);

    // Inside fim_file
    expect_value(__wrap_get_user, uid, 0);
    will_return(__wrap_get_user, strdup("user"));
    expect_value(__wrap_get_group, gid, 0);
    will_return(__wrap_get_group, strdup("group"));
    will_return(__wrap_fim_db_file_update, FIMDB_OK);

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_regular_warning(void **state) {
    const char *path = "/media/test.file";
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    struct stat statbuf = { .st_mode = S_IFREG,
                            .st_dev = 1,
                            .st_ino = 999,
                            .st_uid = 0,
                            .st_gid = 0,
                            .st_mtime = 1433395216,
                            .st_size = 1500 };

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/media/test.file");
    will_return(__wrap_HasFilesystem, 0);

    // Inside fim_file
    expect_value(__wrap_get_user, uid, 0);
    will_return(__wrap_get_user, strdup("user"));

    expect_value(__wrap_get_group, gid, 0);
    will_return(__wrap_get_group, strdup("group"));
    will_return(__wrap_fim_db_file_update, FIMDB_OK);

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_regular_ignore(void **state) {
    struct stat statbuf = DEFAULT_STATBUF;
    event_data_t evt_data = { .mode = FIM_WHODATA, .w_evt = NULL, .report_event = true };
    const char *path = "/etc/mtab";
    char debug_msg[OS_MAXSTR];

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, path);
    will_return(__wrap_HasFilesystem, 0);

    snprintf(debug_msg, OS_MAXSTR, FIM_IGNORE_ENTRY, path, path);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_regular_restrict(void **state) {
    struct stat statbuf = DEFAULT_STATBUF;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    const char *path = "/media/test";

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, path);
    will_return(__wrap_HasFilesystem, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6203): Ignoring entry '/media/test' due to restriction 'file$'");

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_directory(void **state) {
    fim_data_t *fim_data = *state;
    struct stat directory_stat = DEFAULT_STATBUF;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    const char *path = "/media/";

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    directory_stat.st_mode = S_IFDIR;

    expect_string(__wrap_lstat, filename, "/media/");
    will_return(__wrap_lstat, &directory_stat);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_lstat, filename, "/media/test");
    will_return(__wrap_lstat, &directory_stat);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/media/");
    expect_string(__wrap_HasFilesystem, path, "/media/test");
    will_return_always(__wrap_HasFilesystem, 0);

    expect_string(__wrap_fim_add_inotify_watch, dir, "/media/test");
    will_return(__wrap_fim_add_inotify_watch, 0);
    expect_string(__wrap_fim_add_inotify_watch, dir, "/media/");
    will_return(__wrap_fim_add_inotify_watch, 0);

    strcpy(fim_data->entry->d_name, "test");

    will_return_always(__wrap_opendir, 1);
    will_return(__wrap_readdir, fim_data->entry);
    will_return(__wrap_readdir, NULL);
    will_return(__wrap_readdir, NULL);
    will_return_always(__wrap_closedir, 0);

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_directory_on_max_recursion_level(void **state) {
    fim_data_t *fim_data = *state;
    struct stat statbuf = DEFAULT_STATBUF;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    const char *path = "/media";

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    statbuf.st_mode = S_IFDIR;

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->recursion_level = 0;

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, path);
    will_return(__wrap_HasFilesystem, 0);

    expect_string(__wrap_fim_add_inotify_watch, dir, path);
    will_return(__wrap_fim_add_inotify_watch, 0);

    will_return(__wrap_opendir, 1);
    strcpy(fim_data->entry->d_name, "test");
    will_return(__wrap_readdir, fim_data->entry);
    will_return(__wrap_closedir, 0);

    expect_string(__wrap_lstat, filename, "/media/test");
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/media/test");
    will_return(__wrap_HasFilesystem, 0);

    will_return(__wrap_readdir, NULL);

    expect_string(__wrap__mdebug2, formatted_msg,
        "(6347): Directory '/media/test' is already on the max recursion_level (0), it will not be scanned.");

    fim_checker(path, &evt_data, NULL, NULL, NULL);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->recursion_level = 50;
}

static void test_fim_checker_root_ignore_file_under_recursion_level(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    const char *path = "/media/test.file";

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap__mdebug2, formatted_msg,
        "(6217): Maximum level of recursion reached. Depth:1 recursion_level:0 '/media/test.file'");

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_root_file_within_recursion_level(void **state) {
    struct stat statbuf = DEFAULT_STATBUF;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    const char *path = "/test.file";

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    statbuf.st_size = 0;

    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &statbuf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, path);
    will_return(__wrap_HasFilesystem, 0);
    // Inside fim_file
    expect_value(__wrap_get_user, uid, 0);
    will_return(__wrap_get_user, strdup("user"));

    expect_value(__wrap_get_group, gid, 0);
    will_return(__wrap_get_group, strdup("group"));
    will_return(__wrap_fim_db_file_update, FIMDB_OK);

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_scan_db_full_double_scan(void **state) {
    struct stat directory_buf = { .st_mode = S_IFDIR };
    directory_t *dir_it;
    OSListNode *node_it;
    TXN_HANDLE mock_handle = NULL;
    char refused_path[PATH_MAX];

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_STARTED);

    // fim_diff_folder_size
    expect_string(__wrap_IsDir, file, "queue/diff/local");
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, "queue/diff/local");
    will_return(__wrap_DirSize, 0.0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6348): Size of 'queue/diff' folder: 0.00000 KB.");

    // First scan
    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        expect_string(__wrap_IsLink, file, dir_it->path);
        will_return(__wrap_IsLink, -1);

        expect_string(__wrap_lstat, filename, dir_it->path);
        will_return(__wrap_lstat, &directory_buf);
        will_return(__wrap_lstat, 0);

        expect_string(__wrap_HasFilesystem, path, dir_it->path);
        will_return(__wrap_HasFilesystem, 0);

        if (FIM_MODE(dir_it->options) == FIM_REALTIME) {
            expect_string(__wrap_fim_add_inotify_watch, dir, dir_it->path);
            will_return(__wrap_fim_add_inotify_watch, 0);
        }

        expect_string(__wrap_realtime_adddir, dir, dir_it->path);
        will_return(__wrap_realtime_adddir, 0);

        will_return(__wrap_opendir, 1);
        will_return(__wrap_readdir, NULL);
        will_return(__wrap_closedir, 0);
    }

    // The first pass refused a file, and removing its stale entries freed room
    expect_refused_row(refused_path, sizeof(refused_path));
    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);
    expect_wrapper_fim_db_get_count_file_entry(49990);

    // Second scan
    will_return(__wrap_fim_db_transaction_start, &mock_handle);
    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        expect_string(__wrap_IsLink, file, dir_it->path);
        will_return(__wrap_IsLink, -1);

        expect_string(__wrap_lstat, filename, dir_it->path);
        will_return(__wrap_lstat, &directory_buf);
        will_return(__wrap_lstat, 0);

        expect_string(__wrap_HasFilesystem, path, dir_it->path);
        will_return(__wrap_HasFilesystem, 0);

        if (FIM_MODE(dir_it->options) == FIM_REALTIME) {
            expect_string(__wrap_fim_add_inotify_watch, dir, dir_it->path);
            will_return(__wrap_fim_add_inotify_watch, 0);
        }

        expect_string(__wrap_realtime_adddir, dir, dir_it->path);
        will_return(__wrap_realtime_adddir, 0);

        will_return(__wrap_opendir, 1);
        will_return(__wrap_readdir, NULL);
        will_return(__wrap_closedir, 0);
    }
    expect_wrapper_fim_db_get_count_file_entry(50000);

    // fim_check_db_state
    expect_string(__wrap__mwarn, formatted_msg, "(6926): File database is 100% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":50000,\"alert_type\":\"full\"}");
    will_return(__wrap_send_log_msg, 1);

    // fim_send_scan_info
    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_ENDED);
    // process_pending_sync_updates() runs once per fim_file_scan() call, so twice for a
    // double scan; a single node is required since two separate expect_function_call_any()
    // nodes for the same mock can never both be satisfied (the first permanently absorbs
    // every later call to that mock once matched).
    expect_function_calls(__wrap_process_pending_sync_updates, 2);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");
    fim_scan();
}


static void test_fim_scan_db_full_not_double_scan(void **state) {
    struct stat directory_buf = { .st_mode = S_IFDIR };
    directory_t *dir_it;
    OSListNode *node_it;
    TXN_HANDLE mock_handle = NULL;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_STARTED);

    // fim_diff_folder_size
    expect_string(__wrap_IsDir, file, "queue/diff/local");
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, "queue/diff/local");
    will_return(__wrap_DirSize, 0.0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6348): Size of 'queue/diff' folder: 0.00000 KB.");

    // First scan
    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        expect_string(__wrap_IsLink, file, dir_it->path);
        will_return(__wrap_IsLink, -1);

        expect_string(__wrap_lstat, filename, dir_it->path);
        will_return(__wrap_lstat, &directory_buf);
        will_return(__wrap_lstat, 0);

        expect_string(__wrap_HasFilesystem, path, dir_it->path);
        will_return(__wrap_HasFilesystem, 0);

        if (FIM_MODE(dir_it->options) == FIM_REALTIME) {
            expect_string(__wrap_fim_add_inotify_watch, dir, dir_it->path);
            will_return(__wrap_fim_add_inotify_watch, 0);
        }

        expect_string(__wrap_realtime_adddir, dir, dir_it->path);
        will_return(__wrap_realtime_adddir, 0);

        will_return(__wrap_opendir, 1);
        will_return(__wrap_readdir, NULL);
        will_return(__wrap_closedir, 0);
    }

    // Nothing was refused, so no second pass and no post-deletion count
    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);

    // fim_check_db_state
    expect_wrapper_fim_db_get_count_file_entry(25000);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_ENDED);

    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");
    fim_scan();
}

static void test_fim_scan_db_full_no_room_freed_not_double_scan(void **state) {
    struct stat directory_buf = { .st_mode = S_IFDIR };
    directory_t *dir_it;
    OSListNode *node_it;
    TXN_HANDLE mock_handle = NULL;
    char refused_path[PATH_MAX];

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_STARTED);

    // fim_diff_folder_size
    expect_string(__wrap_IsDir, file, "queue/diff/local");
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, "queue/diff/local");
    will_return(__wrap_DirSize, 0.0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6348): Size of 'queue/diff' folder: 0.00000 KB.");

    // Single scan
    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        expect_string(__wrap_IsLink, file, dir_it->path);
        will_return(__wrap_IsLink, -1);

        expect_string(__wrap_lstat, filename, dir_it->path);
        will_return(__wrap_lstat, &directory_buf);
        will_return(__wrap_lstat, 0);

        expect_string(__wrap_HasFilesystem, path, dir_it->path);
        will_return(__wrap_HasFilesystem, 0);

        if (FIM_MODE(dir_it->options) == FIM_REALTIME) {
            expect_string(__wrap_fim_add_inotify_watch, dir, dir_it->path);
            will_return(__wrap_fim_add_inotify_watch, 0);
        }

        expect_string(__wrap_realtime_adddir, dir, dir_it->path);
        will_return(__wrap_realtime_adddir, 0);

        will_return(__wrap_opendir, 1);
        will_return(__wrap_readdir, NULL);
        will_return(__wrap_closedir, 0);
    }

    // A file was refused but no room was freed: a second pass could add nothing
    expect_refused_row(refused_path, sizeof(refused_path));
    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);
    expect_wrapper_fim_db_get_count_file_entry(50000);

    // fim_check_db_state
    expect_wrapper_fim_db_get_count_file_entry(50000);
    expect_string(__wrap__mwarn, formatted_msg, "(6926): File database is 100% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":50000,\"alert_type\":\"full\"}");
    will_return(__wrap_send_log_msg, 1);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_ENDED);

    expect_function_call(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");
    fim_scan();
}

static void test_fim_scan_realtime_enabled(void **state) {
    OSHashNode empty_table = { .key = NULL }, *table = &empty_table;
    OSHash dirtb = { .elements = 10, .table = &table, .rows = 0 }; // this hash is not reallistic but works for testing
    rtfim realtime = { .queue_overflow = true, .dirtb = &dirtb };
    struct stat directory_buf = { .st_mode = S_IFDIR };
    directory_t *dir_it;
    OSListNode *node_it;
    TXN_HANDLE mock_handle = NULL;
    char debug_buffer[OS_SIZE_128] = {0};
    int rt_folder = 0;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    syscheck.realtime = &realtime;

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_STARTED);

    // fim_diff_folder_size
    expect_string(__wrap_IsDir, file, "queue/diff/local");
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, "queue/diff/local");
    will_return(__wrap_DirSize, 0.0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6348): Size of 'queue/diff' folder: 0.00000 KB.");

    // First scan
    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        expect_string(__wrap_IsLink, file, dir_it->path);
        will_return(__wrap_IsLink, -1);

        expect_string(__wrap_lstat, filename, dir_it->path);
        will_return(__wrap_lstat, &directory_buf);
        will_return(__wrap_lstat, 0);

        expect_string(__wrap_HasFilesystem, path, dir_it->path);
        will_return(__wrap_HasFilesystem, 0);

        if (FIM_MODE(dir_it->options) == FIM_REALTIME) {
            rt_folder++;
            expect_string(__wrap_fim_add_inotify_watch, dir, dir_it->path);
            will_return(__wrap_fim_add_inotify_watch, 0);
        }

        expect_string(__wrap_realtime_adddir, dir, dir_it->path);
        will_return(__wrap_realtime_adddir, 0);

        will_return(__wrap_opendir, 1);
        will_return(__wrap_readdir, NULL);
        will_return(__wrap_closedir, 0);
    }

    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);

    // process_pending_sync_updates() runs inside fim_file_scan(), before fim_check_db_state()
    // and realtime_sanitize_watch_map() run back in fim_scan().
    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");

    // fim_check_db_state
    expect_wrapper_fim_db_get_count_file_entry(50000);
    expect_function_call(__wrap_realtime_sanitize_watch_map);

    // fim_check_db_state
    snprintf(debug_buffer, OS_SIZE_128, FIM_NUM_WATCHES, dirtb.elements);
    expect_string(__wrap__mdebug2, formatted_msg, debug_buffer);

    expect_string(__wrap__mwarn, formatted_msg, "(6926): File database is 100% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":50000,\"alert_type\":\"full\"}");
    will_return(__wrap_send_log_msg, 1);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_ENDED);

    fim_scan();

    assert_int_equal(syscheck.realtime->queue_overflow, false);
}

static void test_fim_scan_no_limit(void **state) {
    struct stat directory_buf = { .st_mode = S_IFDIR };
    directory_t *dir_it;
    OSListNode *node_it;
    TXN_HANDLE mock_handle = NULL;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_STARTED);

    // fim_diff_folder_size
    expect_string(__wrap_IsDir, file, "queue/diff/local");
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, "queue/diff/local");
    will_return(__wrap_DirSize, 0.0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6348): Size of 'queue/diff' folder: 0.00000 KB.");

    // First scan
    OSList_foreach(node_it, syscheck.directories) {
        dir_it = node_it->data;
        expect_string(__wrap_IsLink, file, dir_it->path);
        will_return(__wrap_IsLink, -1);

        expect_string(__wrap_lstat, filename, dir_it->path);
        will_return(__wrap_lstat, &directory_buf);
        will_return(__wrap_lstat, 0);

        expect_string(__wrap_HasFilesystem, path, dir_it->path);
        will_return(__wrap_HasFilesystem, 0);

        if (FIM_MODE(dir_it->options) == FIM_REALTIME) {
            expect_string(__wrap_fim_add_inotify_watch, dir, dir_it->path);
            will_return(__wrap_fim_add_inotify_watch, 0);
        }

        expect_string(__wrap_realtime_adddir, dir, dir_it->path);
        will_return(__wrap_realtime_adddir, 0);

        will_return(__wrap_opendir, 1);
        will_return(__wrap_readdir, NULL);
        will_return(__wrap_closedir, 0);
    }
    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);

    // In fim_scan
    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_ENDED);

    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");
    fim_scan();
}

static struct stat fim_file_scan_dir_buf = { .st_mode = S_IFDIR };

static int setup_fim_file_scan_symlink_test(void **state) {
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    syscheck.file_limit_enabled = false;

    syscheck.directories = OSList_Create();
    if (!syscheck.directories) {
        return -1;
    }
    OSList_SetFreeDataPointer(syscheck.directories, (void (*)(void *))free_directory);

    directory_t *dir = fim_create_directory("/test/symdir", CHECK_SIZE, NULL, 256, NULL, 1024, 0);
    if (!dir) {
        return -1;
    }
    OSList_InsertData(syscheck.directories, NULL, dir);

    *state = dir;
    return 0;
}

static int teardown_fim_file_scan_symlink_test(void **state) {
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    mutex_unlock_watched_ptr = NULL;

    OSList_Destroy(syscheck.directories);
    syscheck.directories = NULL;
    *state = NULL;
    return 0;
}

static void test_fim_file_scan_symlink_warns_when_no_follow(void **state) {
    directory_t *dir = *state;
    struct stat directory_buf = { .st_mode = S_IFDIR };
    TXN_HANDLE mock_handle = NULL;

    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap_IsLink, file, "/test/symdir");
    will_return(__wrap_IsLink, 0);

    expect_string(__wrap_realpath, path, "/test/symdir");
    will_return(__wrap_realpath, strdup("/actual/dir"));

    expect_string(__wrap__minfo, formatted_msg,
        "(6961): Configured path '/test/symdir' is a symbolic link to '/actual/dir'. "
        "Without 'follow_symbolic_link' enabled, only the symlink itself will be monitored, "
        "not the directory contents. Consider monitoring '/actual/dir' directly or enabling "
        "'follow_symbolic_link'.");

    expect_string(__wrap_lstat, filename, "/test/symdir");
    will_return(__wrap_lstat, &directory_buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/test/symdir");
    will_return(__wrap_HasFilesystem, 1);

    expect_string(__wrap_realtime_adddir, dir, "/test/symdir");
    will_return(__wrap_realtime_adddir, 0);

    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);

    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");

    fim_file_scan();

    assert_true(dir->symlink_warned);
}

static void test_fim_file_scan_no_warn_second_scan(void **state) {
    directory_t *dir = *state;
    dir->symlink_warned = true;
    struct stat directory_buf = { .st_mode = S_IFDIR };
    TXN_HANDLE mock_handle = NULL;

    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap_lstat, filename, "/test/symdir");
    will_return(__wrap_lstat, &directory_buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/test/symdir");
    will_return(__wrap_HasFilesystem, 1);

    expect_string(__wrap_realtime_adddir, dir, "/test/symdir");
    will_return(__wrap_realtime_adddir, 0);

    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);

    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");

    fim_file_scan();

    assert_true(dir->symlink_warned);
}

static void test_fim_file_scan_no_warn_not_symlink(void **state) {
    struct stat directory_buf = { .st_mode = S_IFDIR };
    TXN_HANDLE mock_handle = NULL;

    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap_IsLink, file, "/test/symdir");
    will_return(__wrap_IsLink, -1);

    expect_string(__wrap_lstat, filename, "/test/symdir");
    will_return(__wrap_lstat, &directory_buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/test/symdir");
    will_return(__wrap_HasFilesystem, 1);

    expect_string(__wrap_realtime_adddir, dir, "/test/symdir");
    will_return(__wrap_realtime_adddir, 0);

    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);

    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");

    fim_file_scan();
}

/* Regression test for issue #37824: fim_scan_mutex must stay held through
 * process_pending_sync_updates(), not just through the db transaction. */
static void test_fim_file_scan_holds_mutex_through_pending_sync_updates(void **state) {
    struct stat directory_buf = { .st_mode = S_IFDIR };
    TXN_HANDLE mock_handle = NULL;

    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);

    mutex_unlock_watched_ptr = &syscheck.fim_scan_mutex;
    mutex_unlock_call_count = 0;
    unlock_count_at_pending_sync_updates = UINT_MAX; // sentinel, must be overwritten by the wrap

    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap_IsLink, file, "/test/symdir");
    will_return(__wrap_IsLink, -1);

    expect_string(__wrap_lstat, filename, "/test/symdir");
    will_return(__wrap_lstat, &directory_buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/test/symdir");
    will_return(__wrap_HasFilesystem, 1);

    expect_string(__wrap_realtime_adddir, dir, "/test/symdir");
    will_return(__wrap_realtime_adddir, 0);

    expect_function_call_any(__wrap_fim_db_transaction_deleted_rows);

    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");

    fim_file_scan();

    assert_int_equal(unlock_count_at_pending_sync_updates, 0);
}

static int setup_fim_file_scan_limit_test(void **state) {
    if (setup_fim_file_scan_symlink_test(state) != 0) {
        return -1;
    }

    syscheck.file_limit_enabled = true;
    syscheck.file_entry_limit = 10;
    return 0;
}

static int teardown_fim_file_scan_limit_test(void **state) {
    is_fim_shutdown = false;
    mock_deleted_rows_max_rows_path = NULL;
    syscheck.file_limit_enabled = true;
    syscheck.file_entry_limit = 50000;
    return teardown_fim_file_scan_symlink_test(state);
}

static void ignore_fim_file_scan_locks(void) {
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
}

// Expectations for one fim_file_scan() pass over the "/test/symdir" directory
static void expect_fim_file_scan_pass(TXN_HANDLE *mock_handle) {
    ignore_fim_file_scan_locks();
    will_return(__wrap_fim_db_transaction_start, mock_handle);

    expect_string(__wrap_IsLink, file, "/test/symdir");
    will_return(__wrap_IsLink, -1);

    expect_string(__wrap_lstat, filename, "/test/symdir");
    will_return(__wrap_lstat, &fim_file_scan_dir_buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_HasFilesystem, path, "/test/symdir");
    will_return(__wrap_HasFilesystem, 1);

    expect_string(__wrap_realtime_adddir, dir, "/test/symdir");
    will_return(__wrap_realtime_adddir, 0);

    expect_function_call(__wrap_fim_db_transaction_deleted_rows);

    expect_function_call(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");
}

static void test_fim_file_scan_returns_files_refused(void **state) {
    TXN_HANDLE mock_handle = NULL;

    // The refused row only reaches the callback when deleted_rows drains the queue
    mock_deleted_rows_max_rows_path = "/test/symdir/new.txt";
    expect_string(__wrap__mdebug1, formatted_msg,
                  "Couldn't insert '/test/symdir/new.txt' entry into DB. The DB is full, please check your configuration.");
    expect_fim_file_scan_pass(&mock_handle);

    assert_true(fim_file_scan());
}

static void test_fim_file_scan_nothing_refused_returns_false(void **state) {
    TXN_HANDLE mock_handle = NULL;

    // No count is mocked: the scan must not need one
    expect_fim_file_scan_pass(&mock_handle);

    assert_false(fim_file_scan());
}

static void test_fim_file_scan_txn_start_fails_returns_false(void **state) {
    ignore_fim_file_scan_locks();
    will_return(__wrap_fim_db_transaction_start, NULL);
    expect_string(__wrap__merror, formatted_msg, "(6719): Could not start DBSync transaction ({\"table\": \"file_entry\"})");

    assert_false(fim_file_scan());
}

static void test_fim_file_scan_shutdown_returns_false(void **state) {
    is_fim_shutdown = true;

    assert_false(fim_file_scan());
}

#else
// An event path is checked for links below its monitored directory, expanded as the configuration expands it.
static void expect_win_path_no_link(const char *path, const char *root) {
    char expanded_root[OS_MAXSTR];

    if (!ExpandEnvironmentStrings(root, expanded_root, OS_MAXSTR)) {
        fail();
    }

    expect_w_win_path_has_link(path, strlen(expanded_root), 0);
}

static void test_fim_checker_over_max_recursion_level(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true, .w_evt = NULL };
    char *path = "%WINDIR%\\System32\\drivers\\etc\\random\\test.exe";
    char expanded_path[OS_MAXSTR];
    char debug_msg[OS_MAXSTR];

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 2))->recursion_level = 0;
    if(!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR))
        fail();

    str_lowercase(expanded_path);

    snprintf(debug_msg, OS_MAXSTR,
        "(6217): Maximum level of recursion reached. Depth:1 recursion_level:0 '%s'", expanded_path);

    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_deleted_file(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    struct stat stat_s = { .st_mode = S_IFREG };
    char *path = "%WINDIR%\\System32\\drivers\\etc\\test.exe";
    char expanded_path[OS_MAXSTR];
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug1, formatted_msg, "(6222): Stat() function failed on: 'c:\\windows\\system32\\drivers\\etc\\test.exe' due to [(1)-(Operation not permitted)]");

    if(!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR))
        fail();

    str_lowercase(expanded_path);

    expect_win_path_no_link(expanded_path, "%WINDIR%\\System32\\drivers\\etc");
    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, -1);

    errno = 1;

    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);

    errno = 0;
}

static void test_fim_checker_deleted_file_enoent(void **state) {
    fim_data_t *fim_data = *state;
    struct stat stat_s = { .st_mode = S_IFREG };
    char *path = "%WINDIR%\\System32\\drivers\\etc\\test.exe";
    char expanded_path[OS_MAXSTR];
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true };

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->options |= CHECK_SEECHANGES;

    if(!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR))
        fail();

    str_lowercase(expanded_path);

    fim_data->fentry->file_entry.path = strdup(expanded_path);
    fim_data->local_data->size = 1500;
    fim_data->local_data->permissions = strdup("0664");
    fim_data->local_data->attributes = strdup("r--r--r--");
    fim_data->local_data->uid = strdup("100");
    fim_data->local_data->gid = strdup("1000");
    fim_data->local_data->owner = strdup("test");
    fim_data->local_data->group = strdup("testing");
    fim_data->local_data->mtime = 1570184223;
    fim_data->local_data->inode = 606060;
    strcpy(fim_data->local_data->hash_md5, "3691689a513ace7e508297b583d7050d");
    strcpy(fim_data->local_data->hash_sha1, "07f05add1049244e7e71ad0f54f24d8094cd8f8b");
    strcpy(fim_data->local_data->hash_sha256, "672a8ceaea40a441f0268ca9bbb33e99f9643c6262667b61fbe57694df224d40");
    fim_data->local_data->device = 12345678;
    strcpy(fim_data->local_data->checksum, "");

    expect_win_path_no_link(expanded_path, "%WINDIR%\\System32\\drivers\\etc");
    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, -1);

    errno = ENOENT;

    expect_string(__wrap_fim_db_get_path, file_path, expanded_path);
    will_return(__wrap_fim_db_get_path, FIMDB_ERR);

    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);

    errno = 0;
    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->options &= ~CHECK_SEECHANGES;
}

static void test_fim_checker_fim_regular(void **state) {
    fim_data_t *fim_data = *state;
    struct stat stat_s = { .st_mode = S_IFREG };
    char *path = "%WINDIR%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    char expanded_path[OS_SIZE_128];
    event_data_t evt_data = { .mode = FIM_WHODATA, .w_evt = fim_data->w_evt, .report_event = true };
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    if (!ExpandEnvironmentStrings(path, expanded_path, OS_SIZE_128)) {
        fail();
    }

    expect_win_path_no_link(expanded_path, "%WINDIR%\\System32\\WindowsPowerShell\\v1.0");
    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);

    str_lowercase(expanded_path);

    expect_string(__wrap_HasFilesystem, path, expanded_path);

    will_return(__wrap_HasFilesystem, 0);
    // Inside fim_file
    expect_get_data(strdup("user"), "group", expanded_path, 0);
    will_return(__wrap_fim_db_file_update, FIMDB_OK);
    expect_string(__wrap_w_get_file_attrs, file_path, expanded_path);
    will_return(__wrap_w_get_file_attrs, 123456);
    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_regular_ignore(void **state) {
    struct stat stat_s = { .st_mode = S_IFREG };
    char *path = "%WINDIR%\\System32\\drivers\\etc\\ignored.file";
    char expanded_path[OS_MAXSTR];
    char debug_msg[OS_MAXSTR];
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if(!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR))
        fail();

    str_lowercase(expanded_path);

    expect_win_path_no_link(expanded_path, "%WINDIR%\\System32\\drivers\\etc");
    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);

    expect_string(__wrap_HasFilesystem, path, expanded_path);
    will_return(__wrap_HasFilesystem, 0);

    snprintf(debug_msg, OS_MAXSTR, FIM_IGNORE_ENTRY, expanded_path, expanded_path);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_regular_restrict(void **state) {
    struct stat stat_s = { .st_mode = S_IFREG };
    char * path = "%WINDIR%\\System32\\wbem\\restricted.exe";
    char expanded_path[OS_MAXSTR];
    char debug_msg[OS_MAXSTR];
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true };
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if(!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR))
        fail();

    str_lowercase(expanded_path);

    expect_win_path_no_link(expanded_path, "%WINDIR%\\System32\\wbem");
    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);

    expect_string(__wrap_HasFilesystem, path, expanded_path);
    will_return(__wrap_HasFilesystem, 0);

    snprintf(debug_msg, OS_MAXSTR, "(6203): Ignoring entry '%s' due to restriction 'wmic.exe$'", expanded_path);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_regular_warning(void **state) {
    struct stat stat_s = { .st_mode = S_IFREG };
    char *path = "%WINDIR%\\System32\\drivers\\etc\\test.exe";
    char expanded_path[OS_MAXSTR];
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if(!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR))
        fail();

    str_lowercase(expanded_path);

    expect_win_path_no_link(expanded_path, "%WINDIR%\\System32\\drivers\\etc");
    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);

    expect_string(__wrap_HasFilesystem, path, expanded_path);
    will_return(__wrap_HasFilesystem, 0);

    // Inside fim_file
    expect_get_data(strdup("user"), "group", expanded_path, 0);

    expect_string(__wrap_w_get_file_attrs, file_path, expanded_path);
    will_return(__wrap_w_get_file_attrs, 123456);

    will_return(__wrap_fim_db_file_update, FIMDB_OK);

    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_fim_directory(void **state) {
    fim_data_t *fim_data = *state;
    struct stat stat_s = { .st_mode = S_IFDIR };
    char * path = "%WINDIR%\\System32\\drivers\\etc";
    char skip_directory_message[OS_MAXSTR];
    char expanded_path[OS_MAXSTR];
    char expanded_path_test[OS_MAXSTR];
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true };
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if(!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR))
        fail();

    str_lowercase(expanded_path);

    snprintf(expanded_path_test, OS_MAXSTR, "%s\\test", expanded_path);

    // Only the event path is checked: its entries come from the walk, which skips links itself.
    expect_win_path_no_link(expanded_path, "%WINDIR%\\System32\\drivers\\etc");
    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    expect_string(__wrap_utf8_stat64, pathname, expanded_path_test);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);

    expect_string(__wrap_HasFilesystem, path, expanded_path);
    expect_string(__wrap_HasFilesystem, path, expanded_path_test);
    will_return_always(__wrap_HasFilesystem, 0);

    strcpy(fim_data->entry->d_name, "test");

    wchar_t w_pattern[OS_MAXSTR];
    char pattern[OS_MAXSTR];
    snprintf(pattern, OS_MAXSTR, "%s\\*", expanded_path);
    MultiByteToWideChar(CP_UTF8, 0, pattern, -1, w_pattern, OS_MAXSTR);

    expect_memory(wrap_FindFirstFile, lpFileName, w_pattern, (wcslen(w_pattern) + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, "test");
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_NORMAL);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, NULL);
    will_return(wrap_FindNextFile, (BOOL)0);
    will_return(wrap_FindNextFile, ERROR_NO_MORE_FILES);

    snprintf(skip_directory_message, OS_MAXSTR,
        "(6347): Directory '%s' is already on the max recursion_level (0), it will not be scanned.", expanded_path_test);
    expect_string(__wrap__mdebug2, formatted_msg, skip_directory_message);

    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_whodata_scan_sacl_file(void **state) {
    fim_data_t *fim_data = *state;
    struct stat stat_s = { .st_mode = S_IFREG };
    char *path = "%WINDIR%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    char expanded_path[OS_SIZE_128];
    whodata_evt w_evt = *fim_data->w_evt;
    event_data_t evt_data = { .mode = FIM_WHODATA, .w_evt = &w_evt, .report_event = true };

    w_evt.scan_directory = 1;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    if (!ExpandEnvironmentStrings(path, expanded_path, OS_SIZE_128)) {
        fail();
    }

    expect_win_path_no_link(expanded_path, "%WINDIR%\\System32\\WindowsPowerShell\\v1.0");
    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);

    str_lowercase(expanded_path);

    expect_string(__wrap_w_update_sacl, obj_path, expanded_path);
    expect_value(__wrap_w_update_sacl, is_file, 1);
    will_return(__wrap_w_update_sacl, 0);

    expect_string(__wrap_HasFilesystem, path, expanded_path);
    will_return(__wrap_HasFilesystem, 0);
    // Inside fim_file
    expect_get_data(strdup("user"), "group", expanded_path, 0);
    will_return(__wrap_fim_db_file_update, FIMDB_OK);
    expect_string(__wrap_w_get_file_attrs, file_path, expanded_path);
    will_return(__wrap_w_get_file_attrs, 123456);
    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_whodata_scan_sacl_directory(void **state) {
    fim_data_t *fim_data = *state;
    struct stat stat_s = { .st_mode = S_IFDIR };
    char *path = "%WINDIR%\\System32\\WindowsPowerShell\\v1.0";
    char skip_directory_message[OS_MAXSTR];
    char expanded_path[OS_MAXSTR];
    char expanded_path_test[OS_MAXSTR];
    whodata_evt w_evt = *fim_data->w_evt;
    event_data_t evt_data = { .mode = FIM_WHODATA, .w_evt = &w_evt, .report_event = true };

    w_evt.scan_directory = 1;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if (!ExpandEnvironmentStrings(path, expanded_path, OS_MAXSTR)) {
        fail();
    }

    str_lowercase(expanded_path);

    snprintf(expanded_path_test, OS_MAXSTR, "%s\\test", expanded_path);

    // The event path is checked for links; the subdirectory comes from the walk.
    expect_win_path_no_link(expanded_path, path);

    expect_string(__wrap_utf8_stat64, pathname, expanded_path);
    expect_string(__wrap_utf8_stat64, pathname, expanded_path_test);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);
    will_return(__wrap_utf8_stat64, &stat_s);
    will_return(__wrap_utf8_stat64, 0);

    // The rescan checks the directory and then each subdirectory, both as directories
    expect_string(__wrap_w_update_sacl, obj_path, expanded_path);
    expect_value(__wrap_w_update_sacl, is_file, 0);
    will_return(__wrap_w_update_sacl, 0);
    expect_string(__wrap_w_update_sacl, obj_path, expanded_path_test);
    expect_value(__wrap_w_update_sacl, is_file, 0);
    will_return(__wrap_w_update_sacl, 0);

    expect_string(__wrap_HasFilesystem, path, expanded_path);
    expect_string(__wrap_HasFilesystem, path, expanded_path_test);
    will_return_always(__wrap_HasFilesystem, 0);

    wchar_t w_pattern[OS_MAXSTR];
    char pattern[OS_MAXSTR];
    snprintf(pattern, OS_MAXSTR, "%s\\*", expanded_path);
    MultiByteToWideChar(CP_UTF8, 0, pattern, -1, w_pattern, OS_MAXSTR);

    expect_memory(wrap_FindFirstFile, lpFileName, w_pattern, (wcslen(w_pattern) + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, "test");
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_NORMAL);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, NULL);
    will_return(wrap_FindNextFile, (BOOL)0);
    will_return(wrap_FindNextFile, ERROR_NO_MORE_FILES);

    snprintf(skip_directory_message, OS_MAXSTR,
        "(6347): Directory '%s' is already on the max recursion_level (0), it will not be scanned.", expanded_path_test);
    expect_string(__wrap__mdebug2, formatted_msg, skip_directory_message);

    fim_checker(expanded_path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_root_ignore_file_under_recursion_level(void **state) {
    char * path = "c:\\windows\\test.file";
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true };
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap__mdebug2, formatted_msg,
        "(6217): Maximum level of recursion reached. Depth:1 recursion_level:0 'c:\\windows\\test.file'");

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_root_file_within_recursion_level(void **state) {
    char * path = "c:\\test.file";
    struct stat statbuf = DEFAULT_STATBUF;
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true, .w_evt = NULL };

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    TXN_HANDLE txn_handle = (TXN_HANDLE) 1;
    callback_ctx mock_context = {0};
    statbuf.st_size = 0;

    // Inside fim_file
    expect_get_data(strdup("user"), "", path, 0);

    expect_string(__wrap_w_get_file_attrs, file_path, "c:\\test.file");
    will_return(__wrap_w_get_file_attrs, 123456);

    expect_w_win_path_has_link(path, strlen("c:\\"), 0);
    expect_string(__wrap_utf8_stat64, pathname, "c:\\test.file");
    will_return(__wrap_utf8_stat64, &statbuf);
    will_return(__wrap_utf8_stat64, 0);

    expect_string(__wrap_HasFilesystem, path, "c:\\test.file");
    will_return(__wrap_HasFilesystem, 0);

    will_return(__wrap_fim_db_transaction_sync_row, 0);
    fim_checker(path, &evt_data, NULL, &txn_handle, &mock_context);
}

// fim_directory enumerates via FindFirstFileW on Windows; queue an enumeration
// that yields no scannable entry ("." then end), equivalent to the previous
// opendir()+readdir()==NULL setup. wpat must outlive the checked call.
static void expect_win_empty_dir(const char *dir, wchar_t *wpat, size_t wpat_len) {
    char pattern[OS_SIZE_1024];
    snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    MultiByteToWideChar(CP_UTF8, 0, pattern, -1, wpat, wpat_len);
    expect_memory(wrap_FindFirstFile, lpFileName, wpat, (wcslen(wpat) + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, ".");
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_DIRECTORY);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, NULL);
    will_return(wrap_FindNextFile, (BOOL)0);
    will_return(wrap_FindNextFile, ERROR_NO_MORE_FILES);
}

static void test_fim_scan_db_full_double_scan(void **state) {
    char refused_path[PATH_MAX];
    wchar_t w_pat[6][OS_SIZE_1024];
    struct stat directory_stat = { .st_mode = S_IFDIR };
    TXN_HANDLE mock_handle;
    char expanded_dirs[10][OS_SIZE_1024];
    char directories[6][OS_SIZE_256] = {
        "%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "%WINDIR%",
        "%WINDIR%\\System32",
        "%WINDIR%\\System32\\drivers\\etc",
        "%WINDIR%\\System32\\wbem",
        "%WINDIR%\\System32\\WindowsPowerShell\\v1.0",
    };
    int i;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    will_return(__wrap_fim_db_transaction_start, &mock_handle);
    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_STARTED);

    // fim_diff_folder_size
    expect_string(__wrap_IsDir, file, "queue/diff/local");
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, "queue/diff/local");
    will_return(__wrap_DirSize, 0.0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6348): Size of 'queue/diff' folder: 0.00000 KB.");

    for(i = 0; i < 6; i++) {
        if(!ExpandEnvironmentStrings(directories[i], expanded_dirs[i], OS_SIZE_1024)) {
            fail();
        }
        str_lowercase(expanded_dirs[i]);
    }

    // Both passes walk every directory
    for (int pass = 0; pass < 2; pass++) {
        for(i = 0; i < 6; i++) {
            expect_string(__wrap_utf8_stat64, pathname, expanded_dirs[i]);
            will_return(__wrap_utf8_stat64, &directory_stat);
            will_return(__wrap_utf8_stat64, 0);

            expect_string(__wrap_HasFilesystem, path, expanded_dirs[i]);
            will_return(__wrap_HasFilesystem, 0);

            expect_win_empty_dir(expanded_dirs[i], w_pat[i], OS_SIZE_1024);
        }
    }
    will_return(__wrap_fim_db_transaction_start, &mock_handle);
    expect_string_count(__wrap_realtime_adddir, dir, "c:\\windows\\system32\\windowspowershell\\v1.0", 2);
    will_return_maybe(__wrap_realtime_adddir, 0);

    // The first pass refused a file, and removing its stale entries freed room
    expect_refused_row(refused_path, sizeof(refused_path));
    will_return(__wrap_fim_db_get_count_file_entry, 1);

    // Each pass drains its deleted rows and then applies its pending sync updates
    for (int pass = 0; pass < 2; pass++) {
        expect_function_call(__wrap_fim_db_transaction_deleted_rows);
        expect_function_call(__wrap_process_pending_sync_updates);
    }

    // fim_check_db_state
    will_return(__wrap_fim_db_get_count_file_entry, 1);
    will_return(__wrap_fim_db_get_count_registry_data, 1);
    will_return(__wrap_fim_db_get_count_registry_key, 1);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_ENDED);

    expect_string_count(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates", 2);
    fim_scan();
}

static void test_fim_scan_db_full_not_double_scan(void **state) {
    char expanded_dirs[10][OS_SIZE_1024];
    wchar_t w_pat[6][OS_SIZE_1024];
    char directories[6][OS_SIZE_256] = {
        "%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "%WINDIR%",
        "%WINDIR%\\System32",
        "%WINDIR%\\System32\\drivers\\etc",
        "%WINDIR%\\System32\\wbem",
        "%WINDIR%\\System32\\WindowsPowerShell\\v1.0",
    };
    int i;
    struct stat buf = { .st_mode = S_IFDIR };
    TXN_HANDLE mock_handle;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    will_return(__wrap_fim_db_transaction_start, &mock_handle);

    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_STARTED);

    // fim_diff_folder_size
    expect_string(__wrap_IsDir, file, "queue/diff/local");
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, "queue/diff/local");
    will_return(__wrap_DirSize, 0.0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6348): Size of 'queue/diff' folder: 0.00000 KB.");

    for(i = 0; i < 6; i++) {
        if(!ExpandEnvironmentStrings(directories[i], expanded_dirs[i], OS_SIZE_1024)) {
            fail();
        }
        str_lowercase(expanded_dirs[i]);

        expect_string(__wrap_utf8_stat64, pathname, expanded_dirs[i]);
        will_return(__wrap_utf8_stat64, &buf);
        will_return(__wrap_utf8_stat64, 0);
        expect_string(__wrap_HasFilesystem, path, expanded_dirs[i]);
        will_return(__wrap_HasFilesystem, 0);

        expect_win_empty_dir(expanded_dirs[i], w_pat[i], OS_SIZE_1024);
    }

    expect_string_count(__wrap_realtime_adddir, dir, "c:\\windows\\system32\\windowspowershell\\v1.0",1);
    will_return_maybe(__wrap_realtime_adddir, 0);

    // Nothing was refused: only fim_check_db_state counts
    will_return(__wrap_fim_db_get_count_file_entry, 1);
    will_return(__wrap_fim_db_get_count_registry_data, 1);
    will_return(__wrap_fim_db_get_count_registry_key, 1);

    expect_function_call(__wrap_fim_db_transaction_deleted_rows);
    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_ENDED);

    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");
    fim_scan();
}

static void test_fim_scan_no_limit(void **state) {
    char expanded_dirs[10][OS_SIZE_1024];
    wchar_t w_pat[6][OS_SIZE_1024];
    char directories[6][OS_SIZE_256] = {
        "%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "%WINDIR%",
        "%WINDIR%\\System32",
        "%WINDIR%\\System32\\drivers\\etc",
        "%WINDIR%\\System32\\wbem",
        "%WINDIR%\\System32\\WindowsPowerShell\\v1.0",
    };
    int i;
    struct stat buf = { .st_mode = S_IFDIR };
    TXN_HANDLE mock_handle;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    will_return(__wrap_fim_db_transaction_start, &mock_handle);
    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_STARTED);

    // fim_diff_folder_size
    expect_string(__wrap_IsDir, file, "queue/diff/local");
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, "queue/diff/local");
    will_return(__wrap_DirSize, 0.0);

    expect_string(__wrap__mdebug2, formatted_msg, "(6348): Size of 'queue/diff' folder: 0.00000 KB.");

    for(i = 0; i < 6; i++) {
        if(!ExpandEnvironmentStrings(directories[i], expanded_dirs[i], OS_SIZE_1024)) {
            fail();
        }
        str_lowercase(expanded_dirs[i]);

        expect_string(__wrap_utf8_stat64, pathname, expanded_dirs[i]);
        will_return(__wrap_utf8_stat64, &buf);
        will_return(__wrap_utf8_stat64, 0);
        expect_string(__wrap_HasFilesystem, path, expanded_dirs[i]);
        will_return(__wrap_HasFilesystem, 0);

        expect_win_empty_dir(expanded_dirs[i], w_pat[i], OS_SIZE_1024);
    }
    expect_string_count(__wrap_realtime_adddir, dir, "c:\\windows\\system32\\windowspowershell\\v1.0",1);
    will_return_maybe(__wrap_realtime_adddir, 0);

    expect_function_call(__wrap_fim_db_transaction_deleted_rows);
    expect_string(__wrap__minfo, formatted_msg, FIM_FREQUENCY_ENDED);

    expect_function_call_any(__wrap_process_pending_sync_updates);
    expect_string(__wrap__mdebug1, formatted_msg, "Processed 0 pending sync flag updates");
    fim_scan();
}

static void test_fim_checker_event_through_link(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    char root[OS_SIZE_256];
    char path[OS_SIZE_256];
    char pattern[OS_SIZE_256];
    char debug_msg[OS_SIZE_512];

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if (!ExpandEnvironmentStrings("%WINDIR%\\System32\\drivers\\etc", root, sizeof(root))) {
        fail();
    }

    str_lowercase(root);
    snprintf(path, sizeof(path), "%s\\lnk", root);
    snprintf(debug_msg, sizeof(debug_msg),
             "(6383): Skipping '%s': junctions and symbolic links are not followed.", path);

    // A junction made in a monitored directory is reported by realtime: it is checked, and not followed.
    expect_w_win_path_has_link(path, strlen(root), 1);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    // What was stored for the path, or below it, before it became a link is reported as deleted.
    expect_string(__wrap_fim_db_get_path, file_path, path);
    will_return(__wrap_fim_db_get_path, FIMDB_ERR);
    snprintf(pattern, sizeof(pattern), "%s\\%%", path);
    expect_fim_db_file_pattern_search(pattern, FIMDB_OK);

    fim_checker(path, &evt_data, NULL, NULL, NULL);

    assert_int_equal(evt_data.type, FIM_DELETE);
}

static void test_fim_checker_event_through_link_long_utf8_name(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    char root[OS_SIZE_256];
    char name[130 * 2 + 1];
    char path[OS_SIZE_1024];
    char pattern[OS_SIZE_1024];
    char debug_msg[OS_SIZE_2048];
    char *p = name;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if (!ExpandEnvironmentStrings("%WINDIR%\\System32\\drivers\\etc", root, sizeof(root))) {
        fail();
    }

    // 130 x "ş": within MAX_PATH characters, beyond 260 bytes once joined to the directory.
    for (int i = 0; i < 130; i++) {
        *p++ = '\xc5';
        *p++ = '\x9f';
    }
    *p = '\0';

    str_lowercase(root);
    snprintf(path, sizeof(path), "%s\\%s", root, name);
    snprintf(debug_msg, sizeof(debug_msg),
             "(6383): Skipping '%s': junctions and symbolic links are not followed.", path);

    expect_w_win_path_has_link(path, strlen(root), 1);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
    expect_string(__wrap_fim_db_get_path, file_path, path);
    will_return(__wrap_fim_db_get_path, FIMDB_ERR);
    // The whole path is searched, not a prefix cut at 260 bytes.
    snprintf(pattern, sizeof(pattern), "%s\\%%", path);
    expect_fim_db_file_pattern_search(pattern, FIMDB_OK);

    fim_checker(path, &evt_data, NULL, NULL, NULL);
}

static void test_fim_checker_event_through_link_report_changes(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    char root[OS_SIZE_256];
    char path[OS_SIZE_256];
    char pattern[OS_SIZE_256];
    char debug_msg[OS_SIZE_512];

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->options |= CHECK_SEECHANGES;

    if (!ExpandEnvironmentStrings("%WINDIR%\\System32\\drivers\\etc", root, sizeof(root))) {
        fail();
    }

    str_lowercase(root);
    snprintf(path, sizeof(path), "%s\\data", root);
    snprintf(debug_msg, sizeof(debug_msg),
             "(6383): Skipping '%s': junctions and symbolic links are not followed.", path);

    // A directory replaced by a junction: it and what was stored below it are reported as deleted.
    expect_w_win_path_has_link(path, strlen(root), 1);
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);
    expect_string(__wrap_fim_db_get_path, file_path, path);
    will_return(__wrap_fim_db_get_path, FIMDB_OK);
    snprintf(pattern, sizeof(pattern), "%s\\%%", path);
    expect_fim_db_file_pattern_search(pattern, FIMDB_OK);

    fim_checker(path, &evt_data, NULL, NULL, NULL);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 3))->options &= ~CHECK_SEECHANGES;
}

static void test_fim_checker_event_through_link_mode_inactive(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    char root[OS_SIZE_256];
    char path[OS_SIZE_256];

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    directory_t *configuration = OSList_GetDataFromIndex(syscheck.directories, 3);
    const int saved_options = configuration->options;

    // Realtime is configured but not active, as when it fell back to scheduled scans.
    configuration->options &= ~REALTIME_ACTIVE;

    if (!ExpandEnvironmentStrings("%WINDIR%\\System32\\drivers\\etc", root, sizeof(root))) {
        fail();
    }

    str_lowercase(root);
    snprintf(path, sizeof(path), "%s\\data", root);

    // The event no longer matches the active mode, so it is dropped before the link check: no delete alerts.
    fim_checker(path, &evt_data, NULL, NULL, NULL);

    configuration->options = saved_options;
}

static void test_fim_checker_event_link_check_failed(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    char root[OS_SIZE_256];
    char path[OS_SIZE_256];
    char warn_msg[OS_SIZE_512];

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    if (!ExpandEnvironmentStrings("%WINDIR%\\System32\\drivers\\etc", root, sizeof(root))) {
        fail();
    }

    str_lowercase(root);
    snprintf(path, sizeof(path), "%s\\private", root);
    snprintf(warn_msg, sizeof(warn_msg),
             "(6988): The change to '%s' was not processed: it could not be checked for junctions or symbolic links "
             "(13): 'Permission denied'.",
             path);

    // A path that cannot be checked is skipped, with a warning, without touching what is stored for it.
    time_t saved_time = time_mock_value;
    expect_w_win_path_has_link_error(path, strlen(root), EACCES);
    time_mock_value = 100000;
    expect_string(__wrap__mwarn, formatted_msg, warn_msg);

    fim_checker(path, &evt_data, NULL, NULL, NULL);

    // Within a minute, the same warning goes to debug level.
    expect_w_win_path_has_link_error(path, strlen(root), EACCES);
    time_mock_value = 100030;
    expect_string(__wrap__mdebug1, formatted_msg, warn_msg);

    fim_checker(path, &evt_data, NULL, NULL, NULL);
    time_mock_value = saved_time;
    errno = 0;
}

static void test_fim_checker_event_missing_dir(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true };
    char root[OS_SIZE_256];
    char path[OS_SIZE_256];

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    directory_t *configuration = OSList_GetDataFromIndex(syscheck.directories, 3);
    const int saved_recursion_level = configuration->recursion_level;

    if (!ExpandEnvironmentStrings("%WINDIR%\\System32\\drivers\\etc", root, sizeof(root))) {
        fail();
    }

    str_lowercase(root);
    snprintf(path, sizeof(path), "%s\\gone\\file.txt", root);

    // A directory on the way is missing: the stored entry is reported as deleted without looking the path up, as
    // the directory could be created as a link meanwhile.
    expect_w_win_path_has_link(path, strlen(root), 2);
    expect_string(__wrap_fim_db_get_path, file_path, path);
    will_return(__wrap_fim_db_get_path, FIMDB_OK);

    configuration->recursion_level = 2;
    fim_checker(path, &evt_data, NULL, NULL, NULL);
    configuration->recursion_level = saved_recursion_level;

    assert_int_equal(evt_data.type, FIM_DELETE);
}

#endif

#ifndef TEST_WINAGENT
static void test_fim_checker_unsupported_path(void **state) {
    const char * PATH = "Unsupported\xFF\x02";
    expect_string(__wrap__mwarn, formatted_msg, "(6955): Ignoring file 'Unsupported\xFF\x02' due to unsupported name (non-UTF8).");

    fim_checker(PATH, NULL, NULL, NULL, NULL);
}
#endif

/* fim_check_db_state */
static void test_fim_check_db_state_normal_to_empty(void **state) {

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);

    fim_check_db_state(syscheck.file_entry_limit, 0, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);
}

static void test_fim_check_db_state_empty_to_empty(void **state) {
    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);

    fim_check_db_state(syscheck.file_entry_limit, 0, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);
}

static void test_fim_check_db_state_empty_to_full(void **state) {
    expect_string(__wrap__mwarn, formatted_msg, "(6926): File database is 100% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":50000,\"alert_type\":\"full\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);

    fim_check_db_state(syscheck.file_entry_limit, 50000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);
}

static void test_fim_check_db_state_full_to_empty(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6036): The file database status returns to normal.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":0,\"alert_type\":\"normal\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);

    fim_check_db_state(syscheck.file_entry_limit, 0, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);
}

static void test_fim_check_db_state_empty_to_90_percentage(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6040): File database is 90% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":46000,\"alert_type\":\"90_percentage\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);

    fim_check_db_state(syscheck.file_entry_limit, 46000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);
}

static void test_fim_check_db_state_90_percentage_to_empty(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6036): The file database status returns to normal.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":0,\"alert_type\":\"normal\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 0, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);
}

static void test_fim_check_db_state_empty_to_80_percentage(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6038): File database is 80% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":41000,\"alert_type\":\"80_percentage\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);

    fim_check_db_state(syscheck.file_entry_limit, 41000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);
}

static void test_fim_check_db_state_80_percentage_to_empty(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6036): The file database status returns to normal.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":0,\"alert_type\":\"normal\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 0, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);
}

static void test_fim_check_db_state_empty_to_normal(void **state) {
    assert_int_equal(_files_db_state, FIM_STATE_DB_EMPTY);

    fim_check_db_state(syscheck.file_entry_limit, 10000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);
}

static void test_fim_check_db_state_normal_to_normal(void **state) {
    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);

    fim_check_db_state(syscheck.file_entry_limit, 20000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);
}

static void test_fim_check_db_state_normal_to_full(void **state) {
    expect_string(__wrap__mwarn, formatted_msg, "(6926): File database is 100% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":50000,\"alert_type\":\"full\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);

    fim_check_db_state(syscheck.file_entry_limit, 50000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);
}

static void test_fim_check_db_state_full_to_normal(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6036): The file database status returns to normal.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":10000,\"alert_type\":\"normal\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);

    fim_check_db_state(syscheck.file_entry_limit, 10000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);
}

static void test_fim_check_db_state_normal_to_90_percentage(void **state) {

    expect_string(__wrap__minfo, formatted_msg, "(6040): File database is 90% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":46000,\"alert_type\":\"90_percentage\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);

    fim_check_db_state(syscheck.file_entry_limit, 46000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);
}

static void test_fim_check_db_state_90_percentage_to_normal(void **state) {

    expect_string(__wrap__minfo, formatted_msg, "(6036): The file database status returns to normal.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":10000,\"alert_type\":\"normal\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 10000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);
}

static void test_fim_check_db_state_normal_to_80_percentage(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6038): File database is 80% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":41000,\"alert_type\":\"80_percentage\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);

    fim_check_db_state(syscheck.file_entry_limit, 41000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);
}

static void test_fim_check_db_state_80_percentage_to_80_percentage(void **state) {
    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 42000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);
}

static void test_fim_check_db_state_80_percentage_to_full(void **state) {
    expect_string(__wrap__mwarn, formatted_msg, "(6926): File database is 100% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":50000,\"alert_type\":\"full\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 50000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);
}

static void test_fim_check_db_state_full_to_80_percentage(void **state) {

    expect_string(__wrap__minfo, formatted_msg, "(6038): File database is 80% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":41000,\"alert_type\":\"80_percentage\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);

    fim_check_db_state(syscheck.file_entry_limit, 41000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);
}

static void test_fim_check_db_state_80_percentage_to_90_percentage(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6040): File database is 90% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":46000,\"alert_type\":\"90_percentage\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 46000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);
}

static void test_fim_check_db_state_90_percentage_to_90_percentage(void **state) {
    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 48000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);
}

static void test_fim_check_db_state_90_percentage_to_full(void **state) {
    expect_string(__wrap__mwarn, formatted_msg, "(6926): File database is 100% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":50000,\"alert_type\":\"full\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 50000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);
}

static void test_fim_check_db_state_full_to_full(void **state) {
    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);

    fim_check_db_state(syscheck.file_entry_limit, 60000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);
}

static void test_fim_check_db_state_full_to_90_percentage(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6040): File database is 90% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":46000,\"alert_type\":\"90_percentage\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_FULL);

    fim_check_db_state(syscheck.file_entry_limit, 46000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);
}

static void test_fim_check_db_state_90_percentage_to_80_percentage(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6038): File database is 80% full.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":41000,\"alert_type\":\"80_percentage\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_90_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 41000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);
}

static void test_fim_check_db_state_80_percentage_to_normal(void **state) {
    expect_string(__wrap__minfo, formatted_msg, "(6036): The file database status returns to normal.");
    expect_string(__wrap_send_log_msg, msg, "wazuh: FIM DB: {\"fim_db_table\":\"file_entry\",\"file_limit\":50000,\"file_count\":10000,\"alert_type\":\"normal\"}");
    will_return(__wrap_send_log_msg, 1);

    assert_int_equal(_files_db_state, FIM_STATE_DB_80_PERCENTAGE);

    fim_check_db_state(syscheck.file_entry_limit, 10000, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);
}

static void test_fim_check_db_state_nodes_count_database_error(void **state) {
    expect_string(__wrap__mwarn, formatted_msg, "(6948): Unable to get the number of entries in database.");

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);

    fim_check_db_state(syscheck.file_entry_limit, -1, &_files_db_state, FIMDB_FILE_TABLE_NAME);

    assert_int_equal(_files_db_state, FIM_STATE_DB_NORMAL);
}

/* fim_directory */
static void test_fim_directory(void **state) {
    fim_data_t *fim_data = *state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    int ret;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    strcpy(fim_data->entry->d_name, "test");

#ifdef TEST_WINAGENT
    expect_memory(wrap_FindFirstFile, lpFileName, L"test\\*", (wcslen(L"test\\*") + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, "test");
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_NORMAL);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, NULL);
    will_return(wrap_FindNextFile, (BOOL)0);
    will_return(wrap_FindNextFile, ERROR_NO_MORE_FILES);
#else
    will_return(__wrap_opendir, 1);
    will_return(__wrap_readdir, fim_data->entry);
    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);
#endif

#ifndef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'test/test'");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'test\\test'");
#endif

    ret = fim_directory("test", &evt_data, NULL, NULL, NULL);

    assert_int_equal(ret, 0);
}

#ifdef TEST_WINAGENT
// Regression test for issue #34878: an entry whose name has characters outside
// the process ANSI code page (Turkish) must be enumerated wide and reported as
// UTF-8, lowercasing ASCII only and preserving the non-ASCII bytes.
static void test_fim_directory_non_ascii_name(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    int ret;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_memory(wrap_FindFirstFile, lpFileName, L"test\\*", (wcslen(L"test\\*") + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, "A" "\xc4\x9e" ".txt");   // "AĞ.txt" in UTF-8 (Ğ = U+011E, uppercase)
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_NORMAL);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, NULL);
    will_return(wrap_FindNextFile, (BOOL)0);
    will_return(wrap_FindNextFile, ERROR_NO_MORE_FILES);

    // 'A' is lowercased to 'a' (ASCII); the non-ASCII uppercase 'Ğ' (0xc4 0x9e) is
    // preserved byte for byte. A Unicode case fold (the removed LCMapStringW) would
    // lowercase it to 'ğ', so this assertion fails if that regression returns.
    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6319): No configuration found for (file):'test\\a" "\xc4\x9e" ".txt'");

    ret = fim_directory("test", &evt_data, NULL, NULL, NULL);
    assert_int_equal(ret, 0);
}

#ifndef IO_REPARSE_TAG_MOUNT_POINT
#define IO_REPARSE_TAG_MOUNT_POINT 0xA0000003L
#endif
#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK 0xA000000CL
#endif
#ifndef IO_REPARSE_TAG_CLOUD
#define IO_REPARSE_TAG_CLOUD 0x9000001AL
#endif

static void expect_find_next_entry(const char *name, DWORD attrs, DWORD tag) {
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, name);
    will_return(wrap_FindNextFile, attrs);
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        will_return(wrap_FindNextFile, tag);
    }
    will_return(wrap_FindNextFile, (BOOL)1);
}

static void test_fim_directory_link_not_followed(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    int ret;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_memory(wrap_FindFirstFile, lpFileName, L"test\\*", (wcslen(L"test\\*") + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, "LNK");
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT);
    will_return(wrap_FindFirstFile, IO_REPARSE_TAG_MOUNT_POINT);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_find_next_entry("link.txt", FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK);
    expect_find_next_entry("cloud.txt", FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_CLOUD);
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, NULL);
    will_return(wrap_FindNextFile, (BOOL)0);
    will_return(wrap_FindNextFile, ERROR_NO_MORE_FILES);

    // The junction and the symbolic link are not walked into; the cloud placeholder is.
    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6383): Skipping 'test\\lnk': junctions and symbolic links are not followed.");
    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6383): Skipping 'test\\link.txt': junctions and symbolic links are not followed.");
    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'test\\cloud.txt'");

    ret = fim_directory("test", &evt_data, NULL, NULL, NULL);
    assert_int_equal(ret, 0);
}

static void expect_listing(const wchar_t *pattern, const char *first, DWORD attributes) {
    expect_memory(wrap_FindFirstFile, lpFileName, pattern, (wcslen(pattern) + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, first);
    will_return(wrap_FindFirstFile, attributes);
    will_return(wrap_FindFirstFile, (HANDLE)1);
}

static void expect_listing_end(void) {
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, NULL);
    will_return(wrap_FindNextFile, (BOOL)0);
    will_return(wrap_FindNextFile, ERROR_NO_MORE_FILES);
}

static void test_fim_directory_checked(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // Once the listing is open, the path below the monitored directory is checked again and the identity of the
    // directory itself is taken, then it is listed. "." and ".." are not checked against it.
    expect_listing(L"c:\\mon\\a\\sub\\*", ".", FILE_ATTRIBUTE_DIRECTORY);
    expect_w_win_path_has_link("c:\\mon\\a\\sub", strlen("c:\\mon"), 0);
    expect_w_win_dir_id("c:\\mon\\a\\sub", 7, false);
    expect_find_next_entry("..", FILE_ATTRIBUTE_DIRECTORY, 0);
    expect_listing_end();

    ret = fim_directory("c:\\mon\\a\\sub", &evt_data, &configuration, NULL, NULL);
    assert_int_equal(ret, 0);
}

static void test_fim_directory_became_link(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // Replaced by a junction, or turned into one in place, after its parent was listed: the listing may be the
    // junction's target, so it is dropped before any entry is read.
    expect_listing(L"c:\\mon\\sub\\*", "entry.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link("c:\\mon\\sub", strlen("c:\\mon"), 1);
    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6383): Skipping 'c:\\mon\\sub': junctions and symbolic links are not followed.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, 0);
}

static void test_fim_directory_moved(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // A directory above it is gone, and could be created again as a link: the listing is dropped before any entry
    // is read.
    expect_listing(L"c:\\mon\\a\\sub\\*", "entry.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link("c:\\mon\\a\\sub", strlen("c:\\mon"), 2);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "(6384): Directory 'c:\\mon\\a\\sub' was moved or replaced: its remaining entries are not "
                  "checked.");

    ret = fim_directory("c:\\mon\\a\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, OS_INVALID);
}

static void test_fim_directory_moved_before_id(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // Gone between the check and the lookup of its identity.
    expect_listing(L"c:\\mon\\sub\\*", "entry.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link("c:\\mon\\sub", strlen("c:\\mon"), 0);
    expect_w_win_dir_id_error("c:\\mon\\sub", ENOENT);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "(6384): Directory 'c:\\mon\\sub' was moved or replaced: its remaining entries are not "
                  "checked.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, OS_INVALID);

    // Replaced by a file.
    expect_listing(L"c:\\mon\\sub\\*", "entry.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link("c:\\mon\\sub", strlen("c:\\mon"), 0);
    expect_w_win_dir_id_error("c:\\mon\\sub", ENOTDIR);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "(6384): Directory 'c:\\mon\\sub' was moved or replaced: its remaining entries are not "
                  "checked.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, OS_INVALID);
    errno = 0;
}

static void test_fim_directory_id_failed(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // Its identity cannot be taken: skipped as one that cannot be checked.
    expect_listing(L"c:\\mon\\sub\\*", "file.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link("c:\\mon\\sub", strlen("c:\\mon"), 0);
    expect_w_win_dir_id_error("c:\\mon\\sub", EACCES);
    expect_string(__wrap__mwarn, formatted_msg,
                  "(6986): Directory 'c:\\mon\\sub' was not scanned, or only in part: it could not be checked for junctions or "
                  "symbolic links (13): 'Permission denied'.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, OS_INVALID);
    errno = 0;
}

static void test_fim_directory_replaced_while_listed(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // Before each entry, the path must still lead to the directory being listed. Here it does for the first entry,
    // and not for the second one (renamed, with a junction created at its path): the listing stops there.
    expect_listing(L"c:\\mon\\sub\\*", ".", FILE_ATTRIBUTE_DIRECTORY);
    expect_w_win_path_has_link("c:\\mon\\sub", strlen("c:\\mon"), 0);
    expect_w_win_dir_id("c:\\mon\\sub", 7, false);
    expect_find_next_entry("j", FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT);
    expect_w_win_dir_id("c:\\mon\\sub", 7, false);
    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6383): Skipping 'c:\\mon\\sub\\j': junctions and symbolic links are not followed.");
    expect_find_next_entry("entry.txt", FILE_ATTRIBUTE_NORMAL, 0);
    expect_w_win_dir_id("c:\\mon\\sub", 8, false);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "(6384): Directory 'c:\\mon\\sub' was moved or replaced: its remaining entries are not "
                  "checked.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, 0);
}

static void test_fim_directory_converted_while_listed(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // Emptied and turned into a junction in place: the same directory, now with a reparse point.
    expect_listing(L"c:\\mon\\sub\\*", "entry.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link("c:\\mon\\sub", strlen("c:\\mon"), 0);
    expect_w_win_dir_id("c:\\mon\\sub", 7, false);
    expect_w_win_dir_id("c:\\mon\\sub", 7, true);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "(6384): Directory 'c:\\mon\\sub' was moved or replaced: its remaining entries are not "
                  "checked.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, 0);
}

static void test_fim_directory_third_party_dir_tag(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // A directory with a third-party reparse tag is not walked into, even without the name surrogate bit.
    expect_listing(L"c:\\mon\\*", ".", FILE_ATTRIBUTE_DIRECTORY);
    expect_find_next_entry("filter", FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, 0x00001234);
    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6383): Skipping 'c:\\mon\\filter': junctions and symbolic links are not followed.");
    expect_listing_end();

    ret = fim_directory("c:\\mon", &evt_data, &configuration, NULL, NULL);
    assert_int_equal(ret, 0);
}

static void test_fim_directory_check_failed_while_listed(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // Gone while it is listed: the listing stops, as for a directory moved or replaced.
    expect_listing(L"c:\\mon\\sub\\*", "entry.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link("c:\\mon\\sub", strlen("c:\\mon"), 0);
    expect_w_win_dir_id("c:\\mon\\sub", 7, false);
    expect_w_win_dir_id_error("c:\\mon\\sub", ENOENT);
    expect_string(__wrap__mdebug1, formatted_msg,
                  "(6384): Directory 'c:\\mon\\sub' was moved or replaced: its remaining entries are not "
                  "checked.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, 0);

    // Its identity cannot be taken again for another reason: the listing stops too, with the warning given when it
    // cannot be checked before the listing, so the entries reported as deleted are not left to a debug line.
    expect_listing(L"c:\\mon\\sub\\*", "entry.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link("c:\\mon\\sub", strlen("c:\\mon"), 0);
    expect_w_win_dir_id("c:\\mon\\sub", 7, false);
    expect_w_win_dir_id_error("c:\\mon\\sub", EMFILE);
    expect_string(__wrap__mwarn, formatted_msg,
                  "(6986): Directory 'c:\\mon\\sub' was not scanned, or only in part: it could not be checked for junctions or "
                  "symbolic links (24): 'Too many open files'.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, 0);
    errno = 0;
}

static void test_fim_directory_check_failed(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    expect_listing(L"c:\\mon\\sub\\*", "file.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link_error("c:\\mon\\sub", strlen("c:\\mon"), EACCES);
    expect_string(__wrap__mwarn, formatted_msg,
                  "(6986): Directory 'c:\\mon\\sub' was not scanned, or only in part: it could not be checked for junctions or "
                  "symbolic links (13): 'Permission denied'.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, NULL, NULL);
    assert_int_equal(ret, OS_INVALID);
    errno = 0;
}

static void test_fim_directory_check_failed_scan(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // During a scan too: its entries are not synced, so the scan reports them as deleted, as for a directory it
    // cannot open.
    expect_listing(L"c:\\mon\\sub\\*", "file.txt", FILE_ATTRIBUTE_NORMAL);
    expect_w_win_path_has_link_error("c:\\mon\\sub", strlen("c:\\mon"), EACCES);
    expect_string(__wrap__mwarn, formatted_msg,
                  "(6986): Directory 'c:\\mon\\sub' was not scanned, or only in part: it could not be checked for junctions or "
                  "symbolic links (13): 'Permission denied'.");

    ret = fim_directory("c:\\mon\\sub", &evt_data, &configuration, (TXN_HANDLE)1, NULL);
    assert_int_equal(ret, OS_INVALID);
    errno = 0;
}

static void test_fim_directory_root_not_checked(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_SCHEDULED, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    directory_t configuration = { .path = "c:\\mon" };
    int ret;

    // The monitored directory itself may be a link.
    expect_listing(L"c:\\mon\\*", ".", FILE_ATTRIBUTE_DIRECTORY);
    expect_listing_end();

    ret = fim_directory("c:\\mon", &evt_data, &configuration, NULL, NULL);
    assert_int_equal(ret, 0);
}

static void test_fim_directory_long_non_ascii_name(void **state) {
    (void) state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    char name[130 * 2 + 5];
    char dir[131];
    char msg[OS_SIZE_2048];
    char *p = name;

    // 130 x "ş" + ".txt": 134 characters, 264 UTF-8 bytes.
    for (int i = 0; i < 130; i++) {
        *p++ = '\xc5';
        *p++ = '\x9f';
    }
    strcpy(p, ".txt");
    memset(dir, 'd', sizeof(dir) - 1);
    dir[sizeof(dir) - 1] = '\0';

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    // Within MAX_PATH characters: scanned even though it exceeds 260 bytes.
    expect_any(wrap_FindFirstFile, lpFileName);
    will_return(wrap_FindFirstFile, name);
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_NORMAL);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_listing_end();

    snprintf(msg, sizeof(msg), "(6319): No configuration found for (file):'test\\%s'", name);
    expect_string(__wrap__mdebug2, formatted_msg, msg);

    assert_int_equal(fim_directory("test", &evt_data, NULL, NULL, NULL), 0);

    // Under a 130-character directory the path exceeds MAX_PATH characters.
    expect_any(wrap_FindFirstFile, lpFileName);
    will_return(wrap_FindFirstFile, name);
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_NORMAL);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_listing_end();

    snprintf(msg, sizeof(msg), "(6720): The path '%s\\%s' is too long. The maximum length is 260 characters.", dir, name);
    expect_string(__wrap__mwarn, formatted_msg, msg);

    assert_int_equal(fim_directory(dir, &evt_data, NULL, NULL, NULL), 0);
}
#endif

static void test_fim_directory_ignore(void **state) {
    fim_data_t *fim_data = *state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .w_evt = NULL, .report_event = true, .type = FIM_MODIFICATION };
    int ret;

    strcpy(fim_data->entry->d_name, ".");

#ifdef TEST_WINAGENT
    expect_memory(wrap_FindFirstFile, lpFileName, L".\\*", (wcslen(L".\\*") + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, ".");
    will_return(wrap_FindFirstFile, FILE_ATTRIBUTE_NORMAL);
    will_return(wrap_FindFirstFile, (HANDLE)1);
    expect_value(wrap_FindNextFile, hFindFile, (HANDLE)1);
    will_return(wrap_FindNextFile, NULL);
    will_return(wrap_FindNextFile, (BOOL)0);
    will_return(wrap_FindNextFile, ERROR_NO_MORE_FILES);
#else
    will_return(__wrap_opendir, 1);
    will_return(__wrap_readdir, fim_data->entry);
    will_return(__wrap_readdir, NULL);
    will_return(__wrap_closedir, 0);
#endif

    ret = fim_directory(".", &evt_data, NULL, NULL, NULL);

    assert_int_equal(ret, 0);
}

static void test_fim_directory_nodir(void **state) {
    int ret;

    expect_string(__wrap__merror, formatted_msg, "(1105): Attempted to use null string.");

    ret = fim_directory(NULL, NULL, NULL, NULL, NULL);

    assert_int_equal(ret, OS_INVALID);
}

static void test_fim_directory_opendir_error(void **state) {
    int ret;

#ifdef TEST_WINAGENT
    expect_memory(wrap_FindFirstFile, lpFileName, L"test\\*", (wcslen(L"test\\*") + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFile, NULL);
    will_return(wrap_FindFirstFile, INVALID_HANDLE_VALUE);
    will_return(wrap_FindFirstFile, ERROR_ACCESS_DENIED);
    will_return(__wrap_win_strerror, "Permission denied");
#else
    will_return(__wrap_opendir, 0);
#endif

    expect_string(__wrap__mwarn, formatted_msg, "(6922): Cannot open 'test': Permission denied");

    errno = EACCES;

    ret = fim_directory("test", NULL, NULL, NULL, NULL);

    errno = 0;

    assert_int_equal(ret, OS_INVALID);
}

/* fim_get_data */
static void test_fim_get_data(void **state) {
    fim_data_t *fim_data = *state;
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_MTIME | CHECK_OWNER | CHECK_GROUP |
                                             CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM };
    struct stat statbuf = { .st_mode = S_IFREG | 00444,
                            .st_size = 1000,
                            .st_uid = 0,
                            .st_gid = 0,
                            .st_ino = 1234,
                            .st_dev = 2345,
                            .st_mtime = 3456 };

    expect_get_data(strdup("user"), strdup("group"), "test", 1);
    fim_data->local_data = fim_get_data("test", &configuration, &statbuf);

#ifndef TEST_WINAGENT
    assert_string_equal(fim_data->local_data->permissions, "r--r--r--");
#else
    assert_string_equal(fim_data->local_data->permissions, "{}");
    assert_non_null(fim_data->local_data->perm_json);
#endif
    assert_string_equal(fim_data->local_data->hash_md5, "d41d8cd98f00b204e9800998ecf8427e");
    assert_string_equal(fim_data->local_data->hash_sha1, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_string_equal(fim_data->local_data->hash_sha256, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
}

static void test_fim_get_data_no_hashes(void **state) {
    fim_data_t *fim_data = *state;
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_MTIME | CHECK_OWNER | CHECK_GROUP };
    struct stat statbuf = { .st_mode = S_IFREG | 00444,
                            .st_size = 1000,
                            .st_uid = 0,
                            .st_gid = 0,
                            .st_ino = 1234,
                            .st_dev = 2345,
                            .st_mtime = 3456 };

    expect_get_data(strdup("user"), strdup("group"), "test", 0);

    fim_data->local_data = fim_get_data("test", &configuration, &statbuf);

#ifndef TEST_WINAGENT
    assert_string_equal(fim_data->local_data->permissions, "r--r--r--");
#else
    assert_string_equal(fim_data->local_data->permissions, "{}");
    assert_non_null(fim_data->local_data->perm_json);
#endif
    assert_string_equal(fim_data->local_data->hash_md5, "");
    assert_string_equal(fim_data->local_data->hash_sha1, "");
    assert_string_equal(fim_data->local_data->hash_sha256, "");
}

static void test_fim_get_data_hash_error(void **state) {
    fim_data_t *fim_data = *state;
    directory_t configuration = { .options = CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM | CHECK_MTIME |
                          CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP };
    struct stat statbuf = { .st_mode = S_IFREG | 00444,
                            .st_size = 1000,
                            .st_uid = 0,
                            .st_gid = 0,
                            .st_ino = 1234,
                            .st_dev = 2345,
                            .st_mtime = 3456 };

    expect_get_data(strdup("user"), strdup("group"), "test", 0);

    expect_string(__wrap_OS_MD5_SHA1_SHA256_File, fname, "test");

    expect_string(__wrap_OS_MD5_SHA1_SHA256_File, md5output, "d41d8cd98f00b204e9800998ecf8427e");
    expect_string(__wrap_OS_MD5_SHA1_SHA256_File, sha1output, "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    expect_string(__wrap_OS_MD5_SHA1_SHA256_File, sha256output, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect_value(__wrap_OS_MD5_SHA1_SHA256_File, mode, OS_BINARY);
    expect_value(__wrap_OS_MD5_SHA1_SHA256_File, max_size, 0x400);
    will_return(__wrap_OS_MD5_SHA1_SHA256_File, -1);

    expect_string(__wrap__mdebug1, formatted_msg, "(6324): Couldn't generate hashes for 'test'");

    fim_data->local_data = fim_get_data("test", &configuration, &statbuf);

    assert_null(fim_data->local_data);
}

#ifdef TEST_WINAGENT
static void test_fim_get_data_fail_to_get_file_premissions(void **state) {
    fim_data_t *fim_data = *state;
    directory_t configuration = { .options = CHECK_SIZE | CHECK_PERM | CHECK_MTIME | CHECK_OWNER | CHECK_GROUP |
                                             CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM };
    struct stat statbuf = DEFAULT_STATBUF;

    expect_string(__wrap__mdebug1, formatted_msg, "(6325): It was not possible to extract the permissions of 'test'. Error: 5");

    expect_string(__wrap_w_get_file_permissions, file_path, "test");
    will_return(__wrap_w_get_file_permissions, NULL);
    will_return(__wrap_w_get_file_permissions, ERROR_ACCESS_DENIED);


    fim_data->local_data = fim_get_data("test", &configuration, &statbuf);

    assert_null(fim_data->local_data);
}
#endif

static void test_fim_realtime_event_file_exists(void **state) {
    struct stat buf = { .st_mode = 0 };

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

#ifndef TEST_WINAGENT
    expect_string(__wrap_lstat, filename, "/test");
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, 0);
#else
    expect_string(__wrap_utf8_stat64, pathname, "/test");
    will_return(__wrap_utf8_stat64, &buf);
    will_return(__wrap_utf8_stat64, 0);
#endif

    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'/test'");

    fim_realtime_event("/test");
}

static void test_fim_realtime_event_file_missing(void **state) {

    struct stat stat_buf = { .st_mode = 0 };
    char mdebug_msg[70];

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

#ifdef TEST_WINAGENT
    char *path = "C:\\a\\random\\path";
#else
    char *path = "/a/random/path";
#endif
    char buff[OS_SIZE_128] = {0};
    snprintf(buff, OS_SIZE_128, "%s%c%%", path, PATH_SEP);
    sprintf(mdebug_msg, FIM_CONFIGURATION_NOTFOUND, "file", path);
#ifndef TEST_WINAGENT
    expect_string(__wrap_lstat, filename, path);
    will_return(__wrap_lstat, &stat_buf);
    will_return(__wrap_lstat, -1);
#else
    expect_string(__wrap_utf8_stat64, pathname, path);
    will_return(__wrap_utf8_stat64, &stat_buf);
    will_return(__wrap_utf8_stat64, -1);
#endif
    errno = ENOENT;

    expect_string(__wrap__mdebug2, formatted_msg, mdebug_msg);

    fim_realtime_event(path);
    errno = 0;
}

static void test_fim_whodata_event_file_exists(void **state) {

    fim_data_t *fim_data = *state;
    struct stat buf = { .st_mode = 0 };

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

#ifndef TEST_WINAGENT
    expect_string(__wrap_lstat, filename, fim_data->w_evt->path);
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, 0);
#else
    expect_string(__wrap_utf8_stat64, pathname, fim_data->w_evt->path);
    will_return(__wrap_utf8_stat64, &buf);
    will_return(__wrap_utf8_stat64, 0);
#endif

    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'./test/test.file'");

    fim_whodata_event(fim_data->w_evt);
}

static void test_fim_whodata_event_file_missing(void **state) {
    fim_data_t *fim_data = *state;
    struct stat buf = { .st_mode = 0 };

    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#ifndef TEST_WINAGENT
    expect_string(__wrap_lstat, filename, fim_data->w_evt->path);
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, -1);
#else
    expect_string(__wrap_utf8_stat64, pathname, fim_data->w_evt->path);
    will_return(__wrap_utf8_stat64, &buf);
    will_return(__wrap_utf8_stat64, -1);
#endif
    errno = ENOENT;

#ifndef TEST_WINAGENT
    expect_fim_db_file_inode_search(606060, 12345678, FIMDB_OK);
#endif
    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'./test/test.file'");
    fim_whodata_event(fim_data->w_evt);
    errno = 0;
}

/* fim_process_missing_entry */

static void test_fim_process_missing_entry_null_configuration(void **state) {
#ifdef TEST_WINAGENT
    char *path = "C:\\a\\random\\path";
#else
    char *path = "/a/random/path";
#endif

    char buff[OS_SIZE_128] = {0};
    snprintf(buff, OS_SIZE_128, "%s%c%%", path, PATH_SEP);
    char debug_msg[70];
    sprintf(debug_msg,"(6319): No configuration found for (file):'%s'", path);

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif
    expect_string(__wrap__mdebug2, formatted_msg, debug_msg);

    fim_process_missing_entry(path, FIM_REALTIME, NULL);
}

static void test_fim_process_missing_entry_data_exists(void **state) {
    fim_data_t *fim_data = (fim_data_t*) *state;
    free(fim_data->w_evt->path);
#ifdef TEST_WINAGENT
    char *aux_path = "%WINDIR%\\SysNative\\drivers\\etc";
    char path[OS_MAXSTR];

    if(!ExpandEnvironmentStrings(aux_path, path, OS_MAXSTR))
        fail();

    str_lowercase(path);
    fim_data->w_evt->path = strdup(path);
#else
    fim_data->w_evt->path = strdup("/media/test.txt");
#endif

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_string(__wrap_fim_db_get_path, file_path, fim_data->w_evt->path);
    will_return(__wrap_fim_db_get_path, FIMDB_OK);

#ifndef TEST_WINAGENT
    fim_process_missing_entry(fim_data->w_evt->path, FIM_REALTIME, fim_data->w_evt);
#else
    fim_process_missing_entry(fim_data->w_evt->path, FIM_SCHEDULED, fim_data->w_evt);
#endif
}

void test_fim_process_missing_entry_whodata_disabled(void **state){
    fim_data_t *fim_data = (fim_data_t*) *state;
    free(fim_data->w_evt->path);
#ifdef TEST_WINAGENT
    char *aux_path = "%WINDIR%\\SysNative\\drivers\\etc";
    char path[OS_MAXSTR];

    if(!ExpandEnvironmentStrings(aux_path, path, OS_MAXSTR))
        fail();

    str_lowercase(path);
    fim_data->w_evt->path = strdup(path);
#else
    fim_data->w_evt->path = strdup("/media/test.txt");
#endif

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    fim_process_missing_entry(fim_data->w_evt->path, FIM_WHODATA, fim_data->w_evt);
}

void test_fim_process_missing_entry(void **state){
    fim_data_t *fim_data = (fim_data_t*) *state;
    free(fim_data->w_evt->path);
#ifdef TEST_WINAGENT
    char *aux_path = "%WINDIR%\\SysNative\\drivers\\etc";
    char path[OS_MAXSTR];

    if(!ExpandEnvironmentStrings(aux_path, path, OS_MAXSTR))
        fail();

    str_lowercase(path);
    fim_data->w_evt->path = strdup(path);
#else
    fim_data->w_evt->path = strdup("/etc/test.txt");
#endif

    char pattern[PATH_MAX] = {0};
    snprintf(pattern, PATH_MAX, "%s%c%%", fim_data->w_evt->path, PATH_SEP);

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_string(__wrap_fim_db_get_path, file_path, fim_data->w_evt->path);
    will_return(__wrap_fim_db_get_path, FIMDB_ERR);
    expect_string(__wrap_fim_db_file_pattern_search, pattern, pattern);
    will_return(__wrap_fim_db_file_pattern_search, FIMDB_OK);

#ifndef TEST_WINAGENT
    fim_process_missing_entry(fim_data->w_evt->path, FIM_WHODATA, fim_data->w_evt);
#else
    fim_process_missing_entry(fim_data->w_evt->path, FIM_SCHEDULED, fim_data->w_evt);
#endif
}

#ifdef TEST_WINAGENT
typedef struct {
    OSList *saved_directories;
    directory_t *mon;
} link_entry_data_t;

static void ignore_list_lock_calls(void) {
    ignore_function_calls(__wrap_pthread_rwlock_wrlock);
    ignore_function_calls(__wrap_pthread_rwlock_rdlock);
    ignore_function_calls(__wrap_pthread_rwlock_unlock);
    ignore_function_calls(__wrap_pthread_mutex_lock);
    ignore_function_calls(__wrap_pthread_mutex_unlock);
}

// Monitors "c:\mon" alone. The teardown puts the configured directories back, also when the test fails.
static int setup_link_entry_directories(void **state) {
    link_entry_data_t *data = calloc(1, sizeof(link_entry_data_t));
    OSList *directories;

    if (data == NULL) {
        return -1;
    }

    ignore_list_lock_calls();

    directories = OSList_Create();
    if (directories == NULL) {
        free(data);
        return -1;
    }
    OSList_SetFreeDataPointer(directories, (void (*)(void *))free_directory);

    data->mon = fim_create_directory("c:\\mon", 0, NULL, 512, NULL, 1024, 0);
    OSList_InsertData(directories, NULL, data->mon);

    data->saved_directories = syscheck.directories;
    syscheck.directories = directories;

    *state = data;
    return 0;
}

static int teardown_link_entry_directories(void **state) {
    link_entry_data_t *data = *state;

    ignore_list_lock_calls();

    OSList_Destroy(syscheck.directories);
    syscheck.directories = data->saved_directories;
    free(data);
    *state = NULL;

    return 0;
}

static void test_fim_db_remove_link_entry(void **state) {
    link_entry_data_t *data = *state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true, .type = FIM_DELETE };
    char *file = "c:\\mon\\j\\file";
    callback_ctx ctx = { .event = &evt_data, .config = data->mon, .path = "c:\\mon\\j" };

    ignore_list_lock_calls();

    // An entry of the same monitored directory is reported as deleted.
    expect_string(__wrap_fim_db_get_path, file_path, file);
    will_return(__wrap_fim_db_get_path, FIMDB_OK);

    fim_db_remove_link_entry(file, &ctx);
}

static void test_fim_db_remove_link_entry_case(void **state) {
    link_entry_data_t *data = *state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true, .type = FIM_DELETE };
    char *file = "c:\\mon\\j\\file";
    callback_ctx ctx = { .event = &evt_data, .config = data->mon, .path = "C:\\Mon\\J" };

    ignore_list_lock_calls();

    // Windows paths compare without case.
    expect_string(__wrap_fim_db_get_path, file_path, file);
    will_return(__wrap_fim_db_get_path, FIMDB_OK);

    fim_db_remove_link_entry(file, &ctx);
}

static void test_fim_db_remove_link_entry_similar_name(void **state) {
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true, .type = FIM_DELETE };
    directory_t mon = { .path = "c:\\mon" };
    callback_ctx ctx = { .event = &evt_data, .config = &mon, .path = "c:\\mon\\my_dir" };

    // A name that only starts with the link's one is not below it. The search does not return it; the callback
    // does not report it either.
    fim_db_remove_link_entry("c:\\mon\\my_dirx\\file.txt", &ctx);
}

static void test_fim_db_remove_link_entry_nested_config(void **state) {
    link_entry_data_t *data = *state;
    event_data_t evt_data = { .mode = FIM_REALTIME, .report_event = true, .type = FIM_DELETE };
    callback_ctx ctx = { .event = &evt_data, .config = data->mon, .path = "c:\\mon\\j" };

    ignore_list_lock_calls();

    // The teardown frees it with the list.
    directory_t *nested = fim_create_directory("c:\\mon\\j\\sub", 0, NULL, 512, NULL, 1024, 0);
    OSList_InsertData(syscheck.directories, NULL, nested);

    // A directory configured on its own behind the link keeps its entries: nothing is looked up or reported.
    fim_db_remove_link_entry("c:\\mon\\j\\sub\\file", &ctx);
}
#endif

void test_fim_diff_folder_size(void **state) {
    (void) state;
    char *diff_local;

    diff_local = (char *)calloc(strlen(DIFF_DIR) + strlen("/local") + 1, sizeof(char));

    snprintf(diff_local, strlen(DIFF_DIR) + strlen("/local") + 1, "%s/local", DIFF_DIR);

    expect_string(__wrap_IsDir, file, diff_local);
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, diff_local);
    will_return(__wrap_DirSize, 20 * 1024);

    fim_diff_folder_size();

    assert_int_equal(syscheck.diff_folder_size, 20);

    if (diff_local) {
        free(diff_local);
    }
}

static void test_update_wildcards_config() {
    char **paths;
#ifndef TEST_WINAGENT
    char wildcard1[20] = "/testdir?";
    char wildcard2[20] = "/*/path";
    char resolvedpath1[20] = "/testdir1";
    char resolvedpath2[20] = "/testdir2";
#else
    char wildcard1[20] = "c:\\testdir?";
    char wildcard2[20] = "c:\\*\\path";
    char resolvedpath1[20] = "c:\\testdir1";
    char resolvedpath2[20] = "c:\\testdir2";
#endif
    os_calloc(3, sizeof(char *), paths);
    os_strdup(resolvedpath1, paths[0]);
    os_strdup(resolvedpath2, paths[1]);

    expect_string(__wrap__mdebug2, formatted_msg, FIM_WILDCARDS_UPDATE_START);
    expect_string(__wrap__mdebug2, formatted_msg, FIM_WILDCARDS_UPDATE_FINALIZE);

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    expect_string(__wrap_expand_wildcards, path, wildcard1);
    will_return(__wrap_expand_wildcards, paths);
    expect_string(__wrap_expand_wildcards, path, wildcard2);
    will_return(__wrap_expand_wildcards, NULL);

#ifndef WIN32
    expect_string_count(__wrap_realpath, path, wildcard1, 2);
    will_return_count(__wrap_realpath, NULL, 2);
#endif

    update_wildcards_config();

    // Filled config
    directory_t *directory0 = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 0);
    assert_string_equal(directory0->path, resolvedpath1);
    directory_t *directory1 = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1);
    assert_string_equal(directory1->path, resolvedpath2);
}

static void test_update_wildcards_config_remove_config() {
#ifndef TEST_WINAGENT
    char wildcard1[20] = "/testdir?";
    char wildcard2[20] = "/*/path";
    char resolvedpath1[20] = "/testdir1";
    char resolvedpath2[20] = "/testdir2";
    char pattern1[20] = "/testdir1/%";
    char pattern2[20] = "/testdir2/%";
#else
    char wildcard1[20] = "c:\\testdir?";
    char wildcard2[20] = "c:\\*\\path";
    char resolvedpath1[20] = "c:\\testdir1";
    char resolvedpath2[20] = "c:\\testdir2";
    char pattern1[20] = "c:\\testdir1\\%";
    char pattern2[20] = "c:\\testdir2\\%";
#endif

    char error_msg[OS_MAXSTR];
    char error_msg2[OS_MAXSTR];

    snprintf(error_msg, OS_MAXSTR, FIM_WILDCARDS_REMOVE_DIRECTORY, resolvedpath1);
    snprintf(error_msg2, OS_MAXSTR, FIM_WILDCARDS_REMOVE_DIRECTORY, resolvedpath2);

    expect_string(__wrap__mdebug2, formatted_msg, FIM_WILDCARDS_UPDATE_START);
    expect_string(__wrap__mdebug2, formatted_msg, error_msg2);
    expect_string(__wrap__mdebug2, formatted_msg, error_msg);
    expect_string(__wrap__mdebug2, formatted_msg, FIM_WILDCARDS_UPDATE_FINALIZE);

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);

    expect_string(__wrap_expand_wildcards, path, wildcard1);
    will_return(__wrap_expand_wildcards, NULL);
    expect_string(__wrap_expand_wildcards, path, wildcard2);
    will_return(__wrap_expand_wildcards, NULL);
#ifndef TEST_WINAGENT
    expect_string(__wrap_remove_audit_rule_syscheck, path, resolvedpath1);
    expect_string(__wrap_remove_audit_rule_syscheck, path, resolvedpath2);

#endif

    // Remove configuration loop
    expect_string(__wrap_fim_db_get_path, file_path, resolvedpath2);
    will_return(__wrap_fim_db_get_path, FIMDB_ERR);

    expect_string(__wrap_fim_db_get_path, file_path, resolvedpath1);
    will_return(__wrap_fim_db_get_path, FIMDB_ERR);

    expect_string(__wrap_fim_db_file_pattern_search, pattern, pattern2);
    will_return(__wrap_fim_db_file_pattern_search, FIMDB_OK);

    expect_string(__wrap_fim_db_file_pattern_search, pattern, pattern1);
    will_return(__wrap_fim_db_file_pattern_search, FIMDB_OK);
    update_wildcards_config();

    // Empty config
    directory_t *directory0 = (directory_t *)OSList_GetDataFromIndex(syscheck.directories, 0);
    assert_null(directory0);
}

static void test_update_wildcards_config_list_null() {
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    if (syscheck.wildcards) {
        OSList_Destroy(syscheck.wildcards);
        syscheck.wildcards = NULL;
    }
    update_wildcards_config();
}

static void test_transaction_callback_add(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    char *path = "/etc/a_test_file.txt";
#else
    char *path = "c:\\windows\\a_test_file.txt";
#endif

    callback_ctx *txn_context = data->txn_context;
    fim_entry entry = {.type = FIM_TYPE_FILE, .file_entry.path = path, .file_entry.data=&DEFAULT_FILE_DATA};
    cJSON *result = cJSON_Parse("{\"attributes\":\"\",\"checksum\":\"d0e2e27875639745261c5d1365eb6c9fb7319247\",\"device\":64768,\"gid\":0,\"group_\":\"root\",\"hash_md5\":\"d41d8cd98f00b204e9800998ecf8427e\",\"hash_sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\",\"hash_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"inode\":\"801978\",\"mtime\":1645001030,\"path\":\"/etc/a_test_file.txt\",\"permissions\":\"rw-r--r--\",\"size\":0,\"uid\":0,\"owner\":\"root\",\"version\":1}");

    txn_context->entry = &entry;
    data->dbsync_event = result;

#ifndef TEST_WINAGENT // The order of the functions is different between windows an linux
    // These functions are called every time transaction_callback calls fim_configuration_directory
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_function_call(__wrap_send_syscheck_msg);

    // validate_and_persist_fim_event wrapper returns validation success
    will_return(__wrap_validate_and_persist_fim_event, true);
#ifndef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "INSERTED: file_limit=0 (unlimited), sync_flag=1, path=/etc/a_test_file.txt");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "INSERTED: file_limit=0 (unlimited), sync_flag=1, path=c:\\windows\\a_test_file.txt");
#endif
    transaction_callback(INSERTED, result, txn_context);
    assert_int_equal(txn_context->event->type, FIM_ADD);

    data->txn_context->entry = NULL;
}

// Regression test for #38522: fim_file()'s non-transactional path (realtime/whodata) now wires a
// real pending_sync_updates list into the callback_ctx it hands to transaction_callback (it used to
// leave the field NULL, so the INSERTED branch below silently skipped queuing the sync flag update
// and the row stayed at sync=0 forever). This asserts the queuing itself, given a non-NULL list.
static void test_transaction_callback_add_queues_sync_flag_update(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    char *path = "/etc/a_test_file.txt";
#else
    char *path = "c:\\windows\\a_test_file.txt";
#endif

    callback_ctx *txn_context = data->txn_context;
    fim_entry entry = {.type = FIM_TYPE_FILE, .file_entry.path = path, .file_entry.data=&DEFAULT_FILE_DATA};
    cJSON *result = cJSON_Parse("{\"attributes\":\"\",\"checksum\":\"d0e2e27875639745261c5d1365eb6c9fb7319247\",\"device\":64768,\"gid\":0,\"group_\":\"root\",\"hash_md5\":\"d41d8cd98f00b204e9800998ecf8427e\",\"hash_sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\",\"hash_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"inode\":\"801978\",\"mtime\":1645001030,\"path\":\"/etc/a_test_file.txt\",\"permissions\":\"rw-r--r--\",\"size\":0,\"uid\":0,\"owner\":\"root\",\"version\":1}");

    txn_context->entry = &entry;
    data->dbsync_event = result;

    OSList *pending_sync_updates = OSList_Create();
    assert_non_null(pending_sync_updates);
    OSList_SetFreeDataPointer(pending_sync_updates, free_pending_sync_item);
    txn_context->pending_sync_updates = pending_sync_updates;

#ifndef TEST_WINAGENT // The order of the functions is different between windows an linux
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_function_call(__wrap_send_syscheck_msg);
    will_return(__wrap_validate_and_persist_fim_event, true);
#ifndef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "INSERTED: file_limit=0 (unlimited), sync_flag=1, path=/etc/a_test_file.txt");
    expect_string(__wrap__mdebug2, formatted_msg, "Added item to pending sync list: /etc/a_test_file.txt (version: 1, sync: 1)");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "INSERTED: file_limit=0 (unlimited), sync_flag=1, path=c:\\windows\\a_test_file.txt");
    expect_string(__wrap__mdebug2, formatted_msg, "Added item to pending sync list: c:\\windows\\a_test_file.txt (version: 1, sync: 1)");
#endif

    transaction_callback(INSERTED, result, txn_context);

    int items_found = 0;
    OSListNode *node_it;
    OSList_foreach(node_it, pending_sync_updates) {
        pending_sync_item_t *item = (pending_sync_item_t *)node_it->data;
        assert_non_null(item);
        assert_int_equal(item->sync_value, 1);
        assert_non_null(item->json);
        assert_string_equal(cJSON_GetStringValue(cJSON_GetObjectItem(item->json, "path")), path);
        items_found++;
    }
    assert_int_equal(items_found, 1);

    OSList_Destroy(pending_sync_updates);
    txn_context->pending_sync_updates = NULL;
    data->txn_context->entry = NULL;
}

static void test_transaction_callback_modify(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    char *path = "/etc/a_test_file.txt";
#else
    char *path = "c:\\windows\\a_test_file.txt";
#endif
    callback_ctx *txn_context = data->txn_context;
    fim_entry entry = {.type = FIM_TYPE_FILE, .file_entry.path = path, .file_entry.data=&DEFAULT_FILE_DATA};
    txn_context->entry = &entry;

    cJSON *result = cJSON_Parse("{\"new\":{\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"mtime\":1645001693,\"path\":\"/etc/a_test_file.txt\",\"size\":11,\"version\":2},\"old\":{\"checksum\":\"d0e2e27875639745261c5d1365eb6c9fb7319247\",\"hash_md5\":\"d41d8cd98f00b204e9800998ecf8427e\",\"hash_sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\",\"hash_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"mtime\":1645001030,\"path\":\"/etc/a_test_file.txt\",\"size\":0,\"version\":1}}");
    data->dbsync_event = result;

    // These functions are called every time transaction_callback calls fim_configuration_directory
#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_function_call(__wrap_send_syscheck_msg);

    // validate_and_persist_fim_event wrapper returns validation success
    will_return(__wrap_validate_and_persist_fim_event, true);

    transaction_callback(MODIFIED, result, txn_context);
    assert_int_equal(txn_context->event->type, FIM_MODIFICATION);

    data->txn_context->entry = NULL;
}

// Regression test for #38522: the MODIFIED branch's promotion path ("old" row has sync=0 and
// there's room under file_limit) reads txn_context->pending_sync_updates the same way INSERTED
// does. Before the fix, fim_file()'s non-transactional (realtime/whodata) path left that field
// NULL, so this promotion was silently skipped there too, not just the INSERTED case. This
// asserts the queuing given a non-NULL list, mirroring test_transaction_callback_add_queues_sync_flag_update.
static void test_transaction_callback_modify_promotes_pending_sync_update(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    char *path = "/etc/a_test_file.txt";
#else
    char *path = "c:\\windows\\a_test_file.txt";
#endif
    callback_ctx *txn_context = data->txn_context;
    fim_entry entry = {.type = FIM_TYPE_FILE, .file_entry.path = path, .file_entry.data=&DEFAULT_FILE_DATA};
    txn_context->entry = &entry;

    cJSON *result = cJSON_Parse("{\"new\":{\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"mtime\":1645001693,\"path\":\"/etc/a_test_file.txt\",\"size\":11,\"version\":2},\"old\":{\"checksum\":\"d0e2e27875639745261c5d1365eb6c9fb7319247\",\"hash_md5\":\"d41d8cd98f00b204e9800998ecf8427e\",\"hash_sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\",\"hash_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"mtime\":1645001030,\"path\":\"/etc/a_test_file.txt\",\"size\":0,\"sync\":0,\"version\":1}}");
    data->dbsync_event = result;

    int original_file_limit = syscheck.file_limit;
    syscheck.file_limit = 999999; // must be > 0 and > synced_docs_files for the promotion branch to run
    int original_synced_docs_files = synced_docs_files;

    OSList *pending_sync_updates = OSList_Create();
    assert_non_null(pending_sync_updates);
    OSList_SetFreeDataPointer(pending_sync_updates, free_pending_sync_item);
    txn_context->pending_sync_updates = pending_sync_updates;

#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_function_call(__wrap_send_syscheck_msg);
    will_return(__wrap_validate_and_persist_fim_event, true);
#ifndef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "Added item to pending sync list: /etc/a_test_file.txt (version: 2, sync: 1)");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "Added item to pending sync list: c:\\windows\\a_test_file.txt (version: 2, sync: 1)");
#endif

    transaction_callback(MODIFIED, result, txn_context);
    assert_int_equal(txn_context->event->type, FIM_MODIFICATION);

    int items_found = 0;
    OSListNode *node_it;
    OSList_foreach(node_it, pending_sync_updates) {
        pending_sync_item_t *item = (pending_sync_item_t *)node_it->data;
        assert_non_null(item);
        assert_int_equal(item->sync_value, 1);
        assert_non_null(item->json);
        assert_string_equal(cJSON_GetStringValue(cJSON_GetObjectItem(item->json, "path")), path);
        items_found++;
    }
    assert_int_equal(items_found, 1);

    OSList_Destroy(pending_sync_updates);
    txn_context->pending_sync_updates = NULL;
    syscheck.file_limit = original_file_limit;
    synced_docs_files = original_synced_docs_files;
    data->txn_context->entry = NULL;
}

static void test_transaction_callback_modify_empty_changed_attributes(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    char *path = "/etc/a_test_file.txt";
#else
    char *path = "c:\\windows\\a_test_file.txt";
#endif
    callback_ctx *txn_context = data->txn_context;
    fim_entry entry = {.type = FIM_TYPE_FILE, .file_entry.path = path, .file_entry.data=&DEFAULT_FILE_DATA};
    txn_context->entry = &entry;

    cJSON *result = cJSON_Parse("{\"new\":{\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"mtime\":1645001693,\"path\":\"/etc/a_test_file.txt\",\"size\":11},\"old\":{\"path\":\"/etc/a_test_file.txt\"}}");
    data->dbsync_event = result;

    // These functions are called every time transaction_callback calls fim_configuration_directory
#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

#ifndef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "(6954): Entry '/etc/a_test_file.txt' does not have any modified fields. No event will be generated.");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "(6954): Entry 'c:\\windows\\a_test_file.txt' does not have any modified fields. No event will be generated.");
#endif

    // Schema validator mocks (not called in this case due to empty changed_attributes)

    transaction_callback(MODIFIED, result, txn_context);
    assert_int_equal(txn_context->event->type, FIM_MODIFICATION);

    data->txn_context->entry = NULL;
}

static void test_transaction_callback_modify_report_changes(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    char *path = "/etc/a_test_file.txt";
#else
    char *path = "c:\\windows\\a_test_file.txt";
#endif
    callback_ctx *txn_context = data->txn_context;
    fim_entry entry = {.type = FIM_TYPE_FILE, .file_entry.path = path, .file_entry.data=&DEFAULT_FILE_DATA};
    txn_context->entry = &entry;


    cJSON *result = cJSON_Parse("{\"new\":{\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"mtime\":1645001693,\"path\":\"/etc/a_test_file.txt\",\"size\":11,\"version\":2},\"old\":{\"checksum\":\"d0e2e27875639745261c5d1365eb6c9fb7319247\",\"hash_md5\":\"d41d8cd98f00b204e9800998ecf8427e\",\"hash_sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\",\"hash_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\",\"mtime\":1645001030,\"path\":\"/etc/a_test_file.txt\",\"size\":0,\"version\":1}}");
    data->dbsync_event = result;

    // These functions are called every time transaction_callback calls fim_configuration_directory
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1))->options |= CHECK_SEECHANGES;

    expect_fim_file_diff(entry.file_entry.path, strdup("diff"));

    expect_function_call(__wrap_send_syscheck_msg);

    // validate_and_persist_fim_event wrapper returns validation success
    will_return(__wrap_validate_and_persist_fim_event, true);

    transaction_callback(MODIFIED, result, txn_context);
    assert_int_equal(txn_context->event->type, FIM_MODIFICATION);

    data->txn_context->entry = NULL;

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1))->options &= ~CHECK_SEECHANGES;
}

static void test_transaction_callback_delete(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    cJSON *result = cJSON_Parse("{\"path\":\"/etc/a_test_file.txt\",\"size\":11,\"permissions\":\"rw-r--r--\",\"uid\":\"0\",\"gid\":\"0\",\"owner\":\"root\",\"group_\":\"root\",\"inode\":\"801978\",\"mtime\":1645001693,\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"version\":1}");
#else
    cJSON *result = cJSON_Parse("{\"path\":\"c:\\\\windows\\\\a_test_file.txt\",\"size\":11,\"permissions\":\"rw-r--r--\",\"uid\":\"0\",\"gid\":\"0\",\"owner\":\"root\",\"group_\":\"root\",\"inode\":\"801978\",\"mtime\":1645001693,\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"version\":1}");
#endif

    callback_ctx *txn_context = data->txn_context;
    data->dbsync_event = result;

    // These functions are called every time transaction_callback calls fim_configuration_directory
#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_function_call(__wrap_send_syscheck_msg);

    // validate_and_persist_fim_event wrapper returns validation success
    will_return(__wrap_validate_and_persist_fim_event, true);

    transaction_callback(DELETED, result, txn_context);
    assert_int_equal(txn_context->event->type, FIM_DELETE);
}

static void test_transaction_callback_delete_report_changes(void **state) {
    txn_data_t *data = (txn_data_t *) *state;

    callback_ctx *txn_context = data->txn_context;
#ifndef TEST_WINAGENT
    const char* path = "/etc/a_test_file.txt";
    cJSON *result = cJSON_Parse("{\"path\":\"/etc/a_test_file.txt\",\"size\":11,\"permissions\":\"rw-r--r--\",\"uid\":\"0\",\"gid\":\"0\",\"owner\":\"root\",\"group_\":\"root\",\"inode\":\"801978\",\"mtime\":1645001693,\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"version\":1}");
#else
    const char *path = "c:\\windows\\a_test_file.txt";
    cJSON *result = cJSON_Parse("{\"path\":\"c:\\\\windows\\\\a_test_file.txt\",\"size\":11,\"permissions\":\"rw-r--r--\",\"uid\":\"0\",\"gid\":\"0\",\"owner\":\"root\",\"group_\":\"root\",\"inode\":\"801978\",\"mtime\":1645001693,\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"version\":1}");
#endif
    data->dbsync_event = result;

    // These functions are called every time transaction_callback calls fim_configuration_directory
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1))->options |= CHECK_SEECHANGES;


    expect_fim_diff_process_delete_file(path, 0);

    expect_function_call(__wrap_send_syscheck_msg);

    // validate_and_persist_fim_event wrapper returns validation success
    will_return(__wrap_validate_and_persist_fim_event, true);

    transaction_callback(DELETED, result, txn_context);
    assert_int_equal(txn_context->event->type, FIM_DELETE);

    ((directory_t *)OSList_GetDataFromIndex(syscheck.directories, 1))->options &= ~CHECK_SEECHANGES;
}

static void test_transaction_callback_delete_full_db(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    cJSON *result = cJSON_Parse("{\"path\":\"/etc/a_test_file.txt\",\"size\":11,\"permissions\":\"rw-r--r--\",\"uid\":\"0\",\"gid\":\"0\",\"owner\":\"root\",\"group_\":\"root\",\"inode\":\"801978\",\"mtime\":1645001693,\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"version\":1}");
#else
    cJSON *result = cJSON_Parse("{\"path\":\"c:\\\\windows\\\\a_test_file.txt\",\"size\":11,\"permissions\":\"rw-r--r--\",\"uid\":\"0\",\"gid\":\"0\",\"owner\":\"root\",\"group_\":\"root\",\"inode\":\"801978\",\"mtime\":1645001693,\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"version\":1}");
#endif

    callback_ctx *txn_context = data->txn_context;
    data->dbsync_event = result;

    // These functions are called every time transaction_callback calls fim_configuration_directory
#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    expect_function_call(__wrap_send_syscheck_msg);

    // validate_and_persist_fim_event wrapper returns validation success
    will_return(__wrap_validate_and_persist_fim_event, true);

    transaction_callback(DELETED, result, txn_context);
    assert_int_equal(txn_context->event->type, FIM_DELETE);
}


static void test_transaction_callback_full_db(void **state) {
    txn_data_t *data = (txn_data_t *) *state;
#ifndef TEST_WINAGENT
    char* path = "/etc/a_test_file.txt";
    cJSON *result = cJSON_Parse("{\"path\":\"/etc/a_test_file.txt\",\"size\":11,\"permissions\":\"rw-r--r--\",\"uid\":\"0\",\"gid\":\"0\",\"owner\":\"root\",\"group_\":\"root\",\"inode\":\"801978\",\"mtime\":1645001693,\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"version\":1}");
#else
    char *path = "c:\\windows\\a_test_file.txt";
    cJSON *result = cJSON_Parse("{\"path\":\"c:\\\\windows\\\\a_test_file.txt\",\"size\":11,\"permissions\":\"rw-r--r--\",\"uid\":\"0\",\"gid\":\"0\",\"owner\":\"root\",\"group_\":\"root\",\"inode\":\"801978\",\"mtime\":1645001693,\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"checksum\":\"cfdd740677ed8b250e93081e72b4d97b1c846fdc\",\"version\":1}");
#endif
    char debug_msg[OS_SIZE_128] = {0};

    callback_ctx *txn_context = data->txn_context;
    fim_entry entry = {.type = FIM_TYPE_FILE, .file_entry.path = path, .file_entry.data=&DEFAULT_FILE_DATA};

    txn_context->entry = &entry;
    data->dbsync_event = result;

    // These functions are called every time transaction_callback calls fim_configuration_directory
#ifndef TEST_WINAGENT
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
#else
    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    expect_function_call_any(__wrap_pthread_mutex_lock);
    expect_function_call_any(__wrap_pthread_mutex_unlock);
#endif

    snprintf(debug_msg, OS_SIZE_128, "Couldn't insert '%s' entry into DB. The DB is full, please check your configuration.", path);
    expect_string(__wrap__mdebug1, formatted_msg, debug_msg);

    transaction_callback(MAX_ROWS, result, txn_context);

    assert_true(txn_context->max_rows_hit);
}

/* fim_calculate_dbsync_difference */
void test_fim_calculate_dbsync_difference(void **state){
    directory_t configuration = { .options = (CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MTIME |
                                              CHECK_INODE | CHECK_DEVICE | CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM) };

    #ifndef TEST_WINAGENT
        char* changed_data = "{\"size\":0, \"permissions\":\"rw-rw-r--\", \"attributes\":\"NULL\", \"uid\":\"1000\", \"gid\":\"1000\", \
        \"owner\":\"root\", \"group_\":\"root\", \"mtime\":123456789, \"inode\":\"1\", \"hash_md5\":\"0123456789abcdef0123456789abcdef\", \
        \"hash_sha1\":\"0123456789abcdef0123456789abcdef01234567\", \"hash_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\", \
        \"checksum\":\"0123456789abcdef0123456789abcdef01234567\" }";
    #else
        configuration.options |= CHECK_ATTRS;
        char* changed_data = "{\"size\":0, \"permissions\":\"{\\\"S-1-5-32-544\\\":{\\\"name\\\":\\\"Administrators\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"write_dac\\\",\\\"write_owner\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]},\\\"S-1-5-18\\\":{\\\"name\\\":\\\"SYSTEM\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"write_dac\\\",\\\"write_owner\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]},\\\"S-1-5-32-545\\\":{\\\"name\\\":\\\"Users\\\",\\\"allowed\\\":[\\\"read_control\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"read_ea\\\",\\\"execute\\\",\\\"read_attributes\\\"]},\\\"S-1-5-11\\\":{\\\"name\\\":\\\"Authenticated Users\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]}}\", \"attributes\":\"NULL\", \"uid\":\"1000\", \"gid\":\"1000\", \
        \"owner\":\"root\", \"group_\":\"root\", \"mtime\":123456789, \"inode\":\"1\", \"hash_md5\":\"0123456789abcdef0123456789abcdef\", \
        \"hash_sha1\":\"0123456789abcdef0123456789abcdef01234567\", \"hash_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\", \
        \"checksum\":\"0123456789abcdef0123456789abcdef01234567\" }";
    #endif

    cJSON* changed_data_json = cJSON_Parse(changed_data);
    cJSON* old_attributes = cJSON_CreateObject();
    cJSON* changed_attributes = cJSON_CreateArray();

    fim_calculate_dbsync_difference(&configuration,
                                        changed_data_json,
                                        changed_attributes,
                                        old_attributes);

    assert_int_equal(cJSON_GetObjectItem(old_attributes, "size")->valueint, 0);
    #ifdef TEST_WINAGENT
    cJSON *permissions = cJSON_GetObjectItem(old_attributes, "permissions");
    assert_int_equal(cJSON_GetArraySize(permissions), 4);

    cJSON *attributes = cJSON_GetObjectItem(old_attributes, "attributes");
    cJSON *attribute_item = cJSON_GetArrayItem(attributes, 0);
    assert_non_null(attribute_item);
    assert_string_equal(attribute_item->valuestring, "NULL");
    #else
    cJSON *permissions = cJSON_GetObjectItem(old_attributes, "permissions");
    cJSON *permission_item = cJSON_GetArrayItem(permissions, 0);
    assert_non_null(permission_item);
    assert_string_equal(permission_item->valuestring, "rw-rw-r--");
    #endif

    assert_string_equal(cJSON_GetObjectItem(old_attributes, "uid")->valuestring, "1000");
    assert_string_equal(cJSON_GetObjectItem(old_attributes, "gid")->valuestring, "1000");
    assert_string_equal(cJSON_GetObjectItem(old_attributes, "owner")->valuestring, "root");
    assert_string_equal(cJSON_GetObjectItem(old_attributes, "group")->valuestring, "root");
    assert_string_equal(cJSON_GetObjectItem(old_attributes, "mtime")->valuestring, "1973-11-29T21:33:09.000Z");
    assert_string_equal(cJSON_GetObjectItem(old_attributes, "inode")->valuestring, "1");
    cJSON* hash = cJSON_GetObjectItem(old_attributes, "hash");
    assert_non_null(hash);
    assert_string_equal(cJSON_GetObjectItem(hash, "md5")->valuestring, "0123456789abcdef0123456789abcdef");
    assert_string_equal(cJSON_GetObjectItem(hash, "sha1")->valuestring, "0123456789abcdef0123456789abcdef01234567");
    assert_string_equal(cJSON_GetObjectItem(hash, "sha256")->valuestring, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    cJSON_Delete(changed_data_json);
    cJSON_Delete(old_attributes);
    cJSON_Delete(changed_attributes);

}

void test_fim_calculate_dbsync_difference_no_changed_data(void **state){

    cJSON* changed_data_json = NULL;
    cJSON* old_attributes = cJSON_CreateObject();
    cJSON* changed_attributes = cJSON_CreateArray();

    directory_t configuration = { .options = (CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MTIME |
                                              CHECK_INODE | CHECK_DEVICE | CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM) };

#ifdef TEST_WINAGENT
    DEFAULT_FILE_DATA.attributes = "NULL";
    configuration.options |= CHECK_ATTRS;
#endif

    fim_calculate_dbsync_difference(&configuration,
                                        changed_data_json,
                                        changed_attributes,
                                        old_attributes);

    assert_int_equal(cJSON_GetArraySize(changed_attributes), 0);
    cJSON_Delete(old_attributes);
    cJSON_Delete(changed_attributes);
}

void test_create_unix_who_data_events(void **state){
    fim_data_t* fim_data = (fim_data_t*) *state;
    char *path = fim_data->w_evt->path;

    #ifndef TEST_WINAGENT
        expect_function_call_any(__wrap_pthread_rwlock_wrlock);
        expect_function_call_any(__wrap_pthread_rwlock_unlock);
        expect_function_call_any(__wrap_pthread_mutex_lock);
        expect_function_call_any(__wrap_pthread_mutex_unlock);
        expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    #else
        expect_function_call_any(__wrap_pthread_rwlock_wrlock);
        expect_function_call_any(__wrap_pthread_rwlock_unlock);
        expect_function_call_any(__wrap_pthread_rwlock_rdlock);
        expect_function_call_any(__wrap_pthread_mutex_lock);
        expect_function_call_any(__wrap_pthread_mutex_unlock);
    #endif

    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'./test/test.file'");
    create_unix_who_data_events(path, fim_data->w_evt);
}

void test_fim_db_remove_entry(void **state){
    fim_data_t* fim_data = (fim_data_t*) *state;
    char *path = fim_data->w_evt->path;
    directory_t config;
    config.options = CHECK_SEECHANGES;
    callback_ctx get_data;
    get_data.config = &config;

    expect_string(__wrap_fim_db_get_path, file_path, path);
    will_return(__wrap_fim_db_get_path, FIMDB_OK);
    fim_db_remove_entry(path, &get_data);
}

void test_fim_db_process_missing_entry(void **state){
    fim_data_t* fim_data = (fim_data_t*) *state;
    // The event path is checked, not the stored entry's path, which comes back in the ANSI code page on Windows.
    fim_data->fentry->file_entry.path = "ansi_path";
    directory_t config;
    callback_ctx get_data;
    get_data.config = &config;
    get_data.path = "mock_path";

    #ifndef TEST_WINAGENT
        expect_function_call_any(__wrap_pthread_rwlock_wrlock);
        expect_function_call_any(__wrap_pthread_rwlock_unlock);
        expect_function_call_any(__wrap_pthread_mutex_lock);
        expect_function_call_any(__wrap_pthread_mutex_unlock);
        expect_function_call_any(__wrap_pthread_rwlock_rdlock);
    #else
        expect_function_call_any(__wrap_pthread_rwlock_wrlock);
        expect_function_call_any(__wrap_pthread_rwlock_unlock);
        expect_function_call_any(__wrap_pthread_rwlock_rdlock);
        expect_function_call_any(__wrap_pthread_mutex_lock);
        expect_function_call_any(__wrap_pthread_mutex_unlock);
    #endif

    expect_string(__wrap__mdebug2, formatted_msg, "(6319): No configuration found for (file):'mock_path'");

    fim_db_process_missing_entry(fim_data->fentry, &get_data);
    fim_data->fentry->file_entry.path = NULL;
}

static void test_dbsync_attributes_json(void **state) {
    directory_t configuration = { .options = -1, .tag = "tag_name" };
    json_struct_t *data = *state;
#ifndef TEST_WINAGENT
    const char *result_str = "{\"size\":11,\"permissions\":[\"rw-r--r--\"],\"uid\":\"0\",\"owner\":\"root\",\"gid\":\"0\",\"group\":\"root\",\"inode\":\"271017\",\"device\":\"64768\",\"mtime\":\"2022-03-01T08:46:32.000Z\",\"hash\":{\"md5\":\"d73b04b0e696b0945283defa3eee4538\",\"sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\"}}";
    cJSON *dbsync_event = cJSON_Parse("{\"attributes\":\"\",\"checksum\":\"c0edc82c463da5f4ab8dd420a778a9688a923a72\",\"device\":64768,\"gid\":\"0\",\"group_\":\"root\",\"hash_md5\":\"d73b04b0e696b0945283defa3eee4538\",\"hash_sha1\":\"e7509a8c032f3bc2a8df1df476f8ef03436185fa\",\"hash_sha256\":\"8cd07f3a5ff98f2a78cfc366c13fb123eb8d29c1ca37c79df190425d5b9e424d\",\"inode\":\"271017\",\"mtime\":1646124392,\"path\":\"/etc/testfile\",\"permissions\":\"rw-r--r--\",\"size\":11,\"uid\":\"0\",\"owner\":\"root\"}");
#else
    cJSON *dbsync_event = cJSON_Parse("{\"size\":0, \"permissions\":\"{\\\"S-1-5-32-544\\\":{\\\"name\\\":\\\"Administrators\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"write_dac\\\",\\\"write_owner\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]},\\\"S-1-5-18\\\":{\\\"name\\\":\\\"SYSTEM\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"write_dac\\\",\\\"write_owner\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]},\\\"S-1-5-32-545\\\":{\\\"name\\\":\\\"Users\\\",\\\"allowed\\\":[\\\"read_control\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"read_ea\\\",\\\"execute\\\",\\\"read_attributes\\\"]},\\\"S-1-5-11\\\":{\\\"name\\\":\\\"Authenticated Users\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]}}\", \"attributes\":\"ARCHIVE\", \"uid\":\"0\", \"gid\":\"0\", \
        \"owner\":\"Administrators\", \"group_\":\"\", \"mtime\":1646145212, \"inode\":\"0\", \"hash_md5\":\"d41d8cd98f00b204e9800998ecf8427e\", \
        \"hash_sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\", \"hash_sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\", \
        \"checksum\":\"ac962fef86e12e656b882fc88170fff24bf10a77\" }");

    char *result_str = "{\"size\":0,\"permissions\":["
        "\"{\\\"S-1-5-32-544\\\":{\\\"name\\\":\\\"Administrators\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"write_dac\\\",\\\"write_owner\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]}}\","
        "\"{\\\"S-1-5-18\\\":{\\\"name\\\":\\\"SYSTEM\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"write_dac\\\",\\\"write_owner\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]}}\","
        "\"{\\\"S-1-5-32-545\\\":{\\\"name\\\":\\\"Users\\\",\\\"allowed\\\":[\\\"read_control\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"read_ea\\\",\\\"execute\\\",\\\"read_attributes\\\"]}}\","
        "\"{\\\"S-1-5-11\\\":{\\\"name\\\":\\\"Authenticated Users\\\",\\\"allowed\\\":[\\\"delete\\\",\\\"read_control\\\",\\\"synchronize\\\",\\\"read_data\\\",\\\"write_data\\\",\\\"append_data\\\",\\\"read_ea\\\",\\\"write_ea\\\",\\\"execute\\\",\\\"read_attributes\\\",\\\"write_attributes\\\"]}}\"],"
        "\"uid\":\"0\",\"owner\":\"Administrators\",\"gid\":\"0\",\"inode\":\"0\",\"mtime\":\"2022-03-01T14:33:32.000Z\","
        "\"hash\":{\"md5\":\"d41d8cd98f00b204e9800998ecf8427e\",\"sha1\":\"da39a3ee5e6b4b0d3255bfef95601890afd80709\",\"sha256\":\"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\"},"
        "\"attributes\":[\"ARCHIVE\"]}";

#endif
    cJSON *attributes = cJSON_CreateObject();

    data->json1 = dbsync_event;
    data->json2 = attributes;

    attributes = fim_attributes_json(dbsync_event, NULL, &configuration);
    char * json_attributes_str = cJSON_PrintUnformatted(attributes);
    cJSON_Delete(attributes);

    assert_string_equal(json_attributes_str, result_str);
    free(json_attributes_str);
}

/* Validates fix for (6960): when dbsync delivers `inode` as a JSON number
 * (the column is INTEGER), it must be normalized to a string instead of
 * being dropped and logged. No __wrap__minfo expectation is set on purpose:
 * the buggy code path calls minfo(FIM_WARN_INODE_WRONG_TYPE) -> cmocka fails. */
static void test_fim_attributes_json_inode_number(void **state) {
    (void) state;
    directory_t configuration = { .options = CHECK_INODE };

    // inode arrives as a NUMBER (note: no quotes), and a large >INT_MAX value
    // to prove %llu is required (a %d/valueint conversion would truncate it).
    cJSON *dbsync_event = cJSON_Parse("{\"inode\":4294967296}");

    cJSON *attributes = fim_attributes_json(dbsync_event, NULL, &configuration);

    assert_non_null(attributes);
    cJSON *inode = cJSON_GetObjectItem(attributes, "inode");
    assert_non_null(inode);
    assert_true(cJSON_IsString(inode));
    assert_string_equal(inode->valuestring, "4294967296");

    cJSON_Delete(dbsync_event);
    cJSON_Delete(attributes);
}

/* Same fix, "changed/old" path: numeric inode must become a string in
 * old_attributes and "file.inode" must be reported as a changed field. */
static void test_fim_calculate_dbsync_difference_mtime_not_converted(void **state) {
    (void)state;
    directory_t configuration = { .options = CHECK_MTIME };
    cJSON* old_data = cJSON_CreateObject();
    cJSON* old_attributes = cJSON_CreateObject();
    cJSON* changed_attributes = cJSON_CreateArray();

    cJSON_AddNumberToObject(old_data, "mtime", (double)UNCONVERTIBLE_MTIME);

    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6385): The modification time '" UNCONVERTIBLE_MTIME_STR "' cannot be written as a date, so it is not sent.");

    fim_calculate_dbsync_difference(&configuration, old_data, changed_attributes, old_attributes);

    // Still listed as changed, so the modified event is not dropped.
    assert_int_equal(cJSON_GetArraySize(changed_attributes), 1);
    assert_string_equal(cJSON_GetStringValue(cJSON_GetArrayItem(changed_attributes, 0)), "file.mtime");
    assert_null(cJSON_GetObjectItem(old_attributes, "mtime"));

    cJSON_Delete(old_data);
    cJSON_Delete(old_attributes);
    cJSON_Delete(changed_attributes);
}

static void test_fim_calculate_dbsync_difference_mtime_null(void **state) {
    (void)state;
    directory_t configuration = { .options = CHECK_MTIME };
    cJSON* old_data = cJSON_CreateObject();
    cJSON* old_attributes = cJSON_CreateObject();
    cJSON* changed_attributes = cJSON_CreateArray();

    cJSON_AddNullToObject(old_data, "mtime");

    fim_calculate_dbsync_difference(&configuration, old_data, changed_attributes, old_attributes);

    assert_int_equal(cJSON_GetArraySize(changed_attributes), 0);
    assert_null(cJSON_GetObjectItem(old_attributes, "mtime"));

    cJSON_Delete(old_data);
    cJSON_Delete(old_attributes);
    cJSON_Delete(changed_attributes);
}

static void test_fim_calculate_dbsync_difference_inode_number(void **state) {
    (void) state;
    directory_t configuration = { .options = CHECK_INODE };

    cJSON *changed_data_json   = cJSON_Parse("{\"inode\":4294967296}");
    cJSON *old_attributes      = cJSON_CreateObject();
    cJSON *changed_attributes  = cJSON_CreateArray();

    fim_calculate_dbsync_difference(&configuration,
                                    changed_data_json,
                                    changed_attributes,
                                    old_attributes);

    cJSON *inode = cJSON_GetObjectItem(old_attributes, "inode");
    assert_non_null(inode);
    assert_true(cJSON_IsString(inode));
    assert_string_equal(inode->valuestring, "4294967296");

    assert_int_equal(cJSON_GetArraySize(changed_attributes), 1);
    assert_string_equal(cJSON_GetArrayItem(changed_attributes, 0)->valuestring, "file.inode");

    cJSON_Delete(changed_data_json);
    cJSON_Delete(old_attributes);
    cJSON_Delete(changed_attributes);
}

/* Sizes >= 2 GiB must not be clamped to INT_MAX (cJSON valueint) in the deleted event attributes. */
static void test_fim_attributes_json_size_above_int_max(void **state) {
    (void) state;
    directory_t configuration = { .options = CHECK_SIZE };
    const char *sizes[] = { "{\"size\":2147483648}", "{\"size\":3221225472}" };
    const uint64_t expected[] = { 2147483648ULL, 3221225472ULL };

    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        cJSON *dbsync_event = cJSON_Parse(sizes[i]);
        cJSON *attributes = fim_attributes_json(dbsync_event, NULL, &configuration);

        assert_non_null(attributes);
        cJSON *size = cJSON_GetObjectItem(attributes, "size");
        assert_non_null(size);
        assert_int_equal((uint64_t) cJSON_GetNumberValue(size), expected[i]);

        cJSON_Delete(dbsync_event);
        cJSON_Delete(attributes);
    }
}

/* Sizes >= 2 GiB must not be clamped to INT_MAX (cJSON valueint) in the previous size of modified events. */
static void test_fim_calculate_dbsync_difference_size_above_int_max(void **state) {
    (void) state;
    directory_t configuration = { .options = CHECK_SIZE };
    const char *sizes[] = { "{\"size\":2147483648}", "{\"size\":3221225472}" };
    const uint64_t expected[] = { 2147483648ULL, 3221225472ULL };

    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        cJSON *changed_data_json = cJSON_Parse(sizes[i]);
        cJSON *old_attributes = cJSON_CreateObject();
        cJSON *changed_attributes = cJSON_CreateArray();

        fim_calculate_dbsync_difference(&configuration, changed_data_json, changed_attributes, old_attributes);

        assert_int_equal(cJSON_GetArraySize(changed_attributes), 1);
        assert_string_equal(cJSON_GetArrayItem(changed_attributes, 0)->valuestring, "file.size");
        cJSON *size = cJSON_GetObjectItem(old_attributes, "size");
        assert_non_null(size);
        assert_int_equal((uint64_t) cJSON_GetNumberValue(size), expected[i]);

        cJSON_Delete(changed_data_json);
        cJSON_Delete(old_attributes);
        cJSON_Delete(changed_attributes);
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        /* fim_attributes_json */
        cmocka_unit_test_teardown(test_fim_attributes_json, teardown_delete_json),
        cmocka_unit_test_setup_teardown(test_dbsync_attributes_json, setup_json_event_attributes, teardown_json_event_attributes),
        cmocka_unit_test(test_fim_attributes_json_inode_number),
        cmocka_unit_test(test_fim_attributes_json_size_above_int_max),

        /* fim_audit_json */
        cmocka_unit_test_teardown(test_fim_audit_json, teardown_delete_json),

        /* fim_check_restrict */
        cmocka_unit_test(test_fim_check_restrict_success),
        cmocka_unit_test(test_fim_check_restrict_failure),
        cmocka_unit_test(test_fim_check_restrict_null_filename),
        cmocka_unit_test(test_fim_check_restrict_null_restriction),

        /* fim_get_checksum */
        cmocka_unit_test(test_fim_get_checksum),
        cmocka_unit_test_teardown(test_fim_get_checksum_wrong_size, teardown_local_data),

        /* fim_check_depth */
        cmocka_unit_test(test_fim_check_depth_success),
        cmocka_unit_test(test_fim_check_depth_failure_strlen),
        cmocka_unit_test(test_fim_check_depth_failure_null_directory),

        /* fim_configuration_directory */
        cmocka_unit_test(test_fim_configuration_directory_no_path),
        cmocka_unit_test(test_fim_configuration_directory_file),
        cmocka_unit_test(test_fim_configuration_directory_not_found),
        cmocka_unit_test(test_fim_configuration_directory_not_found_not_debug),

        /* init_fim_data_entry */
        cmocka_unit_test(test_init_fim_data_entry),

        /* reconcile_failed_paths_with_pending_sync (#38608) */
        cmocka_unit_test(test_reconcile_failed_paths_with_pending_sync_no_overlap),
        cmocka_unit_test(test_reconcile_failed_paths_with_pending_sync_removes_match_and_compensates),
        cmocka_unit_test(test_reconcile_failed_paths_with_pending_sync_match_with_sync_value_zero),
        cmocka_unit_test(test_reconcile_failed_paths_with_pending_sync_multiple_items_partial_match),
        cmocka_unit_test(test_reconcile_failed_paths_with_pending_sync_empty_lists_are_noop),

        /* fim_file */
        cmocka_unit_test(test_fim_file_add),
        cmocka_unit_test_setup_teardown(test_fim_file_add_queues_sync_flag_update_end_to_end,
                                        setup_fim_file_add_queues_sync_flag_update_end_to_end,
                                        teardown_fim_file_add_queues_sync_flag_update_end_to_end),
        cmocka_unit_test_setup_teardown(test_fim_file_modify, setup_fim_entry, teardown_fim_entry),
        cmocka_unit_test_setup_teardown(test_fim_file_modify_transaction, setup_fim_entry, teardown_fim_entry),

        cmocka_unit_test(test_fim_file_no_attributes),
        cmocka_unit_test_setup_teardown(test_fim_file_error_on_insert, setup_fim_entry, teardown_fim_entry),

        /* fim_scan */
        cmocka_unit_test_setup_teardown(test_fim_scan_db_full_double_scan, setup_fim_double_scan,
                                        teardown_fim_double_scan),
        cmocka_unit_test_setup_teardown(test_fim_scan_db_full_not_double_scan, setup_fim_not_double_scan,
                                        teardown_fim_not_double_scan),
        cmocka_unit_test_setup_teardown(test_fim_scan_no_limit, setup_file_limit, teardown_file_limit),

#ifndef TEST_WINAGENT
        cmocka_unit_test_setup_teardown(test_fim_scan_db_full_no_room_freed_not_double_scan, setup_fim_not_double_scan,
                                        teardown_fim_not_double_scan),
        cmocka_unit_test(test_fim_checker_unsupported_path),
#else
        cmocka_unit_test(test_fim_checker_event_through_link),
        cmocka_unit_test(test_fim_checker_event_through_link_long_utf8_name),
        cmocka_unit_test(test_fim_checker_event_through_link_report_changes),
        cmocka_unit_test(test_fim_checker_event_through_link_mode_inactive),
        cmocka_unit_test(test_fim_checker_event_link_check_failed),
        cmocka_unit_test(test_fim_checker_event_missing_dir),
#endif

        /* fim_check_db_state */
        cmocka_unit_test(test_fim_check_db_state_normal_to_empty),
        cmocka_unit_test(test_fim_check_db_state_empty_to_empty),
        cmocka_unit_test(test_fim_check_db_state_empty_to_full),
        cmocka_unit_test(test_fim_check_db_state_full_to_empty),
        cmocka_unit_test(test_fim_check_db_state_empty_to_90_percentage),
        cmocka_unit_test(test_fim_check_db_state_90_percentage_to_empty),
        cmocka_unit_test(test_fim_check_db_state_empty_to_80_percentage),
        cmocka_unit_test(test_fim_check_db_state_80_percentage_to_empty),
        cmocka_unit_test(test_fim_check_db_state_empty_to_normal),
        cmocka_unit_test(test_fim_check_db_state_normal_to_normal),
        cmocka_unit_test(test_fim_check_db_state_normal_to_full),
        cmocka_unit_test(test_fim_check_db_state_full_to_normal),
        cmocka_unit_test(test_fim_check_db_state_normal_to_90_percentage),
        cmocka_unit_test(test_fim_check_db_state_90_percentage_to_normal),
        cmocka_unit_test(test_fim_check_db_state_normal_to_80_percentage),
        cmocka_unit_test(test_fim_check_db_state_80_percentage_to_80_percentage),
        cmocka_unit_test(test_fim_check_db_state_80_percentage_to_full),
        cmocka_unit_test(test_fim_check_db_state_full_to_80_percentage),
        cmocka_unit_test(test_fim_check_db_state_80_percentage_to_90_percentage),
        cmocka_unit_test(test_fim_check_db_state_90_percentage_to_90_percentage),
        cmocka_unit_test(test_fim_check_db_state_90_percentage_to_full),
        cmocka_unit_test(test_fim_check_db_state_full_to_full),
        cmocka_unit_test(test_fim_check_db_state_full_to_90_percentage),
        cmocka_unit_test(test_fim_check_db_state_90_percentage_to_80_percentage),
        cmocka_unit_test(test_fim_check_db_state_80_percentage_to_normal),
        cmocka_unit_test(test_fim_check_db_state_nodes_count_database_error),
#ifndef TEST_WINAGENT
        cmocka_unit_test_setup_teardown(test_fim_scan_realtime_enabled, setup_fim_scan_realtime,
                                        teardown_fim_scan_realtime),
#endif
        /* fim_checker */
        cmocka_unit_test(test_fim_checker_scheduled_configuration_directory_error),
        cmocka_unit_test(test_fim_checker_not_scheduled_configuration_directory_error),
#ifdef TEST_WINAGENT
        cmocka_unit_test(test_fim_checker_recycle_bin),
        cmocka_unit_test(test_fim_checker_recycle_bin_prefix_folder),
#endif
        cmocka_unit_test(test_fim_checker_over_max_recursion_level),
        cmocka_unit_test(test_fim_checker_deleted_file),
        cmocka_unit_test_setup_teardown(test_fim_checker_deleted_file_enoent, setup_fim_entry, teardown_fim_entry),
#ifndef TEST_WINAGENT
        cmocka_unit_test(test_fim_checker_no_file_system),
#endif
        cmocka_unit_test(test_fim_checker_fim_regular),
        cmocka_unit_test(test_fim_checker_fim_regular_warning),
        cmocka_unit_test(test_fim_checker_fim_regular_ignore),
        cmocka_unit_test(test_fim_checker_fim_regular_restrict),
        cmocka_unit_test_setup_teardown(test_fim_checker_fim_directory, setup_struct_dirent, teardown_struct_dirent),
#ifndef TEST_WINAGENT
        cmocka_unit_test_setup_teardown(test_fim_checker_fim_directory_on_max_recursion_level, setup_struct_dirent, teardown_struct_dirent),
#else
        cmocka_unit_test(test_fim_checker_whodata_scan_sacl_file),
        cmocka_unit_test(test_fim_checker_whodata_scan_sacl_directory),
#endif

        /* fim_directory */
        cmocka_unit_test_setup_teardown(test_fim_directory, setup_struct_dirent, teardown_struct_dirent),
#ifdef TEST_WINAGENT
        cmocka_unit_test(test_fim_directory_non_ascii_name),
        cmocka_unit_test(test_fim_directory_link_not_followed),
        cmocka_unit_test(test_fim_directory_checked),
        cmocka_unit_test(test_fim_directory_became_link),
        cmocka_unit_test(test_fim_directory_moved),
        cmocka_unit_test(test_fim_directory_moved_before_id),
        cmocka_unit_test(test_fim_directory_id_failed),
        cmocka_unit_test(test_fim_directory_replaced_while_listed),
        cmocka_unit_test(test_fim_directory_converted_while_listed),
        cmocka_unit_test(test_fim_directory_third_party_dir_tag),
        cmocka_unit_test(test_fim_directory_check_failed_while_listed),
        cmocka_unit_test(test_fim_directory_check_failed),
        cmocka_unit_test(test_fim_directory_check_failed_scan),
        cmocka_unit_test(test_fim_directory_root_not_checked),
        cmocka_unit_test(test_fim_directory_long_non_ascii_name),
#endif
        cmocka_unit_test_setup_teardown(test_fim_directory_ignore, setup_struct_dirent, teardown_struct_dirent),
        cmocka_unit_test(test_fim_directory_nodir),
        cmocka_unit_test(test_fim_directory_opendir_error),

        /* fim_get_data */
        cmocka_unit_test_teardown(test_fim_get_data, teardown_local_data),
        cmocka_unit_test_teardown(test_fim_get_data_no_hashes, teardown_local_data),
        cmocka_unit_test(test_fim_get_data_hash_error),
#ifdef TEST_WINAGENT
        cmocka_unit_test(test_fim_get_data_fail_to_get_file_premissions),
#endif

        /* fim_realtime_event */
        cmocka_unit_test(test_fim_realtime_event_file_exists),
        cmocka_unit_test(test_fim_realtime_event_file_missing),

        /* fim_whodata_event */
        cmocka_unit_test(test_fim_whodata_event_file_exists),
        cmocka_unit_test(test_fim_whodata_event_file_missing),

        /* fim_process_missing_entry */
        cmocka_unit_test(test_fim_process_missing_entry_null_configuration),
        cmocka_unit_test_setup_teardown(test_fim_process_missing_entry_data_exists, setup_fim_data, teardown_fim_data),
        cmocka_unit_test_setup_teardown(test_fim_process_missing_entry_whodata_disabled, setup_fim_data, teardown_fim_data),
        cmocka_unit_test_setup_teardown(test_fim_process_missing_entry, setup_fim_entry, teardown_fim_entry),

#ifdef TEST_WINAGENT
        /* fim_db_remove_link_entry */
        cmocka_unit_test_setup_teardown(test_fim_db_remove_link_entry, setup_link_entry_directories, teardown_link_entry_directories),
        cmocka_unit_test_setup_teardown(test_fim_db_remove_link_entry_nested_config, setup_link_entry_directories, teardown_link_entry_directories),
        cmocka_unit_test(test_fim_db_remove_link_entry_similar_name),
        cmocka_unit_test_setup_teardown(test_fim_db_remove_link_entry_case, setup_link_entry_directories, teardown_link_entry_directories),
#endif

        /* fim_diff_folder_size */
        cmocka_unit_test(test_fim_diff_folder_size),

        /* transaction_callback */
        cmocka_unit_test_setup_teardown(test_transaction_callback_add, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown(test_transaction_callback_add_queues_sync_flag_update, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown(test_transaction_callback_modify, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown(test_transaction_callback_modify_promotes_pending_sync_update, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown(test_transaction_callback_modify_empty_changed_attributes, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown(test_transaction_callback_modify_report_changes, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown(test_transaction_callback_delete, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown(test_transaction_callback_delete_report_changes, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown (test_transaction_callback_delete_full_db, setup_transaction_callback, teardown_transaction_callback),
        cmocka_unit_test_setup_teardown(test_transaction_callback_full_db, setup_transaction_callback, teardown_transaction_callback),

        /* fim_calculate_dbsync_difference */
        cmocka_unit_test(test_fim_calculate_dbsync_difference),
        cmocka_unit_test(test_fim_calculate_dbsync_difference_no_changed_data),
        cmocka_unit_test(test_fim_calculate_dbsync_difference_mtime_not_converted),
        cmocka_unit_test(test_fim_calculate_dbsync_difference_mtime_null),
        cmocka_unit_test_setup_teardown(test_create_unix_who_data_events, setup_fim_data, teardown_fim_data),
        cmocka_unit_test_setup_teardown(test_fim_db_remove_entry, setup_fim_entry, teardown_fim_entry),
        cmocka_unit_test_setup_teardown(test_fim_db_process_missing_entry, setup_fim_entry, teardown_fim_entry),
        cmocka_unit_test(test_fim_calculate_dbsync_difference_inode_number),
        cmocka_unit_test(test_fim_calculate_dbsync_difference_size_above_int_max),
    };
    const struct CMUnitTest fim_regex_tests[] = {
        /* fim_check_ignore */
        cmocka_unit_test(test_fim_check_ignore_strncasecmp),
        cmocka_unit_test(test_fim_check_ignore_regex_file),
        cmocka_unit_test(test_fim_check_ignore_regex_directory),
        cmocka_unit_test(test_fim_check_ignore_failure),
    };
    const struct CMUnitTest root_monitor_tests[] = {
        cmocka_unit_test(test_fim_checker_root_ignore_file_under_recursion_level),
        cmocka_unit_test(test_fim_checker_root_file_within_recursion_level),
    };
    const struct CMUnitTest wildcards_tests[] = {
        /* update_wildcards_config */
        cmocka_unit_test(test_update_wildcards_config),
        cmocka_unit_test(test_update_wildcards_config_remove_config),
        cmocka_unit_test(test_update_wildcards_config_list_null),
    };
    const struct CMUnitTest epoch_to_iso8601_tests[] = {
        cmocka_unit_test(test_fim_epoch_to_iso8601_known_date),
        cmocka_unit_test(test_fim_epoch_to_iso8601_epoch_zero),
        cmocka_unit_test(test_fim_epoch_to_iso8601_buffer_too_small),
        cmocka_unit_test(test_fim_add_mtime_json_converted),
        cmocka_unit_test(test_fim_add_mtime_json_not_converted),
        cmocka_unit_test(test_fim_add_mtime_json_item_number),
        cmocka_unit_test(test_fim_add_mtime_json_item_string),
        cmocka_unit_test(test_fim_add_mtime_json_item_null),
    };
    int retval;

    retval = cmocka_run_group_tests(epoch_to_iso8601_tests, NULL, NULL);
    retval += cmocka_run_group_tests(tests, setup_group, teardown_group);
    retval += cmocka_run_group_tests(fim_regex_tests, setup_fim_regex_group, teardown_group);
    retval += cmocka_run_group_tests(root_monitor_tests, setup_root_group, teardown_group);
    retval += cmocka_run_group_tests(wildcards_tests, setup_wildcards, teardown_wildcards);

#ifndef TEST_WINAGENT
    const struct CMUnitTest fim_file_scan_symlink_tests[] = {
        cmocka_unit_test_setup_teardown(test_fim_file_scan_symlink_warns_when_no_follow,
                                        setup_fim_file_scan_symlink_test,
                                        teardown_fim_file_scan_symlink_test),
        cmocka_unit_test_setup_teardown(test_fim_file_scan_no_warn_second_scan,
                                        setup_fim_file_scan_symlink_test,
                                        teardown_fim_file_scan_symlink_test),
        cmocka_unit_test_setup_teardown(test_fim_file_scan_no_warn_not_symlink,
                                        setup_fim_file_scan_symlink_test,
                                        teardown_fim_file_scan_symlink_test),
        cmocka_unit_test_setup_teardown(test_fim_file_scan_holds_mutex_through_pending_sync_updates,
                                        setup_fim_file_scan_symlink_test,
                                        teardown_fim_file_scan_symlink_test),
        cmocka_unit_test_setup_teardown(test_fim_file_scan_returns_files_refused,
                                        setup_fim_file_scan_limit_test,
                                        teardown_fim_file_scan_limit_test),
        cmocka_unit_test_setup_teardown(test_fim_file_scan_nothing_refused_returns_false,
                                        setup_fim_file_scan_limit_test,
                                        teardown_fim_file_scan_limit_test),
        cmocka_unit_test_setup_teardown(test_fim_file_scan_txn_start_fails_returns_false,
                                        setup_fim_file_scan_limit_test,
                                        teardown_fim_file_scan_limit_test),
        cmocka_unit_test_setup_teardown(test_fim_file_scan_shutdown_returns_false,
                                        setup_fim_file_scan_limit_test,
                                        teardown_fim_file_scan_limit_test),
    };
    retval += cmocka_run_group_tests(fim_file_scan_symlink_tests, NULL, NULL);
#endif

    return retval;

}
