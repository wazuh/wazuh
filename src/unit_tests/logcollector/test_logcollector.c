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

#include "shared.h"
#include "logcollector.h"
#include <math.h>
#include <pthread.h>
#include "sha1_op.h"

#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/hash_op_wrappers.h"
#include "../wrappers/libc/stdio_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/externals/cJSON/cJSON_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/wazuh/os_crypto/sha1_op_wrappers.h"
#include "../wrappers/posix/pthread_wrappers.h"
#include "../wrappers/posix/signal_wrappers.h"
#include "../wrappers/posix/unistd_wrappers.h"


extern OSHash *files_status;
extern atomic_int_t _startup_completed;
extern OSHash *msg_queues_table;

bool w_get_hash_context(logreader *lf, EVP_MD_CTX **context, int64_t position);
ssize_t w_set_to_pos(logreader *lf, long pos, int mode);
char * w_save_files_status_to_cJSON();
void w_save_file_status();
void w_logcollector_shutdown(void);
void w_load_files_status(cJSON *global_json);
void w_initialize_file_status();
int w_update_hash_node(char * path, int64_t pos);
int w_set_to_last_line_read(logreader *lf);
void free_files_status_data(os_file_status_t *data);
bool host_ip_in_formats();
void w_logcollector_reject_open_file(logreader * lf, int err);

// Auxiliar structs
typedef struct test_logcollector_s {
    logreader *log_reader;
    EVP_MD_CTX *context;
    os_file_status_t *status;
    OSHashNode *node;
} test_logcollector_t;

extern w_macos_log_vault_t macos_log_vault;
extern w_macos_log_procceses_t * macos_processes;
extern pthread_mutex_t macos_release_mutex;
void w_macos_log_try_restart(logreader * lf);
void w_macos_log_check_resumed(logreader * lf);
static wfd_t * stream_backup;
static wfd_t * show_backup;

// Aux functions
void set_gs_journald_ofe(bool exist, bool ofe, uint64_t timestamp);

/* setup/teardown */

static int setup_group(void **state) {
    test_mode = 1;
    macos_log_vault.is_valid_data = true;
    return 0;
}

static int teardown_group(void **state) {
    test_mode = 0;
    return 0;
}

void free_os_file_status_t_struct(os_file_status_t *data) {
    EVP_MD_CTX_free(data->context);
    os_free(data);
}

static int setup_local_hashmap(void **state) {
    if (setup_hashmap(state) != 0) {
        return 1;
    }
    __real_OSHash_SetFreeDataPointer(mock_hashmap, (void (*)(void *))free_os_file_status_t_struct);
    files_status = mock_hashmap;
    return 0;
}

static int teardown_local_hashmap(void **state) {
    atomic_int_set(&_startup_completed, 0);
    if (teardown_hashmap(state) != 0) {
        return 1;
    }
    return 0;
}

static int setup_log_context(void **state) {
    if (setup_local_hashmap(state) != 0) {
        return 1;
    }

    test_logcollector_t *test_struct = calloc(1, sizeof(test_logcollector_t));
    if (test_struct == NULL) {
        return 1;
    }

    test_struct->log_reader = calloc(1, sizeof(logreader));
    test_struct->context = EVP_MD_CTX_new();
    test_struct->status = calloc(1, sizeof(os_file_status_t));
    test_struct->node = calloc(1, sizeof(OSHashNode));

    if (test_struct->log_reader == NULL || test_struct->context == NULL || test_struct->status == NULL ||
        test_struct->node == NULL) {
        return 1;
    }

    test_struct->log_reader->fp = (FILE *) 1;
    *state = test_struct;
    return 0;
}

static int teardown_log_context(void **state) {
    if (teardown_local_hashmap(state) != 0) {
        return 1;
    }
    test_logcollector_t * test_struct = *state;

    expect_any(__wrap_fclose, _File);
    will_return_always(__wrap_fclose, 0);
    Free_Logreader(test_struct->log_reader);

    free(test_struct->log_reader);
    EVP_MD_CTX_free(test_struct->context);
    free(test_struct->status);
    free(test_struct->node);
    free(test_struct);

    return 0;
}

static int setup_process(void **state) {
    w_macos_log_procceses_t * local_macos_processes = calloc(1, sizeof(w_macos_log_procceses_t));
    os_calloc(1, sizeof(wfd_t), local_macos_processes->show.wfd);
    os_calloc(1, sizeof(wfd_t), local_macos_processes->stream.wfd);
    stream_backup = local_macos_processes->stream.wfd;
    show_backup = local_macos_processes->show.wfd;
    *state = local_macos_processes;

    return 0;
}

static int teardown_process(void **state) {
    w_macos_log_procceses_t * local_macos_processes = *state;

    os_free(stream_backup);
    os_free(show_backup);
    os_free(local_macos_processes);
    macos_log_shutdown = 0;
    macos_processes = NULL;

    return 0;
}

static int setup_regex(void **state) {
    logreader *regex_config = calloc(1, sizeof(logreader));
    regex_config->regex_ignore = NULL;
    regex_config->regex_restrict = NULL;

    regex_config->regex_ignore = OSList_Create();
    if (regex_config->regex_ignore == NULL) {
        merror(MEM_ERROR, errno, strerror(errno));
        return -1;
    }
    OSList_SetFreeDataPointer(regex_config->regex_ignore, (void (*)(void *))w_free_expression);

    regex_config->regex_restrict = OSList_Create();
    if (regex_config->regex_restrict == NULL) {
        merror(MEM_ERROR, errno, strerror(errno));
        return -1;
    }
    OSList_SetFreeDataPointer(regex_config->regex_restrict, (void (*)(void *))w_free_expression);

    *state = regex_config;

    return 0;
}

static int teardown_regex(void **state) {
    logreader *regex_config = *state;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    if (regex_config->regex_ignore) {
        OSList_Destroy(regex_config->regex_ignore);
        regex_config->regex_ignore = NULL;
    }
    if (regex_config->regex_restrict) {
        OSList_Destroy(regex_config->regex_restrict);
        regex_config->regex_restrict = NULL;
    }

    os_free(regex_config);

    return 0;
}

/* wraps */

/* tests */

/* w_get_hash_context */

void test_w_get_hash_context_NULL_file_exist(void ** state) {
    EVP_MD_CTX *context = NULL;
    int64_t position = 10;
    test_logcollector_t *test_struct = *state;

    logreader *lf = test_struct->log_reader;

    lf->file = strdup("/test_path");

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, lf->file);
    will_return(__wrap_OSHash_Get_ex, NULL);

    expect_string(__wrap_OS_SHA1_File_Nbytes_with_fp_check, fname, lf->file);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, mode, OS_BINARY);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, nbytes, position);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, fd_check, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes_with_fp_check, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes_with_fp_check, 0);

    bool ret = w_get_hash_context(lf, &context, position);

    assert_true(ret);
}

void test_w_get_hash_context_NULL_file_not_exist(void ** state) {
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    int64_t position = 10;
    test_logcollector_t *test_struct = *state;
    logreader *lf = test_struct->log_reader;

    lf->file = strdup("/test_path");

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, lf->file);
    will_return(__wrap_OSHash_Get_ex, NULL);

    expect_string(__wrap_OS_SHA1_File_Nbytes_with_fp_check, fname, lf->file);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, mode, OS_BINARY);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, nbytes, position);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, fd_check, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes_with_fp_check, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes_with_fp_check, -1);

    bool ret = w_get_hash_context (lf, &context, position);
    EVP_MD_CTX_free(context);
    assert_false(ret);
}

void test_w_get_hash_context_done(void ** state) {
    int64_t position = 10;
    test_logcollector_t *test_struct = *state;

    logreader *lf = test_struct->log_reader;
    EVP_MD_CTX *context = test_struct->context;
    os_file_status_t *data = test_struct->status;

    lf->file = strdup("/test_path");

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, lf->file);
    will_return(__wrap_OSHash_Get_ex, NULL);

    expect_string(__wrap_OS_SHA1_File_Nbytes_with_fp_check, fname, lf->file);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, mode, OS_BINARY);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, nbytes, position);
    expect_value(__wrap_OS_SHA1_File_Nbytes_with_fp_check, fd_check, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes_with_fp_check, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes_with_fp_check, -1);

    bool ret = w_get_hash_context (lf, &context, position);

    assert_false(ret);
}

/* w_hash_read_line */

/* Hex SHA1 of what the context has hashed so far */
static void hash_read_line_digest(EVP_MD_CTX *context, os_sha1 output) {
    unsigned char md[SHA_DIGEST_LENGTH];
    EVP_MD_CTX *aux = EVP_MD_CTX_new();

    EVP_MD_CTX_copy(aux, context);
    EVP_DigestFinal(aux, md, NULL);
    OS_SHA1_Hexdigest(md, output);
    EVP_MD_CTX_free(aux);
}

void test_w_hash_read_line_hashes_bytes_after_nul(void ** state) {
    logreader lf = { .fp = (FILE *) 1 };
    const char line[] = { 'a', 'b', '\0', 'c', 'd', '\n', '\0' };
    int64_t position = 10;
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    os_sha1 output;

    EVP_DigestInit(context, EVP_sha1());

    expect_any(__wrap_w_ftell, x);
    will_return(__wrap_w_ftell, (int64_t) 16);

    w_hash_read_line(&lf, context, line, &position);

    hash_read_line_digest(context, output);
    /* SHA1 of the 6 bytes "ab\0cd\n" */
    assert_string_equal(output, "d59c6b01e724cf9549f485e1847090b0208f1221");
    assert_int_equal(position, 16);
    EVP_MD_CTX_free(context);
    /* OpenSSL initialisation can leave errno set, and later tests print it */
    errno = 0;
}

void test_w_hash_read_line_ftell_fail(void ** state) {
    logreader lf = { .fp = (FILE *) 1 };
    const char line[] = { 'a', 'b', '\0', 'c', 'd', '\n', '\0' };
    int64_t position = 10;
    EVP_MD_CTX *context = EVP_MD_CTX_new();
    os_sha1 output;

    EVP_DigestInit(context, EVP_sha1());

    expect_any(__wrap_w_ftell, x);
    will_return(__wrap_w_ftell, (int64_t) -1);

    w_hash_read_line(&lf, context, line, &position);

    hash_read_line_digest(context, output);
    /* Without a position the line is hashed up to its first NUL: SHA1 of "ab" */
    assert_string_equal(output, "da23614e02469a0d7c7bd1bdab5c9c474b1904dc");
    assert_int_equal(position, -1);
    EVP_MD_CTX_free(context);
    /* OpenSSL initialisation can leave errno set, and later tests print it */
    errno = 0;
}

/* w_update_file_status */
void test_w_update_file_status_fail_update_add_table_hash(void ** state) {
    char * path = "test/test.log";
    long pos = 0;
    EVP_MD_CTX *context = EVP_MD_CTX_new();

    expect_value(__wrap_OS_SHA1_Stream, buf, NULL);
    will_return(__wrap_OS_SHA1_Stream, "a7a899f25aeda32989d1029839ef2e594835c211");

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, path);
    will_return(__wrap_OSHash_Get_ex, NULL);

    will_return(__wrap_OSHash_Update_ex, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, path);
    will_return(__wrap_OSHash_Add_ex, 0);

    int retval = w_update_file_status(path, pos, context);

    assert_int_equal(retval,-1);
}

void test_w_update_file_status_update_fail_add_OK(void ** state) {

    char * path = "test/test.log";
    long pos = 0;
    EVP_MD_CTX *context = EVP_MD_CTX_new();

    expect_value(__wrap_OS_SHA1_Stream, buf, NULL);
    will_return(__wrap_OS_SHA1_Stream, "a7a899f25aeda32989d1029839ef2e594835c211");

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, path);
    will_return(__wrap_OSHash_Get_ex, NULL);

    will_return(__wrap_OSHash_Update_ex, 0);

    OSHash_Add_ex_check_data = 0;
    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, path);
    will_return(__wrap_OSHash_Add_ex, 2);

    int retval = w_update_file_status(path, pos, context);

    assert_int_equal(retval,0);

}

void test_w_update_file_status_update_OK(void ** state) {
    char * path = "test/test.log";

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    os_file_status_t * data;
    os_malloc(sizeof(os_file_status_t), data);
    data->context = EVP_MD_CTX_new();

    __real_OSHash_Add_ex(mock_hashmap, path, data);

    long pos = 0;
    EVP_MD_CTX *context = EVP_MD_CTX_new();

    expect_value(__wrap_OS_SHA1_Stream, buf, NULL);
    will_return(__wrap_OS_SHA1_Stream, "a7a899f25aeda32989d1029839ef2e594835c211");

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, path);
    will_return(__wrap_OSHash_Get_ex, NULL);

    will_return(__wrap_OSHash_Update_ex, 1);

    int retval = w_update_file_status(path, pos, context);

    assert_int_equal(retval,0);;
}

/* w_set_to_pos */

void test_w_set_to_pos_localfile_NULL(void ** state) {
    logreader *lf = NULL;
    long pos = 0;
    int mode = OS_BINARY;

    int retval = w_set_to_pos(lf, pos, mode);

    assert_int_equal(retval, -1);

}

void test_w_set_to_pos_fseek_error(void ** state) {
    logreader *lf = NULL;
    os_calloc(1, sizeof(logreader), lf);
    lf->fp = (FILE*)1;
    os_strdup("test", lf->file);
    long pos = 0;
    int mode = OS_BINARY;

    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, -1);

    expect_string(__wrap__merror, formatted_msg, "(1116): Could not set position in file 'test' due to [(0)-(Success)].");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 1);

    int retval = w_set_to_pos(lf, pos, mode);

    assert_int_equal(retval, -1);

    os_free(lf->file);
    os_free(lf->fp);
    os_free(lf);
}

void test_w_set_to_pos_OK(void ** state) {
    logreader *lf = NULL;
    os_calloc(1, sizeof(logreader), lf);
    lf->fp = (FILE*)1;
    os_strdup("test", lf->file);
    long pos = 0;
    int mode = OS_BINARY;
    fpos_t position_stack = {.__pos = 1};
    test_position = &position_stack;

    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, 0);

    expect_value(__wrap_w_ftell, x, 1);
    will_return(__wrap_w_ftell, 1);

    ssize_t retval = w_set_to_pos(lf, pos, mode);

    assert_int_equal(retval, 1);

    os_free(lf->file);
    os_free(lf);
}

/* w_save_files_status_to_cJSON */

void test_w_save_files_status_to_cJSON_begin_NULL(void ** state) {
    OSHashNode *hash_node = NULL;

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    char * ret = w_save_files_status_to_cJSON();
    assert_null(ret);
}

void test_w_save_files_status_to_cJSON_OK(void ** state) {
    test_logcollector_t *test_data = *state;

    os_file_status_t * data = test_data->status;
    OSHashNode *hash_node = test_data->node;

    strcpy(data->hash,"test1234");
    data->offset = 5;

    hash_node->key = "test";
    hash_node->data = data;

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddArrayToObject, name, "files");
    will_return(__wrap_cJSON_AddArrayToObject, (cJSON *) 1);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "path");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "hash");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test1234");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "offset");
    expect_string(__wrap_cJSON_AddStringToObject, string, "5");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_function_call(__wrap_cJSON_AddItemToArray);
    will_return(__wrap_cJSON_AddItemToArray, true);

    expect_value(__wrap_OSHash_Next, self, files_status);
    will_return(__wrap_OSHash_Next, NULL);

    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    will_return(__wrap_cJSON_PrintUnformatted, "test_1234");

    expect_function_call(__wrap_cJSON_Delete);

    char * ret = w_save_files_status_to_cJSON();

    assert_string_equal(ret, "test_1234");
}

void test_w_save_files_status_to_cJSON_macos_invalid_vault(void ** state) {
    test_mode = 1;

    OSHashNode *hash_node = NULL;

    strcpy(macos_log_vault.timestamp,"any timestamp");
    macos_log_vault.settings = "my settings";

    expect_function_call(__wrap_pthread_rwlock_rdlock);

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    char * ret = w_save_files_status_to_cJSON();
    assert_null(ret);

}

void test_w_save_files_status_to_cJSON_macos_valid_vault(void ** state) {
    test_mode = 1;

    OSHashNode *hash_node = NULL;
    w_macos_log_procceses_t * bak_macos_processes = macos_processes;
    macos_processes = (w_macos_log_procceses_t *) 1;

    strcpy(macos_log_vault.timestamp,"2021-04-27 08:07:20-0700");
    macos_log_vault.settings = "/usr/bin/log stream --style syslog";

    expect_function_call(__wrap_pthread_rwlock_rdlock);

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_CreateString, string, "2021-04-27 08:07:20-0700");
    will_return(__wrap_cJSON_CreateString, (cJSON *) 1);

    expect_function_call(__wrap_cJSON_AddItemToObject);
    will_return(__wrap_cJSON_AddItemToObject, true);

    expect_string(__wrap_cJSON_CreateString, string, "/usr/bin/log stream --style syslog");
    will_return(__wrap_cJSON_CreateString, (cJSON *) 1);

    expect_function_call(__wrap_cJSON_AddItemToObject);
    will_return(__wrap_cJSON_AddItemToObject, true);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_function_call(__wrap_cJSON_AddItemToObject);
    will_return(__wrap_cJSON_AddItemToObject, true);

    will_return(__wrap_cJSON_PrintUnformatted, "test_1234");

    expect_function_call(__wrap_cJSON_Delete);

    char * ret = w_save_files_status_to_cJSON();

    assert_string_equal(ret, "test_1234");
    macos_processes = bak_macos_processes;

}

void test_w_save_files_status_to_cJSON_journal_valid(void ** state) {
    test_mode = 1;

    OSHashNode * hash_node = NULL;

    strcpy(macos_log_vault.timestamp, "any timestamp");
    macos_log_vault.settings = "my settings";

    expect_function_call(__wrap_pthread_rwlock_rdlock);

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    // Set journald
    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);
    expect_string(__wrap_cJSON_AddStringToObject, name, "timestamp");
    expect_string(__wrap_cJSON_AddStringToObject, string, "123456");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *) 2);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 3);
    expect_function_call(__wrap_cJSON_AddItemToObject);
    will_return(__wrap_cJSON_AddItemToObject, true);

    will_return(__wrap_cJSON_PrintUnformatted, "test_1234");
    expect_function_call(__wrap_cJSON_Delete);

    set_gs_journald_ofe(true, false, 123456);

    assert_non_null(w_save_files_status_to_cJSON());

    set_gs_journald_ofe(false, true, 0);
}

void test_w_save_files_status_invalid_vault(void ** state) {

    test_mode = 1;
    bool back_valid_json = macos_log_vault.is_valid_data;
    macos_log_vault.is_valid_data = false;

    OSHashNode *hash_node = NULL;

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    char * ret = w_save_files_status_to_cJSON();
    assert_null(ret);
    assert_false(macos_log_vault.is_valid_data);
    macos_log_vault.is_valid_data = back_valid_json;

}

void test_w_save_files_status_to_cJSON_data(void ** state) {
    test_mode = 1;

    w_macos_log_procceses_t * bak_macos_processes = macos_processes;
    macos_processes = (w_macos_log_procceses_t *) 1;
    os_file_status_t * data;
    os_calloc(1, sizeof(os_file_status_t), data);
    strcpy(data->hash,"test1234");
    data->offset = 5;

    OSHashNode *hash_node = NULL;
    os_calloc(1, sizeof(OSHashNode), hash_node);
    hash_node->key = "test";
    hash_node->data = data;

    strcpy(macos_log_vault.timestamp,"2021-04-27 08:07:20-0700");
    macos_log_vault.settings = "/usr/bin/log stream --style syslog";

    expect_function_call(__wrap_pthread_rwlock_rdlock);

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddArrayToObject, name, "files");
    will_return(__wrap_cJSON_AddArrayToObject, (cJSON *) 1);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "path");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "hash");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test1234");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "offset");
    expect_string(__wrap_cJSON_AddStringToObject, string, "5");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_function_call(__wrap_cJSON_AddItemToArray);
    will_return(__wrap_cJSON_AddItemToArray, true);

    expect_value(__wrap_OSHash_Next, self, files_status);
    will_return(__wrap_OSHash_Next, NULL);

    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_CreateString, string, "2021-04-27 08:07:20-0700");
    will_return(__wrap_cJSON_CreateString, (cJSON *) 1);

    expect_function_call(__wrap_cJSON_AddItemToObject);
    will_return(__wrap_cJSON_AddItemToObject, true);

    expect_string(__wrap_cJSON_CreateString, string, "/usr/bin/log stream --style syslog");
    will_return(__wrap_cJSON_CreateString, (cJSON *) 1);

    expect_function_call(__wrap_cJSON_AddItemToObject);
    will_return(__wrap_cJSON_AddItemToObject, true);

    expect_function_call(__wrap_cJSON_AddItemToObject);
    will_return(__wrap_cJSON_AddItemToObject, true);

    will_return(__wrap_cJSON_PrintUnformatted, "test_1234");

    expect_function_call(__wrap_cJSON_Delete);

    char * ret = w_save_files_status_to_cJSON();

    assert_string_equal(ret, "test_1234");
    macos_processes = bak_macos_processes;
    os_free(data);
    os_free(hash_node);

}

/* w_save_file_status */

void test_w_save_file_status_str_NULL(void ** state) {
    OSHashNode *hash_node = NULL;
    strcpy(macos_log_vault.timestamp,"any timestamp");
    macos_log_vault.settings = "my settings";

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    w_save_file_status();

}


void test_w_save_file_status_wfopen_error(void ** state) {
    test_logcollector_t *test_data = *state;

    os_file_status_t * data = test_data->status;
    OSHashNode *hash_node = test_data->node;

    strcpy(data->hash,"test1234");
    data->offset = 5;

    hash_node->key = "test";
    hash_node->data = data;

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddArrayToObject, name, "files");
    will_return(__wrap_cJSON_AddArrayToObject, (cJSON *) 1);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "path");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "hash");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test1234");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "offset");
    expect_string(__wrap_cJSON_AddStringToObject, string, "5");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_function_call(__wrap_cJSON_AddItemToArray);
    will_return(__wrap_cJSON_AddItemToArray, true);

    expect_value(__wrap_OSHash_Next, self, files_status);
    will_return(__wrap_OSHash_Next, NULL);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    will_return(__wrap_cJSON_PrintUnformatted, "test_1234");

    expect_function_call(__wrap_cJSON_Delete);

    expect_string(__wrap_wfopen, path, "queue/logcollector/file_status.json.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, 0);

    expect_string(__wrap__merror_exit, formatted_msg, "(1103): Could not open file 'queue/logcollector/file_status.json.tmp' due to [(0)-(Success)].");
    expect_assert_failure(w_save_file_status());
}

void test_w_save_file_status_fwrite_error(void ** state) {
    test_logcollector_t *test_data = *state;

    os_file_status_t * data = test_data->status;
    OSHashNode *hash_node = test_data->node;

    strcpy(data->hash,"test1234");
    data->offset = 5;

    hash_node->key = "test";
    hash_node->data = data;

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddArrayToObject, name, "files");
    will_return(__wrap_cJSON_AddArrayToObject, (cJSON *) 1);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "path");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "hash");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test1234");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "offset");
    expect_string(__wrap_cJSON_AddStringToObject, string, "5");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_function_call(__wrap_cJSON_AddItemToArray);
    will_return(__wrap_cJSON_AddItemToArray, true);

    expect_value(__wrap_OSHash_Next, self, files_status);
    will_return(__wrap_OSHash_Next, NULL);

    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    will_return(__wrap_cJSON_PrintUnformatted, strdup("test_1234"));

    expect_function_call(__wrap_cJSON_Delete);

    expect_string(__wrap_wfopen, path, "queue/logcollector/file_status.json.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, "test");

    will_return(__wrap_fwrite, 0);

    expect_string(__wrap__merror, formatted_msg, "(1110): Could not write file 'queue/logcollector/file_status.json.tmp' due to [(0)-(Success)].");

    expect_function_call(__wrap_clearerr);
    expect_string(__wrap_clearerr, __stream, "test");

    expect_value(__wrap_fclose, _File, "test");
    will_return(__wrap_fclose, 1);

    expect_string(__wrap_unlink, file, "queue/logcollector/file_status.json.tmp");
    will_return(__wrap_unlink, 0);

    w_save_file_status();
}

void test_w_save_file_status_OK(void ** state) {
    test_logcollector_t *test_data = *state;

    os_file_status_t * data = test_data->status;
    OSHashNode *hash_node = test_data->node;

    strcpy(data->hash,"test1234");
    data->offset = 5;

    hash_node->key = "test";
    hash_node->data = data;

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddArrayToObject, name, "files");
    will_return(__wrap_cJSON_AddArrayToObject, (cJSON *) 1);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "path");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "hash");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test1234");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "offset");
    expect_string(__wrap_cJSON_AddStringToObject, string, "5");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_function_call(__wrap_cJSON_AddItemToArray);
    will_return(__wrap_cJSON_AddItemToArray, true);

    expect_value(__wrap_OSHash_Next, self, files_status);
    will_return(__wrap_OSHash_Next, NULL);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    will_return(__wrap_cJSON_PrintUnformatted, strdup("test_1234"));

    expect_function_call(__wrap_cJSON_Delete);

    expect_string(__wrap_wfopen, path, "queue/logcollector/file_status.json.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, "test");

    will_return(__wrap_fwrite, 9);

    expect_value(__wrap_fclose, _File, "test");
    will_return(__wrap_fclose, 0);

    expect_string(__wrap_rename, __old, "queue/logcollector/file_status.json.tmp");
    expect_string(__wrap_rename, __new, "queue/logcollector/file_status.json");
    will_return(__wrap_rename, 0);

    w_save_file_status();
}

/* w_logcollector_shutdown */

void test_w_logcollector_shutdown_releases_macos_and_saves_status(void ** state) {
    OSHashNode *hash_node = NULL;
    strcpy(macos_log_vault.timestamp,"any timestamp");
    macos_log_vault.settings = "my settings";
    macos_processes = NULL;
    macos_log_shutdown = 0;

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    w_logcollector_shutdown();

    assert_int_equal(macos_log_shutdown, 1);
    macos_log_shutdown = 0;
}

void test_w_save_file_status_fclose_error(void ** state) {
    test_logcollector_t *test_data = *state;

    os_file_status_t * data = test_data->status;
    OSHashNode *hash_node = test_data->node;

    strcpy(data->hash,"test1234");
    data->offset = 5;

    hash_node->key = "test";
    hash_node->data = data;

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    expect_value(__wrap_OSHash_Begin, self, files_status);
    will_return(__wrap_OSHash_Begin, hash_node);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddArrayToObject, name, "files");
    will_return(__wrap_cJSON_AddArrayToObject, (cJSON *) 1);

    will_return(__wrap_cJSON_CreateObject, (cJSON *) 1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "path");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "hash");
    expect_string(__wrap_cJSON_AddStringToObject, string, "test1234");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_string(__wrap_cJSON_AddStringToObject, name, "offset");
    expect_string(__wrap_cJSON_AddStringToObject, string, "5");
    will_return(__wrap_cJSON_AddStringToObject, (cJSON *)1);

    expect_function_call(__wrap_cJSON_AddItemToArray);
    will_return(__wrap_cJSON_AddItemToArray, true);

    expect_value(__wrap_OSHash_Next, self, files_status);
    will_return(__wrap_OSHash_Next, NULL);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    will_return(__wrap_cJSON_PrintUnformatted, strdup("test_1234"));

    expect_function_call(__wrap_cJSON_Delete);

    expect_string(__wrap_wfopen, path, "queue/logcollector/file_status.json.tmp");
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, "test");

    will_return(__wrap_fwrite, 9);

    expect_value(__wrap_fclose, _File, "test");
    will_return(__wrap_fclose, EOF);

    expect_string(__wrap__merror, formatted_msg,
                  "Could not close file 'queue/logcollector/file_status.json.tmp': Success");

    expect_string(__wrap_unlink, file, "queue/logcollector/file_status.json.tmp");
    will_return(__wrap_unlink, 0);

    w_save_file_status();
}

/* w_load_files_status */

void test_w_load_files_status_empty_array(void ** state) {
    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";


    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 0);
    // >> w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    
        // >> w_journald_set_status_from_JSON// << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // << w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_path_NULL(void ** state) {
    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_path_str_NULL(void ** state) {
    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_no_file(void ** state) {
    cJSON *global_json = (cJSON*)1;

    char * file = "test";
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, -1);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_hash_NULL(void ** state) {
    cJSON *global_json = (cJSON*)1;

    char * file = "test";
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_hash_str_NULL(void ** state) {
    cJSON *global_json = (cJSON*)1;

    char * file = "test";
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_offset_NULL(void ** state) {
    cJSON *global_json = (cJSON*)1;

    char * file = "test";
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    //Offset
    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_offset_str_NULL(void ** state) {
    cJSON *global_json = (cJSON*)1;

    char * file = "test";
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    //Offset
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);
}

void test_w_load_files_status_invalid_offset(void ** state) {
    cJSON *global_json = (cJSON*)1;

    char * file = "test";
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    //Offset
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "-1");

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_update_add_fail(void ** state) {
    char * file = "test";

    cJSON *global_json = (cJSON*)1;

    int mode = OS_BINARY;
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "32bb98743e298dee0a654a654765c765d765ae80");

    //Offset
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 0);

    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, file);
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__merror, formatted_msg, "(1298): Failure to add 'test' to 'file_status' hash table");

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);
}

void test_w_load_files_status_update_hash_fail (void ** state) {
    char * file = "test";
    char * file2 = "test2";

    cJSON *global_json = (cJSON*)1;

    int mode = OS_BINARY;
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    // The second entry replaces this one, so the mock hash table owns and frees it
    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);
    os_file_status_t * old_data;
    os_malloc(sizeof(os_file_status_t), old_data);
    old_data->context = EVP_MD_CTX_new();
    __real_OSHash_Add_ex(mock_hashmap, file2, old_data);

    // Two entries: the first one cannot be hashed, the second one must still be loaded
    will_return(__wrap_cJSON_GetArraySize, 2);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, file);

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "32bb98743e298dee0a654a654765c765d765ae80");

    //Offset
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, -1);

    expect_string(__wrap__mdebug1, formatted_msg, "(9000): File 'test' no longer exists.");

    // Second entry
    will_return(__wrap_cJSON_GetArrayItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, file2);

    expect_string(__wrap_stat, __file, file2);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "32bb98743e298dee0a654a654765c765d765ae80");

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, file2);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 1);

    //w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    //w_journald_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    w_load_files_status(global_json);
}

void test_w_load_files_status_update_fail(void ** state) {
    char * file = "test";

    cJSON *global_json = (cJSON*)1;

    int mode = OS_BINARY;
    struct stat stat_buf = { .st_mode = S_IFREG };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "32bb98743e298dee0a654a654765c765d765ae80");

    //Offset
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 0);

    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, file);
    will_return(__wrap_OSHash_Add_ex, 2);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON
    w_load_files_status(global_json);

}

void test_w_load_files_status_OK(void ** state) {
    char * file = "test";
    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    os_file_status_t * data;
    os_malloc(sizeof(os_file_status_t), data);
    data->context = EVP_MD_CTX_new();

    __real_OSHash_Add_ex(mock_hashmap, file, data);
    cJSON *global_json = (cJSON*)1;

    int mode = OS_BINARY;
    struct stat stat_buf = { .st_mode = S_IFREG };

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "32bb98743e298dee0a654a654765c765d765ae80");

    //Offset
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 1);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

}

void test_w_load_files_status_valid_timestamp_only(void ** state) {
    test_mode = 1;

    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 0);

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "2021-04-27 08:07:20-0700");

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

    assert_string_equal(macos_log_vault.settings, "my settings");
    assert_string_equal(macos_log_vault.timestamp, "hi 123");
}

void test_w_load_files_status_valid_settings_only(void ** state) {
    test_mode = 1;

    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 0);

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "/usr/bin/log stream --style syslog");

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON

    w_load_files_status(global_json);

    assert_string_equal(macos_log_vault.settings, "my settings");
    assert_string_equal(macos_log_vault.timestamp, "hi 123");

}

void test_w_load_files_status_valid_vault(void ** state) {
    test_mode = 1;

    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    os_strdup("my settings", macos_log_vault.settings);
    macos_log_vault.is_valid_data = false;

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 0);

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "2021-04-27 08:07:20-0700");

    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "/usr/bin/log stream --style syslog");

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON
    
    w_load_files_status(global_json);

    assert_string_equal(macos_log_vault.timestamp, "2021-04-27 08:07:20-0700");
    assert_string_equal(macos_log_vault.settings, "/usr/bin/log stream --style syslog");
    assert_true(macos_log_vault.is_valid_data);

    os_free(macos_log_vault.settings);
}

// Related only to journal
void test_w_load_files_status_jorunal_no_journal_obj(void ** state) {
    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";


    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 0);
    // >> w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // << w_macos_set_status_from_JSON

    // >> w_journald_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // << w_journald_set_status_from_JSON

    w_load_files_status(global_json);
}
void test_w_load_files_status_jorunal_no_journal_timestmap(void ** state) {
    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";


    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 0);
    // >> w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // << w_macos_set_status_from_JSON

    // >> w_journald_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, 0x1);
    will_return(__wrap_cJSON_GetObjectItem, 0x0);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // << w_journald_set_status_from_JSON

    w_load_files_status(global_json);
}
void test_w_load_files_status_jorunal_invalid_timestamp(void ** state) {
    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";


    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 0);
    // >> w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // << w_macos_set_status_from_JSON

    // >> w_journald_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, "invalid timestamp");
    // << w_journald_set_status_from_JSON

    w_load_files_status(global_json);
}
void test_w_load_files_status_jorunal_success(void ** state) {
    cJSON *global_json = (cJSON*)1;
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";


    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 0);
    // >> w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // << w_macos_set_status_from_JSON

    // >> w_journald_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, "123456");
    expect_string(__wrap__mdebug2, formatted_msg, "(9009): Setting last read timestamp to '123456'");
    // << w_journald_set_status_from_JSON

    w_load_files_status(global_json);
}

/* w_initialize_file_status */

void test_w_initialize_file_status_OSHash_Create_fail(void ** state) {
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, NULL);

    expect_string(__wrap__merror_exit, formatted_msg, "(1296): Unable to create a 'file_status' hash table");

    expect_assert_failure(w_initialize_file_status());
}

void test_w_initialize_file_status_OSHash_setSize_fail(void ** state) {
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);

    will_return(__wrap_OSHash_setSize, NULL);

    expect_string(__wrap__merror_exit, formatted_msg, "(1297): Unable to set size of 'file_status' hash table");

    expect_assert_failure(w_initialize_file_status());

}

void test_w_initialize_file_status_fopen_fail(void ** state) {
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);

    will_return(__wrap_OSHash_setSize, 1);

    expect_function_call(__wrap_OSHash_SetFreeDataPointer);
    will_return(__wrap_OSHash_SetFreeDataPointer, 1);

    expect_string(__wrap_wfopen, path, LOCALFILE_STATUS);
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, NULL);

    errno = 0;
    expect_string(__wrap__merror, formatted_msg, "(1103): Could not open file 'queue/logcollector/file_status.json' due to [(0)-(Success)].");

    w_initialize_file_status();
}

void test_w_initialize_file_status_not_found(void ** state) {
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);

    will_return(__wrap_OSHash_setSize, 1);

    expect_function_call(__wrap_OSHash_SetFreeDataPointer);
    will_return(__wrap_OSHash_SetFreeDataPointer, 1);

    expect_string(__wrap_wfopen, path, LOCALFILE_STATUS);
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, NULL);

    errno = ENOENT;

    w_initialize_file_status();

    errno = 0;
}

void test_w_initialize_file_status_fstat_fail(void ** state) {
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);

    will_return(__wrap_OSHash_setSize, 1);

    expect_function_call(__wrap_OSHash_SetFreeDataPointer);
    will_return(__wrap_OSHash_SetFreeDataPointer, 1);

    expect_string(__wrap_wfopen, path, LOCALFILE_STATUS);
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, "test");

    expect_value(__wrap_fileno, __stream, "test");
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, -1);

    errno = 0;
    expect_string(__wrap__merror, formatted_msg, "(1118): Could not retrieve information of file 'queue/logcollector/file_status.json' due to [(0)-(Success)].");

    expect_value(__wrap_fclose, _File, "test");
    will_return(__wrap_fclose, 0);

    w_initialize_file_status();
}

void test_w_initialize_file_status_fread_fail(void ** state) {
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);

    will_return(__wrap_OSHash_setSize, 1);

    expect_function_call(__wrap_OSHash_SetFreeDataPointer);
    will_return(__wrap_OSHash_SetFreeDataPointer, 1);

    expect_string(__wrap_wfopen, path, LOCALFILE_STATUS);
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, "test");

    expect_value(__wrap_fileno, __stream, "test");
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, 4);
    will_return(__wrap_fstat, 0);

    will_return(__wrap_fread, "test");
    will_return(__wrap_fread, 0);

    errno = 0;
    expect_string(__wrap__merror, formatted_msg, "(1115): Could not read from file 'queue/logcollector/file_status.json' due to [(0)-(Success)].");

    expect_function_call(__wrap_clearerr);
    expect_string(__wrap_clearerr, __stream, "test");

    expect_value(__wrap_fclose, _File, "test");
    will_return(__wrap_fclose, 0);

    w_initialize_file_status();
}

void test_w_initialize_file_status_parse_fail(void ** state) {
    char * content = "{\"files\":[{\"path\":\"/var/log/test.log\",";
    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);

    will_return(__wrap_OSHash_setSize, 1);

    expect_function_call(__wrap_OSHash_SetFreeDataPointer);
    will_return(__wrap_OSHash_SetFreeDataPointer, 1);

    expect_string(__wrap_wfopen, path, LOCALFILE_STATUS);
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, "test");

    expect_value(__wrap_fileno, __stream, "test");
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, strlen(content));
    will_return(__wrap_fstat, 0);

    will_return(__wrap_fread, content);
    will_return(__wrap_fread, strlen(content));

    expect_string(__wrap__mwarn, formatted_msg, "(8023): Could not parse the last read positions in 'queue/logcollector/file_status.json'. Files will be read from their end.");

    expect_value(__wrap_fclose, _File, "test");
    will_return(__wrap_fclose, 0);

    w_initialize_file_status();
}

/* cJSON allocations made by the real parser, freed by the test because cJSON_Delete is wrapped */
static void * cjson_allocs[64];

static void * cjson_tracked_malloc(size_t size) {
    void * ptr = malloc(size);
    for (size_t i = 0; ptr != NULL && i < sizeof(cjson_allocs) / sizeof(cjson_allocs[0]); i++) {
        if (cjson_allocs[i] == NULL) {
            cjson_allocs[i] = ptr;
            break;
        }
    }
    return ptr;
}

static void cjson_tracked_free(void * ptr) {
    for (size_t i = 0; ptr != NULL && i < sizeof(cjson_allocs) / sizeof(cjson_allocs[0]); i++) {
        if (cjson_allocs[i] == ptr) {
            cjson_allocs[i] = NULL;
        }
    }
    free(ptr);
}

static void cjson_tracked_release(void) {
    for (size_t i = 0; i < sizeof(cjson_allocs) / sizeof(cjson_allocs[0]); i++) {
        free(cjson_allocs[i]);
        cjson_allocs[i] = NULL;
    }
    cJSON_InitHooks(NULL);
}

void test_w_initialize_file_status_OK(void ** state) {
    int mode = OS_BINARY;
    char * file = "test";
    struct stat stat_buf = { .st_mode = S_IFREG };

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);
    os_file_status_t * data;
    os_malloc(sizeof(os_file_status_t), data);
    data->context = EVP_MD_CTX_new();

    __real_OSHash_Add_ex(mock_hashmap, file, data);

    expect_function_call(__wrap_OSHash_Create);
    will_return(__wrap_OSHash_Create, 1);

    will_return(__wrap_OSHash_setSize, 1);

    expect_function_call(__wrap_OSHash_SetFreeDataPointer);
    will_return(__wrap_OSHash_SetFreeDataPointer, 1);

    // A status file larger than OS_MAXSTR must be read whole: a truncated JSON would not parse
    cJSON_Hooks hooks = { .malloc_fn = cjson_tracked_malloc, .free_fn = cjson_tracked_free };
    cJSON_InitHooks(&hooks);

    size_t pad_len = OS_MAXSTR + 1024;
    char * content = NULL;
    os_calloc(pad_len + 64, sizeof(char), content);
    strcpy(content, "{\"files\":[],\"pad\":\"");
    memset(content + strlen(content), 'x', pad_len);
    strcat(content, "\"}");

    expect_string(__wrap_wfopen, path, LOCALFILE_STATUS);
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, "test");

    expect_value(__wrap_fileno, __stream, "test");
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, strlen(content));
    will_return(__wrap_fstat, 0);

    will_return(__wrap_fread, content);
    will_return(__wrap_fread, strlen(content));

    //w_load_files_status

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    //Hash
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "32bb98743e298dee0a654a654765c765d765ae80");

    //Offset
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "1");

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 1);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    //w_journald_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetStringValue, NULL);

    expect_function_call(__wrap_cJSON_Delete);

    expect_value(__wrap_fclose, _File, "test");
    will_return(__wrap_fclose, 0);

    w_initialize_file_status();

    os_free(content);
    cjson_tracked_release();
}

/* w_update_hash_node */

void test_w_update_hash_node_path_NULL(void ** state) {
    char * path = NULL;

    int ret = w_update_hash_node(path, 0);

    assert_int_equal(ret, -1);

}

void test_w_update_hash_node_update_fail(void ** state) {
    int mode = OS_BINARY;
    char * path = "test";

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, path);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 0);

    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, path);
    will_return(__wrap_OSHash_Add_ex, 2);

    int ret = w_update_hash_node(path, 0);

    assert_int_equal(ret, 0);
}

void test_w_update_hash_node_sha_fail(void ** state) {
    int mode = OS_BINARY;

    char * path = "test";

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, path);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, -1);

    expect_string(__wrap__merror, formatted_msg, "(1969): Failure to generate the SHA1 hash from file 'test'");

    int ret = w_update_hash_node(path, 0);

    assert_int_equal(ret, -1);

}

void test_w_update_hash_node_add_fail(void ** state) {
    int mode = OS_BINARY;

    char * path = "test";

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, path);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 0);

    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, path);
    will_return(__wrap_OSHash_Add_ex, 0);

    int ret = w_update_hash_node(path, 0);

    assert_int_equal(ret, -1);

}

void test_w_update_hash_node_OK(void ** state) {
    int mode = OS_BINARY;
    char * path = "test";

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);
    os_file_status_t * data;
    os_malloc(sizeof(os_file_status_t), data);
    data->context = EVP_MD_CTX_new();

    __real_OSHash_Add_ex(mock_hashmap, path, data);

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, path);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 1);

    int ret = w_update_hash_node(path, 0);

    assert_int_equal(ret, 0);
}

/*  w_set_to_last_line_read */
void test_w_set_to_last_line_read_null_reader(void ** state) {
    logreader lf = {0};
    int ret = w_set_to_last_line_read(&lf);
    assert_int_equal(ret, 0);

}

void test_w_set_to_last_line_read_OSHash_Get_ex_fail(void ** state) {
    fpos_t position_stack = {.__pos = 1};
    logreader log_reader = {.fp = (FILE *)1, .file = "test"};

    test_position = &position_stack;
    atomic_int_set(&_startup_completed, 0);

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);
    os_file_status_t * data;
    os_malloc(sizeof(os_file_status_t), data);
    data->context = EVP_MD_CTX_new();

    __real_OSHash_Add_ex(mock_hashmap, log_reader.file, data);

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, NULL);

    //w_set_pos
    int mode = OS_BINARY;

    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, 0);

    expect_value(__wrap_w_ftell, x, 1);
    will_return(__wrap_w_ftell, 1);

    //w_update_hash_node
    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, log_reader.file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 1);

    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, 0);
}

/* Runtime case: _startup_completed == 1, no bookmark → SEEK_SET (read from beginning) */
void test_w_set_to_last_line_read_no_bookmark_runtime(void ** state) {
    fpos_t position_stack = {.__pos = 1};
    logreader log_reader = {.fp = (FILE *)1, .file = "test"};

    test_position = &position_stack;

    atomic_int_set(&_startup_completed, 1);

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);
    os_file_status_t * data;
    os_malloc(sizeof(os_file_status_t), data);
    data->context = EVP_MD_CTX_new();

    __real_OSHash_Add_ex(mock_hashmap, log_reader.file, data);

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, NULL);

    // Expect debug message for runtime discovery
    expect_string(__wrap__mdebug1, formatted_msg,
        "New file 'test' discovered at runtime with no bookmark. Reading from beginning.");

    //w_set_pos (SEEK_SET: runtime, no bookmark — read from beginning)
    long pos = 0;
    int mode = OS_BINARY;

    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, 0);

    expect_value(__wrap_w_ftell, x, 1);
    will_return(__wrap_w_ftell, 0);

    //w_update_hash_node with offset 0 (beginning of file)
    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, log_reader.file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 1);

    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, 0);
}

/* Runtime case: _startup_completed == 1, no bookmark, w_update_hash_node fails */
void test_w_set_to_last_line_read_no_bookmark_runtime_hash_error(void ** state) {
    fpos_t position_stack = {.__pos = 1};
    logreader log_reader = {.fp = (FILE *)1, .file = "test"};

    test_position = &position_stack;

    atomic_int_set(&_startup_completed, 1);

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);
    os_file_status_t * data;
    os_malloc(sizeof(os_file_status_t), data);
    data->context = EVP_MD_CTX_new();

    __real_OSHash_Add_ex(mock_hashmap, log_reader.file, data);

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, NULL);

    expect_string(__wrap__mdebug1, formatted_msg,
        "New file 'test' discovered at runtime with no bookmark. Reading from beginning.");

    //w_set_pos (SEEK_SET)
    int mode = OS_BINARY;

    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, 0);

    expect_value(__wrap_w_ftell, x, 1);
    will_return(__wrap_w_ftell, 0);

    //w_update_hash_node fails
    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, log_reader.file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 0);

    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, log_reader.file);
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__merror, formatted_msg,
        "(1299): Failure to update 'test' to 'file_status' hash table");

    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, 0);
}

/* Startup case: _startup_completed == 0, no bookmark, w_update_hash_node fails */
void test_w_set_to_last_line_read_no_bookmark_startup_hash_error(void ** state) {
    fpos_t position_stack = {.__pos = 1};
    logreader log_reader = {.fp = (FILE *)1, .file = "test"};

    test_position = &position_stack;

    atomic_int_set(&_startup_completed, 0);

    expect_function_call(__wrap_pthread_rwlock_wrlock);
    expect_function_call(__wrap_pthread_rwlock_unlock);
    os_file_status_t * data;
    os_malloc(sizeof(os_file_status_t), data);
    data->context = EVP_MD_CTX_new();

    __real_OSHash_Add_ex(mock_hashmap, log_reader.file, data);

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, NULL);

    //w_set_pos (SEEK_END: startup)
    int mode = OS_BINARY;

    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, 0);

    // w_ftell called once inside w_set_to_pos; return value used as end_pos
    expect_value(__wrap_w_ftell, x, 1);
    will_return(__wrap_w_ftell, 100);

    //w_update_hash_node fails
    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, log_reader.file);
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 100);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 0);

    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, log_reader.file);
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__merror, formatted_msg,
        "(1299): Failure to update 'test' to 'file_status' hash table");

    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, 0);
}

void test_w_set_to_last_line_read_fstat_fail(void ** state) {
    os_file_status_t *data = *state;

    logreader log_reader = {.fp = (FILE *)1, .file = "test"};

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, 1);

    expect_value(__wrap_fileno, __stream, log_reader.fp);
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0040000);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, -1);

    expect_string(__wrap__merror, formatted_msg, "(1118): Could not retrieve information of file 'test' due to [(0)-(Success)].");


    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, -1);
}

void test_w_set_to_last_line_read_OS_SHA1_File_Nbytes_fail(void ** state) {
    int mode = OS_BINARY;

    os_file_status_t data = {0};
    fpos_t position_stack = {.__pos = 1};
    logreader log_reader = {.fp = (FILE *)1, .file= "test"};
    test_position = &position_stack;

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, &data);

    expect_value(__wrap_fileno, __stream, log_reader.fp);
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0040000);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, 1);

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, "test");
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 0);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, -1);

    expect_string(__wrap__merror, formatted_msg, "(1969): Failure to generate the SHA1 hash from file 'test'");
    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, -1);
}

void test_w_set_to_last_line_read_diferent_file(void ** state) {
    int mode = OS_BINARY;
    os_file_status_t data = {.hash = "1234", .offset = 1};
    logreader log_reader = {.fp = (FILE *)1, .file= "test"};

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, &data);

    expect_value(__wrap_fileno, __stream, log_reader.fp);
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0040000);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, 1);

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, "test");
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "32bb98743e298dee0a654a654765c765d765ae80");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    //w_set_pos
    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, -1);

    expect_string(__wrap__merror, formatted_msg, "(1116): Could not set position in file 'test' due to [(0)-(Success)].");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 1);

    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, -1);
}

void test_w_set_to_last_line_read_same_file(void ** state) {
    int mode = OS_BINARY;

    os_file_status_t data = {.hash = "1234", .offset = 1};
    logreader log_reader = {.fp = (FILE *)1, .file= "test", .diff_max_size = 0};

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, &data);

    expect_value(__wrap_fileno, __stream, log_reader.fp);
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0040000);
    will_return(__wrap_fstat, 1);
    will_return(__wrap_fstat, 1);

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, "test");
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "1234");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    //w_set_pos
    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 1);
    will_return(__wrap_w_fseek, -1);

    expect_string(__wrap__merror, formatted_msg, "(1116): Could not set position in file 'test' due to [(0)-(Success)].");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 1);

    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, -1);
}

void test_w_set_to_last_line_read_same_file_rotate(void ** state) {
    int mode = OS_BINARY;
    logreader log_reader = {.fp = (FILE *)1, .file= "test", .diff_max_size = 0};
    os_file_status_t data = {.hash = "1234", .offset = 1};

    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, &data);

    expect_value(__wrap_fileno, __stream, log_reader.fp);
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0040000);
    will_return(__wrap_fstat, 10);
    will_return(__wrap_fstat, 1);

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, "test");
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "1234");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, -1);

    expect_string(__wrap__merror, formatted_msg, "(1116): Could not set position in file 'test' due to [(0)-(Success)].");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 1);

    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, -1);
}

void test_w_set_to_last_line_read_update_hash_node_error(void ** state) {
    int mode = OS_BINARY;
    logreader log_reader = {.fp = (FILE *)1, .file= "test", .diff_max_size = 0};
    os_file_status_t data = {.hash = "1234", .offset = 1};


    expect_any(__wrap_OSHash_Get_ex, self);
    expect_string(__wrap_OSHash_Get_ex, key, "test");
    will_return(__wrap_OSHash_Get_ex, &data);

    expect_value(__wrap_fileno, __stream, log_reader.fp);
    will_return(__wrap_fileno, 1);

    expect_value(__wrap_fstat, __fd, 1);
    will_return(__wrap_fstat, 0040000);
    will_return(__wrap_fstat, 10);
    will_return(__wrap_fstat, 1);

    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, "test");
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "1234");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    //w_set_pos

    os_calloc(1, sizeof(fpos_t), test_position);
    test_position->__pos = 1;

    expect_any(__wrap_w_fseek, x);
    expect_value(__wrap_w_fseek, pos, 0);
    will_return(__wrap_w_fseek, 0);

    expect_value(__wrap_w_ftell, x, 1);
    will_return(__wrap_w_ftell, 1);

    //w_update_hash_node
    expect_string(__wrap_OS_SHA1_File_Nbytes, fname, "test");
    expect_value(__wrap_OS_SHA1_File_Nbytes, mode, mode);
    expect_value(__wrap_OS_SHA1_File_Nbytes, nbytes, 1);
    will_return(__wrap_OS_SHA1_File_Nbytes, "1234");
    will_return(__wrap_OS_SHA1_File_Nbytes, 1);

    will_return(__wrap_OSHash_Update_ex, 0);

    expect_value(__wrap_OSHash_Add_ex, self, files_status);
    expect_string(__wrap_OSHash_Add_ex, key, log_reader.file);
    will_return(__wrap_OSHash_Add_ex, 0);

    expect_string(__wrap__merror, formatted_msg, "(1299): Failure to update 'test' to 'file_status' hash table");

    int ret = w_set_to_last_line_read(&log_reader);

    assert_int_equal(ret, 1);
}

/* _macos_release_log_show */

void test_w_macos_release_log_show_not_launched(void ** state) {
    macos_processes = *state;
    macos_processes->show.wfd = NULL;

    w_macos_release_log_show();

}

void test_w_macos_release_log_show_launched_and_running(void ** state) {

    macos_processes = *state;
    macos_processes->show.wfd->pid = 10;

    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log show` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_show();

    assert_null(macos_processes->show.wfd);

}

void test_w_macos_release_log_show_launched_and_running_with_child(void ** state) {

    macos_processes = *state;
    macos_processes->show.wfd->pid = 10;
    macos_processes->show.child = 11;

    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log show` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 11);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_show();

    assert_null(macos_processes->show.wfd);

}

void test_w_macos_release_log_show_launched_and_not_running(void ** state) {

    macos_processes = *state;
    macos_processes->show.wfd->pid = 0;
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log show` resources.");
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_show();

    assert_null(macos_processes->show.wfd);

}

/* w_macos_release_log_stream */

void test_w_macos_release_log_stream_not_launched(void ** state) {

    macos_processes = *state;
    macos_processes->stream.wfd = NULL;

    w_macos_release_log_stream();

}

void test_w_macos_release_log_stream_launched_and_running(void ** state) {

    macos_processes = *state;
    macos_processes->stream.wfd->pid = 10;
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_stream();

    assert_null(macos_processes->stream.wfd);

}

void test_w_macos_release_log_stream_launched_and_running_with_child(void ** state) {

    macos_processes = *state;
    macos_processes->stream.wfd->pid = 10;
    macos_processes->stream.child = 11;
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 11);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_stream();

    assert_null(macos_processes->stream.wfd);

}

void test_w_macos_release_log_stream_launched_and_not_running(void ** state) {

    macos_processes = *state;
    macos_processes->stream.wfd->pid = 0;
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_stream();

    assert_null(macos_processes->stream.wfd);

}

/* w_macos_release_log_execution */

void test_w_macos_release_log_execution_log_stream_and_show_not_launched(void ** state) {

    macos_processes = *state;
    macos_processes->show.wfd = NULL;
    macos_processes->stream.wfd = NULL;

    w_macos_release_log_execution();

}

/* The reader must see the shutdown flag before the child is killed */
static int check_sigterm_after_shutdown(const LargestIntegralType value, __attribute__((unused)) const LargestIntegralType data) {
    return value == SIGTERM && macos_log_shutdown == 1;
}

void test_w_macos_release_log_execution_log_stream_and_show_launched_and_running(void ** state) {

    macos_processes = *state;
    macos_processes->show.wfd->pid =10;
    macos_processes->stream.wfd->pid = 11;

    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log show` resources.");
    expect_check(__wrap_kill, sig, check_sigterm_after_shutdown, 0);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 11);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_execution();

    assert_null(macos_processes->stream.wfd);
    assert_null(macos_processes->show.wfd);
    assert_int_equal(macos_log_shutdown, 1);

}

void test_w_macos_release_log_execution_log_stream_launched_and_show_not_launched(void ** state) {

    macos_processes = *state;
    macos_processes->show.wfd = NULL;
    macos_processes->stream.wfd->pid = 10;

    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_execution();

    assert_null(macos_processes->stream.wfd);

}

void test_w_macos_release_log_execution_log_stream_not_launched_and_show_launched(void ** state) {

    macos_processes = *state;
    macos_processes->show.wfd->pid = 10;
    macos_processes->stream.wfd = NULL;

    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log show` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_execution();

    assert_null(macos_processes->show.wfd);

}

/* w_macos_log_reader */

static time_t macos_reader_now;

time_t __wrap_w_get_monotonic_time(void) {
    return macos_reader_now;
}

static bool macos_restart_sets_shutdown;

/* The first `macos_trylock_busy` calls to pthread_mutex_trylock report a busy mutex */
static int macos_trylock_busy;
static int macos_trylock_calls;

int __real_pthread_mutex_trylock(pthread_mutex_t * mutex);

int __wrap_pthread_mutex_trylock(pthread_mutex_t * mutex) {
    macos_trylock_calls++;
    if (macos_trylock_busy > 0) {
        macos_trylock_busy--;
        return EBUSY;
    }
    return __real_pthread_mutex_trylock(mutex);
}

static int teardown_macos_shutdown(void ** state) {
    macos_log_shutdown = 0;
    macos_restart_sets_shutdown = false;
    macos_trylock_busy = 0;
    return 0;
}

static int teardown_process_macos_shutdown(void ** state) {
    teardown_macos_shutdown(state);
    return teardown_process(state);
}

void __wrap_w_macos_restart_log_env(logreader * lf) {
    function_called();
    /* `log` is started with the release mutex held */
    assert_int_equal(pthread_mutex_trylock(&macos_release_mutex), EBUSY);
    lf->macos_log->state = mock_type(bool) ? LOG_RUNNING_STREAM : LOG_NOT_RUNNING;
    if (macos_restart_sets_shutdown) {
        macos_log_shutdown = 1;
    }
}

static int macos_reader_reads;
static logreader * macos_reader_logff_bak;

static void * read_macos_stub(logreader * lf, __attribute__((unused)) int * rc, __attribute__((unused)) int drop_it) {
    assert_int_equal(pthread_mutex_trylock(&lf->mutex), EBUSY);
    if (++macos_reader_reads == 2) {
        lf->macos_log->state = LOG_NOT_RUNNING;
    }
    return NULL;
}

static int setup_macos_log_reader(void ** state) {
    static logreader files[3];
    static w_macos_log_config_t macos_log;
    static char syslog_format[] = "syslog";
    static char macos_format[] = "macos";

    memset(files, 0, sizeof(files));
    memset(&macos_log, 0, sizeof(macos_log));
    files[0].logformat = syslog_format;
    files[1].logformat = macos_format;
    files[1].macos_log = &macos_log;
    files[1].read = read_macos_stub;
    macos_log.state = LOG_RUNNING_STREAM;
    w_mutex_init(&files[1].mutex, NULL);

    macos_reader_logff_bak = logff;
    logff = files;
    macos_reader_reads = 0;
    macos_reader_now = 1000;
    *state = files;
    return 0;
}

static int teardown_macos_log_reader(void ** state) {
    logreader * files = *state;

    w_mutex_destroy(&files[1].mutex);
    logff = macos_reader_logff_bak;
    macos_log_shutdown = 0;
    return 0;
}

static void expect_macos_log_reader_loops(int loops) {
    for (int i = 0; i < loops; i++) {
        will_return(__wrap_FOREVER, 1);
        expect_function_call(__wrap_pthread_rwlock_rdlock);
        expect_function_call(__wrap_pthread_rwlock_unlock);
    }
}

void test_w_macos_log_reader_stops_with_process_when_not_restartable(void ** state) {
    expect_macos_log_reader_loops(3);

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 2);
}

void test_w_macos_log_reader_logs_resumed_after_healthy_run(void ** state) {
    logreader * files = *state;

    /* `log` has run for MACOS_LOG_HEALTHY_RUN_S inside a failure streak: the read that follows ends the streak */
    files[1].macos_log->restart_streak = true;
    files[1].macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S;
    expect_macos_log_reader_loops(3);
    expect_string(__wrap__minfo, formatted_msg, "(9206): macOS 'log' process running again, collection resumed.");

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 2);
    assert_false(files[1].macos_log->restart_streak);
}

void test_w_macos_log_reader_no_resumed_when_log_died_in_read(void ** state) {
    logreader * files = *state;

    /* The first read finds `log` dead: no resumed line for it, whatever its run time */
    macos_reader_reads = 1;
    files[1].macos_log->restart_streak = true;
    files[1].macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S;
    expect_macos_log_reader_loops(2);

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 2);
    assert_true(files[1].macos_log->restart_streak);
}

void test_w_macos_log_reader_restarts_dead_process(void ** state) {
    logreader * files = *state;

    /* The process dies after the second read, the thread schedules the restart and keeps running */
    files[1].macos_log->restartable = true;
    expect_macos_log_reader_loops(3);
    expect_string(__wrap__minfo, formatted_msg, "(9205): Restarting macOS 'log' process in 5 seconds.");
    will_return(__wrap_FOREVER, 0);

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 2);
    assert_int_equal(files[1].macos_log->state, LOG_NOT_RUNNING);
    assert_int_equal(files[1].macos_log->next_restart, macos_reader_now + MACOS_LOG_RESTART_MIN_DELAY_S);
}

void test_w_macos_log_reader_resumes_reading_after_restart(void ** state) {
    logreader * files = *state;

    files[1].macos_log->state = LOG_NOT_RUNNING;
    files[1].macos_log->restartable = true;
    files[1].macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    files[1].macos_log->next_restart = macos_reader_now - 1;

    /* First pass restarts and reads, second pass only reads */
    will_return(__wrap_FOREVER, 1);
    expect_function_call(__wrap_pthread_rwlock_rdlock);
    expect_function_call(__wrap_w_macos_restart_log_env);
    expect_function_call(__wrap_pthread_rwlock_unlock);
    will_return(__wrap_w_macos_restart_log_env, true);
    expect_macos_log_reader_loops(1);
    will_return(__wrap_FOREVER, 0);

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 2);
    assert_int_equal(files[1].macos_log->next_restart, 0);
    assert_int_equal(files[1].macos_log->started_at, macos_reader_now);
}

void test_w_macos_log_reader_does_not_restart_on_shutdown(void ** state) {
    logreader * files = *state;

    files[1].macos_log->state = LOG_NOT_RUNNING;
    files[1].macos_log->restartable = true;
    files[1].macos_log->next_restart = macos_reader_now - 1;
    macos_log_shutdown = 1;
    expect_macos_log_reader_loops(1);

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 0);
    assert_int_equal(files[1].macos_log->next_restart, macos_reader_now - 1);
}

/* w_macos_log_try_restart */

static w_macos_log_config_t * setup_try_restart(void ** state, logreader * lf) {
    static w_macos_log_config_t macos_log;

    memset(&macos_log, 0, sizeof(macos_log));
    memset(lf, 0, sizeof(*lf));
    lf->macos_log = &macos_log;
    macos_reader_now = 1000;
    return &macos_log;
}

void test_w_macos_log_try_restart_first_death_schedules_min_delay(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->started_at = macos_reader_now - 3600;
    expect_string(__wrap__minfo, formatted_msg, "(9205): Restarting macOS 'log' process in 5 seconds.");

    w_macos_log_try_restart(&lf);

    assert_int_equal(macos_log->restart_delay, MACOS_LOG_RESTART_MIN_DELAY_S);
    assert_int_equal(macos_log->next_restart, macos_reader_now + MACOS_LOG_RESTART_MIN_DELAY_S);
}

void test_w_macos_log_try_restart_waits_until_due(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->next_restart = macos_reader_now + 1;

    w_macos_log_try_restart(&lf);

    assert_int_equal(macos_log->next_restart, macos_reader_now + 1);
}

void test_w_macos_log_try_restart_when_due(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->next_restart = macos_reader_now;
    expect_function_call(__wrap_w_macos_restart_log_env);
    will_return(__wrap_w_macos_restart_log_env, true);

    w_macos_log_try_restart(&lf);

    assert_int_equal(macos_log->next_restart, 0);
    assert_int_equal(macos_log->started_at, macos_reader_now);
    assert_int_equal(macos_log->state, LOG_RUNNING_STREAM);
}

void test_w_macos_log_try_restart_no_restart_on_shutdown(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->next_restart = macos_reader_now;
    macos_log_shutdown = 1;

    w_macos_log_try_restart(&lf);

    assert_int_equal(macos_log->next_restart, macos_reader_now);
    assert_int_equal(macos_log->state, LOG_NOT_RUNNING);
    /* The release mutex was not left locked */
    assert_int_equal(pthread_mutex_trylock(&macos_release_mutex), 0);
    pthread_mutex_unlock(&macos_release_mutex);
}

void test_w_macos_log_try_restart_backoff_grows_on_fast_failure(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);
    const unsigned int expected[] = {5, 10, 20, 40, 60, 60};
    char message[128];

    assert_int_equal(MACOS_LOG_HEALTHY_RUN_S, 60);

    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); i++) {
        /* The restarted process dies two seconds after it started */
        macos_log->started_at = macos_reader_now - 2;
        macos_log->next_restart = 0;
        macos_log->restart_delay = (i == 0) ? 0 : expected[i - 1];
        snprintf(message, sizeof(message), "(9205): Restarting macOS 'log' process in %u seconds.", expected[i]);
        if (expected[i] == MACOS_LOG_RESTART_MIN_DELAY_S) {
            expect_string(__wrap__minfo, formatted_msg, message);
        } else {
            expect_string(__wrap__mdebug1, formatted_msg, message);
        }

        w_macos_log_try_restart(&lf);

        assert_int_equal(macos_log->restart_delay, expected[i]);
        assert_int_equal(macos_log->next_restart, macos_reader_now + expected[i]);
        /* The streak starts with the second failure */
        assert_int_equal(macos_log->restart_streak, expected[i] > MACOS_LOG_RESTART_MIN_DELAY_S);
    }
}

void test_w_macos_log_try_restart_backoff_grows_just_before_healthy_run(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S + 1;
    expect_string(__wrap__mdebug1, formatted_msg, "(9205): Restarting macOS 'log' process in 10 seconds.");

    w_macos_log_try_restart(&lf);

    assert_int_equal(macos_log->restart_delay, 2 * MACOS_LOG_RESTART_MIN_DELAY_S);
    assert_true(macos_log->restart_streak);
}

void test_w_macos_log_try_restart_backoff_resets_after_healthy_run(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_delay = MACOS_LOG_RESTART_MAX_DELAY_S;
    macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S;
    expect_string(__wrap__minfo, formatted_msg, "(9205): Restarting macOS 'log' process in 5 seconds.");

    w_macos_log_try_restart(&lf);

    assert_int_equal(macos_log->restart_delay, MACOS_LOG_RESTART_MIN_DELAY_S);
}

void test_w_macos_log_try_restart_failed_exec_doubles_delay(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->next_restart = macos_reader_now;
    expect_function_call(__wrap_w_macos_restart_log_env);
    will_return(__wrap_w_macos_restart_log_env, false);

    w_macos_log_try_restart(&lf);

    /* `log` could not be executed: the next attempt is scheduled with a longer wait */
    expect_string(__wrap__mdebug1, formatted_msg, "(9205): Restarting macOS 'log' process in 10 seconds.");

    w_macos_log_try_restart(&lf);

    assert_int_equal(macos_log->next_restart, macos_reader_now + 10);
}

void test_w_macos_log_try_restart_releases_processes_when_shutdown_during_restart(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_processes = *state;
    macos_processes->show.wfd = NULL;
    macos_processes->stream.wfd->pid = 10;

    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->next_restart = macos_reader_now;
    macos_restart_sets_shutdown = true;
    expect_function_call(__wrap_w_macos_restart_log_env);
    will_return(__wrap_w_macos_restart_log_env, true);

    /* The agent started to stop while `log` was being executed */
    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_log_try_restart(&lf);

    assert_null(macos_processes->stream.wfd);
}

void test_w_macos_log_try_restart_log_error_is_restarted_once(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restartable = true;
    macos_log->log_error = true;
    macos_log->started_at = macos_reader_now - 2;
    expect_string(__wrap__minfo, formatted_msg, "(9205): Restarting macOS 'log' process in 5 seconds.");

    w_macos_log_try_restart(&lf);

    /* The error may be transient, so `log` gets one more try */
    assert_true(macos_log->restartable);
    assert_true(macos_log->error_restarted);
    assert_false(macos_log->log_error);
    assert_int_equal(macos_log->next_restart, macos_reader_now + MACOS_LOG_RESTART_MIN_DELAY_S);
}

void test_w_macos_log_try_restart_log_error_twice_is_not_restarted(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restartable = true;
    macos_log->log_error = true;
    macos_log->error_restarted = true;
    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->started_at = macos_reader_now - 2;
    expect_string(__wrap__mwarn, formatted_msg, "(8024): macOS 'log' process stopped after reporting an error and "
                  "will not be restarted. Check the 'log:' error above and the <query> option of the 'macos' localfile.");

    w_macos_log_try_restart(&lf);

    assert_false(macos_log->restartable);
    assert_int_equal(macos_log->next_restart, 0);
    assert_int_equal(macos_log->state, LOG_NOT_RUNNING);
}

void test_w_macos_log_try_restart_death_without_error_clears_error_restart(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restartable = true;
    macos_log->error_restarted = true;
    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->started_at = macos_reader_now - 2;
    expect_string(__wrap__mdebug1, formatted_msg, "(9205): Restarting macOS 'log' process in 10 seconds.");

    w_macos_log_try_restart(&lf);

    /* The restarted `log` died without an error line, so a later error starts the count again */
    assert_true(macos_log->restartable);
    assert_false(macos_log->error_restarted);
}

void test_w_macos_log_try_restart_log_error_after_healthy_run_is_restarted(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restartable = true;
    macos_log->log_error = true;
    macos_log->error_restarted = true;
    macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S;
    expect_string(__wrap__minfo, formatted_msg, "(9205): Restarting macOS 'log' process in 5 seconds.");

    w_macos_log_try_restart(&lf);

    /* The error line did not make `log` die: the restart is scheduled as for any other death */
    assert_true(macos_log->restartable);
    assert_false(macos_log->log_error);
    assert_false(macos_log->error_restarted);
    assert_int_equal(macos_log->next_restart, macos_reader_now + MACOS_LOG_RESTART_MIN_DELAY_S);
}

void test_w_macos_log_try_restart_log_error_after_a_restart_is_restarted(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restartable = true;
    macos_log->log_error = true;
    macos_log->restart_delay = MACOS_LOG_RESTART_MIN_DELAY_S;
    macos_log->started_at = macos_reader_now - 2;
    expect_string(__wrap__mdebug1, formatted_msg, "(9205): Restarting macOS 'log' process in 10 seconds.");

    w_macos_log_try_restart(&lf);

    /* A first error inside a failure streak also gets one more try */
    assert_true(macos_log->restartable);
    assert_true(macos_log->error_restarted);
    assert_false(macos_log->log_error);
    assert_int_equal(macos_log->next_restart, macos_reader_now + 2 * MACOS_LOG_RESTART_MIN_DELAY_S);
}

void test_w_macos_log_try_restart_log_error_just_before_healthy_run_is_not_restarted(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restartable = true;
    macos_log->log_error = true;
    macos_log->error_restarted = true;
    macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S + 1;
    expect_string(__wrap__mwarn, formatted_msg, "(8024): macOS 'log' process stopped after reporting an error and "
                  "will not be restarted. Check the 'log:' error above and the <query> option of the 'macos' localfile.");

    w_macos_log_try_restart(&lf);

    assert_false(macos_log->restartable);
    assert_int_equal(macos_log->next_restart, 0);
}

void test_w_macos_log_reader_ends_after_log_error(void ** state) {
    logreader * files = *state;

    files[1].macos_log->state = LOG_NOT_RUNNING;
    files[1].macos_log->restartable = true;
    files[1].macos_log->log_error = true;
    files[1].macos_log->error_restarted = true;
    files[1].macos_log->started_at = macos_reader_now - 2;
    expect_macos_log_reader_loops(1);
    expect_string(__wrap__mwarn, formatted_msg, "(8024): macOS 'log' process stopped after reporting an error and "
                  "will not be restarted. Check the 'log:' error above and the <query> option of the 'macos' localfile.");

    /* Nothing is left to read or restart, so the thread ends */
    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 0);
    assert_false(files[1].macos_log->restartable);
}

void test_w_macos_log_check_resumed_short_run_keeps_streak(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_streak = true;
    macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S + 1;

    w_macos_log_check_resumed(&lf);

    /* Events alone do not end the streak: a `log` that dies again soon stays at debug level */
    assert_true(macos_log->restart_streak);
}

void test_w_macos_log_check_resumed_healthy_run_logs_resumed_once(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_streak = true;
    macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S;
    expect_string(__wrap__minfo, formatted_msg, "(9206): macOS 'log' process running again, collection resumed.");

    w_macos_log_check_resumed(&lf);
    w_macos_log_check_resumed(&lf);

    assert_false(macos_log->restart_streak);
}

void test_w_macos_log_check_resumed_without_streak_logs_nothing(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->started_at = macos_reader_now - 3600;

    w_macos_log_check_resumed(&lf);

    assert_false(macos_log->restart_streak);
}

void test_w_macos_log_try_restart_healthy_run_ends_streak(void ** state) {
    logreader lf;
    w_macos_log_config_t * macos_log = setup_try_restart(state, &lf);

    macos_log->restart_streak = true;
    macos_log->restart_delay = MACOS_LOG_RESTART_MAX_DELAY_S;
    macos_log->started_at = macos_reader_now - MACOS_LOG_HEALTHY_RUN_S;
    expect_string(__wrap__minfo, formatted_msg, "(9205): Restarting macOS 'log' process in 5 seconds.");

    w_macos_log_try_restart(&lf);

    assert_false(macos_log->restart_streak);
}

/* The atexit handler never waits for the release mutex */

void test_w_macos_release_log_execution_atexit_releases(void ** state) {
    macos_processes = *state;
    macos_processes->show.wfd = NULL;
    macos_processes->stream.wfd->pid = 10;

    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_execution_atexit();

    assert_int_equal(macos_log_shutdown, 1);
    assert_null(macos_processes->stream.wfd);
    /* The release mutex was not left locked */
    assert_int_equal(pthread_mutex_trylock(&macos_release_mutex), 0);
    pthread_mutex_unlock(&macos_release_mutex);
}

void test_w_macos_release_log_execution_atexit_waits_for_mutex(void ** state) {
    macos_processes = *state;
    macos_processes->show.wfd = NULL;
    macos_processes->stream.wfd->pid = 10;

    /* The mutex is busy for the first tries only: the release must wait for it instead of giving up */
    macos_trylock_busy = 3;
    macos_trylock_calls = 0;

    expect_string(__wrap__mdebug1, formatted_msg, "macOS ULS: Releasing macOS `log stream` resources.");
    expect_value(__wrap_kill, sig, SIGTERM);
    expect_value(__wrap_kill, pid, 10);
    will_return(__wrap_kill, 0);
    will_return(__wrap_wpclose, 0);

    w_macos_release_log_execution_atexit();

    assert_int_equal(macos_trylock_calls, 4);
    assert_int_equal(macos_log_shutdown, 1);
    assert_null(macos_processes->stream.wfd);
    /* The release mutex was not left locked */
    assert_int_equal(pthread_mutex_trylock(&macos_release_mutex), 0);
    pthread_mutex_unlock(&macos_release_mutex);
}

void test_w_macos_release_log_execution_atexit_mutex_held(void ** state) {
    macos_processes = *state;
    macos_processes->show.wfd = NULL;
    macos_processes->stream.wfd->pid = 10;

    /* exit() was called by the thread that holds the mutex: it is waited for a bounded time, and nothing is released */
    assert_int_equal(pthread_mutex_trylock(&macos_release_mutex), 0);
    macos_trylock_calls = 0;

    w_macos_release_log_execution_atexit();

    assert_int_equal(macos_trylock_calls, MACOS_ATEXIT_LOCK_ATTEMPTS);
    pthread_mutex_unlock(&macos_release_mutex);
    assert_int_equal(macos_log_shutdown, 1);
    assert_non_null(macos_processes->stream.wfd);
}

static logreader macos_reader_moved[2];
static logreader * macos_reader_last_read;

static void * read_macos_moving_stub(logreader * lf, __attribute__((unused)) int * rc, __attribute__((unused)) int drop_it) {
    macos_reader_last_read = lf;
    if (++macos_reader_reads == 1) {
        /* The entry is moved to another position, as Remove_Localfile() does */
        logff = macos_reader_moved;
    } else {
        lf->macos_log->state = LOG_NOT_RUNNING;
    }
    return NULL;
}

void test_w_macos_log_reader_follows_moved_entry(void ** state) {
    logreader * files = *state;

    files[1].read = read_macos_moving_stub;
    memset(macos_reader_moved, 0, sizeof(macos_reader_moved));
    macos_reader_moved[0] = files[1];
    w_mutex_init(&macos_reader_moved[0].mutex, NULL);
    expect_macos_log_reader_loops(3);

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 2);
    assert_ptr_equal(macos_reader_last_read, &macos_reader_moved[0]);
    w_mutex_destroy(&macos_reader_moved[0].mutex);
}

void test_w_macos_log_reader_process_not_running(void ** state) {
    logreader * files = *state;

    files[1].macos_log->state = LOG_NOT_RUNNING;
    expect_macos_log_reader_loops(1);

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 0);
}

void test_w_macos_log_reader_shutdown(void ** state) {
    macos_log_shutdown = 1;
    expect_macos_log_reader_loops(1);

    assert_null(w_macos_log_reader(NULL));
    assert_int_equal(macos_reader_reads, 0);
}

void check_ignore_and_restrict_null_config(void ** state) {
    logreader *regex_config = *state;

    int ret = check_ignore_and_restrict(NULL, NULL, "testing log line");
    assert_false(ret);
}

void check_ignore_and_restrict_not_ignored(void ** state) {
    logreader *regex_config = *state;
    w_expression_t * expression_ignore;
    char *str_test = "testing log not match";

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    w_calloc_expression_t(&expression_ignore, EXP_TYPE_PCRE2);
    w_expression_compile(expression_ignore, "ignore.*", 0);
    OSList_InsertData(regex_config->regex_ignore, NULL, expression_ignore);

    will_return(wrap_pcre2_match_data_create_from_pattern, 1);
    will_return(wrap_pcre2_match, 0);

    int ret = check_ignore_and_restrict(regex_config->regex_ignore, NULL, str_test);

    assert_false(ret);
}

void check_ignore_and_restrict_ignored(void ** state) {
    logreader *regex_config = *state;
    w_expression_t * expression_ignore;
    char *str_test = "testing log with ignore word";
    char *aux[2];
    aux[0] = str_test;
    aux[1] = str_test+1;
    char log_str[PATH_MAX + 1] = {0};

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    w_calloc_expression_t(&expression_ignore, EXP_TYPE_PCRE2);
    w_expression_compile(expression_ignore, "ignore.*", 0);
    OSList_InsertData(regex_config->regex_ignore, NULL, expression_ignore);

    will_return(wrap_pcre2_match_data_create_from_pattern, 1);
    will_return(wrap_pcre2_match, 1);
    will_return(wrap_pcre2_get_ovector_pointer, aux);

    snprintf(log_str, PATH_MAX, LF_MATCH_REGEX, "testing log with ignore word", "ignore", "ignore.*");
    expect_string(__wrap__mdebug2, formatted_msg, log_str);

    int ret = check_ignore_and_restrict(regex_config->regex_ignore, NULL, str_test);

    assert_true(ret);
}

void check_ignore_and_restrict_not_restricted(void ** state) {
    logreader *regex_config = *state;
    w_expression_t * expression_restrict;
    char *str_test = "testing log with restrict word";
    char *aux[2];
    aux[0] = str_test;
    aux[1] = str_test+1;

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);
    expect_function_call_any(__wrap_pthread_rwlock_rdlock);

    w_calloc_expression_t(&expression_restrict, EXP_TYPE_PCRE2);
    w_expression_compile(expression_restrict, "restrict.*", 0);
    OSList_InsertData(regex_config->regex_restrict, NULL, expression_restrict);

    will_return(wrap_pcre2_match_data_create_from_pattern, 1);
    will_return(wrap_pcre2_match, 1);
    will_return(wrap_pcre2_get_ovector_pointer, aux);

    int ret = check_ignore_and_restrict(NULL, regex_config->regex_restrict, str_test);

    assert_false(ret);
}

void check_ignore_and_restrict_restricted(void ** state) {
    logreader *regex_config = *state;
    w_expression_t * expression_restrict;
    char *str_test = "testing log not match";
    char log_str[PATH_MAX + 1] = {0};

    expect_function_call_any(__wrap_pthread_rwlock_wrlock);
    expect_function_call_any(__wrap_pthread_rwlock_unlock);

    w_calloc_expression_t(&expression_restrict, EXP_TYPE_PCRE2);
    w_expression_compile(expression_restrict, "restrict.*", 0);
    OSList_InsertData(regex_config->regex_restrict, NULL, expression_restrict);

    will_return(wrap_pcre2_match_data_create_from_pattern, 1);
    will_return(wrap_pcre2_match, 0);

    snprintf(log_str, PATH_MAX, LF_MATCH_REGEX, "testing log not match", "restrict", "restrict.*");
    expect_string(__wrap__mdebug2, formatted_msg, log_str);

    int ret = check_ignore_and_restrict(NULL, regex_config->regex_restrict, str_test);

    assert_true(ret);
}

/* w_msg_queue_push */

static void init_msg_queue_push(w_msg_queue_t * msg_queue, logtarget * target, socket_forwarder * forwarder, size_t size) {
    memset(msg_queue, 0, sizeof(*msg_queue));
    memset(forwarder, 0, sizeof(*forwarder));
    forwarder->name = "test_target";
    target->log_socket = forwarder;
    target->format = NULL;
    msg_queue->msg_queue = queue_init(size);
    w_mutex_init(&msg_queue->mutex, NULL);
    w_cond_init(&msg_queue->available, NULL);
}

static void free_msg_queue_push(w_msg_queue_t * msg_queue) {
    w_message_t * message;

    while (message = (w_message_t *) queue_pop(msg_queue->msg_queue), message) {
        free(message->buffer);
        free(message);
    }
    queue_free(msg_queue->msg_queue);
    w_mutex_destroy(&msg_queue->mutex);
    w_cond_destroy(&msg_queue->available);
}

static void drop_one_line(w_msg_queue_t * msg_queue, logtarget * target) {
    expect_string(__wrap__mdebug2, formatted_msg, "Discarding log line for target 'test_target'");
    assert_int_equal(w_msg_queue_push(msg_queue, "b", NULL, 2, target, 0), -1);
}

static void free_one_message(w_msg_queue_t * msg_queue) {
    w_message_t * message = (w_message_t *) queue_pop(msg_queue->msg_queue);

    assert_non_null(message);
    free(message->buffer);
    free(message);
}

void test_w_msg_queue_push_recovery_summary_after_burst(void ** state) {
    w_msg_queue_t msg_queue;
    logtarget target;
    socket_forwarder forwarder;
    int i;

    init_msg_queue_push(&msg_queue, &target, &forwarder, 2);

    assert_int_equal(w_msg_queue_push(&msg_queue, "a", NULL, 2, &target, 0), 0);

    // last_warned == 0 after memset, so the first drop warns immediately
    expect_string(__wrap__mwarn, formatted_msg,
                  "Target 'test_target' message queue is full (2). 1 log line(s) lost since the last warning.");
    drop_one_line(&msg_queue, &target);
    assert_int_not_equal(msg_queue.last_warned, 0);

    for (i = 0; i < 4; i++) {
        drop_one_line(&msg_queue, &target);
    }
    assert_int_equal(msg_queue.dropped_since_warning, 4);

    // Recovery within the interval of the last warning stays silent and keeps counting
    free_one_message(&msg_queue);
    assert_int_equal(w_msg_queue_push(&msg_queue, "c", NULL, 2, &target, 0), 0);
    assert_int_equal(msg_queue.dropped_since_warning, 4);

    // Once the interval elapsed, the next accepted line reports the accumulated count
    msg_queue.last_warned = time(NULL) - 61;
    free_one_message(&msg_queue);
    expect_string(__wrap__mwarn, formatted_msg,
                  "Target 'test_target' message queue accepting lines again. 4 log line(s) lost since the last warning.");
    assert_int_equal(w_msg_queue_push(&msg_queue, "d", NULL, 2, &target, 0), 0);
    assert_int_equal(msg_queue.dropped_since_warning, 0);
    assert_true(time(NULL) - msg_queue.last_warned < 5);

    free_msg_queue_push(&msg_queue);
}

void test_w_msg_queue_push_second_episode_rate_limited(void ** state) {
    w_msg_queue_t msg_queue;
    logtarget target;
    socket_forwarder forwarder;
    time_t warned;

    init_msg_queue_push(&msg_queue, &target, &forwarder, 2);

    assert_int_equal(w_msg_queue_push(&msg_queue, "a", NULL, 2, &target, 0), 0);
    expect_string(__wrap__mwarn, formatted_msg,
                  "Target 'test_target' message queue is full (2). 1 log line(s) lost since the last warning.");
    drop_one_line(&msg_queue, &target);
    warned = msg_queue.last_warned;

    // Second episode inside the interval: no warning, last_warned is not refreshed
    free_one_message(&msg_queue);
    assert_int_equal(w_msg_queue_push(&msg_queue, "c", NULL, 2, &target, 0), 0);
    drop_one_line(&msg_queue, &target);
    drop_one_line(&msg_queue, &target);
    assert_int_equal(msg_queue.dropped_since_warning, 2);
    assert_int_equal(msg_queue.last_warned, warned);

    // After the interval the "queue is full" warning fires again with the accumulated count
    msg_queue.last_warned = time(NULL) - 61;
    expect_string(__wrap__mwarn, formatted_msg,
                  "Target 'test_target' message queue is full (2). 3 log line(s) lost since the last warning.");
    drop_one_line(&msg_queue, &target);
    assert_int_equal(msg_queue.dropped_since_warning, 0);
    assert_true(time(NULL) - msg_queue.last_warned < 5);

    free_msg_queue_push(&msg_queue);
}

static void * push_after_delay(void * arg) {
    w_msg_queue_t * msg_queue = arg;
    logtarget target;
    socket_forwarder forwarder;

    memset(&forwarder, 0, sizeof(forwarder));
    forwarder.name = "test_target";
    target.log_socket = &forwarder;
    target.format = NULL;

    sleep(3);
    w_msg_queue_push(msg_queue, "z", NULL, 2, &target, 0);
    return NULL;
}

static void pop_with_pending_drops(time_t age, const char * expected_warning) {
    w_msg_queue_t msg_queue;
    logtarget target;
    socket_forwarder forwarder;
    pthread_t thread;
    w_message_t * message;

    init_msg_queue_push(&msg_queue, &target, &forwarder, 4);
    msg_queue.target_name = "test_target";
    msg_queue.dropped_since_warning = 7;
    msg_queue.last_warned = time(NULL) - age;

    expect_string(__wrap__mwarn, formatted_msg, expected_warning);
    assert_int_equal(pthread_create(&thread, NULL, push_after_delay, &msg_queue), 0);

    // The queue is empty: the consumer reports the pending drops itself, then blocks until a line arrives
    message = w_msg_queue_pop(&msg_queue);
    pthread_join(thread, NULL);

    assert_non_null(message);
    assert_int_equal(msg_queue.dropped_since_warning, 0);
    free(message->buffer);
    free(message);
    free_msg_queue_push(&msg_queue);
}

void test_w_msg_queue_pop_reports_pending_drops_when_drained(void ** state) {
    pop_with_pending_drops(61, "Target 'test_target' message queue accepting lines again. 7 log line(s) lost since the last warning.");
}

void test_w_msg_queue_pop_waits_for_interval_before_reporting(void ** state) {
    time_t start = time(NULL);

    // 58 s into the interval: the consumer sleeps ~2 s, reports, and only then receives the pushed line
    pop_with_pending_drops(58, "Target 'test_target' message queue accepting lines again. 7 log line(s) lost since the last warning.");
    assert_true(time(NULL) - start >= 1);
}

void test_w_msg_queue_push_no_summary_without_drops(void ** state) {
    w_msg_queue_t msg_queue;
    logtarget target;
    socket_forwarder forwarder;

    init_msg_queue_push(&msg_queue, &target, &forwarder, 4);

    assert_int_equal(w_msg_queue_push(&msg_queue, "a", NULL, 2, &target, 0), 0);
    assert_int_equal(w_msg_queue_push(&msg_queue, "b", NULL, 2, &target, 0), 0);
    assert_int_equal(msg_queue.dropped_since_warning, 0);

    free_msg_queue_push(&msg_queue);
}

/* host_ip_in_formats */

static logreader * host_ip_logff_bak;
static logreader_glob * host_ip_globs_bak;

static int setup_host_ip_formats(void ** state) {
    host_ip_logff_bak = logff;
    host_ip_globs_bak = globs;
    logff = NULL;
    globs = NULL;
    return 0;
}

static int teardown_host_ip_formats(void ** state) {
    logff = host_ip_logff_bak;
    globs = host_ip_globs_bak;
    return 0;
}

void test_host_ip_in_formats_no_localfiles(void ** state) {
    assert_false(host_ip_in_formats());
}

void test_host_ip_in_formats_not_used(void ** state) {
    outformat plain = { .target = NULL, .format = "$(hostname) $(location): $(log)" };
    outformat * formats[] = { &plain, NULL };
    logreader gfiles[] = { { .file = NULL, .logformat = "syslog", .out_format = formats } };
    logreader files[] = {
        { .file = "/var/log/a.log", .logformat = "syslog" },
        { .file = "/var/log/b.log", .logformat = "syslog", .out_format = formats },
        { .logformat = NULL }
    };
    logreader_glob glob_list[] = { { .gpath = "/var/log/*.txt", .gfiles = gfiles }, { .gpath = NULL } };

    logff = files;
    globs = glob_list;

    assert_false(host_ip_in_formats());
}

void test_host_ip_in_formats_file(void ** state) {
    outformat plain = { .target = NULL, .format = "$(log)" };
    outformat with_ip = { .target = "custom", .format = "$(host_ip) $(log)" };
    outformat * formats[] = { &plain, &with_ip, NULL };
    logreader files[] = {
        { .file = "/var/log/a.log", .logformat = "syslog" },
        { .file = "/var/log/b.log", .logformat = "syslog", .out_format = formats },
        { .logformat = NULL }
    };

    logff = files;

    assert_true(host_ip_in_formats());
}

// LogCollectorStart() clears the file of command entries before the formats are checked.
void test_host_ip_in_formats_after_command(void ** state) {
    outformat with_ip = { .target = NULL, .format = "$(host_ip) $(log)" };
    outformat * formats[] = { &with_ip, NULL };
    logreader files[] = {
        { .file = NULL, .logformat = "command", .command = "df -P" },
        { .file = NULL, .logformat = "full_command", .command = "last -n 20" },
        { .file = "/var/log/b.log", .logformat = "syslog", .out_format = formats },
        { .logformat = NULL }
    };

    logff = files;

    assert_true(host_ip_in_formats());
}

void test_host_ip_in_formats_glob(void ** state) {
    outformat with_ip = { .target = NULL, .format = "ip: $(host_ip)" };
    outformat * formats[] = { &with_ip, NULL };
    logreader gfiles[] = { { .file = NULL, .logformat = "syslog", .out_format = formats } };
    logreader files[] = { { .file = "/var/log/a.log", .logformat = "syslog" }, { .logformat = NULL } };
    logreader_glob glob_list[] = { { .gpath = "/var/log/*.txt", .gfiles = gfiles }, { .gpath = NULL } };

    logff = files;
    globs = glob_list;

    assert_true(host_ip_in_formats());
}

/* w_create_output_threads */

int __wrap_CreateThread(void * (*function_pointer)(void *), void *data) {
    check_expected_ptr(function_pointer);
    check_expected_ptr(data);
    return 1;
}

static void expect_output_thread(const char * target) {
    expect_value(__wrap_CreateThread, function_pointer, w_output_thread);
    expect_string(__wrap_CreateThread, data, target);
}

// Fake target queue table. It lives in static storage and the setup/teardown pair
// swaps it in and out of msg_queues_table: cmocka runs the teardown even when a
// check fails and longjmps out of the test, so the global is always restored.
#define OUTPUT_THREADS_ROWS 37
static OSHashNode * output_threads_rows[OUTPUT_THREADS_ROWS + 1];
static OSHash output_threads_table = { .rows = OUTPUT_THREADS_ROWS, .table = output_threads_rows };
static OSHash * output_threads_table_bak;

static int setup_output_threads(void ** state) {
    memset(output_threads_rows, 0, sizeof(output_threads_rows));
    output_threads_table_bak = msg_queues_table;
    msg_queues_table = &output_threads_table;
    return 0;
}

static int teardown_output_threads(void ** state) {
    msg_queues_table = output_threads_table_bak;
    memset(output_threads_rows, 0, sizeof(output_threads_rows));
    return 0;
}

void test_w_create_output_threads_chained_targets(void ** state) {
    // Two targets sharing a bucket (the second one added is chained at the head)
    // plus one alone in another bucket: each one needs its own sender thread.
    static OSHashNode agent;
    static OSHashNode sock_b;
    static OSHashNode sock_c;

    agent = (OSHashNode){ .key = "agent", .prev = &sock_b };
    sock_b = (OSHashNode){ .key = "sock_b", .next = &agent };
    sock_c = (OSHashNode){ .key = "sock_c" };
    output_threads_rows[3] = &sock_b;
    output_threads_rows[10] = &sock_c;

    expect_output_thread("sock_b");
    expect_output_thread("agent");
    expect_output_thread("sock_c");

    w_create_output_threads();
}

void test_w_create_output_threads_empty_table(void ** state) {
    // No CreateThread call expected.
    w_create_output_threads();
}

/* Rejection of non-regular files */

#define TEST_OPEN_FILE "/var/log/test_fifo.log"
#define NOT_REGULAR_MSG "(1977): '" TEST_OPEN_FILE "' is not a regular file, it will not be read."

static logreader open_reader;
static logreader * open_reader_logff_bak;
static logreader_glob * open_reader_globs_bak;
static int open_reader_attempts_bak;

static int setup_open_reader(void ** state) {
    memset(&open_reader, 0, sizeof(open_reader));
    open_reader.file = TEST_OPEN_FILE;
    open_reader_logff_bak = logff;
    open_reader_globs_bak = globs;
    open_reader_attempts_bak = open_file_attempts;
    logff = &open_reader;
    globs = NULL;
    open_file_attempts = 0;
    errno = 0;
    return 0;
}

static int teardown_open_reader(void ** state) {
    logff = open_reader_logff_bak;
    globs = open_reader_globs_bak;
    open_file_attempts = open_reader_attempts_bak;
    return 0;
}

/* The open is mocked to return the stream 'fp', which fstat() describes with 'mode' */
static int setup_local_hashmap_open_reader(void ** state) {
    if (setup_local_hashmap(state) != 0) {
        return 1;
    }
    return setup_open_reader(state);
}

static int teardown_local_hashmap_open_reader(void ** state) {
    teardown_open_reader(state);
    return teardown_local_hashmap(state);
}

/* stat() describes the path with 'mode' before it is opened */
static struct stat open_path_stat;

static void expect_stat_path(int mode) {
    open_path_stat.st_mode = mode;
    expect_string(__wrap_stat, __file, TEST_OPEN_FILE);
    will_return(__wrap_stat, &open_path_stat);
    will_return(__wrap_stat, 0);
}

static void expect_open_file(FILE * fp, int mode) {
    expect_stat_path(S_IFREG);
    expect_w_fopen_vetted_follow(TEST_OPEN_FILE, "rb", fp);
    expect_value(__wrap_fileno, __stream, fp);
    will_return(__wrap_fileno, 3);
    expect_value(__wrap_fstat, __fd, 3);
    will_return(__wrap_fstat, mode);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, 0);
}

static void expect_reject_cleanup(void) {
    expect_value(__wrap_OSHash_Delete_ex, self, files_status);
    expect_string(__wrap_OSHash_Delete_ex, key, TEST_OPEN_FILE);
    will_return(__wrap_OSHash_Delete_ex, NULL);
}

static void expect_open_unable(void) {
    expect_string(__wrap__mdebug1, formatted_msg, "(1963): Unable to open file '" TEST_OPEN_FILE "'.");
}

/* The path is a FIFO or a device: it is rejected before being opened, so no open nor close is expected */
static void test_handle_file_non_regular_rejected(int mode) {
    open_reader.exists = 1;

    expect_stat_path(mode);
    expect_string(__wrap__mwarn, formatted_msg, NOT_REGULAR_MSG);
    expect_reject_cleanup();
    expect_open_unable();

    assert_int_equal(handle_file(0, -1, 0, 1), -1);
    assert_null(open_reader.fp);
    assert_int_equal(open_reader.exists, 0);
    assert_int_equal(open_reader.ign, 1);
}

void test_handle_file_fifo_rejected(void ** state) {
    test_handle_file_non_regular_rejected(S_IFIFO);
}

void test_handle_file_char_device_rejected(void ** state) {
    test_handle_file_non_regular_rejected(S_IFCHR);
}

/* The path was a regular file when stat() ran and a FIFO when it was opened */
void test_handle_file_fifo_after_stat_rejected(void ** state) {
    FILE * fp = (FILE *)1;

    open_reader.exists = 1;

    expect_open_file(fp, S_IFIFO);
    expect_fclose(fp, 0);
    expect_string(__wrap__mwarn, formatted_msg, NOT_REGULAR_MSG);
    expect_reject_cleanup();
    expect_open_unable();

    assert_int_equal(handle_file(0, -1, 0, 1), -1);
    assert_null(open_reader.fp);
    assert_int_equal(open_reader.exists, 0);
    assert_int_equal(open_reader.ign, 1);
}

void test_handle_file_fifo_not_reported_again(void ** state) {
    open_reader.exists = 0;

    expect_stat_path(S_IFIFO);
    expect_open_unable();

    assert_int_equal(handle_file(0, -1, 0, 1), -1);
    assert_null(open_reader.fp);
    assert_int_equal(open_reader.exists, 0);
    assert_int_equal(open_reader.ign, 1);
}

/* If stat() fails the vetted open runs, and its errno is what the caller sees */
void test_handle_file_stat_fails_open_errno(void ** state) {
    open_reader.exists = 1;

    expect_string(__wrap_stat, __file, TEST_OPEN_FILE);
    will_return(__wrap_stat, NULL);
    will_return(__wrap_stat, -1);
    expect_w_fopen_vetted_follow(TEST_OPEN_FILE, "rb", NULL);

    errno = ENOENT;
    expect_string(__wrap__merror, formatted_msg, "(1103): Could not open file '" TEST_OPEN_FILE "' due to [(2)-(No such file or directory)].");
    expect_open_unable();

    assert_int_equal(handle_file(0, -1, 0, 1), -1);
    assert_null(open_reader.fp);
    assert_int_equal(open_reader.exists, 0);
}

void test_handle_file_regular_file_opened(void ** state) {
    FILE * fp = (FILE *)1;

    open_reader.exists = 1;

    expect_open_file(fp, S_IFREG);
    // handle_file() describes the stream again
    expect_value(__wrap_fileno, __stream, fp);
    will_return(__wrap_fileno, 3);
    expect_value(__wrap_fstat, __fd, 3);
    will_return(__wrap_fstat, S_IFREG);
    will_return(__wrap_fstat, 100);
    will_return(__wrap_fstat, 0);

    assert_int_equal(handle_file(0, -1, 0, 1), 0);
    assert_ptr_equal(open_reader.fp, fp);
    assert_int_equal(open_reader.exists, 1);
    assert_int_equal(open_reader.ign, 0);
    assert_int_equal(open_reader.size, 100);
}

void test_handle_file_regular_file_after_rejection(void ** state) {
    FILE * fp = (FILE *)1;

    // State left by a rejection
    open_reader.exists = 0;
    open_reader.ign = 3;

    expect_open_file(fp, S_IFREG);
    expect_value(__wrap_fileno, __stream, fp);
    will_return(__wrap_fileno, 3);
    expect_value(__wrap_fstat, __fd, 3);
    will_return(__wrap_fstat, S_IFREG);
    will_return(__wrap_fstat, 100);
    will_return(__wrap_fstat, 0);

    assert_int_equal(handle_file(0, -1, 0, 1), 0);
    assert_ptr_equal(open_reader.fp, fp);
    assert_int_equal(open_reader.exists, 1);
    assert_int_equal(open_reader.ign, 0);
}

/* A failed fstat() on the opened stream is not an open failure: handle_file() reports it as an fstat error */
void test_handle_file_fstat_fails_reports_fstat_error(void ** state) {
    FILE * fp = (FILE *)1;

    open_reader.exists = 1;

    expect_stat_path(S_IFREG);
    expect_w_fopen_vetted_follow(TEST_OPEN_FILE, "rb", fp);
    expect_value(__wrap_fileno, __stream, fp);
    will_return(__wrap_fileno, 3);
    expect_value(__wrap_fstat, __fd, 3);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, -1);
    // handle_file() describes the stream again
    expect_value(__wrap_fileno, __stream, fp);
    will_return(__wrap_fileno, 3);
    expect_value(__wrap_fstat, __fd, 3);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, 0);
    will_return(__wrap_fstat, -1);

    errno = EIO;
    expect_string(__wrap__merror, formatted_msg, "(1118): Could not retrieve information of file '" TEST_OPEN_FILE "' due to [(5)-(Input/output error)].");
    expect_fclose(fp, 0);
    expect_open_unable();

    assert_int_equal(handle_file(0, -1, 0, 1), -1);
    assert_null(open_reader.fp);
}

void test_reload_file_fifo_rejected(void ** state) {
    expect_stat_path(S_IFIFO);

    assert_int_equal(reload_file(&open_reader), -1);
    assert_int_equal(errno, EINVAL);
    assert_null(open_reader.fp);
}

void test_reload_file_fifo_after_stat_rejected(void ** state) {
    FILE * fp = (FILE *)1;

    expect_open_file(fp, S_IFIFO);
    expect_fclose(fp, 0);

    assert_int_equal(reload_file(&open_reader), -1);
    assert_int_equal(errno, EINVAL);
    assert_null(open_reader.fp);
}

void test_reject_open_file_not_regular(void ** state) {
    open_reader.fp = (FILE *)1;
    open_reader.exists = 1;

    expect_string(__wrap__mwarn, formatted_msg, NOT_REGULAR_MSG);
    expect_reject_cleanup();
    expect_fclose((FILE *)1, 0);

    w_logcollector_reject_open_file(&open_reader, EINVAL);

    assert_null(open_reader.fp);
    assert_int_equal(open_reader.exists, 0);
    assert_int_equal(open_reader.ign, 1);
}

void test_reject_open_file_not_trusted(void ** state) {
    open_reader.fp = (FILE *)1;
    open_reader.exists = 1;

    expect_string(__wrap__mwarn, formatted_msg, "(1103): Could not open file '" TEST_OPEN_FILE "' due to [(1)-(Operation not permitted)].");
    expect_reject_cleanup();
    expect_fclose((FILE *)1, 0);

    w_logcollector_reject_open_file(&open_reader, EPERM);

    assert_null(open_reader.fp);
    assert_int_equal(open_reader.exists, 0);
    assert_int_equal(open_reader.ign, 1);
}

void test_reject_open_file_already_reported(void ** state) {
    open_reader.fp = (FILE *)1;
    open_reader.exists = 0;

    expect_fclose((FILE *)1, 0);

    w_logcollector_reject_open_file(&open_reader, EINVAL);

    assert_null(open_reader.fp);
    assert_int_equal(open_reader.exists, 0);
    assert_int_equal(open_reader.ign, 1);
}

void test_w_load_files_status_not_regular_file(void ** state) {
    cJSON *global_json = (cJSON*)1;

    char * file = "test";
    struct stat stat_buf = { .st_mode = S_IFIFO };
    strcpy(macos_log_vault.timestamp,"hi 123");
    macos_log_vault.settings = "my settings";

    will_return(__wrap_cJSON_GetObjectItem, NULL);

    will_return(__wrap_cJSON_GetArraySize, 1);

    will_return(__wrap_cJSON_GetArrayItem, NULL);

    //Path
    will_return(__wrap_cJSON_GetObjectItem, 1);

    will_return(__wrap_cJSON_GetStringValue, "test");

    expect_string(__wrap_stat, __file, file);
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    // The hash is not computed: OS_SHA1_File_Nbytes() has no expectation, so a call would fail the test
    expect_string(__wrap__mdebug1, formatted_msg, "Skipping the saved status of 'test': it is not a regular file.");

    // << w_macos_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);
    // >> w_journald_set_status_from_JSON
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetObjectItem, NULL);
    will_return(__wrap_cJSON_GetStringValue, NULL);

    w_load_files_status(global_json);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        // Test w_get_hash_context
        cmocka_unit_test_setup_teardown(test_w_get_hash_context_NULL_file_exist, setup_log_context, teardown_log_context),
        cmocka_unit_test_setup_teardown(test_w_get_hash_context_NULL_file_not_exist, setup_log_context, teardown_log_context),
        cmocka_unit_test_setup_teardown(test_w_get_hash_context_done, setup_log_context, teardown_log_context),

        // Test w_hash_read_line
        cmocka_unit_test(test_w_hash_read_line_hashes_bytes_after_nul),
        cmocka_unit_test(test_w_hash_read_line_ftell_fail),

        // Test w_update_file_status
        cmocka_unit_test_setup_teardown(test_w_update_file_status_fail_update_add_table_hash, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_update_file_status_update_fail_add_OK, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_update_file_status_update_OK, setup_local_hashmap, teardown_local_hashmap),

        // Test w_set_to_pos
        cmocka_unit_test_setup_teardown(test_w_set_to_pos_localfile_NULL, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_pos_fseek_error, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_pos_OK, setup_local_hashmap, teardown_local_hashmap),

        // Test w_save_files_status_to_cJSON
        // Related only to files
        cmocka_unit_test_setup_teardown(test_w_save_files_status_to_cJSON_begin_NULL, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_save_files_status_to_cJSON_OK, setup_log_context, teardown_log_context),
        // Related only to macos
        cmocka_unit_test(test_w_save_files_status_to_cJSON_macos_invalid_vault),
        cmocka_unit_test(test_w_save_files_status_to_cJSON_macos_valid_vault),
        // Related only to journal
        cmocka_unit_test(test_w_save_files_status_to_cJSON_journal_valid),
        // Related to files and macos
        cmocka_unit_test(test_w_save_files_status_to_cJSON_data),

        // Test w_save_file_status
        cmocka_unit_test_setup_teardown(test_w_save_file_status_str_NULL, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_save_file_status_wfopen_error, setup_log_context, teardown_log_context),
        cmocka_unit_test_setup_teardown(test_w_save_file_status_fwrite_error, setup_log_context, teardown_log_context),
        cmocka_unit_test_setup_teardown(test_w_save_file_status_fclose_error, setup_log_context, teardown_log_context),
        cmocka_unit_test_setup_teardown(test_w_save_file_status_OK, setup_log_context, teardown_log_context),
        cmocka_unit_test_setup_teardown(test_w_logcollector_shutdown_releases_macos_and_saves_status, setup_local_hashmap, teardown_local_hashmap),

        // Test w_load_files_status
        cmocka_unit_test(test_w_load_files_status_empty_array),
        cmocka_unit_test(test_w_load_files_status_path_NULL),
        cmocka_unit_test(test_w_load_files_status_path_str_NULL),
        cmocka_unit_test(test_w_load_files_status_no_file),
        cmocka_unit_test(test_w_load_files_status_hash_NULL),
        cmocka_unit_test(test_w_load_files_status_hash_str_NULL),
        cmocka_unit_test(test_w_load_files_status_offset_NULL),
        cmocka_unit_test(test_w_load_files_status_offset_str_NULL),
        cmocka_unit_test(test_w_load_files_status_invalid_offset),
        cmocka_unit_test_setup_teardown(test_w_load_files_status_update_add_fail, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_load_files_status_update_hash_fail, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_load_files_status_update_fail, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_load_files_status_OK, setup_local_hashmap, teardown_local_hashmap),
        // Related only to macos
        cmocka_unit_test(test_w_load_files_status_valid_timestamp_only),
        cmocka_unit_test(test_w_load_files_status_valid_settings_only),
        cmocka_unit_test(test_w_load_files_status_valid_vault),
        cmocka_unit_test(test_w_save_files_status_invalid_vault),
        // Related only to journal
        cmocka_unit_test(test_w_load_files_status_jorunal_no_journal_obj),
        cmocka_unit_test(test_w_load_files_status_jorunal_no_journal_timestmap),
        cmocka_unit_test(test_w_load_files_status_jorunal_invalid_timestamp),
        cmocka_unit_test(test_w_load_files_status_jorunal_success),
        

        // Test w_initialize_file_status
        cmocka_unit_test(test_w_initialize_file_status_OSHash_Create_fail),
        cmocka_unit_test(test_w_initialize_file_status_OSHash_setSize_fail),
        cmocka_unit_test(test_w_initialize_file_status_fopen_fail),
        cmocka_unit_test(test_w_initialize_file_status_not_found),
        cmocka_unit_test(test_w_initialize_file_status_fstat_fail),
        cmocka_unit_test(test_w_initialize_file_status_fread_fail),
        cmocka_unit_test(test_w_initialize_file_status_parse_fail),
        cmocka_unit_test_setup_teardown(test_w_initialize_file_status_OK, setup_local_hashmap, teardown_local_hashmap),

        // Test w_update_hash_node
        cmocka_unit_test(test_w_update_hash_node_path_NULL),
        cmocka_unit_test(test_w_update_hash_node_sha_fail),
        cmocka_unit_test_setup_teardown(test_w_update_hash_node_update_fail, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_update_hash_node_add_fail, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_update_hash_node_OK, setup_local_hashmap, teardown_local_hashmap),

        // Test w_set_to_last_line_read
        cmocka_unit_test(test_w_set_to_last_line_read_null_reader),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_OSHash_Get_ex_fail, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_no_bookmark_runtime, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_no_bookmark_runtime_hash_error, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_no_bookmark_startup_hash_error, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test(test_w_set_to_last_line_read_fstat_fail),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_OS_SHA1_File_Nbytes_fail, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_diferent_file, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_same_file, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_same_file_rotate, setup_local_hashmap, teardown_local_hashmap),
        cmocka_unit_test_setup_teardown(test_w_set_to_last_line_read_update_hash_node_error, setup_local_hashmap, teardown_local_hashmap),

        // Test w_macos_release_log_show
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_show_not_launched, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_show_launched_and_running, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_show_launched_and_running_with_child, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_show_launched_and_not_running, setup_process, teardown_process),


        // Test w_macos_release_log_stream
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_stream_not_launched, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_stream_launched_and_running, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_stream_launched_and_running_with_child, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_stream_launched_and_not_running, setup_process, teardown_process),

        // Test w_macos_release_log_execution
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_execution_log_stream_and_show_not_launched, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_execution_log_stream_and_show_launched_and_running, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_execution_log_stream_launched_and_show_not_launched, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_execution_log_stream_not_launched_and_show_launched, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_stops_with_process_when_not_restartable, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_logs_resumed_after_healthy_run, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_no_resumed_when_log_died_in_read, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_restarts_dead_process, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_resumes_reading_after_restart, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_does_not_restart_on_shutdown, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test(test_w_macos_log_try_restart_first_death_schedules_min_delay),
        cmocka_unit_test(test_w_macos_log_try_restart_waits_until_due),
        cmocka_unit_test(test_w_macos_log_try_restart_when_due),
        cmocka_unit_test_teardown(test_w_macos_log_try_restart_no_restart_on_shutdown, teardown_macos_shutdown),
        cmocka_unit_test(test_w_macos_log_try_restart_backoff_grows_on_fast_failure),
        cmocka_unit_test(test_w_macos_log_try_restart_backoff_grows_just_before_healthy_run),
        cmocka_unit_test(test_w_macos_log_try_restart_backoff_resets_after_healthy_run),
        cmocka_unit_test(test_w_macos_log_try_restart_failed_exec_doubles_delay),
        cmocka_unit_test_setup_teardown(test_w_macos_log_try_restart_releases_processes_when_shutdown_during_restart, setup_process, teardown_process_macos_shutdown),
        cmocka_unit_test(test_w_macos_log_try_restart_log_error_is_restarted_once),
        cmocka_unit_test(test_w_macos_log_try_restart_log_error_twice_is_not_restarted),
        cmocka_unit_test(test_w_macos_log_try_restart_death_without_error_clears_error_restart),
        cmocka_unit_test(test_w_macos_log_try_restart_log_error_after_healthy_run_is_restarted),
        cmocka_unit_test(test_w_macos_log_check_resumed_short_run_keeps_streak),
        cmocka_unit_test(test_w_macos_log_check_resumed_healthy_run_logs_resumed_once),
        cmocka_unit_test(test_w_macos_log_check_resumed_without_streak_logs_nothing),
        cmocka_unit_test(test_w_macos_log_try_restart_log_error_after_a_restart_is_restarted),
        cmocka_unit_test(test_w_macos_log_try_restart_log_error_just_before_healthy_run_is_not_restarted),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_ends_after_log_error, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test(test_w_macos_log_try_restart_healthy_run_ends_streak),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_execution_atexit_releases, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_execution_atexit_waits_for_mutex, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_release_log_execution_atexit_mutex_held, setup_process, teardown_process),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_follows_moved_entry, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_process_not_running, setup_macos_log_reader, teardown_macos_log_reader),
        cmocka_unit_test_setup_teardown(test_w_macos_log_reader_shutdown, setup_macos_log_reader, teardown_macos_log_reader),

        // Test w_macos_release_log_execution
        cmocka_unit_test_setup_teardown(check_ignore_and_restrict_null_config, setup_regex, teardown_regex),
        cmocka_unit_test_setup_teardown(check_ignore_and_restrict_not_ignored, setup_regex, teardown_regex),
        cmocka_unit_test_setup_teardown(check_ignore_and_restrict_ignored, setup_regex, teardown_regex),
        cmocka_unit_test_setup_teardown(check_ignore_and_restrict_not_restricted, setup_regex, teardown_regex),
        cmocka_unit_test_setup_teardown(check_ignore_and_restrict_restricted, setup_regex, teardown_regex),

        // Test w_msg_queue_push
        cmocka_unit_test(test_w_msg_queue_push_recovery_summary_after_burst),
        cmocka_unit_test(test_w_msg_queue_push_second_episode_rate_limited),
        cmocka_unit_test(test_w_msg_queue_pop_reports_pending_drops_when_drained),
        cmocka_unit_test(test_w_msg_queue_pop_waits_for_interval_before_reporting),
        cmocka_unit_test(test_w_msg_queue_push_no_summary_without_drops),

        // Test host_ip_in_formats
        cmocka_unit_test_setup_teardown(test_host_ip_in_formats_no_localfiles, setup_host_ip_formats, teardown_host_ip_formats),
        cmocka_unit_test_setup_teardown(test_host_ip_in_formats_not_used, setup_host_ip_formats, teardown_host_ip_formats),
        cmocka_unit_test_setup_teardown(test_host_ip_in_formats_file, setup_host_ip_formats, teardown_host_ip_formats),
        cmocka_unit_test_setup_teardown(test_host_ip_in_formats_after_command, setup_host_ip_formats, teardown_host_ip_formats),
        cmocka_unit_test_setup_teardown(test_host_ip_in_formats_glob, setup_host_ip_formats, teardown_host_ip_formats),

        // Test w_create_output_threads
        cmocka_unit_test_setup_teardown(test_w_create_output_threads_chained_targets, setup_output_threads, teardown_output_threads),
        cmocka_unit_test_setup_teardown(test_w_create_output_threads_empty_table, setup_output_threads, teardown_output_threads),

        // Test the rejection of FIFOs and devices
        cmocka_unit_test_setup_teardown(test_handle_file_fifo_rejected, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_handle_file_char_device_rejected, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_handle_file_fifo_after_stat_rejected, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_handle_file_fifo_not_reported_again, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_handle_file_stat_fails_open_errno, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_handle_file_regular_file_opened, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_handle_file_regular_file_after_rejection, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_handle_file_fstat_fails_reports_fstat_error, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_reload_file_fifo_rejected, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_reload_file_fifo_after_stat_rejected, setup_open_reader, teardown_open_reader),
        cmocka_unit_test_setup_teardown(test_reject_open_file_not_regular, setup_local_hashmap_open_reader, teardown_local_hashmap_open_reader),
        cmocka_unit_test_setup_teardown(test_reject_open_file_not_trusted, setup_local_hashmap_open_reader, teardown_local_hashmap_open_reader),
        cmocka_unit_test_setup_teardown(test_reject_open_file_already_reported, setup_open_reader, teardown_open_reader),
        cmocka_unit_test(test_w_load_files_status_not_regular_file)

    };

    return cmocka_run_group_tests(tests, setup_group, teardown_group);
}
