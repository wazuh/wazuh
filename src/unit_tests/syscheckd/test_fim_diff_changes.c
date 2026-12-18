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
#include <string.h>
#include <sys/stat.h>

#include "../syscheckd/include/syscheck.h"
#include "../config/syscheck-config.h"
#include "../wrappers/wazuh/os_crypto/md5_op_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/libc/stdio_wrappers.h"
#include "../wrappers/libc/stdlib_wrappers.h"
#include "../wrappers/posix/stat_wrappers.h"

#ifdef TEST_WINAGENT
#define CHECK_REGISTRY_ALL                                                                             \
    CHECK_SIZE | CHECK_PERM | CHECK_OWNER | CHECK_GROUP | CHECK_MTIME | CHECK_MD5SUM | CHECK_SHA1SUM | \
    CHECK_SHA256SUM | CHECK_SEECHANGES | CHECK_TYPE

static registry_t default_reg_config[] = {
    { "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile", ARCH_64BIT, CHECK_REGISTRY_ALL, 320, 0, NULL, NULL, NULL },
    { "HKEY_LOCAL_MACHINE\\Software\\RecursionLevel0", ARCH_64BIT, CHECK_REGISTRY_ALL, 0, 0, NULL, NULL, NULL },
    { "HKEY_LOCAL_MACHINE\\Software\\Ignore", ARCH_64BIT, CHECK_REGISTRY_ALL, 320, 0, NULL, NULL, NULL },
    { "HKEY_LOCAL_MACHINE_Invalid_key\\Software\\Ignore", ARCH_64BIT, CHECK_REGISTRY_ALL, 320, 0, NULL, NULL, NULL },
    { NULL, 0, 0, 320, 0, NULL, NULL, NULL }
};

static registry_ignore default_reg_ignore[] = { { "HKEY_LOCAL_MACHINE\\Software\\Ignore", ARCH_32BIT},
                                            { "HKEY_LOCAL_MACHINE\\Software\\Ignore", ARCH_64BIT},
                                            { NULL, 0} };

static registry_t default_reg_nodiff[] = { { "HKEY_LOCAL_MACHINE\\Software\\Ignore", ARCH_32BIT},
                                            { "HKEY_LOCAL_MACHINE\\Software\\Ignore", ARCH_64BIT},
                                            { NULL, 0} };

static char *default_reg_ignore_regex_patterns[] = { "IgnoreRegex", "batfile", NULL };

static registry_ignore_regex default_reg_ignore_regex[] = { { NULL, ARCH_32BIT }, { NULL, ARCH_64BIT }, { NULL, 0 } };

#define KEY_NAME_HASHED "b9b175e8810d3475f15976dd3b5f9210f3af6604"
#define VALUE_NAME_HASHED "3f17670fd80d6563a3d4283adfe14140907b75b0"
#define FILE_NAME_HASHED "750621a746c8d786022a931ab9a99b918f7208f4"

static const char GENERIC_PATH [OS_SIZE_256] =        "c:\\file\\path";
static const char COMPRESS_FOLDER_REG [OS_SIZE_256] = "queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED;
static const char COMPRESS_FOLDER [OS_SIZE_256] =     "queue/diff/file/" FILE_NAME_HASHED "";
static const char COMPRESS_FILE [OS_SIZE_256] =       "queue/diff/file/" FILE_NAME_HASHED "/last-entry.gz";
static const char UNCOMPRESS_FILE [OS_SIZE_256] =     "queue/diff/tmp/2345-1/tmp-entry";
static const char COMPRESS_TMP_FILE [OS_SIZE_256] =   "queue/diff/tmp/2345-1/tmp-entry.gz";
static const char NEW_FILE [OS_SIZE_256] =            "queue/diff/tmp/2345-1/new-entry";

#else

#define FILE_NAME_HASHED "7cdbc5364a7aeb60f61d8fd2e6243056227bd6d3"

static const char GENERIC_PATH [OS_SIZE_256] =        "/path/to/file";
static const char COMPRESS_FOLDER [OS_SIZE_256] =     "queue/diff/file/" FILE_NAME_HASHED "";
static const char COMPRESS_FILE [OS_SIZE_256] =       "queue/diff/file/" FILE_NAME_HASHED "/last-entry.gz";
static const char UNCOMPRESS_FILE [OS_SIZE_256] =     "queue/diff/tmp/2345-1/tmp-entry";
static const char COMPRESS_TMP_FILE [OS_SIZE_256] =   "queue/diff/tmp/2345-1/tmp-entry.gz";
static const char NEW_FILE [OS_SIZE_256] =            "queue/diff/tmp/2345-1/new-entry";

#endif

static const char TMP_ROOT [OS_SIZE_256] =            "queue/diff/tmp";
static const char TMP_FOLDER [OS_SIZE_256] =          "queue/diff/tmp/2345-1";

static char *syscheck_nodiff[] = {"c:\\file\\nodiff", "/path/to/ignore", NULL};

static char *syscheck_nodiff_regex_patterns[] = {"regex", NULL};
static OSMatch *syscheck_nodiff_regex[] = { NULL, NULL };

static const char *STR_MORE_CHANGES = "More changes...";

#define DEFAULT_OPTIONS                                                                                    \
    CHECK_MD5SUM | CHECK_SHA1SUM | CHECK_SHA256SUM | CHECK_PERM | CHECK_SIZE | CHECK_OWNER | CHECK_GROUP | \
    CHECK_MTIME | CHECK_INODE

typedef struct gen_diff_struct {
    diff_data *diff;
    char **strarray;
} gen_diff_struct;


#ifdef TEST_WINAGENT
char *adapt_win_fc_output(char *command_output);
diff_data *initialize_registry_diff_data(const char *key_name, const char *value_name, const registry_t *configuration);
int fim_diff_registry_tmp(const char *value_data, DWORD data_type, const diff_data *diff);
#endif

diff_data *initialize_file_diff_data(const char *filename);
char* filter(const char *string);
void free_diff_data(diff_data *diff);
int fim_diff_check_limits(diff_data *diff);
int fim_diff_delete_compress_folder(const char *folder);
int fim_diff_estimate_compression(float file_size);
int fim_diff_create_compress_file(const diff_data *diff);
void fim_diff_modify_compress_estimation(float compressed_size, float uncompressed_size);
int fim_diff_compare(const diff_data *diff);
void save_compress_file(const diff_data *diff);
int is_file_nodiff(const char *filename);
int is_registry_nodiff(const char *key_name, const char *value_name, int arch);
char *gen_diff_str(const diff_data *diff);
char *fim_diff_generate(const diff_data *diff, bool is_file);
char *fim_diff_create_tmp_folder(const char *diff_dir);
unsigned int fim_diff_lock_slot(const char *encoded_path);
void fim_diff_remove_tmp_folder(const char *folder);
extern atomic_int_t fim_diff_tmp_counter;
extern char *fim_diff_pending_folders[];
#define FIM_DIFF_PENDING_MAX 64

static void expect_tmp_mkdir(const char *path, int ret) {
#ifdef TEST_WINAGENT
    expect_mkdir(path, ret);
#else
    expect_mkdir(path, 0700, ret);
#endif
}

// The scratch folder of the first diff of each test is "<root>/2345-1" (getpid() is 2345 in test mode)
static void expect_tmp_folder_creation(const char *folder) {
    fim_diff_tmp_counter.data = 0;
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_tmp_mkdir(folder, 0);
}

static void expect_path_lock() {
    expect_function_call(__wrap_pthread_mutex_lock);
}

static void expect_path_unlock() {
    expect_function_call(__wrap_pthread_mutex_unlock);
}

static void expect_quota_update() {
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
}

// Removal of the scratch folder, under the lock of the folders pending removal
static void expect_tmp_folder_removal() {
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_string(__wrap_rmdir_ex, name, TMP_FOLDER);
    will_return(__wrap_rmdir_ex, 0);
    expect_function_call(__wrap_pthread_mutex_unlock);
}

fim_diff_exec_rc __wrap_fim_diff_exec(const char *old_file, const char *new_file, const char *out_file) {
    check_expected(old_file);
    check_expected(new_file);
    check_expected(out_file);
    return (fim_diff_exec_rc)mock();
}

static void expect_fim_diff_exec(fim_diff_exec_rc rc) {
    expect_any(__wrap_fim_diff_exec, old_file);
    expect_any(__wrap_fim_diff_exec, new_file);
    expect_any(__wrap_fim_diff_exec, out_file);
    will_return(__wrap_fim_diff_exec, rc);
}

void expect_gen_diff_generate(gen_diff_struct *gen_diff_data_container) {
    FILE *fp = (FILE*)2345;
    size_t n = strlen(gen_diff_data_container->strarray[0]);

    expect_wfopen(gen_diff_data_container->diff->diff_file, "rb", fp);

    expect_fread(gen_diff_data_container->strarray[0], n);

    expect_fclose(fp, 0);

#ifndef TEST_WINAGENT
    expect_string(__wrap_unlink, file, gen_diff_data_container->diff->diff_file);
    will_return(__wrap_unlink, 0);
#endif
}

void expect_initialize_file_diff_data(const char *path, int ret_abspath){
    expect_abspath(path, ret_abspath);
    if (!ret_abspath) {
        expect_any(__wrap__merror, formatted_msg);
    } else {
#ifdef TEST_WINAGENT
        expect_abspath("queue/diff", 1);
#endif
        expect_tmp_folder_creation(TMP_FOLDER);
    }
}

void expect_fim_diff_registry_tmp(const char *folder, const char *file, FILE *fp, const char *value_data) {
    // The scratch folder is created by initialize_registry_diff_data()
    expect_tmp_folder_creation(folder);
    expect_wfopen(file, "w", fp);
    if (fp){
        expect_fprintf(fp, value_data, 0);
        expect_fclose(fp, 0);
    } else {
        expect_any(__wrap__merror, formatted_msg);
    }

}

void expect_fim_diff_check_limits(const char *file_origin, const char *compress_folder, int ret) {
    int file_size = 512 * 1024;
    syscheck.file_size_enabled = 1;
    syscheck.disk_quota_enabled = 0;
    syscheck.disk_quota_limit = 1024;

    if (ret) {
        file_size = 2048 * 1024;
        if (ret == 2) {
            syscheck.file_size_enabled = 0;
            syscheck.disk_quota_enabled = 1;
        }
    }

    expect_FileSize(file_origin, file_size);

    if (ret == 2) {
        expect_quota_update();
    }

    if (ret == 1){
        expect_string(__wrap_IsDir, file, compress_folder);
        will_return(__wrap_IsDir, -1);
    }
}

void expect_fim_diff_create_compress_file(const char *file_origin, const char *compress_tmp_file, int ret) {
    syscheck.disk_quota_enabled = 0;

    expect_string(__wrap_w_compress_gzfile, filesrc, file_origin);
    expect_string(__wrap_w_compress_gzfile, filedst, compress_tmp_file);
    will_return(__wrap_w_compress_gzfile, ret);
}

void expect_save_compress_file(const char *compress_tmp_file, const char *compress_file, int rename_fail) {
    syscheck.disk_quota_enabled = 0;

    expect_rename_ex(compress_tmp_file, compress_file, rename_fail);
}

void expect_fim_diff_compare(const char *uncompress_file, const char *file_origin, os_md5 md5sum_old, os_md5 md5sum_new, int ret) {
    expect_OS_MD5_File_call(uncompress_file, md5sum_old, OS_BINARY, ret);
    if (!ret) {
        expect_OS_MD5_File_call(file_origin, md5sum_new, OS_BINARY, ret);
    }
}

void expect_nodiff_realpath(const char *path, const char *resolved) {
#ifndef TEST_WINAGENT
    expect_string(__wrap_realpath, path, path);
    will_return(__wrap_realpath, resolved ? strdup(resolved) : NULL);
#else
    (void)path;
    (void)resolved;
#endif
}

void expect_fim_diff_generate(gen_diff_struct *gen_diff_data_container, int generate_fail) {
    if (generate_fail) {
        expect_fim_diff_exec(FIM_DIFF_EXEC_ERROR);
    } else {
        expect_fim_diff_exec(FIM_DIFF_EXEC_DIFF);
        expect_gen_diff_generate(gen_diff_data_container);
    }
}

void expect_fim_diff_delete_compress_folder(const char *folder, int isDir_ret, int rmdir_ex_ret, int remove_empty_folder_ret) {
    syscheck.diff_folder_size = -1;

    expect_string(__wrap_IsDir, file, folder);
    will_return(__wrap_IsDir, isDir_ret);

    if (isDir_ret != -1) {
        expect_string(__wrap_DirSize, path, folder);
        will_return(__wrap_DirSize, 1024 * 1024);

        expect_string(__wrap_rmdir_ex, name, folder);
        will_return(__wrap_rmdir_ex, rmdir_ex_ret);

        if (rmdir_ex_ret >= 0) {
            expect_quota_update();
            expect_string(__wrap_remove_empty_folders, folder, folder);
            expect_any(__wrap__mdebug2, formatted_msg);
            will_return(__wrap_remove_empty_folders, remove_empty_folder_ret);
        } else {
            expect_any(__wrap__mdebug2, formatted_msg);
        }
    }
}

/* Setup/teardown */

static int setup_group(void **state) {

    // No diff
    for (int i = 0; syscheck_nodiff_regex_patterns[i]; i++) {
        syscheck_nodiff_regex[i] = calloc(1, sizeof(OSMatch));

        if (syscheck_nodiff_regex[i] == NULL) {
            return -1;
        }

        if (!OSMatch_Compile(syscheck_nodiff_regex_patterns[i], syscheck_nodiff_regex[i], 0)) {
            return -1;
        }
    }
    syscheck.nodiff = syscheck_nodiff;
    syscheck.nodiff_regex = syscheck_nodiff_regex;

#ifdef TEST_WINAGENT
    syscheck.registry = default_reg_config;

    // Ignore registries
    for (int i = 0; default_reg_ignore_regex_patterns[i]; i++) {
        default_reg_ignore_regex[i].regex = calloc(1, sizeof(OSMatch));

        if (default_reg_ignore_regex[i].regex == NULL) {
            return -1;
        }

        if (!OSMatch_Compile(default_reg_ignore_regex_patterns[i], default_reg_ignore_regex[i].regex, 0)) {
            return -1;
        }
    }
    syscheck.key_ignore = default_reg_ignore;
    syscheck.key_ignore_regex = default_reg_ignore_regex;

    // No diff registries
    syscheck.registry_nodiff = default_reg_nodiff;
    syscheck.registry_nodiff_regex = default_reg_ignore_regex;
#endif

    test_mode = 1;

    return 0;
}

static int teardown_group(void **state) {
    test_mode = 0;

    return 0;
}

static int teardown_free_string(void **state) {
    char * string = *state;
    free(string);
    return 0;
}

static int setup_diff_data(void **state) {
    diff_data *diff = calloc(1, sizeof(diff_data));
    if (!diff) {
        return 1;
    }

    *state = diff;

    return 0;
}

static int teardown_free_diff_data(void **state) {
    diff_data *diff = *state;

    free_diff_data(diff);

    return 0;
}

static int teardown_disk_quota_exceeded(void **state) {
    syscheck.disk_quota_full_msg = false;
    return 0;
}

static int setup_array_strings(void **state) {
    char **strarray = calloc(2, sizeof(char*));

    if(strarray == NULL)
        return -1;

    *state = strarray;

    return 0;
}

static int teardown_array_strings(void **state) {
    char **strarray = *state;

    free(strarray[0]);
    free(strarray[1]);
    free(strarray);

    return 0;
}

static int setup_gen_diff_str(void **state) {
    gen_diff_struct *gen_diff_data_container = calloc(1, sizeof(gen_diff_struct));

    if(gen_diff_data_container == NULL)
        return -1;

    setup_array_strings((void **)&gen_diff_data_container->strarray);
    setup_diff_data((void **)&gen_diff_data_container->diff);

#ifdef TEST_WINAGENT
    gen_diff_data_container->strarray[0] = strdup(
        "Comparing files start.txt and end.txt\r\n"
        "***** start.txt\r\n"
        "    1:  First line\r\n"
        "***** END.TXT\r\n"
        "    1:  First Line 123\r\n"
        "    2:  Last line\r\n"
        "*****\r\n\r\n\r\n");
#else
    gen_diff_data_container->strarray[0] = strdup(
        "< First line\n"
        "---\n"
        "> First Line 123\n"
        "> Last line\n");
#endif
    if(gen_diff_data_container->strarray[0] == NULL) fail();

    char *output = strdup(
        "< First line\n"
        "---\n"
        "> First Line 123\n"
        "> Last line\n");

    if(output == NULL) fail();
    gen_diff_data_container->strarray[1] = output;

    *state = gen_diff_data_container;

    return 0;
}

static int teardown_free_gen_diff_str(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;

    teardown_array_strings((void **)&gen_diff_data_container->strarray);

    teardown_free_diff_data((void **)&gen_diff_data_container->diff);
    os_free(gen_diff_data_container);

    return 0;
}

#ifdef TEST_WINAGENT
static int setup_full_diff_functionality(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;

    setup_gen_diff_str(state);

    syscheck.registry_nodiff = NULL;
    syscheck.registry_nodiff_regex = NULL;

    return 0;
}

static int teardown_full_diff_functionality(void **state) {
    teardown_free_gen_diff_str(state);

    syscheck.registry_nodiff = default_reg_nodiff;
    syscheck.registry_nodiff_regex = default_reg_ignore_regex;

    return 0;
}
#endif

/**********************************************************************************************************************\
 * Tests
\**********************************************************************************************************************/

void test_filter(void **state) {
    (void) state;

#ifdef TEST_WINAGENT
    const char * file_name = "a/unix/style/path/";
#else
    const char * file_name = "$file/$test";
#endif

    char * out = filter(file_name);
    *state = out;
    assert_non_null(out);

#ifdef TEST_WINAGENT
    assert_string_equal(out, "a\\unix\\style\\path\\");
#else
    assert_string_equal(out, "\\$file/\\$test");
#endif
}

// Windows test

#ifdef TEST_WINAGENT
void test_filter_unchanged_string(void **state) {
    char *input = "This string wont change";
    char *output;

    output = filter(input);

    *state = output;

    assert_string_equal(output, input);
}

void test_filter_percentage_char(void **state) {
    char *input = "This % is not valid";
    char *output;

    output = filter(input);

    assert_null(output);
}

void test_adapt_win_fc_output_success(void **state) {
    char **strarray = *state;
    char *output;
    char *input = strdup(
        "Comparing files start.txt and end.txt\r\n"
        "***** start.txt\r\n"
        "    1:  First line\r\n"
        "***** END.TXT\r\n"
        "    1:  First Line 123\r\n"
        "    2:  Last line\r\n"
        "*****\r\n\r\n\r\n");

    if(input == NULL) fail();

    strarray[0] = input;

    output = adapt_win_fc_output(input);

    assert_non_null(output);

    strarray[1] = output;

    assert_string_equal(output, "< First line\n---\n> First Line 123\n> Last line\n");
}

void test_adapt_win_fc_output_invalid_input(void **state) {
    char **strarray = *state;
    char *output;
    char *input = strdup("This is invalid");

    if(input == NULL) fail();

    strarray[0] = input;

    expect_string(__wrap__mdebug2, formatted_msg, "(6667): Unable to find second line of alert string.: This is invalid");

    output = adapt_win_fc_output(input);

    assert_non_null(output);

    strarray[1] = output;

    assert_string_equal(output, input);
}

void test_adapt_win_fc_output_no_differences(void **state) {
    char **strarray = *state;
    char *output;
    char *input = strdup(
        "Comparing files start.txt and end.txt\r\n"
        "FC: no differences encountered\r\n\r\n\r\n");

    if(input == NULL) fail();

    strarray[0] = input;

    output = adapt_win_fc_output(input);

    assert_non_null(output);

    strarray[1] = output;

    assert_string_equal(output, "");
}

void test_initialize_registry_diff_data(void **state) {
    diff_data *diff = *state;
    registry_t *configuration = &syscheck.registry[0];

    expect_tmp_folder_creation(TMP_FOLDER);

    diff = initialize_registry_diff_data("HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile", "valuename", configuration);

    assert_non_null(diff);
    assert_string_equal(diff->compress_folder, COMPRESS_FOLDER_REG);
    assert_string_equal(diff->compress_file, "queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz");
    assert_string_equal(diff->tmp_folder, "queue/diff/tmp/2345-1");
    assert_string_equal(diff->file_origin, "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED);
    assert_string_equal(diff->new_file, "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED);
    assert_string_equal(diff->uncompress_file, "queue/diff/tmp/2345-1/tmp-entry");
    assert_string_equal(diff->compress_tmp_file, "queue/diff/tmp/2345-1/tmp-entry.gz");
    assert_string_equal(diff->diff_file, "queue/diff/tmp/2345-1/diff-file");
}

void test_initialize_file_diff_data(void **state) {
    diff_data *diff = *state;

    expect_abspath("C:\\path\\to\\file", 1);
    expect_abspath("queue/diff", 1);
    expect_tmp_folder_creation(TMP_FOLDER);

    diff = initialize_file_diff_data("C:\\path\\to\\file");

    assert_non_null(diff);
    assert_string_equal(diff->compress_folder, "queue/diff/file/95632dd0fe0cc86cd21b6b7cf6d9db8d0cc1fe6c");
    assert_string_equal(diff->compress_file, "queue/diff/file/95632dd0fe0cc86cd21b6b7cf6d9db8d0cc1fe6c/last-entry.gz");
    assert_string_equal(diff->tmp_folder, "queue/diff/tmp/2345-1");
    assert_string_equal(diff->file_origin, "C:\\path\\to\\file");
    assert_string_equal(diff->new_file, "queue/diff/tmp/2345-1/new-entry");
    assert_string_equal(diff->uncompress_file, "queue/diff/tmp/2345-1/tmp-entry");
    assert_string_equal(diff->compress_tmp_file, "queue/diff/tmp/2345-1/tmp-entry.gz");
    assert_string_equal(diff->diff_file, "queue/diff/tmp/2345-1/diff-file");
}

#else // END TEST_WINAGENT

void test_initialize_file_diff_data(void **state) {
    diff_data *diff;

    expect_abspath(GENERIC_PATH, 1);
    expect_tmp_folder_creation(TMP_FOLDER);

    diff = initialize_file_diff_data(GENERIC_PATH);
    *state = diff;

    assert_non_null(diff);
    assert_string_equal(diff->compress_folder, COMPRESS_FOLDER);
    assert_string_equal(diff->compress_file, COMPRESS_FILE);
    assert_string_equal(diff->tmp_folder, TMP_FOLDER);
    assert_string_equal(diff->file_origin, GENERIC_PATH);
    assert_string_equal(diff->new_file, NEW_FILE);
    assert_string_equal(diff->uncompress_file, UNCOMPRESS_FILE);
    assert_string_equal(diff->compress_tmp_file, COMPRESS_TMP_FILE);
    assert_string_equal(diff->diff_file, "queue/diff/tmp/2345-1/diff-file");
}

#endif // END TEST_AGENT and TEST_SERVER

void test_initialize_file_diff_data_abspath_fail(void **state) {
    diff_data *diff = *state;

    expect_abspath(GENERIC_PATH, 0);
    errno = 0;
#ifdef TEST_WINAGENT
    expect_string(__wrap__merror, formatted_msg, "(6711): Cannot get absolute path of 'c:\\file\\path': Success (0)");
#else
    expect_string(__wrap__merror, formatted_msg, "(6711): Cannot get absolute path of '/path/to/file': Success (0)");
#endif
    diff = initialize_file_diff_data(GENERIC_PATH);

    assert_null(diff);
}

void test_fim_diff_check_limits(void **state) {
    diff_data *diff = *state;

    diff->size_limit = 2048;
    diff->file_origin = strdup(GENERIC_PATH);
    syscheck.file_size_enabled = 1;

    expect_FileSize(diff->file_origin, 1024 * 1024);

    int ret = fim_diff_check_limits(diff);

    assert_int_equal(ret, 0);
}

void test_fim_diff_check_limits_size_limit_reached(void **state) {
    diff_data *diff = *state;

    diff->size_limit = 1024;
    diff->file_origin = strdup(GENERIC_PATH);
    diff->compress_folder = strdup(COMPRESS_FOLDER);
    syscheck.file_size_enabled = 1;

    expect_FileSize(diff->file_origin, 2048 * 1024);

    expect_string(__wrap_IsDir, file, diff->compress_folder);
    will_return(__wrap_IsDir, -1);

    int ret = fim_diff_check_limits(diff);

    assert_int_equal(ret, 1);
}

void test_fim_diff_check_limits_estimate_compression(void **state) {
    diff_data *diff = *state;

    diff->size_limit = 2048;
    diff->file_origin = strdup(GENERIC_PATH);
    syscheck.file_size_enabled = 0;
    syscheck.disk_quota_enabled = 1;

    expect_FileSize(diff->file_origin, 1024 * 1024);

    expect_quota_update();

    int ret = fim_diff_check_limits(diff);

    assert_int_equal(ret, 2);
}

void test_fim_diff_check_limits_size_at_limit(void **state) {
    diff_data *diff = *state;

    diff->size_limit = 2;
    diff->file_origin = strdup(GENERIC_PATH);
    syscheck.file_size_enabled = 1;
    syscheck.disk_quota_enabled = 0;

    expect_FileSize(diff->file_origin, 2048);

    int ret = fim_diff_check_limits(diff);

    assert_int_equal(ret, 0);
}

void test_fim_diff_check_limits_size_one_byte_over_limit(void **state) {
    diff_data *diff = *state;

    diff->size_limit = 2;
    diff->file_origin = strdup(GENERIC_PATH);
    diff->compress_folder = strdup(COMPRESS_FOLDER);
    syscheck.file_size_enabled = 1;
    syscheck.disk_quota_enabled = 0;

    expect_FileSize(diff->file_origin, 2049);

    expect_string(__wrap_IsDir, file, diff->compress_folder);
    will_return(__wrap_IsDir, -1);

    int ret = fim_diff_check_limits(diff);

    assert_int_equal(ret, 1);
}

void test_fim_diff_check_limits_size_1023_bytes_over_limit(void **state) {
    diff_data *diff = *state;

    diff->size_limit = 2;
    diff->file_origin = strdup(GENERIC_PATH);
    diff->compress_folder = strdup(COMPRESS_FOLDER);
    syscheck.file_size_enabled = 1;
    syscheck.disk_quota_enabled = 0;

    expect_FileSize(diff->file_origin, 3071);

    expect_string(__wrap_IsDir, file, diff->compress_folder);
    will_return(__wrap_IsDir, -1);

    int ret = fim_diff_check_limits(diff);

    assert_int_equal(ret, 1);
}

void test_fim_diff_check_limits_size_limit_of_2gb(void **state) {
    diff_data *diff = *state;

    // 2 GB in KB: the limit in bytes does not fit in an int
    diff->size_limit = 2 * 1024 * 1024;
    diff->file_origin = strdup(GENERIC_PATH);
    syscheck.file_size_enabled = 1;
    syscheck.disk_quota_enabled = 0;

    expect_FileSize(diff->file_origin, 1024 * 1024 * 1024);

    int ret = fim_diff_check_limits(diff);

    assert_int_equal(ret, 0);
}

void test_fim_diff_check_limits_size_not_truncated(void **state) {
    diff_data *diff = *state;

    diff->size_limit = 2;
    diff->file_origin = strdup(GENERIC_PATH);
    syscheck.file_size_enabled = 1;
    syscheck.disk_quota_enabled = 0;

    expect_FileSize(diff->file_origin, 1536);

    int ret = fim_diff_check_limits(diff);

    assert_int_equal(ret, 0);
    assert_float_equal(diff->file_size, 1.5, 0.001);
}

void test_fim_diff_delete_compress_folder(void **state) {
    char *folder = strdup("/path/to/folder");

    syscheck.diff_folder_size = -1;

    expect_string(__wrap_IsDir, file, folder);
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, folder);
    will_return(__wrap_DirSize, 1024 * 1024);

    expect_string(__wrap_rmdir_ex, name, folder);
    will_return(__wrap_rmdir_ex, 0);

    expect_string(__wrap_remove_empty_folders, folder, folder);
    will_return(__wrap_remove_empty_folders, 0);

    expect_any(__wrap__mdebug2, formatted_msg);

    expect_quota_update();

    int ret = fim_diff_delete_compress_folder(folder);

    os_free(folder);

    assert_int_equal(ret, 0);
}

void test_fim_diff_delete_compress_folder_no_dir(void **state) {
    char *folder = strdup("/path/to/folder");

    syscheck.diff_folder_size = -1;

    expect_string(__wrap_IsDir, file, folder);
    will_return(__wrap_IsDir, -1);

    int ret = fim_diff_delete_compress_folder(folder);

    os_free(folder);

    assert_int_equal(ret, -2);
}

void test_fim_diff_delete_compress_folder_rmdir_ex_fail(void **state) {
    char *folder = strdup("/path/to/folder");

    syscheck.diff_folder_size = -1;

    expect_string(__wrap_IsDir, file, folder);
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, folder);
    will_return(__wrap_DirSize, 1024 * 1024);

    expect_string(__wrap_rmdir_ex, name, folder);
    will_return(__wrap_rmdir_ex, -1);

    expect_any(__wrap__mdebug2, formatted_msg);

    int ret = fim_diff_delete_compress_folder(folder);

    os_free(folder);

    assert_int_equal(ret, -1);
}

void test_fim_diff_delete_compress_folder_remove_folder_fail(void **state) {
    char *folder = strdup("/path/to/folder");

    syscheck.diff_folder_size = -1;

    expect_string(__wrap_IsDir, file, folder);
    will_return(__wrap_IsDir, 0);

    expect_string(__wrap_DirSize, path, folder);
    will_return(__wrap_DirSize, 1024 * 1024);

    expect_string(__wrap_rmdir_ex, name, folder);
    will_return(__wrap_rmdir_ex, 0);

    expect_string(__wrap_remove_empty_folders, folder, folder);
    will_return(__wrap_remove_empty_folders, -1);

    expect_quota_update();

    int ret = fim_diff_delete_compress_folder(folder);

    os_free(folder);

    assert_int_equal(ret, -1);
}

void test_fim_diff_estimate_compression_file_not_fit(void **state) {
    syscheck.diff_folder_size = 10240;
    syscheck.disk_quota_limit = 10240;

    expect_quota_update();

    int ret = fim_diff_estimate_compression(1024);

    assert_int_equal(ret, 0);
}

void test_fim_diff_estimate_compression_ok(void **state) {
    syscheck.diff_folder_size = 5120;
    syscheck.disk_quota_limit = 10240;

    expect_quota_update();

    int ret = fim_diff_estimate_compression(1024);

    assert_int_equal(ret, 1);
}

void test_fim_diff_create_compress_file_fail_compress(void **state) {
    diff_data *diff = *state;
    diff->file_origin = strdup("/path/file/origin");
    diff->compress_tmp_file = strdup("/path/compress/tmp/file");

    expect_string(__wrap_w_compress_gzfile, filesrc, diff->file_origin);
    expect_string(__wrap_w_compress_gzfile, filedst, diff->compress_tmp_file);
    will_return(__wrap_w_compress_gzfile, -1);

    expect_string(__wrap__mwarn, formatted_msg, "(6914): Cannot create a snapshot of file '/path/file/origin'");

    int ret = fim_diff_create_compress_file(diff);

    assert_int_equal(ret, -1);
}

void test_fim_diff_create_compress_file_rejected(void **state) {
    diff_data *diff = *state;
    diff->file_origin = strdup("/path/file/origin");
    diff->compress_tmp_file = strdup("/path/compress/tmp/file");

    expect_string(__wrap_w_compress_gzfile, filesrc, diff->file_origin);
    expect_string(__wrap_w_compress_gzfile, filedst, diff->compress_tmp_file);
    will_return(__wrap_w_compress_gzfile, -2);

    int ret = fim_diff_create_compress_file(diff);

    assert_int_equal(ret, -3);
}

void test_fim_diff_create_compress_file_ok(void **state) {
    diff_data *diff = *state;
    diff->file_origin = strdup("/path/file/origin");
    diff->compress_tmp_file = strdup("/path/compress/tmp/file");
    syscheck.disk_quota_enabled = 1;
    syscheck.diff_folder_size = 5120;
    syscheck.disk_quota_limit = 10240;

    expect_string(__wrap_w_compress_gzfile, filesrc, diff->file_origin);
    expect_string(__wrap_w_compress_gzfile, filedst, diff->compress_tmp_file);
    will_return(__wrap_w_compress_gzfile, 0);

    expect_FileSize(diff->compress_tmp_file, 1024 * 1024);

    expect_quota_update();

    int ret = fim_diff_create_compress_file(diff);

    assert_int_equal(ret, 0);
}

void test_fim_diff_create_compress_file_quota_reached(void **state) {
    diff_data *diff = *state;
    diff->file_origin = strdup("/path/file/origin");
    diff->compress_tmp_file = strdup("/path/compress/tmp/file");
    syscheck.disk_quota_enabled = 1;
    syscheck.diff_folder_size = 10240;
    syscheck.disk_quota_limit = 10240;
    syscheck.disk_quota_full_msg = true;

    expect_string(__wrap_w_compress_gzfile, filesrc, diff->file_origin);
    expect_string(__wrap_w_compress_gzfile, filedst, diff->compress_tmp_file);
    will_return(__wrap_w_compress_gzfile, 0);

    expect_FileSize(diff->compress_tmp_file, 1024 * 1024);

    expect_string(__wrap__mdebug2, formatted_msg, "(6350): The calculate of the file size '/path/file/origin' exceeds the disk_quota. Operation discarded.");

    expect_quota_update();

    int ret = fim_diff_create_compress_file(diff);

    assert_int_equal(ret, -2);
}

void test_fim_diff_create_compress_file_quota_reached_by_less_than_1kb(void **state) {
    diff_data *diff = *state;
    diff->file_origin = strdup("/path/file/origin");
    diff->compress_tmp_file = strdup("/path/compress/tmp/file");
    syscheck.disk_quota_enabled = 1;
    syscheck.diff_folder_size = 3.8;
    syscheck.disk_quota_limit = 4;
    syscheck.disk_quota_full_msg = false;

    expect_string(__wrap_w_compress_gzfile, filesrc, diff->file_origin);
    expect_string(__wrap_w_compress_gzfile, filedst, diff->compress_tmp_file);
    will_return(__wrap_w_compress_gzfile, 0);

    expect_FileSize(diff->compress_tmp_file, 300);

    expect_quota_update();

    int ret = fim_diff_create_compress_file(diff);

    assert_int_equal(ret, -2);
}

void test_fim_diff_modify_compress_estimation_small_compresion_rate(void **state) {
    syscheck.comp_estimation_perc = 0.9;

    fim_diff_modify_compress_estimation(10240, 10240);

    // Rate unmodified
    assert_float_equal(syscheck.comp_estimation_perc, 0.9, 0.001);
}

void test_fim_diff_modify_compress_estimation_MIN_COMP_ESTIM(void **state) {
    syscheck.comp_estimation_perc = 0.6;

    fim_diff_modify_compress_estimation(9216, 10240);

    // Rate set at minimun
    assert_float_equal(syscheck.comp_estimation_perc, 0.4, 0.001);
}

void test_fim_diff_modify_compress_estimation_ok(void **state) {
    syscheck.comp_estimation_perc = 0.9;

    fim_diff_modify_compress_estimation(5120, 10240);

    // Rate modified
    assert_float_equal(syscheck.comp_estimation_perc, 0.7, 0.001);
}

void test_fim_diff_compare_fail_uncompress_MD5(void **state) {
    diff_data *diff = *state;
    diff->uncompress_file = strdup("/path/to/uncompress/file");
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";

    expect_OS_MD5_File_call(diff->uncompress_file, md5sum_old, OS_BINARY, -1);

    int ret = fim_diff_compare(diff);

    assert_int_equal(ret, -1);
}

void test_fim_diff_compare_fail_origin_MD5(void **state) {
    diff_data *diff = *state;
    diff->uncompress_file = strdup("/path/to/uncompress/file");
    diff->new_file = strdup("/path/to/original/file");
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "3c183a30cffcda1408daf1c61d47b274";

    expect_OS_MD5_File_call(diff->uncompress_file, md5sum_old, OS_BINARY, 0);
    expect_OS_MD5_File_call(diff->new_file, md5sum_new, OS_BINARY, 0);

    int ret = fim_diff_compare(diff);

    assert_int_equal(ret, -1);
}

void test_fim_diff_compare_fail_not_match(void **state) {
    diff_data *diff = *state;
    diff->uncompress_file = strdup("/path/to/uncompress/file");
    diff->new_file = strdup("/path/to/original/file");
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";

    expect_OS_MD5_File_call(diff->uncompress_file, md5sum_old, OS_BINARY, 0);
    expect_OS_MD5_File_call(diff->new_file, md5sum_new, OS_BINARY, 0);

    int ret = fim_diff_compare(diff);

    assert_int_equal(ret, 0);
}

void test_fim_diff_compare_fail_match(void **state) {
    diff_data *diff = *state;
    diff->uncompress_file = strdup("/path/to/uncompress/file");
    diff->new_file = strdup("/path/to/original/file");
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "3c183a30cffcda1408daf1c61d47b274";

    expect_OS_MD5_File_call(diff->uncompress_file, md5sum_old, OS_BINARY, 0);
    expect_OS_MD5_File_call(diff->new_file, md5sum_new, OS_BINARY, 0);

    int ret = fim_diff_compare(diff);

    assert_int_equal(ret, -1);
}

void test_save_compress_file_ok(void **state) {
    diff_data *diff = *state;
    diff->compress_tmp_file = strdup("/path/to/compress/tmp/file");
    diff->compress_file = strdup("/path/to/compress/file");
    syscheck.disk_quota_enabled = 1;
    syscheck.diff_folder_size = 0;

    expect_rename_ex(diff->compress_tmp_file, diff->compress_file, 0);

    expect_FileSize(diff->compress_file, 1024 * 1024);

    expect_quota_update();

    save_compress_file(diff);
    assert_int_equal(syscheck.diff_folder_size, 1024);
}

void test_save_compress_file_rename_fail(void **state) {
    diff_data *diff = *state;
    diff->compress_tmp_file = strdup("/path/to/compress/tmp/file");
    diff->compress_file = strdup("/path/to/compress/file");
    syscheck.disk_quota_enabled = 1;
    syscheck.diff_folder_size = 0;

    expect_rename_ex(diff->compress_tmp_file, diff->compress_file, -1);

    expect_string(__wrap__mdebug2, formatted_msg, "(1124): Could not rename file '/path/to/compress/tmp/file' to '/path/to/compress/file' due to [(0)-(Success)].");

    save_compress_file(diff);
    assert_int_equal(syscheck.diff_folder_size, 0);
}

void test_is_file_nodiff_normal_check(void **state) {
#ifdef TEST_WINAGENT
    int ret = is_file_nodiff("c:\\file\\nodiff");
#else
    int ret = is_file_nodiff("/path/to/ignore");
#endif
    assert_int_equal(ret, 1);
}

void test_is_file_nodiff_regex_check(void **state) {

    int ret = is_file_nodiff("/file/nodiff/regex/");
    assert_int_equal(ret, 1);
}

void test_is_file_nodiff_not_match(void **state) {

    int ret = is_file_nodiff("/file/nodiff/no_config");
    assert_int_equal(ret, 0);
}

#ifdef TEST_WINAGENT
void test_is_registry_nodiff_normal_check(void **state) {

    int ret = is_registry_nodiff("HKEY_LOCAL_MACHINE\\Software", "Ignore", 1);
    assert_int_equal(ret, 1);
}

void test_is_registry_nodiff_regex_check(void **state) {

    int ret = is_registry_nodiff("HKEY_LOCAL_MACHINE\\Software", "batfile", 1);
    assert_int_equal(ret, 1);
}

void test_is_registry_nodiff_not_match(void **state) {

    int ret = is_registry_nodiff("HKEY_LOCAL_MACHINE\\Software", "RecursionLevel0", 1);
    assert_int_equal(ret, 0);
}
#endif

// gen_diff_str function tests

void test_gen_diff_str_wfropen_fail(void **state) {
    diff_data *diff = *state;
    diff->diff_file = strdup("/path/to/diff/file");

    expect_wfopen(diff->diff_file, "rb", NULL);

    expect_string(__wrap__merror, formatted_msg, "(6665): Unable to generate diff alert (fopen)'/path/to/diff/file'.");

    char *diff_str = gen_diff_str(diff);
    assert_ptr_equal(diff_str, NULL);
}

void test_gen_diff_str_fread_fail(void **state) {
    diff_data *diff = *state;
    diff->diff_file = strdup("/path/to/diff/file");
    FILE *fp = (FILE*)2345;
    char *diff_contain = "diff_contain";

    expect_wfopen(diff->diff_file, "rb", fp);

    expect_fread(diff_contain, 0);

    expect_fclose(fp, 0);

#ifndef TEST_WINAGENT
    expect_string(__wrap_unlink, file, "/path/to/diff/file");
    will_return(__wrap_unlink, 0);
#endif

    expect_string(__wrap__merror, formatted_msg, "(6666): Unable to generate diff alert (fread).");

    char *diff_str = gen_diff_str(diff);
    assert_ptr_equal(diff_str, NULL);
}

void test_gen_diff_str_ok(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;
    gen_diff_data_container->diff->diff_file = strdup("/path/to/diff/file");

    FILE *fp = (FILE*)2345;
    size_t n = 145;

    expect_wfopen(gen_diff_data_container->diff->diff_file, "rb", fp);

    expect_fread(gen_diff_data_container->strarray[0], n);

    expect_fclose(fp, 0);

#ifndef TEST_WINAGENT
    expect_string(__wrap_unlink, file, "/path/to/diff/file");
    will_return(__wrap_unlink, 0);
#endif

    char *diff_str = gen_diff_str(gen_diff_data_container->diff);
    assert_string_equal(diff_str, gen_diff_data_container->strarray[1]);
    free(diff_str);
}

#ifndef TEST_WINAGENT
/* wazuh/devel-major-incidents#271 (GHSA-2j4r-mf29-x4h5): a diff file with an
 * embedded NUL makes os_strdup() allocate only strlen(buf) bytes, while the
 * truncation scan below still walks back the raw fread() byte count (up to
 * ~59 KB) into that short allocation. Under ASan this is a deterministic
 * heap-buffer-overflow read (and, if it doesn't crash first, a 16-byte
 * out-of-bounds write from strcpy(diff_str + n, STR_MORE_CHANGES)). */
void test_gen_diff_str_embedded_nul_heap_overflow(void **state) {
    diff_data *diff = *state;
    diff->diff_file = strdup("/path/to/diff/file");

    FILE *fp = (FILE*)2345;
    size_t max_read = OS_MAXSTR - OS_SK_HEADER - 1;

    expect_wfopen(diff->diff_file, "rb", fp);
    expect_fread("A", max_read);
    expect_fclose(fp, 0);

    expect_string(__wrap_unlink, file, "/path/to/diff/file");
    will_return(__wrap_unlink, 0);

    char *diff_str = gen_diff_str(diff);

    assert_non_null(diff_str);
    assert_string_equal(diff_str, "A");
    free(diff_str);
}
#endif

#ifdef TEST_WINAGENT
void test_fim_diff_generate_filters_fail(void **state) {
    diff_data *diff = *state;
    diff->uncompress_file = strdup("\%wrong path");
    diff->new_file = strdup("\%wrong path");
    diff->diff_file = strdup("\%wrong path");

    expect_string(__wrap_utf8_GetShortPathName, utf8_path, "\%wrong path");
    will_return(__wrap_utf8_GetShortPathName, strdup("\%wrong path"));

    expect_string(__wrap__mdebug1, formatted_msg, "(6200): Diff execution skipped for containing insecure characters.");

    char *diff_str = fim_diff_generate(diff, true);
    assert_ptr_equal(diff_str, NULL);
}

void test_fim_diff_generate_status_equal(void **state) {
    diff_data *diff = *state;
    diff->uncompress_file = strdup("/path/to/uncompress/file");
    diff->new_file = strdup("/path/to/file/origin");
    diff->diff_file = strdup("/path/to/diff/file");

    expect_string(__wrap_utf8_GetShortPathName, utf8_path, "/path/to/file/origin");
    will_return(__wrap_utf8_GetShortPathName, strdup("/path/to/file/origin"));

    expect_fim_diff_exec(FIM_DIFF_EXEC_SAME);

    expect_string(__wrap__mdebug2, formatted_msg, "(6352): Command diff/fc output 0, files are the same");

    char *diff_str = fim_diff_generate(diff, true);
    assert_ptr_equal(diff_str, NULL);
}

void test_fim_diff_generate_utf8_short_path(void **state) {
    diff_data *diff = *state;

    diff->uncompress_file = strdup("C:\\tmp\\original.txt");
    diff->new_file        = strdup("C:\\tmp\\tést.txt");
    diff->diff_file        = strdup("C:\\tmp\\diff.txt");

    expect_string(__wrap_utf8_GetShortPathName, utf8_path, "C:\\tmp\\tést.txt");
    will_return(__wrap_utf8_GetShortPathName, strdup("C:\\tmp\\TEST~1.TXT"));

    expect_fim_diff_exec(FIM_DIFF_EXEC_SAME);

    expect_string(__wrap__mdebug2, formatted_msg,
                  "(6352): Command diff/fc output 0, files are the same");

    char *diff_str = fim_diff_generate(diff, true);

    assert_null(diff_str);
}
#endif

void test_fim_diff_generate_status_error(void **state) {
    diff_data *diff = *state;

    diff->uncompress_file = strdup("/path/to/uncompress/file");
    diff->new_file = strdup("/path/to/file/origin");
    diff->diff_file = strdup("/path/to/diff/file");

#ifdef TEST_WINAGENT
    expect_string(__wrap_utf8_GetShortPathName, utf8_path, "/path/to/file/origin");
    will_return(__wrap_utf8_GetShortPathName, strdup("/path/to/file/origin"));
#endif

    expect_fim_diff_exec(FIM_DIFF_EXEC_ERROR);

#ifdef TEST_WINAGENT
    expect_string(__wrap__merror, formatted_msg, "(6714): Command fc output an error");
#else
    expect_string(__wrap__merror, formatted_msg, "(6714): Command diff output an error");
#endif

    char *diff_str = fim_diff_generate(diff, true);
    assert_ptr_equal(diff_str, NULL);
}

void test_fim_diff_generate_status_ok(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;

    gen_diff_data_container->diff->uncompress_file = strdup("/path/to/uncompress/file");
    gen_diff_data_container->diff->new_file = strdup("/path/to/file/origin");
    gen_diff_data_container->diff->diff_file = strdup("/path/to/diff/file");

#ifdef TEST_WINAGENT
    expect_string(__wrap_utf8_GetShortPathName, utf8_path, "/path/to/file/origin");
    will_return(__wrap_utf8_GetShortPathName, strdup("/path/to/file/origin"));
#endif

    expect_fim_diff_exec(FIM_DIFF_EXEC_DIFF);

    expect_gen_diff_generate(gen_diff_data_container);

    char *diff_str = fim_diff_generate(gen_diff_data_container->diff, true);
    assert_string_equal(diff_str, gen_diff_data_container->strarray[1]);
    free(diff_str);
}

void test_fim_diff_generate_timeout(void **state) {
    diff_data *diff = *state;

    diff->uncompress_file = strdup("/path/to/uncompress/file");
    diff->new_file = strdup("/path/to/file/new");
    diff->diff_file = strdup("/path/to/diff/file");
    diff->file_origin = strdup("/path/to/file/origin");

    expect_fim_diff_exec(FIM_DIFF_EXEC_TIMEOUT);
    expect_string(__wrap__mdebug1, formatted_msg, "(6378): The diff of '/path/to/file/origin' exceeded its time limit and was discarded.");

    char *diff_str = fim_diff_generate(diff, false);

    assert_string_equal(diff_str, "Unable to calculate diff due to the diff process exceeding its time limit.");
    free(diff_str);
}

void test_fim_diff_generate_memory(void **state) {
    diff_data *diff = *state;

    diff->uncompress_file = strdup("/path/to/uncompress/file");
    diff->new_file = strdup("/path/to/file/new");
    diff->diff_file = strdup("/path/to/diff/file");
    diff->file_origin = strdup("/path/to/file/origin");

    expect_fim_diff_exec(FIM_DIFF_EXEC_MEMORY);
    expect_string(__wrap__mdebug1, formatted_msg, "(6379): The diff of '/path/to/file/origin' exceeded its memory limit and was discarded.");

    char *diff_str = fim_diff_generate(diff, false);

    assert_string_equal(diff_str, "Unable to calculate diff due to the diff process exceeding its memory limit.");
    free(diff_str);
}

void test_fim_diff_generate_failed(void **state) {
    diff_data *diff = *state;

    diff->uncompress_file = strdup("/path/to/uncompress/file");
    diff->new_file = strdup("/path/to/file/new");
    diff->diff_file = strdup("/path/to/diff/file");
    diff->file_origin = strdup("/path/to/file/origin");

    expect_fim_diff_exec(FIM_DIFF_EXEC_FAILED);
#ifdef TEST_WINAGENT
    expect_string(__wrap__merror, formatted_msg, "(6714): Command fc output an error");
#else
    expect_string(__wrap__merror, formatted_msg, "(6714): Command diff output an error");
#endif

    char *diff_str = fim_diff_generate(diff, false);

    // A message is returned, so the caller stores the new snapshot and does not diff the same pair again
    assert_string_equal(diff_str, "Unable to calculate diff due to the diff process failing.");
    free(diff_str);
}

#ifndef TEST_WINAGENT
void test_fim_diff_generate_paths_not_escaped(void **state) {
    diff_data *diff = *state;

    // No shell runs the command, so shell characters must reach it unchanged
    diff->uncompress_file = strdup("/tmp/a\"b$c`d\\e");
    diff->new_file = strdup("/tmp/new $(x)");
    diff->diff_file = strdup("/tmp/out;f");

    expect_string(__wrap_fim_diff_exec, old_file, "/tmp/a\"b$c`d\\e");
    expect_string(__wrap_fim_diff_exec, new_file, "/tmp/new $(x)");
    expect_string(__wrap_fim_diff_exec, out_file, "/tmp/out;f");
    will_return(__wrap_fim_diff_exec, FIM_DIFF_EXEC_SAME);

    expect_string(__wrap__mdebug2, formatted_msg, "(6352): Command diff/fc output 0, files are the same");

    assert_null(fim_diff_generate(diff, true));
}
#endif

#ifdef TEST_WINAGENT
void test_fim_diff_registry_tmp_fopen_fail(void **state) {
    diff_data *diff = *state;
    diff->file_origin = strdup("/path/to/file/origin");
    diff->tmp_folder = strdup("/path/to/tmp/folder");
    FILE *fp = NULL;
    const char *value_data = "value_data";
    DWORD data_type = 0;


    expect_wfopen(diff->file_origin, "w", fp);

    expect_string(__wrap__merror, formatted_msg, "(1103): Could not open file '/path/to/file/origin' due to [(2)-(No such file or directory)].");

    int ret = fim_diff_registry_tmp(value_data, data_type, diff);
    assert_int_equal(ret, -1);
}

void test_fim_diff_registry_tmp_REG_SZ(void **state) {
    diff_data *diff = *state;
    diff->file_origin = "/path/to/file/origin";
    diff->tmp_folder = "/path/to/tmp/folder";
    FILE *fp = (FILE*)2345;
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;


    expect_wfopen(diff->file_origin, "w", fp);

    expect_fprintf(fp, value_data, 0);

    expect_fclose(fp, 0);

    int ret = fim_diff_registry_tmp(value_data, data_type, diff);
    assert_int_equal(ret, 0);
}

void test_fim_diff_registry_tmp_REG_MULTI_SZ(void **state) {
    diff_data *diff = *state;
    diff->file_origin = "/path/to/file/origin";
    diff->tmp_folder = "/path/to/tmp/folder";
    FILE *fp = (FILE*)2345;
    const char *value_data = "value_data\0value_data2\0";
    const char *value_data_formatted = "value_data\n";
    const char *value_data_formatted2 = "value_data2\n";
    DWORD data_type = REG_MULTI_SZ;


    expect_wfopen(diff->file_origin, "w", fp);

    expect_fprintf(fp, value_data_formatted, 0);
    expect_fprintf(fp, value_data_formatted2, 0);

    expect_fclose(fp, 0);

    int ret = fim_diff_registry_tmp((char *)value_data, data_type, diff);
    assert_int_equal(ret, 0);
}

void test_fim_diff_registry_tmp_REG_DWORD(void **state) {
    diff_data *diff = *state;
    diff->file_origin = "/path/to/file/origin";
    diff->tmp_folder = "/path/to/tmp/folder";
    FILE *fp = (FILE*)2345;
    unsigned long value_data = 0x12345;
    DWORD data_type = REG_DWORD;


    expect_wfopen(diff->file_origin, "w", fp);

    expect_fprintf(fp, "12345", 0);

    expect_fclose(fp, 0);

    int ret = fim_diff_registry_tmp((char *)&value_data, data_type, diff);
    assert_int_equal(ret, 0);
}

void test_fim_diff_registry_tmp_REG_DWORD_BIG_ENDIAN(void **state) {
    diff_data *diff = *state;
    diff->file_origin = "/path/to/file/origin";
    diff->tmp_folder = "/path/to/tmp/folder";
    FILE *fp = (FILE*)2345;
    unsigned int value_data = 0x12345;
    DWORD data_type = REG_DWORD_BIG_ENDIAN;


    expect_wfopen(diff->file_origin, "w", fp);

    expect_fprintf(fp, "45230100", 0);

    expect_fclose(fp, 0);

    int ret = fim_diff_registry_tmp((char *)&value_data, data_type, diff);
    assert_int_equal(ret, 0);
}

void test_fim_diff_registry_tmp_REG_QWORD(void **state) {
    diff_data *diff = *state;
    diff->file_origin = "/path/to/file/origin";
    diff->tmp_folder = "/path/to/tmp/folder";
    FILE *fp = (FILE*)2345;
    unsigned long long value_data = 0x12345;
    DWORD data_type = REG_QWORD;


    expect_wfopen(diff->file_origin, "w", fp);

    expect_fprintf(fp, "12345", 0);

    expect_fclose(fp, 0);

    int ret = fim_diff_registry_tmp((char *)&value_data, data_type, diff);
    assert_int_equal(ret, 0);
}

void test_fim_diff_registry_tmp_default_type(void **state) {
    diff_data *diff = *state;
    diff->file_origin = "/path/to/file/origin";
    diff->tmp_folder = "/path/to/tmp/folder";
    FILE *fp = (FILE*)2345;
    const char *value_data = "value_data";
    DWORD data_type = -1;


    expect_wfopen(diff->file_origin, "w", fp);

    expect_string(__wrap__mwarn, formatted_msg, FIM_REG_VAL_WRONG_TYPE);

    expect_fclose(fp, 0);

    int ret = fim_diff_registry_tmp((char *)&value_data, data_type, diff);
    assert_int_equal(ret, -1);
}

void test_fim_registry_value_diff_wrong_data_type(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_NONE;
    registry_t *configuration = &syscheck.registry[0];

    char debug2_message[OS_SIZE_1024];
    snprintf(debug2_message, OS_SIZE_1024, FIM_REG_VAL_INVALID_TYPE, key_name, value_name);
    expect_string(__wrap__mdebug2, formatted_msg, debug2_message);

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_registry_value_diff_wrong_registry_tmp(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, NULL, value_data);

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_registry_value_diff_wrong_too_big_file(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];
    configuration->diff_size_limit = 1024;

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 1);

    expect_string(__wrap__mdebug2, formatted_msg, "(6349): File 'HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile\\valuename' is too big for configured maximum size to perform diff operation.");

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to 'file_size' limit has been reached.");
    
    free(diff_str);
}

void test_fim_registry_value_diff_wrong_quota_reached(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];
    configuration->diff_size_limit = 1024;
    syscheck.comp_estimation_perc = 0.4;

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 2);

    expect_string(__wrap__mdebug2, formatted_msg, "(6350): The estimation of the file size 'HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile\\valuename' exceeds the disk_quota. Operation discarded.");

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to 'disk_quota' limit has been reached.");
    
    free(diff_str);
}

void test_fim_registry_value_diff_uncompress_fail(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", (FILE *)1234);

    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", 0);

    expect_mkdir_ex(COMPRESS_FOLDER_REG, 0);

    expect_save_compress_file("queue/diff/tmp/2345-1/tmp-entry.gz", "queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 0);

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to no previous data stored for this registry value.");
    
    free(diff_str);
}

void test_fim_registry_value_diff_create_compress_fail(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", NULL);

    expect_FileSize("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", -1);

    expect_string(__wrap__mwarn, formatted_msg, "(6914): Cannot create a snapshot of file 'queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED "'");

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_registry_value_diff_create_compress_refused(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", NULL);

    expect_FileSize("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    // The source was refused: the stored snapshot is dropped, with a warning, as for a file, instead of being diffed
    // later.
    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", -2);
    expect_string(__wrap__mwarn, formatted_msg,
                  "(6991): The stored copy of 'HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile\\valuename' was "
                  "removed: the file cannot be opened as a monitored file is, so its content changes are not "
                  "reported.");
    expect_fim_diff_delete_compress_folder(COMPRESS_FOLDER_REG, 0, 0, 0);

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_registry_value_diff_compare_fail(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "3c183a30cffcda1408daf1c61d47b274";

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", NULL);

    expect_FileSize("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", 0);

    expect_fim_diff_compare("queue/diff/tmp/2345-1/tmp-entry", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, md5sum_old, md5sum_new, -1);

    expect_string(__wrap__mdebug2, formatted_msg, "(6351): The files are identical, don't compute differences");

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_string_equal(diff_str, "No content changes were found for this registry value.");
    
    free(diff_str);
}

void test_fim_registry_value_diff_nodiff(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", NULL);

    expect_FileSize("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", 0);

    expect_fim_diff_compare("queue/diff/tmp/2345-1/tmp-entry", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, md5sum_old, md5sum_new, 0);

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_string_equal(diff_str, "Diff truncated due to 'nodiff' configuration detected for this registry value.");

    free(diff_str);
}

void test_fim_registry_value_diff_generate_fail(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;

    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";

    gen_diff_data_container->diff->uncompress_file = "queue/diff/tmp/2345-1/tmp-entry";
    gen_diff_data_container->diff->file_origin = "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED;
    gen_diff_data_container->diff->diff_file = "queue/diff/tmp/2345-1/diff-file";

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", NULL);

    expect_FileSize("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", 0);

    expect_fim_diff_compare("queue/diff/tmp/2345-1/tmp-entry", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, md5sum_old, md5sum_new, 0);

    expect_fim_diff_generate(gen_diff_data_container, 1);

    expect_string(__wrap__merror, formatted_msg, "(6714): Command fc output an error");

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_registry_value_diff_generate_diff_str(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;

    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char *value_data = "value_data";
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";

    gen_diff_data_container->diff->uncompress_file = "queue/diff/tmp/2345-1/tmp-entry";
    gen_diff_data_container->diff->file_origin = "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED;
    gen_diff_data_container->diff->diff_file = "queue/diff/tmp/2345-1/diff-file";

    expect_fim_diff_registry_tmp("queue/diff/tmp/2345-1", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, (FILE *)1234, value_data);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", NULL);

    expect_FileSize("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 1024 * 1024);
    expect_quota_update();

    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", 0);

    expect_fim_diff_compare("queue/diff/tmp/2345-1/tmp-entry", "queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, md5sum_old, md5sum_new, 0);

    expect_fim_diff_generate(gen_diff_data_container, 0);

    expect_save_compress_file("queue/diff/tmp/2345-1/tmp-entry.gz", "queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 0);

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data, data_type, configuration);

    assert_string_equal(diff_str, gen_diff_data_container->strarray[1]);
}

void test_fim_registry_value_diff_utf16_REG_SZ(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char value_data_utf16[] = "v\0a\0l\0u\0e\0\0\0";
    const char *expected_canonical = "v"; // It is expected to stop at the first null byte.
    DWORD data_type = REG_EXPAND_SZ;
    registry_t *configuration = &syscheck.registry[0];

    expect_tmp_folder_creation(TMP_FOLDER);
    FILE *fp = (FILE *)1234;
    expect_wfopen("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "w", fp);
    expect_fprintf(fp, expected_canonical, 0);
    expect_fclose(fp, 0);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", fp);

    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", 0);

    expect_mkdir_ex(COMPRESS_FOLDER_REG, 0);

    expect_save_compress_file("queue/diff/tmp/2345-1/tmp-entry.gz", "queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 0);

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data_utf16, data_type, configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to no previous data stored for this registry value.");
    free(diff_str);
}

void test_fim_registry_value_diff_utf16_REG_MULTI_SZ(void **state) {
    const char *key_name = "HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile";
    const char *value_name = "valuename";
    const char value_data_utf16_multi[] = "o\0n\0e\0\0\0t\0w\0o\0\0\0\0\0";

    // It is expected to stop at the first double null byte for REG_MULTI_SZ registries.
    const char *expected_canonical = "o\n" "n\n" "e\n"; 
    DWORD data_type = REG_MULTI_SZ;
    registry_t *configuration = &syscheck.registry[0];

    expect_tmp_folder_creation(TMP_FOLDER);
    FILE *fp2 = (FILE *)1234;
    expect_wfopen("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "w", fp2);
    expect_fprintf(fp2, "o\n", 0);
    expect_fprintf(fp2, "n\n", 0);
    expect_fprintf(fp2, "e\n", 0);
    expect_fclose(fp2, 0);

    expect_fim_diff_check_limits("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, COMPRESS_FOLDER_REG, 0);

    expect_w_uncompress_gzfile("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", "queue/diff/tmp/2345-1/tmp-entry", fp2);

    expect_fim_diff_create_compress_file("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED, "queue/diff/tmp/2345-1/tmp-entry.gz", 0);

    expect_mkdir_ex(COMPRESS_FOLDER_REG, 0);

    expect_save_compress_file("queue/diff/tmp/2345-1/tmp-entry.gz", "queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED "/last-entry.gz", 0);

    expect_tmp_folder_removal();

    char *diff_str = fim_registry_value_diff(key_name, value_name, value_data_utf16_multi, data_type, configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to no previous data stored for this registry value.");
    free(diff_str);
}
#endif

void test_fim_file_diff_wrong_initialize(void **state) {
    const char *filename = GENERIC_PATH;
    const directory_t configuration = { .diff_size_limit = 0 };

    expect_initialize_file_diff_data(filename, 0);

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_file_diff_wrong_too_big_file(void **state) {
    const char *filename = GENERIC_PATH;
    const directory_t configuration = { .diff_size_limit = 0 };

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 1);
#ifdef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "(6349): File 'c:\\file\\path' is too big for configured maximum size to perform diff operation.");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "(6349): File '/path/to/file' is too big for configured maximum size to perform diff operation.");
#endif
    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to 'file_size' limit has been reached.");
    
    free(diff_str);
}

void test_fim_file_diff_wrong_quota_reached(void **state) {
    const char *filename = GENERIC_PATH;
    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;
    const directory_t configuration = { .diff_size_limit = 0 };

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 2);
#ifdef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "(6350): The estimation of the file size 'c:\\file\\path' exceeds the disk_quota. Operation discarded.");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "(6350): The estimation of the file size '/path/to/file' exceeds the disk_quota. Operation discarded.");
#endif

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to 'disk_quota' limit has been reached.");
    
    free(diff_str);
}

void test_fim_file_diff_uncompress_fail(void **state) {
    const char *filename = GENERIC_PATH;
    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;
    const directory_t configuration = { .diff_size_limit = 1024 };

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, (FILE *)1234);

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, 0);

    expect_mkdir_ex(COMPRESS_FOLDER, 0);

    expect_save_compress_file(COMPRESS_TMP_FILE, COMPRESS_FILE, 0);

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to no previous data stored for this file.");
    
    free(diff_str);
}

void test_fim_file_diff_create_compress_fail(void **state) {
    const char *filename = GENERIC_PATH;
    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;
    const directory_t configuration = { .diff_size_limit = 1024 };

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, -1);

#ifdef TEST_WINAGENT
    expect_string(__wrap__mwarn, formatted_msg, "(6914): Cannot create a snapshot of file 'c:\\file\\path'");
#else
    expect_string(__wrap__mwarn, formatted_msg, "(6914): Cannot create a snapshot of file '/path/to/file'");
#endif

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_file_diff_create_compress_rejected(void **state) {
    const char *filename = GENERIC_PATH;
    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;
    const directory_t configuration = { .diff_size_limit = 1024 };

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, -2);

#ifdef TEST_WINAGENT
    // The stored copy is about to go: said once, at warning level.
    char warn_msg[OS_SIZE_1024];
    snprintf(warn_msg, sizeof(warn_msg),
             "(6991): The stored copy of '%s' was removed: the file cannot be opened as a monitored file is, so its "
             "content changes are not reported.", GENERIC_PATH);
    expect_string(__wrap__mwarn, formatted_msg, warn_msg);
#endif

    expect_fim_diff_delete_compress_folder(COMPRESS_FOLDER, 0, 0, 0);

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_file_diff_uncompress_new_entry_fail(void **state) {
    const char *filename = GENERIC_PATH;
    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;
    const directory_t configuration = { .diff_size_limit = 1024 };

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, (FILE *)1234);

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_ptr_equal(diff_str, NULL);
}

#ifndef TEST_WINAGENT
void test_fim_file_diff_nodiff_resolved_path(void **state) {
    const char *filename = GENERIC_PATH;
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";
    const directory_t configuration = { .diff_size_limit = 1024 };

    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, NULL);

    expect_fim_diff_compare(UNCOMPRESS_FILE, NEW_FILE, md5sum_old, md5sum_new, 0);

    expect_nodiff_realpath(GENERIC_PATH, "/path/to/ignore");

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_string_equal(diff_str, "Diff truncated due to 'nodiff' configuration detected for this file.");

    free(diff_str);
}
#endif

void test_fim_file_diff_compare_fail(void **state) {
    const char *filename = GENERIC_PATH;
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";
    const directory_t configuration = { .diff_size_limit = 1024 };

    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, NULL);

    expect_fim_diff_compare(UNCOMPRESS_FILE, NEW_FILE, md5sum_old, md5sum_new, -1);

    expect_string(__wrap__mdebug2, formatted_msg, "(6351): The files are identical, don't compute differences");

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_string_equal(diff_str, "No content changes were found for this file.");
    
    free(diff_str);
}

#ifdef TEST_WINAGENT
void test_fim_file_diff_nodiff(void **state) {
    const char *filename = "c:\\file\\nodiff";
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";
    const directory_t configuration = { .diff_size_limit = 1024 };

    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits("c:\\file\\nodiff", "aaa", 0);

    expect_w_uncompress_gzfile("queue/diff/file/2ddcb012cae2957e19d31b10df12abc8c852cfb7/last-entry.gz", UNCOMPRESS_FILE, NULL);

    expect_FileSize("queue/diff/file/2ddcb012cae2957e19d31b10df12abc8c852cfb7/last-entry.gz", 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file("c:\\file\\nodiff", COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, NULL);

    expect_fim_diff_compare(UNCOMPRESS_FILE, NEW_FILE, md5sum_old, md5sum_new, 0);

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_string_equal(diff_str, "Diff truncated due to 'nodiff' configuration detected for this file.");
    
    free(diff_str);
}
#else
void test_fim_file_diff_nodiff(void **state) {
    const char *filename = "/path/to/ignore";
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";
    const directory_t configuration = { .diff_size_limit = 1024 };

    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;

    expect_initialize_file_diff_data(filename, 1);

    expect_path_lock();

    expect_fim_diff_check_limits("/path/to/ignore", "aaa", 0);

    expect_w_uncompress_gzfile("queue/diff/file/2ee531af6f6a5f133cdd38e818e1de895c29114c/last-entry.gz", UNCOMPRESS_FILE, NULL);

    expect_FileSize("queue/diff/file/2ee531af6f6a5f133cdd38e818e1de895c29114c/last-entry.gz", 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file("/path/to/ignore", COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, NULL);

    expect_fim_diff_compare(UNCOMPRESS_FILE, NEW_FILE, md5sum_old, md5sum_new, 0);

    expect_nodiff_realpath("/path/to/ignore", NULL);

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(filename, &configuration);

    assert_string_equal(diff_str, "Diff truncated due to 'nodiff' configuration detected for this file.");

    free(diff_str);
}
#endif

void test_fim_file_diff_generate_fail(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";
    const directory_t configuration = { .diff_size_limit = 1024 };

    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;

#ifndef TEST_WINAGENT
    gen_diff_data_container->diff->uncompress_file = strdup(UNCOMPRESS_FILE);
    gen_diff_data_container->diff->new_file = strdup("/path/to/file/origin");
    gen_diff_data_container->diff->diff_file = strdup("queue/diff/tmp/2345-1/diff-file");
#else
    gen_diff_data_container->diff->uncompress_file = strdup("queue/diff/tmp/2345-1/tmp-entry");
    gen_diff_data_container->diff->file_origin = strdup("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED);
    gen_diff_data_container->diff->diff_file = strdup("queue/diff/tmp/2345-1/diff-file");
#endif

    expect_initialize_file_diff_data(GENERIC_PATH, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, NULL);

    expect_fim_diff_compare(UNCOMPRESS_FILE, NEW_FILE, md5sum_old, md5sum_new, 0);

    expect_nodiff_realpath(GENERIC_PATH, NULL);

#ifdef TEST_WINAGENT
    expect_string(__wrap_utf8_GetShortPathName, utf8_path, NEW_FILE);
    will_return(__wrap_utf8_GetShortPathName, strdup(NEW_FILE));
#endif

    expect_fim_diff_generate(gen_diff_data_container, 1);

#ifndef TEST_WINAGENT
    expect_string(__wrap__merror, formatted_msg, "(6714): Command diff output an error");
#else
    expect_string(__wrap__merror, formatted_msg, "(6714): Command fc output an error");
#endif

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(GENERIC_PATH, &configuration);

    assert_ptr_equal(diff_str, NULL);
}

void test_fim_file_diff_generate_diff_str(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";
    const directory_t configuration = { .diff_size_limit = 1024 };

    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;

#ifndef TEST_WINAGENT
    gen_diff_data_container->diff->uncompress_file = strdup(UNCOMPRESS_FILE);
    gen_diff_data_container->diff->new_file = strdup("/path/to/file/origin");
    gen_diff_data_container->diff->diff_file = strdup("queue/diff/tmp/2345-1/diff-file");
#else
    gen_diff_data_container->diff->uncompress_file = strdup("queue/diff/tmp/2345-1/tmp-entry");
    gen_diff_data_container->diff->file_origin = strdup("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED);
    gen_diff_data_container->diff->diff_file = strdup("queue/diff/tmp/2345-1/diff-file");
#endif

    expect_initialize_file_diff_data(GENERIC_PATH, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, NULL);

    expect_fim_diff_compare(UNCOMPRESS_FILE, NEW_FILE, md5sum_old, md5sum_new, 0);

    expect_nodiff_realpath(GENERIC_PATH, NULL);

#ifdef TEST_WINAGENT
    expect_string(__wrap_utf8_GetShortPathName, utf8_path, NEW_FILE);
    will_return(__wrap_utf8_GetShortPathName, strdup(NEW_FILE));
#endif

    expect_fim_diff_generate(gen_diff_data_container, 0);

    expect_save_compress_file(COMPRESS_TMP_FILE, COMPRESS_FILE, 0);

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(GENERIC_PATH, &configuration);

    assert_string_equal(diff_str, gen_diff_data_container->strarray[1]);

    free(diff_str);
}

void test_fim_file_diff_generate_timeout(void **state) {
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";
    const directory_t configuration = { .diff_size_limit = 1024 };

    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;

    expect_initialize_file_diff_data(GENERIC_PATH, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    // Only the subtraction of the old snapshot: the size is not given back, the new snapshot replaces it
    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, NULL);

    expect_fim_diff_compare(UNCOMPRESS_FILE, NEW_FILE, md5sum_old, md5sum_new, 0);

    expect_nodiff_realpath(GENERIC_PATH, NULL);

#ifdef TEST_WINAGENT
    expect_string(__wrap_utf8_GetShortPathName, utf8_path, NEW_FILE);
    will_return(__wrap_utf8_GetShortPathName, strdup(NEW_FILE));
    expect_string(__wrap__mdebug1, formatted_msg, "(6378): The diff of 'c:\\file\\path' exceeded its time limit and was discarded.");
#else
    expect_string(__wrap__mdebug1, formatted_msg, "(6378): The diff of '/path/to/file' exceeded its time limit and was discarded.");
#endif
    expect_fim_diff_exec(FIM_DIFF_EXEC_TIMEOUT);

    // The new snapshot is kept, so the same pair is not diffed again
    expect_save_compress_file(COMPRESS_TMP_FILE, COMPRESS_FILE, 0);

    expect_path_unlock();
    expect_tmp_folder_removal();

    char *diff_str = fim_file_diff(GENERIC_PATH, &configuration);

    assert_string_equal(diff_str, "Unable to calculate diff due to the diff process exceeding its time limit.");
    free(diff_str);
}

void test_fim_file_diff_generate_diff_str_too_long(void **state) {
    gen_diff_struct *gen_diff_data_container = *state;
    os_md5 md5sum_old = "3c183a30cffcda1408daf1c61d47b274";
    os_md5 md5sum_new = "abc44bfb4ab4cf4af49a4fa9b04fa44a";
    const directory_t configuration = { .diff_size_limit = 1024 };

    syscheck.comp_estimation_perc = 0.4;
    syscheck.diff_folder_size = 512;

#ifndef TEST_WINAGENT
    int input_size = strlen(gen_diff_data_container->strarray[0]);
    os_realloc(gen_diff_data_container->strarray[0], OS_MAXSTR, gen_diff_data_container->strarray[0]);
    memset(gen_diff_data_container->strarray[0] + input_size - 1, 'a', OS_MAXSTR - input_size);
    gen_diff_data_container->strarray[0][OS_MAXSTR - 1] = '\0';

    os_realloc(gen_diff_data_container->strarray[1], strlen(gen_diff_data_container->strarray[1]) - 12 + strlen(STR_MORE_CHANGES) + 1, gen_diff_data_container->strarray[1]);
    strcpy(gen_diff_data_container->strarray[1] + strlen(gen_diff_data_container->strarray[1]) - 12, STR_MORE_CHANGES);

    gen_diff_data_container->diff->uncompress_file = strdup(UNCOMPRESS_FILE);
    gen_diff_data_container->diff->new_file = strdup("/path/to/file/origin");
    gen_diff_data_container->diff->diff_file = strdup("queue/diff/tmp/2345-1/diff-file");
#else
    strcpy(gen_diff_data_container->strarray[0], "Comparing files start.txt and end.txt\r\n"
                                                 "Error diffs\r\n"
                                                 "***** start.txt\r\n"
                                                 "    1:  First line\r\n"
                                                 "***** END.TXT\r\n"
                                                 "    1:  First Line 123\r\n"
                                                 "    2:  Last line");
    int input_size = strlen(gen_diff_data_container->strarray[0]);
    os_realloc(gen_diff_data_container->strarray[0], OS_MAXSTR, gen_diff_data_container->strarray[0]);
    memset(gen_diff_data_container->strarray[0] + input_size, 'a', OS_MAXSTR - input_size);
    gen_diff_data_container->strarray[0][OS_MAXSTR - 1] = '\0';

    int output_size = strlen(gen_diff_data_container->strarray[1]);
    os_realloc(gen_diff_data_container->strarray[1], OS_MAXSTR, gen_diff_data_container->strarray[1]);
    memset(gen_diff_data_container->strarray[1] + output_size - 1, 'a', OS_MAXSTR - output_size - OS_SK_HEADER - 85 - strlen(STR_MORE_CHANGES));
    strcat(gen_diff_data_container->strarray[1], STR_MORE_CHANGES);

    gen_diff_data_container->diff->uncompress_file = strdup("queue/diff/tmp/2345-1/tmp-entry");
    gen_diff_data_container->diff->file_origin = strdup("queue/diff/tmp/2345-1/[x64] " KEY_NAME_HASHED VALUE_NAME_HASHED);
    gen_diff_data_container->diff->diff_file = strdup("queue/diff/tmp/2345-1/diff-file");
#endif

    expect_initialize_file_diff_data(GENERIC_PATH, 1);

    expect_path_lock();

    expect_fim_diff_check_limits(GENERIC_PATH, COMPRESS_FOLDER, 0);

    expect_w_uncompress_gzfile(COMPRESS_FILE, UNCOMPRESS_FILE, NULL);

    expect_FileSize(COMPRESS_FILE, 1024 * 1024);
    expect_quota_update();

    expect_fim_diff_create_compress_file(GENERIC_PATH, COMPRESS_TMP_FILE, 0);

    expect_w_uncompress_gzfile(COMPRESS_TMP_FILE, NEW_FILE, NULL);

    expect_fim_diff_compare(UNCOMPRESS_FILE, NEW_FILE, md5sum_old, md5sum_new, 0);

    expect_nodiff_realpath(GENERIC_PATH, NULL);

#ifdef TEST_WINAGENT
    expect_string(__wrap_utf8_GetShortPathName, utf8_path, NEW_FILE);
    will_return(__wrap_utf8_GetShortPathName, strdup(NEW_FILE));
#endif

    expect_fim_diff_generate(gen_diff_data_container, 0);

    expect_save_compress_file(COMPRESS_TMP_FILE, COMPRESS_FILE, 0);

    expect_path_unlock();
    expect_tmp_folder_removal();
    char *diff_str = fim_file_diff(GENERIC_PATH, &configuration);

    assert_string_equal(diff_str, gen_diff_data_container->strarray[1]);
    free(diff_str);
}

void test_fim_diff_create_tmp_folder_unique(void **state) {
    expect_tmp_folder_creation(TMP_FOLDER);
    char *first = fim_diff_create_tmp_folder("queue/diff");

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_tmp_mkdir("queue/diff/tmp/2345-2", 0);
    char *second = fim_diff_create_tmp_folder("queue/diff");

    assert_string_equal(first, TMP_FOLDER);
    assert_string_equal(second, "queue/diff/tmp/2345-2");

    os_free(first);
    os_free(second);
}

void test_fim_diff_create_tmp_folder_exists(void **state) {
    fim_diff_tmp_counter.data = 0;

    // An existing name is skipped, never reused
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_tmp_mkdir(TMP_FOLDER, -1);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_tmp_mkdir("queue/diff/tmp/2345-2", 0);

    errno = EEXIST;
    char *folder = fim_diff_create_tmp_folder("queue/diff");

    assert_string_equal(folder, "queue/diff/tmp/2345-2");
    os_free(folder);
}

void test_fim_diff_create_tmp_folder_no_root(void **state) {
    fim_diff_tmp_counter.data = 0;

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_tmp_mkdir(TMP_FOLDER, -1);
    expect_mkdir_ex(TMP_ROOT, 0);
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_tmp_mkdir("queue/diff/tmp/2345-2", 0);

    errno = ENOENT;
    char *folder = fim_diff_create_tmp_folder("queue/diff");

    assert_string_equal(folder, "queue/diff/tmp/2345-2");
    os_free(folder);
}

void test_fim_diff_create_tmp_folder_fail(void **state) {
    fim_diff_tmp_counter.data = 0;

    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_tmp_mkdir(TMP_FOLDER, -1);
    expect_any(__wrap__merror, formatted_msg);

    errno = EACCES;
    char *folder = fim_diff_create_tmp_folder("queue/diff");

    assert_null(folder);
}

void test_fim_diff_create_tmp_folder_attempts_exhausted(void **state) {
    // expect_string() keeps the pointer, so the paths must outlive the loop
    char paths[16][OS_SIZE_256];

    fim_diff_tmp_counter.data = 0;

    for (int i = 0; i < 16; i++) {
        snprintf(paths[i], sizeof(paths[i]), "queue/diff/tmp/2345-%d", i + 1);
        expect_function_call(__wrap_pthread_mutex_lock);
        expect_function_call(__wrap_pthread_mutex_unlock);
        expect_tmp_mkdir(paths[i], -1);
    }
    expect_any(__wrap__merror, formatted_msg);

    errno = EEXIST;
    char *folder = fim_diff_create_tmp_folder("queue/diff");

    assert_null(folder);
}

void test_fim_file_diff_tmp_folder_fail(void **state) {
    const char *filename = GENERIC_PATH;
    const directory_t configuration = { .diff_size_limit = 1024 };

    expect_abspath(GENERIC_PATH, 1);
#ifdef TEST_WINAGENT
    expect_abspath("queue/diff", 1);
#endif
    fim_diff_tmp_counter.data = 0;
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_function_call(__wrap_pthread_mutex_unlock);
    expect_tmp_mkdir(TMP_FOLDER, -1);
    expect_any(__wrap__merror, formatted_msg);

    // Nothing else is touched: no path lock, no shared file
    errno = EACCES;
    char *diff_str = fim_file_diff(filename, &configuration);

    assert_null(diff_str);
}

void test_fim_diff_remove_tmp_folder_retry(void **state) {
    // The removal fails, so the folder is kept
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_string(__wrap_rmdir_ex, name, "queue/diff/tmp/2345-1");
    will_return(__wrap_rmdir_ex, -1);
    expect_any(__wrap__mdebug2, formatted_msg);
    expect_function_call(__wrap_pthread_mutex_unlock);

    errno = EBUSY;
    fim_diff_remove_tmp_folder("queue/diff/tmp/2345-1");

    // The next call retries it before removing its own folder
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_string(__wrap_rmdir_ex, name, "queue/diff/tmp/2345-1");
    will_return(__wrap_rmdir_ex, 0);
    expect_string(__wrap_rmdir_ex, name, "queue/diff/tmp/2345-2");
    will_return(__wrap_rmdir_ex, 0);
    expect_function_call(__wrap_pthread_mutex_unlock);

    fim_diff_remove_tmp_folder("queue/diff/tmp/2345-2");

    // Nothing is pending any more
    expect_function_call(__wrap_pthread_mutex_lock);
    expect_string(__wrap_rmdir_ex, name, "queue/diff/tmp/2345-3");
    will_return(__wrap_rmdir_ex, 0);
    expect_function_call(__wrap_pthread_mutex_unlock);

    fim_diff_remove_tmp_folder("queue/diff/tmp/2345-3");
}

void test_fim_diff_remove_tmp_folder_list_full(void **state) {
    // expect_string() keeps the pointer, so the paths must outlive the loops
    static char paths[67][OS_SIZE_64];
    int i, j;

    for (i = 0; i < 67; i++) {
        snprintf(paths[i], sizeof(paths[i]), "queue/diff/tmp/2345-%d", i + 1);
    }

    // 66 folders fail to be removed; every call first retries the pending ones, which still fail
    for (i = 0; i < 66; i++) {
        int pending = i < 64 ? i : 64;

        expect_function_call(__wrap_pthread_mutex_lock);
        for (j = 0; j < pending; j++) {
            expect_string(__wrap_rmdir_ex, name, paths[j]);
            will_return(__wrap_rmdir_ex, -1);
        }
        expect_string(__wrap_rmdir_ex, name, paths[i]);
        will_return(__wrap_rmdir_ex, -1);
        expect_any(__wrap__mdebug2, formatted_msg);

        // Only the first folder that does not fit is reported
        if (i == 64) {
            expect_string(__wrap__mwarn, formatted_msg, "(6985): Too many report_changes scratch folders could not be removed. 'queue/diff/tmp/2345-65' will be removed at the next restart.");
        }
        expect_function_call(__wrap_pthread_mutex_unlock);

        fim_diff_remove_tmp_folder(paths[i]);
    }

    // Once they can be removed, the list empties
    expect_function_call(__wrap_pthread_mutex_lock);
    for (j = 0; j < 64; j++) {
        expect_string(__wrap_rmdir_ex, name, paths[j]);
        will_return(__wrap_rmdir_ex, 0);
    }
    expect_string(__wrap_rmdir_ex, name, paths[66]);
    will_return(__wrap_rmdir_ex, 0);
    expect_function_call(__wrap_pthread_mutex_unlock);

    fim_diff_remove_tmp_folder(paths[66]);

    for (j = 0; j < FIM_DIFF_PENDING_MAX; j++) {
        assert_null(fim_diff_pending_folders[j]);
    }
}

void test_fim_diff_lock_slot(void **state) {
    assert_int_equal(fim_diff_lock_slot("00a1"), 0);
    assert_int_equal(fim_diff_lock_slot("3f17"), 63);
    assert_int_equal(fim_diff_lock_slot("7cdb"), 60);
    assert_int_equal(fim_diff_lock_slot("ff00"), 63);
}

void test_fim_diff_process_delete_file_ok(void **state) {
#ifdef TEST_WINAGENT
    expect_abspath("c:\\file\\path", 1);
#else
    expect_abspath("/path/to/file", 1);
#endif
    expect_path_lock();
    expect_fim_diff_delete_compress_folder(COMPRESS_FOLDER, 0, 0, 0);
    expect_path_unlock();

    fim_diff_process_delete_file(GENERIC_PATH);
}

void test_fim_diff_process_delete_file_delete_error(void **state) {
#ifdef TEST_WINAGENT
    expect_abspath("c:\\file\\path", 1);
#else
    expect_abspath("/path/to/file", 1);
#endif
    expect_path_lock();
    expect_fim_diff_delete_compress_folder(COMPRESS_FOLDER, 0, -1, 0);
    expect_path_unlock();

#ifdef TEST_WINAGENT
    expect_string(__wrap__merror, formatted_msg, "(6713): Cannot remove diff folder for file: 'queue/diff/file/750621a746c8d786022a931ab9a99b918f7208f4'");
#else
    expect_string(__wrap__merror, formatted_msg, "(6713): Cannot remove diff folder for file: 'queue/diff/file/7cdbc5364a7aeb60f61d8fd2e6243056227bd6d3'");
#endif

    fim_diff_process_delete_file(GENERIC_PATH);
}

void test_fim_diff_process_delete_file_folder_not_exist(void **state) {
#ifdef TEST_WINAGENT
    expect_abspath("c:\\file\\path", 1);
#else
    expect_abspath("/path/to/file", 1);
#endif
    expect_path_lock();
    expect_fim_diff_delete_compress_folder(COMPRESS_FOLDER, -1, 0, 0);
    expect_path_unlock();

#ifdef TEST_WINAGENT
    expect_string(__wrap__mdebug2, formatted_msg, "(6355): Can't remove folder 'queue/diff/file/750621a746c8d786022a931ab9a99b918f7208f4', it does not exist.");
#else
    expect_string(__wrap__mdebug2, formatted_msg, "(6355): Can't remove folder 'queue/diff/file/7cdbc5364a7aeb60f61d8fd2e6243056227bd6d3', it does not exist.");
#endif

    fim_diff_process_delete_file(GENERIC_PATH);
}

#ifdef TEST_WINAGENT
void test_fim_diff_process_delete_registry_ok(void **state) {
    const char *key_name = strdup("HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile");

    expect_fim_diff_delete_compress_folder("queue/diff/registry/[x32] " KEY_NAME_HASHED, 0, 0, 0);

    fim_diff_process_delete_registry(key_name, 0);
}

void test_fim_diff_process_delete_registry_delete_error(void **state) {
    const char *key_name = strdup("HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile");

    expect_string(__wrap__merror, formatted_msg, "(6713): Cannot remove diff folder for file: 'queue/diff/registry/[x64] b9b175e8810d3475f15976dd3b5f9210f3af6604'");

    expect_fim_diff_delete_compress_folder("queue/diff/registry/[x64] " KEY_NAME_HASHED, 0, -1, 0);

    fim_diff_process_delete_registry(key_name, 1);
}

void test_fim_diff_process_delete_value_ok(void **state) {
    const char *key_name = strdup("HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile");

    expect_fim_diff_delete_compress_folder("queue/diff/registry/[x32] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED, 0, 0, 0);

    fim_diff_process_delete_value(key_name, "valuename", 0);
}

void test_fim_diff_process_delete_value_delete_error(void **state) {
    const char *key_name = strdup("HKEY_LOCAL_MACHINE\\Software\\Classes\\batfile");

    expect_string(__wrap__merror, formatted_msg, "(6713): Cannot remove diff folder for file: 'queue/diff/registry/[x64] b9b175e8810d3475f15976dd3b5f9210f3af6604/3f17670fd80d6563a3d4283adfe14140907b75b0'");

    expect_fim_diff_delete_compress_folder("queue/diff/registry/[x64] " KEY_NAME_HASHED "/" VALUE_NAME_HASHED, 0, -1, 0);

    fim_diff_process_delete_value(key_name, "valuename", 1);
}
#endif

int main(void) {
    const struct CMUnitTest tests[] = {

#ifdef TEST_WINAGENT
        // filter
        cmocka_unit_test_teardown(test_filter_unchanged_string, teardown_free_string),
        cmocka_unit_test(test_filter_percentage_char),

        // adapt_win_fc_output
        cmocka_unit_test_setup_teardown(test_adapt_win_fc_output_success, setup_array_strings, teardown_array_strings),
        cmocka_unit_test_setup_teardown(test_adapt_win_fc_output_invalid_input, setup_array_strings, teardown_array_strings),
        cmocka_unit_test_setup_teardown(test_adapt_win_fc_output_no_differences, setup_array_strings, teardown_array_strings),

        // initialize_registry_diff_data
        cmocka_unit_test_teardown(test_initialize_registry_diff_data, teardown_free_diff_data),
#endif
        // initialize_file_diff_data
        cmocka_unit_test_teardown(test_initialize_file_diff_data, teardown_free_diff_data),
        cmocka_unit_test_teardown(test_initialize_file_diff_data_abspath_fail, teardown_free_diff_data),

        // filter
        cmocka_unit_test_teardown(test_filter, teardown_free_string),

        // fim_diff_check_limits
        cmocka_unit_test_setup_teardown(test_fim_diff_check_limits, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_check_limits_size_limit_reached, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_check_limits_estimate_compression, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_check_limits_size_at_limit, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_check_limits_size_one_byte_over_limit, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_check_limits_size_1023_bytes_over_limit, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_check_limits_size_limit_of_2gb, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_check_limits_size_not_truncated, setup_diff_data, teardown_free_diff_data),

        // fim_diff_delete_compress_folder
        cmocka_unit_test_teardown(test_fim_diff_delete_compress_folder, teardown_disk_quota_exceeded),
        cmocka_unit_test(test_fim_diff_delete_compress_folder_no_dir),
        cmocka_unit_test(test_fim_diff_delete_compress_folder_rmdir_ex_fail),
        cmocka_unit_test_setup_teardown(test_fim_diff_delete_compress_folder_remove_folder_fail, setup_diff_data, teardown_free_diff_data),

        // fim_diff_estimate_compression
        cmocka_unit_test(test_fim_diff_estimate_compression_file_not_fit),
        cmocka_unit_test(test_fim_diff_estimate_compression_ok),

        // fim_diff_create_compress_file
        cmocka_unit_test_setup_teardown(test_fim_diff_create_compress_file_fail_compress, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_create_compress_file_rejected, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_create_compress_file_ok, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_create_compress_file_quota_reached, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_create_compress_file_quota_reached_by_less_than_1kb, setup_diff_data, teardown_free_diff_data),

        // fim_diff_modify_compress_estimation
        cmocka_unit_test(test_fim_diff_modify_compress_estimation_small_compresion_rate),
        cmocka_unit_test(test_fim_diff_modify_compress_estimation_MIN_COMP_ESTIM),
        cmocka_unit_test(test_fim_diff_modify_compress_estimation_ok),

        // fim_diff_compare
        cmocka_unit_test_setup_teardown(test_fim_diff_compare_fail_uncompress_MD5, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_compare_fail_origin_MD5, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_compare_fail_not_match, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_compare_fail_match, setup_diff_data, teardown_free_diff_data),

        // save_compress_file
        cmocka_unit_test_setup_teardown(test_save_compress_file_ok, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_save_compress_file_rename_fail, setup_diff_data, teardown_free_diff_data),

        // is_file_nodiff
        cmocka_unit_test(test_is_file_nodiff_normal_check),
        cmocka_unit_test(test_is_file_nodiff_regex_check),
        cmocka_unit_test(test_is_file_nodiff_not_match),

#ifdef TEST_WINAGENT
        // is_registry_nodiff
        cmocka_unit_test(test_is_registry_nodiff_normal_check),
        cmocka_unit_test(test_is_registry_nodiff_regex_check),
        cmocka_unit_test(test_is_registry_nodiff_not_match),
#endif

        // gen_diff_str
        cmocka_unit_test_setup_teardown(test_gen_diff_str_wfropen_fail, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_gen_diff_str_fread_fail, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_gen_diff_str_ok, setup_gen_diff_str, teardown_free_gen_diff_str),
#ifndef TEST_WINAGENT
        cmocka_unit_test_setup_teardown(test_gen_diff_str_embedded_nul_heap_overflow, setup_diff_data, teardown_free_diff_data),
#endif

        // fim_diff_generate
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_status_error, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_status_ok, setup_gen_diff_str, teardown_free_gen_diff_str),
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_timeout, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_memory, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_failed, setup_diff_data, teardown_free_diff_data),
#ifndef TEST_WINAGENT
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_paths_not_escaped, setup_diff_data, teardown_free_diff_data),
#endif
#ifdef TEST_WINAGENT
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_filters_fail, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_status_equal, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_generate_utf8_short_path, setup_diff_data, teardown_free_diff_data),

        // fim_diff_registry_tmp
        cmocka_unit_test_setup_teardown(test_fim_diff_registry_tmp_fopen_fail, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_registry_tmp_REG_SZ, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_registry_tmp_REG_MULTI_SZ, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_registry_tmp_REG_DWORD, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_registry_tmp_REG_DWORD_BIG_ENDIAN, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_registry_tmp_REG_QWORD, setup_diff_data, teardown_free_diff_data),
        cmocka_unit_test_setup_teardown(test_fim_diff_registry_tmp_default_type, setup_diff_data, teardown_free_diff_data),

        // fim_registry_value_diff
        cmocka_unit_test(test_fim_registry_value_diff_wrong_data_type),
        cmocka_unit_test(test_fim_registry_value_diff_wrong_registry_tmp),
        cmocka_unit_test(test_fim_registry_value_diff_wrong_too_big_file),
        cmocka_unit_test(test_fim_registry_value_diff_wrong_quota_reached),
        cmocka_unit_test(test_fim_registry_value_diff_uncompress_fail),
        cmocka_unit_test(test_fim_registry_value_diff_create_compress_fail),
        cmocka_unit_test(test_fim_registry_value_diff_create_compress_refused),
        cmocka_unit_test(test_fim_registry_value_diff_compare_fail),
        cmocka_unit_test(test_fim_registry_value_diff_nodiff),
        cmocka_unit_test_setup_teardown(test_fim_registry_value_diff_generate_fail, setup_full_diff_functionality, teardown_full_diff_functionality),
        cmocka_unit_test_setup_teardown(test_fim_registry_value_diff_generate_diff_str, setup_full_diff_functionality, teardown_full_diff_functionality),
        cmocka_unit_test(test_fim_registry_value_diff_utf16_REG_SZ),
        cmocka_unit_test(test_fim_registry_value_diff_utf16_REG_MULTI_SZ),
#endif

        // fim_file_diff
        cmocka_unit_test(test_fim_file_diff_wrong_initialize),
        cmocka_unit_test(test_fim_file_diff_wrong_too_big_file),
        cmocka_unit_test(test_fim_file_diff_wrong_quota_reached),
        cmocka_unit_test(test_fim_file_diff_uncompress_fail),
        cmocka_unit_test(test_fim_file_diff_create_compress_fail),
        cmocka_unit_test(test_fim_file_diff_create_compress_rejected),
        cmocka_unit_test(test_fim_file_diff_uncompress_new_entry_fail),
#ifndef TEST_WINAGENT
        cmocka_unit_test(test_fim_file_diff_nodiff_resolved_path),
#endif
        cmocka_unit_test(test_fim_file_diff_compare_fail),
        cmocka_unit_test(test_fim_file_diff_nodiff),
#ifdef TEST_WINAGENT
        cmocka_unit_test_setup_teardown(test_fim_file_diff_generate_fail, setup_full_diff_functionality, teardown_full_diff_functionality),
        cmocka_unit_test_setup_teardown(test_fim_file_diff_generate_diff_str, setup_full_diff_functionality, teardown_full_diff_functionality),
#else
        cmocka_unit_test_setup_teardown(test_fim_file_diff_generate_fail, setup_gen_diff_str, teardown_free_gen_diff_str),
        cmocka_unit_test_setup_teardown(test_fim_file_diff_generate_diff_str, setup_gen_diff_str, teardown_free_gen_diff_str),
#endif
        cmocka_unit_test_setup_teardown(test_fim_file_diff_generate_diff_str_too_long, setup_gen_diff_str, teardown_free_gen_diff_str),
        cmocka_unit_test(test_fim_file_diff_generate_timeout),

        // fim_diff_process_delete_file
        // fim_diff_create_tmp_folder
        cmocka_unit_test(test_fim_diff_create_tmp_folder_unique),
        cmocka_unit_test(test_fim_diff_create_tmp_folder_exists),
        cmocka_unit_test(test_fim_diff_create_tmp_folder_no_root),
        cmocka_unit_test(test_fim_diff_create_tmp_folder_fail),
        cmocka_unit_test(test_fim_diff_create_tmp_folder_attempts_exhausted),
        cmocka_unit_test(test_fim_file_diff_tmp_folder_fail),
        cmocka_unit_test(test_fim_diff_lock_slot),
        cmocka_unit_test(test_fim_diff_remove_tmp_folder_retry),
        cmocka_unit_test(test_fim_diff_remove_tmp_folder_list_full),

        cmocka_unit_test(test_fim_diff_process_delete_file_ok),
        cmocka_unit_test(test_fim_diff_process_delete_file_delete_error),
        cmocka_unit_test(test_fim_diff_process_delete_file_folder_not_exist),

#ifdef TEST_WINAGENT
        // fim_diff_process_delete_registry
        cmocka_unit_test(test_fim_diff_process_delete_registry_ok),
        cmocka_unit_test(test_fim_diff_process_delete_registry_delete_error),

        // fim_diff_process_delete_value
        cmocka_unit_test(test_fim_diff_process_delete_value_ok),
        cmocka_unit_test(test_fim_diff_process_delete_value_delete_error),
#endif
    };

    return cmocka_run_group_tests(tests, setup_group, teardown_group);
}
