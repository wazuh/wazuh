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
#include <string.h>
#include <fcntl.h>
#include "../headers/defs.h"
#include "../headers/file_op.h"
#include "../error_messages/error_messages.h"
#include "../wrappers/common.h"
#include "../wrappers/libc/stdlib_wrappers.h"
#include "../wrappers/posix/stat_wrappers.h"
#include "../wrappers/posix/unistd_wrappers.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/externals/zlib/zlib_wrappers.h"

#ifndef WIN32
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#else
#include <direct.h>
#include <wchar.h>
#endif

/* setups/teardowns */
static int setup_group(void **state) {
    test_mode = 1;
    return 0;
}

static int teardown_group(void **state) {
    test_mode = 0;
    return 0;
}

#ifdef TEST_WINAGENT

#define N_PATHS 5

static void expect_find_first_file(const char *file_path, const char *name, DWORD attrs, HANDLE handle) {
    expect_string(wrap_FindFirstFile, lpFileName, file_path);
    will_return(wrap_FindFirstFile, name);
    if (name != NULL) {
        will_return(wrap_FindFirstFile, attrs);
    }

    will_return(wrap_FindFirstFile, handle);
}

static void expect_find_next_file(HANDLE handle, const char *name, DWORD attrs, BOOL ret) {
    expect_value(wrap_FindNextFile, hFindFile, handle);
    will_return(wrap_FindNextFile, name);
    if (name != NULL) {
        will_return(wrap_FindNextFile, attrs);
    }
    will_return(wrap_FindNextFile, ret);
}

static int teardown_win32_wildcards(void **state) {
    char **vector = *state;

    for (int i = 0; vector[i]; i++) {
        free(vector[i]);
    }
    free(vector);
    return 0;
}
#else

extern char * __real_getenv(const char *name);
char * __wrap_getenv(const char *name) {
    if (!test_mode) {
        return __real_getenv(name);
    }
    check_expected(name);
    return mock_type(char *);
}

void test_CreatePID_success(void **state)
{
    (void) state;
    int ret;
    char* content = NULL;

    *state = content;

    expect_string(__wrap_fopen, path, "var/run/test-2345.pid");
    expect_string(__wrap_fopen, mode, "a");
    will_return(__wrap_fopen, 1);

    expect_value(__wrap_fprintf, __stream, 1);
    expect_string(__wrap_fprintf, formatted_msg, "2345\n");
    will_return(__wrap_fprintf, 0);

    expect_string(__wrap_chmod, path, "var/run/test-2345.pid");
    will_return(__wrap_chmod, 0);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    ret = CreatePID("test", 2345);
    assert_int_equal(0, ret);
}

void test_CreatePID_failure_chmod(void **state)
{
    (void) state;
    int ret;

    expect_string(__wrap_fopen, path, "var/run/test-2345.pid");
    expect_string(__wrap_fopen, mode, "a");
    will_return(__wrap_fopen, 1);

    expect_value(__wrap_fprintf, __stream, 1);
    expect_string(__wrap_fprintf, formatted_msg, "2345\n");
    will_return(__wrap_fprintf, 0);

    expect_string(__wrap_chmod, path, "var/run/test-2345.pid");
    will_return(__wrap_chmod, 1);

    expect_string(__wrap__merror, formatted_msg, "(1127): Could not chmod object 'var/run/test-2345.pid' due to [(0)-(Success)].");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    ret = CreatePID("test", 2345);
    assert_int_equal(-1, ret);
}

void test_CreatePID_failure_fopen(void **state)
{
    (void) state;
    int ret;

    expect_string(__wrap_fopen, path, "var/run/test-2345.pid");
    expect_string(__wrap_fopen, mode, "a");
    will_return(__wrap_fopen, NULL);

    ret = CreatePID("test", 2345);
    assert_int_equal(-1, ret);
}

void test_DeletePID_success(void **state)
{
    (void) state;
    int ret = 0;

    struct stat stat_delete = { .st_mode = 0 };

    expect_string(__wrap_unlink, file, "var/run/test-2345.pid");
    will_return(__wrap_unlink, 0);

    expect_string(__wrap_stat, __file, "var/run/test-2345.pid");
    will_return(__wrap_stat, &stat_delete);
    will_return(__wrap_stat, 0);

    ret = DeletePID("test");
    assert_int_equal(0, ret);
}

void test_DeletePID_failure(void **state)
{
    (void) state;
    int ret = 0;
    struct stat stat_delete = { .st_mode = 0 };

    expect_string(__wrap_unlink, file, "var/run/test-2345.pid");
    will_return(__wrap_unlink, 1);

    expect_string(__wrap_stat, __file, "var/run/test-2345.pid");
    will_return(__wrap_stat, &stat_delete);
    will_return(__wrap_stat, 0);

    expect_string(__wrap__mferror, formatted_msg, "(1129): Could not unlink file 'var/run/test-2345.pid' due to [(0)-(Success)].");

    ret = DeletePID("test");
    assert_int_equal(-1, ret);
}

// w_is_compressed_gz_file

void test_w_is_compressed_gz_file_uncompressed(void **state) {

    char * path = "/test/file.gz";
    int ret = 0;

    expect_string(__wrap_fopen, path, "/test/file.gz");
    expect_string(__wrap_fopen, mode, "rb");
    will_return(__wrap_fopen, 1);

    will_return(__wrap_fread, "fake");
    will_return(__wrap_fread, 2);
    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    ret = w_is_compressed_gz_file(path);
    assert_int_equal(ret, 0);
}

// w_is_compressed_bz2_file

void test_w_is_compressed_bz2_file_compressed(void **state) {

    char * path = "/test/file.bz2";
    int ret = 0;

    expect_string(__wrap_fopen, path, "/test/file.bz2");
    expect_string(__wrap_fopen, mode, "rb");
    will_return(__wrap_fopen, 1);

    // BZh is 0x42 0x5a 0x68
    will_return(__wrap_fread, "BZh");
    will_return(__wrap_fread, 3);
    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    ret = w_is_compressed_bz2_file(path);
    assert_int_equal(ret, 1);
}

void test_w_is_compressed_bz2_file_uncompressed(void **state) {

    char * path = "/test/file.bz2";
    int ret = 0;

    expect_string(__wrap_fopen, path, "/test/file.bz2");
    expect_string(__wrap_fopen, mode, "rb");
    will_return(__wrap_fopen, 1);

    will_return(__wrap_fread, "fake");
    will_return(__wrap_fread, 3);
    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    ret = w_is_compressed_bz2_file(path);
    assert_int_equal(ret, 0);
}

// is_program_available

void test_is_program_available_success(void **state) {
    char * program = "test_program";
    char * path = "/bin:/usr/bin:/usr/local/bin";
    int ret = 0;

    expect_string(__wrap_getenv, name, "PATH");
    will_return(__wrap_getenv, path);

    expect_string(__wrap_access, __name, "/bin/test_program");
    expect_value(__wrap_access, __type, X_OK);
    will_return(__wrap_access, 1);

    expect_string(__wrap_access, __name, "/usr/bin/test_program");
    expect_value(__wrap_access, __type, X_OK);
    will_return(__wrap_access, 0);

    ret = is_program_available(program);
    assert_int_equal(ret, 1);
}

void test_is_program_available_failure(void **state) {
    char * program = "test_program";
    int ret = 0;

    expect_string(__wrap_getenv, name, "PATH");
    will_return(__wrap_getenv, NULL);

    ret = is_program_available(program);
    assert_int_equal(ret, 0);
}

void test_is_program_available_null(void **state) {
    char * program = NULL;
    int ret = 0;

    ret = is_program_available(program);
    assert_int_equal(ret, 0);
}

void test_is_program_available_not_found(void **state) {
    char * program = "test_program";
    char * path = "/bin:/usr/bin:/usr/local/bin";
    int ret = 0;

    expect_string(__wrap_getenv, name, "PATH");
    will_return(__wrap_getenv, path);

    expect_string(__wrap_access, __name, "/bin/test_program");
    expect_value(__wrap_access, __type, X_OK);
    will_return(__wrap_access, 1);

    expect_string(__wrap_access, __name, "/usr/bin/test_program");
    expect_value(__wrap_access, __type, X_OK);
    will_return(__wrap_access, 1);

    expect_string(__wrap_access, __name, "/usr/local/bin/test_program");
    expect_value(__wrap_access, __type, X_OK);
    will_return(__wrap_access, 1);

    ret = is_program_available(program);
    assert_int_equal(ret, 0);
}

// w_uncompress_bz2_gz_file

#ifdef TEST_SERVER

void test_w_uncompress_bz2_gz_file_bz2(void **state) {

    char * path = "/test/file.bz2";
    char * dest = "/test/file";
    int ret;

    expect_string(__wrap_fopen, path, "/test/file.bz2");
    expect_string(__wrap_fopen, mode, "rb");
    will_return(__wrap_fopen, 1);

    will_return(__wrap_fread, "BZh");
    will_return(__wrap_fread, 3);

    expect_string(__wrap_bzip2_uncompress, filebz2, "/test/file.bz2");
    expect_string(__wrap_bzip2_uncompress, file, "/test/file");
    will_return(__wrap_bzip2_uncompress, 0);

    expect_string(__wrap_fopen, path, "/test/file.bz2");
    expect_string(__wrap_fopen, mode, "rb");
    will_return(__wrap_fopen, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "The file '/test/file.bz2' was successfully uncompressed into '/test/file'");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    ret = w_uncompress_bz2_gz_file(path, dest);
    assert_int_equal(ret, 0);
}

void test_MergeAppendFile_open_fail(void **state) {

    FILE * finalfp = (FILE *)5;
    char * file = "test.txt";
    int path_offset = -1;
    int ret;

    expect_string(__wrap_fopen, path, file);
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, NULL);

    expect_string(__wrap__merror, formatted_msg, "Unable to open file: 'test.txt' due to [(0)-(Success)].");

    ret = MergeAppendFile(finalfp, file, path_offset);
    assert_int_equal(ret, 0);
}

void test_MergeAppendFile_fseek_fail(void **state) {

    FILE * finalfp = (FILE *)5;
    char * file = "test.txt";
    int path_offset = -1;
    int ret;

    expect_string(__wrap_fopen, path, file);
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, 6);

    will_return(__wrap_fseek, 1);

    expect_string(__wrap__merror, formatted_msg, "Unable to set EOF offset in file: 'test.txt', due to [(0)-(Success)].");

    expect_value(__wrap_fclose, _File, 6);
    will_return(__wrap_fclose, 1);

    ret = MergeAppendFile(finalfp, file, path_offset);
    assert_int_equal(ret, 0);
}

void test_MergeAppendFile_fseek2_fail(void **state) {

    FILE * finalfp = (FILE *)5;
    char * file = "/test/shared/default/test.txt";
    int path_offset = -1;
    int ret;

    expect_string(__wrap_fopen, path, file);
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, 6);

    will_return(__wrap_fseek, 0);

    will_return(__wrap_ftell, 0);
    expect_string(__wrap__mwarn, formatted_msg, "File '/test/shared/default/test.txt' is empty.");

    expect_value(__wrap_fprintf, __stream, finalfp);
    expect_string(__wrap_fprintf, formatted_msg, "!0 test.txt\n");
    will_return(__wrap_fprintf, 0);

    will_return(__wrap_fseek, -2);

    expect_string(__wrap__merror, formatted_msg, "Unable to set the offset in file: '/test/shared/default/test.txt', due to [(0)-(Success)].");

    expect_value(__wrap_fclose, _File, 6);
    will_return(__wrap_fclose, 1);

    ret = MergeAppendFile(finalfp, file, path_offset);
    assert_int_equal(ret, 0);
}

void test_MergeAppendFile_diff_ftell(void **state) {

    FILE * finalfp = (FILE *)5;
    char * file = "/test/shared/default/test.txt";
    int path_offset = 0;
    int ret;

    expect_string(__wrap_fopen, path, file);
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, 6);

    will_return(__wrap_fseek, 0);

    will_return(__wrap_ftell, 25);

    expect_value(__wrap_fprintf, __stream, finalfp);
    expect_string(__wrap_fprintf, formatted_msg, "!25 /test/shared/default/test.txt\n");
    will_return(__wrap_fprintf, 0);

    will_return(__wrap_fseek, 0);

    will_return(__wrap_fread, "test.txt");
    will_return(__wrap_fread, 1);

    will_return(__wrap_fwrite, 0);

    will_return(__wrap_fread, "test.txt");
    will_return(__wrap_fread, 0);

    will_return(__wrap_ftell, 33);

    expect_value(__wrap_fclose, _File, 6);
    will_return(__wrap_fclose, 1);

    expect_string(__wrap__merror, formatted_msg, "File '/test/shared/default/test.txt' was modified after getting its size.");

    ret = MergeAppendFile(finalfp, file, path_offset);
    assert_int_equal(ret, 0);
}

void test_MergeAppendFile_success(void **state) {

    FILE * finalfp = (FILE *)5;
    char * file = "/test/shared/default/test.txt";
    int path_offset = 0;
    int ret;

    expect_string(__wrap_fopen, path, file);
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, 6);

    will_return(__wrap_fseek, 0);

    will_return(__wrap_ftell, 25);

    expect_value(__wrap_fprintf, __stream, finalfp);
    expect_string(__wrap_fprintf, formatted_msg, "!25 /test/shared/default/test.txt\n");
    will_return(__wrap_fprintf, 0);

    will_return(__wrap_fseek, 0);

    will_return(__wrap_fread, "test.txt");
    will_return(__wrap_fread, 1);

    will_return(__wrap_fwrite, 0);

    will_return(__wrap_fread, "test.txt");
    will_return(__wrap_fread, 0);

    will_return(__wrap_ftell, 25);

    expect_value(__wrap_fclose, _File, 6);
    will_return(__wrap_fclose, 1);

    ret = MergeAppendFile(finalfp, file, path_offset);
    assert_int_equal(ret, 1);
}

#endif

// w_compress_gzfile

static char compress_dir[PATH_MAX + 1];
static char compress_src[PATH_MAX + 1];

static int setup_compress_gzfile(void **state) {
    int fd;

    test_mode = 0;
    snprintf(compress_dir, sizeof(compress_dir), "/tmp/wazuh_compress_XXXXXX");
    assert_non_null(mkdtemp(compress_dir));
    snprintf(compress_src, sizeof(compress_src), "%s/testfilesrc", compress_dir);

    fd = open(compress_src, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    assert_int_not_equal(fd, -1);
    assert_int_equal(write(fd, "teststring", 10), 10);
    close(fd);

    test_mode = 1;
    errno = 0;
    return 0;
}

static int teardown_compress_gzfile(void **state) {
    char path[PATH_MAX + 1];

    test_mode = 0;
    snprintf(path, sizeof(path), "%s/link", compress_dir);
    remove(path);
    snprintf(path, sizeof(path), "%s/fifo", compress_dir);
    remove(path);
    snprintf(path, sizeof(path), "%s/subdir", compress_dir);
    remove(path);
    remove(compress_src);
    remove(compress_dir);
    test_mode = 1;
    errno = 0;
    return 0;
}

void test_w_compress_gzfile_open_fail(void **state){

    int ret;
    char srcfile[PATH_MAX + 1];

    snprintf(srcfile, sizeof(srcfile), "%s/missing", compress_dir);

    expect_any(__wrap__merror, formatted_msg);

    ret = w_compress_gzfile(srcfile, "testfiledst.gz");
    assert_int_equal(ret, -1);
}

void test_w_compress_gzfile_symlink_rejected(void **state){

    int ret;
    char srcfile[PATH_MAX + 1];

    snprintf(srcfile, sizeof(srcfile), "%s/link", compress_dir);
    assert_int_equal(symlink(compress_src, srcfile), 0);

    expect_any(__wrap__mdebug2, formatted_msg);

    ret = w_compress_gzfile(srcfile, "testfiledst.gz");
    assert_int_equal(ret, -2);
    assert_int_equal(errno, ELOOP);
}

void test_w_compress_gzfile_fifo_rejected(void **state){

    int ret;
    char srcfile[PATH_MAX + 1];

    snprintf(srcfile, sizeof(srcfile), "%s/fifo", compress_dir);
    assert_int_equal(mkfifo(srcfile, 0640), 0);

    expect_any(__wrap__mdebug2, formatted_msg);

    ret = w_compress_gzfile(srcfile, "testfiledst.gz");
    assert_int_equal(ret, -2);
}

void test_w_compress_gzfile_directory_symlink_other_owner_rejected(void **state){

    int ret;
    char srcfile[PATH_MAX + 1];

    if (geteuid() != 0) {
        print_message("Skipped: needs root to create a symlink owned by someone other than its target.\n");
        skip();
    }

    // A directory symlink owned by another uid, in a directory it owns, leading to a root-owned file.
    snprintf(srcfile, sizeof(srcfile), "%s/link", compress_dir);
    assert_int_equal(symlink(compress_dir, srcfile), 0);
    assert_int_equal(lchown(srcfile, 1000, (gid_t) -1), 0);
    assert_int_equal(chown(compress_dir, 1000, (gid_t) -1), 0);
    snprintf(srcfile, sizeof(srcfile), "%s/link/testfilesrc", compress_dir);

    expect_any(__wrap__mdebug2, formatted_msg);

    ret = w_compress_gzfile(srcfile, "testfiledst.gz");
    assert_int_equal(ret, -2);
    assert_int_equal(errno, EPERM);
}

void test_w_compress_gzfile_directory_rejected(void **state){

    int ret;
    char srcfile[PATH_MAX + 1];

    snprintf(srcfile, sizeof(srcfile), "%s/subdir", compress_dir);
    assert_int_equal(mkdir(srcfile, 0750), 0);

    expect_any(__wrap__mdebug2, formatted_msg);

    ret = w_compress_gzfile(srcfile, "testfiledst.gz");
    assert_int_equal(ret, -2);
    assert_int_equal(errno, EINVAL);
}

void test_w_compress_gzfile_gzopen_fail(void **state){

    int ret;
    char *srcfile = compress_src;
    char *dstfile = "testfiledst.gz";

    expect_string(__wrap_gzopen, path, dstfile);
    expect_string(__wrap_gzopen, mode, "w");
    will_return(__wrap_gzopen, NULL);

    expect_any(__wrap_fclose, _File);
    will_return(__wrap_fclose, 1);

    expect_string(__wrap__merror, formatted_msg, "in w_compress_gzfile(): gzopen error testfiledst.gz (0):'Success'");

    ret = w_compress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, -1);
}

void test_w_compress_gzfile_write_error(void **state){

    int ret;
    char *srcfile = compress_src;
    char *dstfile = "testfiledst.gz";

    expect_string(__wrap_gzopen, path, dstfile);
    expect_string(__wrap_gzopen, mode, "w");
    will_return(__wrap_gzopen, 2);

    will_return(__wrap_fread, "teststring");
    will_return(__wrap_fread, 10);

    expect_value(__wrap_gzwrite, file, 2);
    expect_string(__wrap_gzwrite, buf, "teststring");
    expect_value(__wrap_gzwrite, len, 10);
    will_return(__wrap_gzwrite, Z_ERRNO);

    expect_value(__wrap_gzerror, file, 2);
    will_return(__wrap_gzerror, Z_ERRNO);
    will_return(__wrap_gzerror, "Test error");
    expect_string(__wrap__merror, formatted_msg, "in w_compress_gzfile(): Compression error: Test error");

    expect_any(__wrap_fclose, _File);
    will_return(__wrap_fclose, 1);
    expect_value(__wrap_gzclose, file, 2);
    will_return(__wrap_gzclose, 1);

    ret = w_compress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, -1);
}

void test_w_compress_gzfile_success(void **state){

    int ret;
    char *srcfile = compress_src;
    char *dstfile = "testfiledst.gz";

    expect_string(__wrap_gzopen, path, dstfile);
    expect_string(__wrap_gzopen, mode, "w");
    will_return(__wrap_gzopen, 2);

    will_return(__wrap_fread, "teststring");
    will_return(__wrap_fread, 10);

    expect_value(__wrap_gzwrite, file, 2);
    expect_string(__wrap_gzwrite, buf, "teststring");
    expect_value(__wrap_gzwrite, len, 10);
    will_return(__wrap_gzwrite, 10);

    will_return(__wrap_fread, "");
    will_return(__wrap_fread, 0);

    expect_any(__wrap_fclose, _File);
    will_return(__wrap_fclose, 1);
    expect_value(__wrap_gzclose, file, 2);
    will_return(__wrap_gzclose, 1);

    ret = w_compress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, 0);
}

// w_uncompress_gzfile

void test_w_uncompress_gzfile_lstat_fail(void **state) {
    int ret;
    struct stat buf = { .st_mode = S_IFREG };
    char *srcfile = "testfile.gz";
    char *dstfile = "testfiledst";

    expect_string(__wrap_lstat, filename, srcfile);
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, -1);

    ret = w_uncompress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, -1);
}

void test_w_uncompress_gzfile_fopen_fail(void **state) {
    int ret;
    struct stat buf = { .st_mode = S_IFREG };
    char *srcfile = "testfile.gz";
    char *dstfile = "testfiledst";

    expect_string(__wrap_lstat, filename, srcfile);
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_fopen, path, dstfile);
    expect_string(__wrap_fopen, mode, "wb");
    will_return(__wrap_fopen, NULL);

    expect_string(__wrap__merror, formatted_msg, "in w_uncompress_gzfile(): fopen error testfiledst (0):'Success'");

    ret = w_uncompress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, -1);
}

void test_w_uncompress_gzfile_gzopen_fail(void **state) {
    int ret;
    struct stat buf = { .st_mode = S_IFREG };
    char *srcfile = "testfile.gz";
    char *dstfile = "testfiledst";

    expect_string(__wrap_lstat, filename, srcfile);
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_fopen, path, dstfile);
    expect_string(__wrap_fopen, mode, "wb");
    will_return(__wrap_fopen, 1);

    expect_string(__wrap_gzopen, path, srcfile);
    expect_string(__wrap_gzopen, mode, "rb");
    will_return(__wrap_gzopen, NULL);

    expect_string(__wrap__merror, formatted_msg, "in w_uncompress_gzfile(): gzopen error testfile.gz (0):'Success'");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 1);

    ret = w_uncompress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, -1);
}

void test_w_uncompress_gzfile_first_read_fail(void **state) {
    int ret;
    struct stat buf = { .st_mode = S_IFREG };
    char *srcfile = "testfile.gz";
    char *dstfile = "testfiledst";

    expect_string(__wrap_lstat, filename, srcfile);
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_fopen, path, dstfile);
    expect_string(__wrap_fopen, mode, "wb");
    will_return(__wrap_fopen, 1);

    expect_string(__wrap_gzopen, path, srcfile);
    expect_string(__wrap_gzopen, mode, "rb");
    will_return(__wrap_gzopen, 2);

    expect_value(__wrap_gzread, gz_fd, 2);
    will_return(__wrap_gzread, strlen("failstring"));
    will_return(__wrap_gzread, "failstring");

    will_return(__wrap_fwrite, 0);

    expect_value(__wrap_gzeof, file, 2);
    will_return(__wrap_gzeof, 0);

    expect_value(__wrap_gzerror, file, 2);
    will_return(__wrap_gzerror, Z_BUF_ERROR);
    will_return(__wrap_gzerror, "Test error");

    expect_string(__wrap__merror, formatted_msg, "in w_uncompress_gzfile(): gzread error: 'Test error'");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 1);
    expect_value(__wrap_gzclose, file, 2);
    will_return(__wrap_gzclose, 1);

    ret = w_uncompress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, -1);
}

void test_w_uncompress_gzfile_first_read_success(void **state) {
    int ret;
    struct stat buf = { .st_mode = S_IFREG };
    char *srcfile = "testfile.gz";
    char *dstfile = "testfiledst";

    char buffer[OS_SIZE_8192] = {"teststring"};

    expect_string(__wrap_lstat, filename, srcfile);
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_fopen, path, dstfile);
    expect_string(__wrap_fopen, mode, "wb");
    will_return(__wrap_fopen, 1);

    expect_string(__wrap_gzopen, path, srcfile);
    expect_string(__wrap_gzopen, mode, "rb");
    will_return(__wrap_gzopen, 2);

    expect_value(__wrap_gzread, gz_fd, 2);
    will_return(__wrap_gzread, OS_SIZE_8192);
    will_return(__wrap_gzread, buffer);

    will_return(__wrap_fwrite, OS_SIZE_8192);

    expect_value(__wrap_gzread, gz_fd, 2);
    will_return(__wrap_gzread, strlen(buffer));
    will_return(__wrap_gzread, buffer);

    will_return(__wrap_fwrite, 0);

    expect_value(__wrap_gzeof, file, 2);
    will_return(__wrap_gzeof, 0);

    expect_value(__wrap_gzerror, file, 2);
    will_return(__wrap_gzerror, Z_BUF_ERROR);
    will_return(__wrap_gzerror, "Test error");

    expect_string(__wrap__merror, formatted_msg, "in w_uncompress_gzfile(): gzread error: 'Test error'");

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 1);
    expect_value(__wrap_gzclose, file, 2);
    will_return(__wrap_gzclose, 1);

    ret = w_uncompress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, -1);
}

void test_w_uncompress_gzfile_success(void **state) {
    int ret;
    struct stat buf = { .st_mode = S_IFREG };
    char *srcfile = "testfile.gz";
    char *dstfile = "testfiledst";

    expect_string(__wrap_lstat, filename, srcfile);
    will_return(__wrap_lstat, &buf);
    will_return(__wrap_lstat, 0);

    expect_string(__wrap_fopen, path, dstfile);
    expect_string(__wrap_fopen, mode, "wb");
    will_return(__wrap_fopen, 1);

    expect_string(__wrap_gzopen, path, srcfile);
    expect_string(__wrap_gzopen, mode, "rb");
    will_return(__wrap_gzopen, 2);

    expect_value(__wrap_gzread, gz_fd, 2);
    will_return(__wrap_gzread, 10);
    will_return(__wrap_gzread, "teststring");

    will_return(__wrap_fwrite, 10);

    expect_value(__wrap_gzeof, file, 2);
    will_return(__wrap_gzeof, 1);

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 1);
    expect_value(__wrap_gzclose, file, 2);
    will_return(__wrap_gzclose, 1);

    ret = w_uncompress_gzfile(srcfile, dstfile);
    assert_int_equal(ret, 0);
}

// w_homedir

void test_w_homedir_first_attempt(void **state)
{
    char *argv0 = "/usr/share/wazuh/bin/test";
    struct stat stat_buf = { .st_mode = 0040000 }; // S_IFDIR
    char *val = NULL;

    expect_string(__wrap_realpath, path, "/proc/self/exe");
    will_return(__wrap_realpath, argv0);

    expect_string(__wrap_stat, __file, "/usr/share/wazuh");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    val = w_homedir(argv0);
    assert_string_equal(val, "/usr/share/wazuh");
    free(val);
}

void test_w_homedir_second_attempt(void **state)
{
    char *argv0 = "/usr/share/wazuh/bin/test";
    struct stat stat_buf = { .st_mode = 0040000 }; // S_IFDIR
    char *val = NULL;

    expect_string(__wrap_realpath, path, "/proc/self/exe");
    will_return(__wrap_realpath, NULL);

    expect_string(__wrap_realpath, path, "/proc/curproc/file");
    will_return(__wrap_realpath, argv0);

    expect_string(__wrap_stat, __file, "/usr/share/wazuh");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    val = w_homedir(argv0);
    assert_string_equal(val, "/usr/share/wazuh");
    free(val);
}

void test_w_homedir_third_attempt(void **state)
{
    char *argv0 = "/usr/share/wazuh/bin/test";
    struct stat stat_buf = { .st_mode = 0040000 }; // S_IFDIR
    char *val = NULL;

    expect_string(__wrap_realpath, path, "/proc/self/exe");
    will_return(__wrap_realpath, NULL);

    expect_string(__wrap_realpath, path, "/proc/curproc/file");
    will_return(__wrap_realpath, NULL);

    expect_string(__wrap_realpath, path, "/proc/self/path/a.out");
    will_return(__wrap_realpath, argv0);

    expect_string(__wrap_stat, __file, "/usr/share/wazuh");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    val = w_homedir(argv0);
    assert_string_equal(val, "/usr/share/wazuh");
    free(val);
}

void test_w_homedir_check_argv0(void **state)
{
    char *argv0 = "/usr/share/wazuh/bin/test";
    struct stat stat_buf = { .st_mode = 0040000 }; // S_IFDIR
    char *val = NULL;

    expect_string(__wrap_realpath, path, "/proc/self/exe");
    will_return(__wrap_realpath, NULL);
    expect_string(__wrap_realpath, path, "/proc/curproc/file");
    will_return(__wrap_realpath, NULL);

    expect_string(__wrap_realpath, path, "/proc/self/path/a.out");
    will_return(__wrap_realpath, NULL);

    expect_string(__wrap_realpath, path, argv0);
    will_return(__wrap_realpath, argv0);

    expect_string(__wrap_stat, __file, "/usr/share/wazuh");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    val = w_homedir(argv0);
    assert_string_equal(val, "/usr/share/wazuh");
    free(val);
}

void test_w_homedir_env_var(void **state)
{
    char *val = NULL;
    char *argv0 = "bin/test";
    struct stat stat_buf = { .st_mode = 0040000 }; // S_IFDIR

    expect_string(__wrap_realpath, path, "/proc/self/exe");
    will_return(__wrap_realpath, NULL);
    expect_string(__wrap_realpath, path, "/proc/curproc/file");
    will_return(__wrap_realpath, NULL);
    expect_string(__wrap_realpath, path, "/proc/self/path/a.out");
    will_return(__wrap_realpath, NULL);
    expect_string(__wrap_realpath, path, argv0);
    will_return(__wrap_realpath, NULL);

    expect_string(__wrap_getenv, name, WAZUH_HOME_ENV);
    will_return(__wrap_getenv, "/home/wazuh");

    expect_string(__wrap_stat, __file, "/home/wazuh");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, 0);

    val = w_homedir(argv0);
    assert_string_equal(val, "/home/wazuh");
    free(val);
}

void test_w_homedir_stat_fail(void **state)
{
    char *argv0 = "/fake/dir/bin";
    struct stat stat_buf = { .st_mode = 0040000 }; // S_IFDIR

    expect_string(__wrap_realpath, path, "/proc/self/exe");
    will_return(__wrap_realpath, argv0);

    expect_string(__wrap_stat, __file, "/fake/dir");
    will_return(__wrap_stat, &stat_buf);
    will_return(__wrap_stat, -1);

    expect_string(__wrap__merror_exit, formatted_msg, "(1108): Unable to find Wazuh install directory. Export it to WAZUH_HOME environment variable.");

    expect_assert_failure(w_homedir(argv0));
}
#endif

void test_get_file_content(void **state)
{
    int max_size = 300;
    char * content;
    const char * expected = "test string";
    const char * file_name = "test_file.txt";

    expect_string(__wrap_fopen, path, file_name);
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, 1);

    will_return(__wrap_ftell, 0);
    will_return(__wrap_fseek, 0);
    will_return(__wrap_ftell, 11); // Content size
    will_return(__wrap_fseek, 0);

    will_return(__wrap_fread, expected);
    will_return(__wrap_fread, strlen(expected));

    expect_value(__wrap_fclose, _File, 1);
    will_return(__wrap_fclose, 0);

    content = w_get_file_content(file_name, max_size);

    assert_string_equal(content, expected);

    free(content);
}

void test_get_file_pointer_NULL(void **state)
{
    const char * path = NULL;

    expect_string(__wrap__mdebug1, formatted_msg, "Cannot open NULL path");

    FILE * fp = w_get_file_pointer(path);

    assert_int_equal(NULL, fp);
}

void test_get_file_pointer_invalid(void **state)
{
    const char * file_name = "test_file.txt";
    expect_string(__wrap_fopen, path, file_name);
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, 0);
    expect_string(__wrap__mdebug1, formatted_msg, "(1103): Could not open file 'test_file.txt' due to [(0)-(Success)].");

    FILE * fp = w_get_file_pointer(file_name);

    assert_int_equal(NULL, fp);
}

void test_get_file_pointer_success(void **state)
{
    const char * file_name = "test_file.txt";
    expect_string(__wrap_fopen, path, file_name);
    expect_string(__wrap_fopen, mode, "r");
    will_return(__wrap_fopen, 1);

    FILE * fp = w_get_file_pointer(file_name);

    assert_int_equal(fp, fp);
}

#ifndef TEST_WINAGENT
/* Fixtures for the tests of w_fopen_vetted_follow */

// These tests run against the real file system: a symlink cannot be mocked into existence, and the
// property under test is precisely what the operating system does with one.

static char nofollow_dir[PATH_MAX + 1];

static void nofollow_path(char path[PATH_MAX + 1], const char * name) {
    snprintf(path, PATH_MAX + 1, "%s/%s", nofollow_dir, name);
}

static void nofollow_create_file(const char * name, const char * content) {
    char path[PATH_MAX + 1];
    int fd;

    nofollow_path(path, name);
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0640);
    assert_int_not_equal(fd, -1);
    assert_int_equal(write(fd, content, strlen(content)), (ssize_t)strlen(content));
    close(fd);
}

static int setup_nofollow(void **state) {
    // The file operations below must reach the file system, not the wrappers.
    test_mode = 0;
    snprintf(nofollow_dir, sizeof(nofollow_dir), "/tmp/wazuh_nofollow_XXXXXX");
    assert_non_null(mkdtemp(nofollow_dir));
    return 0;
}

static int teardown_nofollow(void **state) {
    const char * entries[] = { "regular", "link", "dangling", "fifo", "subdir", "target", "victim", NULL };
    char path[PATH_MAX + 1];
    int i;

    for (i = 0; entries[i]; i++) {
        nofollow_path(path, entries[i]);
        remove(path);
    }

    remove(nofollow_dir);
    test_mode = 1;
    return 0;
}

/* Tests w_fopen_vetted_follow */


extern int w_vet_opened_file(const struct stat * fd_stat, const struct stat * dir_stat, const uid_t * link_uid);
// chmod() is always mocked in this binary.
extern int __real_chmod(const char * path, mode_t mode);

static int teardown_vetted(void **state) {
    const char * entries[] = { "subdir/victim", "subdir/link", NULL };
    char path[PATH_MAX + 1];
    int i;

    for (i = 0; entries[i]; i++) {
        nofollow_path(path, entries[i]);
        remove(path);
    }

    return teardown_nofollow(state);
}

static void assert_vetted_reads_content(const char * path) {
    char buf[8] = {0};
    FILE * fp = w_fopen_vetted_follow(path, "rb");

    assert_non_null(fp);
    assert_int_equal(fread(buf, 1, 7, fp), 7);
    assert_string_equal(buf, "content");
    assert_int_equal(fclose(fp), 0);
}

static void assert_vetted_rejected(const char * path, int expected_errno) {
    errno = 0;
    assert_null(w_fopen_vetted_follow(path, "rb"));
    assert_int_equal(errno, expected_errno);
}

void test_w_fopen_vetted_follow_reads_regular_file(void **state) {
    char path[PATH_MAX + 1];

    nofollow_create_file("regular", "content");
    nofollow_path(path, "regular");

    assert_vetted_reads_content(path);
}

void test_w_fopen_vetted_follow_directory_rejected(void **state) {
    char path[PATH_MAX + 1];

    nofollow_path(path, "subdir");
    assert_int_equal(mkdir(path, 0750), 0);

    assert_vetted_rejected(path, EINVAL);
}

void test_w_fopen_vetted_follow_missing_file(void **state) {
    char path[PATH_MAX + 1];

    nofollow_path(path, "regular");

    assert_vetted_rejected(path, ENOENT);
}

void test_is_ascii_utf8_text_file(void **state) {
    char path[PATH_MAX + 1];

    nofollow_create_file("regular", "content");
    nofollow_path(path, "regular");

    assert_int_equal(is_ascii_utf8(path, 10, 1400), 0);
}

void test_is_ascii_utf8_fifo_rejected_without_blocking(void **state) {
    char path[PATH_MAX + 1];
    char msg[PATH_MAX + 64];

    nofollow_path(path, "fifo");
    assert_int_equal(mkfifo(path, 0640), 0);
    if (geteuid() == 0) {
        assert_int_equal(chown(path, 1000, (gid_t) -1), 0);
    }
    assert_int_equal(__real_chmod(nofollow_dir, 0777), 0);

    snprintf(msg, sizeof(msg), "(1963): Unable to open file '%s'.", path);
    expect_string(__wrap__mdebug1, formatted_msg, msg);

    assert_int_equal(is_ascii_utf8(path, 10, 1400), 1);
}

void test_w_fopen_vetted_follow_fifo_rejected_without_blocking(void **state) {
    char path[PATH_MAX + 1];

    nofollow_path(path, "fifo");
    assert_int_equal(mkfifo(path, 0640), 0);
    // A FIFO not owned by root is rejected in a directory others can write to.
    if (geteuid() == 0) {
        assert_int_equal(chown(path, 1000, (gid_t) -1), 0);
    }
    assert_int_equal(__real_chmod(nofollow_dir, 0777), 0);

    // Must return instead of blocking on the FIFO waiting for a writer.
    assert_vetted_rejected(path, EPERM);
}

void test_w_fopen_vetted_follow_fifo_in_root_only_dir_accepted(void **state) {
    char path[PATH_MAX + 1];
    FILE * fp;

    if (geteuid() != 0) {
        print_message("Skipped: needs root to own the directory and give the FIFO to another user.\n");
        skip();
    }

    nofollow_path(path, "fifo");
    assert_int_equal(mkfifo(path, 0640), 0);
    assert_int_equal(chown(path, 1000, (gid_t) -1), 0);

    // Must return instead of blocking on the FIFO waiting for a writer.
    fp = w_fopen_vetted_follow(path, "rb");
    assert_non_null(fp);
    assert_int_equal(fclose(fp), 0);
}

void test_w_fopen_vetted_follow_owner_fifo_in_own_dir_rejected(void **state) {
    char path[PATH_MAX + 1];

    if (geteuid() != 0) {
        print_message("Skipped: needs root to give the directory and the FIFO to another user.\n");
        skip();
    }

    nofollow_path(path, "fifo");
    assert_int_equal(mkfifo(path, 0640), 0);
    assert_int_equal(chown(path, 1000, (gid_t) -1), 0);
    // The FIFO's owner also owns its directory.
    assert_int_equal(chown(nofollow_dir, 1000, (gid_t) -1), 0);

    // Must return instead of blocking on the FIFO waiting for a writer.
    assert_vetted_rejected(path, EPERM);
}

void test_w_fopen_vetted_follow_fifo_component_rejected_without_blocking(void **state) {
    char path[PATH_MAX + 1];

    nofollow_path(path, "fifo");
    assert_int_equal(mkfifo(path, 0640), 0);
    nofollow_path(path, "fifo/victim");

    // Must return instead of blocking on the FIFO waiting for a writer.
    assert_vetted_rejected(path, ENOTDIR);
}

void test_w_fopen_vetted_follow_file_component_rejected(void **state) {
    char path[PATH_MAX + 1];

    nofollow_create_file("regular", "content");
    nofollow_path(path, "regular/victim");

    assert_vetted_rejected(path, ENOTDIR);
}

void test_w_fopen_vetted_follow_search_only_dir_accepted(void **state) {
    char path[PATH_MAX + 1];

    if (geteuid() == 0) {
        print_message("Skipped: directory permissions do not restrict root.\n");
        skip();
    }

#ifdef W_VETTED_TEST_NO_O_NOFOLLOW
    // No search-only directory open on HP-UX/AIX 6.1 (the agent runs as root there), so the walk refuses it.
    print_message("Skipped: the forked walk cannot hold a search-only directory.\n");
    skip();
#endif

    nofollow_path(path, "subdir");
    assert_int_equal(mkdir(path, 0750), 0);
    nofollow_create_file("subdir/victim", "content");
    // Searchable but not readable, like a 0711 directory to anyone but its owner.
    assert_int_equal(__real_chmod(path, 0311), 0);
    nofollow_path(path, "subdir/victim");

    assert_vetted_reads_content(path);

    nofollow_path(path, "subdir");
    assert_int_equal(__real_chmod(path, 0750), 0);
}

void test_w_fopen_vetted_follow_root_fifo_accepted_without_blocking(void **state) {
    char path[PATH_MAX + 1];
    FILE * fp;

    if (geteuid() != 0) {
        print_message("Skipped: needs root to create a root-owned FIFO.\n");
        skip();
    }

    nofollow_path(path, "fifo");
    assert_int_equal(mkfifo(path, 0640), 0);

    // Must return instead of blocking on the FIFO waiting for a writer.
    fp = w_fopen_vetted_follow(path, "rb");
    assert_non_null(fp);
    assert_int_equal(fclose(fp), 0);
}

void test_w_fopen_vetted_follow_hard_link_accepted(void **state) {
    char target[PATH_MAX + 1];
    char hardlink[PATH_MAX + 1];

    // The directory is private to the test user, who also owns the file: nobody else could have linked it.
    nofollow_create_file("victim", "content");
    nofollow_path(target, "victim");
    nofollow_path(hardlink, "link");
    assert_int_equal(link(target, hardlink), 0);

    assert_vetted_reads_content(hardlink);
}

void test_w_fopen_vetted_follow_hard_link_in_shared_dir_rejected(void **state) {
    char target[PATH_MAX + 1];
    char hardlink[PATH_MAX + 1];

    nofollow_create_file("victim", "content");
    nofollow_path(target, "victim");
    nofollow_path(hardlink, "link");
    assert_int_equal(link(target, hardlink), 0);
    // Anyone could have made the link in a world-writable directory.
    assert_int_equal(__real_chmod(nofollow_dir, 0777), 0);

    assert_vetted_rejected(hardlink, EPERM);
}

void test_w_fopen_vetted_follow_hard_linked_symlink_in_shared_dir_rejected(void **state) {
    char target[PATH_MAX + 1];
    char symlink_path[PATH_MAX + 1];
    char hardlink[PATH_MAX + 1];

    // A second name for a symlink, made in a directory anyone can write to. The file itself has a single
    // link, so only the symlink's link count can give it away.
    nofollow_create_file("victim", "content");
    nofollow_path(target, "victim");
    nofollow_path(symlink_path, "target");
    assert_int_equal(symlink(target, symlink_path), 0);
    nofollow_path(hardlink, "link");
    // Without AT_SYMLINK_FOLLOW, linkat() links the symlink itself rather than the file it points to.
    assert_int_equal(linkat(AT_FDCWD, symlink_path, AT_FDCWD, hardlink, 0), 0);
    assert_int_equal(__real_chmod(nofollow_dir, 0777), 0);

    assert_vetted_rejected(hardlink, EPERM);
}

void test_w_fopen_vetted_follow_symlink_same_owner_accepted(void **state) {
    char target[PATH_MAX + 1];
    char link_path[PATH_MAX + 1];

    // The symlink and its target are both created by the test process, so they share an owner: this is
    // the "user symlink pointing to the user's own file" case, exercisable without root.
    nofollow_create_file("victim", "content");
    nofollow_path(target, "victim");
    nofollow_path(link_path, "link");
    assert_int_equal(symlink(target, link_path), 0);

    assert_vetted_reads_content(link_path);
}

void test_w_fopen_vetted_follow_repointed_symlink_not_rejected(void **state) {
    char targets[2][PATH_MAX + 1];
    char link_path[PATH_MAX + 1];
    char tmp_path[PATH_MAX + 1];
    FILE * fp;
    pid_t child;
    int rejected = 0;
    int k;

    nofollow_create_file("victim", "content");
    nofollow_create_file("target", "content");
    nofollow_path(targets[0], "victim");
    nofollow_path(targets[1], "target");
    nofollow_path(link_path, "link");
    nofollow_path(tmp_path, "dangling");
    assert_int_equal(symlink(targets[0], link_path), 0);

    // A walk that keeps losing the race logs a warning once its retries run out. Whether that happens
    // depends on scheduling, so the expectation must be optional: _always would demand at least one call.
    expect_any_count(__wrap__mwarn, formatted_msg, WILL_RETURN_ONCE);

    // Re-point the link the way rotation does (ln -sfn + mv -T) while it is opened: a swap caught mid-walk
    // must be retried, never reported as a trust rejection.
    child = fork();
    assert_int_not_equal(child, -1);
    if (child == 0) {
        for (k = 0;; k ^= 1) {
            if (symlink(targets[k], tmp_path) < 0 || rename(tmp_path, link_path) < 0) {
                _exit(1);
            }
        }
    }

    for (k = 0; k < 20000; k++) {
        errno = 0;
        if (fp = w_fopen_vetted_follow(link_path, "rb"), fp) {
            fclose(fp);
        } else if (errno != EAGAIN) {
            rejected++;
        }
    }

    kill(child, SIGKILL);
    waitpid(child, NULL, 0);
    assert_int_equal(rejected, 0);
}

void test_w_fopen_vetted_follow_relative_symlink_accepted(void **state) {
    char dir[PATH_MAX + 1];
    char link_path[PATH_MAX + 1];

    // subdir/link -> ../victim: the target is resolved from the directory holding the link.
    nofollow_create_file("victim", "content");
    nofollow_path(dir, "subdir");
    assert_int_equal(mkdir(dir, 0750), 0);
    nofollow_path(link_path, "subdir/link");
    assert_int_equal(symlink("../victim", link_path), 0);

    assert_vetted_reads_content(link_path);
}

void test_w_fopen_vetted_follow_proc_fd_link_followed_by_kernel(void **state) {
    char victim[PATH_MAX + 1];
    char path[PATH_MAX + 1];
    int fd;

    // The link's text is "<path> (deleted)", which names nothing: only the kernel can follow it.
    nofollow_create_file("victim", "content");
    nofollow_path(victim, "victim");
    fd = open(victim, O_RDONLY);
    assert_int_not_equal(fd, -1);
    assert_int_equal(unlinkat(AT_FDCWD, victim, 0), 0);
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);

    assert_vetted_reads_content(path);
    close(fd);
}

void test_w_fopen_vetted_follow_proc_fd_hard_link_rejected(void **state) {
    char victim[PATH_MAX + 1];
    char hardlink[PATH_MAX + 1];
    char path[PATH_MAX + 1];
    int fd;

    // Accepted by its own directory, but a procfs link hides that directory, so the hard link is rejected.
    nofollow_create_file("victim", "content");
    nofollow_path(victim, "victim");
    nofollow_path(hardlink, "link");
    assert_int_equal(link(victim, hardlink), 0);
    fd = open(victim, O_RDONLY);
    assert_int_not_equal(fd, -1);
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);

    assert_vetted_rejected(path, EPERM);
    close(fd);
}

void test_w_fopen_vetted_follow_proc_root_component_followed_by_kernel(void **state) {
    char victim[PATH_MAX + 1];
    char path[PATH_MAX + 1];

    nofollow_create_file("victim", "content");
    nofollow_path(victim, "victim");
    snprintf(path, sizeof(path), "/proc/self/root%s", victim);

    assert_vetted_reads_content(path);
}

void test_w_fopen_vetted_follow_directory_symlink_same_owner_accepted(void **state) {
    char dir[PATH_MAX + 1];
    char path[PATH_MAX + 1];

    nofollow_path(dir, "subdir");
    assert_int_equal(mkdir(dir, 0750), 0);
    nofollow_create_file("subdir/victim", "content");
    nofollow_path(path, "link");
    assert_int_equal(symlink(dir, path), 0);
    nofollow_path(path, "link/victim");

    assert_vetted_reads_content(path);
}

void test_w_fopen_vetted_follow_symlink_root_owned_accepted(void **state) {
    char target[PATH_MAX + 1];
    char link_path[PATH_MAX + 1];

    if (geteuid() != 0) {
        print_message("Skipped: needs root to create a root-owned symlink.\n");
        skip();
    }

    nofollow_create_file("victim", "content");
    nofollow_path(target, "victim");
    assert_int_equal(chown(target, 1000, (gid_t) -1), 0);
    nofollow_path(link_path, "link");
    assert_int_equal(symlink(target, link_path), 0);

    // The link is root's and the file is not: accepted purely because the link is root-owned.
    assert_vetted_reads_content(link_path);
}

void test_w_fopen_vetted_follow_symlink_other_owner_rejected(void **state) {
    char target[PATH_MAX + 1];
    char link_path[PATH_MAX + 1];

    if (geteuid() != 0) {
        print_message("Skipped: needs root to create a symlink owned by someone other than its target.\n");
        skip();
    }

    // The target file is owned by root (the test process); the symlink itself is handed to another uid.
    nofollow_create_file("victim", "content");
    nofollow_path(target, "victim");
    nofollow_path(link_path, "link");
    assert_int_equal(symlink(target, link_path), 0);
    assert_int_equal(lchown(link_path, 1000, (gid_t) -1), 0);
    // The link's owner also owns its directory, so it could re-point the link.
    assert_int_equal(chown(nofollow_dir, 1000, (gid_t) -1), 0);

    assert_vetted_rejected(link_path, EPERM);
}

void test_w_fopen_vetted_follow_directory_symlink_other_owner_rejected(void **state) {
    char dir[PATH_MAX + 1];
    char path[PATH_MAX + 1];

    if (geteuid() != 0) {
        print_message("Skipped: needs root to create a symlink owned by someone other than its target.\n");
        skip();
    }

    // A directory symlink owned by another uid, leading to a root-owned file.
    nofollow_path(dir, "subdir");
    assert_int_equal(mkdir(dir, 0750), 0);
    nofollow_create_file("subdir/victim", "content");
    nofollow_path(path, "link");
    assert_int_equal(symlink(dir, path), 0);
    assert_int_equal(lchown(path, 1000, (gid_t) -1), 0);
    assert_int_equal(chown(nofollow_dir, 1000, (gid_t) -1), 0);
    nofollow_path(path, "link/victim");

    assert_vetted_rejected(path, EPERM);
}

void test_w_fopen_vetted_follow_directory_symlink_other_owner_root_dir_accepted(void **state) {
    char dir[PATH_MAX + 1];
    char path[PATH_MAX + 1];

    if (geteuid() != 0) {
        print_message("Skipped: needs root to create a symlink owned by someone other than its target.\n");
        skip();
    }

    // Same link as above, but in a directory only root can write to: its owner cannot re-point it.
    nofollow_path(dir, "subdir");
    assert_int_equal(mkdir(dir, 0750), 0);
    nofollow_create_file("subdir/victim", "content");
    nofollow_path(path, "link");
    assert_int_equal(symlink(dir, path), 0);
    assert_int_equal(lchown(path, 1000, (gid_t) -1), 0);
    assert_int_equal(__real_chmod(nofollow_dir, 0755), 0);
    nofollow_path(path, "link/victim");

    assert_vetted_reads_content(path);
}

void test_w_fopen_vetted_follow_invalid_mode(void **state) {
    errno = 0;
    assert_null(w_fopen_vetted_follow("/etc/passwd", "w"));
    assert_int_equal(errno, EINVAL);
}

void test_w_vet_opened_file_regular_accepted(void **state) {
    struct stat fd_stat = { .st_mode = S_IFREG, .st_uid = 1000, .st_nlink = 1 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0777, .st_uid = 1001 };

    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), 0);
}

void test_w_vet_opened_file_fifo_not_root_trusted_dir_accepted(void **state) {
    struct stat fd_stat = { .st_mode = S_IFIFO, .st_uid = 1000, .st_gid = 1000, .st_nlink = 1 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0755, .st_uid = 0 };

    // Directory owned by root that only root can write to.
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), 0);
    fd_stat.st_mode = S_IFCHR;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), 0);
}

void test_w_vet_opened_file_fifo_not_root_untrusted_dir_rejected(void **state) {
    struct stat fd_stat = { .st_mode = S_IFIFO, .st_uid = 1000, .st_gid = 1000, .st_nlink = 1 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 01777, .st_uid = 0 };

    // World-writable directory, even with the sticky bit.
    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
    assert_int_equal(errno, EPERM);
    // Directory owned by another user.
    dir_stat.st_mode = S_IFDIR | 0755;
    dir_stat.st_uid = 1001;
    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
    assert_int_equal(errno, EPERM);
    // Directory owned by the FIFO's owner: its owner can keep it open without writing.
    dir_stat.st_uid = 1000;
    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
    assert_int_equal(errno, EPERM);
    // Group-writable directory of the FIFO's own group, like root:syslog /var/log.
    dir_stat.st_mode = S_IFDIR | 0775;
    dir_stat.st_uid = 0;
    dir_stat.st_gid = 1000;
    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
    assert_int_equal(errno, EPERM);
    // Group-writable directory of another group.
    dir_stat.st_mode = S_IFDIR | 0775;
    dir_stat.st_uid = 0;
    dir_stat.st_gid = 1001;
    fd_stat.st_mode = S_IFCHR;
    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
    assert_int_equal(errno, EPERM);
}

void test_w_vet_opened_file_root_fifo_and_chr_accepted(void **state) {
    struct stat fd_stat = { .st_mode = S_IFIFO, .st_uid = 0, .st_nlink = 1 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0755, .st_uid = 0 };

    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), 0);
    fd_stat.st_mode = S_IFCHR;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), 0);
}

void test_w_vet_opened_file_root_block_device_rejected(void **state) {
    struct stat fd_stat = { .st_mode = S_IFBLK, .st_uid = 0, .st_nlink = 1 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0755, .st_uid = 0 };

    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
    assert_int_equal(errno, EINVAL);
}

void test_w_vet_opened_file_symlink_target_owner_accepted(void **state) {
    struct stat fd_stat = { .st_mode = S_IFREG, .st_uid = 1000, .st_nlink = 1 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0755, .st_uid = 0 };
    uid_t link_uid = 1000;

    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, &link_uid), 0);
}

void test_w_vet_opened_file_symlink_other_owner_rejected(void **state) {
    struct stat fd_stat = { .st_mode = S_IFREG, .st_uid = 0, .st_nlink = 1 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0755, .st_uid = 0 };
    uid_t link_uid = 1000;

    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, &link_uid), -1);
    assert_int_equal(errno, EPERM);
}

void test_w_vet_opened_file_hard_link_trusted_dir_accepted(void **state) {
    // alerts.log: a hard link in a directory only its owner can write to.
    struct stat fd_stat = { .st_mode = S_IFREG, .st_uid = 1000, .st_nlink = 2 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0750, .st_uid = 1000 };

    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), 0);
    dir_stat.st_uid = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), 0);
}

void test_w_vet_opened_file_hard_link_foreign_dir_rejected(void **state) {
    // A hard link to a root-owned file, in a directory owned by another user.
    struct stat fd_stat = { .st_mode = S_IFREG, .st_uid = 0, .st_nlink = 2 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0755, .st_uid = 1000 };

    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
    assert_int_equal(errno, EPERM);
}

void test_w_vet_opened_file_hard_link_writable_dir_rejected(void **state) {
    struct stat fd_stat = { .st_mode = S_IFREG, .st_uid = 0, .st_nlink = 2 };
    struct stat dir_stat = { .st_mode = S_IFDIR | 0775, .st_uid = 0 };

    errno = 0;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
    assert_int_equal(errno, EPERM);
    dir_stat.st_mode = S_IFDIR | 01777;
    assert_int_equal(w_vet_opened_file(&fd_stat, &dir_stat, NULL), -1);
}

#endif

#ifdef TEST_WINAGENT
void test_get_UTC_modification_time_success(void **state) {
    HANDLE hdle = (HANDLE)1234;
    FILETIME modification_date;
    modification_date.dwLowDateTime = (DWORD)1234;
    modification_date.dwHighDateTime = (DWORD)4321;

    expect_string(wrap_CreateFile, lpFileName, "C:\\a\\path");
    will_return(wrap_CreateFile, hdle);

    expect_value(wrap_GetFileTime, hFile, hdle);
    will_return(wrap_GetFileTime, &modification_date);
    will_return(wrap_GetFileTime, 1);

    expect_value(wrap_CloseHandle, hObject, hdle);
    will_return(wrap_CloseHandle, 0);

    expect_value(__wrap_get_windows_file_time_epoch, ftime.dwLowDateTime, modification_date.dwLowDateTime);
    expect_value(__wrap_get_windows_file_time_epoch, ftime.dwHighDateTime, modification_date.dwHighDateTime);
    will_return(__wrap_get_windows_file_time_epoch, 123456);

    time_t ret = get_UTC_modification_time("C:\\a\\path");
    assert_int_equal(ret, 123456);
}

void test_get_UTC_modification_time_fail_get_handle(void **state) {
    char buffer[OS_SIZE_128];
    char *path = "C:\\a\\path";

    SetLastError(2);

    expect_string(wrap_CreateFile, lpFileName, path);
    will_return(wrap_CreateFile, INVALID_HANDLE_VALUE);

    snprintf(buffer, OS_SIZE_128, FIM_WARN_OPEN_HANDLE_FILE, path, 2);
    expect_string(__wrap__mferror, formatted_msg, buffer);

    time_t ret = get_UTC_modification_time(path);
    assert_int_equal(ret, 0);
}

void test_get_UTC_modification_time_fail_get_filetime(void **state) {
    char buffer[OS_SIZE_128];
    char *path = "C:\\a\\path";

    HANDLE hdle = (HANDLE)1234;
    FILETIME modification_date;
    modification_date.dwLowDateTime = (DWORD)1234;
    modification_date.dwHighDateTime = (DWORD)4321;

    expect_string(wrap_CreateFile, lpFileName, path);
    will_return(wrap_CreateFile, (HANDLE)1234);

    SetLastError(2);

    expect_value(wrap_GetFileTime, hFile, (HANDLE)1234);
    will_return(wrap_GetFileTime, &modification_date);
    will_return(wrap_GetFileTime, 0);

    snprintf(buffer, OS_SIZE_128, FIM_WARN_GET_FILETIME, path, 2);
    expect_string(__wrap__mferror, formatted_msg, buffer);

    expect_value(wrap_CloseHandle, hObject, (HANDLE)1234);
    will_return(wrap_CloseHandle, 0);

    time_t ret = get_UTC_modification_time(path);
    assert_int_equal(ret, 0);
}

void test_expand_win32_wildcards_no_wildcards(void **state) {
    char *path = "C:\\path\\without\\wildcards";
    char **result;

    result = expand_win32_wildcards(path);

    *state = result;
    assert_string_equal(path, result[0]);
    assert_null(result[1]);
}

void test_expand_win32_wildcards_invalid_handle(void **state) {
    char *path = "C:\\wildcards*";
    char **result;
    expect_find_first_file(path, NULL, (DWORD) 0,  INVALID_HANDLE_VALUE);
    expect_any(__wrap__mdebug2, formatted_msg);
    result = expand_win32_wildcards(path);
    *state = result;

    assert_null(result[0]);
}

void test_expand_win32_wildcards_back_link(void **state) {
    char *path = "C:\\.*";
    char **result;

    expect_find_first_file(path, ".", (DWORD) 0, (HANDLE) 1);
    expect_find_next_file((HANDLE) 1, "..", (DWORD) 0, (BOOL) 1);
    expect_find_next_file((HANDLE) 1, NULL, (DWORD) 0, (BOOL) 0);

    result = expand_win32_wildcards(path);
    *state = result;

    assert_null(result[0]);
}

void test_expand_win32_wildcards_directories(void **state) {
    char *path = "C:\\test*";
    char **result;
    char vectors[N_PATHS][MAX_PATH] = { '\0' };
    char buffer[OS_SIZE_128] = {0};

    snprintf(vectors[0], OS_SIZE_128, "testdir_%d", 0);
    expect_find_first_file(path, vectors[0], FILE_ATTRIBUTE_DIRECTORY, (HANDLE) 1);

    for (int i = 1; i < N_PATHS; i++) {
        snprintf(vectors[i], OS_SIZE_128, "testdir_%d", i);
        expect_find_next_file((HANDLE) 1, vectors[i], FILE_ATTRIBUTE_DIRECTORY, (BOOL) 1);
    }

    expect_find_next_file((HANDLE) 1, NULL, (DWORD) 0, (BOOL) 0);

    result = expand_win32_wildcards(path);
    *state = result;
    int i;
    for (i = 0; result[i]; i++) {
        snprintf(buffer, OS_SIZE_128, "%s%s", "C:\\", vectors[i]);
        assert_string_equal(buffer, result[i]);
    }
    assert_int_equal(N_PATHS, i);
}

void test_expand_win32_wildcards_directories_reparse_point(void **state) {
    char *path = "C:\\reparse*";
    char **result;
    char vectors[N_PATHS][MAX_PATH] = { '\0' };

    snprintf(vectors[0], OS_SIZE_128, "reparse_%d", 0);
    expect_find_first_file(path, vectors[0], FILE_ATTRIBUTE_REPARSE_POINT, (HANDLE) 1);

    for (int i = 1; i < 5; i++) {
        snprintf(vectors[i], OS_SIZE_128, "reparse_%d", i);
        expect_find_next_file((HANDLE) 1, vectors[i], FILE_ATTRIBUTE_REPARSE_POINT, (BOOL) 1);
    }

    expect_find_next_file((HANDLE) 1, NULL, (DWORD) 0, (BOOL) 0);

    result = expand_win32_wildcards(path);
    *state = result;

    assert_null(result[0]);
}

void test_expand_win32_wildcards_file_with_next_glob(void **state) {
    char *path = "C:\\ignored_*\\test?";
    char **result;
    char vectors[N_PATHS][MAX_PATH] = { '\0' };
    char buffer[OS_SIZE_128] = {0};

    // Begining to expand the first wildcard
    // files that matches the first wildcard must be ignored
    expect_find_first_file("C:\\ignored_*", "ignored_file", FILE_ATTRIBUTE_NORMAL, (HANDLE) 1);

    expect_find_next_file((HANDLE) 1, "test_folder", FILE_ATTRIBUTE_DIRECTORY, (BOOL) 1);
    // Ending to expand the first wildcard
    expect_find_next_file((HANDLE) 1, NULL, 0, (BOOL) 0);

    // Beggining to expand the second wildcard
    snprintf(vectors[0], OS_SIZE_128, "test_%d", 0);
    expect_find_first_file("C:\\test_folder\\test?", vectors[0], FILE_ATTRIBUTE_NORMAL, (HANDLE) 1);

    for (int i = 1; i < N_PATHS; i++) {
        snprintf(vectors[i], OS_SIZE_128, "test_%d", i);
        expect_find_next_file((HANDLE) 1, vectors[i], FILE_ATTRIBUTE_DIRECTORY, (BOOL) 1);
    }
    // Ending to expand the second wildcard
    expect_find_next_file((HANDLE) 1, NULL, 0, (BOOL) 0);

    result = expand_win32_wildcards(path);
    *state = result;
    for (int i = 0; result[i]; i++) {
        snprintf(buffer, OS_SIZE_128, "C:\\test_folder\\%s", vectors[i]);
        assert_string_equal(buffer, result[i]);
    }
}

// Reaches the reparse-point owner trust decision in file_op.c; admins is NULL to skip the live group lookup.
struct w_win_admins;
extern bool w_win_owner_trusted(PSID owner, PSID file_owner, PSID trusted[], const struct w_win_admins * admins);

void test_w_win_owner_trusted(void **state) {
    (void) state;
    SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    PSID system = NULL;
    PSID administrators = NULL;
    PSID trusted_installer = NULL;
    PSID file_owner = NULL;
    PSID other = NULL;
    PSID trusted[3];

    assert_true(AllocateAndInitializeSid(&nt, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &system));
    assert_true(AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0,
                                         0, &administrators));
    assert_true(AllocateAndInitializeSid(&nt, 6, 80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464, 0,
                                         0, &trusted_installer));
    assert_true(AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_USERS, 0, 0, 0, 0, 0,
                                         0, &file_owner));
    assert_true(AllocateAndInitializeSid(&nt, 1, SECURITY_INTERACTIVE_RID, 0, 0, 0, 0, 0, 0, 0, &other));

    trusted[0] = system;
    trusted[1] = administrators;
    trusted[2] = trusted_installer;

    // A trusted account owns it.
    assert_true(w_win_owner_trusted(system, file_owner, trusted, NULL));
    assert_true(w_win_owner_trusted(administrators, file_owner, trusted, NULL));
    assert_true(w_win_owner_trusted(trusted_installer, file_owner, trusted, NULL));

    // The owner of the file finally read owns it.
    assert_true(w_win_owner_trusted(file_owner, file_owner, trusted, NULL));

    // Any other owner is rejected, and a missing owner or file owner is never trusted.
    assert_false(w_win_owner_trusted(other, file_owner, trusted, NULL));
    assert_false(w_win_owner_trusted(NULL, file_owner, trusted, NULL));
    assert_false(w_win_owner_trusted(other, NULL, trusted, NULL));

    FreeSid(system);
    FreeSid(administrators);
    FreeSid(trusted_installer);
    FreeSid(file_owner);
    FreeSid(other);
}

// Reaches the one-level reparse-target parser in file_op.c with crafted FSCTL_GET_REPARSE_POINT buffers.
#ifndef SYMLINK_FLAG_RELATIVE
#define SYMLINK_FLAG_RELATIVE 1
#endif
#ifndef MAXIMUM_REPARSE_DATA_BUFFER_SIZE
#define MAXIMUM_REPARSE_DATA_BUFFER_SIZE (16 * 1024)
#endif

// This layout must match w_win_reparse_data_t in file_op.c.
typedef struct {
    DWORD ReparseTag;
    WORD ReparseDataLength;
    WORD Reserved;
    union {
        struct {
            WORD SubstituteNameOffset;
            WORD SubstituteNameLength;
            WORD PrintNameOffset;
            WORD PrintNameLength;
            DWORD Flags;
            WCHAR PathBuffer[1];
        } SymbolicLinkReparseBuffer;
        struct {
            WORD SubstituteNameOffset;
            WORD SubstituteNameLength;
            WORD PrintNameOffset;
            WORD PrintNameLength;
            WCHAR PathBuffer[1];
        } MountPointReparseBuffer;
    } u;
} test_reparse_data_t;

extern int w_win_reparse_target(const test_reparse_data_t * data, DWORD got, wchar_t * path, size_t end);

static DWORD test_build_reparse(BYTE * raw, int symlink, int relative, DWORD tag_override, const wchar_t * subst) {
    test_reparse_data_t * d = (test_reparse_data_t *) raw;
    size_t n = wcslen(subst);

    d->Reserved = 0;

    if (symlink) {
        d->ReparseTag = tag_override ? tag_override : (DWORD) IO_REPARSE_TAG_SYMLINK;
        d->u.SymbolicLinkReparseBuffer.SubstituteNameOffset = 0;
        d->u.SymbolicLinkReparseBuffer.SubstituteNameLength = (WORD) (n * sizeof(WCHAR));
        d->u.SymbolicLinkReparseBuffer.PrintNameOffset = (WORD) ((n + 1) * sizeof(WCHAR));
        d->u.SymbolicLinkReparseBuffer.PrintNameLength = 0;
        d->u.SymbolicLinkReparseBuffer.Flags = relative ? SYMLINK_FLAG_RELATIVE : 0;
        wmemcpy(d->u.SymbolicLinkReparseBuffer.PathBuffer, subst, n + 1);
        d->ReparseDataLength = (WORD) (12 + (n + 1) * sizeof(WCHAR));
    } else {
        d->ReparseTag = tag_override ? tag_override : (DWORD) IO_REPARSE_TAG_MOUNT_POINT;
        d->u.MountPointReparseBuffer.SubstituteNameOffset = 0;
        d->u.MountPointReparseBuffer.SubstituteNameLength = (WORD) (n * sizeof(WCHAR));
        d->u.MountPointReparseBuffer.PrintNameOffset = (WORD) ((n + 1) * sizeof(WCHAR));
        d->u.MountPointReparseBuffer.PrintNameLength = 0;
        wmemcpy(d->u.MountPointReparseBuffer.PathBuffer, subst, n + 1);
        d->ReparseDataLength = (WORD) (8 + (n + 1) * sizeof(WCHAR));
    }

    return 8 + d->ReparseDataLength;
}

void test_w_win_reparse_target(void **state) {
    (void) state;
    union {
        test_reparse_data_t data;
        BYTE bytes[MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    } buf;
    BYTE * raw = buf.bytes;
    wchar_t path[4096];
    DWORD got;

    // Absolute junction, link is the last component: the path becomes the target.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\C:\\ProgramData\\App\\switch\\logs");
    wcscpy(path, L"C:\\logs\\app");
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), 1);
    assert_true(wcscmp(path, L"C:\\ProgramData\\App\\switch\\logs") == 0);

    // Components after the link are re-attached to the target.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\C:\\ProgramData\\App\\switch\\logs");
    wcscpy(path, L"C:\\logs\\app\\sub\\x.log");
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(L"C:\\logs\\app")), 1);
    assert_true(wcscmp(path, L"C:\\ProgramData\\App\\switch\\logs\\sub\\x.log") == 0);

    // A relative symbolic link resolves against the directory holding the link.
    got = test_build_reparse(raw, 1, 1, 0, L"..\\sibling");
    wcscpy(path, L"C:\\a\\b\\link");
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), 1);
    assert_true(wcscmp(path, L"C:\\a\\sibling") == 0);

    // A network target, an unprefixed target and an alternate-data-stream name are all rejected.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\UNC\\server\\share");
    wcscpy(path, L"C:\\link");
    errno = 0;
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), -1);
    assert_int_equal(errno, EPERM);

    got = test_build_reparse(raw, 0, 0, 0, L"C:\\foo");
    wcscpy(path, L"C:\\link");
    errno = 0;
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), -1);
    assert_int_equal(errno, EPERM);

    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\C:\\a\\b:stream");
    wcscpy(path, L"C:\\link");
    errno = 0;
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), -1);
    assert_int_equal(errno, EPERM);

    // A Microsoft reparse point that keeps the name (deduplication) is left in place, not followed.
    got = test_build_reparse(raw, 0, 0, 0x80000013, L"\\??\\C:\\x");
    wcscpy(path, L"C:\\link");
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), 0);
    assert_true(wcscmp(path, L"C:\\link") == 0);

    // A malformed buffer whose name runs past its declared length is rejected.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\C:\\x");
    ((test_reparse_data_t *) raw)->u.MountPointReparseBuffer.SubstituteNameLength =
        ((test_reparse_data_t *) raw)->ReparseDataLength;
    wcscpy(path, L"C:\\link");
    errno = 0;
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), -1);
    assert_int_equal(errno, EPERM);

    // ".." in a target never climbs above the volume root.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\C:\\..\\..\\x");
    wcscpy(path, L"C:\\link");
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), 1);
    assert_true(wcscmp(path, L"C:\\x") == 0);

    // A mounted-folder target names its volume by GUID.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\Volume{12345678-1234-1234-1234-123456789abc}\\data");
    wcscpy(path, L"C:\\link");
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), 1);
    assert_true(wcscmp(path, L"Volume{12345678-1234-1234-1234-123456789abc}\\data") == 0);

    // An embedded NUL in the target name is rejected: it would truncate the name silently.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\C:\\abc");
    ((test_reparse_data_t *) raw)->u.MountPointReparseBuffer.PathBuffer[7] = L'\0';
    wcscpy(path, L"C:\\link");
    errno = 0;
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), -1);
    assert_int_equal(errno, EPERM);

    // An odd (non-WCHAR-aligned) name offset is rejected.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\C:\\x");
    ((test_reparse_data_t *) raw)->u.MountPointReparseBuffer.SubstituteNameOffset = 1;
    wcscpy(path, L"C:\\link");
    errno = 0;
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, got, path, wcslen(path)), -1);
    assert_int_equal(errno, EPERM);

    // A buffer shorter than the reparse header is rejected.
    got = test_build_reparse(raw, 0, 0, 0, L"\\??\\C:\\x");
    wcscpy(path, L"C:\\link");
    errno = 0;
    assert_int_equal(w_win_reparse_target((test_reparse_data_t *) raw, 4, path, wcslen(path)), -1);
    assert_int_equal(errno, EPERM);
}

extern bool w_win_reparse_tag_is_plain(DWORD tag);

void test_w_win_reparse_tag_is_plain(void **state) {
    (void) state;

    // Deduplication, WOF and cloud files keep the name: not a link.
    assert_true(w_win_reparse_tag_is_plain(0x80000013));
    assert_true(w_win_reparse_tag_is_plain(0x80000017));
    assert_true(w_win_reparse_tag_is_plain(0x9000601A));

    // Junctions and symbolic links redirect the name: a link to vet.
    assert_false(w_win_reparse_tag_is_plain(IO_REPARSE_TAG_MOUNT_POINT));
    assert_false(w_win_reparse_tag_is_plain(IO_REPARSE_TAG_SYMLINK));

    // A non-Microsoft tag is never treated as plain.
    assert_false(w_win_reparse_tag_is_plain(0x00000001));
    assert_false(w_win_reparse_tag_is_plain(0x20000001));
}
static WIN32_FIND_DATAW find_data(DWORD attrs, DWORD tag) {
    WIN32_FIND_DATAW fd;

    memset(&fd, 0, sizeof(fd));
    fd.dwFileAttributes = attrs;
    fd.dwReserved0 = tag;
    return fd;
}

void test_w_win_entry_is_link(void **state) {
    WIN32_FIND_DATAW fd;
    (void) state;

    fd = find_data(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT);
    assert_true(w_win_entry_is_link(&fd));

    fd = find_data(FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK);
    assert_true(w_win_entry_is_link(&fd));

    // A third-party tag marked as a name surrogate stands for another entry.
    fd = find_data(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, 0x20000001);
    assert_true(w_win_entry_is_link(&fd));

    // On a file, a third-party tag without it, such as an archive stub, holds its own content.
    fd = find_data(FILE_ATTRIBUTE_REPARSE_POINT, 0x00000001);
    assert_false(w_win_entry_is_link(&fd));

    // A directory is not walked through it: a third-party filter could redirect one without the bit.
    fd = find_data(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, 0x00000001);
    assert_true(w_win_entry_is_link(&fd));

    // A cloud placeholder holds its own content.
    fd = find_data(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_CLOUD);
    assert_false(w_win_entry_is_link(&fd));

    // The tag only counts on a reparse point.
    fd = find_data(FILE_ATTRIBUTE_DIRECTORY, IO_REPARSE_TAG_MOUNT_POINT);
    assert_false(w_win_entry_is_link(&fd));
}

// FindFirstFileW() on a path without wildcards: the entry itself, or an error.
static void expect_find_entry(const wchar_t *path, const char *name, DWORD attrs, DWORD tag) {
    expect_memory(wrap_FindFirstFileW, lpFileName, path, (wcslen(path) + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFileW, name);
    will_return(wrap_FindFirstFileW, attrs);
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) {
        will_return(wrap_FindFirstFileW, tag);
    }
    will_return(wrap_FindFirstFileW, (HANDLE) 1);
}

static void expect_find_entry_error(const wchar_t *path, DWORD error) {
    expect_memory(wrap_FindFirstFileW, lpFileName, path, (wcslen(path) + 1) * sizeof(wchar_t));
    will_return(wrap_FindFirstFileW, NULL);
    will_return(wrap_FindFirstFileW, INVALID_HANDLE_VALUE);
    will_return(wrap_FindFirstFileW, error);
}

void test_w_win_path_has_link_none(void **state) {
    (void) state;

    expect_find_entry(L"c:\\mon\\dir", "dir", FILE_ATTRIBUTE_DIRECTORY, 0);
    expect_find_entry(L"c:\\mon\\dir\\file.txt", "file.txt", FILE_ATTRIBUTE_ARCHIVE, 0);

    assert_int_equal(w_win_path_has_link("c:\\mon\\dir\\file.txt", strlen("c:\\mon")), 0);
}

void test_w_win_path_has_link_junction(void **state) {
    (void) state;

    // Nothing below the junction is looked up.
    expect_find_entry(L"c:\\mon\\lnk", "lnk", FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
                      IO_REPARSE_TAG_MOUNT_POINT);

    assert_int_equal(w_win_path_has_link("c:\\mon\\lnk\\file.txt", strlen("c:\\mon")), 1);
}

void test_w_win_path_has_link_symlink_last(void **state) {
    (void) state;

    expect_find_entry(L"c:\\mon\\dir", "dir", FILE_ATTRIBUTE_DIRECTORY, 0);
    expect_find_entry(L"c:\\mon\\dir\\link.txt", "link.txt", FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK);

    assert_int_equal(w_win_path_has_link("c:\\mon\\dir\\link.txt", strlen("c:\\mon")), 1);
}

void test_w_win_path_has_link_cloud_placeholder(void **state) {
    (void) state;

    expect_find_entry(L"c:\\mon\\cloud", "cloud", FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
                      IO_REPARSE_TAG_CLOUD);
    expect_find_entry(L"c:\\mon\\cloud\\file.txt", "file.txt", FILE_ATTRIBUTE_ARCHIVE, 0);

    assert_int_equal(w_win_path_has_link("c:\\mon\\cloud\\file.txt", strlen("c:\\mon")), 0);
}

void test_w_win_path_has_link_prefix_not_checked(void **state) {
    (void) state;

    // The prefix itself is never looked up, even when it is a root with its separator.
    assert_int_equal(w_win_path_has_link("c:\\mon", strlen("c:\\mon")), 0);

    expect_find_entry(L"c:\\file.txt", "file.txt", FILE_ATTRIBUTE_ARCHIVE, 0);
    assert_int_equal(w_win_path_has_link("c:\\file.txt", strlen("c:\\")), 0);
}

void test_w_win_path_has_link_missing(void **state) {
    (void) state;

    // A missing component is reported, the last one included: it could be created as a link before the path is
    // opened.
    expect_find_entry_error(L"c:\\mon\\gone", ERROR_FILE_NOT_FOUND);
    assert_int_equal(w_win_path_has_link("c:\\mon\\gone", strlen("c:\\mon")), 2);

    expect_find_entry_error(L"c:\\mon\\gone", ERROR_FILE_NOT_FOUND);
    assert_int_equal(w_win_path_has_link("c:\\mon\\gone\\file.txt", strlen("c:\\mon")), 2);

    expect_find_entry_error(L"c:\\mon\\gone", ERROR_PATH_NOT_FOUND);
    assert_int_equal(w_win_path_has_link("c:\\mon\\gone\\file.txt\\", strlen("c:\\mon")), 2);

    // A file where a directory was expected, or a name the file system refuses: nothing behind it either.
    expect_find_entry_error(L"c:\\mon\\file.txt\\sub", ERROR_DIRECTORY);
    assert_int_equal(w_win_path_has_link("c:\\mon\\file.txt\\sub", strlen("c:\\mon\\file.txt")), 2);

    expect_find_entry_error(L"c:\\mon\\bad", ERROR_BAD_PATHNAME);
    assert_int_equal(w_win_path_has_link("c:\\mon\\bad", strlen("c:\\mon")), 2);
}

void test_w_win_path_has_link_find_error(void **state) {
    (void) state;

    expect_find_entry_error(L"c:\\mon\\private", ERROR_ACCESS_DENIED);

    errno = 0;
    assert_int_equal(w_win_path_has_link("c:\\mon\\private\\file.txt", strlen("c:\\mon")), -1);
    assert_int_equal(errno, EACCES);
}

void test_w_win_path_has_link_wildcard(void **state) {
    (void) state;

    // A wildcard could make FindFirstFileW() report another entry: refused without a lookup.
    errno = 0;
    assert_int_equal(w_win_path_has_link("c:\\mon\\j*\\file.txt", strlen("c:\\mon")), -1);
    assert_int_equal(errno, EINVAL);
}

void test_w_win_path_has_link_skip_too_long(void **state) {
    (void) state;

    errno = 0;
    assert_int_equal(w_win_path_has_link("c:\\mon", strlen("c:\\mon") + 1), -1);
    assert_int_equal(errno, EINVAL);
}

// w_win_dir_id() opens real directories; their handles go through the CloseHandle() wrapper, which closes them for
// real so the folders can be removed.
static int close_real_handle(const LargestIntegralType value, const LargestIntegralType check_value_data) {
    (void) check_value_data;
    CloseHandle((HANDLE)(uintptr_t)value);
    return 1;
}

static void expect_real_close(void) {
    expect_check(wrap_CloseHandle, hObject, close_real_handle, 0);
    will_return(wrap_CloseHandle, 1);
}

static void make_temp_path(const char *name, char *path, size_t size) {
    char tmp[MAX_PATH];

    assert_true(GetTempPathA(sizeof(tmp), tmp) > 0);
    snprintf(path, size, "%swazuh_%s_%lu", tmp, name, (unsigned long)GetCurrentProcessId());
}

void test_w_win_dir_id(void **state) {
    (void) state;
    char dir[MAX_PATH];
    char other[MAX_PATH];
    w_win_file_id_t id;
    w_win_file_id_t again;
    w_win_file_id_t other_id;

    make_temp_path("dir_id", dir, sizeof(dir));
    make_temp_path("dir_id_other", other, sizeof(other));
    // A previous run may have left them behind.
    _rmdir(dir);
    _rmdir(other);
    assert_int_equal(_mkdir(dir), 0);
    assert_int_equal(_mkdir(other), 0);

    // The same directory has the same identity each time, without a reparse point.
    expect_real_close();
    assert_int_equal(w_win_dir_id(dir, &id), 0);
    expect_real_close();
    assert_int_equal(w_win_dir_id(dir, &again), 0);
    assert_true(id.volume == again.volume && id.index_high == again.index_high && id.index_low == again.index_low);
    assert_false(id.reparse);

    // Another directory has another one.
    expect_real_close();
    assert_int_equal(w_win_dir_id(other, &other_id), 0);
    assert_false(id.volume == other_id.volume && id.index_high == other_id.index_high &&
                 id.index_low == other_id.index_low);

    _rmdir(dir);
    _rmdir(other);
}

void test_w_win_dir_id_missing(void **state) {
    (void) state;
    char dir[MAX_PATH];
    w_win_file_id_t id;

    make_temp_path("dir_id_missing", dir, sizeof(dir));
    _rmdir(dir);

    errno = 0;
    assert_int_equal(w_win_dir_id(dir, &id), -1);
    assert_int_equal(errno, ENOENT);
}

void test_w_win_dir_id_file(void **state) {
    (void) state;
    char path[MAX_PATH];
    w_win_file_id_t id;
    HANDLE file;

    // fopen() is wrapped in this binary.
    make_temp_path("dir_id_file", path, sizeof(path));
    file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    assert_true(file != INVALID_HANDLE_VALUE);
    CloseHandle(file);

    expect_real_close();
    errno = 0;
    assert_int_equal(w_win_dir_id(path, &id), -1);
    assert_int_equal(errno, ENOTDIR);

    DeleteFileA(path);
}

void test_w_compress_gzfile_win_network_path_skipped(void **state) {
    (void) state;

    // Opened as a monitored file is: a network path is skipped, not read.
    expect_string(__wrap__mdebug2, formatted_msg,
                  "in w_compress_gzfile(): skipping '\\\\server\\share\\file.txt' (1):'Operation not permitted'");

    assert_int_equal(w_compress_gzfile("\\\\server\\share\\file.txt", "testfiledst.gz"), -2);
}



#endif

int main(void) {
    const struct CMUnitTest tests[] = {
#ifndef TEST_WINAGENT
    // The no-O_NOFOLLOW variant links the real lstat(), which the tests below mock: it runs only the path-walk and
    // w_compress_gzfile tests.
#ifndef W_VETTED_TEST_NO_O_NOFOLLOW
        cmocka_unit_test(test_CreatePID_success),
        cmocka_unit_test(test_CreatePID_failure_chmod),
        cmocka_unit_test(test_CreatePID_failure_fopen),
        cmocka_unit_test(test_DeletePID_success),
        cmocka_unit_test(test_DeletePID_failure),
        cmocka_unit_test(test_w_is_compressed_gz_file_uncompressed),
        cmocka_unit_test(test_w_is_compressed_bz2_file_compressed),
        cmocka_unit_test(test_w_is_compressed_bz2_file_uncompressed),
        cmocka_unit_test(test_is_program_available_success),
        cmocka_unit_test(test_is_program_available_failure),
        cmocka_unit_test(test_is_program_available_null),
        cmocka_unit_test(test_is_program_available_not_found),
#ifdef TEST_SERVER
        cmocka_unit_test(test_w_uncompress_bz2_gz_file_bz2),
        // MergeAppendFile
        cmocka_unit_test(test_MergeAppendFile_open_fail),
        cmocka_unit_test(test_MergeAppendFile_fseek_fail),
        cmocka_unit_test(test_MergeAppendFile_fseek2_fail),
        cmocka_unit_test(test_MergeAppendFile_diff_ftell),
        cmocka_unit_test(test_MergeAppendFile_success),
#endif
        // w_uncompress_gzfile
        cmocka_unit_test(test_w_uncompress_gzfile_lstat_fail),
        cmocka_unit_test(test_w_uncompress_gzfile_fopen_fail),
        cmocka_unit_test(test_w_uncompress_gzfile_gzopen_fail),
        cmocka_unit_test(test_w_uncompress_gzfile_first_read_fail),
        cmocka_unit_test(test_w_uncompress_gzfile_first_read_success),
        cmocka_unit_test(test_w_uncompress_gzfile_success),
        // w_homedir
        cmocka_unit_test(test_w_homedir_first_attempt),
        cmocka_unit_test(test_w_homedir_second_attempt),
        cmocka_unit_test(test_w_homedir_third_attempt),
        cmocka_unit_test(test_w_homedir_check_argv0),
        cmocka_unit_test(test_w_homedir_env_var),
        cmocka_unit_test(test_w_homedir_stat_fail),
        // w_get_file_pointer
        cmocka_unit_test(test_get_file_pointer_NULL),
        cmocka_unit_test(test_get_file_pointer_invalid),
        cmocka_unit_test(test_get_file_pointer_success),
#endif
        // w_compress_gzfile
        cmocka_unit_test_setup_teardown(test_w_compress_gzfile_open_fail, setup_compress_gzfile, teardown_compress_gzfile),
        cmocka_unit_test_setup_teardown(test_w_compress_gzfile_symlink_rejected, setup_compress_gzfile, teardown_compress_gzfile),
        cmocka_unit_test_setup_teardown(test_w_compress_gzfile_fifo_rejected, setup_compress_gzfile, teardown_compress_gzfile),
        cmocka_unit_test_setup_teardown(test_w_compress_gzfile_directory_rejected, setup_compress_gzfile, teardown_compress_gzfile),
        cmocka_unit_test_setup_teardown(test_w_compress_gzfile_directory_symlink_other_owner_rejected, setup_compress_gzfile, teardown_compress_gzfile),
        cmocka_unit_test_setup_teardown(test_w_compress_gzfile_gzopen_fail, setup_compress_gzfile, teardown_compress_gzfile),
        cmocka_unit_test_setup_teardown(test_w_compress_gzfile_write_error, setup_compress_gzfile, teardown_compress_gzfile),
        cmocka_unit_test_setup_teardown(test_w_compress_gzfile_success, setup_compress_gzfile, teardown_compress_gzfile),
        // w_fopen_vetted_follow
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_reads_regular_file, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_directory_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_missing_file, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_fifo_rejected_without_blocking, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_is_ascii_utf8_text_file, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_is_ascii_utf8_fifo_rejected_without_blocking, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_fifo_in_root_only_dir_accepted, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_owner_fifo_in_own_dir_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_fifo_component_rejected_without_blocking, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_file_component_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_search_only_dir_accepted, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_root_fifo_accepted_without_blocking, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_hard_link_accepted, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_hard_link_in_shared_dir_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_hard_linked_symlink_in_shared_dir_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_symlink_same_owner_accepted, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_repointed_symlink_not_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_relative_symlink_accepted, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_proc_fd_link_followed_by_kernel, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_proc_fd_hard_link_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_proc_root_component_followed_by_kernel, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_directory_symlink_same_owner_accepted, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_symlink_root_owned_accepted, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_symlink_other_owner_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_directory_symlink_other_owner_rejected, setup_nofollow, teardown_vetted),
        cmocka_unit_test_setup_teardown(test_w_fopen_vetted_follow_directory_symlink_other_owner_root_dir_accepted, setup_nofollow, teardown_vetted),
        cmocka_unit_test(test_w_fopen_vetted_follow_invalid_mode),
        cmocka_unit_test(test_w_vet_opened_file_regular_accepted),
        cmocka_unit_test(test_w_vet_opened_file_fifo_not_root_trusted_dir_accepted),
        cmocka_unit_test(test_w_vet_opened_file_fifo_not_root_untrusted_dir_rejected),
        cmocka_unit_test(test_w_vet_opened_file_root_fifo_and_chr_accepted),
        cmocka_unit_test(test_w_vet_opened_file_root_block_device_rejected),
        cmocka_unit_test(test_w_vet_opened_file_symlink_target_owner_accepted),
        cmocka_unit_test(test_w_vet_opened_file_symlink_other_owner_rejected),
        cmocka_unit_test(test_w_vet_opened_file_hard_link_trusted_dir_accepted),
        cmocka_unit_test(test_w_vet_opened_file_hard_link_foreign_dir_rejected),
        cmocka_unit_test(test_w_vet_opened_file_hard_link_writable_dir_rejected),
#else
        cmocka_unit_test(test_get_UTC_modification_time_success),
        cmocka_unit_test(test_get_UTC_modification_time_fail_get_handle),
        cmocka_unit_test(test_get_UTC_modification_time_fail_get_filetime),
        cmocka_unit_test_teardown(test_expand_win32_wildcards_no_wildcards, teardown_win32_wildcards),
        cmocka_unit_test_teardown(test_expand_win32_wildcards_invalid_handle, teardown_win32_wildcards),
        cmocka_unit_test_teardown(test_expand_win32_wildcards_back_link, teardown_win32_wildcards),
        cmocka_unit_test_teardown(test_expand_win32_wildcards_directories, teardown_win32_wildcards),
        cmocka_unit_test_teardown(test_expand_win32_wildcards_directories_reparse_point, teardown_win32_wildcards),
        cmocka_unit_test_teardown(test_expand_win32_wildcards_file_with_next_glob, teardown_win32_wildcards),
        cmocka_unit_test(test_w_win_owner_trusted),
        cmocka_unit_test(test_w_win_reparse_target),
        cmocka_unit_test(test_w_win_reparse_tag_is_plain),
        cmocka_unit_test(test_w_win_entry_is_link),
        cmocka_unit_test(test_w_win_path_has_link_none),
        cmocka_unit_test(test_w_win_path_has_link_junction),
        cmocka_unit_test(test_w_win_path_has_link_symlink_last),
        cmocka_unit_test(test_w_win_path_has_link_cloud_placeholder),
        cmocka_unit_test(test_w_win_path_has_link_prefix_not_checked),
        cmocka_unit_test(test_w_win_path_has_link_missing),
        cmocka_unit_test(test_w_win_path_has_link_find_error),
        cmocka_unit_test(test_w_win_path_has_link_wildcard),
        cmocka_unit_test(test_w_win_path_has_link_skip_too_long),
        cmocka_unit_test(test_w_win_dir_id),
        cmocka_unit_test(test_w_win_dir_id_missing),
        cmocka_unit_test(test_w_win_dir_id_file),
        cmocka_unit_test(test_w_compress_gzfile_win_network_path_skipped)

#endif
    };
    return cmocka_run_group_tests(tests, setup_group, teardown_group);
}
