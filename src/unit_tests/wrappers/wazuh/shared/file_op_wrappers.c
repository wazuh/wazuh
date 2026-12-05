/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "file_op_wrappers.h"
#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>
#include <stdint.h>
#include <cmocka.h>
#include <string.h>
#include <errno.h>
#include "file_op.h"
#include "../../common.h"

int __wrap_abspath(const char *path, char *buffer, size_t size) {
    check_expected(path);

    strncpy(buffer, path, size);
    buffer[size - 1] = '\0';

    return mock();
}

void expect_abspath(const char *path, int ret) {
    expect_string(__wrap_abspath, path, path);
    will_return(__wrap_abspath, ret);
}

int __wrap_check_path_type(const char *dir) {
    check_expected(dir);

    return mock();
}

int __wrap_File_DateofChange(const char * file) {
    check_expected_ptr(file);
    return mock();
}

int __wrap_IsDir(const char *file) {
    check_expected(file);
    return mock();
}

int __wrap_IsFile(const char *file) {
    check_expected(file);

    return mock();
}

int __wrap_IsLink(const char * file) {
    check_expected(file);
    return mock();
}

int __wrap_IsSocket(const char * sock) {
    check_expected(sock);
    return mock();
}

int __wrap_rmdir_ex(const char *name) {
    int ret = mock();

    if(ret == -1) {
        errno = ENOTEMPTY;
    } else {
        errno = 0;
    }

    check_expected(name);
    return ret;
}

void expect_rmdir_ex_call(const char *dir, int ret) {
    expect_string(__wrap_rmdir_ex, name, dir);
    will_return(__wrap_rmdir_ex, ret);
}

int __wrap_w_compress_gzfile(const char *filesrc, const char *filedst) {
    check_expected(filesrc);
    check_expected(filedst);
    return mock();
}

int __wrap_w_uncompress_gzfile(const char *gzfilesrc, const char *gzfiledst) {
    check_expected(gzfilesrc);
    check_expected(gzfiledst);
    return mock();
}

void expect_w_uncompress_gzfile(const char * gzfilesrc, const char * gzfiledst, FILE *ret) {
    expect_string(__wrap_w_uncompress_gzfile, gzfilesrc, gzfilesrc);
    expect_string(__wrap_w_uncompress_gzfile, gzfiledst, gzfiledst);
    will_return(__wrap_w_uncompress_gzfile, ret);
}

FILE *__real_wfopen(const char * path, const char * mode);
FILE *__wrap_wfopen(const char * path, const char * mode) {
    if(test_mode) {
        check_expected(path);
        check_expected(mode);
        return mock_type(FILE *);
    } else {
        return __real_wfopen(path, mode);
    }
}

void expect_wfopen(const char * path, const char * mode, FILE *ret) {
    expect_string(__wrap_wfopen, path, path);
    expect_string(__wrap_wfopen, mode, mode);
    will_return(__wrap_wfopen, ret);
}

// No __real_ fallback on purpose: referencing it would force every test binary that links these
// wrappers to pass -Wl,--wrap,w_fopen_nofollow, as happens with wfopen above.
FILE *__wrap_w_fopen_nofollow(const char * basedir, const char * filename, const char * mode) {
    check_expected(basedir);
    check_expected(filename);
    check_expected(mode);
    FILE *ret = mock_type(FILE *);
    const int error = mock_type(int);
    if (ret == NULL && error != 0) {
        errno = error;
    }
    return ret;
}

void expect_w_fopen_nofollow(const char * basedir, const char * filename, const char * mode, FILE *ret) {
    expect_w_fopen_nofollow_errno(basedir, filename, mode, ret, 0);
}

void expect_w_fopen_nofollow_errno(const char * basedir, const char * filename, const char * mode, FILE *ret, int error) {
    expect_string(__wrap_w_fopen_nofollow, basedir, basedir);
    expect_string(__wrap_w_fopen_nofollow, filename, filename);
    expect_string(__wrap_w_fopen_nofollow, mode, mode);
    will_return(__wrap_w_fopen_nofollow, ret);
    will_return(__wrap_w_fopen_nofollow, error);
}

FILE *__wrap_w_fopen_regular(const char * pathname, const char * mode) {
    check_expected(pathname);
    check_expected(mode);
    return mock_type(FILE *);
}

void expect_w_fopen_regular(const char * pathname, const char * mode, FILE *ret) {
    expect_string(__wrap_w_fopen_regular, pathname, pathname);
    expect_string(__wrap_w_fopen_regular, mode, mode);
    will_return(__wrap_w_fopen_regular, ret);
}

#ifdef WIN32
// Always-mock wrapper (no __real_w_fopen_r fallback): the only callers in
// tests are setup_group-wrapped (test_mode=1), and dropping the __real
// reference avoids dragging an unresolved symbol into every test that pulls
// in file_op_wrappers.c.obj from libwazuh_test without specifying
// -Wl,--wrap=w_fopen_r. Same always-mock pattern used by
// __wrap_is_fim_shutdown / __wrap_fim_db_teardown.
FILE *__wrap_w_fopen_r(const char * file, const char * mode, BY_HANDLE_FILE_INFORMATION * lpFileInformation) {
    check_expected(file);
    check_expected(mode);
    FILE * ret = mock_type(FILE *);
    // Tests that exercise OS_SHA1_File_Nbytes pass fp_check=0, so the
    // populated values of lpFileInformation are not compared. Zero it out
    // for safety when the mock returns a non-null FILE *.
    if (ret != NULL && lpFileInformation != NULL) {
        memset(lpFileInformation, 0, sizeof(*lpFileInformation));
    }
    return ret;
}

void expect_w_fopen_r(const char * file, const char * mode, FILE *ret) {
    expect_string(__wrap_w_fopen_r, file, file);
    expect_string(__wrap_w_fopen_r, mode, mode);
    will_return(__wrap_w_fopen_r, ret);
}
#endif

// No __real_ fallback, for the same reason as w_fopen_nofollow above.
FILE *__wrap_w_fopen_vetted_follow(const char * path, const char * mode) {
    check_expected(path);
    check_expected(mode);
    return mock_type(FILE *);
}

void expect_w_fopen_vetted_follow(const char * path, const char * mode, FILE *ret) {
    expect_string(__wrap_w_fopen_vetted_follow, path, path);
    expect_string(__wrap_w_fopen_vetted_follow, mode, mode);
    will_return(__wrap_w_fopen_vetted_follow, ret);
}

char ** __wrap_wreaddir(const char * name) {
    check_expected(name);
    return mock_type(char**);
}

void expect_wreaddir_call(const char *dir, char **files) {
    expect_string(__wrap_wreaddir, name, dir);
    will_return(__wrap_wreaddir, files);
}

#ifndef WIN32
off_t __wrap_FileSize(const char * path) {
    check_expected(path);
    return mock();
}
#else
int64_t __wrap_FileSizeWin(const char * file) {
    check_expected(file);
    return mock();
}
#endif

void expect_FileSize(const char *path, int64_t ret) {
#ifndef WIN32
    expect_string(__wrap_FileSize, path, path);
    will_return(__wrap_FileSize, ret);
#else
    expect_string(__wrap_FileSizeWin, file, path);
    will_return(__wrap_FileSizeWin, ret);
#endif
}

int __wrap_rename_ex(const char *source, const char *destination) {
    check_expected(source);
    check_expected(destination);

    return mock();
}

void expect_rename_ex(const char *source, const char *destination, int ret) {
    expect_string(__wrap_rename_ex, source, source);
    expect_string(__wrap_rename_ex, destination, destination);
    will_return(__wrap_rename_ex, ret);
}

int __wrap_mkstemp_ex(char *tmp_path) {
    check_expected(tmp_path);
    return mock();
}

void expect_mkstemp_ex(char *tmp_path, int ret) {
    expect_string(__wrap_mkstemp_ex, tmp_path, tmp_path);
    will_return(__wrap_mkstemp_ex, ret);
}

float __wrap_DirSize(const char *path) {
    check_expected(path);

    return mock();
}

int __wrap_mkdir_ex(const char *path) {
    check_expected(path);
    return mock();
}

void expect_mkdir_ex(const char *path, int ret) {
    expect_string(__wrap_mkdir_ex, path, path);
    will_return(__wrap_mkdir_ex, ret);
}

int __wrap_w_ref_parent_folder(const char * path) {
    check_expected(path);

    return mock();
}

int __wrap_w_is_bare_filename(const char * filename) {
    check_expected(filename);

    return mock();
}

int __wrap_cldir_ex(__attribute__((unused)) const char *name) {
    return mock();
}

int __wrap_cldir_ex_ignore(const char *name, __attribute__((unused)) const char ** ignore) {
    check_expected(name);
    return mock();
}

int __wrap_UnmergeFiles(const char *finalpath, const char *optdir, int mode) {
    check_expected(finalpath);
    check_expected(optdir);
    check_expected(mode);
    return mock();
}

#ifdef WIN32
long long __wrap_get_UTC_modification_time(const char *file_path) {
    check_expected(file_path);
    return mock();
}

int __wrap_w_win_path_has_link(const char *path, size_t skip) {
    int ret;

    check_expected(path);
    check_expected(skip);

    if (ret = mock_type(int), ret < 0) {
        errno = mock_type(int);
    }

    return ret;
}

void expect_w_win_path_has_link(const char *path, size_t skip, int ret) {
    expect_string(__wrap_w_win_path_has_link, path, path);
    expect_value(__wrap_w_win_path_has_link, skip, skip);
    will_return(__wrap_w_win_path_has_link, ret);
}

void expect_w_win_path_has_link_error(const char *path, size_t skip, int error) {
    expect_w_win_path_has_link(path, skip, -1);
    will_return(__wrap_w_win_path_has_link, error);
}

int __wrap_w_win_dir_id(const char *path, struct w_win_file_id_t *id) {
    int ret;

    check_expected(path);

    if (ret = mock_type(int), ret < 0) {
        errno = mock_type(int);
    } else {
        id->volume = 1;
        id->index_high = 0;
        id->index_low = mock_type(DWORD);
        id->reparse = mock_type(bool);
    }

    return ret;
}

void expect_w_win_dir_id(const char *path, DWORD index, bool reparse) {
    expect_string(__wrap_w_win_dir_id, path, path);
    will_return(__wrap_w_win_dir_id, 0);
    will_return(__wrap_w_win_dir_id, index);
    will_return(__wrap_w_win_dir_id, reparse);
}

void expect_w_win_dir_id_error(const char *path, int error) {
    expect_string(__wrap_w_win_dir_id, path, path);
    will_return(__wrap_w_win_dir_id, -1);
    will_return(__wrap_w_win_dir_id, error);
}

#endif

int64_t __wrap_w_ftell (FILE *x) {
    check_expected(x);
    return mock_type(int64_t);
}

int __wrap_w_fseek(FILE *x, int64_t pos, __attribute__((unused)) int mode) {
    check_expected(x);
    check_expected(pos);
    return mock_type(int);
}

int __wrap_MergeAppendFile(FILE *finalfp, __attribute__((unused)) const char *files, int path_offset) {
    check_expected(finalfp);
    check_expected(path_offset);
    return mock_type(int);
}

int __wrap_OS_MoveFile(const char *src, const char *dst) {
    check_expected(src);
    check_expected(dst);
    return mock_type(int);
}

int __wrap_TestUnmergeFiles(const char *finalpath, __attribute__((unused)) int mode) {
    check_expected(finalpath);
    return mock_type(int);
}

int __wrap_checkBinaryFile(const char *f_name) {
    check_expected(f_name);
    return mock_type(int);
}

int __wrap_w_copy_file(const char *src, const char *dst, char mode, __attribute__((unused)) char * message, int silent) {
    check_expected(src);
    check_expected(dst);
    check_expected(mode);
    check_expected(silent);
    return mock_type(int);
}

char *__wrap_GetRandomNoise() {
    return mock_ptr_type(char*);
}

const char *__wrap_getuname() {
    return mock_ptr_type(char*);
}

char * __wrap_w_get_file_content(__attribute__ ((__unused__)) const char * path,
                                 __attribute__ ((__unused__)) int max_size) {
    return mock_type(char *);
}

void expect_w_get_file_content(const char *buffer) {
    will_return(__wrap_w_get_file_content, buffer);
}
