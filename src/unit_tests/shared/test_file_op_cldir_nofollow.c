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
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

#include "shared.h"

// w_cldir_nofollow() is checked against the real file system: a private temp dir holds the tree to clear
// ("dir") and a sibling tree that must never be touched ("other").
static char base[64];
static char dir[128];
static char other[128];

static void write_file(const char * path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    assert_int_not_equal(fd, -1);
    assert_int_equal(write(fd, "x", 1), 1);
    close(fd);
}

static void make_path(char * out, size_t size, const char * parent, const char * name) {
    snprintf(out, size, "%s/%s", parent, name);
}

static int count_entries(const char * path) {
    DIR * d = opendir(path);
    struct dirent * e;
    int n = 0;

    assert_non_null(d);

    while ((e = readdir(d))) {
        if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) {
            n++;
        }
    }

    closedir(d);
    return n;
}

// Inode of the directory whose reads fail with EIO (0: none).
static ino_t read_error_ino;

struct dirent * __real_readdir(DIR * d);
struct dirent * __wrap_readdir(DIR * d) {
    struct stat st;

    if (read_error_ino && fstat(dirfd(d), &st) == 0 && st.st_ino == read_error_ino) {
        errno = EIO;
        return NULL;
    }

    return __real_readdir(d);
}

static int setup(void ** state) {
    (void) state;
    char path[192];

    snprintf(base, sizeof(base), "/tmp/wazuh_cldir_XXXXXX");
    assert_non_null(mkdtemp(base));
    make_path(dir, sizeof(dir), base, "dir");
    make_path(other, sizeof(other), base, "other");
    assert_int_equal(mkdir(dir, 0750), 0);
    assert_int_equal(mkdir(other, 0750), 0);

    make_path(path, sizeof(path), other, "keep");
    write_file(path);
    make_path(path, sizeof(path), other, "sub");
    assert_int_equal(mkdir(path, 0750), 0);
    make_path(path, sizeof(path), other, "sub/keep");
    write_file(path);
    return 0;
}

static int teardown(void ** state) {
    (void) state;
    char cmd[96];

    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", base);
    read_error_ino = 0;
    assert_int_equal(system(cmd), 0);
    errno = 0;
    return 0;
}

static void assert_other_intact(void) {
    char path[192];
    struct stat st;

    make_path(path, sizeof(path), other, "keep");
    assert_int_equal(lstat(path, &st), 0);
    make_path(path, sizeof(path), other, "sub/keep");
    assert_int_equal(lstat(path, &st), 0);
    assert_int_equal(count_entries(other), 2);
}

void test_w_cldir_nofollow_clears_tree(void ** state) {
    (void) state;
    char path[192];

    make_path(path, sizeof(path), dir, "f1");
    write_file(path);
    make_path(path, sizeof(path), dir, "a");
    assert_int_equal(mkdir(path, 0750), 0);
    make_path(path, sizeof(path), dir, "a/b");
    assert_int_equal(mkdir(path, 0750), 0);
    make_path(path, sizeof(path), dir, "a/b/f2");
    write_file(path);
    make_path(path, sizeof(path), dir, "empty");
    assert_int_equal(mkdir(path, 0750), 0);

    assert_int_equal(w_cldir_nofollow(dir), 0);

    assert_int_equal(count_entries(dir), 0);
    assert_other_intact();
}

void test_w_cldir_nofollow_trailing_slash(void ** state) {
    (void) state;
    char path[192];

    make_path(path, sizeof(path), dir, "f1");
    write_file(path);
    snprintf(path, sizeof(path), "%s//", dir);

    assert_int_equal(w_cldir_nofollow(path), 0);

    assert_int_equal(count_entries(dir), 0);
}

void test_w_cldir_nofollow_symlink_top_not_followed(void ** state) {
    (void) state;
    char link[192];

    make_path(link, sizeof(link), base, "link");
    assert_int_equal(symlink(other, link), 0);

    errno = 0;
    assert_int_equal(w_cldir_nofollow(link), -1);
    assert_true(errno == ELOOP || errno == ENOTDIR);

    assert_other_intact();
}

void test_w_cldir_nofollow_symlink_top_trailing_slash_not_followed(void ** state) {
    (void) state;
    char link[192];

    make_path(link, sizeof(link), base, "link");
    assert_int_equal(symlink(other, link), 0);
    strcat(link, "/");

    errno = 0;
    assert_int_equal(w_cldir_nofollow(link), -1);
    assert_true(errno == ELOOP || errno == ENOTDIR);

    assert_other_intact();
}

void test_w_cldir_nofollow_symlink_entry_removed_as_link(void ** state) {
    (void) state;
    char path[192];
    char target[192];
    struct stat st;

    make_path(path, sizeof(path), dir, "to_dir");
    assert_int_equal(symlink(other, path), 0);
    make_path(path, sizeof(path), dir, "to_file");
    make_path(target, sizeof(target), other, "keep");
    assert_int_equal(symlink(target, path), 0);

    assert_int_equal(w_cldir_nofollow(dir), 0);

    assert_int_equal(count_entries(dir), 0);
    assert_int_equal(lstat(other, &st), 0);
    assert_true(S_ISDIR(st.st_mode));
    assert_other_intact();
}

void test_w_cldir_nofollow_missing(void ** state) {
    (void) state;
    char path[192];

    make_path(path, sizeof(path), base, "missing");

    errno = 0;
    assert_int_equal(w_cldir_nofollow(path), -1);
    assert_int_equal(errno, ENOENT);
}

void test_w_cldir_nofollow_not_a_directory(void ** state) {
    (void) state;
    char path[192];

    make_path(path, sizeof(path), base, "plain");
    write_file(path);

    errno = 0;
    assert_int_equal(w_cldir_nofollow(path), -1);
    assert_int_equal(errno, ENOTDIR);
}

void test_w_cldir_nofollow_deep_tree(void ** state) {
    (void) state;
    char path[PATH_MAX];
    int i;

    // 300 nested levels: beyond the descriptor-based limit (256), well within PATH_MAX for the by-path variant.
    snprintf(path, sizeof(path), "%s", dir);
    for (i = 0; i < 300; i++) {
        strcat(path, "/d");
        assert_int_equal(mkdir(path, 0750), 0);
    }

#ifdef W_VETTED_TEST_NO_O_NOFOLLOW
    assert_int_equal(w_cldir_nofollow(dir), 0);
    assert_int_equal(count_entries(dir), 0);
#else
    errno = 0;
    assert_int_equal(w_cldir_nofollow(dir), -1);
    assert_int_equal(errno, ENAMETOOLONG);
#endif
    assert_other_intact();
}

#ifndef W_VETTED_TEST_NO_O_NOFOLLOW
void test_w_cldir_nofollow_read_error(void ** state) {
    (void) state;
    char path[192];
    struct stat st;

    make_path(path, sizeof(path), dir, "f1");
    write_file(path);
    assert_int_equal(stat(dir, &st), 0);
    read_error_ino = st.st_ino;

    errno = 0;
    assert_int_equal(w_cldir_nofollow(dir), -1);
    assert_int_equal(errno, EIO);

    read_error_ino = 0;
    assert_int_equal(count_entries(dir), 1);
    assert_other_intact();
}

void test_w_cldir_nofollow_read_error_subdir(void ** state) {
    (void) state;
    char path[192];
    struct stat st;

    make_path(path, sizeof(path), dir, "sub");
    assert_int_equal(mkdir(path, 0750), 0);
    assert_int_equal(stat(path, &st), 0);
    make_path(path, sizeof(path), dir, "sub/f1");
    write_file(path);
    read_error_ino = st.st_ino;

    errno = 0;
    assert_int_equal(w_cldir_nofollow(dir), -1);
    assert_int_equal(errno, EIO);

    read_error_ino = 0;
    assert_int_equal(count_entries(dir), 1);
    assert_other_intact();
}
#endif

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_clears_tree, setup, teardown),
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_trailing_slash, setup, teardown),
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_symlink_top_not_followed, setup, teardown),
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_symlink_top_trailing_slash_not_followed, setup, teardown),
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_symlink_entry_removed_as_link, setup, teardown),
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_missing, setup, teardown),
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_not_a_directory, setup, teardown),
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_deep_tree, setup, teardown),
#ifndef W_VETTED_TEST_NO_O_NOFOLLOW
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_read_error, setup, teardown),
        cmocka_unit_test_setup_teardown(test_w_cldir_nofollow_read_error_subdir, setup, teardown),
#endif
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
