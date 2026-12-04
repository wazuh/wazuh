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
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "shared.h"
#include "legacy_merged_sum.h"

#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

/* Real files in a private temporary directory: the sums must match what a 4.x agent computes. */

static char tmp_dir[PATH_MAX];

static int setup_dir(void **state) {
    snprintf(tmp_dir, sizeof(tmp_dir), "/tmp/test_legacy_merged_sum.XXXXXX");
    return mkdtemp(tmp_dir) ? 0 : -1;
}

static int teardown_dir(void **state) {
    char cmd[PATH_MAX + 16];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp_dir);
    return system(cmd) == 0 ? 0 : -1;
}

static void path_in_dir(char *out, size_t size, const char *name) {
    snprintf(out, size, "%s/%s", tmp_dir, name);
}

static void write_file(const char *path, const char *content, size_t length) {
    FILE *fp = fopen(path, "wb");
    assert_non_null(fp);
    assert_int_equal(fwrite(content, 1, length, fp), length);
    fclose(fp);
}

/* merged.mg as c_group() writes it: "#<group>\n" then each file through MergeAppendFile(). The 4.x
 * manager merged <shared>/ar.conf first, the 5.x one does not. */
static void build_merged(const char *merged_path, const char *group, const char *ar_conf_path, const char *agent_conf_path) {
    FILE *fp = fopen(merged_path, "wb");
    assert_non_null(fp);
    fprintf(fp, "#%s\n", group);
    if (ar_conf_path) {
        assert_int_equal(MergeAppendFile(fp, ar_conf_path, -1), 1);
    }
    if (agent_conf_path) {
        assert_int_equal(MergeAppendFile(fp, agent_conf_path, -1), 1);
    }
    fclose(fp);
}

static const char AGENT_CONF[] = "<agent_config>\n  <localfile>\n    <location>/var/log/app.log</location>\n"
                                 "    <log_format>syslog</log_format>\n  </localfile>\n</agent_config>\n";

/* Builds the same group in both layouts and checks the legacy sum of the 5.x file is the 4.x file's MD5. */
static void assert_layouts_match(const char *group, const char *ar_conf, size_t ar_conf_length, const char *agent_conf) {
    char ar_path[PATH_MAX], agent_path[PATH_MAX], merged_4x[PATH_MAX], merged_5x[PATH_MAX];
    os_md5 expected_4x = {0}, expected_5x = {0}, current = {0}, legacy = {0};

    path_in_dir(ar_path, sizeof(ar_path), "ar.conf");
    path_in_dir(agent_path, sizeof(agent_path), "agent.conf");
    path_in_dir(merged_4x, sizeof(merged_4x), "merged_4x.mg");
    path_in_dir(merged_5x, sizeof(merged_5x), "merged_5x.mg");

    write_file(ar_path, ar_conf, ar_conf_length);
    if (agent_conf) {
        write_file(agent_path, agent_conf, strlen(agent_conf));
    }

    build_merged(merged_4x, group, ar_path, agent_conf ? agent_path : NULL);
    build_merged(merged_5x, group, NULL, agent_conf ? agent_path : NULL);

    assert_int_equal(OS_MD5_File(merged_4x, expected_4x, OS_TEXT), 0);
    assert_int_equal(OS_MD5_File(merged_5x, expected_5x, OS_TEXT), 0);
    assert_string_not_equal(expected_4x, expected_5x);

    assert_int_equal(legacy_merged_sum(merged_5x, ar_conf, ar_conf_length, current, legacy), 0);

    assert_string_equal(current, expected_5x);
    assert_string_equal(legacy, expected_4x);
}

/* legacy_merged_sum */

void test_legacy_merged_sum_default_ar_conf(void **state) {
    assert_layouts_match("default", LEGACY_AR_CONF_DEFAULT, strlen(LEGACY_AR_CONF_DEFAULT), AGENT_CONF);
}

void test_legacy_merged_sum_staged_ar_conf(void **state) {
    static const char staged[] = "restart-ossec0 - restart-ossec.sh - 0\n"
                                 "firewall-drop0 - firewall-drop - 0\n"
                                 "firewall-drop600 - firewall-drop - 600\n";
    assert_layouts_match("web-servers", staged, strlen(staged), AGENT_CONF);
}

void test_legacy_merged_sum_empty_group(void **state) {
    assert_layouts_match("empty", LEGACY_AR_CONF_DEFAULT, strlen(LEGACY_AR_CONF_DEFAULT), NULL);
}

void test_legacy_merged_sum_large_file(void **state) {
    /* Several read chunks after the header */
    size_t length = 20000;
    char *agent_conf = NULL;
    os_calloc(length + 1, sizeof(char), agent_conf);
    for (size_t i = 0; i < length; i++) {
        agent_conf[i] = (i % 64 == 63) ? '\n' : (char)('a' + i % 26);
    }

    assert_layouts_match("big", LEGACY_AR_CONF_DEFAULT, strlen(LEGACY_AR_CONF_DEFAULT), agent_conf);

    os_free(agent_conf);
}

void test_legacy_merged_sum_header_spans_chunks(void **state) {
    /* A header line longer than one read chunk */
    char group[6001];
    memset(group, 'g', sizeof(group) - 1);
    group[sizeof(group) - 1] = '\0';

    assert_layouts_match(group, LEGACY_AR_CONF_DEFAULT, strlen(LEGACY_AR_CONF_DEFAULT), AGENT_CONF);
}

void test_legacy_merged_sum_missing_file(void **state) {
    char merged[PATH_MAX];
    os_md5 current, legacy;
    path_in_dir(merged, sizeof(merged), "missing.mg");

    assert_int_equal(legacy_merged_sum(merged, "x", 1, current, legacy), -1);
    assert_string_equal(current, "");
    assert_string_equal(legacy, "");
}

void test_legacy_merged_sum_no_header_line(void **state) {
    char merged[PATH_MAX];
    os_md5 current, legacy;
    path_in_dir(merged, sizeof(merged), "noheader.mg");
    write_file(merged, "#default", strlen("#default"));

    assert_int_equal(legacy_merged_sum(merged, "x", 1, current, legacy), -1);
    assert_string_equal(current, "");
    assert_string_equal(legacy, "");
}

void test_legacy_merged_sum_empty_file(void **state) {
    char merged[PATH_MAX];
    os_md5 current, legacy;
    path_in_dir(merged, sizeof(merged), "empty.mg");
    write_file(merged, "", 0);

    assert_int_equal(legacy_merged_sum(merged, "x", 1, current, legacy), -1);
}

/* legacy_ar_conf_load */

void test_legacy_ar_conf_load_absent(void **state) {
    char path[PATH_MAX];
    char *content = NULL;
    char reason[OS_SIZE_256] = "x";
    size_t length = 0;
    os_md5 sum = {0}, expected = {0};
    path_in_dir(path, sizeof(path), "absent.conf");

    assert_int_equal(legacy_ar_conf_load(path, &content, &length, sum, reason, sizeof(reason)), LEGACY_AR_CONF_ABSENT);

    assert_string_equal(reason, "");
    assert_string_equal(content, LEGACY_AR_CONF_DEFAULT);
    assert_int_equal(length, strlen(LEGACY_AR_CONF_DEFAULT));
    OS_MD5_Str(LEGACY_AR_CONF_DEFAULT, -1, expected);
    assert_string_equal(sum, expected);

    os_free(content);
}

void test_legacy_ar_conf_load_staged(void **state) {
    static const char staged[] = "firewall-drop0 - firewall-drop - 0\n";
    char path[PATH_MAX];
    char *content = NULL;
    char reason[OS_SIZE_256] = "x";
    size_t length = 0;
    os_md5 sum = {0}, expected = {0};
    path_in_dir(path, sizeof(path), "ar.conf");
    write_file(path, staged, strlen(staged));

    assert_int_equal(legacy_ar_conf_load(path, &content, &length, sum, reason, sizeof(reason)), LEGACY_AR_CONF_STAGED);
    assert_string_equal(reason, "");

    assert_string_equal(content, staged);
    assert_int_equal(length, strlen(staged));
    OS_MD5_Str(staged, -1, expected);
    assert_string_equal(sum, expected);

    os_free(content);
}

void test_legacy_ar_conf_load_staged_empty(void **state) {
    char path[PATH_MAX];
    char *content = NULL;
    char reason[OS_SIZE_256] = "x";
    size_t length = 1;
    os_md5 sum = {0};
    path_in_dir(path, sizeof(path), "ar.conf");
    write_file(path, "", 0);

    assert_int_equal(legacy_ar_conf_load(path, &content, &length, sum, reason, sizeof(reason)), LEGACY_AR_CONF_STAGED);
    assert_string_equal(reason, "");

    assert_string_equal(content, "");
    assert_int_equal(length, 0);

    os_free(content);
}

void test_legacy_ar_conf_load_directory(void **state) {
    char path[PATH_MAX];
    char *content = NULL;
    char reason[OS_SIZE_256] = "x";
    size_t length = 0;
    os_md5 sum = {0};
    path_in_dir(path, sizeof(path), "ar.conf");
    assert_int_equal(mkdir(path, 0700), 0);

    assert_int_equal(legacy_ar_conf_load(path, &content, &length, sum, reason, sizeof(reason)), LEGACY_AR_CONF_UNUSABLE);
    assert_string_equal(reason, "it is not a regular file");
    assert_string_equal(content, LEGACY_AR_CONF_DEFAULT);

    os_free(content);
}

void test_legacy_ar_conf_load_too_large(void **state) {
    char path[PATH_MAX];
    char message[64];
    char *content = NULL;
    char reason[OS_SIZE_256] = "x";
    size_t length = 0;
    os_md5 sum = {0};
    path_in_dir(path, sizeof(path), "ar.conf");

    FILE *fp = fopen(path, "wb");
    assert_non_null(fp);
    assert_int_equal(fseek(fp, LEGACY_AR_CONF_MAX_SIZE, SEEK_SET), 0);
    fputc('\n', fp);
    fclose(fp);

    snprintf(message, sizeof(message), "it is larger than %d bytes", LEGACY_AR_CONF_MAX_SIZE);

    assert_int_equal(legacy_ar_conf_load(path, &content, &length, sum, reason, sizeof(reason)), LEGACY_AR_CONF_UNUSABLE);
    assert_string_equal(reason, message);
    assert_string_equal(content, LEGACY_AR_CONF_DEFAULT);

    os_free(content);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        // legacy_merged_sum
        cmocka_unit_test_setup_teardown(test_legacy_merged_sum_default_ar_conf, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_merged_sum_staged_ar_conf, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_merged_sum_empty_group, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_merged_sum_large_file, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_merged_sum_header_spans_chunks, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_merged_sum_missing_file, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_merged_sum_no_header_line, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_merged_sum_empty_file, setup_dir, teardown_dir),
        // legacy_ar_conf_load
        cmocka_unit_test_setup_teardown(test_legacy_ar_conf_load_absent, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_ar_conf_load_staged, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_ar_conf_load_staged_empty, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_ar_conf_load_directory, setup_dir, teardown_dir),
        cmocka_unit_test_setup_teardown(test_legacy_ar_conf_load_too_large, setup_dir, teardown_dir),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
