/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/* The agent's log during a configuration test (-t): what reaches the log file, what only stderr. */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <regex.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "shared.h"

#define COPY "copy.conf"
#define OUTPUT "stderr.txt"

static char s_home[] = "/tmp/test_logging_config_XXXXXX";

static void write_file(const char *path, const char *content) {
    FILE *fp = fopen(path, "w");

    assert_non_null(fp);
    assert_true(fputs(content, fp) >= 0);
    assert_int_equal(fclose(fp), 0);
}

static void write_config(const char *path, const char *format) {
    char content[256];

    snprintf(content, sizeof(content), "<ossec_config><logging><log_format>%s</log_format></logging></ossec_config>", format);
    write_file(path, content);
}

static bool file_has(const char *path, const char *text) {
    char content[4096] = "";
    FILE *fp = fopen(path, "r");

    if (fp == NULL) {
        return false;
    }

    content[fread(content, 1, sizeof(content) - 1, fp)] = '\0';
    fclose(fp);
    return strstr(content, text) != NULL;
}

static bool file_matches(const char *path, const char *pattern) {
    char content[4096] = "";
    FILE *fp = fopen(path, "r");
    regex_t regex;
    bool matches;

    assert_non_null(fp);
    content[fread(content, 1, sizeof(content) - 1, fp)] = '\0';
    fclose(fp);
    assert_int_equal(regcomp(&regex, pattern, REG_EXTENDED | REG_NOSUB), 0);
    matches = regexec(&regex, content, 0, NULL, 0) == 0;
    regfree(&regex);
    return matches;
}

/* The logger keeps its state for the whole process, so each case runs in its own. Returns its exit code. */
static int run_config_test(const char *cfg, bool fails) {
    int status;
    const pid_t child = fork();

    assert_true(child >= 0);

    if (child == 0) {
        if (freopen(OUTPUT, "w", stderr) == NULL) {
            _exit(99);
        }

        w_logging_config_test(cfg);
        mdebug1("debug line");
        minfo("info line");
        mwarn("warning line %d%%", 100);
        if (fails) {
            merror("error line");
            mwarn("late warning");
        }
        fflush(stderr);
        _exit(0);
    }

    assert_int_equal(waitpid(child, &status, 0), child);
    assert_true(WIFEXITED(status));
    return WEXITSTATUS(status);
}

static int group_setup(void **state) {
    (void) state;
    return mkdtemp(s_home) == NULL || chdir(s_home) != 0 || mkdir("logs", 0700) != 0 || mkdir("etc", 0700) != 0;
}

static int test_teardown(void **state) {
    (void) state;
    unlink(LOGFILE);
    unlink(LOGJSONFILE);
    unlink(OUTPUT);
    unlink(COPY);
    unlink(WAZUHCONF);
    return 0;
}

static int group_teardown(void **state) {
    (void) state;
    return rmdir("logs") != 0 || rmdir("etc") != 0 || chdir("/") != 0 || rmdir(s_home) != 0;
}

static void test_without_errors_the_log_is_not_written(void **state) {
    (void) state;
    write_config(WAZUHCONF, "plain,json");

    assert_int_equal(run_config_test(WAZUHCONF, false), 0);

    assert_true(file_has(OUTPUT, "INFO: info line"));
    assert_true(file_has(OUTPUT, "WARNING: warning line"));
    assert_int_equal(access(LOGFILE, F_OK), -1);
    assert_int_equal(access(LOGJSONFILE, F_OK), -1);
}

/* Several readers explain a refusal with a warning and then fail with a generic error. */
static void test_an_error_brings_the_warnings_to_the_log(void **state) {
    (void) state;
    write_config(WAZUHCONF, "plain,json");

    assert_int_equal(run_config_test(WAZUHCONF, true), 0);

    /* In order, and each one once. */
    assert_true(file_matches(LOGFILE, "WARNING: warning line 100%\n[^\n]*ERROR: error line\n[^\n]*WARNING: late warning\n$"));
    assert_true(file_matches(LOGJSONFILE, "warning line 100%[^\n]*\n[^\n]*error line[^\n]*\n[^\n]*late warning[^\n]*\n$"));
    assert_true(file_matches(OUTPUT, "WARNING: warning line 100%\n[^\n]*ERROR: error line\n[^\n]*WARNING: late warning\n$"));
    assert_false(file_matches(LOGFILE, "warning line.*warning line"));
    assert_false(file_has(LOGFILE, "info line"));
}

static void test_invalid_format_fails(void **state) {
    (void) state;
    write_config(WAZUHCONF, "xml");

    assert_int_equal(run_config_test(WAZUHCONF, true), 1);

    assert_true(file_has(OUTPUT, "(1235): Invalid value for element 'log_format': xml."));
    assert_true(file_has(LOGFILE, "(1235): Invalid value for element 'log_format': xml."));
}

static void test_another_file_never_reaches_the_log(void **state) {
    (void) state;
    /* The agent's own format is not the one under test. */
    write_config(WAZUHCONF, "xml");
    write_config(COPY, "plain");

    assert_int_equal(run_config_test(COPY, true), 0);

    assert_true(file_has(OUTPUT, "WARNING: warning line"));
    assert_true(file_has(OUTPUT, "ERROR: error line"));
    assert_int_equal(access(LOGFILE, F_OK), -1);
}

static void test_invalid_format_in_another_file_fails(void **state) {
    (void) state;
    write_config(WAZUHCONF, "plain");
    write_config(COPY, "xml");

    assert_int_equal(run_config_test(COPY, true), 1);

    assert_true(file_has(OUTPUT, "(1235): Invalid value for element 'log_format': xml."));
    assert_int_equal(access(LOGFILE, F_OK), -1);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_teardown(test_without_errors_the_log_is_not_written, test_teardown),
        cmocka_unit_test_teardown(test_an_error_brings_the_warnings_to_the_log, test_teardown),
        cmocka_unit_test_teardown(test_invalid_format_fails, test_teardown),
        cmocka_unit_test_teardown(test_another_file_never_reaches_the_log, test_teardown),
        cmocka_unit_test_teardown(test_invalid_format_in_another_file_fails, test_teardown),
    };
    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
