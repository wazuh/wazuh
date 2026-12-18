/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Test corresponding to the wazuh-modulesd download module
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>

#include "../../../wazuh_modules/wmodules.h"
#include "../../../wazuh_modules/agent_upgrade/manager/wm_agent_upgrade_manager.h"
#include "../../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../../wrappers/wazuh/shared/url_wrappers.h"

void wm_download_dispatch(char * buffer);

#define TEST_URL "https://host/file"
#define TEST_TAG "wazuh-modulesd:download"

// Build the request the callers send for dest, with empty header and data and no timeout
static void build_request(char * buffer, const char * dest) {
    snprintf(buffer, OS_MAXSTR + 1, "download " TEST_URL "|%s|||0|", dest);
}

static void expect_debug1(const char * format, const char * arg1, const char * arg2) {
    char msg[OS_MAXSTR];

    snprintf(msg, sizeof(msg), format, arg1, arg2);
    expect_string(__wrap__mtdebug1, tag, TEST_TAG);
    expect_string(__wrap__mtdebug1, formatted_msg, msg);
}

static void assert_dest_accepted(const char * dest) {
    char buffer[OS_MAXSTR + 1];

    build_request(buffer, dest);
    expect_debug1("Downloading '%s' to '%s'", TEST_URL, dest);
    expect_string(__wrap_wurl_get, url, TEST_URL);
    expect_string(__wrap_wurl_get, dest, dest);
    will_return(__wrap_wurl_get, 0);
    expect_string(__wrap__mtdebug2, tag, TEST_TAG);
    expect_string(__wrap__mtdebug2, formatted_msg, "Download of '" TEST_URL "' finished.");

    wm_download_dispatch(buffer);

    assert_string_equal(buffer, "ok");
}

// wurl_get() is strictly mocked, so a call to it here fails the test
static void assert_dest_rejected(const char * dest) {
    char buffer[OS_MAXSTR + 1];
    char request[OS_MAXSTR + 1];

    build_request(buffer, dest);
    build_request(request, dest);
    expect_debug1("Path not allowed: '%s'", request, NULL);

    wm_download_dispatch(buffer);

    assert_string_equal(buffer, "err invalid file path");
}

void test_wm_download_dispatch_shared_file(void **state) {
    assert_dest_accepted(DOWNLOAD_DIR "/merged.mg");
}

// Built from the agent_upgrade macro, so the allowlist cannot drift from it unnoticed
void test_wm_download_dispatch_wpk_file(void **state) {
    assert_dest_accepted(WM_UPGRADE_WPK_DEFAULT_PATH "wazuh_agent_v4.14.0_linux_x86_64.deb.wpk");
}

void test_wm_download_dispatch_absolute_path(void **state) {
    assert_dest_rejected("/etc/x");
}

void test_wm_download_dispatch_absolute_allowed_dir(void **state) {
    assert_dest_rejected("/var/ossec/var/upgrade/x");
}

void test_wm_download_dispatch_tmp_dir(void **state) {
    assert_dest_rejected("tmp/x");
}

void test_wm_download_dispatch_shared_dir(void **state) {
    assert_dest_rejected("etc/shared/default/x");
}

void test_wm_download_dispatch_upgrade_subdir(void **state) {
    assert_dest_rejected("var/upgrade/sub/x");
}

void test_wm_download_dispatch_dir_without_name(void **state) {
    assert_dest_rejected("var/upgrade/");
}

void test_wm_download_dispatch_dir_prefix(void **state) {
    assert_dest_rejected("var/upgradex/y");
}

void test_wm_download_dispatch_bare_name(void **state) {
    assert_dest_rejected("x");
}

void test_wm_download_dispatch_dot_name(void **state) {
    assert_dest_rejected("var/download/.");
}

// A shared file name with a directory in files.yml
void test_wm_download_dispatch_download_subdir(void **state) {
    assert_dest_rejected("var/download/sub/agent.conf");
}

void test_wm_download_dispatch_download_nested_subdir(void **state) {
    assert_dest_rejected("var/download/a/b/agent.conf");
}

void test_wm_download_dispatch_parent_folder(void **state) {
    char buffer[OS_MAXSTR + 1];
    char request[OS_MAXSTR + 1];

    build_request(buffer, "var/upgrade/../x");
    build_request(request, "var/upgrade/../x");
    expect_debug1("Path references parent folder: '%s'", request, NULL);

    wm_download_dispatch(buffer);

    assert_string_equal(buffer, "err parent folder reference");
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_wm_download_dispatch_shared_file),
        cmocka_unit_test(test_wm_download_dispatch_wpk_file),
        cmocka_unit_test(test_wm_download_dispatch_absolute_path),
        cmocka_unit_test(test_wm_download_dispatch_absolute_allowed_dir),
        cmocka_unit_test(test_wm_download_dispatch_tmp_dir),
        cmocka_unit_test(test_wm_download_dispatch_shared_dir),
        cmocka_unit_test(test_wm_download_dispatch_upgrade_subdir),
        cmocka_unit_test(test_wm_download_dispatch_dir_without_name),
        cmocka_unit_test(test_wm_download_dispatch_dir_prefix),
        cmocka_unit_test(test_wm_download_dispatch_bare_name),
        cmocka_unit_test(test_wm_download_dispatch_dot_name),
        cmocka_unit_test(test_wm_download_dispatch_download_subdir),
        cmocka_unit_test(test_wm_download_dispatch_download_nested_subdir),
        cmocka_unit_test(test_wm_download_dispatch_parent_folder),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
