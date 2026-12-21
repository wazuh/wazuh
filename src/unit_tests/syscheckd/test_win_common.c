/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <string.h>

#include "shared.h"
#include "rootcheck.h"

#include "../wrappers/common.h"
#include "../wrappers/windows/handleapi_wrappers.h"
#include "../wrappers/windows/winbase_wrappers.h"

rkconfig rootcheck;

#define TEST_PATH "C:\\test\\file"

/* Size of the stream header read by os_check_ads() */
#define STREAM_HEADER_SIZE ((DWORD)offsetof(WIN32_STREAM_ID, cStreamName))

/* Size, in bytes, of the stream name buffer in os_check_ads() */
#define STREAM_NAME_BUFFER_SIZE ((DWORD)((MAX_PATH + 36) * sizeof(WCHAR)))

/* Longest NTFS stream name: ":" + 255 characters + ":$DATA" */
#define LONGEST_NAME_CHARS (1 + 255 + 6)

static HANDLE test_handle = (HANDLE)0x1234;

/* Headers and names returned by the wrapped BackupRead(). They must
 * outlive the calls queued in each test. */
static WIN32_STREAM_ID headers[3];
static WCHAR name[(MAX_PATH + 36) + 8];

HANDLE __wrap_wCreateFile(LPCSTR lpFileName,
                          __attribute__((unused)) DWORD dwDesiredAccess,
                          __attribute__((unused)) DWORD dwShareMode,
                          __attribute__((unused)) LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                          __attribute__((unused)) DWORD dwCreationDisposition,
                          __attribute__((unused)) DWORD dwFlagsAndAttributes,
                          __attribute__((unused)) HANDLE hTemplateFile) {
    check_expected(lpFileName);
    return mock_type(HANDLE);
}

int __wrap_notify_rk(int rk_type, const char *msg) {
    check_expected(rk_type);
    check_expected(msg);
    return 0;
}

static void expect_wCreateFile_call(const char *path, HANDLE ret) {
    expect_string(__wrap_wCreateFile, lpFileName, path);
    will_return(__wrap_wCreateFile, ret);
}

static void expect_notify_rk_call(const char *msg) {
    expect_value(__wrap_notify_rk, rk_type, ALERT_ROOTKIT_FOUND);
    expect_string(__wrap_notify_rk, msg, msg);
}

/* Queue the read of a stream header */
static void expect_stream_header(WIN32_STREAM_ID *header, DWORD name_size, DWORD data_size) {
    memset(header, 0, sizeof(*header));
    header->dwStreamId = BACKUP_ALTERNATE_DATA;
    header->dwStreamNameSize = name_size;
    header->Size.LowPart = data_size;

    expect_BackupRead_call(STREAM_HEADER_SIZE, FALSE, header, STREAM_HEADER_SIZE, TRUE);
}

/* Queue the end of the enumeration: no more headers, context released and
 * file closed */
static void expect_end_of_streams(void) {
    expect_BackupRead_call(STREAM_HEADER_SIZE, FALSE, NULL, 0, TRUE);
    expect_BackupRead_call(0, TRUE, NULL, 0, TRUE);
    expect_CloseHandle_call(test_handle, TRUE);
}

/* Fill name with ":" + chars × 'A' + ":$DATA" and return its size in bytes */
static DWORD build_stream_name(size_t chars) {
    const WCHAR suffix[] = L":$DATA";
    size_t len = 0;

    name[len++] = L':';
    for (size_t i = 0; i < chars; i++) {
        name[len++] = L'A';
    }
    memcpy(name + len, suffix, sizeof(suffix) - sizeof(WCHAR));
    len += (sizeof(suffix) / sizeof(WCHAR)) - 1;

    return (DWORD)(len * sizeof(WCHAR));
}

/* Tests */

static void test_os_check_ads_open_error(void **state) {
    (void)state;

    expect_wCreateFile_call(TEST_PATH, INVALID_HANDLE_VALUE);

    assert_int_equal(os_check_ads(TEST_PATH), 0);
}

static void test_os_check_ads_no_streams(void **state) {
    (void)state;

    expect_wCreateFile_call(TEST_PATH, test_handle);
    expect_end_of_streams();

    assert_int_equal(os_check_ads(TEST_PATH), 0);
}

static void test_os_check_ads_unnamed_and_named_streams(void **state) {
    (void)state;
    const WCHAR stream[] = L":hidden:$DATA";
    const DWORD stream_size = sizeof(stream) - sizeof(WCHAR);

    expect_wCreateFile_call(TEST_PATH, test_handle);

    /* Main data stream: no name, no alert */
    expect_stream_header(&headers[0], 0, 100);
    expect_BackupRead_call(0, FALSE, NULL, 0, TRUE);
    expect_BackupSeek_call(100, TRUE);

    /* Named stream */
    expect_stream_header(&headers[1], stream_size, 1);
    expect_BackupRead_call(stream_size, FALSE, stream, stream_size, TRUE);
    expect_notify_rk_call("NTFS Alternate data stream found: '" TEST_PATH ":hidden'. Possible hidden content.");
    expect_BackupSeek_call(1, TRUE);

    expect_end_of_streams();

    assert_int_equal(os_check_ads(TEST_PATH), 0);
}

static void test_os_check_ads_longest_stream_name(void **state) {
    (void)state;
    const DWORD name_size = build_stream_name(255);

    assert_int_equal(name_size, LONGEST_NAME_CHARS * sizeof(WCHAR));

    expect_wCreateFile_call(TEST_PATH, test_handle);
    expect_stream_header(&headers[0], name_size, 1);
    expect_BackupRead_call(name_size, FALSE, name, name_size, TRUE);
    /* The name is longer than MAX_PATH: the report keeps the path */
    expect_notify_rk_call("NTFS Alternate data stream found: '" TEST_PATH "'. Possible hidden content.");
    expect_BackupSeek_call(1, TRUE);
    expect_end_of_streams();

    assert_int_equal(os_check_ads(TEST_PATH), 0);
}

static void test_os_check_ads_stream_name_buffer_size(void **state) {
    (void)state;
    /* A name that fills the buffer exactly is read */
    const DWORD name_size = build_stream_name((STREAM_NAME_BUFFER_SIZE / sizeof(WCHAR)) - 7);

    assert_int_equal(name_size, STREAM_NAME_BUFFER_SIZE);

    expect_wCreateFile_call(TEST_PATH, test_handle);
    expect_stream_header(&headers[0], name_size, 1);
    expect_BackupRead_call(name_size, FALSE, name, name_size, TRUE);
    expect_notify_rk_call("NTFS Alternate data stream found: '" TEST_PATH "'. Possible hidden content.");
    expect_BackupSeek_call(1, TRUE);
    expect_end_of_streams();

    assert_int_equal(os_check_ads(TEST_PATH), 0);
}

static void test_os_check_ads_stream_name_too_long(void **state) {
    (void)state;
    const DWORD name_size = STREAM_NAME_BUFFER_SIZE + sizeof(WCHAR);
    char msg[OS_SIZE_256];

    snprintf(msg, sizeof(msg), "Cannot check the alternate data streams of '" TEST_PATH "': "
             "stream name too long (%lu bytes).", (unsigned long)name_size);

    expect_wCreateFile_call(TEST_PATH, test_handle);
    expect_stream_header(&headers[0], name_size, 1);
    /* The name is not read, and the enumeration stops */
    expect_string(__wrap__mdebug1, formatted_msg, msg);
    expect_BackupRead_call(0, TRUE, NULL, 0, TRUE);
    expect_CloseHandle_call(test_handle, TRUE);

    assert_int_equal(os_check_ads(TEST_PATH), 0);
}

static void test_os_check_ads_stream_name_too_long_after_named_stream(void **state) {
    (void)state;
    const WCHAR stream[] = L":s:$DATA";
    const DWORD stream_size = sizeof(stream) - sizeof(WCHAR);
    const DWORD long_size = 0xFFFF;
    char msg[OS_SIZE_256];

    snprintf(msg, sizeof(msg), "Cannot check the alternate data streams of '" TEST_PATH "': "
             "stream name too long (%lu bytes).", (unsigned long)long_size);

    expect_wCreateFile_call(TEST_PATH, test_handle);

    expect_stream_header(&headers[0], stream_size, 1);
    expect_BackupRead_call(stream_size, FALSE, stream, stream_size, TRUE);
    expect_notify_rk_call("NTFS Alternate data stream found: '" TEST_PATH ":s'. Possible hidden content.");
    expect_BackupSeek_call(1, TRUE);

    expect_stream_header(&headers[1], long_size, 1);
    expect_string(__wrap__mdebug1, formatted_msg, msg);
    expect_BackupRead_call(0, TRUE, NULL, 0, TRUE);
    expect_CloseHandle_call(test_handle, TRUE);

    assert_int_equal(os_check_ads(TEST_PATH), 0);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_os_check_ads_open_error),
        cmocka_unit_test(test_os_check_ads_no_streams),
        cmocka_unit_test(test_os_check_ads_unnamed_and_named_streams),
        cmocka_unit_test(test_os_check_ads_longest_stream_name),
        cmocka_unit_test(test_os_check_ads_stream_name_buffer_size),
        cmocka_unit_test(test_os_check_ads_stream_name_too_long),
        cmocka_unit_test(test_os_check_ads_stream_name_too_long_after_named_stream),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
