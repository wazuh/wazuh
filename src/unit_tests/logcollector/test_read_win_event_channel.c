/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#include "shared.h"

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>

#include <stdint.h>
#include <sec_api/stdlib_s.h>
#include <winerror.h>
#include <winevt.h>

#include "../wrappers/libc/stdio_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/windows/errhandlingapi_wrappers.h"

#define TEST_EVENT        ((EVT_HANDLE) 1)
#define TEST_BOOKMARK     ((EVT_HANDLE) 2)
#define TEST_SUBSCRIPTION ((EVT_HANDLE) 3)

typedef struct test_struct {
    EVT_HANDLE evt;
    LPCWSTR provider_name;
    const char *message;
} test_struct_t;

/* Same layout as in read_win_event_channel.c */
typedef struct _os_channel {
    char *evt_log;
    char *bookmark_name;
    char bookmark_enabled;
    char bookmark_filename[OS_MAXSTR];
    char bookmark_tmp_filename[OS_MAXSTR];
    char *query;
    int reconnect_time;
    EVT_HANDLE subscription;
} os_channel;

static FILE test_file;

char *get_message(EVT_HANDLE evt, LPCWSTR provider_name, DWORD flags);
EVT_HANDLE read_bookmark(os_channel *channel);
int update_bookmark(EVT_HANDLE evt, os_channel *channel);
int win_start_event_channel(char *evt_log, char future, char *query, int reconnect_time);

/* Setup & Teardown */

static int test_setup(void ** state) {
    test_struct_t *init_data = NULL;

    os_calloc(1, sizeof(test_struct_t), init_data);
    init_data->evt = NULL;
    init_data->provider_name = L"provider_name";
    init_data->message = "Test_Message";
    *state = init_data;

    test_mode = 1;
    return 0;
}

static int test_teardown(void ** state) {
    test_struct_t *data = (test_struct_t*)*state;

    os_free(data);

    test_mode = 0;
    return 0;
}

static int bookmark_setup(void ** state) {
    os_channel *channel = NULL;

    os_calloc(1, sizeof(os_channel), channel);
    channel->evt_log = "Application";
    channel->bookmark_enabled = 1;
    snprintf(channel->bookmark_filename, OS_MAXSTR, "bookmarks/Application");
    snprintf(channel->bookmark_tmp_filename, OS_MAXSTR, "bookmarks/Application.tmp");
    *state = channel;

    test_mode = 1;
    return 0;
}

static int bookmark_teardown(void ** state) {
    os_free(*state);

    test_mode = 0;
    return 0;
}

/* Expect calls */

static void expect_EvtRender_bookmark(DWORD buffer_size, int ret) {
    expect_value(wrap_EvtRender, Context, NULL);
    expect_value(wrap_EvtRender, Fragment, TEST_BOOKMARK);
    expect_value(wrap_EvtRender, Flags, EvtRenderBookmark);
    expect_value(wrap_EvtRender, BufferSize, buffer_size);
    will_return(wrap_EvtRender, NULL);
    will_return(wrap_EvtRender, 8);
    will_return(wrap_EvtRender, 0);
    will_return(wrap_EvtRender, ret);
}

/* Everything that update_bookmark() does before it opens a file */
static void expect_bookmark_rendered(void) {
    will_return(wrap_EvtCreateBookmark, TEST_BOOKMARK);
    expect_value(wrap_EvtUpdateBookmark, Bookmark, TEST_BOOKMARK);
    expect_value(wrap_EvtUpdateBookmark, Event, TEST_EVENT);
    will_return(wrap_EvtUpdateBookmark, TRUE);
    expect_EvtRender_bookmark(0, FALSE);
    expect_GetLastError_call(ERROR_INSUFFICIENT_BUFFER);
    expect_EvtRender_bookmark(8, TRUE);
}

static void expect_MoveFileEx_bookmark(BOOL ret) {
    expect_string(__wrap_utf8_MoveFileEx, old_name, "bookmarks/Application.tmp");
    expect_string(__wrap_utf8_MoveFileEx, new_name, "bookmarks/Application");
    expect_value(__wrap_utf8_MoveFileEx, flags, MOVEFILE_REPLACE_EXISTING);
    will_return(__wrap_utf8_MoveFileEx, ret);
}

static void expect_EvtSubscribe(EVT_HANDLE bookmark, DWORD flags, EVT_HANDLE ret) {
    expect_value(wrap_EvtSubscribe, Session, NULL);
    expect_value(wrap_EvtSubscribe, SignalEvent, NULL);
    expect_any(wrap_EvtSubscribe, ChannelPath);
    expect_value(wrap_EvtSubscribe, Query, NULL);
    expect_value(wrap_EvtSubscribe, Bookmark, bookmark);
    expect_any(wrap_EvtSubscribe, Context);
    expect_any(wrap_EvtSubscribe, Callback);
    expect_value(wrap_EvtSubscribe, Flags, flags);
    will_return(wrap_EvtSubscribe, ret);
}

static void expect_bookmark_file(const char *content, size_t size) {
    expect_wfopen("bookmarks/Application", "r", &test_file);
    expect_fread((char *) content, size);
    expect_fclose(&test_file, 0);
}

/* Wraps */

/* Tests */

void test_get_message_get_publisher_fail(void ** state) {
    test_struct_t *data  = (test_struct_t *)*state;

    expect_value(wrap_EvtOpenPublisherMetadata, Session, NULL);
    expect_string(wrap_EvtOpenPublisherMetadata, PublisherId, data->provider_name);
    expect_value(wrap_EvtOpenPublisherMetadata, LogFilePath, NULL);
    expect_value(wrap_EvtOpenPublisherMetadata, Locale, 0);
    expect_value(wrap_EvtOpenPublisherMetadata, Flags, 0);
    will_return(wrap_EvtOpenPublisherMetadata, NULL);

    will_return(wrap_GetLastError, ERROR_FILE_NOT_FOUND);
    will_return(wrap_FormatMessage, "File not found.");
    expect_string(__wrap__mdebug1, formatted_msg, "Could not EvtOpenPublisherMetadata() with flags (1) which returned (2): File not found.");

    assert_null(get_message(data->evt, data->provider_name, EvtFormatMessageEvent));
}

void test_get_message_result_true(void ** state) {
    test_struct_t *data  = (test_struct_t *)*state;

    expect_value(wrap_EvtOpenPublisherMetadata, Session, NULL);
    expect_string(wrap_EvtOpenPublisherMetadata, PublisherId, data->provider_name);
    expect_value(wrap_EvtOpenPublisherMetadata, LogFilePath, NULL);
    expect_value(wrap_EvtOpenPublisherMetadata, Locale, 0);
    expect_value(wrap_EvtOpenPublisherMetadata, Flags, 0);
    will_return(wrap_EvtOpenPublisherMetadata, 1);

    will_return(wrap_EvtFormatMessage, strlen(data->message));
    will_return(wrap_EvtFormatMessage, TRUE);
    expect_string(__wrap__merror, formatted_msg, "Could not EvtFormatMessage() to determine buffer size with flags (1): unexpected result");

    will_return(wrap_EvtClose, TRUE);

    assert_null(get_message(data->evt, data->provider_name, EvtFormatMessageEvent));
}

void test_get_message_not_found(void ** state) {
    test_struct_t *data  = (test_struct_t *)*state;

    expect_value(wrap_EvtOpenPublisherMetadata, Session, NULL);
    expect_string(wrap_EvtOpenPublisherMetadata, PublisherId, data->provider_name);
    expect_value(wrap_EvtOpenPublisherMetadata, LogFilePath, NULL);
    expect_value(wrap_EvtOpenPublisherMetadata, Locale, 0);
    expect_value(wrap_EvtOpenPublisherMetadata, Flags, 0);
    will_return(wrap_EvtOpenPublisherMetadata, 1);

    will_return(wrap_EvtFormatMessage, strlen(data->message));
    will_return(wrap_EvtFormatMessage, FALSE);
    will_return(wrap_GetLastError, ERROR_EVT_MESSAGE_NOT_FOUND);
    expect_string(__wrap__mdebug1, formatted_msg, "Could not EvtFormatMessage() to determine buffer size with flags (1) which returned (15027)");

    will_return(wrap_EvtClose, TRUE);

    assert_null(get_message(data->evt, data->provider_name, EvtFormatMessageEvent));
}

void test_get_message_locale_not_found(void ** state) {
    test_struct_t *data  = (test_struct_t *)*state;

    expect_value(wrap_EvtOpenPublisherMetadata, Session, NULL);
    expect_string(wrap_EvtOpenPublisherMetadata, PublisherId, data->provider_name);
    expect_value(wrap_EvtOpenPublisherMetadata, LogFilePath, NULL);
    expect_value(wrap_EvtOpenPublisherMetadata, Locale, 0);
    expect_value(wrap_EvtOpenPublisherMetadata, Flags, 0);
    will_return(wrap_EvtOpenPublisherMetadata, 1);

    will_return(wrap_EvtFormatMessage, strlen(data->message));
    will_return(wrap_EvtFormatMessage, FALSE);
    will_return(wrap_GetLastError, ERROR_EVT_MESSAGE_LOCALE_NOT_FOUND);
    expect_string(__wrap__mdebug1, formatted_msg, "Could not EvtFormatMessage() to determine buffer size with flags (1) which returned (15033)");

    will_return(wrap_EvtClose, TRUE);

    assert_null(get_message(data->evt, data->provider_name, EvtFormatMessageEvent));
}

void test_get_message_error(void ** state) {
    test_struct_t *data  = (test_struct_t *)*state;

    expect_value(wrap_EvtOpenPublisherMetadata, Session, NULL);
    expect_string(wrap_EvtOpenPublisherMetadata, PublisherId, data->provider_name);
    expect_value(wrap_EvtOpenPublisherMetadata, LogFilePath, NULL);
    expect_value(wrap_EvtOpenPublisherMetadata, Locale, 0);
    expect_value(wrap_EvtOpenPublisherMetadata, Flags, 0);
    will_return(wrap_EvtOpenPublisherMetadata, 1);

    will_return(wrap_EvtFormatMessage, strlen(data->message));
    will_return(wrap_EvtFormatMessage, FALSE);
    will_return(wrap_GetLastError, 0);
    expect_string(__wrap__merror, formatted_msg, "Could not EvtFormatMessage() to determine buffer size with flags (1) which returned (0)");

    will_return(wrap_EvtClose, TRUE);

    assert_null(get_message(data->evt, data->provider_name, EvtFormatMessageEvent));
}

void test_get_message_format_fail(void ** state) {
    test_struct_t *data  = (test_struct_t *)*state;

    expect_value(wrap_EvtOpenPublisherMetadata, Session, NULL);
    expect_string(wrap_EvtOpenPublisherMetadata, PublisherId, data->provider_name);
    expect_value(wrap_EvtOpenPublisherMetadata, LogFilePath, NULL);
    expect_value(wrap_EvtOpenPublisherMetadata, Locale, 0);
    expect_value(wrap_EvtOpenPublisherMetadata, Flags, 0);
    will_return(wrap_EvtOpenPublisherMetadata, 1);

    will_return(wrap_EvtFormatMessage, strlen(data->message));
    will_return(wrap_EvtFormatMessage, FALSE);
    will_return(wrap_GetLastError, ERROR_INSUFFICIENT_BUFFER);

    will_return(wrap_EvtFormatMessage, data->message);
    will_return(wrap_EvtFormatMessage, FALSE);
    will_return(wrap_GetLastError, ERROR_INSUFFICIENT_BUFFER);
    expect_string(__wrap__merror, formatted_msg, "Could not EvtFormatMessage() with flags (1) which returned (122)");

    will_return(wrap_EvtClose, TRUE);

    assert_null(get_message(data->evt, data->provider_name, EvtFormatMessageEvent));
}

void test_get_message_convert_string_fail(void ** state) {
    test_struct_t *data  = (test_struct_t *)*state;

    expect_value(wrap_EvtOpenPublisherMetadata, Session, NULL);
    expect_string(wrap_EvtOpenPublisherMetadata, PublisherId, data->provider_name);
    expect_value(wrap_EvtOpenPublisherMetadata, LogFilePath, NULL);
    expect_value(wrap_EvtOpenPublisherMetadata, Locale, 0);
    expect_value(wrap_EvtOpenPublisherMetadata, Flags, 0);
    will_return(wrap_EvtOpenPublisherMetadata, 1);

    will_return(wrap_EvtFormatMessage, strlen(data->message));
    will_return(wrap_EvtFormatMessage, FALSE);
    will_return(wrap_GetLastError, ERROR_INSUFFICIENT_BUFFER);

    will_return(wrap_EvtFormatMessage, data->message);
    will_return(wrap_EvtFormatMessage, TRUE);

    expect_string(__wrap_convert_windows_string, string, "Test_Message");
    will_return(__wrap_convert_windows_string, NULL);

    will_return(wrap_EvtClose, TRUE);

    assert_null(get_message(data->evt, data->provider_name, EvtFormatMessageEvent));
}

void test_get_message_success(void ** state) {
    test_struct_t *data  = (test_struct_t *)*state;

    expect_value(wrap_EvtOpenPublisherMetadata, Session, NULL);
    expect_string(wrap_EvtOpenPublisherMetadata, PublisherId, data->provider_name);
    expect_value(wrap_EvtOpenPublisherMetadata, LogFilePath, NULL);
    expect_value(wrap_EvtOpenPublisherMetadata, Locale, 0);
    expect_value(wrap_EvtOpenPublisherMetadata, Flags, 0);
    will_return(wrap_EvtOpenPublisherMetadata, 1);

    will_return(wrap_EvtFormatMessage, strlen(data->message));
    will_return(wrap_EvtFormatMessage, FALSE);
    will_return(wrap_GetLastError, ERROR_INSUFFICIENT_BUFFER);

    will_return(wrap_EvtFormatMessage, data->message);
    will_return(wrap_EvtFormatMessage, TRUE);

    expect_string(__wrap_convert_windows_string, string, "Test_Message");
    will_return(__wrap_convert_windows_string, "Test_Message");

    will_return(wrap_EvtClose, TRUE);

    assert_non_null(get_message(data->evt, data->provider_name, EvtFormatMessageEvent));
}

void test_update_bookmark_success(void ** state) {
    expect_bookmark_rendered();
    expect_wfopen("bookmarks/Application.tmp", "w", &test_file);
    will_return(__wrap_fwrite, 8);
    expect_fclose(&test_file, 0);
    expect_MoveFileEx_bookmark(TRUE);
    will_return(wrap_EvtClose, TRUE);

    assert_int_equal(update_bookmark(TEST_EVENT, *state), 1);
}

void test_update_bookmark_open_fail(void ** state) {
    expect_bookmark_rendered();
    expect_wfopen("bookmarks/Application.tmp", "w", NULL);
    errno = EACCES;
    expect_string(__wrap__mwarn, formatted_msg, "Could not wfopen() bookmark (bookmarks/Application.tmp) for (Application) which returned [(13)-(Permission denied)]");
    will_return(wrap_EvtClose, TRUE);

    assert_int_equal(update_bookmark(TEST_EVENT, *state), 0);
}

/* The bookmark must not be replaced by an incomplete file */
void test_update_bookmark_write_fail(void ** state) {
    expect_bookmark_rendered();
    expect_wfopen("bookmarks/Application.tmp", "w", &test_file);
    will_return(__wrap_fwrite, 4);
    errno = ENOSPC;
    expect_string(__wrap__merror, formatted_msg, "Could not fwrite() to bookmark (bookmarks/Application.tmp) for (Application) which returned [(28)-(No space left on device)]");
    will_return(wrap_EvtClose, TRUE);
    expect_fclose(&test_file, 0);

    assert_int_equal(update_bookmark(TEST_EVENT, *state), 0);
}

void test_update_bookmark_close_fail(void ** state) {
    expect_bookmark_rendered();
    expect_wfopen("bookmarks/Application.tmp", "w", &test_file);
    will_return(__wrap_fwrite, 8);
    expect_fclose(&test_file, EOF);
    errno = ENOSPC;
    expect_string(__wrap__merror, formatted_msg, "Could not fclose() bookmark (bookmarks/Application.tmp) for (Application) which returned [(28)-(No space left on device)]");
    will_return(wrap_EvtClose, TRUE);

    assert_int_equal(update_bookmark(TEST_EVENT, *state), 0);
}

/* Another process has the bookmark open and shares deletion */
void test_update_bookmark_move_denied(void ** state) {
    expect_bookmark_rendered();
    expect_wfopen("bookmarks/Application.tmp", "w", &test_file);
    will_return(__wrap_fwrite, 8);
    expect_fclose(&test_file, 0);
    expect_MoveFileEx_bookmark(FALSE);
    expect_rename_ex("bookmarks/Application.tmp", "bookmarks/Application", 0);
    will_return(wrap_EvtClose, TRUE);

    assert_int_equal(update_bookmark(TEST_EVENT, *state), 1);
}

void test_update_bookmark_replace_fail(void ** state) {
    expect_bookmark_rendered();
    expect_wfopen("bookmarks/Application.tmp", "w", &test_file);
    will_return(__wrap_fwrite, 8);
    expect_fclose(&test_file, 0);
    expect_MoveFileEx_bookmark(FALSE);
    expect_rename_ex("bookmarks/Application.tmp", "bookmarks/Application", -1);
    expect_GetLastError_call(ERROR_SHARING_VIOLATION);
    expect_string(__wrap__mwarn, formatted_msg, "Could not replace the bookmark (bookmarks/Application) for (Application) which returned (32)");
    will_return(wrap_EvtClose, TRUE);

    assert_int_equal(update_bookmark(TEST_EVENT, *state), 0);
}

void test_read_bookmark_success(void ** state) {
    expect_bookmark_file("bookmark", 4);
    will_return(wrap_EvtCreateBookmark, TEST_BOOKMARK);

    assert_ptr_equal(read_bookmark(*state), TEST_BOOKMARK);
}

/* A channel without a bookmark is read for the first time, which is not worth a warning */
void test_read_bookmark_missing(void ** state) {
    expect_wfopen("bookmarks/Application", "r", NULL);
    errno = ENOENT;

    assert_null(read_bookmark(*state));
}

void test_read_bookmark_empty(void ** state) {
    expect_bookmark_file("", 0);
    expect_string(__wrap__mwarn, formatted_msg, "The bookmark (bookmarks/Application) for (Application) is empty. Only new events will be collected.");

    assert_null(read_bookmark(*state));
}

void test_start_event_channel_from_bookmark(__attribute__((unused)) void ** state) {
    expect_bookmark_file("bookmark", 4);
    will_return(wrap_EvtCreateBookmark, TEST_BOOKMARK);
    expect_EvtSubscribe(TEST_BOOKMARK, EvtSubscribeStartAfterBookmark, TEST_SUBSCRIPTION);
    will_return(wrap_EvtClose, TRUE);

    assert_int_equal(win_start_event_channel("Application", 0, NULL, 5), 0);
}

void test_start_event_channel_bookmark_refused(__attribute__((unused)) void ** state) {
    expect_bookmark_file("bookmark", 4);
    will_return(wrap_EvtCreateBookmark, TEST_BOOKMARK);
    expect_EvtSubscribe(TEST_BOOKMARK, EvtSubscribeStartAfterBookmark, NULL);
    expect_GetLastError_call(ERROR_EVT_QUERY_RESULT_STALE);
    expect_EvtSubscribe(NULL, EvtSubscribeToFutureEvents, TEST_SUBSCRIPTION);
    expect_string(__wrap__mwarn, formatted_msg, "Could not EvtSubscribe() with the bookmark (bookmarks/Application) for (Application) which returned (15011). Only new events will be collected.");
    will_return(wrap_EvtClose, TRUE);

    assert_int_equal(win_start_event_channel("Application", 0, NULL, 5), 0);
}

/* While the event log service is down this is retried every few seconds, so it must not log */
void test_start_event_channel_service_down(__attribute__((unused)) void ** state) {
    expect_bookmark_file("bookmark", 4);
    will_return(wrap_EvtCreateBookmark, TEST_BOOKMARK);
    expect_EvtSubscribe(TEST_BOOKMARK, EvtSubscribeStartAfterBookmark, NULL);
    expect_GetLastError_call(RPC_S_SERVER_UNAVAILABLE);
    expect_EvtSubscribe(NULL, EvtSubscribeToFutureEvents, NULL);
    expect_GetLastError_call(RPC_S_SERVER_UNAVAILABLE);
    will_return(wrap_EvtClose, TRUE);

    assert_int_equal(win_start_event_channel("Application", 0, NULL, 5), -1);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_get_message_get_publisher_fail, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_result_true, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_not_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_locale_not_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_error, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_format_fail, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_convert_string_fail, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_success, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_update_bookmark_success, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_update_bookmark_open_fail, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_update_bookmark_write_fail, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_update_bookmark_close_fail, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_update_bookmark_move_denied, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_update_bookmark_replace_fail, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_read_bookmark_success, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_read_bookmark_missing, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_read_bookmark_empty, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_start_event_channel_from_bookmark, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_start_event_channel_bookmark_refused, bookmark_setup, bookmark_teardown),
        cmocka_unit_test_setup_teardown(test_start_event_channel_service_down, bookmark_setup, bookmark_teardown)
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
