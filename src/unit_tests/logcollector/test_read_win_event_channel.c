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
#include "../wrappers/wazuh/shared/utf8_winapi_wrapper_wrappers.h"

#define MEMBER_SID "<Data Name='MemberSid'>S-1-5-18</Data>"
#define MISSING_NAME "<Data Name='MemberName'>-</Data>"
#define EVENT(fields) "<Event><EventData>" fields "</EventData></Event>"

typedef struct test_struct {
    EVT_HANDLE evt;
    LPCWSTR provider_name;
    const char *message;
} test_struct_t;

char *get_message(EVT_HANDLE evt, LPCWSTR provider_name, DWORD flags);
char *format_channel_event(cJSON *metadata, const char *channel, const char *xml);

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

/* Wraps */

/* Tests */

static void check_event(const char *channel, const char *xml, const char *expected, const char *publisher_message) {
    cJSON *metadata = cJSON_CreateObject();
    if (publisher_message) {
        assert_non_null(cJSON_AddStringToObject(metadata, "Message", publisher_message));
    }
    char *wire = format_channel_event(metadata, channel, xml);
    assert_non_null(wire);
    cJSON *json = cJSON_Parse(wire);
    assert_non_null(json);
    assert_string_equal(cJSON_GetObjectItem(json, "Event")->valuestring, expected);
    cJSON *message = cJSON_GetObjectItem(json, "Message");
    if (publisher_message) {
        assert_non_null(message);
        assert_string_equal(message->valuestring, publisher_message);
    } else {
        assert_null(message);
    }
    cJSON_Delete(json);
    os_free(wire);
    cJSON_Delete(metadata);
}

static void test_ineligible_events(void **state) {
    (void)state;
    const char *events[] = {
        EVENT(MEMBER_SID), EVENT(MISSING_NAME),
        EVENT("<Data Name='MemberName'>/existing</Data>" MEMBER_SID),
        EVENT(MISSING_NAME "<Data Name='MemberSid'/>"),
        EVENT(MISSING_NAME "<Data Name='MemberSid'>-</Data>"),
        EVENT(MISSING_NAME "<Data Name='MemberSid'>S-invalid</Data>"),
        EVENT(MISSING_NAME MISSING_NAME MEMBER_SID), EVENT(MEMBER_SID MISSING_NAME MEMBER_SID),
        EVENT("<Data Other=\" Name='MemberName' \">-</Data>" MEMBER_SID),
        EVENT("<Data Name='MemberName'>-" MEMBER_SID),
        "<Event><EventData>" MISSING_NAME "</EventData><UserData>" MEMBER_SID "</UserData></Event>",
        "<Event><UserData>" EVENT(MISSING_NAME MEMBER_SID) "</UserData></Event>",
    };
    for (size_t i = 0; i < sizeof(events) / sizeof(*events); ++i) {
        check_event("Security", events[i], events[i], NULL);
    }
    const char *event = EVENT(MISSING_NAME MEMBER_SID);
    check_event("ForwardedEvents", event, event, "Original publisher message");
}

static void test_member_lookup_failure(void **state) {
    (void)state;
    const char *event = EVENT(MISSING_NAME MEMBER_SID);
    expect_utf8_LookupAccountSid_call(NULL, NULL, FALSE);
    check_event("Security", event, event, NULL);
    expect_utf8_LookupAccountSid_call(NULL, strdup("DOMAIN"), TRUE);
    check_event("Security", event, event, NULL);
    expect_utf8_LookupAccountSid_call(strdup("alice"), NULL, TRUE);
    check_event("Security", event, event, NULL);
    expect_utf8_LookupAccountSid_call(strdup(""), strdup("DOMAIN"), TRUE);
    check_event("Security", event, event, NULL);
    expect_utf8_LookupAccountSid_call(strdup("bad\x01"), strdup("DOMAIN"), TRUE);
    check_event("Security", event, event, NULL);
}

static void test_resolved_member_name(void **state) {
    (void)state;
    expect_utf8_LookupAccountSid_call(strdup("alice"), strdup(""), TRUE);
    check_event("security", EVENT("<Data Name='MemberName'></Data>" MEMBER_SID),
                EVENT("<Data Name='MemberName'>alice</Data>" MEMBER_SID), NULL);

    const char *prefix = "<Event><System><EventID>4732</EventID></System><EventData Name='GroupChange'>"
                         MEMBER_SID "<Data Name='Optional'/> <Data Other='a>b' Name = \"MemberName\" ";
    char xml[512], expected[512];
    snprintf(xml, sizeof(xml), "%s/></EventData></Event>", prefix);
    snprintf(expected, sizeof(expected), "%s>D&amp;\\A&lt;\xc3\xa9&gt;</Data></EventData></Event>", prefix);
    expect_utf8_LookupAccountSid_call(strdup("A<\xc3\xa9>"), strdup("D&"), TRUE);
    check_event("Security", xml, expected, "Original \"message\"\r\n");
}

static void test_serialized_queue_boundary(void **state) {
    (void)state;
    const char *input = EVENT(MISSING_NAME MEMBER_SID);
    const char *resolved = EVENT("<Data Name='MemberName'>D\\a&amp;b</Data>" MEMBER_SID);
    /* The JSON contains two backslashes for the single domain separator. */
    const size_t base = strlen("{\"Message\":\"\",\"Event\":\"\"}") + strlen(resolved) + 1;
    const size_t limit = OS_MAXSTR - sizeof("f:EventChannel:");
    char *message = malloc(limit - base + 2);
    assert_non_null(message);
    for (size_t extra = 0; extra <= 1; ++extra) {
        size_t padding = limit - base + extra;
        memset(message, 'p', padding);
        message[padding] = '\0';
        expect_utf8_LookupAccountSid_call(strdup("a&b"), strdup("D"), TRUE);
        check_event("Security", input, extra ? input : resolved, message);
    }
    free(message);
}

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

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_ineligible_events),
        cmocka_unit_test(test_member_lookup_failure),
        cmocka_unit_test(test_resolved_member_name),
        cmocka_unit_test(test_serialized_queue_boundary),
        cmocka_unit_test_setup_teardown(test_get_message_get_publisher_fail, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_result_true, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_not_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_locale_not_found, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_error, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_format_fail, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_convert_string_fail, test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_get_message_success, test_setup, test_teardown)
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
