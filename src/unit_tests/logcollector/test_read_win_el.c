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
#include <time.h>
#include <wchar.h>

#include "shared.h"
#include "logcollector.h"
#include "../wrappers/windows/eventlog_wrappers.h"

#define EVENT_TIME 1766375334
#define EVENT_HEADER "2025 Dec 22 03:48:54 WinEvtLog: "

/* Longest message that the reader sends */
#define MAX_MESSAGE (OS_MAXSTR - OS_LOG_HEADER - 2)

typedef struct _os_el {
    int time_of_last;
    char *name;

    EVENTLOGRECORD *er;
    HANDLE h;

    DWORD record;

} os_el;

extern void *vista_sec_id_hash;
extern void *dll_hash;

void readel(os_el *el, int printit);

static char records[OS_MAXSTR * 2];
static DWORD records_size;
static char sent[OS_MAXSTR + 1];
static int sent_count;

/* Wraps */

int __wrap_SendMSG(__attribute__((unused)) int queue, const char *message, const char *locmsg, char loc) {
    assert_string_equal(locmsg, "WinEvtLog");
    assert_int_equal(loc, LOCALFILE_MQ);
    snprintf(sent, sizeof(sent), "%s", message);
    sent_count++;
    return 0;
}

/* Setup / teardown */

static int setup_reader(__attribute__((unused)) void **state) {
    putenv("TZ=UTC0");
    tzset();

    records_size = 0;
    sent[0] = '\0';
    sent_count = 0;
    vista_sec_id_hash = OSHash_Create();
    dll_hash = OSHash_Create();
    return vista_sec_id_hash == NULL || dll_hash == NULL;
}

static int teardown_reader(__attribute__((unused)) void **state) {
    OSHash_SetFreeDataPointer(vista_sec_id_hash, free);
    OSHash_SetFreeDataPointer(dll_hash, free);
    OSHash_Free(vista_sec_id_hash);
    OSHash_Free(dll_hash);
    vista_sec_id_hash = NULL;
    dll_hash = NULL;
    return 0;
}

/* Helpers */

static void put(const void *data, size_t size) {
    assert_true(records_size + size <= sizeof(records));
    memcpy(records + records_size, data, size);
    records_size += size;
}

static void put_wide(const wchar_t *string) {
    put(string, (wcslen(string) + 1) * sizeof(wchar_t));
}

/* Appends a record as ReadEventLogW() returns it. The list of strings ends with NULL */
static void add_record(DWORD id, const wchar_t *source, const wchar_t *computer, bool with_sid, const wchar_t **strings) {
    const DWORD start = records_size;
    EVENTLOGRECORD record = {
        .EventID = id,
        .TimeGenerated = EVENT_TIME,
        .EventType = EVENTLOG_INFORMATION_TYPE,
    };

    put(&record, sizeof(record));
    put_wide(source);
    put_wide(computer);

    if (with_sid) {
        record.UserSidLength = sizeof(SID);
        record.UserSidOffset = records_size - start;
        put(&(SID) {.Revision = SID_REVISION}, sizeof(SID));
    }

    record.StringOffset = records_size - start;

    for (; *strings; strings++) {
        put_wide(*strings);
        record.NumStrings++;
    }

    while (records_size % sizeof(DWORD)) {
        put("", 1);
    }

    record.Length = records_size - start;
    memcpy(records + start, &record, sizeof(record));
}

static void read_records(char *log) {
    os_el el = {.name = log, .h = (HANDLE)1};

    expect_ReadEventLogW_records(records, records_size);
    readel(&el, 1);
}

/* Tests */

void test_readel_non_ascii_without_description(__attribute__((unused)) void **state) {
    add_record(1, L"origen ñ", L"equipo-é", false, (const wchar_t *[]) {L"sesión 登录 вход", L"second 😀", NULL});
    expect_eventlog_message_file(L"System\\CurrentControlSet\\Services\\EventLog\\Application\\origen ñ", NULL);

    read_records("Application");

    assert_int_equal(sent_count, 1);
    assert_string_equal(sent, EVENT_HEADER "Application: INFORMATION(1): origen ñ: (no user): no domain: equipo-é: "
                                           "sesión 登录 вход second 😀 ");
}

void test_readel_non_ascii_with_description(__attribute__((unused)) void **state) {
    add_record(7, L"src", L"host", true, (const wchar_t *[]) {L"登录", NULL});
    expect_eventlog_message_file(L"System\\CurrentControlSet\\Services\\EventLog\\Application\\src", L"C:\\é.dll");
    expect_eventlog_library(L"C:\\é.dll", L"Sesión:\t%1\r\nвход");
    expect_eventlog_LookupAccountSidW_call(L"josé", L"домен");

    read_records("Application");

    assert_int_equal(sent_count, 1);
    assert_string_equal(sent, EVENT_HEADER "Application: INFORMATION(7): src: josé: домен: host: Sesión: 登录  вход");
}

/* The second event takes the libraries from memory, and the list must not have changed */
void test_readel_several_libraries_cached(__attribute__((unused)) void **state) {
    const wchar_t *strings[] = {L"one", NULL};

    add_record(7, L"src", L"host", false, strings);
    add_record(7, L"src", L"host", false, strings);
    expect_eventlog_message_file(L"System\\CurrentControlSet\\Services\\EventLog\\System\\src", L"C:\\a.dll;C:\\b.dll");

    for (int i = 0; i < 2; i++) {
        /* An empty text has no message, so the reader goes on to the next library */
        expect_eventlog_library(L"C:\\a.dll", L"");
        expect_eventlog_library(L"C:\\b.dll", L"text %1");
    }

    read_records("System");

    assert_int_equal(sent_count, 2);
    assert_string_equal(sent, EVENT_HEADER "System: INFORMATION(7): src: (no user): no domain: host: text one");
}

/* The size of the registry value goes in bytes: this path has less than MAX_PATH characters, but takes more bytes */
void test_readel_long_library_path(__attribute__((unused)) void **state) {
    wchar_t path[201] = L"C:\\";

    wmemset(path + 3, L'a', 197);

    add_record(7, L"src", L"host", false, (const wchar_t *[]) {L"one", NULL});
    expect_eventlog_message_file(L"System\\CurrentControlSet\\Services\\EventLog\\System\\src", path);
    expect_eventlog_library(path, L"text %1");

    read_records("System");

    assert_int_equal(sent_count, 1);
    assert_string_equal(sent, EVENT_HEADER "System: INFORMATION(7): src: (no user): no domain: host: text one");
}

/* The text comes from vista_sec.txt, which is UTF-8, and the user from the strings of the event */
void test_readel_security(__attribute__((unused)) void **state) {
    OSHash_Add(vista_sec_id_hash, "4634", strdup("account’s logoff: %2"));
    add_record(4634, L"src", L"host", false, (const wchar_t *[]) {L"sid", L"josé", L"домен", NULL});

    read_records("Security");

    assert_int_equal(sent_count, 1);
    assert_string_equal(sent, EVENT_HEADER "Security: INFORMATION(4634): src: josé: домен: host: account’s logoff: josé");
}

void test_readel_ascii(__attribute__((unused)) void **state) {
    add_record(1, L"src", L"host", false, (const wchar_t *[]) {L"one", L"", L"two", NULL});
    add_record(2, L"src", L"host", false, (const wchar_t *[]) {NULL});
    expect_eventlog_message_file(L"System\\CurrentControlSet\\Services\\EventLog\\Application\\src", NULL);

    /* Only the last message is kept, so read them one at a time */
    const DWORD first = ((EVENTLOGRECORD *)records)->Length;
    const DWORD total = records_size;

    records_size = first;
    read_records("Application");
    assert_string_equal(sent, EVENT_HEADER "Application: INFORMATION(1): src: (no user): no domain: host: one  two ");

    memmove(records, records + first, total - first);
    records_size = total - first;
    read_records("Application");
    assert_string_equal(sent, EVENT_HEADER "Application: INFORMATION(2): src: (no user): no domain: host: (no message)");
    assert_int_equal(sent_count, 2);
}

/* In UTF-8 these strings are longer than the limit, which falls inside a character for some of the three offsets */
void test_readel_strings_cut_between_characters(void **state) {
    const size_t offset = (size_t)*state;
    const size_t limit = OS_MAXSTR - OS_SIZE_1024;
    static wchar_t text[OS_MAXSTR / 3 + 1];
    const wchar_t *strings[2000] = {text};
    const char *body;

    wmemset(text, L'登', OS_MAXSTR / 3);
    wmemset(text, L'a', offset);

    /* No string, not even its separator, may be written past the limit */
    for (size_t i = 1; i < 1999; i++) {
        strings[i] = L"";
    }

    add_record(1, L"src", L"host", false, strings);
    expect_eventlog_message_file(L"System\\CurrentControlSet\\Services\\EventLog\\Application\\src", NULL);

    read_records("Application");

    assert_int_equal(sent_count, 1);
    assert_true(w_utf8_valid(sent));
    body = strstr(sent, "host: ") + strlen("host: ");
    assert_in_range(strlen(body), limit - 3, limit);
    assert_non_null(strstr(body, "登 "));
}

/* A description can be longer than the strings */
void test_readel_message_cut_between_characters(void **state) {
    const size_t offset = (size_t)*state;
    static wchar_t text[OS_MAXSTR / 3 + 1];

    wmemset(text, L'登', OS_MAXSTR / 3);
    wmemset(text, L'a', offset);

    add_record(1, L"src", L"host", false, (const wchar_t *[]) {L"x", NULL});
    expect_eventlog_message_file(L"System\\CurrentControlSet\\Services\\EventLog\\Application\\src", L"a.dll");
    expect_eventlog_library(L"a.dll", text);

    read_records("Application");

    assert_int_equal(sent_count, 1);
    assert_true(w_utf8_valid(sent));
    assert_in_range(strlen(sent), MAX_MESSAGE - 2, MAX_MESSAGE);
}

#define reader_test(test) cmocka_unit_test_setup_teardown(test, setup_reader, teardown_reader)
#define reader_test_offset(test, offset) {#test "_" #offset, test, setup_reader, teardown_reader, (void *)offset}

int main(void) {
    const struct CMUnitTest tests[] = {
        reader_test(test_readel_non_ascii_without_description),
        reader_test(test_readel_non_ascii_with_description),
        reader_test(test_readel_several_libraries_cached),
        reader_test(test_readel_long_library_path),
        reader_test(test_readel_security),
        reader_test(test_readel_ascii),
        reader_test_offset(test_readel_strings_cut_between_characters, 0),
        reader_test_offset(test_readel_strings_cut_between_characters, 1),
        reader_test_offset(test_readel_strings_cut_between_characters, 2),
        reader_test_offset(test_readel_message_cut_between_characters, 0),
        reader_test_offset(test_readel_message_cut_between_characters, 1),
        reader_test_offset(test_readel_message_cut_between_characters, 2),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
