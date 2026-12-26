/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <windows.h>
#include <stdio.h>
#include <string.h>

/* Mock only message retrieval; exercise the real Windows UTF-16 conversion. */
static const WCHAR *message;
static DWORD message_length;

static DWORD mock_format_message(DWORD flags, LPCVOID source, DWORD code,
                                 DWORD language, LPWSTR buffer, DWORD capacity,
                                 va_list *arguments) {
    (void)flags;
    (void)source;
    (void)code;
    (void)language;
    (void)arguments;
    if (!message || message_length >= capacity) {
        return 0;
    }
    memcpy(buffer, message, message_length * sizeof(WCHAR));
    buffer[message_length] = 0;
    return message_length;
}

#define FormatMessageW mock_format_message
#include "../../wazuh_modules/wm_sca_winerror_utf8.h"
#undef FormatMessageW

static int check(const char *label, int condition) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", label);
        return 1;
    }
    return 0;
}

int main(void) {
    char out[128];
    int failures = 0;
    const WCHAR cyrillic[] = {0x0422, 0x0435, 0x0441, 0x0442};
    const WCHAR supplementary[] = {0xD83D, 0xDE00};
    const WCHAR invalid[] = {0xD800};

    message = cyrillic;
    message_length = sizeof(cyrillic) / sizeof(cyrillic[0]);
    wm_sca_winerror_utf8(ERROR_ACCESS_DENIED, out, sizeof(out));
    failures += check("Cyrillic exact UTF-8", strcmp(out, "\xD0\xA2\xD0\xB5\xD1\x81\xD1\x82") == 0);

    message = supplementary;
    message_length = sizeof(supplementary) / sizeof(supplementary[0]);
    wm_sca_winerror_utf8(ERROR_ACCESS_DENIED, out, sizeof(out));
    failures += check("Supplementary character", strcmp(out, "\xF0\x9F\x98\x80") == 0);

    message = invalid;
    message_length = sizeof(invalid) / sizeof(invalid[0]);
    wm_sca_winerror_utf8(ERROR_ACCESS_DENIED, out, sizeof(out));
    failures += check("Invalid UTF-16 fallback", strcmp(out, "Win32 error 5 (message unavailable)") == 0);

    message = NULL;
    wm_sca_winerror_utf8(ERROR_FILE_NOT_FOUND, out, sizeof(out));
    failures += check("Format failure preserves code", strcmp(out, "Win32 error 2 (message unavailable)") == 0);

    message = cyrillic;
    message_length = sizeof(cyrillic) / sizeof(cyrillic[0]);
    memset(out, 'X', sizeof(out));
    wm_sca_winerror_utf8(ERROR_ACCESS_DENIED, out, 9);
    failures += check("Exact fit", strcmp(out, "\xD0\xA2\xD0\xB5\xD1\x81\xD1\x82") == 0 && out[9] == 'X');
    memset(out, 'X', sizeof(out));
    wm_sca_winerror_utf8(ERROR_ACCESS_DENIED, out, 8);
    failures += check("Too small remains bounded", memcmp(out, "Win32 e", 7) == 0 && out[7] == '\0' && out[8] == 'X');
    out[0] = 'X';
    wm_sca_winerror_utf8(ERROR_ACCESS_DENIED, out, 0);
    failures += check("Zero capacity", out[0] == 'X');

    return failures ? 1 : 0;
}
