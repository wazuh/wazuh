/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "eventlog_wrappers.h"
#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>
#include <string.h>
#include <wchar.h>
#include <cmocka.h>

/* The real function is called below */
#undef FormatMessageW

#define wide_size(string) ((wcslen(string) + 1) * sizeof(wchar_t))

WINBOOL wrap_ReadEventLogW(__UNUSED_PARAM(HANDLE hEventLog),
                           __UNUSED_PARAM(DWORD dwReadFlags),
                           __UNUSED_PARAM(DWORD dwRecordOffset),
                           LPVOID lpBuffer,
                           DWORD nNumberOfBytesToRead,
                           DWORD *pnBytesRead,
                           __UNUSED_PARAM(DWORD *pnMinNumberOfBytesNeeded)) {
    const void *records = mock_ptr_type(const void *);

    if (records == NULL) {
        return FALSE;
    }

    *pnBytesRead = mock_type(DWORD);
    assert_true(*pnBytesRead <= nNumberOfBytesToRead);
    memcpy(lpBuffer, records, *pnBytesRead);
    return TRUE;
}

void expect_ReadEventLogW_records(const void *records, DWORD size) {
    will_return(wrap_ReadEventLogW, records);
    will_return(wrap_ReadEventLogW, size);
    will_return(wrap_ReadEventLogW, NULL);
    expect_GetLastError_call(ERROR_HANDLE_EOF);
}

WINBOOL wrap_eventlog_LookupAccountSidW(__UNUSED_PARAM(LPCWSTR lpSystemName),
                                        __UNUSED_PARAM(PSID Sid),
                                        LPWSTR Name,
                                        LPDWORD cchName,
                                        LPWSTR ReferencedDomainName,
                                        LPDWORD cchReferencedDomainName,
                                        __UNUSED_PARAM(PSID_NAME_USE peUse)) {
    const wchar_t *name = mock_ptr_type(const wchar_t *);
    const wchar_t *domain = mock_ptr_type(const wchar_t *);

    assert_true(wcslen(name) < *cchName);
    assert_true(wcslen(domain) < *cchReferencedDomainName);
    wcscpy(Name, name);
    wcscpy(ReferencedDomainName, domain);
    return TRUE;
}

void expect_eventlog_LookupAccountSidW_call(const wchar_t *name, const wchar_t *domain) {
    will_return(wrap_eventlog_LookupAccountSidW, name);
    will_return(wrap_eventlog_LookupAccountSidW, domain);
}

LONG wrap_eventlog_RegOpenKeyExW(__UNUSED_PARAM(HKEY hKey),
                                 LPCWSTR lpSubKey,
                                 __UNUSED_PARAM(DWORD ulOptions),
                                 __UNUSED_PARAM(REGSAM samDesired),
                                 PHKEY phkResult) {
    const wchar_t *sub_key = mock_ptr_type(const wchar_t *);

    assert_memory_equal(lpSubKey, sub_key, wide_size(sub_key));
    *phkResult = (HKEY)1;
    return mock_type(LONG);
}

LONG wrap_eventlog_RegQueryValueExW(__UNUSED_PARAM(HKEY hKey),
                                    LPCWSTR lpValueName,
                                    __UNUSED_PARAM(LPDWORD lpReserved),
                                    __UNUSED_PARAM(LPDWORD lpType),
                                    LPBYTE lpData,
                                    LPDWORD lpcbData) {
    const wchar_t *message_file = mock_ptr_type(const wchar_t *);

    assert_memory_equal(lpValueName, L"EventMessageFile", sizeof(L"EventMessageFile"));

    if (*lpcbData < wide_size(message_file)) {
        return ERROR_MORE_DATA;
    }

    *lpcbData = wide_size(message_file);
    memcpy(lpData, message_file, *lpcbData);
    return ERROR_SUCCESS;
}

LONG wrap_eventlog_RegCloseKey(__UNUSED_PARAM(HKEY hKey)) {
    return ERROR_SUCCESS;
}

void expect_eventlog_message_file(const wchar_t *sub_key, const wchar_t *message_file) {
    will_return(wrap_eventlog_RegOpenKeyExW, sub_key);
    will_return(wrap_eventlog_RegOpenKeyExW, message_file ? ERROR_SUCCESS : ERROR_FILE_NOT_FOUND);

    if (message_file) {
        will_return(wrap_eventlog_RegQueryValueExW, message_file);
    }
}

HMODULE wrap_eventlog_LoadLibraryExW(LPCWSTR lpLibFileName,
                                     __UNUSED_PARAM(HANDLE hFile),
                                     __UNUSED_PARAM(DWORD dwFlags)) {
    const wchar_t *path = mock_ptr_type(const wchar_t *);

    assert_memory_equal(lpLibFileName, path, wide_size(path));
    return (HMODULE)1;
}

WINBOOL wrap_eventlog_FreeLibrary(__UNUSED_PARAM(HMODULE hLibModule)) {
    return TRUE;
}

DWORD wrap_eventlog_FormatMessageW(DWORD dwFlags,
                                   LPCVOID lpSource,
                                   DWORD dwMessageId,
                                   DWORD dwLanguageId,
                                   LPWSTR lpBuffer,
                                   DWORD nSize,
                                   va_list *Arguments) {
    if (dwFlags & FORMAT_MESSAGE_FROM_HMODULE) {
        dwFlags &= ~FORMAT_MESSAGE_FROM_HMODULE;
        dwFlags |= FORMAT_MESSAGE_FROM_STRING;
        lpSource = mock_ptr_type(const wchar_t *);
    }

    return FormatMessageW(dwFlags, lpSource, dwMessageId, dwLanguageId, lpBuffer, nSize, Arguments);
}

void expect_eventlog_library(const wchar_t *path, const wchar_t *text) {
    will_return(wrap_eventlog_LoadLibraryExW, path);
    will_return(wrap_eventlog_FormatMessageW, text);
}
