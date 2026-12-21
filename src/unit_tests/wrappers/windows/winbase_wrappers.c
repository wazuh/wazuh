/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "winbase_wrappers.h"
#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>
#include <cmocka.h>
#include <tchar.h>
#include <string.h>

DWORD wrap_FormatMessage(DWORD dwFlags,
                         __UNUSED_PARAM(LPCVOID lpSource),
                         __UNUSED_PARAM(DWORD dwMessageId),
                         __UNUSED_PARAM(DWORD dwLanguageId),
                         LPTSTR lpBuffer,
                         DWORD nSize,
                         __UNUSED_PARAM(va_list *Arguments)) {

    if (dwFlags & FORMAT_MESSAGE_ALLOCATE_BUFFER) {
        *((LPTSTR*)lpBuffer) = mock_type(char*);
    }
    else {
        char *mockMessage = mock_type(char*);
        _stprintf_s(lpBuffer, nSize, _T("%hs"), mockMessage);
    }
    return 0;
}

void expect_FormatMessage_call(char *buffer) {
    will_return(wrap_FormatMessage, buffer);
}

HLOCAL wrap_LocalFree(__UNUSED_PARAM(HLOCAL hMem)) {
    return NULL;
}

WINBOOL wrap_LookupAccountSid(__UNUSED_PARAM(LPCSTR lpSystemName),
                              __UNUSED_PARAM(PSID Sid),
                              LPSTR Name,
                              LPDWORD cchName,
                              LPSTR ReferencedDomainName,
                              LPDWORD cchReferencedDomainName,
                              __UNUSED_PARAM(PSID_NAME_USE peUse)) {
    if (Name != NULL) {
        strncpy(Name, mock_type(char*), *cchName);
    } else {
        *cchName = mock();
    }

    if (ReferencedDomainName != NULL) {
        strncpy(ReferencedDomainName, mock_type(char*), *cchReferencedDomainName);
    } else {
        *cchReferencedDomainName = mock();
    }

    return mock();
}

void expect_LookupAccountSid_call(char *name, char *DomainName, int ret_value) {
    will_return(wrap_LookupAccountSid, name);
    will_return(wrap_LookupAccountSid, DomainName);
    will_return(wrap_LookupAccountSid, ret_value);
}

WINBOOL wrap_GetFileSecurity(LPCSTR lpFileName,
                             __UNUSED_PARAM(SECURITY_INFORMATION RequestedInformation),
                             PSECURITY_DESCRIPTOR pSecurityDescriptor,
                             DWORD nLength,
                             LPDWORD lpnLengthNeeded) {
    check_expected(lpFileName);

    if(!nLength) {
        *lpnLengthNeeded = mock();
    } else {
        PSECURITY_DESCRIPTOR sec_desc = mock_type(PSECURITY_DESCRIPTOR);

        if(sec_desc) {
            memcpy(pSecurityDescriptor, sec_desc, nLength);
        }
    }

    return mock();
}

WINBOOL wrap_ReadDirectoryChangesW(__UNUSED_PARAM(HANDLE hDirectory),
                                   __UNUSED_PARAM(LPVOID lpBuffer),
                                   __UNUSED_PARAM(DWORD nBufferLength),
                                   __UNUSED_PARAM(WINBOOL bWatchSubtree),
                                   __UNUSED_PARAM(DWORD dwNotifyFilter),
                                   __UNUSED_PARAM(LPDWORD lpBytesReturned),
                                   __UNUSED_PARAM(LPOVERLAPPED lpOverlapped),
                                   __UNUSED_PARAM(LPOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine)) {
    return mock();
}

BOOL wrap_LookupPrivilegeValue(__UNUSED_PARAM(LPCSTR lpSystemName),
                               LPCSTR lpName,
                               __UNUSED_PARAM(PLUID  lpLuid)) {
    check_expected(lpName);
    lpLuid = mock_type(PLUID);
    return mock();
}

WINBOOL wrap_BackupRead(__UNUSED_PARAM(HANDLE hFile),
                        LPBYTE lpBuffer,
                        DWORD nNumberOfBytesToRead,
                        LPDWORD lpNumberOfBytesRead,
                        WINBOOL bAbort,
                        __UNUSED_PARAM(WINBOOL bProcessSecurity),
                        __UNUSED_PARAM(LPVOID *lpContext)) {
    const void *data;
    DWORD bytes_read;

    check_expected(nNumberOfBytesToRead);
    check_expected(bAbort);

    data = mock_type(const void *);
    bytes_read = mock_type(DWORD);

    if (data != NULL && bytes_read > 0) {
        memcpy(lpBuffer, data, bytes_read);
    }

    if (lpNumberOfBytesRead != NULL) {
        *lpNumberOfBytesRead = bytes_read;
    }

    return mock_type(WINBOOL);
}

void expect_BackupRead_call(DWORD bytes_to_read, WINBOOL abort, const void *data, DWORD bytes_read, WINBOOL ret) {
    expect_value(wrap_BackupRead, nNumberOfBytesToRead, bytes_to_read);
    expect_value(wrap_BackupRead, bAbort, abort);
    will_return(wrap_BackupRead, data);
    will_return(wrap_BackupRead, bytes_read);
    will_return(wrap_BackupRead, ret);
}

WINBOOL wrap_BackupSeek(__UNUSED_PARAM(HANDLE hFile),
                        DWORD dwLowBytesToSeek,
                        __UNUSED_PARAM(DWORD dwHighBytesToSeek),
                        LPDWORD lpdwLowByteSeeked,
                        LPDWORD lpdwHighByteSeeked,
                        __UNUSED_PARAM(LPVOID *lpContext)) {
    check_expected(dwLowBytesToSeek);

    *lpdwLowByteSeeked = dwLowBytesToSeek;
    *lpdwHighByteSeeked = 0;

    return mock_type(WINBOOL);
}

void expect_BackupSeek_call(DWORD low_bytes, WINBOOL ret) {
    expect_value(wrap_BackupSeek, dwLowBytesToSeek, low_bytes);
    will_return(wrap_BackupSeek, ret);
}
