/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include "fileapi_wrappers.h"
#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include "../common.h"

HANDLE wrap_CreateFile(LPCSTR lpFileName,
                       DWORD dwDesiredAccess,
                       DWORD dwShareMode,
                       LPSECURITY_ATTRIBUTES lpSecurityAttributes,
                       DWORD dwCreationDisposition,
                       DWORD dwFlagsAndAttributes,
                       HANDLE hTemplateFile) {
    if (test_mode) {
        check_expected(lpFileName);
        return mock_type(HANDLE);
    } else {
        return CreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSecurityAttributes, dwCreationDisposition, dwFlagsAndAttributes, hTemplateFile);
    }
}

void expect_CreateFile_call(const char *filename, HANDLE ret) {
    expect_string(wrap_CreateFile, lpFileName, filename);
    will_return(wrap_CreateFile, (HANDLE)ret);
}

DWORD wrap_GetFileAttributesA(LPCSTR lpFileName) {
    check_expected(lpFileName);
    return mock();
}

WINBOOL wrap_GetVolumePathNamesForVolumeNameW(LPCWSTR lpszVolumeName,
                                              LPWCH lpszVolumePathNames,
                                              DWORD cchBufferLength,
                                              PDWORD lpcchReturnLength) {
    DWORD buffer_size;
    check_expected(lpszVolumeName);
    buffer_size = mock();

    if(lpszVolumePathNames && buffer_size <= cchBufferLength) {
        memcpy(lpszVolumePathNames, mock_type(LPWCH), cchBufferLength);
    }

    *lpcchReturnLength = buffer_size;
    return mock();
}

HANDLE wrap_FindFirstVolumeW(LPWSTR lpszVolumeName,
                             DWORD cchBufferLength) {
    wcsncpy(lpszVolumeName, mock_type(wchar_t*), cchBufferLength);
    return mock_type(HANDLE);
}

WINBOOL wrap_FindVolumeClose (HANDLE hFindVolume) {
    check_expected(hFindVolume);
    return mock();
}

DWORD wrap_QueryDosDeviceW(LPCWSTR lpDeviceName,
                           LPWSTR lpTargetPath,
                           DWORD ucchMax) {
    DWORD len = mock();
    check_expected(lpDeviceName);

    if(len <= ucchMax)
        memcpy(lpTargetPath, mock_type(LPWSTR), len);

    return mock();
}

WINBOOL wrap_FindNextVolumeW(HANDLE hFindVolume,
                             LPWSTR lpszVolumeName,
                             DWORD cchBufferLength) {
    check_expected(hFindVolume);
    wcsncpy(lpszVolumeName, mock_type(LPWSTR), cchBufferLength);
    return mock();
}

BOOL wrap_GetFileTime(HANDLE     hFile,
                      LPFILETIME lpCreationTime,
                      LPFILETIME lpLastAccessTime,
                      LPFILETIME lpLastWriteTime) {
    LPFILETIME lpft;

    check_expected(hFile);
    if (lpCreationTime){
        lpft = mock_type(LPFILETIME);
        lpCreationTime->dwLowDateTime = lpft->dwLowDateTime;
        lpCreationTime->dwHighDateTime = lpft->dwHighDateTime;
    }
    if (lpLastAccessTime){
        lpft = mock_type(LPFILETIME);
        lpLastAccessTime->dwLowDateTime = lpft->dwLowDateTime;
        lpLastAccessTime->dwHighDateTime = lpft->dwHighDateTime;
    }
    if (lpLastWriteTime){
        lpft = mock_type(LPFILETIME);
        lpLastWriteTime->dwLowDateTime = lpft->dwLowDateTime;
        lpLastWriteTime->dwHighDateTime = lpft->dwHighDateTime;
    }
    return mock_type(BOOL);
}

HANDLE wrap_FindFirstFile(LPCSTR lpFileName,  LPWIN32_FIND_DATA lpFindFileData) {
    char *file_name;
    check_expected(lpFileName);

    file_name = mock_type(char *);
    if (file_name != NULL) {
        strcpy(lpFindFileData->cFileName, file_name);
        lpFindFileData->dwFileAttributes = mock_type(DWORD);
    }

    return mock_type(HANDLE);
}

HANDLE wrap_FindFirstFileW(LPCWSTR lpFileName, LPWIN32_FIND_DATAW lpFindFileData) {
    char *file_name;
    check_expected(lpFileName);

    file_name = mock_type(char *);
    if (file_name != NULL) {
        MultiByteToWideChar(CP_UTF8, 0, file_name, -1, lpFindFileData->cFileName, MAX_PATH);
        lpFindFileData->dwFileAttributes = mock_type(DWORD);
        lpFindFileData->dwReserved0 = lpFindFileData->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT ? mock_type(DWORD) : 0;
    }

    HANDLE ret = mock_type(HANDLE);

    // A failed call also takes its last error
    if (ret == INVALID_HANDLE_VALUE) {
        SetLastError(mock_type(DWORD));
    }
    return ret;
}

BOOL wrap_FindNextFile(HANDLE hFindFile, LPWIN32_FIND_DATA lpFindFileData) {
    char *file_name;
    check_expected(hFindFile);
    file_name = mock_type(char *);
    if (file_name != NULL) {
        strcpy(lpFindFileData->cFileName, file_name);
        lpFindFileData->dwFileAttributes = mock_type(DWORD);
    }
    return mock_type(BOOL);
}
