/* Copyright (C) 2015, Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */


#ifndef WINBASE_WRAPPERS_H
#define WINBASE_WRAPPERS_H

#include <windows.h>

#undef  LookupPrivilegeValue
#define LookupPrivilegeValue wrap_LookupPrivilegeValue
#define LocalFree wrap_LocalFree
#undef  FormatMessage
#define FormatMessage wrap_FormatMessage
#undef  LookupAccountSid
#define LookupAccountSid wrap_LookupAccountSid
#undef  GetFileSecurity
#define GetFileSecurity wrap_GetFileSecurity
#define ReadDirectoryChangesW wrap_ReadDirectoryChangesW
#undef  BackupRead
#define BackupRead wrap_BackupRead
#undef  BackupSeek
#define BackupSeek wrap_BackupSeek

DWORD wrap_FormatMessage(DWORD dwFlags,
                         LPCVOID lpSource,
                         DWORD dwMessageId,
                         DWORD dwLanguageId,
                         LPTSTR lpBuffer,
                         DWORD nSize,
                         va_list *Arguments);

void expect_FormatMessage_call(char *buffer);

HLOCAL wrap_LocalFree(HLOCAL hMem);

WINBOOL wrap_GetFileSecurity(LPCSTR lpFileName,
                             SECURITY_INFORMATION RequestedInformation,
                             PSECURITY_DESCRIPTOR pSecurityDescriptor,
                             DWORD nLength, LPDWORD lpnLengthNeeded);

WINBOOL wrap_LookupAccountSid(LPCSTR lpSystemName,
                              PSID Sid,
                              LPSTR Name,
                              LPDWORD cchName,
                              LPSTR ReferencedDomainName,
                              LPDWORD cchReferencedDomainName,
                              PSID_NAME_USE peUse);

void expect_LookupAccountSid_call(char *name, char *DomainName, int ret_value);

WINBOOL wrap_ReadDirectoryChangesW(HANDLE hDirectory,
                                   LPVOID lpBuffer,
                                   DWORD nBufferLength,
                                   WINBOOL bWatchSubtree,
                                   DWORD dwNotifyFilter,
                                   LPDWORD lpBytesReturned,
                                   LPOVERLAPPED lpOverlapped,
                                   LPOVERLAPPED_COMPLETION_ROUTINE lpCompletionRoutine);

BOOL wrap_LookupPrivilegeValue(LPCSTR lpSystemName,
                               LPCSTR lpName,
                               PLUID  lpLuid);

WINBOOL wrap_BackupRead(HANDLE hFile,
                        LPBYTE lpBuffer,
                        DWORD nNumberOfBytesToRead,
                        LPDWORD lpNumberOfBytesRead,
                        WINBOOL bAbort,
                        WINBOOL bProcessSecurity,
                        LPVOID *lpContext);

/**
 * @brief Expect a call to BackupRead().
 *
 * @param bytes_to_read Expected number of bytes to read.
 * @param abort Expected value of bAbort.
 * @param data Data copied to the buffer (bytes_read bytes), or NULL.
 * @param bytes_read Value returned in lpNumberOfBytesRead.
 * @param ret Return value.
 */
void expect_BackupRead_call(DWORD bytes_to_read, WINBOOL abort, const void *data, DWORD bytes_read, WINBOOL ret);

WINBOOL wrap_BackupSeek(HANDLE hFile,
                        DWORD dwLowBytesToSeek,
                        DWORD dwHighBytesToSeek,
                        LPDWORD lpdwLowByteSeeked,
                        LPDWORD lpdwHighByteSeeked,
                        LPVOID *lpContext);

void expect_BackupSeek_call(DWORD low_bytes, WINBOOL ret);

#endif
