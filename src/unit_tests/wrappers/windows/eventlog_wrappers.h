/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */


#ifndef EVENTLOG_WRAPPERS_H
#define EVENTLOG_WRAPPERS_H

#include <windows.h>
#include "errhandlingapi_wrappers.h"

#undef ReadEventLogW
#define ReadEventLogW wrap_ReadEventLogW
#undef LookupAccountSidW
#define LookupAccountSidW wrap_eventlog_LookupAccountSidW
#undef RegOpenKeyExW
#define RegOpenKeyExW wrap_eventlog_RegOpenKeyExW
#undef RegQueryValueExW
#define RegQueryValueExW wrap_eventlog_RegQueryValueExW
#undef RegCloseKey
#define RegCloseKey wrap_eventlog_RegCloseKey
#undef LoadLibraryExW
#define LoadLibraryExW wrap_eventlog_LoadLibraryExW
#undef FreeLibrary
#define FreeLibrary wrap_eventlog_FreeLibrary
#undef FormatMessageW
#define FormatMessageW wrap_eventlog_FormatMessageW

WINBOOL wrap_ReadEventLogW(HANDLE hEventLog,
                           DWORD dwReadFlags,
                           DWORD dwRecordOffset,
                           LPVOID lpBuffer,
                           DWORD nNumberOfBytesToRead,
                           DWORD *pnBytesRead,
                           DWORD *pnMinNumberOfBytesNeeded);

/* Serves the records in one read, and then reports the end of the log */
void expect_ReadEventLogW_records(const void *records, DWORD size);

WINBOOL wrap_eventlog_LookupAccountSidW(LPCWSTR lpSystemName,
                                        PSID Sid,
                                        LPWSTR Name,
                                        LPDWORD cchName,
                                        LPWSTR ReferencedDomainName,
                                        LPDWORD cchReferencedDomainName,
                                        PSID_NAME_USE peUse);

void expect_eventlog_LookupAccountSidW_call(const wchar_t *name, const wchar_t *domain);

LONG wrap_eventlog_RegOpenKeyExW(HKEY hKey, LPCWSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);

LONG wrap_eventlog_RegQueryValueExW(HKEY hKey,
                                    LPCWSTR lpValueName,
                                    LPDWORD lpReserved,
                                    LPDWORD lpType,
                                    LPBYTE lpData,
                                    LPDWORD lpcbData);

LONG wrap_eventlog_RegCloseKey(HKEY hKey);

/* The source is registered under sub_key with this EventMessageFile, or is not registered if it is NULL */
void expect_eventlog_message_file(const wchar_t *sub_key, const wchar_t *message_file);

HMODULE wrap_eventlog_LoadLibraryExW(LPCWSTR lpLibFileName, HANDLE hFile, DWORD dwFlags);

WINBOOL wrap_eventlog_FreeLibrary(HMODULE hLibModule);

/* Formats with the real function. The text of a module is the one given to expect_eventlog_library() */
DWORD wrap_eventlog_FormatMessageW(DWORD dwFlags,
                                   LPCVOID lpSource,
                                   DWORD dwMessageId,
                                   DWORD dwLanguageId,
                                   LPWSTR lpBuffer,
                                   DWORD nSize,
                                   va_list *Arguments);

/* The library at path loads, and holds this text for the event */
void expect_eventlog_library(const wchar_t *path, const wchar_t *text);

#endif
