/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */
#include "wincrypt_wrappers.h"
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <wchar.h>
#include <softpub.h>
#include <cmocka.h>

HCERTSTORE wrap_CertOpenSystemStore(__UNUSED_PARAM(HCRYPTPROV_LEGACY hProv), LPCSTR szSubsystemProtocol) {
    check_expected(szSubsystemProtocol);
    return mock_type(HCERTSTORE);
}

PCCERT_CONTEXT wrap_CertEnumCertificatesInStore(__UNUSED_PARAM(HCERTSTORE hCertStore),
                                                __UNUSED_PARAM(PCCERT_CONTEXT pPrevCertContext)) {
    return mock_type(PCCERT_CONTEXT);
}

DWORD wrap_CertGetNameString(__UNUSED_PARAM(PCCERT_CONTEXT pCertContext),
                             __UNUSED_PARAM(DWORD dwType),
                             __UNUSED_PARAM(DWORD dwFlags),
                             __UNUSED_PARAM(void *pvTypePara),
                             LPSTR pszNameString,
                             DWORD cchNameString) {
    const char *name = mock_type(const char *);
    DWORD size = strlen(name) + 1;

    if (pszNameString && cchNameString >= size) {
        memcpy(pszNameString, name, size);
    }
    return size;
}

void expect_CertGetNameString_call(const char *name) {
    will_return(wrap_CertGetNameString, name);
    will_return(wrap_CertGetNameString, name);
}

BOOL wrap_CertCloseStore(__UNUSED_PARAM(HCERTSTORE hCertStore), __UNUSED_PARAM(DWORD dwFlags)) {
    return mock_type(BOOL);
}

BOOL wrap_CertFreeCertificateContext(PCCERT_CONTEXT pCertContext) {
    check_expected_ptr(pCertContext);
    return TRUE;
}

LONG wrap_WinVerifyTrust(__UNUSED_PARAM(HWND hwnd), __UNUSED_PARAM(GUID *pgActionID), LPVOID pWVTData) {
    WINTRUST_DATA *data = (WINTRUST_DATA *)pWVTData;

    if (data->dwStateAction == WTD_STATEACTION_CLOSE) {
        return ERROR_SUCCESS;
    }

    const wchar_t *file_path = data->pFile->pcwszFilePath;
    check_expected(file_path);
    LONG result = mock_type(LONG);
    SetLastError(mock_type(DWORD));
    return result;
}

void expect_WinVerifyTrust_call(const wchar_t *file_path, LONG result) {
    // WinVerifyTrust also sets its result as the last error.
    expect_WinVerifyTrust_call_last_error(file_path, result, (DWORD)result);
}

void expect_WinVerifyTrust_call_last_error(const wchar_t *file_path, LONG result, DWORD last_error) {
    expect_memory(wrap_WinVerifyTrust, file_path, file_path, (wcslen(file_path) + 1) * sizeof(wchar_t));
    will_return(wrap_WinVerifyTrust, result);
    will_return(wrap_WinVerifyTrust, last_error);
}

DWORD wrap_GetModuleFileNameW(__UNUSED_PARAM(HMODULE hModule), LPWSTR lpFilename, DWORD nSize) {
    const wchar_t *path = mock_type(const wchar_t *);
    DWORD length = mock_type(DWORD);

    if (length) {
        wcsncpy(lpFilename, path, nSize);
    }
    return length;
}

// The file hash is not relevant for the tests, so it always succeeds with a fixed-size hash.
BOOL wrap_CryptCATAdminCalcHashFromFileHandle(__UNUSED_PARAM(HANDLE hFile),
                                              DWORD *pcbHash,
                                              BYTE *pbHash,
                                              __UNUSED_PARAM(DWORD dwFlags)) {
    const DWORD hash_size = 20;

    if (pbHash) {
        memset(pbHash, 0xAB, hash_size);
    }
    *pcbHash = hash_size;
    return TRUE;
}

BOOL wrap_CryptCATAdminAcquireContext(HCATADMIN *phCatAdmin,
                                      __UNUSED_PARAM(const GUID *pgSubsystem),
                                      __UNUSED_PARAM(DWORD dwFlags)) {
    DWORD error = mock_type(DWORD);

    if (ERROR_SUCCESS != error) {
        SetLastError(error);
        return FALSE;
    }
    *phCatAdmin = (HCATADMIN)0x3;
    return TRUE;
}

HCATINFO wrap_CryptCATAdminEnumCatalogFromHash(__UNUSED_PARAM(HCATADMIN hCatAdmin),
                                               __UNUSED_PARAM(BYTE *pbHash),
                                               __UNUSED_PARAM(DWORD cbHash),
                                               __UNUSED_PARAM(DWORD dwFlags),
                                               __UNUSED_PARAM(HCATINFO *phPrevCatInfo)) {
    DWORD error = mock_type(DWORD);

    if (ERROR_SUCCESS != error) {
        SetLastError(error);
        return NULL;
    }
    return (HCATINFO)0x4;
}

BOOL wrap_CryptCATAdminReleaseCatalogContext(__UNUSED_PARAM(HCATADMIN hCatAdmin),
                                             __UNUSED_PARAM(HCATINFO hCatInfo),
                                             __UNUSED_PARAM(DWORD dwFlags)) {
    return TRUE;
}

BOOL wrap_CryptCATAdminReleaseContext(__UNUSED_PARAM(HCATADMIN hCatAdmin), __UNUSED_PARAM(DWORD dwFlags)) {
    return TRUE;
}

void expect_CryptCATAdminAcquireContext_call(DWORD error) {
    will_return(wrap_CryptCATAdminAcquireContext, error);
}

void expect_CryptCATAdminEnumCatalogFromHash_call(DWORD error) {
    will_return(wrap_CryptCATAdminEnumCatalogFromHash, error);
}
