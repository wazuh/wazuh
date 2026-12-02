/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef WINCRYPT_WRAPPERS_H
#define WINCRYPT_WRAPPERS_H

#include <windows.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <mscat.h>

#undef CertOpenSystemStore
#define CertOpenSystemStore wrap_CertOpenSystemStore
#undef CertEnumCertificatesInStore
#define CertEnumCertificatesInStore wrap_CertEnumCertificatesInStore
#undef CertGetNameString
#define CertGetNameString wrap_CertGetNameString
#undef CertCloseStore
#define CertCloseStore wrap_CertCloseStore
#undef CertFreeCertificateContext
#define CertFreeCertificateContext wrap_CertFreeCertificateContext
#undef WinVerifyTrust
#define WinVerifyTrust wrap_WinVerifyTrust
#undef GetModuleFileNameW
#define GetModuleFileNameW wrap_GetModuleFileNameW
#undef CryptCATAdminCalcHashFromFileHandle
#define CryptCATAdminCalcHashFromFileHandle wrap_CryptCATAdminCalcHashFromFileHandle
#undef CryptCATAdminAcquireContext
#define CryptCATAdminAcquireContext wrap_CryptCATAdminAcquireContext
#undef CryptCATAdminEnumCatalogFromHash
#define CryptCATAdminEnumCatalogFromHash wrap_CryptCATAdminEnumCatalogFromHash
#undef CryptCATAdminReleaseCatalogContext
#define CryptCATAdminReleaseCatalogContext wrap_CryptCATAdminReleaseCatalogContext
#undef CryptCATAdminReleaseContext
#define CryptCATAdminReleaseContext wrap_CryptCATAdminReleaseContext

HCERTSTORE wrap_CertOpenSystemStore(HCRYPTPROV_LEGACY hProv, LPCSTR szSubsystemProtocol);

PCCERT_CONTEXT wrap_CertEnumCertificatesInStore(HCERTSTORE hCertStore, PCCERT_CONTEXT pPrevCertContext);

DWORD wrap_CertGetNameString(PCCERT_CONTEXT pCertContext,
                             DWORD dwType,
                             DWORD dwFlags,
                             void *pvTypePara,
                             LPSTR pszNameString,
                             DWORD cchNameString);

BOOL wrap_CertCloseStore(HCERTSTORE hCertStore, DWORD dwFlags);

BOOL wrap_CertFreeCertificateContext(PCCERT_CONTEXT pCertContext);

LONG wrap_WinVerifyTrust(HWND hwnd, GUID *pgActionID, LPVOID pWVTData);

DWORD wrap_GetModuleFileNameW(HMODULE hModule, LPWSTR lpFilename, DWORD nSize);

BOOL wrap_CryptCATAdminCalcHashFromFileHandle(HANDLE hFile, DWORD *pcbHash, BYTE *pbHash, DWORD dwFlags);

BOOL wrap_CryptCATAdminAcquireContext(HCATADMIN *phCatAdmin, const GUID *pgSubsystem, DWORD dwFlags);

HCATINFO wrap_CryptCATAdminEnumCatalogFromHash(HCATADMIN hCatAdmin,
                                               BYTE *pbHash,
                                               DWORD cbHash,
                                               DWORD dwFlags,
                                               HCATINFO *phPrevCatInfo);

BOOL wrap_CryptCATAdminReleaseCatalogContext(HCATADMIN hCatAdmin, HCATINFO hCatInfo, DWORD dwFlags);

BOOL wrap_CryptCATAdminReleaseContext(HCATADMIN hCatAdmin, DWORD dwFlags);

void expect_CertGetNameString_call(const char *name);

/**
 * @brief Prepare the result of CryptCATAdminAcquireContext.
 * @param error ERROR_SUCCESS to succeed, otherwise the error the call fails with.
 */
void expect_CryptCATAdminAcquireContext_call(DWORD error);

/**
 * @brief Prepare the result of CryptCATAdminEnumCatalogFromHash.
 * @param error ERROR_SUCCESS to find a catalog, otherwise the error the lookup fails with.
 */
void expect_CryptCATAdminEnumCatalogFromHash_call(DWORD error);

void expect_WinVerifyTrust_call(const wchar_t *file_path, LONG result);

void expect_WinVerifyTrust_call_last_error(const wchar_t *file_path, LONG result, DWORD last_error);

#endif
