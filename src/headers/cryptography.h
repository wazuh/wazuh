/*
 * Cryptography windows helper.
 * Copyright (C) 2015, Wazuh Inc.
 * November 16, 2022.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _CRYPTOGRAPHY_H
#define _CRYPTOGRAPHY_H

#ifdef WIN32
#include <windows.h>
#include <stdbool.h>
#include "os_err.h"

/**
 * @brief Verify the signature of a PE file.
 *
 * @param path PE file name.
 * @param error_message Pre-allocated buffer to store the error message.
 * @param error_message_size Size of the error_message buffer.
 * @param no_signature Set to true if the file has no embedded signature, and to false otherwise. It can be NULL.
 *        TRUST_E_NOSIGNATURE is also returned for a signature that is present but invalid, so the return code alone
 *        does not tell both cases apart.
 * @return ERROR_SUCCESS if the signature is valid, ERROR_INVALID_PARAMETER if the file is not a PE file,
 *         ERROR_FILE_NOT_FOUND if the file does not exist, or another error code.
 */
DWORD verify_pe_signature(const wchar_t *path, char* error_message, int error_message_size, bool *no_signature);

/**
 * @brief Verify the signature of a file using the Windows Catalog.
 *
 * @param path Path to the file.
 * @param error_message Pre-allocated buffer to store the error message.
 * @param error_message_size Size of the error_message buffer.
 * @return int ERROR_SUCCESS on success otherwise error code.
 */
DWORD verify_hash_catalog(wchar_t *path, char* error_message, int error_message_size);

/**
 * @brief Calculate the SHA256 hash of a file.
 *
 * @param path Path to the file.
 * @param hash Buffer to store the hash.
 * @param hash_size Size of the hash buffer.
 * @param error_message Pre-allocated buffer to store the error message.
 * @param error_message_size Size of the error_message buffer.
 * @return int ERROR_SUCCESS on success otherwise error code.
 */
DWORD get_file_hash(const wchar_t *path, BYTE **hash, DWORD *hash_size, char* error_message, int error_message_size);

/**
 * @brief Tell whether an error returned by the Windows catalog API means that the catalog database could not be
 *        queried, as opposed to the file hash not being found in any catalog.
 *
 * The catalog lookup is served by the Cryptographic Services (CryptSvc) through RPC, so it fails with RPC or service
 * errors while that service is stopped, starting or shutting down. Any error not listed here is treated as a
 * definitive verification failure.
 *
 * @param error Error code returned by the catalog API, either a Win32 code or an HRESULT wrapping one.
 * @return true if the catalog could not be queried, false otherwise.
 */
bool is_catalog_unavailable_error(DWORD error);

/**
 * @brief Verify the authenticity of a file by both its signature and hash. The file is not trusted if both method fail.
 *
 * @param file_path The path to the file to verify its auhtenticity.
 * @param catalog_error If not NULL, receives the error of the catalog lookup when the result is OS_CONNERR.
 * @return w_err_t OS_SUCCESS if at least one of the methods succeed.
 *                 OS_CONNERR if the file has no embedded signature and the Windows catalog could not be queried, so
 *                 its authenticity could not be determined.
 *                 OS_INVALID otherwise.
 */
w_err_t verify_hash_and_pe_signature(wchar_t *file_path, DWORD *catalog_error);

/**
 * @brief Check if the CA is available.
 *
 * If CA_NAME is not in the ROOT store, the running executable's signature is verified first, which lets Windows
 * install a trusted root on demand, and the store is checked again.
 *
 * @return DWORD ERROR_SUCCESS if the CA is available, otherwise error code.
 */
DWORD check_ca_available();

#endif // WIN32
#endif // _CRYPTOGRAPHY_H
