/*
 * Dll load notification helper.
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/**************************************************************************************
    WARNING: all the logging functions of this file must use the plain_ variant
    to avoid calling any external library that could be loaded during the signature
    verification.

    Also, all os_ functions that contain merror_exit were avoided for the same reason.
**************************************************************************************/

#include "shared.h"
#include "dll_load_notify.h"

#ifdef WIN32
#include <versionhelpers.h>

_LdrRegisterDllNotification LdrRegisterDllNotification = NULL;
_LdrUnregisterDllNotification LdrUnregisterDllNotifcation = NULL;
PVOID cookie_dll_notification = NULL;
static LONG g_signature_verification_lock = 0;

/**
 * @brief Validate that DLL notification data contains a usable Unicode string.
 *        This avoids dereferencing malformed callback data.
 */
static int dll_notification_data_is_valid(PCUNICODE_STRING dll_name)
{
    return dll_name && dll_name->Buffer && dll_name->Length > 0;
}

/**
 * @brief Verify a module signature with a re-entrancy guard.
 *        Verification can trigger additional DLL loads; skipping nested
 *        verification prevents callback recursion and startup instability.
 * @param catalog_error If not NULL, receives the error of the catalog lookup when the result is OS_CONNERR.
 */
static w_err_t verify_module_with_guard(const wchar_t* module_path, DWORD* catalog_error)
{
    if (!module_path || module_path[0] == L'\0') {
        return OS_INVALID;
    }

    if (InterlockedCompareExchange(&g_signature_verification_lock, 1, 0) != 0) {
        plain_mdebug1("Skipping nested DLL trust verification for '%S'.", module_path);
        return OS_SUCCESS;
    }

    w_err_t verification_result = verify_hash_and_pe_signature((wchar_t*)module_path, catalog_error);
    InterlockedExchange(&g_signature_verification_lock, 0);

    return verification_result;
}

// Set once the process starts stopping. It is read from the DLL load notification, which runs under the loader lock
// and must not take other locks, so it is only accessed with interlocked operations.
static volatile LONG dll_verification_stopping = 0;

void dll_verification_notify_stopping(void)
{
    InterlockedExchange(&dll_verification_stopping, 1);
}

#if IMAGE_TRUST_CHECKS != 0
/**
 * @brief Report the result of the trust verification of a module.
 * @param module_name Full path of the module.
 * @param result Result of verify_hash_and_pe_signature.
 * @param catalog_error Error of the catalog lookup, meaningful only if result is OS_CONNERR.
 */
static void report_module_verification(const wchar_t *module_name, w_err_t result, DWORD catalog_error)
{
    if (OS_SUCCESS == result) {
        plain_mdebug1("The file '%S' is signed and its signature is valid.", module_name);
    } else if (OS_CONNERR == result) {
#if IMAGE_TRUST_CHECKS != 2
        // The full enforcement mode treats a module that could not be verified as a failure also while stopping.
        if (InterlockedCompareExchange(&dll_verification_stopping, 0, 0)) {
            plain_mdebug1("The signature of file '%S' could not be verified while the agent is stopping because the "
                          "Windows catalog service is not available. Error %lu: %s",
                          module_name, catalog_error, win_strerror(catalog_error));
            return;
        }
#endif // IMAGE_TRUST_CHECKS != 2
        const char* ERROR_MESSAGE = "The signature of file '%S' could not be verified because the Windows catalog "
                                    "service is not available. Error %lu: %s";
#if IMAGE_TRUST_CHECKS == 2
        plain_merror_exit(ERROR_MESSAGE, module_name, catalog_error, win_strerror(catalog_error));
#else
        plain_mwarn(ERROR_MESSAGE, module_name, catalog_error, win_strerror(catalog_error));
#endif // IMAGE_TRUST_CHECKS == 2
    } else {
        const char* ERROR_MESSAGE = "The file '%S' is not signed or its signature is invalid.";
#if IMAGE_TRUST_CHECKS == 2
        plain_merror_exit(ERROR_MESSAGE, module_name);
#else
        plain_mwarn(ERROR_MESSAGE, module_name);
#endif // IMAGE_TRUST_CHECKS == 2
    }
}
#endif // IMAGE_TRUST_CHECKS != 0

/**
 *@brief Verify all the DLLs that are already loaded
 */
static void loaded_modules_verification()
{
#if IMAGE_TRUST_CHECKS != 0
    HMODULE handle_module[OS_SIZE_1024];
    HANDLE handle_process = GetCurrentProcess();
    DWORD handle_bytes_needed = 0;

    if (EnumProcessModules(handle_process,
                           handle_module,
                           sizeof(handle_module), &handle_bytes_needed)) {

        for (size_t i = 0; i < (handle_bytes_needed / sizeof(HMODULE)); i++) {
            wchar_t module_name[MAX_PATH];

            // Get the full path to the module's file.
            if (GetModuleFileNameExW(handle_process,
                                     handle_module[i],
                                     module_name,
                                     sizeof(module_name) / sizeof(wchar_t))) {
                // Check if the images loaded are signed.
                DWORD catalog_error = ERROR_SUCCESS;
                w_err_t result = verify_module_with_guard(module_name, &catalog_error);
                report_module_verification(module_name, result, catalog_error);
            }
        }
    } else {
        const char* ERROR_MESSAGE = "The mechanism of signature validation for loaded modules at startup failed because"
                                    " the modules of the process couldn't be enumerated. Error: %lu";
#if IMAGE_TRUST_CHECKS == 2
        plain_merror_exit(ERROR_MESSAGE, GetLastError());
#else
        plain_mwarn(ERROR_MESSAGE, GetLastError());
#endif // IMAGE_TRUST_CHECKS == 2

    }
#endif // IMAGE_TRUST_CHECKS != 0
}

/**
 * @brief Callback function for DLL load notifications
 * @param reason Reason for the notification.
 * @param notification_data Data for the notification.
 * @param context Context for the notification.
 */
void CALLBACK dll_notification(ULONG reason,
                               PLDR_DLL_NOTIFICATION_DATA notification_data,
                               __attribute__((unused)) PVOID context)
{
    const wchar_t* dll_path = NULL;

    // Check for the reason
    switch(reason)
    {
    case LDR_DLL_NOTIFICATION_REASON_LOADED:
#if IMAGE_TRUST_CHECKS != 0
        if (!notification_data || !dll_notification_data_is_valid(notification_data->loaded.full_dll_name)) {
            plain_mwarn("Skipping DLL trust verification due to invalid notification payload.");
            break;
        }

        dll_path = notification_data->loaded.full_dll_name->Buffer;

        {
            DWORD catalog_error = ERROR_SUCCESS;
            w_err_t result = verify_module_with_guard(dll_path, &catalog_error);
            report_module_verification(dll_path, result, catalog_error);
        }
#endif // IMAGE_TRUST_CHECKS != 0
        break;
    case LDR_DLL_NOTIFICATION_REASON_UNLOADED:
        if (notification_data && dll_notification_data_is_valid(notification_data->unloaded.full_dll_name)) {
            plain_mdebug1("Unloaded: '%S'", notification_data->unloaded.full_dll_name->Buffer);
        } else {
            plain_mdebug1("Unloaded notification received without a valid DLL path.");
        }
        break;
    }
}

/**
 * @brief Register for DLL load notifications and verify all the DLLs that are already loaded
 */
void enable_dll_verification()
{
#if IMAGE_TRUST_CHECKS != 0
    // Check if all loaded DLLs are signed.
    if (ERROR_SUCCESS != check_ca_available()) {
        const char* ERROR_MESSAGE = "The dynamic signature validation is not available because the CA name('"
                                    CA_NAME
                                    "') is not available.";
#if IMAGE_TRUST_CHECKS == 2
        plain_merror_exit(ERROR_MESSAGE);
#else
        plain_mwarn(ERROR_MESSAGE);
#endif
    } else {
        loaded_modules_verification();

        // Register for DLL load notifications.
        HMODULE handle_ntdll = GetModuleHandle("ntdll.dll");
        if (handle_ntdll) {
            LdrRegisterDllNotification = (_LdrRegisterDllNotification)GetProcAddress(handle_ntdll,
                                                                                    "LdrRegisterDllNotification");
            // If the function is available, the feature is available.
            if (LdrRegisterDllNotification)
            {
                LdrRegisterDllNotification(0, &dll_notification, NULL, &cookie_dll_notification);
            } else {
                const char* ERROR_MESSAGE = "The dynamic signature validation is not available for this system. Error"
                                            " %lu: %s";
#if IMAGE_TRUST_CHECKS == 2
                plain_merror_exit(ERROR_MESSAGE, GetLastError(), win_strerror(GetLastError()));
#else
                plain_mwarn(ERROR_MESSAGE, GetLastError(), win_strerror(GetLastError()));
#endif // IMAGE_TRUST_CHECKS == 2
            }
        } else {
            const char* ERROR_MESSAGE = "The mechanism of dynamic signature validation for loaded modules wasn't "
                                        "initiated because it wasn't possible to get the handle of 'ntdll.dll'. "
                                        "Error %lu: %s";
#if IMAGE_TRUST_CHECKS == 2
            plain_merror_exit(ERROR_MESSAGE, GetLastError(), win_strerror(GetLastError()));
#else
            plain_mwarn(ERROR_MESSAGE, GetLastError(), win_strerror(GetLastError()));
#endif // IMAGE_TRUST_CHECKS == 2
        }
    }
#endif // IMAGE_TRUST_CHECKS != 0
}

#endif // WIN32
