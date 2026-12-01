/*
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <stdbool.h>
#include <string.h>
#include <cmocka.h>

#include "../../headers/shared.h"
#include "../../headers/dll_load_notify.h"

// These tests expect the default build, IMAGE_TRUST_CHECKS=1, where a failed verification is logged as a warning. With 0
// the verification is not compiled, and with 2 a failed verification exits the process.

void CALLBACK dll_notification(ULONG reason, PLDR_DLL_NOTIFICATION_DATA notification_data, PVOID context);

#define MODULE_PATH L"C:\\Windows\\SYSTEM32\\wbemcomn.dll"

/* Wrappers */

w_err_t __wrap_verify_hash_and_pe_signature(__attribute__((unused)) wchar_t *file_path, DWORD *catalog_error) {
    w_err_t result = mock_type(w_err_t);

    if (OS_CONNERR == result) {
        *catalog_error = mock_type(DWORD);
    }
    return result;
}

static void format_message(char *buffer, size_t size, const char *msg, va_list args) {
    vsnprintf(buffer, size, msg, args);
}

void __wrap__plain_mwarn(__attribute__((unused)) const char *file,
                         __attribute__((unused)) int line,
                         __attribute__((unused)) const char *func,
                         const char *msg, ...) {
    char formatted_msg[OS_MAXSTR];
    va_list args;

    va_start(args, msg);
    format_message(formatted_msg, OS_MAXSTR, msg, args);
    va_end(args);

    check_expected(formatted_msg);
}

void __wrap__plain_mdebug1(__attribute__((unused)) const char *file,
                           __attribute__((unused)) int line,
                           __attribute__((unused)) const char *func,
                           const char *msg, ...) {
    char formatted_msg[OS_MAXSTR];
    va_list args;

    va_start(args, msg);
    format_message(formatted_msg, OS_MAXSTR, msg, args);
    va_end(args);

    check_expected(formatted_msg);
}

/* Helpers */

// The messages end with the system description of the error, which depends on the platform, so only their beginning is
// checked.
static int check_starts_with(const LargestIntegralType value, const LargestIntegralType check_value_data) {
    const char *message = (const char *)(uintptr_t)value;
    const char *prefix = (const char *)(uintptr_t)check_value_data;

    if (strncmp(message, prefix, strlen(prefix)) != 0) {
        print_error("'%s' does not start with '%s'\n", message, prefix);
        return 0;
    }
    return 1;
}

static void expect_warning(const char *prefix) {
    expect_check(__wrap__plain_mwarn, formatted_msg, check_starts_with, cast_to_largest_integral_type(prefix));
}

static void expect_debug(const char *prefix) {
    expect_check(__wrap__plain_mdebug1, formatted_msg, check_starts_with, cast_to_largest_integral_type(prefix));
}

static void notify_module_load(w_err_t result, DWORD catalog_error) {
    UNICODE_STRING name = {0};
    LDR_DLL_NOTIFICATION_DATA data = {0};

    name.Buffer = MODULE_PATH;
    name.Length = (USHORT)(wcslen(MODULE_PATH) * sizeof(wchar_t));
    name.MaximumLength = name.Length + sizeof(wchar_t);
    data.loaded.full_dll_name = &name;
    data.loaded.base_dll_name = &name;

    will_return(__wrap_verify_hash_and_pe_signature, result);
    if (OS_CONNERR == result) {
        will_return(__wrap_verify_hash_and_pe_signature, catalog_error);
    }
    dll_notification(LDR_DLL_NOTIFICATION_REASON_LOADED, &data, NULL);
}

/* Tests */

static void test_dll_notification_signed(void **state) {
    expect_debug("The file 'C:\\Windows\\SYSTEM32\\wbemcomn.dll' is signed and its signature is valid.");

    notify_module_load(OS_SUCCESS, ERROR_SUCCESS);
}

static void test_dll_notification_not_signed(void **state) {
    expect_warning("The file 'C:\\Windows\\SYSTEM32\\wbemcomn.dll' is not signed or its signature is invalid.");

    notify_module_load(OS_INVALID, ERROR_SUCCESS);
}

static void test_dll_notification_catalog_unavailable(void **state) {
    expect_warning("The signature of file 'C:\\Windows\\SYSTEM32\\wbemcomn.dll' could not be verified because the "
                   "Windows catalog service is not available. Error 1722: ");

    notify_module_load(OS_CONNERR, RPC_S_SERVER_UNAVAILABLE);
}

// The stopping state cannot be cleared, so the following tests must run last.

static void test_dll_notification_catalog_unavailable_while_stopping(void **state) {
    dll_verification_notify_stopping();

    expect_debug("The signature of file 'C:\\Windows\\SYSTEM32\\wbemcomn.dll' could not be verified while the agent "
                 "is stopping because the Windows catalog service is not available. Error 1722: ");

    notify_module_load(OS_CONNERR, RPC_S_SERVER_UNAVAILABLE);
}

static void test_dll_notification_not_signed_while_stopping(void **state) {
    dll_verification_notify_stopping();

    // A definitive verification failure is still reported while stopping.
    expect_warning("The file 'C:\\Windows\\SYSTEM32\\wbemcomn.dll' is not signed or its signature is invalid.");

    notify_module_load(OS_INVALID, ERROR_SUCCESS);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_dll_notification_signed),
        cmocka_unit_test(test_dll_notification_not_signed),
        cmocka_unit_test(test_dll_notification_catalog_unavailable),
        cmocka_unit_test(test_dll_notification_catalog_unavailable_while_stopping),
        cmocka_unit_test(test_dll_notification_not_signed_while_stopping),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
