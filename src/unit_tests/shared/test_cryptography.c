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
#include <cmocka.h>

#include "../../headers/shared.h"
#include "../../headers/cryptography.h"
#include "../wrappers/windows/wincrypt_wrappers.h"

// Same default as src/Makefile, which libwazuh.a is built with.
#ifndef CA_NAME
#define CA_NAME "Microsoft Identity Verification Root Certificate Authority 2020"
#endif

#define SELF_PATH L"C:\\Program Files (x86)\\ossec-agent\\wazuh-agent.exe"
#define OTHER_ROOT "Another Root CA"

static HCERTSTORE fake_store = (HCERTSTORE)0x1;
static PCCERT_CONTEXT fake_cert = (PCCERT_CONTEXT)0x2;

static void expect_root_store_lookup(const char *cert_name, bool matches) {
    expect_string(wrap_CertOpenSystemStore, szSubsystemProtocol, "ROOT");
    will_return(wrap_CertOpenSystemStore, fake_store);
    will_return(wrap_CertEnumCertificatesInStore, fake_cert);
    expect_CertGetNameString_call(cert_name);
    if (matches) {
        expect_value(wrap_CertFreeCertificateContext, pCertContext, fake_cert);
    } else {
        will_return(wrap_CertEnumCertificatesInStore, NULL);
    }
    will_return(wrap_CertCloseStore, TRUE);
}

static void expect_self_path(DWORD length) {
    will_return(wrap_GetModuleFileNameW, SELF_PATH);
    will_return(wrap_GetModuleFileNameW, length);
}

static void test_check_ca_available_found(void **state) {
    expect_root_store_lookup(CA_NAME, true);

    assert_int_equal(check_ca_available(), ERROR_SUCCESS);
}

static void test_check_ca_available_installed_on_demand(void **state) {
    expect_root_store_lookup(OTHER_ROOT, false);
    expect_self_path(wcslen(SELF_PATH));
    expect_WinVerifyTrust_call(SELF_PATH, ERROR_SUCCESS);
    expect_root_store_lookup(CA_NAME, true);

    assert_int_equal(check_ca_available(), ERROR_SUCCESS);
}

static void test_check_ca_available_installed_despite_failed_verification(void **state) {
    expect_root_store_lookup(OTHER_ROOT, false);
    expect_self_path(wcslen(SELF_PATH));
    expect_WinVerifyTrust_call(SELF_PATH, CERT_E_EXPIRED);
    expect_root_store_lookup(CA_NAME, true);

    assert_int_equal(check_ca_available(), ERROR_SUCCESS);
}

static void test_check_ca_available_untrusted_signature(void **state) {
    expect_root_store_lookup(OTHER_ROOT, false);
    expect_self_path(wcslen(SELF_PATH));
    expect_WinVerifyTrust_call(SELF_PATH, CERT_E_UNTRUSTEDROOT);
    expect_root_store_lookup(OTHER_ROOT, false);

    assert_int_not_equal(check_ca_available(), ERROR_SUCCESS);
}

static void test_check_ca_available_signed_by_other_root(void **state) {
    expect_root_store_lookup(OTHER_ROOT, false);
    expect_self_path(wcslen(SELF_PATH));
    expect_WinVerifyTrust_call(SELF_PATH, ERROR_SUCCESS);
    expect_root_store_lookup(OTHER_ROOT, false);

    assert_int_not_equal(check_ca_available(), ERROR_SUCCESS);
}

static void test_check_ca_available_no_module_path(void **state) {
    expect_root_store_lookup(OTHER_ROOT, false);
    expect_self_path(0);

    assert_int_not_equal(check_ca_available(), ERROR_SUCCESS);
}

static void test_check_ca_available_truncated_module_path(void **state) {
    expect_root_store_lookup(OTHER_ROOT, false);
    expect_self_path(MAX_PATH);

    assert_int_not_equal(check_ca_available(), ERROR_SUCCESS);
}

static void test_check_ca_available_store_open_error(void **state) {
    expect_string(wrap_CertOpenSystemStore, szSubsystemProtocol, "ROOT");
    will_return(wrap_CertOpenSystemStore, NULL);

    SetLastError(ERROR_ACCESS_DENIED);
    assert_int_equal(check_ca_available(), ERROR_ACCESS_DENIED);
}

// is_catalog_unavailable_error

static void test_is_catalog_unavailable_error_rpc_unavailable(void **state) {
    assert_true(is_catalog_unavailable_error(RPC_S_SERVER_UNAVAILABLE));
    assert_true(is_catalog_unavailable_error(HRESULT_FROM_WIN32(RPC_S_SERVER_UNAVAILABLE)));
    assert_true(is_catalog_unavailable_error(RPC_S_CALL_CANCELLED));
    assert_true(is_catalog_unavailable_error(RPC_S_COMM_FAILURE));
    assert_true(is_catalog_unavailable_error(EPT_S_NOT_REGISTERED));
    assert_true(is_catalog_unavailable_error(ERROR_SERVICE_NOT_ACTIVE));
    assert_true(is_catalog_unavailable_error(ERROR_SHUTDOWN_IN_PROGRESS));
}

static void test_is_catalog_unavailable_error_definitive(void **state) {
    assert_false(is_catalog_unavailable_error(ERROR_SUCCESS));
    assert_false(is_catalog_unavailable_error(ERROR_NOT_FOUND));
    assert_false(is_catalog_unavailable_error(HRESULT_FROM_WIN32(ERROR_NOT_FOUND)));
    assert_false(is_catalog_unavailable_error(ERROR_INVALID_PARAMETER));
    assert_false(is_catalog_unavailable_error((DWORD)TRUST_E_NOSIGNATURE));
}

// verify_hash_and_pe_signature

static wchar_t module_path[MAX_PATH];

static int setup_module_file(void **state) {
    // get_file_hash opens the file for real, so the tests verify an existing file.
    FILE *fp = fopen("test_cryptography_module.dll", "wb");

    if (!fp) {
        return -1;
    }
    fputs("module", fp);
    fclose(fp);

    if (!GetFullPathNameW(L"test_cryptography_module.dll", MAX_PATH, module_path, NULL)) {
        return -1;
    }
    return 0;
}

static int teardown_module_file(void **state) {
    remove("test_cryptography_module.dll");
    return 0;
}

static void test_verify_hash_and_pe_signature_embedded_signature(void **state) {
    DWORD catalog_error = ERROR_SUCCESS;

    expect_WinVerifyTrust_call(module_path, ERROR_SUCCESS);

    assert_int_equal(verify_hash_and_pe_signature(module_path, &catalog_error), OS_SUCCESS);
}

static void test_verify_hash_and_pe_signature_catalog_signed(void **state) {
    DWORD catalog_error = ERROR_SUCCESS;

    expect_WinVerifyTrust_call(module_path, TRUST_E_NOSIGNATURE);
    expect_CryptCATAdminAcquireContext_call(ERROR_SUCCESS);
    expect_CryptCATAdminEnumCatalogFromHash_call(ERROR_SUCCESS);

    assert_int_equal(verify_hash_and_pe_signature(module_path, &catalog_error), OS_SUCCESS);
}

static void test_verify_hash_and_pe_signature_not_in_catalog(void **state) {
    DWORD catalog_error = ERROR_SUCCESS;

    expect_WinVerifyTrust_call(module_path, TRUST_E_NOSIGNATURE);
    expect_CryptCATAdminAcquireContext_call(ERROR_SUCCESS);
    expect_CryptCATAdminEnumCatalogFromHash_call(ERROR_NOT_FOUND);

    assert_int_equal(verify_hash_and_pe_signature(module_path, &catalog_error), OS_INVALID);
}

static void test_verify_hash_and_pe_signature_catalog_lookup_unavailable(void **state) {
    DWORD catalog_error = ERROR_SUCCESS;

    expect_WinVerifyTrust_call(module_path, TRUST_E_NOSIGNATURE);
    expect_CryptCATAdminAcquireContext_call(ERROR_SUCCESS);
    expect_CryptCATAdminEnumCatalogFromHash_call(RPC_S_SERVER_UNAVAILABLE);

    assert_int_equal(verify_hash_and_pe_signature(module_path, &catalog_error), OS_CONNERR);
    assert_int_equal(catalog_error, RPC_S_SERVER_UNAVAILABLE);
}

static void test_verify_hash_and_pe_signature_catalog_context_unavailable(void **state) {
    DWORD catalog_error = ERROR_SUCCESS;

    expect_WinVerifyTrust_call(module_path, TRUST_E_NOSIGNATURE);
    expect_CryptCATAdminAcquireContext_call(EPT_S_NOT_REGISTERED);

    assert_int_equal(verify_hash_and_pe_signature(module_path, &catalog_error), OS_CONNERR);
    assert_int_equal(catalog_error, EPT_S_NOT_REGISTERED);
}

static void test_verify_hash_and_pe_signature_catalog_unavailable_no_error_output(void **state) {
    expect_WinVerifyTrust_call(module_path, TRUST_E_NOSIGNATURE);
    expect_CryptCATAdminAcquireContext_call(ERROR_SUCCESS);
    expect_CryptCATAdminEnumCatalogFromHash_call(RPC_S_SERVER_UNAVAILABLE);

    assert_int_equal(verify_hash_and_pe_signature(module_path, NULL), OS_CONNERR);
}

static void test_verify_hash_and_pe_signature_bad_digest_catalog_unavailable(void **state) {
    DWORD catalog_error = ERROR_SUCCESS;

    // An embedded signature that does not match the file is evidence of tampering, whatever the catalog says.
    expect_WinVerifyTrust_call(module_path, TRUST_E_BAD_DIGEST);
    expect_CryptCATAdminAcquireContext_call(ERROR_SUCCESS);
    expect_CryptCATAdminEnumCatalogFromHash_call(RPC_S_SERVER_UNAVAILABLE);

    assert_int_equal(verify_hash_and_pe_signature(module_path, &catalog_error), OS_INVALID);
}

static void test_verify_hash_and_pe_signature_invalid_signature_catalog_unavailable(void **state) {
    DWORD catalog_error = ERROR_SUCCESS;

    // WinVerifyTrust also returns TRUST_E_NOSIGNATURE for a signature that is present but invalid. Only the last
    // error tells it apart from a file without any signature.
    expect_WinVerifyTrust_call_last_error(module_path, TRUST_E_NOSIGNATURE, (DWORD)TRUST_E_BAD_DIGEST);
    expect_CryptCATAdminAcquireContext_call(ERROR_SUCCESS);
    expect_CryptCATAdminEnumCatalogFromHash_call(RPC_S_SERVER_UNAVAILABLE);

    assert_int_equal(verify_hash_and_pe_signature(module_path, &catalog_error), OS_INVALID);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_check_ca_available_found),
        cmocka_unit_test(test_check_ca_available_installed_on_demand),
        cmocka_unit_test(test_check_ca_available_installed_despite_failed_verification),
        cmocka_unit_test(test_check_ca_available_untrusted_signature),
        cmocka_unit_test(test_check_ca_available_signed_by_other_root),
        cmocka_unit_test(test_check_ca_available_no_module_path),
        cmocka_unit_test(test_check_ca_available_truncated_module_path),
        cmocka_unit_test(test_check_ca_available_store_open_error),
        cmocka_unit_test(test_is_catalog_unavailable_error_rpc_unavailable),
        cmocka_unit_test(test_is_catalog_unavailable_error_definitive),
        cmocka_unit_test_setup_teardown(test_verify_hash_and_pe_signature_embedded_signature,
                                        setup_module_file, teardown_module_file),
        cmocka_unit_test_setup_teardown(test_verify_hash_and_pe_signature_catalog_signed,
                                        setup_module_file, teardown_module_file),
        cmocka_unit_test_setup_teardown(test_verify_hash_and_pe_signature_not_in_catalog,
                                        setup_module_file, teardown_module_file),
        cmocka_unit_test_setup_teardown(test_verify_hash_and_pe_signature_catalog_lookup_unavailable,
                                        setup_module_file, teardown_module_file),
        cmocka_unit_test_setup_teardown(test_verify_hash_and_pe_signature_catalog_context_unavailable,
                                        setup_module_file, teardown_module_file),
        cmocka_unit_test_setup_teardown(test_verify_hash_and_pe_signature_catalog_unavailable_no_error_output,
                                        setup_module_file, teardown_module_file),
        cmocka_unit_test_setup_teardown(test_verify_hash_and_pe_signature_bad_digest_catalog_unavailable,
                                        setup_module_file, teardown_module_file),
        cmocka_unit_test_setup_teardown(test_verify_hash_and_pe_signature_invalid_signature_catalog_unavailable,
                                        setup_module_file, teardown_module_file),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
