/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stddef.h>
#include <stdarg.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "shared.h"
#include "validate_op.h"
#include "../wrappers/wazuh/shared/expression_wrappers.h"
#include "../wrappers/wazuh/os_net/os_net_wrappers.h"
#include "../../shared/src/validate_op.c"

/* tests */

#define TEST_MOCKED

void w_validate_bytes_non_number (void **state)
{
    const char * value = "hello";
    long long expected_value = -1;

    long long ret = w_validate_bytes(value);
    assert_memory_equal(&ret, &expected_value, sizeof(long long));
}

void w_validate_bytes_bytes (void **state)
{
    const char * value = "1024B";
    long long expected_value = 1024;

    long long ret = w_validate_bytes(value);
    assert_memory_equal(&ret, &expected_value, sizeof(long long));
}

void w_validate_bytes_kilobytes (void **state)
{
    const char * value = "1024KB";
    long long expected_value = 1024*1024;

    long long ret = w_validate_bytes(value);
    assert_memory_equal(&ret, &expected_value, sizeof(long long));
}

void w_validate_bytes_megabytes (void **state)
{
    const char * value = "1024MB";
    long long expected_value = 1024*1024*1024;

    long long ret = w_validate_bytes(value);
    assert_memory_equal(&ret, &expected_value, sizeof(long long));
}

void w_validate_bytes_gigabytes (void **state)
{
    const char * value = "1024GB";
    long long expected_value = 1024 * ((long long) 1024*1024*1024);

    long long ret = w_validate_bytes(value);
    assert_memory_equal(&ret, &expected_value, sizeof(long long));
}

void w_validate_bytes_accepted_forms (void **state)
{
    assert_int_equal(w_validate_bytes("1MB"), 1024 * 1024);
    assert_int_equal(w_validate_bytes("1M"), 1024 * 1024);
    assert_int_equal(w_validate_bytes("1mb"), 1024 * 1024);
    assert_int_equal(w_validate_bytes("2k"), 2048);
    assert_int_equal(w_validate_bytes("1g"), 1024LL * 1024 * 1024);
    assert_int_equal(w_validate_bytes("512"), 512);
    assert_int_equal(w_validate_bytes("0"), 0);
    assert_int_equal(w_validate_bytes("1MB "), 1024 * 1024);
    assert_int_equal(w_validate_bytes("1MB\n"), 1024 * 1024);
    assert_int_equal(w_validate_bytes(" 512 "), 512);
    assert_int_equal(w_validate_bytes("4MiB"), 4 * 1024 * 1024);
    assert_int_equal(w_validate_bytes("50mib"), 50 * 1024 * 1024);
    assert_int_equal(w_validate_bytes("2KiB"), 2048);
    assert_int_equal(w_validate_bytes("1GiB"), 1024LL * 1024 * 1024);
    assert_int_equal(w_validate_bytes("1Mi"), 1024 * 1024);
}

void w_validate_bytes_typos_are_rejected (void **state)
{
    assert_int_equal(w_validate_bytes("1.5MB"), -1);
    assert_int_equal(w_validate_bytes("1 MB"), -1);
    assert_int_equal(w_validate_bytes("512 KB"), -1);
    assert_int_equal(w_validate_bytes("1MBx"), -1);
    assert_int_equal(w_validate_bytes("1M B"), -1);
    assert_int_equal(w_validate_bytes("1MM"), -1);
    assert_int_equal(w_validate_bytes("10X"), -1);
    assert_int_equal(w_validate_bytes("1.5"), -1);
    assert_int_equal(w_validate_bytes("1 M"), -1);
    assert_int_equal(w_validate_bytes(""), -1);
    assert_int_equal(w_validate_bytes("-1MB"), -1);
    assert_int_equal(w_validate_bytes("1iB"), -1);
    assert_int_equal(w_validate_bytes("1MiBx"), -1);
    assert_int_equal(w_validate_bytes("1MiiB"), -1);
    assert_int_equal(w_validate_bytes("1Mi B"), -1);
}

void w_validate_bytes_overflow_is_rejected (void **state)
{
    assert_int_equal(w_validate_bytes("9223372036854775G"), -1);
    assert_int_equal(w_validate_bytes("99999999999999999999"), -1);
}

void OS_IsValidIP_null(void **state)
{
    int ret = OS_IsValidIP(NULL, NULL);
    assert_int_equal(ret, 0);
}

void OS_IsValidIP_any(void **state)
{
    int ret = OS_IsValidIP("any", NULL);
    assert_int_equal(ret, 2);
}

void OS_IsValidIP_any_struct(void **state)
{
    int ret = 0;
    os_ip *ret_ip;

    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    ret = OS_IsValidIP("any", ret_ip);
    assert_int_equal(ret, 2);
    assert_int_equal(ret_ip->is_ipv6, FALSE);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_not_valid_ip(void **state)
{
    unsigned int i = 0;
    while (ip_address_regex[i] != NULL) {
        expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
        will_return(__wrap_w_expression_compile, true);
        will_return(__wrap_w_expression_match, false);
        i++;
    }

    int ret = OS_IsValidIP("12.0", NULL);
    assert_int_equal(ret, 0);
}

void OS_IsValidIP_valid_multi_ipv4(void **state)
{
    const char * ip_to_test[] = {
        "1.1.1.1",
        "255.255.255.255",
        "100.100.100.100",
        "10.10.10.10",
        "111.111.111.111",
        "222.222.222.222",
        "127.0.0.1",
        NULL,
    };

    int ret = 0;
    os_ip *ret_ip;

    for (int i = 0; ip_to_test[i] != NULL; i++) {

        os_calloc(1, sizeof(os_ip), ret_ip);

        expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
        will_return(__wrap_w_expression_compile, true);
        will_return(__wrap_w_expression_match, true);

        expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
        will_return(__wrap_w_expression_compile, true);
        will_return(__wrap_w_expression_match, -1);
        will_return(__wrap_w_expression_match, ip_to_test);

        will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);

        ret = OS_IsValidIP(ip_to_test[i], ret_ip);
        assert_string_equal(ip_to_test[i], ret_ip->ip);
        assert_int_equal(ret, 1);
        assert_int_equal(ret_ip->is_ipv6, FALSE);

        w_free_os_ip(ret_ip);
    }
}

void OS_IsValidIP_not_valid_multi_ipv4(void **state)
{
    const char * ip_to_test[] = {
        // more or less than 4 octets
        "111",
        "01.01",
        "01.01.01",
        "10.10.10.10.10",
        "222.222.222.222.222",
        // octet limit exceeded (more than 255)
        "333.333.334.334",
        "256.1.01.001",
        "1.1.1.256",
        "327.0.0.1",
        "4000.00.0.1",
        // ip with index limit exceeded (more than 32)
        "10.10.10.10/",
        "10.10.10.10/33",
        "10.10.10.10/99",
        "10.10.10.10/123",
        "10.10.10.10/12345",
        // ip with extra 0
        "01.01.01.01",
        "001.001.001.001",
        "000.00.0.1",
        // ip with invalid netmask
        "1.1.1.10/36.255.255",
        "1.1.1.1/36.1.1.256",
        "1.1.1.300/36.1.1.255",
        NULL,
    };

    int ret = 0;
    os_ip *ret_ip;

    for (int i = 0; ip_to_test[i] != NULL; i++) {

        os_calloc(1, sizeof(os_ip), ret_ip);

        expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
        will_return(__wrap_w_expression_compile, true);
        will_return(__wrap_w_expression_match, true);

        unsigned int a = 0;
        while (ip_address_regex[a] != NULL) {
            expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
            will_return(__wrap_w_expression_compile, true);
            will_return(__wrap_w_expression_match, false);
            a++;
        }

        ret = OS_IsValidIP(ip_to_test[i], ret_ip);
        assert_string_equal(ip_to_test[i], ret_ip->ip);
        assert_int_equal(ret, 0);

        w_free_os_ip(ret_ip);
    }
}

void OS_IsValidIP_valid_ipv4_CIDR(void **state)
{
    char ip_to_test[] = {"192.168.10.12/32"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "192.168.10.12");
    will_return(__wrap_w_expression_match, "32");

    will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);

    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_string_equal(ip_to_test, ret_ip->ip);
    assert_int_equal(ret, 2);
    assert_int_equal(ret_ip->is_ipv6, FALSE);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_fail(void **state)
{
    char ip_to_test[] = {"192.168.10.12/32"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "192.168.10.12");
    will_return(__wrap_w_expression_match, "32");

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);

    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_zero_fail(void **state)
{
    char ip_to_test[] = {"0.0.0.0/32"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "0.0.0");
    will_return(__wrap_w_expression_match, "32");

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);

    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_zero_pass(void **state)
{
    char ip_to_test[] = {"0.0.0.0/32"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "0.0.0.0");
    will_return(__wrap_w_expression_match, "32");

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);

    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_int_equal(ret, 2);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_netmask(void **state)
{
    char ip_to_test[] = {"32.32.32.32/255.255.255.255"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "32.32.32.32");
    will_return(__wrap_w_expression_match, "255.255.255.255");

    will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);
    will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);


    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_string_equal(ip_to_test, ret_ip->ip);
    assert_int_equal(ret, 2);
    assert_int_equal(ret_ip->is_ipv6, FALSE);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_0_netmask(void **state)
{
    char ip_to_test[] = {"0.0.0.0/255.255.255.255"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "0.0.0.0");
    will_return(__wrap_w_expression_match, "255.255.255.255");

    will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);
    will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);

    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_string_equal(ip_to_test, ret_ip->ip);
    assert_int_equal(ret, 2);
    assert_int_equal(ret_ip->is_ipv6, FALSE);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_netmask_0(void **state)
{
    char ip_to_test[] = {"16.16.16.16/255.255.255.0"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "16.16.16.16");
    will_return(__wrap_w_expression_match, "255.255.255.0");

    will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);
    will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);

    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_string_equal(ip_to_test, ret_ip->ip);
    assert_int_equal(ret, 2);
    assert_int_equal(ret_ip->is_ipv6, FALSE);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_netmask_fail(void **state)
{
    char ip_to_test[] = {"32.32.32.32/255.255.255.255"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "32.32.32.32");
    will_return(__wrap_w_expression_match, "255.255.255.255");

    will_return(__wrap_get_ipv4_numeric, OS_SUCCESS);
    will_return(__wrap_get_ipv4_numeric, OS_INVALID);


    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_sub_string_0(void **state)
{
    char ip_to_test[] = {"32.32.32.32/255.255.255.255"};

    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "32.32.32.32");
    will_return(__wrap_w_expression_match, "255.255.255.255");

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0xFFFFFFFF);

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0xFFFFFFFF);

    int ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_int_equal(ret, 2);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv4_netmask_0_NULL_struct(void **state)
{
    char ip_to_test[] = {"16.16.16.16/255.255.255.0"};

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "16.16.16.16");
    will_return(__wrap_w_expression_match, "255.255.255.0");

    int ret = OS_IsValidIP(ip_to_test, NULL);
    assert_int_equal(ret, 2);
}

void OS_IsValidIP_valid_multi_ipv6(void **state)
{
    const char * ip_to_test[] = {
        "2001:db8:abcd:0012:0000:0000:0000:0000",
        "2001:db8:abcd:0012:ffff:ffff:ffff:ffff",
        "fe80::ceaf:9ff2:b33c:1ca7",
        "11AA:11AA:11AA:11AA:11AA:11AA:11AA:11AA",
        "11AA::11AA:11AA:11AA:11AA:11AA:11AA",
        "11AA::11AA:11AA:11AA:11AA:11AA",
        "11AA::11AA:11AA:11AA:11AA",
        "11AA::11AA:11AA:11AA",
        "11AA::11AA:11AA",
        "11AA::11AA",
        "11AA:11AA:11AA:11AA:11AA:11AA::11AA",
        "11AA:11AA:11AA:11AA:11AA::11AA",
        "11AA:11AA:11AA:11AA::11AA",
        "11AA:11AA:11AA::11AA",
        "11AA:11AA::11AA",
        "11AA::11AA",
        "11AA::11AA:11AA:11AA:11AA:11AA:11AA",
        "11AA:11AA::11AA:11AA:11AA:11AA:11AA",
        "11AA:11AA:11AA::11AA:11AA:11AA:11AA",
        "11AA:11AA:11AA:11AA::11AA:11AA:11AA",
        "11AA:11AA:11AA:11AA:11AA::11AA:11AA",
        "11AA:11AA:11AA:11AA:11AA:11AA::11AA",
        "11AA:11AA:11AA:11AA:11AA:11AA:11AA::",
        "11AA:11AA:11AA:11AA:11AA:11AA::",
        "11AA:11AA:11AA:11AA:11AA::",
        "11AA:11AA:11AA:11AA::",
        "11AA:11AA:11AA::",
        "11AA:11AA::",
        "11AA::",
        "::11AA:11AA:11AA:11AA:11AA:11AA:11AA",
        "::11AA:11AA:11AA:11AA:11AA:11AA",
        "::11AA:11AA:11AA:11AA:11AA",
        "::11AA:11AA:11AA:11AA",
        "::11AA:11AA:11AA",
        "::11AA:11AA",
        "::11AA",
        "::",
        "::ffff:10.2.3.1",
        NULL,
    };

    int ret = 0;
    os_ip *ret_ip;

    for (int i = 0; ip_to_test[i] != NULL; i++) {

        os_calloc(1, sizeof(os_ip), ret_ip);

        expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
        will_return(__wrap_w_expression_compile, true);
        will_return(__wrap_w_expression_match, true);

        /* First call to __wrap_w_expression_match fail */
        expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
        will_return(__wrap_w_expression_compile, true);
        will_return(__wrap_w_expression_match, false);

        /* Second call to __wrap_w_expression_match pass */
        expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
        will_return(__wrap_w_expression_compile, true);
        will_return(__wrap_w_expression_match, -1);
        will_return(__wrap_w_expression_match, ip_to_test);

        will_return(__wrap_get_ipv6_numeric, OS_SUCCESS);
        will_return(__wrap_get_ipv6_numeric, OS_SUCCESS);

        ret = OS_IsValidIP(ip_to_test[i], ret_ip);
        //assert_string_equal(ip_to_test[i], ret_ip->ip);
        assert_int_equal(ret, 1);
        assert_int_equal(ret_ip->is_ipv6, TRUE);
        assert_non_null(ret_ip->ipv6->ip_address);

        w_free_os_ip(ret_ip);
    }
}

void OS_IsValidIP_not_valid_multi_ipv6(void **state)
{

    const char * ip_to_test[] = {
        "::11AA:11AA:11AA:11AA:11AA::11AA",
        "::11AA:11AA:11AA:11AA:11AA:11AA:",
        "::11AA:11AA::11AA:11AA:11AA:",
        "::11AA:11AA:11AA:11AA:::",
        "::11AA::11AA:11AA::11AA:11AA:11AA::11AA",
        "11AA:11AA:11AA:11AA:11AA:11AA:11AA:11AA:11AA",
        "GGAA:11AA:11AA:11AA:11AA:11AA:11AA:11AA",
        NULL,
    };

    int ret = 0;
    os_ip *ret_ip;

    for (int i = 0; ip_to_test[i] != NULL; i++) {

        os_calloc(1, sizeof(os_ip), ret_ip);

        expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
        will_return(__wrap_w_expression_compile, true);
        will_return(__wrap_w_expression_match, true);

        int a = 0;
        while (ip_address_regex[a] != NULL) {
            expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
            will_return(__wrap_w_expression_compile, true);
            will_return(__wrap_w_expression_match, false);
            a++;
        }

        ret = OS_IsValidIP(ip_to_test[i], ret_ip);
        assert_string_equal(ip_to_test[i], ret_ip->ip);
        assert_int_equal(ret, 0);

        w_free_os_ip(ret_ip);
    }
}

void OS_IsValidIP_valid_ipv6_prefix(void **state)
{
    char ip_to_test[] = {"2001:db8:abcd:0012:0000:0000:0000:0000/60"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    /* First call to __wrap_w_expression_match fail */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, false);

    /* Second call to __wrap_w_expression_match pass */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "2001:db8:abcd:0012:0000:0000:0000:0000");
    will_return(__wrap_w_expression_match, "60");

    will_return(__wrap_get_ipv6_numeric, OS_SUCCESS);
    will_return(__wrap_get_ipv6_numeric, OS_SUCCESS);

    ret = OS_IsValidIP(ip_to_test, ret_ip);
    //assert_string_equal(ip_to_test, ret_ip->ip);
    assert_int_equal(ret, 2);
    assert_int_equal(ret_ip->is_ipv6, TRUE);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv6_prefix_NULL_struct(void **state)
{
    char ip_to_test[] = {"2001:db8:abcd:0012:0000:0000:0000:0000/64"};

    /* First call to __wrap_w_expression_match fail */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, false);

    /* Second call to __wrap_w_expression_match pass */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "2001:db8:abcd:0012:0000:0000:0000:0000");
    will_return(__wrap_w_expression_match, "64");

    int ret = OS_IsValidIP(ip_to_test, NULL);
    assert_int_equal(ret, 2);
}

void OS_IsValidIP_valid_ipv6_numeric_fail(void **state)
{
    char ip_to_test[] = {"2001:db8:abcd:0012:0000:0000:0000:0000"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    /* First call to __wrap_w_expression_match fail */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, false);

    /* Second call to __wrap_w_expression_match pass */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -1);
    will_return(__wrap_w_expression_match, "2001:db8:abcd:0012:0000:0000:0000:0000");

    will_return(__wrap_get_ipv6_numeric, OS_INVALID);

    ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv6_converNetmask_fail(void **state)
{
    char ip_to_test[] = {"2001:db8:abcd:0012:0000:0000:0000:0000/64"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    /* First call to __wrap_w_expression_match fail */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, false);

    /* Second call to __wrap_w_expression_match pass */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "2001:db8:abcd:0012:0000:0000:0000:0000");
    will_return(__wrap_w_expression_match, "644");

    will_return(__wrap_get_ipv6_numeric, OS_SUCCESS);

    ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IsValidIP_valid_ipv6_sub_string_0(void **state)
{
    char ip_to_test[] = {"2001:db8:abcd:0012:0000:0000:0000:0000/64"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, true);

    /* First call to __wrap_w_expression_match fail */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, false);

    /* Second call to __wrap_w_expression_match pass */
    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -2);
    will_return(__wrap_w_expression_match, "2001:db8:abcd:0012:0000:0000:0000:0000");
    will_return(__wrap_w_expression_match, "64");

    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0xFFFFFFFF);

    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0xFFFFFFFF);

    ret = OS_IsValidIP(ip_to_test, ret_ip);
    assert_int_equal(ret, 2);

    w_free_os_ip(ret_ip);
}

void OS_IPFound_not_valid_ip(void **state)
{
    char ip_to_test[] = {"2001::db8:abcd::0012/64"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, OS_INVALID);

    ret = OS_IPFound(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IPFound_valid_ipv4(void **state)
{
    char ip_to_test[] = {"255.255.255.255"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);
    os_strdup("255.255.255.255", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv4), ret_ip->ipv4);

    ret_ip->ipv4->ip_address = 0xFFFFFFFF;
    ret_ip->ipv4->netmask = 0xFFFFFFFF;

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0xFFFFFFFF);

    ret = OS_IPFound(ip_to_test, ret_ip);
    assert_int_equal(ret, 1);

    w_free_os_ip(ret_ip);
}

void OS_IPFound_valid_ipv4_negated(void **state)
{
    char ip_to_test[] = {"16.16.16.16"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);
    os_strdup("!16.16.16.16", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv4), ret_ip->ipv4);

    ret_ip->ipv4->ip_address = 0x10101010;
    ret_ip->ipv4->netmask = 0xFFFFFFFF;

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0x10101010);

    ret = OS_IPFound(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IPFound_valid_ipv6(void **state)
{
    char ip_to_test[] = {"1010:1010:1010:1010:1010:1010:1010:1010"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);
    os_strdup("1010:1010:1010:1010:1010:1010:1010:1010", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv6), ret_ip->ipv6);
    ret_ip->is_ipv6 = true;

    unsigned int a = 0;
    for(a = 0; a < 16; a++) {
        ret_ip->ipv6->ip_address[a] = 0x10;
    }
    for(a = 0; a < 16; a++) {
        ret_ip->ipv6->netmask[a] = 0xFF;
    }

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0x10);

    ret = OS_IPFound(ip_to_test, ret_ip);
    assert_int_equal(ret, 1);

    w_free_os_ip(ret_ip);
}

void OS_IPFound_valid_ipv6_fail(void **state)
{
    char ip_to_test[] = {"1010:1010:1010:1010:1010:1010:1010:1010"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);
    os_strdup("1010:1010:1010:1010:1010:1010:1010:1010", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv6), ret_ip->ipv6);
    ret_ip->is_ipv6 = true;

    unsigned int a = 0;
    for(a = 0; a < 16; a++) {
        ret_ip->ipv6->ip_address[a] = 0x10;
    }
    for(a = 0; a < 16; a++) {
        ret_ip->ipv6->netmask[a] = 0xFF;
    }

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0x00);

    ret = OS_IPFound(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IPFound_ipv4_query_ipv6_rule(void **state)
{
    os_ip *rule;
    os_calloc(1, sizeof(os_ip), rule);
    os_strdup("::/0", rule->ip);
    os_calloc(1, sizeof(os_ipv6), rule->ipv6);
    rule->is_ipv6 = true;

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0x0302010A);

    assert_int_equal(OS_IPFound("10.1.2.3", rule), 0);

    w_free_os_ip(rule);
}

void OS_IPFound_ipv6_query_ipv4_rule(void **state)
{
    os_ip *rule;
    os_calloc(1, sizeof(os_ip), rule);
    os_strdup("10.0.0.0/8", rule->ip);
    os_calloc(1, sizeof(os_ipv4), rule->ipv4);
    rule->is_ipv6 = false;
    rule->ipv4->ip_address = 0x0000000A;
    rule->ipv4->netmask = 0x000000FF;

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0x00);

    // The os_ipv4 allocation is 8 bytes: reading it as an os_ipv6 runs past its end.
    assert_int_equal(OS_IPFound("1010:1010:1010:1010:1010:1010:1010:1010", rule), 0);

    w_free_os_ip(rule);
}

void OS_IPFound_ipv6_query_any_rule(void **state)
{
    os_ip *rule;
    os_calloc(1, sizeof(os_ip), rule);
    os_strdup("any", rule->ip);
    os_calloc(1, sizeof(os_ipv6), rule->ipv6);
    rule->is_ipv6 = false;

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0x00);

    assert_int_equal(OS_IPFound("1010:1010:1010:1010:1010:1010:1010:1010", rule), 1);

    w_free_os_ip(rule);
}

void OS_IPFoundList_ipv6_query_ipv4_rule(void **state)
{
    os_ip **rules;
    os_calloc(2, sizeof(os_ip *), rules);
    os_calloc(1, sizeof(os_ip), rules[0]);
    os_strdup("10.0.0.0/8", rules[0]->ip);
    os_calloc(1, sizeof(os_ipv4), rules[0]->ipv4);
    rules[0]->is_ipv6 = false;
    rules[0]->ipv4->ip_address = 0x0000000A;
    rules[0]->ipv4->netmask = 0x000000FF;

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0x00);

    assert_int_equal(OS_IPFoundList("1010:1010:1010:1010:1010:1010:1010:1010", rules), 0);

    w_free_os_ip(rules[0]);
    free(rules);
}

void OS_IPFoundList_ipv4_query_ipv6_rule(void **state)
{
    os_ip **rules;
    os_calloc(2, sizeof(os_ip *), rules);
    os_calloc(1, sizeof(os_ip), rules[0]);
    os_strdup("::/0", rules[0]->ip);
    os_calloc(1, sizeof(os_ipv6), rules[0]->ipv6);
    rules[0]->is_ipv6 = true;

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0x0302010A);

    assert_int_equal(OS_IPFoundList("10.1.2.3", rules), 0);

    w_free_os_ip(rules[0]);
    free(rules);
}

void OS_IPFoundList_fail(void **state)
{
    char ip_to_test[] = {"1010:1010:1010:1010:1010:1010:1010:1010"};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, OS_INVALID);

    ret = OS_IPFoundList(ip_to_test, &ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip);
}

void OS_IPFoundList_valid_ipv4(void **state)
{
    char ip_to_test[] = {"16.16.16.32"};

    int ret = 0;
    os_ip **ret_ip;
    os_calloc(3, sizeof(os_ip *), ret_ip);
    os_calloc(1, sizeof(os_ip), ret_ip[0]);
    os_calloc(1, sizeof(os_ip), ret_ip[1]);

    os_strdup("16.16.16.16", (*ret_ip[0]).ip);
    os_calloc(1, sizeof(os_ipv4), (*ret_ip[0]).ipv4);

    (*ret_ip[0]).ipv4->ip_address = 0x10101010;
    (*ret_ip[0]).ipv4->netmask = 0xFFFFFFFF;

    os_strdup("16.16.16.32", (*ret_ip[1]).ip);
    os_calloc(1, sizeof(os_ipv4), (*ret_ip[1]).ipv4);

    (*ret_ip[1]).ipv4->ip_address = 0x10101020;
    (*ret_ip[1]).ipv4->netmask = 0xFFFFFFFF;

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0x10101020);

    ret = OS_IPFoundList(ip_to_test, ret_ip);
    assert_int_equal(ret, 1);

    w_free_os_ip(ret_ip[0]);
    w_free_os_ip(ret_ip[1]);
    free(ret_ip);
}

void OS_IPFoundList_valid_ipv4_negated(void **state)
{
    char ip_to_test[] = {"!16.16.16.16"};

    int ret = 0;
    os_ip **ret_ip;
    os_calloc(2, sizeof(os_ip *), ret_ip);
    os_calloc(1, sizeof(os_ip), ret_ip[0]);

    os_strdup("!16.16.16.16", (*ret_ip[0]).ip);
    os_calloc(1, sizeof(os_ipv4), (*ret_ip[0]).ipv4);

    (*ret_ip[0]).ipv4->ip_address = 0x10101010;
    (*ret_ip[0]).ipv4->netmask = 0xFFFFFFFF;

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0x10101010);

    ret = OS_IPFoundList(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip[0]);
    w_free_os_ip(ret_ip[1]);
    free(ret_ip);
}

void OS_IPFoundList_valid_ipv4_not_found(void **state)
{
    char ip_to_test[] = {"16.16.16.32"};

    int ret = 0;
    os_ip **ret_ip;
    os_calloc(4, sizeof(os_ip *), ret_ip);
    os_calloc(1, sizeof(os_ip), ret_ip[0]);
    os_calloc(1, sizeof(os_ip), ret_ip[1]);
    os_calloc(1, sizeof(os_ip), ret_ip[2]);

    os_strdup("16.16.16.16", (*ret_ip[0]).ip);
    os_calloc(1, sizeof(os_ipv4), (*ret_ip[0]).ipv4);

    (*ret_ip[0]).ipv4->ip_address = 0x10101010;
    (*ret_ip[0]).ipv4->netmask = 0xFFFFFFFF;

    os_strdup("16.16.16.32", (*ret_ip[1]).ip);
    os_calloc(1, sizeof(os_ipv4), (*ret_ip[1]).ipv4);

    (*ret_ip[1]).ipv4->ip_address = 0x10101020;
    (*ret_ip[1]).ipv4->netmask = 0xFFFFFFFF;

    os_strdup("16.16.32.32", (*ret_ip[2]).ip);
    os_calloc(1, sizeof(os_ipv4), (*ret_ip[2]).ipv4);

    (*ret_ip[2]).ipv4->ip_address = 0x10102020;
    (*ret_ip[2]).ipv4->netmask = 0xFFFFFFFF;

    will_return(__wrap_get_ipv4_numeric, 1);
    will_return(__wrap_get_ipv4_numeric, 0x10202020);

    ret = OS_IPFoundList(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip[0]);
    w_free_os_ip(ret_ip[1]);
    w_free_os_ip(ret_ip[2]);
    free(ret_ip);
}

void OS_IPFoundList_valid_ipv6_fail(void **state)
{
    char ip_to_test[] = {"1010:1010:1010:1010:1010:1010:1010:1010"};

    int ret = 0;
    os_ip **ret_ip;
    os_calloc(3, sizeof(os_ip *), ret_ip);
    os_calloc(1, sizeof(os_ip), ret_ip[0]);
    os_calloc(1, sizeof(os_ip), ret_ip[1]);

    for(unsigned int i = 0; i < 2; i++) {
        os_strdup("0101:0101:0101:0101:0101:0101:0101:0101", (*ret_ip[i]).ip);
        os_calloc(1, sizeof(os_ipv6), (*ret_ip[i]).ipv6);
        (*ret_ip[i]).is_ipv6 = true;

        unsigned int a = 0;
        for(a = 0; a < 16; a++) {
            (*ret_ip[i]).ipv6->ip_address[a] = 0x10;
        }
        for(a = 0; a < 16; a++) {
            (*ret_ip[i]).ipv6->netmask[a] = 0xFF;
        }
    }

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0x00);

    ret = OS_IPFoundList(ip_to_test, ret_ip);
    assert_int_equal(ret, 0);

    w_free_os_ip(ret_ip[0]);
    w_free_os_ip(ret_ip[1]);
    free(ret_ip);
}

void OS_IPFoundList_valid_ipv6(void **state)
{
    char ip_to_test[] = {"1010:1010:1010:1010:1010:1010:1010:1010"};

    int ret = 0;
    os_ip **ret_ip;
    os_calloc(3, sizeof(os_ip *), ret_ip);
    os_calloc(1, sizeof(os_ip), ret_ip[0]);
    os_calloc(1, sizeof(os_ip), ret_ip[1]);

    for(unsigned int i = 0; i < 2; i++) {
        os_strdup("0101:0101:0101:0101:0101:0101:0101:0101", (*ret_ip[i]).ip);
        os_calloc(1, sizeof(os_ipv6), (*ret_ip[i]).ipv6);
        (*ret_ip[i]).is_ipv6 = true;

        unsigned int a = 0;
        for(a = 0; a < 16; a++) {
            (*ret_ip[i]).ipv6->ip_address[a] = 0x20;
        }
        for(a = 0; a < 16; a++) {
            (*ret_ip[i]).ipv6->netmask[a] = 0xFF;
        }
    }

    will_return(__wrap_get_ipv4_numeric, OS_INVALID);
    will_return(__wrap_get_ipv6_numeric, 1);
    will_return(__wrap_get_ipv6_numeric, 0x20);

    ret = OS_IPFoundList(ip_to_test, ret_ip);
    assert_int_equal(ret, 1);

    w_free_os_ip(ret_ip[0]);
    w_free_os_ip(ret_ip[1]);
    free(ret_ip);
}

void OS_CIDRtoStr_any(void **state)
{
    char ip_to_test[IPSIZE] = {0};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    os_strdup("any", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv4), ret_ip->ipv4);

    ret_ip->is_ipv6 = false;
    ret_ip->ipv4->ip_address = 0x0;
    ret_ip->ipv4->netmask = 0x0;

    ret = OS_CIDRtoStr(ret_ip, ip_to_test, IPSIZE);
    assert_int_equal(ret, 0);
    assert_string_equal(ip_to_test, "any");

    w_free_os_ip(ret_ip);
}

void OS_CIDRtoStr_valid_ipv4(void **state)
{
    char ip_to_test[IPSIZE] = {0};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    os_strdup("16.16.16.16", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv4), ret_ip->ipv4);

    ret_ip->is_ipv6 = false;
    ret_ip->ipv4->ip_address = 0x10101010;
    ret_ip->ipv4->netmask = 0xFFFFFFFF;

    ret = OS_CIDRtoStr(ret_ip, ip_to_test, IPSIZE);
    assert_int_equal(ret, 0);
    assert_string_equal(ip_to_test, "16.16.16.16");

    w_free_os_ip(ret_ip);
}

void OS_CIDRtoStr_valid_ipv6CIDR_64(void **state)
{
    char ip_to_test[IPSIZE] = {0};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    os_strdup("0101:0101:0101:0101:0101:0101:0101:0101", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv6), ret_ip->ipv6);

    ret_ip->is_ipv6 = true;
    for (unsigned int a = 0; a < 8; a++) {
        ret_ip->ipv6->netmask[a] = 0xFF;
    }

    ret = OS_CIDRtoStr(ret_ip, ip_to_test, IPSIZE);
    assert_int_equal(ret, 0);
    assert_string_equal(ip_to_test, "0101:0101:0101:0101:0101:0101:0101:0101/64");

    w_free_os_ip(ret_ip);
}

void OS_CIDRtoStr_valid_ipv6CIDR_127(void **state)
{
    char ip_to_test[IPSIZE] = {0};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    os_strdup("0101:0101:0101:0101:0101:0101:0101:0101", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv6), ret_ip->ipv6);

    ret_ip->is_ipv6 = true;
    for (unsigned int a = 0; a < 15; a++) {
        ret_ip->ipv6->netmask[a] = 0xFF;
    }
    ret_ip->ipv6->netmask[15] = 0xFE;

    ret = OS_CIDRtoStr(ret_ip, ip_to_test, IPSIZE);
    assert_int_equal(ret, 0);
    assert_string_equal(ip_to_test, "0101:0101:0101:0101:0101:0101:0101:0101/127");

    w_free_os_ip(ret_ip);
}

void OS_CIDRtoStr_valid_ipv6CIDR_128(void **state)
{
    char ip_to_test[IPSIZE] = {0};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    os_strdup("0101:0101:0101:0101:0101:0101:0101:0101", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv6), ret_ip->ipv6);

    ret_ip->is_ipv6 = true;
    for (unsigned int a = 0; a < 16; a++) {
        ret_ip->ipv6->netmask[a] = 0xFF;
    }

    ret = OS_CIDRtoStr(ret_ip, ip_to_test, IPSIZE);
    assert_int_equal(ret, 0);
    assert_string_equal(ip_to_test, "0101:0101:0101:0101:0101:0101:0101:0101");

    w_free_os_ip(ret_ip);
}

void OS_CIDRtoStr_valid_ipv6(void **state)
{
    char ip_to_test[IPSIZE] = {0};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    os_strdup("0101:0101:0101:0101:0101:0101:0101:0101", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv6), ret_ip->ipv6);

    ret_ip->is_ipv6 = true;

    ret = OS_CIDRtoStr(ret_ip, ip_to_test, IPSIZE);
    assert_int_equal(ret, 0);
    assert_string_equal(ip_to_test, "0101:0101:0101:0101:0101:0101:0101:0101/0");

    w_free_os_ip(ret_ip);
}

void OS_CIDRtoStr_valid_ipv4_CIDR_24(void **state)
{
    char ip_to_test[IPSIZE] = {0};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    os_strdup("16.16.16.16", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv4), ret_ip->ipv4);

    ret_ip->is_ipv6 = false;
    ret_ip->ipv4->ip_address = 0x10101010;
    /* FFFFFF = 24 bits */
    ret_ip->ipv4->netmask = 0xFFFFFF;

    ret = OS_CIDRtoStr(ret_ip, ip_to_test, IPSIZE);
    assert_int_equal(ret, 0);
    assert_string_equal(ip_to_test, "16.16.16.16/24");

    w_free_os_ip(ret_ip);
}

void OS_CIDRtoStr_valid_ipv4_CIDR_0(void **state)
{
    char ip_to_test[IPSIZE] = {0};

    int ret = 0;
    os_ip *ret_ip;
    os_calloc(1, sizeof(os_ip), ret_ip);

    os_strdup("32.32.32.32", ret_ip->ip);
    os_calloc(1, sizeof(os_ipv4), ret_ip->ipv4);

    ret_ip->is_ipv6 = false;
    ret_ip->ipv4->ip_address = 0x20202020;
    /* Zero bits */
    ret_ip->ipv4->netmask = 0x0;

    ret = OS_CIDRtoStr(ret_ip, ip_to_test, IPSIZE);
    assert_int_equal(ret, 0);
    assert_string_equal(ip_to_test, "32.32.32.32/0");

    w_free_os_ip(ret_ip);
}

void OS_GetIPv4FromIPv6_success(void **state) {

    char address[IPSIZE + 1] = {0};
    strncpy(address, "::ffff:10.2.2.3", IPSIZE);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -1);
    will_return(__wrap_w_expression_match, "10.2.2.3");

    int ret = OS_GetIPv4FromIPv6(address, IPSIZE);

    assert_string_equal("10.2.2.3", address);
    assert_int_equal(ret, 1);
}

void OS_GetIPv4FromIPv6_netmask_success(void **state) {

    char address[IPSIZE + 1] = {0};
    strncpy(address, "::ffff:10.2.2.3/255.255.255.255", IPSIZE);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -1);
    will_return(__wrap_w_expression_match, "10.2.2.3/255.255.255.255");

    int ret = OS_GetIPv4FromIPv6(address, IPSIZE);

    assert_string_equal("10.2.2.3/255.255.255.255", address);
    assert_int_equal(ret, 1);
}

void OS_GetIPv4FromIPv6_compile_fail(void **state) {

    char address[IPSIZE + 1] = {0};
    strncpy(address, "10.2.2.4", IPSIZE);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, false);

    int ret = OS_GetIPv4FromIPv6(address, IPSIZE);

    assert_string_equal("10.2.2.4", address);
    assert_int_equal(ret, 0);
}

void OS_GetIPv4FromIPv6_match_fail(void **state) {

    char address[IPSIZE + 1] = {0};
    strncpy(address, "10.2.2.5/64", IPSIZE);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, false);

    int ret = OS_GetIPv4FromIPv6(address, IPSIZE);

    assert_string_equal("10.2.2.5/64", address);
    assert_int_equal(ret, 0);
}

void OS_GetIPv4FromIPv6_empty_group(void **state) {

    char address[IPSIZE + 1] = {0};
    strncpy(address, "::ffff:10.2.2.3/255.255.255.255", IPSIZE);

    expect_value(__wrap_w_calloc_expression_t, type, EXP_TYPE_PCRE2);
    will_return(__wrap_w_expression_compile, true);
    will_return(__wrap_w_expression_match, -1);
    will_return(__wrap_w_expression_match, NULL);

    int ret = OS_GetIPv4FromIPv6(address, IPSIZE);

    assert_string_equal("::ffff:10.2.2.3/255.255.255.255", address);
    assert_int_equal(ret, 0);
}

/* validate_op.c points the defines files at the working directory under WAZUH_UNIT_TESTING, so the
 * real reader can be driven with a real file. Only the local one is written: an absent key falls
 * through to "./internal_options.conf", and a missing defines file is not an error. */
static int setup_local_defines(void **state)
{
    (void)state;

    FILE *fp = fopen("./local_internal_options.conf", "w");
    assert_non_null(fp);
    fputs("agent.blank_value=\n"
          "agent.good_value=7\n"
          "agent.negative_value=-5\n"
          "agent.lone_minus=-\n"
          "agent.inner_minus=1-2\n"
          "agent.wraps_to_two=4294967298\n"
          "agent.wraps_to_zero=4294967296\n"
          "agent.past_long_long=99999999999999999999\n"
          "agent.below_int_min=-2147483649\n"
          "agent.int_max=2147483647\n"
          "agent.plus_sign=+5\n"
          "agent.word_value=64MiB\n"
          "agent.huge_value=2147483648\n",
          fp);
    fclose(fp);
    assert_int_equal(chmod("./local_internal_options.conf", 0640), 0); // whatever the umask

    return 0;
}

static int teardown_local_defines(void **state)
{
    (void)state;

    unlink("./local_internal_options.conf");

    return 0;
}

/* An unparseable line of the defines file is reported by its line number and the file path only.
 * Line numbers count logical lines (up to the newline), whatever the length of the line. */
extern size_t defines_bad_counts[2];

/* Each file written is a new one: forget the lines reported for the one before. */
static void write_local_defines_bytes(const char *data, size_t len)
{
    memset(defines_bad_counts, 0, sizeof(defines_bad_counts));

    FILE *fp = fopen("./local_internal_options.conf", "w");
    assert_non_null(fp);
    assert_int_equal(fwrite(data, 1, len, fp), len);
    fclose(fp);
    assert_int_equal(chmod("./local_internal_options.conf", 0640), 0); // whatever the umask
}

#define LOCAL_DEFINES_MSG(n) "(1119): Invalid line " #n " on file './local_internal_options.conf'."

void read_file_reports_line_without_dot_by_number(void **state)
{
    (void)state;
    const char data[] = "# c\n\nNODOT secret\nagent.good_value=7\n";

    unlink("./internal_options.conf");
    write_local_defines_bytes(data, sizeof(data) - 1);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(3));

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 7);
}

void read_file_reports_line_without_equal_by_number(void **state)
{
    (void)state;
    const char data[] = "agent.good_value secret\nagent.good_value=7\n";

    unlink("./internal_options.conf");
    write_local_defines_bytes(data, sizeof(data) - 1);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(1));

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 7);
}

/* A line longer than the read buffer is read in chunks; every chunk carries the number of that one line. */
void read_file_counts_a_long_line_once(void **state)
{
    (void)state;
    char data[3000 + sizeof("\nNODOT\nagent.good_value=7\n")];
    size_t len = 0;

    memset(data, 'x', 3000);
    len = 3000;
    memcpy(data + len, "\nNODOT\nagent.good_value=7\n", sizeof("\nNODOT\nagent.good_value=7\n") - 1);
    len += sizeof("\nNODOT\nagent.good_value=7\n") - 1;

    unlink("./internal_options.conf");
    write_local_defines_bytes(data, len);

    // The long line comes in three chunks, none with a dot: it is one line, reported once.
    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(1));
    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(2));

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 7);
}

/* Lines of exactly the buffer size (1023 bytes plus newline) and one byte less. */
void read_file_counts_a_line_that_fills_the_buffer(void **state)
{
    (void)state;
    char data[1023 + sizeof("\nNODOT\n")];
    size_t len;

    unlink("./internal_options.conf");

    memset(data, 'x', 1023);
    memcpy(data + 1023, "\nNODOT\n", sizeof("\nNODOT\n") - 1);
    len = 1023 + sizeof("\nNODOT\n") - 1;
    write_local_defines_bytes(data, len);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(1));
    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(2));

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);

    memset(data, 'x', 1022);
    memcpy(data + 1022, "\nNODOT\n", sizeof("\nNODOT\n") - 1);
    len = 1022 + sizeof("\nNODOT\n") - 1;
    write_local_defines_bytes(data, len);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(1));
    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(2));

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
}

void read_file_counts_a_line_with_a_nul_byte(void **state)
{
    (void)state;
    const char data_a[] = "ab\0cd\nNODOT\n";
    const char data_b[] = "\0abc\nNODOT\n";

    unlink("./internal_options.conf");

    write_local_defines_bytes(data_a, sizeof(data_a) - 1);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(1));
    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(2));

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);

    write_local_defines_bytes(data_b, sizeof(data_b) - 1);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(1));
    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(2));

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
}

/* The file is read again for every option: a bad line is reported by the first read that meets it and
 * by no later one, and a line with no '=' waits for an option of its own section. */
void read_file_reports_a_bad_line_once_per_process(void **state)
{
    (void)state;
    const char data[] = "NODOT\nremoted.noequal\nagent.good_value=7\n";

    unlink("./internal_options.conf");
    write_local_defines_bytes(data, sizeof(data) - 1);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(1));
    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 7);
    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 7);
    assert_int_equal(getDefine_Int_default("agent", "absent", 0, 10, 5), 5);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(2));
    assert_int_equal(getDefine_Int_default("remoted", "absent", 0, 10, 5), 5);
    assert_int_equal(getDefine_Int_default("remoted", "absent", 0, 10, 5), 5);
}

/* Past the 32 lines remembered per file, one message says that the rest are not listed. */
void read_file_says_once_that_more_bad_lines_are_not_listed(void **state)
{
    (void)state;
    char data[34 * 6 + 1] = "";
    // cmocka keeps the pointer of an expected string, not a copy: one buffer per message.
    char messages[32][128];

    for (int i = 0; i < 34; i++) {
        strcat(data, "NODOT\n");
    }

    unlink("./internal_options.conf");
    write_local_defines_bytes(data, strlen(data));

    for (int i = 1; i <= 32; i++) {
        snprintf(messages[i - 1], sizeof(messages[i - 1]),
                 "(1119): Invalid line %d on file './local_internal_options.conf'.", i);
        expect_string(__wrap__merror, formatted_msg, messages[i - 1]);
    }
    expect_string(__wrap__merror, formatted_msg,
                  "More than 32 invalid lines on file './local_internal_options.conf': the rest are not listed.");

    assert_int_equal(getDefine_Int_default("agent", "absent", 0, 10, 5), 5);
    assert_int_equal(getDefine_Int_default("agent", "absent", 0, 10, 5), 5);
}

void read_file_reports_last_line_without_newline(void **state)
{
    (void)state;
    const char data[] = "remoted.other=1\nagent.other=1\nNODOT";

    unlink("./internal_options.conf");
    write_local_defines_bytes(data, sizeof(data) - 1);

    expect_string(__wrap__merror, formatted_msg, LOCAL_DEFINES_MSG(3));

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
}

/* Refused: an empty value carries no digit, even where 0 would be in range. */
void getDefine_Int_default_empty_value_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for agent.blank_value: ''.");

    expect_assert_failure(getDefine_Int_default("agent", "blank_value", 0, 10, 5));
}

/* getDefine_Int_noexit() reads like getDefine_Int_default(), but an invalid value returns the default. */
void getDefine_Int_noexit_absent_key_returns_default(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_noexit("agent", "never_written", 0, 10, 5), 5);
}

void getDefine_Int_noexit_present_value_is_read(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_noexit("agent", "good_value", 0, 10, 5), 7);
}

void getDefine_Int_noexit_out_of_range_returns_default(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_noexit("agent", "good_value", 0, 6, 5), 5);
}

void getDefine_Int_noexit_not_numeric_returns_default(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_noexit("agent", "inner_minus", -20, 19, 5), 5);
}

void getDefine_Int_noexit_empty_value_returns_default(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_noexit("agent", "blank_value", 0, 10, 5), 5);
}

void getDefine_Int_default_absent_key_returns_default(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_default("agent", "never_written", 0, 10, 5), 5);
}

void getDefine_Int_default_present_value_is_read(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 7);
}

/* A negative value is read where the declared range allows it (e.g. wazuh_modules.task_nice). */
void getDefine_Int_default_negative_value_in_range_is_read(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_default("agent", "negative_value", -20, 19, 0), -5);
}

void getDefine_Int_default_negative_value_out_of_range_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for agent.negative_value: '-5'.");

    expect_assert_failure(getDefine_Int_default("agent", "negative_value", 0, 10, 5));
}

void getDefine_Int_default_lone_minus_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for agent.lone_minus: '-'.");

    expect_assert_failure(getDefine_Int_default("agent", "lone_minus", -20, 19, 0));
}

void getDefine_Int_default_inner_minus_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for agent.inner_minus: '1-2'.");

    expect_assert_failure(getDefine_Int_default("agent", "inner_minus", -20, 19, 0));
}

/* A value past the int range is refused, never wrapped (4294967298 was read as 2, 4294967296 as 0). */
void getDefine_Int_default_wrapping_value_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for agent.wraps_to_two: '4294967298'.");

    expect_assert_failure(getDefine_Int_default("agent", "wraps_to_two", 0, 2, 0));
}

void getDefine_Int_default_wrapping_to_zero_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for agent.wraps_to_zero: '4294967296'.");

    expect_assert_failure(getDefine_Int_default("agent", "wraps_to_zero", 0, 2, 0));
}

void getDefine_Int_default_past_long_long_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg,
                  "(2302): Invalid definition for agent.past_long_long: '99999999999999999999'.");

    expect_assert_failure(getDefine_Int_default("agent", "past_long_long", INT_MIN, INT_MAX, 0));
}

void getDefine_Int_default_below_int_min_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for agent.below_int_min: '-2147483649'.");

    expect_assert_failure(getDefine_Int_default("agent", "below_int_min", INT_MIN, INT_MAX, 0));
}

void getDefine_Int_default_int_max_is_read(void **state)
{
    (void)state;

    assert_int_equal(getDefine_Int_default("agent", "int_max", 0, INT_MAX, 0), INT_MAX);
}

void getDefine_Int_default_plus_sign_exits(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for agent.plus_sign: '+5'.");

    expect_assert_failure(getDefine_Int_default("agent", "plus_sign", 0, 10, 0));
}

/* getDefine_Int_nonfatal() never exits: __wrap__merror_exit has no expectation here, so a call fails the test. */
void getDefine_Int_nonfatal_present_value_is_read(void **state)
{
    (void)state;
    int value = 99;

    assert_int_equal(getDefine_Int_nonfatal("agent", "good_value", 0, 10, &value), 1);
    assert_int_equal(value, 7);
}

void getDefine_Int_nonfatal_absent_key_is_reported(void **state)
{
    (void)state;
    int value = 99;

    assert_int_equal(getDefine_Int_nonfatal("agent", "never_written", 0, 10, &value), 0);
    assert_int_equal(value, 99);
}

/* Empty, not an integer, too large for an int, or out of range: -1, value untouched, no exit. */
void getDefine_Int_nonfatal_invalid_value_is_reported(void **state)
{
    (void)state;
    int value = 99;

    assert_int_equal(getDefine_Int_nonfatal("agent", "blank_value", 0, 10, &value), -1);
    assert_int_equal(getDefine_Int_nonfatal("agent", "word_value", 0, 1073741824, &value), -1);
    assert_int_equal(getDefine_Int_nonfatal("agent", "huge_value", 0, 1073741824, &value), -1);
    assert_int_equal(getDefine_Int_nonfatal("agent", "good_value", 10, 20, &value), -1);
    assert_int_equal(value, 99);
}

#ifdef TEST_SERVER
/* wazuh.thread_stack_size, through the real reader: pthreads_op.c's call resolves to the
 * getDefine_Int_default() compiled above, which reads ./local_internal_options.conf. */
static void write_local_defines(const char *content)
{
    FILE *fp = fopen("./local_internal_options.conf", "w");
    assert_non_null(fp);
    fputs(content, fp);
    fclose(fp);
    assert_int_equal(chmod("./local_internal_options.conf", 0640), 0); // whatever the umask
}

/* A manager reads its internal options file only when it is a lone regular file that belongs to root or
 * to the user reading it and that its group and others cannot write. Anything else is ignored, so the
 * defaults apply, and reported once per process. */
extern bool defines_refusal_reported;
extern bool defines_open_error_reported;

#define DEFINES_REFUSED_MSG                                                                                           \
    "Ignoring './local_internal_options.conf': it must be a lone regular file owned by root, not writable by "       \
    "group or others."

static int setup_refused_defines(void **state)
{
    (void)state;
    unlink("./local_internal_options.conf");
    unlink("./internal_options.conf");
    unlink("./defines_target.conf");
    defines_refusal_reported = false;
    defines_open_error_reported = false;
    return 0;
}

static int teardown_refused_defines(void **state)
{
    (void)state;
    rmdir("./local_internal_options.conf");
    unlink("./local_internal_options.conf");
    unlink("./defines_target.conf");
    defines_refusal_reported = false;
    defines_open_error_reported = false;
    return 0;
}

static void write_defines_target(void)
{
    FILE *fp = fopen("./defines_target.conf", "w");
    assert_non_null(fp);
    fputs("agent.good_value=7\n", fp);
    fclose(fp);
    assert_int_equal(chmod("./defines_target.conf", 0640), 0);
}

void read_file_lone_regular_file_is_read(void **state)
{
    (void)state;
    write_local_defines("agent.good_value=7\n");

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 7);
    assert_false(defines_refusal_reported);
}

void read_file_symbolic_link_is_ignored(void **state)
{
    (void)state;
    write_defines_target();
    assert_int_equal(symlink("./defines_target.conf", "./local_internal_options.conf"), 0);

    expect_string(__wrap__merror, formatted_msg, DEFINES_REFUSED_MSG);

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);

    // Every option reads the file again: the refusal is reported once
    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
}

void read_file_hard_linked_file_is_ignored(void **state)
{
    (void)state;
    write_defines_target();
    assert_int_equal(link("./defines_target.conf", "./local_internal_options.conf"), 0);

    expect_string(__wrap__merror, formatted_msg, DEFINES_REFUSED_MSG);

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
}

void read_file_group_writable_file_is_ignored(void **state)
{
    (void)state;
    write_local_defines("agent.good_value=7\n");
    assert_int_equal(chmod("./local_internal_options.conf", 0660), 0);

    expect_string(__wrap__merror, formatted_msg, DEFINES_REFUSED_MSG);

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
}

void read_file_world_writable_file_is_ignored(void **state)
{
    (void)state;
    write_local_defines("agent.good_value=7\n");
    assert_int_equal(chmod("./local_internal_options.conf", 0646), 0);

    expect_string(__wrap__merror, formatted_msg, DEFINES_REFUSED_MSG);

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
}

/* A FIFO with no writer would block a plain open for ever: it is refused without waiting. */
void read_file_fifo_is_ignored_without_blocking(void **state)
{
    (void)state;
    assert_int_equal(mkfifo("./local_internal_options.conf", 0640), 0);

    expect_string(__wrap__merror, formatted_msg, DEFINES_REFUSED_MSG);

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
}

/* A directory at the name is not a file to refuse but an open that fails: reported once as well, not
 * once per option. */
void read_file_open_failure_is_reported_once(void **state)
{
    (void)state;
    assert_int_equal(mkdir("./local_internal_options.conf", 0750), 0);

    // Either outcome names the file once: a directory cannot be opened as the file on some systems
    // and is opened and refused as not regular on others.
    expect_any(__wrap__merror, formatted_msg);

    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
    assert_int_equal(getDefine_Int_default("agent", "good_value", 0, 10, 5), 5);
    assert_true(defines_refusal_reported != defines_open_error_reported);
}

/* An option without a default has nothing to fall back to: with the file ignored it is not found. */
void read_file_ignored_file_leaves_a_required_option_unset(void **state)
{
    (void)state;
    write_local_defines("agent.good_value=7\n");
    assert_int_equal(chmod("./local_internal_options.conf", 0660), 0);

    expect_string(__wrap__merror, formatted_msg, DEFINES_REFUSED_MSG);
    expect_string(__wrap__merror_exit, formatted_msg, "(2301): Definition not found for: 'agent.good_value'.");

    expect_assert_failure(getDefine_Int("agent", "good_value", 0, 10));
}

static int setup_thread_stack_size_absent(void **state)
{
    (void)state;
    write_local_defines("agent.good_value=7\n");
    return 0;
}

static int setup_thread_stack_size_valid(void **state)
{
    (void)state;
    write_local_defines("wazuh.thread_stack_size=4096\n");
    return 0;
}

static int setup_thread_stack_size_out_of_range(void **state)
{
    (void)state;
    write_local_defines("wazuh.thread_stack_size=100\n");
    return 0;
}

/* Absent on a manager: the 8192 KiB default, in bytes. */
void w_thread_stack_size_absent_is_default(void **state)
{
    (void)state;

    assert_int_equal(w_thread_stack_size(), 8192 * 1024);
}

void w_thread_stack_size_present_is_read(void **state)
{
    (void)state;

    assert_int_equal(w_thread_stack_size(), 4096 * 1024);
}

/* What every manager daemon's -t runs: a value its first thread would refuse is refused here. */
void w_validate_shared_internal_options_refuses_out_of_range_stack_size(void **state)
{
    (void)state;

    expect_string(__wrap__merror_exit, formatted_msg, "(2302): Invalid definition for wazuh.thread_stack_size: '100'.");

    expect_assert_failure(w_validate_shared_internal_options());
}

void w_validate_shared_internal_options_accepts_valid_stack_size(void **state)
{
    (void)state;

    w_validate_shared_internal_options();
}

/* A running daemon keeps the stack size it validated at start: an out-of-range value written to the
 * file afterwards neither changes its threads' stack size nor makes it exit when it starts a thread. */
void w_thread_stack_size_in_use_ignores_later_edits(void **state)
{
    (void)state;

    w_validate_shared_internal_options();
    assert_int_equal(w_thread_stack_size_in_use(), 4096 * 1024);

    write_local_defines("wazuh.thread_stack_size=100\n");

    assert_int_equal(w_thread_stack_size_in_use(), 4096 * 1024);
}
#endif

int main(void) {

    const struct CMUnitTest tests[] = {
        // Tests w_validate_bytes
        cmocka_unit_test(w_validate_bytes_non_number),
        cmocka_unit_test(w_validate_bytes_bytes),
        cmocka_unit_test(w_validate_bytes_kilobytes),
        cmocka_unit_test(w_validate_bytes_megabytes),
        cmocka_unit_test(w_validate_bytes_gigabytes),
        cmocka_unit_test(w_validate_bytes_accepted_forms),
        cmocka_unit_test(w_validate_bytes_typos_are_rejected),
        cmocka_unit_test(w_validate_bytes_overflow_is_rejected),
        // Test OS_IsValidIP
        cmocka_unit_test(OS_IsValidIP_null),
        cmocka_unit_test(OS_IsValidIP_any),
        cmocka_unit_test(OS_IsValidIP_any_struct),
        cmocka_unit_test(OS_IsValidIP_not_valid_ip),
        cmocka_unit_test(OS_IsValidIP_valid_multi_ipv4),
        cmocka_unit_test(OS_IsValidIP_not_valid_multi_ipv4),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_CIDR),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_fail),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_zero_fail),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_zero_pass),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_netmask),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_0_netmask),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_netmask_0),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_netmask_fail),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_sub_string_0),
        cmocka_unit_test(OS_IsValidIP_valid_ipv4_netmask_0_NULL_struct),
        cmocka_unit_test(OS_IsValidIP_valid_multi_ipv6),
        cmocka_unit_test(OS_IsValidIP_not_valid_multi_ipv6),
        cmocka_unit_test(OS_IsValidIP_valid_ipv6_prefix),
        cmocka_unit_test(OS_IsValidIP_valid_ipv6_prefix_NULL_struct),
        cmocka_unit_test(OS_IsValidIP_valid_ipv6_numeric_fail),
        cmocka_unit_test(OS_IsValidIP_valid_ipv6_converNetmask_fail),
        cmocka_unit_test(OS_IsValidIP_valid_ipv6_sub_string_0),
        // Test OS_IPFound
        cmocka_unit_test(OS_IPFound_not_valid_ip),
        cmocka_unit_test(OS_IPFound_valid_ipv4),
        cmocka_unit_test(OS_IPFound_valid_ipv4_negated),
        cmocka_unit_test(OS_IPFound_valid_ipv6),
        cmocka_unit_test(OS_IPFound_valid_ipv6_fail),
        cmocka_unit_test(OS_IPFound_ipv4_query_ipv6_rule),
        cmocka_unit_test(OS_IPFound_ipv6_query_ipv4_rule),
        cmocka_unit_test(OS_IPFound_ipv6_query_any_rule),
        // Test OS_IPFoundList
        cmocka_unit_test(OS_IPFoundList_fail),
        cmocka_unit_test(OS_IPFoundList_valid_ipv4),
        cmocka_unit_test(OS_IPFoundList_valid_ipv4_negated),
        cmocka_unit_test(OS_IPFoundList_valid_ipv4_not_found),
        cmocka_unit_test(OS_IPFoundList_valid_ipv6_fail),
        cmocka_unit_test(OS_IPFoundList_valid_ipv6),
        cmocka_unit_test(OS_IPFoundList_ipv4_query_ipv6_rule),
        cmocka_unit_test(OS_IPFoundList_ipv6_query_ipv4_rule),
        // Test OS_CIDRtoStr
        cmocka_unit_test(OS_CIDRtoStr_any),
        cmocka_unit_test(OS_CIDRtoStr_valid_ipv4),
        cmocka_unit_test(OS_CIDRtoStr_valid_ipv6),
        cmocka_unit_test(OS_CIDRtoStr_valid_ipv6CIDR_64),
        cmocka_unit_test(OS_CIDRtoStr_valid_ipv6CIDR_127),
        cmocka_unit_test(OS_CIDRtoStr_valid_ipv6CIDR_128),
        cmocka_unit_test(OS_CIDRtoStr_valid_ipv4_CIDR_24),
        cmocka_unit_test(OS_CIDRtoStr_valid_ipv4_CIDR_0),
        // Test OS_GetIPv4FromIPv6
        cmocka_unit_test(OS_GetIPv4FromIPv6_success),
        cmocka_unit_test(OS_GetIPv4FromIPv6_netmask_success),
        cmocka_unit_test(OS_GetIPv4FromIPv6_compile_fail),
        cmocka_unit_test(OS_GetIPv4FromIPv6_match_fail),
        cmocka_unit_test(OS_GetIPv4FromIPv6_empty_group),
        // Test _read_file line reporting
        cmocka_unit_test_teardown(read_file_reports_line_without_dot_by_number, teardown_local_defines),
        cmocka_unit_test_teardown(read_file_reports_line_without_equal_by_number, teardown_local_defines),
        cmocka_unit_test_teardown(read_file_counts_a_long_line_once, teardown_local_defines),
        cmocka_unit_test_teardown(read_file_counts_a_line_that_fills_the_buffer, teardown_local_defines),
        cmocka_unit_test_teardown(read_file_counts_a_line_with_a_nul_byte, teardown_local_defines),
        cmocka_unit_test_teardown(read_file_reports_a_bad_line_once_per_process, teardown_local_defines),
        cmocka_unit_test_teardown(read_file_says_once_that_more_bad_lines_are_not_listed, teardown_local_defines),
        cmocka_unit_test_teardown(read_file_reports_last_line_without_newline, teardown_local_defines),
        // Test getDefine_Int_noexit
        cmocka_unit_test_setup_teardown(getDefine_Int_noexit_absent_key_returns_default, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_noexit_present_value_is_read, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_noexit_out_of_range_returns_default, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_noexit_not_numeric_returns_default, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_noexit_empty_value_returns_default, setup_local_defines,
                                        teardown_local_defines),
        // Test getDefine_Int_default
        cmocka_unit_test_setup_teardown(getDefine_Int_default_empty_value_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_absent_key_returns_default, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_present_value_is_read, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_negative_value_in_range_is_read, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_negative_value_out_of_range_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_lone_minus_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_inner_minus_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_wrapping_value_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_wrapping_to_zero_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_past_long_long_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_below_int_min_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_int_max_is_read, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_default_plus_sign_exits, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_nonfatal_present_value_is_read, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_nonfatal_absent_key_is_reported, setup_local_defines,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(getDefine_Int_nonfatal_invalid_value_is_reported, setup_local_defines,
                                        teardown_local_defines),
#ifdef TEST_SERVER
        // Test which internal options file a manager reads
        cmocka_unit_test_setup_teardown(read_file_lone_regular_file_is_read, setup_refused_defines,
                                        teardown_refused_defines),
        cmocka_unit_test_setup_teardown(read_file_symbolic_link_is_ignored, setup_refused_defines,
                                        teardown_refused_defines),
        cmocka_unit_test_setup_teardown(read_file_hard_linked_file_is_ignored, setup_refused_defines,
                                        teardown_refused_defines),
        cmocka_unit_test_setup_teardown(read_file_group_writable_file_is_ignored, setup_refused_defines,
                                        teardown_refused_defines),
        cmocka_unit_test_setup_teardown(read_file_world_writable_file_is_ignored, setup_refused_defines,
                                        teardown_refused_defines),
        cmocka_unit_test_setup_teardown(read_file_fifo_is_ignored_without_blocking, setup_refused_defines,
                                        teardown_refused_defines),
        cmocka_unit_test_setup_teardown(read_file_open_failure_is_reported_once, setup_refused_defines,
                                        teardown_refused_defines),
        cmocka_unit_test_setup_teardown(read_file_ignored_file_leaves_a_required_option_unset,
                                        setup_refused_defines, teardown_refused_defines),
        // Test w_thread_stack_size and w_validate_shared_internal_options
        cmocka_unit_test_setup_teardown(w_thread_stack_size_absent_is_default, setup_thread_stack_size_absent,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(w_thread_stack_size_present_is_read, setup_thread_stack_size_valid,
                                        teardown_local_defines),
        cmocka_unit_test_setup_teardown(w_validate_shared_internal_options_refuses_out_of_range_stack_size,
                                        setup_thread_stack_size_out_of_range, teardown_local_defines),
        cmocka_unit_test_setup_teardown(w_validate_shared_internal_options_accepts_valid_stack_size,
                                        setup_thread_stack_size_valid, teardown_local_defines),
        // Keep last: it fills the process-wide value w_thread_stack_size_in_use() reports.
        cmocka_unit_test_setup_teardown(w_thread_stack_size_in_use_ignores_later_edits,
                                        setup_thread_stack_size_valid, teardown_local_defines),
#endif
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
