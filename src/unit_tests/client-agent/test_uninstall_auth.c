/*
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <string.h>

#include "shared.h"
#include "uninstall_auth.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

#define HOST           "localhost:55000"
#define NO_CREDENTIALS "No uninstall credentials in the standard input."
#define NOT_READ       "Could not read the uninstall credentials: read error, NUL byte or line longer than 8190 bytes."
#define EXTRA_LINE     "The uninstall credentials must be two lines at most: the token and the login."
#define TERMINAL       "The uninstall credentials must be piped or redirected to the standard input."

static bool g_stream_is_a_tty;

int __wrap_isatty(__attribute__((unused)) int fd) {
    return g_stream_is_a_tty;
}

bool __wrap_package_uninstall_validation(const char *token, const char *login, const char *host, bool ssl_verify) {
    check_expected(token);
    check_expected(login);
    check_expected(host);
    check_expected(ssl_verify);
    return mock_type(bool);
}

static FILE *stream_of_bytes(char *input, size_t size) {
    FILE *in = fmemopen(input, size, "r");
    assert_non_null(in);
    return in;
}

static FILE *stream_of(char *input) {
    return stream_of_bytes(input, strlen(input));
}

static void assert_read(char *input, const char *token, const char *login) {
    w_uninstall_auth_t auth;
    FILE *in = stream_of(input);

    assert_true(w_uninstall_auth_read(in, &auth));
    fclose(in);

    if (token) {
        assert_string_equal(auth.token, token);
    } else {
        assert_null(auth.token);
    }
    if (login) {
        assert_string_equal(auth.login, login);
    } else {
        assert_null(auth.login);
    }

    w_uninstall_auth_free(&auth);
    assert_null(auth.token);
    assert_null(auth.login);
}

static void assert_refused(FILE *in, const char *reason) {
    w_uninstall_auth_t auth;

    expect_string(__wrap__merror, formatted_msg, reason);
    assert_false(w_uninstall_auth_read(in, &auth));
    fclose(in);

    assert_null(auth.token);
    assert_null(auth.login);
}

static void test_read_token_and_login(void **state) {
    (void) state;
    assert_read("abc.def\nuser:pass\n", "abc.def", "user:pass");
}

static void test_read_token_only(void **state) {
    (void) state;
    assert_read("abc.def\n\n", "abc.def", NULL);
    assert_read("abc.def", "abc.def", NULL);
}

static void test_read_login_only(void **state) {
    (void) state;
    assert_read("\nuser:pass\n", NULL, "user:pass");
}

/* A password can hold blanks, quotes and colons, and can end in a blank */
static void test_read_keeps_every_character(void **state) {
    (void) state;
    assert_read("\nuser: p'a\"s$s:\\ \t\n", NULL, "user: p'a\"s$s:\\ \t");
}

static void test_read_longest_line(void **state) {
    (void) state;
    char input[OS_SIZE_8192];
    char token[OS_SIZE_8192];

    memset(token, 'A', OS_SIZE_8192 - 2);
    token[OS_SIZE_8192 - 2] = '\0';
    snprintf(input, sizeof(input), "%s\n", token);

    assert_read(input, token, NULL);
}

static void test_read_line_too_long(void **state) {
    (void) state;
    char input[OS_SIZE_8192 + 2];

    memset(input, 'A', OS_SIZE_8192);
    input[OS_SIZE_8192] = '\n';
    input[OS_SIZE_8192 + 1] = '\0';

    assert_refused(stream_of(input), NOT_READ);
}

/* The token that was already read must not be handed back */
static void test_read_login_too_long(void **state) {
    (void) state;
    char input[OS_SIZE_8192 + 16] = "abc.def\n";
    const size_t start = strlen(input);

    memset(input + start, 'A', OS_SIZE_8192);
    input[start + OS_SIZE_8192] = '\0';

    assert_refused(stream_of(input), NOT_READ);
}

/* The line must not be cut at the NUL, whether or not a line feed follows */
static void test_read_nul_byte(void **state) {
    (void) state;
    char unterminated[] = "abc.def\0junk";
    char terminated[] = "abc.def\0junk\n";
    char in_login[] = "abc.def\nuser:pa\0ss";

    assert_refused(stream_of_bytes(unterminated, sizeof(unterminated) - 1), NOT_READ);
    assert_refused(stream_of_bytes(terminated, sizeof(terminated) - 1), NOT_READ);
    assert_refused(stream_of_bytes(in_login, sizeof(in_login) - 1), NOT_READ);
}

/* What the package scripts send when a value holds a line feed */
static void test_read_extra_line(void **state) {
    (void) state;
    assert_refused(stream_of("abc.def\nuser:pa\nss\n"), EXTRA_LINE);
    assert_refused(stream_of("abc.def\n\nuser:pass\n"), EXTRA_LINE);
    assert_refused(stream_of("abc.def\n\n\n"), EXTRA_LINE);
}

/* The stream must keep no copy of the credentials in a buffer */
static void test_read_leaves_the_stream_unbuffered(void **state) {
    (void) state;
    w_uninstall_auth_t auth;
    FILE *in = stream_of("abc.def\nuser:pass\n");

    assert_true(w_uninstall_auth_read(in, &auth));
    assert_true(__fbufsize(in) <= 1);

    w_uninstall_auth_free(&auth);
    fclose(in);
}

static void test_read_nothing(void **state) {
    (void) state;
    assert_refused(stream_of("\n\n"), NO_CREDENTIALS);
}

static void test_read_error(void **state) {
    (void) state;
    char backing[16] = {0};

    assert_refused(fmemopen(backing, sizeof(backing), "w"), NOT_READ);
}

static void test_read_terminal(void **state) {
    (void) state;
    g_stream_is_a_tty = true;
    assert_refused(stream_of("abc.def\n"), TERMINAL);
    g_stream_is_a_tty = false;
}

static void run_with_answer(bool denied, int expected_status) {
    FILE *in = stream_of("abc.def\nuser:pass\n");

    expect_string(__wrap_package_uninstall_validation, token, "abc.def");
    expect_string(__wrap_package_uninstall_validation, login, "user:pass");
    expect_string(__wrap_package_uninstall_validation, host, HOST);
    expect_value(__wrap_package_uninstall_validation, ssl_verify, false);
    will_return(__wrap_package_uninstall_validation, denied);

    assert_int_equal(w_uninstall_auth_run(in, HOST, false), expected_status);
    fclose(in);
}

static void test_run_authorized(void **state) {
    (void) state;
    run_with_answer(false, 0);
}

static void test_run_denied(void **state) {
    (void) state;
    run_with_answer(true, 1);
}

/* Without credentials the removal is refused, and the API is not asked */
static void test_run_without_credentials(void **state) {
    (void) state;
    FILE *in = stream_of("\n\n");

    expect_string(__wrap__merror, formatted_msg, NO_CREDENTIALS);
    assert_int_equal(w_uninstall_auth_run(in, HOST, true), 1);
    fclose(in);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_read_token_and_login),
        cmocka_unit_test(test_read_token_only),
        cmocka_unit_test(test_read_login_only),
        cmocka_unit_test(test_read_keeps_every_character),
        cmocka_unit_test(test_read_longest_line),
        cmocka_unit_test(test_read_line_too_long),
        cmocka_unit_test(test_read_login_too_long),
        cmocka_unit_test(test_read_nul_byte),
        cmocka_unit_test(test_read_extra_line),
        cmocka_unit_test(test_read_leaves_the_stream_unbuffered),
        cmocka_unit_test(test_read_nothing),
        cmocka_unit_test(test_read_error),
        cmocka_unit_test(test_read_terminal),
        cmocka_unit_test(test_run_authorized),
        cmocka_unit_test(test_run_denied),
        cmocka_unit_test(test_run_without_credentials),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
