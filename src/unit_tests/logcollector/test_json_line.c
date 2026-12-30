/* Copyright (C) Wazuh Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "shared.h"
#include "json_line.h"

/* Helpers */

static void check_event(const char *line, const wlabel_t *labels, const char *expected) {
    char *event = w_json_line_to_event(line, labels);

    assert_non_null(event);
    assert_string_equal(event, expected);
    free(event);
}

static void check_unchanged(const char *line) {
    check_event(line, NULL, line);
}

/* Tests */

void test_not_an_object(void **state) {
    assert_null(w_json_line_to_event("text", NULL));
    assert_null(w_json_line_to_event("", NULL));
    assert_null(w_json_line_to_event("[1]", NULL));
    assert_null(w_json_line_to_event("9007199254740993", NULL));
    assert_null(w_json_line_to_event("{\"a\":1", NULL));
}

void test_labels_added(void **state) {
    const wlabel_t labels[] = { { .key = "env", .value = "prod" }, { .key = NULL } };

    check_event("{\"a\":1,\"ENV\":\"test\"}", labels, "{\"a\":1,\"env\":\"prod\"}");
}

void test_long_integers_exact(void **state) {
    check_unchanged("{\"id\":9007199254740991}");
    check_unchanged("{\"id\":9007199254740993}");
    check_unchanged("{\"id\":-9007199254740993}");
    check_unchanged("{\"id\":1000000000000000}");
    check_unchanged("{\"ts\":1767015153123456789}");
    check_unchanged("{\"id\":9223372036854775807}");
    check_unchanged("{\"id\":-9223372036854775808}");
    check_unchanged("{\"id\":18446744073709551615}");
    check_unchanged("{\"id\":12345678901234567890}");
}

void test_long_integers_among_other_values(void **state) {
    check_event("{\"a\":[1, 9007199254740993, {\"b\": 9007199254740995}, []], \"c\":{}, \"d\":true, \"e\":9007199254740997, "
                "\"f\":2} 9007199254740999",
                NULL,
                "{\"a\":[1,9007199254740993,{\"b\":9007199254740995},[]],\"c\":{},\"d\":true,\"e\":9007199254740997,"
                "\"f\":2}");
}

/* Digits in names and strings are not numbers, nor is what follows an escaped quote */
void test_long_integers_after_digits_in_strings(void **state) {
    check_unchanged("{\"9007199254740991\":\"-1 \\\" 2\",\"\\\\\":\"\\\\\",\"id\":9007199254740993,\"n\":3}");
}

/* Only integers that JSON allows are kept as written */
void test_other_long_numbers_not_kept(void **state) {
    check_event("{\"n\":[9007199254740993.0,9007199254740993e0,0009007199254740993]}", NULL,
                "{\"n\":[9.00719925474099e+15,9.00719925474099e+15,9.00719925474099e+15]}");
}

/* cJSON reads up to 63 characters of a number, and rejects the line when there are more */
void test_integer_length_limit(void **state) {
    char line[128];

    snprintf(line, sizeof(line), "{\"n\":%063d}", 0);
    memset(line + 5, '9', 63);
    check_unchanged(line);

    snprintf(line, sizeof(line), "{\"n\":%064d}", 0);
    memset(line + 5, '9', 64);
    assert_null(w_json_line_to_event(line, NULL));
}

/* The labels are applied to the parsed line: a removed member and an added array do not move the integers */
void test_long_integers_with_labels(void **state) {
    const wlabel_t labels[] = {
        { .key = "id", .value = "x" },
        { .key = "tags.list", .value = "[1,2]" },
        { .key = NULL }
    };

    check_event("{\"id\":9007199254740991,\"tags\":{\"n\":9007199254740993},\"z\":9007199254740995}", labels,
                "{\"tags\":{\"n\":9007199254740993,\"list\":[1,2]},\"z\":9007199254740995,\"id\":\"x\"}");
}
void test_escaped_nul_in_values(void **state) {
    check_unchanged("{\"msg\":\"abc\\u0000def\"}");
    check_unchanged("{\"msg\":\"\\u0000\"}");
    check_unchanged("{\"msg\":[\"\\u0000a\",\"a\\u0000\",\"a\\u0000\\u0000b\"]}");
}

void test_escaped_nul_in_names(void **state) {
    check_unchanged("{\"k\\u0000z\":1,\"\\u0000\":2,\"k\":3}");
}

/* An escaped backslash followed by u0000 is plain text */
void test_escaped_backslash_is_not_a_nul(void **state) {
    check_unchanged("{\"msg\":\"a\\\\u0000b\"}");
    check_unchanged("{\"msg\":\"a\\\\\\u0000b\"}");
}

void test_escaped_nul_with_long_integer(void **state) {
    check_event("{ \"msg\" : \"1\\u00002\", \"id\" : 9007199254740993 }", NULL,
                "{\"msg\":\"1\\u00002\",\"id\":9007199254740993}");
}

/* A name that goes on after a NUL is not the one of the label */
void test_escaped_nul_in_name_does_not_match_label(void **state) {
    const wlabel_t labels[] = { { .key = "env", .value = "prod" }, { .key = NULL } };

    check_event("{\"env\\u0000x\":1,\"env\":2}", labels, "{\"env\\u0000x\":1,\"env\":\"prod\"}");
}

/* Bytes that are not UTF-8 are sent as they are, in the line and in the labels */
void test_escaped_nul_with_invalid_utf8(void **state) {
    const wlabel_t labels[] = { { .key = "l", .value = "\xFE" }, { .key = NULL } };

    check_event("{\"a\":\"\xFF\\u0000\"}", labels, "{\"a\":\"\xFF\\u0000\",\"l\":\"\xFE\"}");
}

/* With no byte free to stand for the NUL, the string is cut at it */
void test_escaped_nul_without_free_mark(void **state) {
    const char *marks = "\xFF\xFE\xFD\xFC\xFB\xFA\xF9\xF8\xF7\xF6\xF5\xC1\xC0";
    char line[128];
    char expected[128];

    snprintf(line, sizeof(line), "{\"a\":\"%s\",\"b\":\"x\\u0000y\"}", marks);
    snprintf(expected, sizeof(expected), "{\"a\":\"%s\",\"b\":\"x\"}", marks);
    check_event(line, NULL, expected);
}

/* cJSON takes four characters after \\u even if they are not hexadecimal, here a backslash that starts no other escape */
void test_escaped_nul_after_malformed_escape(void **state) {
    check_event("{\"a\":\"\\u00e\\\\u0000\",\"b\":\"x\\u0000y\"}", NULL, "{\"a\":\"\",\"b\":\"x\\u0000y\"}");
}

/* What is not a JSON object without the replacement is not one with it */
void test_escaped_nul_in_invalid_json(void **state) {
    assert_null(w_json_line_to_event("{\\u0000\"a\":1}", NULL));
    assert_null(w_json_line_to_event("{\"a\":\"\\ud83d\\u0000\"}", NULL));
    assert_null(w_json_line_to_event("{\"a\":\"\\u0000", NULL));
    assert_null(w_json_line_to_event("{\"a\":\"\\u0000\\", NULL));
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_not_an_object),
        cmocka_unit_test(test_labels_added),
        cmocka_unit_test(test_long_integers_exact),
        cmocka_unit_test(test_long_integers_among_other_values),
        cmocka_unit_test(test_long_integers_after_digits_in_strings),
        cmocka_unit_test(test_other_long_numbers_not_kept),
        cmocka_unit_test(test_integer_length_limit),
        cmocka_unit_test(test_long_integers_with_labels),
        cmocka_unit_test(test_escaped_nul_in_values),
        cmocka_unit_test(test_escaped_nul_in_names),
        cmocka_unit_test(test_escaped_backslash_is_not_a_nul),
        cmocka_unit_test(test_escaped_nul_with_long_integer),
        cmocka_unit_test(test_escaped_nul_in_name_does_not_match_label),
        cmocka_unit_test(test_escaped_nul_with_invalid_utf8),
        cmocka_unit_test(test_escaped_nul_without_free_mark),
        cmocka_unit_test(test_escaped_nul_after_malformed_escape),
        cmocka_unit_test(test_escaped_nul_in_invalid_json),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
