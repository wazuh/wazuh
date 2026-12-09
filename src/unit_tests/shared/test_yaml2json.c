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
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "shared.h"
#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"

#define POLICY_PATH "policy.yml"
#define NODE_LIMIT_MSG "YAML document exceeds the maximum number of nodes (100000). Possible alias expansion abuse."

/* setup/teardown */
static int group_setup(void ** state) {
    test_mode = 1;
    return 0;
}

static int group_teardown(void ** state) {
    test_mode = 0;
    return 0;
}

/* helpers */

// Hand the text to yaml_parse_file() as the content of POLICY_PATH
static void expect_policy_file(const char * text) {
    FILE * stream = tmpfile();

    assert_non_null(stream);
    assert_int_not_equal(fputs(text, stream), EOF);
    rewind(stream);

    expect_string(__wrap_wfopen, path, POLICY_PATH);
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, stream);
}

// Load the text through the SCA entry point and convert it
static cJSON * load_policy(const char * text, int quoted_float_as_string) {
    yaml_document_t document;
    cJSON * json;

    memset(&document, 0, sizeof(document));
    expect_policy_file(text);

    assert_int_equal(yaml_parse_file(POLICY_PATH, &document), 0);
    json = yaml2json(&document, quoted_float_as_string);
    yaml_document_delete(&document);

    return json;
}

static void assert_policy_json(const char * text, int quoted_float_as_string, const char * expected) {
    cJSON * json = load_policy(text, quoted_float_as_string);
    char * printed;

    assert_non_null(json);
    printed = cJSON_PrintUnformatted(json);
    assert_string_equal(printed, expected);

    free(printed);
    cJSON_Delete(json);
}

// A block sequence of `items` scalars: the root node plus one node per item
static char * flat_sequence(size_t items) {
    char * text;
    size_t i;

    os_calloc(items * 4 + 1, sizeof(char), text);

    for (i = 0; i < items; i++) {
        memcpy(text + i * 4, "- 1\n", 4);
    }

    return text;
}

/* tests */

void test_yaml_1_2_directive_is_accepted(void ** state) {
    assert_policy_json("%YAML 1.2\n---\nkey: value\n", 1, "{\"key\":\"value\"}");
}

void test_unquoted_url_in_flow_sequence(void ** state) {
    assert_policy_json("hosts: [https://localhost:9200]\n", 1, "{\"hosts\":[\"https://localhost:9200\"]}");
}

void test_plain_numbers_become_numbers(void ** state) {
    assert_policy_json("a: 1\nb: 2.5\n", 1, "{\"a\":1,\"b\":2.5}");
}

void test_quoted_float_stays_string_when_requested(void ** state) {
    assert_policy_json("v: '1.0'\n", 1, "{\"v\":\"1.0\"}");
}

void test_quoted_float_becomes_number_by_default(void ** state) {
    assert_policy_json("v: '1.0'\n", 0, "{\"v\":1}");
}

void test_non_numeric_scalars_stay_strings(void ** state) {
    assert_policy_json("s: abc\nt: 1a\n", 1, "{\"s\":\"abc\",\"t\":\"1a\"}");
}

void test_nested_shape_is_preserved(void ** state) {
    assert_policy_json("policy:\n"
                       "  id: test\n"
                       "checks:\n"
                       "  - id: 1\n"
                       "    rules:\n"
                       "      - 'f:/etc/passwd'\n"
                       "      - 'c:stat /etc -> r:^Access'\n",
                       1,
                       "{\"policy\":{\"id\":\"test\"},"
                       "\"checks\":[{\"id\":1,\"rules\":[\"f:/etc/passwd\",\"c:stat /etc -> r:^Access\"]}]}");
}

void test_syntax_error_fails_the_load(void ** state) {
    yaml_document_t document;

    memset(&document, 0, sizeof(document));
    expect_policy_file("a: [1, 2\n");
    expect_string(__wrap__mwarn, formatted_msg, "Failed to load YAML document in " POLICY_PATH ":1");

    assert_int_equal(yaml_parse_file(POLICY_PATH, &document), -1);
}

void test_open_failure_fails_the_load(void ** state) {
    yaml_document_t document;
    char expected[OS_SIZE_256];

    memset(&document, 0, sizeof(document));
    expect_string(__wrap_wfopen, path, POLICY_PATH);
    expect_string(__wrap_wfopen, mode, "rb");
    will_return(__wrap_wfopen, NULL);

    errno = ENOENT;
    snprintf(expected, sizeof(expected), "Cannot open file '%s': %s (%d)", POLICY_PATH, strerror(ENOENT), ENOENT);
    expect_string(__wrap__mwarn, formatted_msg, expected);

    assert_int_equal(yaml_parse_file(POLICY_PATH, &document), -1);
}

void test_node_limit_boundary_converts(void ** state) {
    char * text = flat_sequence(99999);
    cJSON * json = load_policy(text, 1);

    assert_non_null(json);
    assert_true(cJSON_IsArray(json));
    assert_int_equal(cJSON_GetArraySize(json), 99999);

    cJSON_Delete(json);
    os_free(text);
}

void test_node_limit_exceeded_returns_null(void ** state) {
    char * text = flat_sequence(100000);

    expect_string(__wrap__mwarn, formatted_msg, NODE_LIMIT_MSG);
    assert_null(load_policy(text, 1));

    os_free(text);
}

void test_alias_expansion_over_limit_returns_null(void ** state) {
    // Each level holds ten aliases of the previous one, so the expanded tree outgrows the limit
    const char * text = "l0: &a [x, x, x, x, x, x, x, x, x, x]\n"
                        "l1: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a, *a]\n"
                        "l2: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b, *b]\n"
                        "l3: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c, *c]\n"
                        "l4: [*d, *d, *d, *d, *d, *d, *d, *d, *d, *d]\n";

    expect_string(__wrap__mwarn, formatted_msg, NODE_LIMIT_MSG);
    assert_null(load_policy(text, 1));
}

int main(void)
{
    const struct CMUnitTest tests[] = {
        // Syntax the bundled library must accept
        cmocka_unit_test(test_yaml_1_2_directive_is_accepted),
        cmocka_unit_test(test_unquoted_url_in_flow_sequence),
        // Scalar conversion rules
        cmocka_unit_test(test_plain_numbers_become_numbers),
        cmocka_unit_test(test_quoted_float_stays_string_when_requested),
        cmocka_unit_test(test_quoted_float_becomes_number_by_default),
        cmocka_unit_test(test_non_numeric_scalars_stay_strings),
        cmocka_unit_test(test_nested_shape_is_preserved),
        // Load failures
        cmocka_unit_test(test_syntax_error_fails_the_load),
        cmocka_unit_test(test_open_failure_fails_the_load),
        // Node limit
        cmocka_unit_test(test_node_limit_boundary_converts),
        cmocka_unit_test(test_node_limit_exceeded_returns_null),
        cmocka_unit_test(test_alias_expansion_over_limit_returns_null),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
