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
int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_not_an_object),
        cmocka_unit_test(test_labels_added),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
