/*
 * Copyright (C) 2026, Wazuh Inc.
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
#include <stdlib.h>
#include <string.h>

#include "../../analysisd/format/json_extended.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

/* Tests for W_JSON_ParseAgentIP */

static cJSON *parse_agent_ip(char *location) {
    Eventinfo lf = {0};
    cJSON *root = cJSON_CreateObject();

    lf.location = location;
    cJSON_AddItemToObject(root, "agent", cJSON_CreateObject());
    W_JSON_ParseAgentIP(root, &lf);

    return root;
}

void test_parse_agent_ip_from_location(void **state) {
    (void) state;
    cJSON *root = parse_agent_ip("(agent) 10.0.0.1->/var/log/syslog");
    cJSON *ip = cJSON_GetObjectItem(cJSON_GetObjectItem(root, "agent"), "ip");

    assert_non_null(ip);
    assert_string_equal(ip->valuestring, "10.0.0.1");
    cJSON_Delete(root);
}

void test_parse_agent_ip_not_set(void **state) {
    (void) state;
    char *locations[] = {"(agent) any->stdin", "(AAAAAAAAAA)", "(agent)x"};

    for (size_t i = 0; i < sizeof(locations) / sizeof(locations[0]); i++) {
        cJSON *root = parse_agent_ip(locations[i]);

        assert_null(cJSON_GetObjectItem(cJSON_GetObjectItem(root, "agent"), "ip"));
        cJSON_Delete(root);
    }
}

/* Main test suite */
int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_parse_agent_ip_from_location),
        cmocka_unit_test(test_parse_agent_ip_not_set),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
