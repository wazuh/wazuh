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
#include <cmocka.h>
#include <stdio.h>
#ifndef WIN32
#include <unistd.h>
#endif

#include "../../config/config.h"
#include "../../wazuh_modules/wmodules.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

static int read_wodle(const char *string) {
    OS_XML xml;
    wmodule *module = NULL;
    int agent_cfg = 0;

    assert_int_equal(OS_ReadXMLString(string, &xml), 0);
    XML_NODE nodes = OS_GetElementsbyNode(&xml, NULL);
    assert_non_null(nodes);

    int ret = Read_WModule(&xml, nodes[0], &module, &agent_cfg);

    OS_ClearNode(nodes);
    OS_ClearXML(&xml);
    return ret;
}

void test_Read_WModule_no_attributes(void **state) {
    expect_string(__wrap__merror, formatted_msg, "No such attribute 'name' at module.");

    assert_int_equal(read_wodle("<wodle><disabled>yes</disabled></wodle>"), OS_INVALID);
}

void test_Read_WModule_attribute_not_name(void **state) {
    expect_string(__wrap__merror, formatted_msg, "Module attribute is not 'name'");

    assert_int_equal(read_wodle("<wodle other=\"x\"><disabled>yes</disabled></wodle>"), OS_INVALID);
}

#ifndef WIN32
void test_ReadConfig_wodle_no_attributes_other_module(void **state) {
    char path[] = "/tmp/test_wmodules-config-XXXXXX";
    const char *conf = "<ossec_config><wodle><disabled>yes</disabled></wodle></ossec_config>";
    int fd = mkstemp(path);

    assert_true(fd >= 0);
    assert_int_equal(write(fd, conf, strlen(conf)), strlen(conf));
    close(fd);

    int ret = ReadConfig(CAUTHD, path, NULL, NULL);

    unlink(path);
    assert_int_equal(ret, 0);
}
#endif

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_Read_WModule_no_attributes),
        cmocka_unit_test(test_Read_WModule_attribute_not_name),
#ifndef WIN32
        cmocka_unit_test(test_ReadConfig_wodle_no_attributes_other_module),
#endif
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
