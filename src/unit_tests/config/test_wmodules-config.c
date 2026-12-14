/* Copyright (C) Wazuh Inc.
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

#include "shared.h"
#include "os_xml.h"
#include "config.h"
#include "wmodules.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"

static const char *TEST_CONF_PATH = "test_wmodules-config.conf";

static int write_conf(const char *content) {
    FILE *fp = fopen(TEST_CONF_PATH, "w");

    if (!fp) {
        return -1;
    }

    fputs(content, fp);
    fclose(fp);

    return 0;
}

static int teardown_conf_file(void **state) {
    unlink(TEST_CONF_PATH);
    return 0;
}

/* Test_WModule() is what verify-agent-conf uses to validate an agent group's
 * agent.conf. Agent-only modules must not raise the "only works for the
 * agent" warning in that context. */
static void test_Test_WModule_syscollector_no_warning(void **state) {
    if (write_conf("<agent_config>"
                    "<wodle name=\"syscollector\">"
                    "<disabled>no</disabled>"
                    "</wodle>"
                    "</agent_config>") != 0) {
        fail();
    }

    assert_int_equal(Test_WModule(TEST_CONF_PATH), 0);
}

/* Suppressing the false-positive warning must not turn validation off:
 * genuinely invalid content inside a <wodle name="syscollector"> block
 * still has to be reported by verify-agent-conf. */
static void test_Test_WModule_syscollector_invalid_content_is_reported(void **state) {
    if (write_conf("<agent_config>"
                    "<wodle name=\"syscollector\">"
                    "<disabled>notabool</disabled>"
                    "</wodle>"
                    "</agent_config>") != 0) {
        fail();
    }

    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'disabled' at module 'syscollector'.");
    expect_string(__wrap__merror, formatted_msg, "(1202): Configuration error at 'test_wmodules-config.conf'.");
    expect_string(__wrap__merror, formatted_msg, "(1207): WModule remote configuration in 'test_wmodules-config.conf' is corrupted.");

    assert_int_equal(Test_WModule(TEST_CONF_PATH), -1);
}

/* Both container options moved under <container_security><syscollector>.
 * They are still recognised here, but only to name their replacement: falling
 * through to the generic unknown-element branch would abort the configuration read
 * with "No such tag", which says nothing about where they went. */
static void test_Read_WModule_syscollector_container_baseline_is_retired(void **state) {
    OS_XML xml;
    xml_node **nodes;
    wmodule *wmodules = NULL;
    int agent_cfg = 1;

    if (OS_ReadXMLString("<wodle name=\"syscollector\">"
                         "<container_baseline>yes</container_baseline>"
                         "</wodle>", &xml) != 0) {
        fail();
    }

    if (nodes = OS_GetElementsbyNode(&xml, NULL), nodes == NULL) {
        fail();
    }

    expect_string(__wrap__merror, formatted_msg,
                  "'container_baseline' has moved to <container_security><syscollector> and is no longer read at "
                  "module 'syscollector'.");

    assert_int_equal(Read_WModule(&xml, nodes[0], &wmodules, &agent_cfg), OS_INVALID);

    wm_free(wmodules);
    OS_ClearNode(nodes);
    OS_ClearXML(&xml);
}

/* Absent means "follow the host interval" — the behaviour before this option
 * existed — and must not be confused with a value of its own. */
static void test_Read_WModule_syscollector_container_interval_defaults_to_zero(void **state) {
    OS_XML xml;
    xml_node **nodes;
    wmodule *wmodules = NULL;
    int agent_cfg = 1;

    if (OS_ReadXMLString("<wodle name=\"syscollector\"><disabled>no</disabled></wodle>", &xml) != 0) {
        fail();
    }

    if (nodes = OS_GetElementsbyNode(&xml, NULL), nodes == NULL) {
        fail();
    }


    assert_int_equal(Read_WModule(&xml, nodes[0], &wmodules, &agent_cfg), 0);

    const wm_sys_t *sys = (const wm_sys_t *)wmodules->data;
    assert_int_equal(sys->container_baseline_interval, 0);

    wm_free(wmodules);
    OS_ClearNode(nodes);
    OS_ClearXML(&xml);
}

/* The interval option is retired the same way, and the diagnostic does not depend
 * on the value being well formed: an operator who wrote a valid interval needs to
 * be told it moved just as much as one who wrote a typo. */
static void test_Read_WModule_syscollector_container_interval_is_retired(void **state) {
    OS_XML xml;
    xml_node **nodes;
    wmodule *wmodules = NULL;
    int agent_cfg = 1;

    if (OS_ReadXMLString("<wodle name=\"syscollector\">"
                         "<container_baseline_interval>5m</container_baseline_interval>"
                         "</wodle>", &xml) != 0) {
        fail();
    }

    if (nodes = OS_GetElementsbyNode(&xml, NULL), nodes == NULL) {
        fail();
    }

    expect_string(__wrap__merror, formatted_msg,
                  "'container_baseline_interval' has moved to <container_security><syscollector> and is no longer "
                  "read at module 'syscollector'.");

    assert_int_equal(Read_WModule(&xml, nodes[0], &wmodules, &agent_cfg), OS_INVALID);

    wm_free(wmodules);
    OS_ClearNode(nodes);
    OS_ClearXML(&xml);
}

/* Same false-positive check for a standalone reader (Read_Github) that
 * received the same agent_cfg plumbing as Read_WModule, this time with a
 * complete, valid config so wm_github_read() actually runs and succeeds. */
static void test_Test_WModule_github_no_warning(void **state) {
    if (write_conf("<agent_config>"
                    "<github>"
                    "<enabled>yes</enabled>"
                    "<api_auth>"
                    "<org_name>test-org</org_name>"
                    "<api_token>test-token</api_token>"
                    "</api_auth>"
                    "</github>"
                    "</agent_config>") != 0) {
        fail();
    }

    assert_int_equal(Test_WModule(TEST_CONF_PATH), 0);
}

/* Suppressing the false-positive warning must not turn validation off:
 * genuinely invalid content inside an agent-only module block still has to
 * be reported by verify-agent-conf. */
static void test_Test_WModule_github_invalid_content_is_reported(void **state) {
    if (write_conf("<agent_config>"
                    "<github>"
                    "<enabled>invalid</enabled>"
                    "</github>"
                    "</agent_config>") != 0) {
        fail();
    }

    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'enabled' at module 'github'.");
    expect_string(__wrap__merror, formatted_msg, "(1202): Configuration error at 'test_wmodules-config.conf'.");
    expect_string(__wrap__merror, formatted_msg, "(1207): WModule remote configuration in 'test_wmodules-config.conf' is corrupted.");

    assert_int_equal(Test_WModule(TEST_CONF_PATH), -1);
}

/* Read_SCA never warned on the manager (it silently skipped <sca> blocks
 * both for the manager's own config and while validating agent config), so
 * there is no false-positive warning to check here — only that validation
 * now actually happens for agent-only SCA blocks too. */
static void test_Test_WModule_sca_valid_content_is_accepted(void **state) {
    if (write_conf("<agent_config>"
                    "<sca>"
                    "<enabled>yes</enabled>"
                    "</sca>"
                    "</agent_config>") != 0) {
        fail();
    }

    assert_int_equal(Test_WModule(TEST_CONF_PATH), 0);
}

static void test_Test_WModule_sca_invalid_content_is_reported(void **state) {
    if (write_conf("<agent_config>"
                    "<sca>"
                    "<enabled>invalid</enabled>"
                    "</sca>"
                    "</agent_config>") != 0) {
        fail();
    }

    expect_any(__wrap__mterror, tag);
    expect_string(__wrap__mterror, formatted_msg, "Invalid content for tag 'enabled'");
    expect_string(__wrap__merror, formatted_msg, "(1202): Configuration error at 'test_wmodules-config.conf'.");
    expect_string(__wrap__merror, formatted_msg, "(1207): WModule remote configuration in 'test_wmodules-config.conf' is corrupted.");

    assert_int_equal(Test_WModule(TEST_CONF_PATH), -1);
}

/* A group's agent.conf names its SCA policies by their path on the agent: a policy shipped in the group folder is
 * etc/shared/<file> there. The manager cannot resolve that path and must not warn that the file is missing. */
static void test_Test_WModule_sca_agent_policy_path_no_warning(void **state) {
    if (write_conf("<agent_config>"
                    "<sca>"
                    "<policies>"
                    "<policy>etc/shared/no_such_policy_on_the_manager.yml</policy>"
                    "<policy enabled=\"no\">/var/ossec/ruleset/sca/no_such_policy.yml</policy>"
                    "</policies>"
                    "</sca>"
                    "</agent_config>") != 0) {
        fail();
    }

    assert_int_equal(Test_WModule(TEST_CONF_PATH), 0);
}

/* verify-agent-conf runs the SCA reader too: its errors carry the running program's tag, not the
 * modulesd tag the configuration library was built with. */
static void test_Test_WModule_sca_error_uses_program_tag(void **state) {
    const char *previous_name = __local_name;

    if (write_conf("<agent_config>"
                    "<sca>"
                    "<enabled>invalid</enabled>"
                    "</sca>"
                    "</agent_config>") != 0) {
        fail();
    }

    OS_SetName("verify-agent-conf");

    expect_string(__wrap__mterror, tag, "verify-agent-conf:sca");
    expect_string(__wrap__mterror, formatted_msg, "Invalid content for tag 'enabled'");
    expect_string(__wrap__merror, formatted_msg, "(1202): Configuration error at 'test_wmodules-config.conf'.");
    expect_string(__wrap__merror, formatted_msg, "(1207): WModule remote configuration in 'test_wmodules-config.conf' is corrupted.");

    const int ret = Test_WModule(TEST_CONF_PATH);
    __local_name = previous_name;

    assert_int_equal(ret, -1);
}

/* The manager validates the <images> section of <container_security> in a shared agent.conf, so a
 * wrong value is reported there instead of by every agent that receives it. */
static void test_Test_WModule_container_security_images_valid_content_is_accepted(void **state) {
    if (write_conf("<agent_config>"
                    "<container_security>"
                    "<container_instances><type>docker</type></container_instances>"
                    "<images>"
                    "<enabled>yes</enabled>"
                    "<references><archive>/var/tmp/images/app.tar</archive></references>"
                    "</images>"
                    "</container_security>"
                    "</agent_config>") != 0) {
        fail();
    }

    assert_int_equal(Test_WModule(TEST_CONF_PATH), 0);
}

/* The manager has no runtime security reader, so the images reader is the one that reports an unknown child of
 * <container_security> in a shared agent.conf. */
static void test_Test_WModule_container_security_unknown_child_is_reported_once(void **state) {
    if (write_conf("<agent_config>"
                    "<container_security>"
                    "<image><enabled>yes</enabled></image>"
                    "<images><enabled>yes</enabled></images>"
                    "</container_security>"
                    "</agent_config>") != 0) {
        fail();
    }

    expect_any(__wrap__mtwarn, tag);
    expect_string(__wrap__mtwarn, formatted_msg, "No such tag 'image' inside 'container_security', ignoring it.");

    assert_int_equal(Test_WModule(TEST_CONF_PATH), 0);
}

static void test_Test_WModule_container_security_images_invalid_content_is_reported(void **state) {
    if (write_conf("<agent_config>"
                    "<container_security>"
                    "<images><enabled>maybe</enabled></images>"
                    "</container_security>"
                    "</agent_config>") != 0) {
        fail();
    }

    expect_any(__wrap__mterror, tag);
    expect_string(__wrap__mterror, formatted_msg, "Invalid content for tag 'enabled' at module 'container_images'.");
    expect_string(__wrap__merror, formatted_msg, "(1202): Configuration error at 'test_wmodules-config.conf'.");
    expect_string(__wrap__merror, formatted_msg, "(1207): WModule remote configuration in 'test_wmodules-config.conf' is corrupted.");

    assert_int_equal(Test_WModule(TEST_CONF_PATH), -1);
}

/* When the manager parses its own configuration (agent_cfg = 0), the warning
 * must still be raised: syscollector genuinely does not belong there. */
static void test_Read_WModule_syscollector_warns_without_agent_cfg(void **state) {
    OS_XML xml = {0};
    xml_node **nodes;
    wmodule *wmodules = NULL;
    int ret;

    if (OS_ReadXMLString("<wodle name=\"syscollector\"><disabled>no</disabled></wodle>", &xml) != 0) {
        fail();
    }

    if (nodes = OS_GetElementsbyNode(&xml, NULL), nodes == NULL) {
        fail();
    }

    expect_string(__wrap__mwarn, formatted_msg, "The 'syscollector' module only works for the agent");

    ret = Read_WModule(&xml, nodes[0], &wmodules, NULL);

    assert_int_equal(ret, 0);

    os_free(wmodules);
    OS_ClearNode(nodes);
    OS_ClearXML(&xml);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_teardown(test_Test_WModule_syscollector_no_warning, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_syscollector_invalid_content_is_reported, teardown_conf_file),
        cmocka_unit_test(test_Read_WModule_syscollector_container_baseline_is_retired),
        cmocka_unit_test(test_Read_WModule_syscollector_container_interval_defaults_to_zero),
        cmocka_unit_test(test_Read_WModule_syscollector_container_interval_is_retired),
        cmocka_unit_test_teardown(test_Test_WModule_github_no_warning, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_github_invalid_content_is_reported, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_sca_valid_content_is_accepted, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_sca_invalid_content_is_reported, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_sca_error_uses_program_tag, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_sca_agent_policy_path_no_warning, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_container_security_images_valid_content_is_accepted, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_container_security_unknown_child_is_reported_once, teardown_conf_file),
        cmocka_unit_test_teardown(test_Test_WModule_container_security_images_invalid_content_is_reported, teardown_conf_file),
        cmocka_unit_test(test_Read_WModule_syscollector_warns_without_agent_cfg),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
