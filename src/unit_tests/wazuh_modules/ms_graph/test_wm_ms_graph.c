/*
 * Copyright (C) 2023, InfoDefense Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Test corresponding to the scheduling capacities
 * for ms-graph Module
 * */

#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <cmocka.h>
#include <time.h>
#include <stdlib.h>

#include "shared.h"
#include "wmodules.h"
#include "wm_ms_graph.h"
#include "wm_ms_graph.c"

#include "../scheduling/wmodules_scheduling_helpers.h"
#include "../../wrappers/common.h"
#include "../../wrappers/libc/stdlib_wrappers.h"
#include "../../wrappers/wazuh/shared/mq_op_wrappers.h"
#include "../../wrappers/wazuh/wazuh_modules/wmodules_wrappers.h"
#include "../../wrappers/wazuh/shared/time_op_wrappers.h"
#include "../../wrappers/wazuh/shared/url_wrappers.h"
#include "../../wrappers/wazuh/shared/schedule_scan_wrappers.h"
#include "../../wrappers/libc/time_wrappers.h"
#include "../../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../../wrappers/wazuh/wazuh_modules/wm_exec_wrappers.h"

#define TEST_MAX_DATES 5
#define TEST_MAX_TENANT 3

static wmodule *ms_graph_module;
static OS_XML *lxml;
static bool use_real_gmtime_for_filter_test;
static time_t filter_test_seen[2];
static size_t filter_test_seen_count;

unsigned int __wrap_gmtime_r(const time_t *t, struct tm *tm) {
    if (use_real_gmtime_for_filter_test) {
        if (filter_test_seen_count < 2) {
            filter_test_seen[filter_test_seen_count++] = *t;
        }
        struct tm *value = gmtime(t);
        if (!value) {
            return 0;
        }
        *tm = *value;
        return 1;
    }
    return mock_type(unsigned int);
}

int __wrap_isDebug() {
    return mock();
}

static void wmodule_cleanup(wmodule *module){
    wm_ms_graph* module_data = (wm_ms_graph*)module->data;
    if(module_data){
        os_free(module_data->version);
        for(unsigned int resource = 0; resource < module_data->num_resources; resource++){
            for(unsigned int relationship = 0; relationship < module_data->resources[resource].num_relationships; relationship++){
                os_free(module_data->resources[resource].relationships[relationship]);
            }
            os_free(module_data->resources[resource].relationships);
            os_free(module_data->resources[resource].name);
        }
        os_free(module_data->resources);
        for(int i = 0; module_data->auth_config[i]; i++) {
            os_free(module_data->auth_config[i]->tenant_id);
            os_free(module_data->auth_config[i]->client_id);
            os_free(module_data->auth_config[i]->secret_value);
            os_free(module_data->auth_config[i]->access_token);
            os_free(module_data->auth_config[i]->login_fqdn);
            os_free(module_data->auth_config[i]->query_fqdn);

            os_free(module_data->auth_config[i]);
        }

        os_free(module_data->auth_config);
        os_free(module_data);
    }
    os_free(module->tag);
    os_free(module);
}

static int setup_test_read(void **state) {
    test_structure *test = calloc(1, sizeof(test_structure));
    test->module =  calloc(1, sizeof(wmodule));
    *state = test;
    return 0;
}

static int teardown_test_read(void **state) {
    test_structure *test = *state;
    OS_ClearNode(test->nodes);
    OS_ClearXML(&(test->xml));
    wm_ms_graph* module_data = (wm_ms_graph*)test->module->data;
    if(module_data && &(module_data->scan_config)){
        sched_scan_free(&(module_data->scan_config));
    }
    wmodule_cleanup(test->module);
    os_free(test);
    return 0;
}

static int setup_conf(void **state) {
    wm_ms_graph* init_data = NULL;
    os_calloc(1,sizeof(wm_ms_graph), init_data);
    test_mode = true;
    *state = init_data;
    return 0;
}

static int teardown_conf(void **state) {
    wm_ms_graph *data  = (wm_ms_graph *)*state;
    test_mode = false;
    // A test that stops modulesd mid-scan must not leave it stopping for the next one, even if it failed.
    wm_shutdown_requested = 0;
    wm_ms_graph_destroy(data);
    return 0;
}

// XML reading tests
void test_bad_tag(void **state) {
    const char* config =
        "<invalid>yes</invalid>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1233): Invalid attribute 'invalid' in the configuration: 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_empty_module(void **state) {
    const char* config = "";
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty configuration found in module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_invalid_enabled(void **state) {
    const char* config =
        "<enabled>invalid</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'enabled' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_enabled_no(void **state) {
    const char* config =
        "<enabled>no</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_SUCCESS);
    wm_ms_graph *module_data = (wm_ms_graph*)test->module->data;
    assert_int_equal(module_data->enabled, 0);
    assert_int_equal(module_data->only_future_events, 1);
    assert_int_equal(module_data->curl_max_size, OS_SIZE_1048576);
    assert_int_equal(module_data->run_on_start, 1);
    assert_string_equal(module_data->version, "v1.0");

    assert_string_equal(module_data->auth_config[0]->tenant_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->client_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->secret_value, "example_string");
    assert_int_equal(module_data->num_resources, 2);
    assert_string_equal(module_data->resources[0].name, "security");
    assert_int_equal(module_data->resources[0].num_relationships, 2);
    assert_string_equal(module_data->resources[0].relationships[0], "alerts_v2");
    assert_string_equal(module_data->resources[0].relationships[1], "incidents");
    assert_string_equal(module_data->resources[1].name, "identityProtection");
    assert_int_equal(module_data->resources[1].num_relationships, 1);
    assert_string_equal(module_data->resources[1].relationships[0], "riskyUsers");
}

void test_invalid_only_future_events(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>invalid</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'only_future_events' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_disabled_only_future_events(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>no</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_SUCCESS);
    wm_ms_graph *module_data = (wm_ms_graph*)test->module->data;
    assert_int_equal(module_data->enabled, 1);
    assert_int_equal(module_data->only_future_events, 0);
    assert_int_equal(module_data->curl_max_size, OS_SIZE_1048576);
    assert_int_equal(module_data->run_on_start, 1);
    assert_string_equal(module_data->version, "v1.0");
    assert_string_equal(module_data->auth_config[0]->tenant_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->client_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->secret_value, "example_string");
    assert_int_equal(module_data->num_resources, 2);
    assert_string_equal(module_data->resources[0].name, "security");
    assert_int_equal(module_data->resources[0].num_relationships, 2);
    assert_string_equal(module_data->resources[0].relationships[0], "alerts_v2");
    assert_string_equal(module_data->resources[0].relationships[1], "incidents");
    assert_string_equal(module_data->resources[1].name, "identityProtection");
    assert_int_equal(module_data->resources[1].num_relationships, 1);
    assert_string_equal(module_data->resources[1].relationships[0], "riskyUsers");
}

void test_invalid_curl_max_size(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>invalid</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'curl_max_size' at module 'ms-graph'. The minimum value allowed is 1KB.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_invalid_negative_curl_max_size(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>-1</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'curl_max_size' at module 'ms-graph'. The minimum value allowed is 1KB.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_value_curl_max_size(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>4k</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_SUCCESS);
    wm_ms_graph *module_data = (wm_ms_graph*)test->module->data;
    assert_int_equal(module_data->curl_max_size, 4096);
}

void test_invalid_run_on_start(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>invalid</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'run_on_start' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_disabled_run_on_start(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>no</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_SUCCESS);
    wm_ms_graph *module_data = (wm_ms_graph*)test->module->data;
    assert_int_equal(module_data->enabled, 1);
    assert_int_equal(module_data->only_future_events, 1);
    assert_int_equal(module_data->curl_max_size, OS_SIZE_1048576);
    assert_int_equal(module_data->run_on_start, 0);
    assert_string_equal(module_data->version, "v1.0");
    assert_string_equal(module_data->auth_config[0]->tenant_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->client_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->secret_value, "example_string");
    assert_int_equal(module_data->num_resources, 2);
    assert_string_equal(module_data->resources[0].name, "security");
    assert_int_equal(module_data->resources[0].num_relationships, 2);
    assert_string_equal(module_data->resources[0].relationships[0], "alerts_v2");
    assert_string_equal(module_data->resources[0].relationships[1], "incidents");
    assert_string_equal(module_data->resources[1].name, "identityProtection");
    assert_int_equal(module_data->resources[1].num_relationships, 1);
    assert_string_equal(module_data->resources[1].relationships[0], "riskyUsers");
}

void test_invalid_interval(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>invalid</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'interval' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_INVALID);
}

void test_invalid_version(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>invalid</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'version' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_missing_api_auth(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1228): Element 'api_auth' without any option.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_NOTFOUND);
}

void test_empty_api_auth(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth></api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty content for tag 'api_auth' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_invalid_client_id(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id></client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty content for tag 'client_id' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_missing_client_id(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1228): Element 'client_id' without any option.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_NOTFOUND);
}

void test_invalid_tenant_id(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id></tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty content for tag 'tenant_id' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_missing_tenant_id(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1228): Element 'tenant_id' without any option.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_NOTFOUND);
}

void test_invalid_secret_value(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value></secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty content for tag 'secret_value' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_missing_secret_value(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1228): Element 'secret_value' without any option.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_NOTFOUND);
}

void test_invalid_api_type(void **state){
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>invalid</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Invalid content for tag 'api_type' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_missing_api_type(void **state){
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1228): Element 'api_type' without any option.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_NOTFOUND);
}

void test_empty_api_type(void **state){
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type></api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty content for tag 'api_type' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_invalid_attribute_api_type(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "  <invalid>attribute</invalid>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1233): Invalid attribute 'invalid' in the configuration: 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_missing_resource(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1228): Element 'resource' without any option.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_NOTFOUND);
}

void test_empty_resource(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource></resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty content for tag 'resource' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_missing_name(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1228): Element 'name' without any option.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_NOTFOUND);
}

void test_empty_name(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name></name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty content for tag 'name' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_missing_relationship(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1228): Element 'relationship' without any option.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_NOTFOUND);
}

void test_empty_relationship(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship></relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "Empty content for tag 'relationship' at module 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

void test_invalid_attribute_resource(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <invalid>resource</invalid>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    expect_string(__wrap__merror, formatted_msg, "(1233): Invalid attribute 'invalid' in the configuration: 'ms-graph'.");
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_CFGERR);
}

// Main program tests
void test_normal_config(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>global</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_SUCCESS);
    wm_ms_graph *module_data = (wm_ms_graph*)test->module->data;
    assert_int_equal(module_data->enabled, 1);
    assert_int_equal(module_data->only_future_events, 1);
    assert_int_equal(module_data->curl_max_size, OS_SIZE_1048576);
    assert_int_equal(module_data->run_on_start, 1);
    assert_string_equal(module_data->version, "v1.0");
    assert_string_equal(module_data->auth_config[0]->tenant_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->client_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->secret_value, "example_string");
    assert_int_equal(module_data->num_resources, 2);
    assert_string_equal(module_data->resources[0].name, "security");
    assert_int_equal(module_data->resources[0].num_relationships, 2);
    assert_string_equal(module_data->resources[0].relationships[0], "alerts_v2");
    assert_string_equal(module_data->resources[0].relationships[1], "incidents");
    assert_string_equal(module_data->resources[1].name, "identityProtection");
    assert_int_equal(module_data->resources[1].num_relationships, 1);
    assert_string_equal(module_data->resources[1].relationships[0], "riskyUsers");
}

void test_normal_config_api_type_gcc(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>gcc-high</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_SUCCESS);
    wm_ms_graph *module_data = (wm_ms_graph*)test->module->data;
    assert_int_equal(module_data->enabled, 1);
    assert_int_equal(module_data->only_future_events, 1);
    assert_int_equal(module_data->curl_max_size, OS_SIZE_1048576);
    assert_int_equal(module_data->run_on_start, 1);
    assert_string_equal(module_data->version, "v1.0");
    assert_string_equal(module_data->auth_config[0]->tenant_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->client_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->secret_value, "example_string");
    assert_string_equal(module_data->auth_config[0]->login_fqdn, "login.microsoftonline.us");
    assert_string_equal(module_data->auth_config[0]->query_fqdn, "graph.microsoft.us");
    assert_int_equal(module_data->num_resources, 2);
    assert_string_equal(module_data->resources[0].name, "security");
    assert_int_equal(module_data->resources[0].num_relationships, 2);
    assert_string_equal(module_data->resources[0].relationships[0], "alerts_v2");
    assert_string_equal(module_data->resources[0].relationships[1], "incidents");
    assert_string_equal(module_data->resources[1].name, "identityProtection");
    assert_int_equal(module_data->resources[1].num_relationships, 1);
    assert_string_equal(module_data->resources[1].relationships[0], "riskyUsers");
}

void test_normal_config_api_type_dod(void **state) {
    const char* config =
        "<enabled>yes</enabled>\n"
        "<only_future_events>yes</only_future_events>\n"
        "<curl_max_size>1M</curl_max_size>\n"
        "<run_on_start>yes</run_on_start>\n"
        "<interval>5m</interval>\n"
        "<version>v1.0</version>\n"
        "<api_auth>\n"
        "  <client_id>example_string</client_id>\n"
        "  <tenant_id>example_string</tenant_id>\n"
        "  <secret_value>example_string</secret_value>\n"
        "  <api_type>dod</api_type>\n"
        "</api_auth>\n"
        "<resource>\n"
        "  <name>security</name>\n"
        "  <relationship>alerts_v2</relationship>\n"
        "  <relationship>incidents</relationship>\n"
        "</resource>\n"
        "<resource>\n"
        "  <name>identityProtection</name>\n"
        "  <relationship>riskyUsers</relationship>\n"
        "</resource>\n"
    ;
    test_structure *test = *state;
    test->nodes = string_to_xml_node(config, &(test->xml));
    assert_int_equal(wm_ms_graph_read(&(test->xml), test->nodes, test->module), OS_SUCCESS);
    wm_ms_graph *module_data = (wm_ms_graph*)test->module->data;
    assert_int_equal(module_data->enabled, 1);
    assert_int_equal(module_data->only_future_events, 1);
    assert_int_equal(module_data->curl_max_size, OS_SIZE_1048576);
    assert_int_equal(module_data->run_on_start, 1);
    assert_string_equal(module_data->version, "v1.0");
    assert_string_equal(module_data->auth_config[0]->tenant_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->client_id, "example_string");
    assert_string_equal(module_data->auth_config[0]->secret_value, "example_string");
    assert_string_equal(module_data->auth_config[0]->login_fqdn, "login.microsoftonline.us");
    assert_string_equal(module_data->auth_config[0]->query_fqdn, "dod-graph.microsoft.us");
    assert_int_equal(module_data->num_resources, 2);
    assert_string_equal(module_data->resources[0].name, "security");
    assert_int_equal(module_data->resources[0].num_relationships, 2);
    assert_string_equal(module_data->resources[0].relationships[0], "alerts_v2");
    assert_string_equal(module_data->resources[0].relationships[1], "incidents");
    assert_string_equal(module_data->resources[1].name, "identityProtection");
    assert_int_equal(module_data->resources[1].num_relationships, 1);
    assert_string_equal(module_data->resources[1].relationships[0], "riskyUsers");
}

void test_cleanup() {
    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Module shutdown.");
    wm_ms_graph_cleanup();
}

void test_setup_complete(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;

    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);

    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_string", module_data->auth_config[0]->client_id);
    os_strdup("example_string", module_data->auth_config[0]->tenant_id);
    os_strdup("example_string", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource) * 2, module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    os_strdup("identityProtection", module_data->resources[1].name);
    module_data->num_resources = 2;
    os_malloc(sizeof(char*) * 2, module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    os_strdup("incidents", module_data->resources[0].relationships[1]);
    module_data->resources[0].num_relationships = 2;
    os_malloc(sizeof(char*) * 2, module_data->resources[1].relationships);
    os_strdup("alerts_v1", module_data->resources[1].relationships[0]);
    os_strdup("incidents1", module_data->resources[1].relationships[1]);
    module_data->resources[1].num_relationships = 2;

    expect_string(__wrap_wm_state_io, tag, "ms-graph");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_value(__wrap_wm_state_io, state, &module_data->state);
    expect_value(__wrap_wm_state_io, size, sizeof(module_data->state));
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, -1);

    expect_string(__wrap__mterror, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, "Unable to connect to Message Queue. Exiting...");

    wm_ms_graph_setup(module_data);
}

void test_main_token(void **state) {
    current_time = 1;
    unsigned int run_on_start = 1;
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"access_token\":\"token_value\",\"expires_in\":-1}", response->body);
    os_strdup("test", response->header);

    will_return(__wrap_FOREVER, 1);

    expect_string(__wrap_wm_state_io, tag, "ms-graph");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_value(__wrap_wm_state_io, state, &module_data->state);
    expect_value(__wrap_wm_state_io, size, sizeof(module_data->state));
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 1);

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Started module.");

    expect_value(__wrap_sched_scan_get_time_until_next_scan, config, &module_data->scan_config);
    expect_string(__wrap_sched_scan_get_time_until_next_scan, MODULE_TAG, WM_MS_GRAPH_LOGTAG);
    expect_value(__wrap_sched_scan_get_time_until_next_scan, run_on_start, 1);
    will_return(__wrap_sched_scan_get_time_until_next_scan, 1);

    char* test_date = strdup("2023/08/07 12:00:00");
    expect_value(__wrap_w_get_timestamp, time, 0);
    will_return(__wrap_w_get_timestamp, test_date);

    expect_string(__wrap__mtdebug1, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "Waiting until: 2023/08/07 12:00:00");

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Obtaining access token.");

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    will_return(__wrap_FOREVER, 0);

    wm_ms_graph_main(module_data);
}

void test_main_relationships(void **state) {
    current_time = 1;
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = true;

    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = 276447231;

    will_return(__wrap_FOREVER, 1);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_value(__wrap_wm_state_io, state, &module_data->state);
    expect_value(__wrap_wm_state_io, size, sizeof(module_data->state));
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 1);

    expect_value(__wrap_sched_scan_get_time_until_next_scan, config, &module_data->scan_config);
    expect_string(__wrap_sched_scan_get_time_until_next_scan, MODULE_TAG, WM_MS_GRAPH_LOGTAG);
    expect_value(__wrap_sched_scan_get_time_until_next_scan, run_on_start, 1);
    will_return(__wrap_sched_scan_get_time_until_next_scan, 0);

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Started module.");

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Scanning tenant 'example_tenant'");

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, -1);

    will_return(__wrap_isDebug, 1);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'example_tenant' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");

    will_return(__wrap_FOREVER, 0);

    wm_ms_graph_main(module_data);
}

// Checks the time of the bookmark that wm_state_io writes
static int check_bookmark_time(const LargestIntegralType value, const LargestIntegralType check_value_data) {
    return ((const wm_ms_graph_state_t *)(uintptr_t)value)->next_time == (time_t)check_value_data;
}

static void expect_first_scan_from_now(const char* tenant_msg, const char* state_tag, const wm_ms_graph_state_t* saved, time_t bookmark, const char* bookmark_msg) {
    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, tenant_msg);

    // A bookmark is saved, but only_future_events moves it to now instead of collecting since then
    expect_string(__wrap_wm_state_io, tag, state_tag);
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)saved);

    will_return(__wrap_isDebug, 1);
#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap_wm_state_io, tag, state_tag);
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_check(__wrap_wm_state_io, state, check_bookmark_time, (LargestIntegralType)bookmark);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, bookmark_msg);
}

// Tenants 'tenant_a' and 'tenant_b' without a token, security/alerts_v2 and only_future_events
static void init_two_tenants_config(wm_ms_graph* module_data) {
    const char* tenants[] = { "tenant_a", "tenant_b" };

    os_calloc(3, sizeof(wm_ms_graph_auth*), module_data->auth_config);
    module_data->enabled = true;
    module_data->only_future_events = true;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    for (int i = 0; i < 2; i++) {
        os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[i]);
        os_strdup("example_client", module_data->auth_config[i]->client_id);
        os_strdup(tenants[i], module_data->auth_config[i]->tenant_id);
        os_strdup("example_secret", module_data->auth_config[i]->secret_value);
        os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[i]->login_fqdn);
        os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[i]->query_fqdn);
    }
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
}

void test_main_only_future_events_every_tenant(void **state) {
    current_time = 1;
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t saved_bookmark = { .next_time = 10 };
    // The first scan saves the bookmark at the current time minus time_delay, with or without a token.
    // time() is the same mock here as in the module: current_time on Linux, time_mock_value on Windows
    const time_t first_bookmark = time(NULL) - 10;

    init_two_tenants_config(module_data);
    for (int i = 0; i < 2; i++) {
        os_strdup("token", module_data->auth_config[i]->access_token);
        module_data->auth_config[i]->token_expiration_time = 276447231;
    }

    will_return(__wrap_FOREVER, 1);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 4);
#else
    will_return_count(__wrap_os_random, 12345, 2);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_value(__wrap_wm_state_io, state, &module_data->state);
    expect_value(__wrap_wm_state_io, size, sizeof(module_data->state));
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 1);

    expect_value(__wrap_sched_scan_get_time_until_next_scan, config, &module_data->scan_config);
    expect_string(__wrap_sched_scan_get_time_until_next_scan, MODULE_TAG, WM_MS_GRAPH_LOGTAG);
    expect_value(__wrap_sched_scan_get_time_until_next_scan, run_on_start, 1);
    will_return(__wrap_sched_scan_get_time_until_next_scan, 0);

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Started module.");

    // Both tenants, not only the first one scanned, start from now
    expect_first_scan_from_now("Scanning tenant 'tenant_a'", "ms-graph-tenant_a-security-alerts_v2", &saved_bookmark, first_bookmark,
        "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'tenant_a' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");
    expect_first_scan_from_now("Scanning tenant 'tenant_b'", "ms-graph-tenant_b-security-alerts_v2", &saved_bookmark, first_bookmark,
        "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'tenant_b' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");

    will_return(__wrap_FOREVER, 0);

    wm_ms_graph_main(module_data);

    assert_true(module_data->auth_config[0]->initial_scan_done);
    assert_true(module_data->auth_config[1]->initial_scan_done);
}

// cmocka keeps the pointer of an expected string, so url_msg must outlive the test: pass a literal
static void expect_token_request(const char* url_msg, curl_response* response) {
    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Obtaining access token.");

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, url_msg);

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);
}

static void expect_sched_no_wait(wm_ms_graph* module_data) {
    expect_value(__wrap_sched_scan_get_time_until_next_scan, config, &module_data->scan_config);
    expect_string(__wrap_sched_scan_get_time_until_next_scan, MODULE_TAG, WM_MS_GRAPH_LOGTAG);
    expect_value(__wrap_sched_scan_get_time_until_next_scan, run_on_start, 1);
    will_return(__wrap_sched_scan_get_time_until_next_scan, 0);
}

// The first scan bookmark of a tenant that gets no access token, saved without any request
static void expect_first_bookmark_without_token(const char* tenant_msg, const char* state_tag, time_t bookmark, const char* bookmark_msg) {
    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, tenant_msg);

    expect_string(__wrap_wm_state_io, tag, state_tag);
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_check(__wrap_wm_state_io, state, check_bookmark_time, (LargestIntegralType)bookmark);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    will_return(__wrap_isDebug, 1);
#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, bookmark_msg);
}

// A scan after the first one: it requests the logs since the saved bookmark, and gets no response
static void expect_scan_since_bookmark(const char* tenant_msg, const char* state_tag, const wm_ms_graph_state_t* saved) {
    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, tenant_msg);

    expect_string(__wrap_wm_state_io, tag, state_tag);
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)saved);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);
#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=100&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, NULL);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to get relationship 'alerts_v2' from resource 'security' on API version 'v1.0'.");
}

void test_main_only_future_events_tenant_without_token(void **state) {
    current_time = 1;
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t saved_bookmark = { .next_time = 10 };
    // The first scan saves the bookmark at the current time minus time_delay, with or without a token.
    // time() is the same mock here as in the module: current_time on Linux, time_mock_value on Windows
    const time_t first_bookmark = time(NULL) - 10;
    curl_response* token_response;

    init_two_tenants_config(module_data);
    // tenant_a has no token yet; tenant_b has a valid one
    os_strdup("token", module_data->auth_config[1]->access_token);
    module_data->auth_config[1]->token_expiration_time = 276447231;

    os_calloc(1, sizeof(curl_response), token_response);
    token_response->status_code = 200;
    token_response->max_size_reached = false;
    os_strdup("{\"access_token\":\"token_value\",\"expires_in\":3600}", token_response->body);
    os_strdup("test", token_response->header);

    will_return_count(__wrap_FOREVER, 1, 2);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 6);
#else
    will_return_count(__wrap_os_random, 12345, 3);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_value(__wrap_wm_state_io, state, &module_data->state);
    expect_value(__wrap_wm_state_io, size, sizeof(module_data->state));
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 1);

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Started module.");

    // First scan: tenant_a gets no token, but its bookmark is saved from now anyway
    expect_sched_no_wait(module_data);
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_a/oauth2/v2.0/token'", NULL);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");

    expect_first_bookmark_without_token("No access token for tenant 'tenant_a'. Saving the bookmarks of its first scan.",
        "ms-graph-tenant_a-security-alerts_v2", first_bookmark,
        "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'tenant_a' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");

    expect_first_scan_from_now("Scanning tenant 'tenant_b'", "ms-graph-tenant_b-security-alerts_v2", &saved_bookmark, first_bookmark,
        "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'tenant_b' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");

    // Second scan: both tenants collect since the bookmark of the first scan, tenant_a included
    expect_sched_no_wait(module_data);
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_a/oauth2/v2.0/token'", token_response);

    expect_scan_since_bookmark("Scanning tenant 'tenant_a'", "ms-graph-tenant_a-security-alerts_v2", &saved_bookmark);
    expect_scan_since_bookmark("Scanning tenant 'tenant_b'", "ms-graph-tenant_b-security-alerts_v2", &saved_bookmark);

    will_return(__wrap_FOREVER, 0);

    wm_ms_graph_main(module_data);

    assert_true(module_data->auth_config[0]->initial_scan_done);
    assert_true(module_data->auth_config[1]->initial_scan_done);
}

void test_main_only_future_events_token_fails_several_scans(void **state) {
    current_time = 1;
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t saved_bookmark = { .next_time = 10 };
    // time() is the same mock here as in the module: current_time on Linux, time_mock_value on Windows
    const time_t first_bookmark = time(NULL) - 10;
    curl_response* token_response;

    init_two_tenants_config(module_data);

    os_calloc(1, sizeof(curl_response), token_response);
    token_response->status_code = 200;
    token_response->max_size_reached = false;
    os_strdup("{\"access_token\":\"token_value\",\"expires_in\":3600}", token_response->body);
    os_strdup("test", token_response->header);

    will_return_count(__wrap_FOREVER, 1, 3);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_value(__wrap_wm_state_io, state, &module_data->state);
    expect_value(__wrap_wm_state_io, size, sizeof(module_data->state));
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 1);

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Started module.");

    // First scan: no tenant gets a token, both save their bookmarks
    expect_sched_no_wait(module_data);
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_a/oauth2/v2.0/token'", NULL);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");
    expect_first_bookmark_without_token("No access token for tenant 'tenant_a'. Saving the bookmarks of its first scan.",
        "ms-graph-tenant_a-security-alerts_v2", first_bookmark,
        "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'tenant_a' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_b/oauth2/v2.0/token'", NULL);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");
    expect_first_bookmark_without_token("No access token for tenant 'tenant_b'. Saving the bookmarks of its first scan.",
        "ms-graph-tenant_b-security-alerts_v2", first_bookmark,
        "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'tenant_b' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");

    // Second scan: still no token, and the bookmarks are not moved again
    expect_sched_no_wait(module_data);
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_a/oauth2/v2.0/token'", NULL);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_b/oauth2/v2.0/token'", NULL);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");

    // Third scan: tenant_a gets a token and collects since the bookmark of the first scan
    expect_sched_no_wait(module_data);
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_a/oauth2/v2.0/token'", token_response);
    expect_scan_since_bookmark("Scanning tenant 'tenant_a'", "ms-graph-tenant_a-security-alerts_v2", &saved_bookmark);
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_b/oauth2/v2.0/token'", NULL);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");

    will_return(__wrap_FOREVER, 0);

    wm_ms_graph_main(module_data);

    assert_true(module_data->auth_config[0]->initial_scan_done);
    assert_true(module_data->auth_config[1]->initial_scan_done);
}

void test_main_tenant_without_token_only_future_events_no(void **state) {
    current_time = 1;
    wm_ms_graph* module_data = (wm_ms_graph *)*state;

    init_two_tenants_config(module_data);
    module_data->only_future_events = false;

    will_return(__wrap_FOREVER, 1);

    expect_string(__wrap_wm_state_io, tag, "ms-graph");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_value(__wrap_wm_state_io, state, &module_data->state);
    expect_value(__wrap_wm_state_io, size, sizeof(module_data->state));
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap_StartMQ, path, DEFAULTQUEUE);
    expect_value(__wrap_StartMQ, type, WRITE);
    will_return(__wrap_StartMQ, 1);

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Started module.");

    // No tenant gets a token. Without only_future_events, no bookmark is saved until there is one
    expect_sched_no_wait(module_data);
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_a/oauth2/v2.0/token'", NULL);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");
    expect_token_request("Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/tenant_b/oauth2/v2.0/token'", NULL);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");

    will_return(__wrap_FOREVER, 0);

    wm_ms_graph_main(module_data);

    assert_false(module_data->auth_config[0]->initial_scan_done);
    assert_false(module_data->auth_config[1]->initial_scan_done);
}

void test_wm_ms_graph_save_first_bookmarks(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    current_time = 100;
    // Saved at the current time minus time_delay. time() is the same mock here as in the module:
    // current_time on Linux, time_mock_value on Windows
    const time_t first_bookmark = time(NULL) - 10;

    os_calloc(2, sizeof(wm_ms_graph_auth*), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    module_data->time_delay = 10;
    module_data->scan_config.interval = 60;

    os_calloc(2, sizeof(wm_ms_graph_resource), module_data->resources);
    module_data->num_resources = 2;
    os_strdup("security", module_data->resources[0].name);
    os_calloc(2, sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    os_strdup("cases/eDiscoveryCases", module_data->resources[0].relationships[1]);
    module_data->resources[0].num_relationships = 2;
    os_strdup("deviceManagement", module_data->resources[1].name);
    os_calloc(2, sizeof(char*), module_data->resources[1].relationships);
    os_strdup("managedDevices", module_data->resources[1].relationships[0]);
    os_strdup("auditEvents", module_data->resources[1].relationships[1]);
    module_data->resources[1].num_relationships = 2;

    // The bookmark of alerts_v2 cannot be saved
    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_check(__wrap_wm_state_io, state, check_bookmark_time, (LargestIntegralType)first_bookmark);
    expect_value(__wrap_wm_state_io, size, sizeof(wm_ms_graph_state_t));
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap__mterror, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mterror, formatted_msg, "Couldn't save running state for resource 'security' and relationship 'alerts_v2'. State file: '" WM_STATE_DIR "/ms-graph-example_tenant-security-alerts_v2'.");

    // '/' in the relationship name becomes '-' in the state file name
    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-cases-eDiscoveryCases");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_check(__wrap_wm_state_io, state, check_bookmark_time, (LargestIntegralType)first_bookmark);
    expect_value(__wrap_wm_state_io, size, sizeof(wm_ms_graph_state_t));
    will_return(__wrap_wm_state_io, 1);

    // managedDevices is inventory, with no bookmark: only auditEvents is saved from deviceManagement
    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-deviceManagement-auditEvents");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_check(__wrap_wm_state_io, state, check_bookmark_time, (LargestIntegralType)first_bookmark);
    expect_value(__wrap_wm_state_io, size, sizeof(wm_ms_graph_state_t));
    will_return(__wrap_wm_state_io, 1);

    will_return_count(__wrap_isDebug, 0, 2);

    wm_ms_graph_save_first_bookmarks(module_data, module_data->auth_config[0]);
}

void test_disabled(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    module_data->enabled = false;

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Module disabled. Exiting...");

    wm_ms_graph_main(module_data);
}

void test_no_resources(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    module_data->enabled = true;
    module_data->num_resources = 0;

    expect_string(__wrap__mterror, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, "Invalid module configuration (Missing API info, resources, relationships). Exiting...");

    wm_ms_graph_main(module_data);
}

void test_no_relationships(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    module_data->enabled = true;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    module_data->resources[0].num_relationships = 0;
    module_data->num_resources = 1;

    expect_string(__wrap__mterror, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, "Invalid module configuration (Missing API info, resources, relationships). Exiting...");

    wm_ms_graph_main(module_data);

    os_free(module_data->resources);
    module_data->num_resources = 0;
}

void test_dump(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_string", module_data->auth_config[0]->client_id);
    os_strdup("example_string", module_data->auth_config[0]->tenant_id);
    os_strdup("example_string", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;

    cJSON* dump = wm_ms_graph_dump(module_data);
    char* dump_text = cJSON_PrintUnformatted(dump);

    assert_string_equal(dump_text, "{\"ms_graph\":{\"enabled\":\"yes\",\"only_future_events\":\"no\",\"curl_max_size\":1024,\"page_size\":100,\"time_delay\":10,\"run_on_start\":\"yes\",\"version\":\"v1.0\",\"wday\":\"sunday\",\"api_auth\":[{\"client_id\":\"example_string\",\"tenant_id\":\"example_string\",\"secret_value\":\"*****\",\"api_type\":\"global\"}],\"resources\":[{\"name\":\"security\",\"relationship\":[\"alerts_v2\"]}]}}");

    cJSON_Delete(dump);
    os_free(dump_text);
}

void test_dump_gcc_configuration(void **state) {
    /*
    <enabled>no</enabled>
    <only_future_events>yes</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>no</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>gcc-high</api_type>
    </api_auth>
    <resource>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = false;
    module_data->only_future_events = true;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = false;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_string", module_data->auth_config[0]->client_id);
    os_strdup("example_string", module_data->auth_config[0]->tenant_id);
    os_strdup("example_string", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GCC_HIGH_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GCC_HIGH_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    module_data->resources[0].name = NULL;
    module_data->num_resources = 1;

    cJSON* dump = wm_ms_graph_dump(module_data);
    char* dump_text = cJSON_PrintUnformatted(dump);

    assert_string_equal(dump_text, "{\"ms_graph\":{\"enabled\":\"no\",\"only_future_events\":\"yes\",\"curl_max_size\":1024,\"page_size\":100,\"time_delay\":10,\"run_on_start\":\"no\",\"version\":\"v1.0\",\"wday\":\"sunday\",\"api_auth\":[{\"client_id\":\"example_string\",\"tenant_id\":\"example_string\",\"secret_value\":\"*****\",\"api_type\":\"gcc-high\"}]}}");

    cJSON_Delete(dump);
    os_free(dump_text);
    os_free(module_data->resources[0].name);
    os_free(module_data->resources);
    module_data->num_resources = 0;
}

void test_dump_dod_configuration(void **state) {
    /*
    <enabled>no</enabled>
    <only_future_events>yes</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>no</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>dod</api_type>
    </api_auth>
    <resource>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = false;
    module_data->only_future_events = true;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = false;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_string", module_data->auth_config[0]->client_id);
    os_strdup("example_string", module_data->auth_config[0]->tenant_id);
    os_strdup("example_string", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_DOD_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_DOD_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);

    cJSON* dump = wm_ms_graph_dump(module_data);
    char* dump_text = cJSON_PrintUnformatted(dump);

    assert_string_equal(dump_text, "{\"ms_graph\":{\"enabled\":\"no\",\"only_future_events\":\"yes\",\"curl_max_size\":1024,\"page_size\":100,\"time_delay\":10,\"run_on_start\":\"no\",\"version\":\"v1.0\",\"wday\":\"sunday\",\"api_auth\":[{\"client_id\":\"example_string\",\"tenant_id\":\"example_string\",\"secret_value\":\"*****\",\"api_type\":\"dod\"}]}}");

    cJSON_Delete(dump);
    os_free(dump_text);
}

// The id is used for both client_id and tenant_id, which is enough to tell tenants apart
static wm_ms_graph_auth* new_tenant(const char* id, const char* secret_value, const char* login_fqdn, const char* query_fqdn) {
    wm_ms_graph_auth* auth = NULL;
    os_calloc(1, sizeof(wm_ms_graph_auth), auth);
    os_strdup(id, auth->client_id);
    os_strdup(id, auth->tenant_id);
    os_strdup(secret_value, auth->secret_value);
    os_strdup(login_fqdn, auth->login_fqdn);
    os_strdup(query_fqdn, auth->query_fqdn);
    return auth;
}

// NULL-terminated, as wm_ms_graph_read() leaves it
static void add_two_tenants(wm_ms_graph* module_data, const char* secret_a, const char* secret_b) {
    os_calloc(3, sizeof(wm_ms_graph_auth*), module_data->auth_config);
    module_data->auth_config[0] = new_tenant("client_a", secret_a, WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN);
    module_data->auth_config[1] = new_tenant("client_b", secret_b, WM_MS_GRAPH_GCC_HIGH_API_LOGIN_FQDN, WM_MS_GRAPH_GCC_HIGH_API_QUERY_FQDN);
}

void test_dump_never_prints_a_secret_value(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    add_two_tenants(module_data, "fakeGraphSecretForTenantA", "fakeGraphSecretForTenantB");

    cJSON* dump = wm_ms_graph_dump(module_data);
    char* dump_text = cJSON_PrintUnformatted(dump);

    assert_null(strstr(dump_text, "fakeGraphSecretForTenantA"));
    assert_null(strstr(dump_text, "fakeGraphSecretForTenantB"));

    cJSON_Delete(dump);
    os_free(dump_text);
}

void test_dump_reports_secret_values_in_clear_when_unmasked(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    add_two_tenants(module_data, "fakeGraphSecretForTenantA", "fakeGraphSecretForTenantB");

    wm_unmask_credentials = 1;
    cJSON* dump = wm_ms_graph_dump(module_data);
    wm_unmask_credentials = 0;
    char* dump_text = cJSON_PrintUnformatted(dump);

    assert_non_null(strstr(dump_text, "\"secret_value\":\"fakeGraphSecretForTenantA\""));
    assert_non_null(strstr(dump_text, "\"secret_value\":\"fakeGraphSecretForTenantB\""));

    cJSON_Delete(dump);
    os_free(dump_text);
}

void test_dump_reports_each_tenant_separately(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    add_two_tenants(module_data, "fakeGraphSecretForTenantA", "fakeGraphSecretForTenantB");

    cJSON* dump = wm_ms_graph_dump(module_data);
    char* dump_text = cJSON_PrintUnformatted(dump);

    // One object per tenant: a single object repeated every key, and a JSON parser keeps the last one
    assert_string_equal(dump_text, "{\"ms_graph\":{\"enabled\":\"no\",\"only_future_events\":\"no\",\"run_on_start\":\"no\",\"wday\":\"sunday\","
                                   "\"api_auth\":[{\"client_id\":\"client_a\",\"tenant_id\":\"client_a\",\"secret_value\":\"*****\",\"api_type\":\"global\"},"
                                   "{\"client_id\":\"client_b\",\"tenant_id\":\"client_b\",\"secret_value\":\"*****\",\"api_type\":\"gcc-high\"}]}}");

    cJSON_Delete(dump);
    os_free(dump_text);
}

void test_dump_reports_every_relationship_of_a_resource(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_resource), module_data->resources);
    module_data->num_resources = 1;
    os_strdup("security", module_data->resources[0].name);
    os_calloc(2, sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    os_strdup("incidents", module_data->resources[0].relationships[1]);
    module_data->resources[0].num_relationships = 2;

    cJSON* dump = wm_ms_graph_dump(module_data);
    char* dump_text = cJSON_PrintUnformatted(dump);

    // Both under the key the index maps; repeating the key kept only the last one
    assert_string_equal(dump_text, "{\"ms_graph\":{\"enabled\":\"no\",\"only_future_events\":\"no\",\"run_on_start\":\"no\",\"wday\":\"sunday\","
                                   "\"resources\":[{\"name\":\"security\",\"relationship\":[\"alerts_v2\",\"incidents\"]}]}}");

    cJSON_Delete(dump);
    os_free(dump_text);
}

void test_wm_ms_graph_get_access_token_no_response(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, NULL);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to obtain access token.");

    wm_ms_graph_get_access_token(module_data->auth_config[0], max_size);

    assert_null(module_data->auth_config[0]->access_token);
}

void test_wm_ms_graph_get_access_token_unsuccessful_status_code(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 400;
    os_strdup("{\"error\":\"bad_request\"}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Received unsuccessful status code when attempting to obtain access token: Status code was '400' & response was '{\"error\":\"bad_request\"}'");

    wm_ms_graph_get_access_token(module_data->auth_config[0], max_size);

    assert_null(module_data->auth_config[0]->access_token);
}

void test_wm_ms_graph_get_access_token_curl_max_size(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = true;
    os_strdup("{\"error\":\"bad_request\"}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Reached maximum CURL size when attempting to obtain access token. Consider increasing the value of 'curl_max_size'.");

    wm_ms_graph_get_access_token(module_data->auth_config[0], max_size);

    assert_null(module_data->auth_config[0]->access_token);
}

void test_wm_ms_graph_get_access_token_parse_json_fail(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("no json", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);
    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Failed to parse access token JSON body.");

    wm_ms_graph_get_access_token(module_data->auth_config[0], max_size);

    assert_null(module_data->auth_config[0]->access_token);
}

void test_wm_ms_graph_get_access_token_success(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    curl_response* response;
    current_time = 100;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"access_token\":\"token_value\",\"expires_in\":123}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    wm_ms_graph_get_access_token(module_data->auth_config[0], max_size);

    assert_string_equal(module_data->auth_config[0]->access_token, "token_value");
#ifdef WIN32
    assert_int_equal(module_data->auth_config[0]->token_expiration_time, 123);
#else
    assert_int_equal(module_data->auth_config[0]->token_expiration_time, 223);
#endif
}

void test_wm_ms_graph_get_access_token_no_access_token(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"no_access_token\":\"token_value\",\"expires_in\":123}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Incomplete access token response, value or expiration time not present.");

    wm_ms_graph_get_access_token(module_data->auth_config[0], max_size);
}

void test_wm_ms_graph_get_access_token_no_expire_time(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_string</client_id>
      <tenant_id>example_string</tenant_id>
      <secret_value>example_string</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"access_token\":\"token_value\",\"no_expires_in\":123}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Incomplete access token response, value or expiration time not present.");

    wm_ms_graph_get_access_token(module_data->auth_config[0], max_size);
}

void test_wm_ms_graph_scan_relationships_single_initial_only_no(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = true;

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, -1);

    will_return(__wrap_isDebug, 1);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'example_tenant' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_initial_only_yes_fail_write(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>yes</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>100</page_size>
    <time_delay>10</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = true;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = true;

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap__mterror, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, "Couldn't save running state for resource 'security' and relationship 'alerts_v2'. State file: 'var/wodles/ms-graph-example_tenant-security-alerts_v2'.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_slash_in_relationship_name(void **state) {
    /*
    Verifies that a relationship name containing '/' (e.g. "cases/eDiscoveryCases")
    has its slash replaced with '-' when constructing the state file name, preventing
    invalid subdirectory paths from being created.

    <resource>
      <name>security</name>
      <relationship>cases/eDiscoveryCases</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = true;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 100;
    module_data->time_delay = 10;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("cases/eDiscoveryCases", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    bool initial = true;

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    // The '/' in "cases/eDiscoveryCases" must be replaced with '-' in the state file name,
    // while the original relationship name is preserved in the bookmark log message.
    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-cases-eDiscoveryCases");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, -1);

    will_return(__wrap_isDebug, 1);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime, "2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-cases-eDiscoveryCases");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'example_tenant' resource 'security' and relationship 'cases/eDiscoveryCases', waiting '60' seconds to run first scan.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_initial_only_no_next_time_no_response(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>50</page_size>
    <time_delay>5</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 50;
    module_data->time_delay = 5;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = true;

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=50&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, NULL);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "No response received when attempting to get relationship 'alerts_v2' from resource 'security' on API version 'v1.0'.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_no_initial_no_timestamp(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>50</page_size>
    <time_delay>5</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 50;
    module_data->time_delay = 5;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, -1);

    will_return(__wrap_isDebug, 1);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:24:56Z' for tenant 'example_tenant' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run first scan.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_unsuccessful_status_code(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>50</page_size>
    <time_delay>5</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 50;
    module_data->time_delay = 5;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 400;
    os_strdup("{\"error\":\"bad_request\"}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=50&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Received unsuccessful status code when attempting to get relationship 'alerts_v2' logs: Status code was '400' & response was '{\"error\":\"bad_request\"}'");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_reached_curl_size(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>50</page_size>
    <time_delay>5</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 50;
    module_data->time_delay = 5;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = true;
    os_strdup("{\"error\":\"bad_request\"}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=50&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Reached maximum CURL size when attempting to get relationship 'alerts_v2' logs. Consider increasing the value of 'curl_max_size'.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_failed_parse(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>25</page_size>
    <time_delay>2</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 25;
    module_data->time_delay = 2;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("no json", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=25&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Failed to parse relationship 'alerts_v2' JSON body.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_no_logs(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>25</page_size>
    <time_delay>2</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 25;
    module_data->time_delay = 2;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=25&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "No new logs received.");

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:25:56Z' for tenant 'example_tenant' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run next scan.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_success_one_log(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>10</page_size>
    <time_delay>1</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    module_data->time_delay = 1;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[{\"full_log\":\"log1\"}]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=10&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}'");

    int result = 1;
    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}");
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, result);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:25:56Z' for tenant 'example_tenant' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run next scan.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

// A send that fails (modulesd stopping, or the agent gone again) ends the window and keeps its bookmark.
void test_wm_ms_graph_scan_relationships_queue_lost_keeps_bookmark(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>10</page_size>
    <time_delay>1</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    module_data->time_delay = 1;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    bool initial = false;
    curl_response* response;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"@odata.nextLink\":\"https://graph.microsoft.com/v1.0/next_page\",\"value\":[{\"full_log\":\"log1\"},{\"full_log\":\"log2\"}]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=10&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}'");

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}");
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, -1);

    will_return(__wrap_strerror, "Error");

    expect_string(__wrap__mterror, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mterror, formatted_msg, "(1210): Queue 'queue/sockets/queue' not accessible: 'Error'");

    // No send of log2, no request for the next page and no bookmark write: any of them fails the test.
    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

// expect_check() callback for a send: takes the message, then stands in for a SIGTERM to modulesd.
static int accept_then_stop(const LargestIntegralType value, const LargestIntegralType data) {
    wm_shutdown_requested = 1;
    return strcmp((const char *)value, (const char *)data) == 0;
}

void test_wm_ms_graph_scan_relationships_stopping_mid_window_starts_no_other_window(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>10</page_size>
    <time_delay>1</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    module_data->time_delay = 1;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    // Two relationships: the one after the stop must not be scanned.
    os_malloc(2 * sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    os_strdup("incidents", module_data->resources[0].relationships[1]);
    module_data->resources[0].num_relationships = 2;
    bool initial = false;
    curl_response* response;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[{\"full_log\":\"log1\"},{\"full_log\":\"log2\"}]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=10&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}'");

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    // The first log is queued, and modulesd starts stopping right after. The agent can still forward, so
    // the helper still takes the second one, and the window is bookmarked.
    expect_check(__wrap_wm_sendmsg_with_reconnect, message, accept_then_stop,
                 cast_to_largest_integral_type("{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}"));
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 0);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}'");

    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}");
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 0);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_any(__wrap__mtdebug1, formatted_msg);

    // No scan of the incidents relationship: it would fail the test.
    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_stopping_starts_no_window(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    os_strdup("v1.0", module_data->version);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    // modulesd is stopping: no state read, request or send for the relationship, any of which fails the test.
    wm_shutdown_requested = 1;
    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], false);
}

void test_wm_ms_graph_scan_relationships_single_success_two_logs(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>10</page_size>
    <time_delay>1</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>deviceManagement</name>
      <relationship>detectedApps</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    module_data->time_delay = 1;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("deviceManagement", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("detectedApps", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;
    curl_response* response2;
    curl_response* response3;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[{\"full_log\":\"log1\"},{\"full_log\":\"log2\",\"id\":\"12345\"}]}", response->body);
    os_strdup("test", response->header);

    os_calloc(1, sizeof(curl_response), response2);
    response2->status_code = 200;
    response2->max_size_reached = false;
    os_strdup("{\"@odata.nextLink\":\"https://graph.microsoft.com/v1.0/next_page\",\"value\":[{\"id\":\"2345\"},{\"name\":\"test\"}]}", response2->body);
    os_strdup("test2", response2->header);

    os_calloc(1, sizeof(curl_response), response3);
    response3->status_code = 200;
    response3->max_size_reached = false;
    os_strdup("{\"value\":[{\"id\":\"3456\"}]}", response3->body);
    os_strdup("test3", response3->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/detectedApps?$top=10'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
#ifdef TEST_WINAGENT
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"managedDevices\":[],\"resource\":\"deviceManagement\",\"relationship\":\"detectedApps\"}}'");
#else
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"managedDevices\":[],\"resource\":\"deviceManagement\",\"relationship\":\"detectedApps\"}}'");
#endif

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
#ifdef TEST_WINAGENT
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"managedDevices\":[],\"resource\":\"deviceManagement\",\"relationship\":\"detectedApps\"}}");
#else
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"managedDevices\":[],\"resource\":\"deviceManagement\",\"relationship\":\"detectedApps\"}}");
#endif
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 0);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/detectedApps/12345/managedDevices?$top=10&$select=id,deviceName'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response2);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/next_page'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response3);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
#ifdef TEST_WINAGENT
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"id\":\"12345\",\"managedDevices\":[{\"id\":\"2345\"},{\"name\":\"test\"},{\"id\":\"3456\"}],\"resource\":\"deviceManagement\",\"relationship\":\"detectedApps\"}}'");
#else
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"id\":\"12345\",\"managedDevices\":[{\"id\":\"2345\"},{\"name\":\"test\"},{\"id\":\"3456\"}],\"resource\":\"deviceManagement\",\"relationship\":\"detectedApps\"}}'");
#endif

    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
#ifdef TEST_WINAGENT
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"id\":\"12345\",\"managedDevices\":[{\"id\":\"2345\"},{\"name\":\"test\"},{\"id\":\"3456\"}],\"resource\":\"deviceManagement\",\"relationship\":\"detectedApps\"}}");
#else
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"id\":\"12345\",\"managedDevices\":[{\"id\":\"2345\"},{\"name\":\"test\"},{\"id\":\"3456\"}],\"resource\":\"deviceManagement\",\"relationship\":\"detectedApps\"}}");
#endif
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 1);

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_success_two_pages(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>200</page_size>
    <time_delay>20</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>deviceManagement</name>
      <relationship>managedDevices</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 200;
    module_data->time_delay = 20;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("deviceManagement", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("managedDevices", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;
    curl_response* response2;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"@odata.nextLink\":\"https://graph.microsoft.com/v1.0/next_page\",\"value\":[{\"full_log\":\"log1\"},{\"full_log\":\"log2\"}]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    os_calloc(1, sizeof(curl_response), response2);
    response2->status_code = 200;
    response2->max_size_reached = false;
    os_strdup("{\"value\":[{\"full_log\":\"log3\"}]}", response2->body);
    os_strdup("test2", response2->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$top=200'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
#ifdef TEST_WINAGENT
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}'");
#else
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}'");
#endif

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
#ifdef TEST_WINAGENT
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}");
#else
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}");
#endif
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 0);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
#ifdef TEST_WINAGENT
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}'");
#else
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}'");
#endif

    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
#ifdef TEST_WINAGENT
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}");
#else
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log2\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}");
#endif
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/next_page'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response2);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
#ifdef TEST_WINAGENT
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log3\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}'");
#else
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log3\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}'");
#endif

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
#ifdef TEST_WINAGENT
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":1234512345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log3\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}");
#else
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"scan_id\":12345,\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log3\",\"resource\":\"deviceManagement\",\"relationship\":\"managedDevices\"}}");
#endif
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 1);

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_next_page_out_of_host(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 200;
    module_data->time_delay = 20;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("deviceManagement", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("managedDevices", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    bool initial = false;
    curl_response* response;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"@odata.nextLink\":\"https://evil.tld/v1.0/next_page\",\"value\":[{\"full_log\":\"log1\"}]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/managedDevices?$top=200'");

    // Only one request must be issued: the hostile next page must not be followed
    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_any(__wrap__mtdebug2, formatted_msg);

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    expect_any(__wrap_wm_sendmsg_with_reconnect, message);
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 1);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Ignoring next page URL out of 'graph.microsoft.com'. Skipping the remaining pages for tenant 'example_tenant' resource 'deviceManagement' and relationship 'managedDevices'.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_next_page_out_of_host_bookmark(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    module_data->time_delay = 1;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    bool initial = false;
    curl_response* response;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"@odata.nextLink\":\"https://evil.tld/v1.0/next_page\",\"value\":[{\"full_log\":\"log1\"}]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=10&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    // Only one request: the next page out of the host is not followed
    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}'");

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}");
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 1);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Ignoring next page URL out of 'graph.microsoft.com'. Skipping the remaining pages for tenant 'example_tenant' resource 'security' and relationship 'alerts_v2'.");

    // The bookmark moves on, so the event already sent is not sent again by the next scan
    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:25:56Z' for tenant 'example_tenant' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run next scan.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_single_success_two_resources(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>200</page_size>
    <time_delay>20</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>identityProtection</name>
      <relationship>riskDetections</relationship>
    </resource>
    <resource>
      <name>deviceManagement</name>
      <relationship>auditEvents</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    wm_ms_graph_state_t relationship_state_struc_2;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    relationship_state_struc_2.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 200;
    module_data->time_delay = 20;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;
    os_malloc(sizeof(wm_ms_graph_resource) * 2, module_data->resources);
    os_strdup("identityProtection", module_data->resources[0].name);
    os_strdup("deviceManagement", module_data->resources[1].name);
    module_data->num_resources = 2;
    os_malloc(sizeof(char*) * 2, module_data->resources[0].relationships);
    os_strdup("riskDetections", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    os_malloc(sizeof(char*) * 2, module_data->resources[1].relationships);
    os_strdup("auditEvents", module_data->resources[1].relationships[0]);
    module_data->resources[1].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[{\"full_log\":\"log1\"}]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-identityProtection-riskDetections");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/identityProtection/riskDetections?$top=200&$filter=activityDateTime+ge+2023-02-08T12:24:56Z+and+activityDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"identityProtection\",\"relationship\":\"riskDetections\"}}'");

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"identityProtection\",\"relationship\":\"riskDetections\"}}");
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 1);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-identityProtection-riskDetections");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:25:56Z' for tenant 'example_tenant' resource 'identityProtection' and relationship 'riskDetections', waiting '60' seconds to run next scan.");

    // resource auditlogs
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[{\"full_log\":\"log1_resource_2\"}]}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-deviceManagement-auditEvents");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc_2);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/auditEvents?$top=200&$filter=activityDateTime+ge+2023-02-08T12:24:56Z+and+activityDateTime+lt+2023-02-08T12:25:56Z'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1_resource_2\",\"resource\":\"deviceManagement\",\"relationship\":\"auditEvents\"}}'");

    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1_resource_2\",\"resource\":\"deviceManagement\",\"relationship\":\"auditEvents\"}}");
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, 1);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-deviceManagement-auditEvents");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, -1);

    expect_string(__wrap__mterror, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mterror, formatted_msg, "Couldn't save running state for resource 'deviceManagement' and relationship 'auditEvents'. State file: 'var/wodles/ms-graph-example_tenant-deviceManagement-auditEvents'.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_renew_token(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>10</page_size>
    <time_delay>1</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    module_data->time_delay = 1;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + (WM_MS_GRAPH_DEFAULT_TIMEOUT - 30);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[{\"full_log\":\"log1\"}]}", response->body);
    os_strdup("test", response->header);

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=10&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    // -----------wm_ms_graph_ensure_valid_token-----------------------
    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Access token expired or missing. Requesting new token.");

    expect_string(__wrap__mtdebug1, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    time_t new_token_expiration_time = time(NULL) + 3600;
    curl_response* response_new_token;
    os_calloc(1, sizeof(curl_response), response_new_token);
    response_new_token->status_code = 200;
    response_new_token->max_size_reached = false;
    char response_new_token_body[256];
    snprintf(response_new_token_body, sizeof(response_new_token_body),
            "{\"access_token\":\"new_token\",\"expires_in\":%ld}", (long)new_token_expiration_time);

    os_strdup(response_new_token_body, response_new_token->body);
    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_new_token);
    // -----------END wm_ms_graph_ensure_valid_token-----------------------

    expect_any(__wrap_wurl_http_request, method);
    // Checking that the Authorization header uses the new token
    expect_string(__wrap_wurl_http_request, header, "Authorization: Bearer new_token");
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtdebug2, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug2, formatted_msg, "Sending log: '{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}'");

    int result = 1;
    queue_fd = 0;
    expect_value(__wrap_wm_sendmsg_with_reconnect, usec, 1000000);
    expect_value(__wrap_wm_sendmsg_with_reconnect, queue, queue_fd);
    expect_string(__wrap_wm_sendmsg_with_reconnect, message, "{\"integration\":\"ms-graph\",\"ms-graph\":{\"full_log\":\"log1\",\"resource\":\"security\",\"relationship\":\"alerts_v2\"}}");
    expect_string(__wrap_wm_sendmsg_with_reconnect, locmsg, "ms-graph");
    expect_value(__wrap_wm_sendmsg_with_reconnect, loc, LOCALFILE_MQ);
    expect_string(__wrap_wm_sendmsg_with_reconnect, tag, WM_MS_GRAPH_LOGTAG);
    will_return(__wrap_wm_sendmsg_with_reconnect, result);

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_WRITE);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Bookmark updated to '2023-02-08T12:25:56Z' for tenant 'example_tenant' resource 'security' and relationship 'alerts_v2', waiting '60' seconds to run next scan.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

void test_wm_ms_graph_scan_relationships_renew_token_failed(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>50</page_size>
    <time_delay>5</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>security</name>
      <relationship>alerts_v2</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    wm_ms_graph_state_t relationship_state_struc;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    relationship_state_struc.next_time = 10;
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 50;
    module_data->time_delay = 5;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("security", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("alerts_v2", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = true;

#ifdef TEST_WINAGENT
    will_return_count(__wrap_os_random, 12345, 2);
#else
    will_return(__wrap_os_random, 12345);
#endif

    expect_string(__wrap_wm_state_io, tag, "ms-graph-example_tenant-security-alerts_v2");
    expect_value(__wrap_wm_state_io, op, WM_IO_READ);
    expect_any(__wrap_wm_state_io, state);
    expect_any(__wrap_wm_state_io, size);
    will_return(__wrap_wm_state_io, 0);
    will_return(__wrap_wm_state_io, (void *)&relationship_state_struc);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:24:56Z");
    will_return(__wrap_strftime, 20);

#ifndef WIN32
    will_return(__wrap_gmtime_r, 1);
#endif
    will_return(__wrap_strftime,"2023-02-08T12:25:56Z");
    will_return(__wrap_strftime, 20);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/security/alerts_v2?$top=50&$filter=createdDateTime+ge+2023-02-08T12:24:56Z+and+createdDateTime+lt+2023-02-08T12:25:56Z'");

    // -----------wm_ms_graph_ensure_valid_token-----------------------
    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Access token expired or missing. Requesting new token.");

    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("no json", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);
    expect_string(__wrap__mtwarn, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Failed to parse access token JSON body.");

    expect_string(__wrap__mtwarn, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Failed to renew access token.");
    // -----------END wm_ms_graph_ensure_valid_token-----------------------

    expect_string(__wrap__mtwarn, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Aborting scan of 'alerts_v2' for tenant 'example_tenant' due to access token error.");

    wm_ms_graph_scan_relationships(module_data, module_data->auth_config[0], initial);
}

static void test_wm_ms_graph_scan_apps_devices_renew_token(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>10</page_size>
    <time_delay>1</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>deviceManagement</name>
      <relationship>detectedApps</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    module_data->time_delay = 1;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("deviceManagement", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("detectedApps", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    curl_response* response;
    wm_max_eps = 1;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[{\"id\":\"3456\"}]}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/detectedApps/12345/managedDevices?$top=10&$select=id,deviceName'");

    // -----------wm_ms_graph_ensure_valid_token-----------------------
    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Access token expired or missing. Requesting new token.");

    expect_string(__wrap__mtdebug1, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    time_t new_token_expiration_time = time(NULL) + 3600;
    curl_response* response_new_token;
    os_calloc(1, sizeof(curl_response), response_new_token);
    response_new_token->status_code = 200;
    response_new_token->max_size_reached = false;
    char response_new_token_body[256];
    snprintf(response_new_token_body, sizeof(response_new_token_body),
            "{\"access_token\":\"new_token\",\"expires_in\":%ld}", (long)new_token_expiration_time);

    os_strdup(response_new_token_body, response_new_token->body);
    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_new_token);
    // -----------END wm_ms_graph_ensure_valid_token-----------------------

    expect_any(__wrap_wurl_http_request, method);
    expect_string(__wrap_wurl_http_request, header, "Authorization: Bearer new_token");
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    // Prepare headers
    char *headers[] = { NULL, NULL };
    char auth_header[OS_SIZE_8192] = { '\0' };
    snprintf(auth_header, OS_SIZE_8192 - 1, "Authorization: Bearer %s", module_data->auth_config[0]->access_token);
    os_strdup(auth_header, headers[0]);
    cJSON *app_id = cJSON_CreateString("12345");

    cJSON *result = wm_ms_graph_scan_apps_devices(module_data, app_id, module_data->auth_config[0]->query_fqdn, headers, module_data->auth_config[0]);

    assert_non_null(result);
    assert_string_equal(headers[0], "Authorization: Bearer new_token");
    cJSON_Delete(result);
    cJSON_Delete(app_id);
    os_free(headers[0]);
}

static void test_wm_ms_graph_scan_apps_devices_renew_token_failed(void **state) {
    /*
    <enabled>yes</enabled>
    <only_future_events>no</only_future_events>
    <curl_max_size>1M</curl_max_size>
    <page_size>10</page_size>
    <time_delay>1</time_delay>
    <run_on_start>yes</run_on_start>
    <version>v1.0</version>
    <api_auth>
      <client_id>example_client</client_id>
      <tenant_id>example_tenant</tenant_id>
      <secret_value>example_secret</secret_value>
      <api_type>global</api_type>
    </api_auth>
    <resource>
      <name>deviceManagement</name>
      <relationship>detectedApps</relationship>
    </resource>
    */
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->enabled = true;
    module_data->only_future_events = false;
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    module_data->time_delay = 1;
    module_data->run_on_start = true;
    module_data->scan_config.interval = 60;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_client", module_data->auth_config[0]->client_id);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("example_secret", module_data->auth_config[0]->secret_value);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN, module_data->auth_config[0]->login_fqdn);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    os_strdup("token", module_data->auth_config[0]->access_token);
    module_data->auth_config[0]->token_expiration_time = time(NULL);
    os_malloc(sizeof(wm_ms_graph_resource), module_data->resources);
    os_strdup("deviceManagement", module_data->resources[0].name);
    module_data->num_resources = 1;
    os_malloc(sizeof(char*), module_data->resources[0].relationships);
    os_strdup("detectedApps", module_data->resources[0].relationships[0]);
    module_data->resources[0].num_relationships = 1;
    size_t max_size = OS_SIZE_8192;
    bool initial = false;
    wm_max_eps = 1;

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/detectedApps/12345/managedDevices?$top=10&$select=id,deviceName'");

    // -----------wm_ms_graph_ensure_valid_token-----------------------
    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Access token expired or missing. Requesting new token.");

    curl_response* response;

    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("no json", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);
    expect_string(__wrap__mtwarn, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Failed to parse access token JSON body.");

    expect_string(__wrap__mtwarn, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Failed to renew access token.");
    // -----------END wm_ms_graph_ensure_valid_token-----------------------

    expect_string(__wrap__mtwarn, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Aborting app-device scan due to access token error.");

    // Prepare headers
    char *headers[] = { NULL, NULL };
    char auth_header[OS_SIZE_8192] = { '\0' };
    snprintf(auth_header, OS_SIZE_8192 - 1, "Authorization: Bearer %s", module_data->auth_config[0]->access_token);
    os_strdup(auth_header, headers[0]);
    cJSON *app_id = cJSON_CreateString("12345");

    cJSON *result = wm_ms_graph_scan_apps_devices(module_data, app_id, module_data->auth_config[0]->query_fqdn, headers, module_data->auth_config[0]);

    assert_non_null(result);
    assert_int_equal(cJSON_GetArraySize(result), 0);
    cJSON_Delete(result);
    cJSON_Delete(app_id);
    os_free(headers[0]);
}

static void test_wm_ms_graph_scan_apps_devices_unsuccessful_status_code(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    os_strdup("v1.0", module_data->version);
    os_strdup("token", module_data->auth_config[0]->access_token);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;

    curl_response* response;
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 400;
    response->max_size_reached = false;
    os_strdup("{\"error\":\"bad_request\"}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/detectedApps/12345/managedDevices?$top=10&$select=id,deviceName'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Received unsuccessful status code when attempting to get managed devices for app '12345': Status code was '400' & response was '{\"error\":\"bad_request\"}'");

    char *headers[] = { NULL, NULL };
    os_strdup("Authorization: Bearer token", headers[0]);
    cJSON *app_id = cJSON_CreateString("12345");

    cJSON *result = wm_ms_graph_scan_apps_devices(module_data, app_id, module_data->auth_config[0]->query_fqdn, headers, module_data->auth_config[0]);

    assert_non_null(result);
    assert_int_equal(cJSON_GetArraySize(result), 0);
    cJSON_Delete(result);
    cJSON_Delete(app_id);
    os_free(headers[0]);
}

static void test_wm_ms_graph_scan_apps_devices_401_invalidates_token(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    os_strdup("v1.0", module_data->version);
    os_strdup("token", module_data->auth_config[0]->access_token);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;

    curl_response* response;
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 401;
    response->max_size_reached = false;
    os_strdup("{\"error\":\"unauthorized\"}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/detectedApps/12345/managedDevices?$top=10&$select=id,deviceName'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Received unsuccessful status code when attempting to get managed devices for app '12345': Status code was '401' & response was '{\"error\":\"unauthorized\"}'");

    char *headers[] = { NULL, NULL };
    os_strdup("Authorization: Bearer token", headers[0]);
    cJSON *app_id = cJSON_CreateString("12345");

    cJSON *result = wm_ms_graph_scan_apps_devices(module_data, app_id, module_data->auth_config[0]->query_fqdn, headers, module_data->auth_config[0]);

    assert_non_null(result);
    assert_int_equal(cJSON_GetArraySize(result), 0);
    assert_int_equal(module_data->auth_config[0]->token_expiration_time, time(NULL));
    cJSON_Delete(result);
    cJSON_Delete(app_id);
    os_free(headers[0]);
}

static void test_wm_ms_graph_scan_apps_devices_reached_curl_size(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    os_strdup("v1.0", module_data->version);
    os_strdup("token", module_data->auth_config[0]->access_token);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;

    curl_response* response;
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = true;
    os_strdup("", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/detectedApps/12345/managedDevices?$top=10&$select=id,deviceName'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Reached maximum CURL size when attempting to get managed devices for app '12345'. Consider increasing the value of 'curl_max_size'.");

    char *headers[] = { NULL, NULL };
    os_strdup("Authorization: Bearer token", headers[0]);
    cJSON *app_id = cJSON_CreateString("12345");

    cJSON *result = wm_ms_graph_scan_apps_devices(module_data, app_id, module_data->auth_config[0]->query_fqdn, headers, module_data->auth_config[0]);

    assert_non_null(result);
    assert_int_equal(cJSON_GetArraySize(result), 0);
    cJSON_Delete(result);
    cJSON_Delete(app_id);
    os_free(headers[0]);
}

static void test_wm_ms_graph_scan_apps_devices_next_page_out_of_host(void **state) {
    wm_ms_graph* module_data = (wm_ms_graph *)*state;
    os_calloc(2, sizeof(wm_ms_graph_auth*), module_data->auth_config);
    os_calloc(1, sizeof(wm_ms_graph_auth), module_data->auth_config[0]);
    module_data->curl_max_size = 1024L;
    module_data->page_size = 10;
    os_strdup("v1.0", module_data->version);
    os_strdup("example_tenant", module_data->auth_config[0]->tenant_id);
    os_strdup("token", module_data->auth_config[0]->access_token);
    os_strdup(WM_MS_GRAPH_GLOBAL_API_QUERY_FQDN, module_data->auth_config[0]->query_fqdn);
    module_data->auth_config[0]->token_expiration_time = time(NULL) + 100;

    curl_response* response;
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"@odata.nextLink\":\"https://evil.tld/v1.0/next_page\",\"value\":[{\"id\":\"device1\"}]}", response->body);
    os_strdup("test", response->header);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Log URL: 'https://graph.microsoft.com/v1.0/deviceManagement/detectedApps/12345/managedDevices?$top=10&$select=id,deviceName'");

    // Only the first page is requested
    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Ignoring next page URL out of 'graph.microsoft.com'. Skipping the remaining managed devices of tenant 'example_tenant' and app '12345'.");

    char *headers[] = { NULL, NULL };
    os_strdup("Authorization: Bearer token", headers[0]);
    cJSON *app_id = cJSON_CreateString("12345");

    cJSON *result = wm_ms_graph_scan_apps_devices(module_data, app_id, module_data->auth_config[0]->query_fqdn, headers, module_data->auth_config[0]);

    // The devices of the first page are kept
    assert_non_null(result);
    assert_int_equal(cJSON_GetArraySize(result), 1);
    cJSON_Delete(result);
    cJSON_Delete(app_id);
    os_free(headers[0]);
}

static void test_wm_ms_graph_http_get_with_retry_success_first_attempt(void **state) {
    char *headers[] = { NULL, NULL };
    os_strdup("Authorization: Bearer token", headers[0]);

    curl_response* response;
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    os_strdup("{\"value\":[]}", response->body);
    os_strdup("test", response->header);

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    curl_response* result = wm_ms_graph_http_get_with_retry(headers, "https://example.com", 1024, "alerts_v2");

    assert_non_null(result);
    assert_int_equal(result->status_code, 200);
    wurl_free_response(result);
    os_free(headers[0]);
}

static void test_wm_ms_graph_http_get_with_retry_429_then_success(void **state) {
    char *headers[] = { NULL, NULL };
    os_strdup("Authorization: Bearer token", headers[0]);

    curl_response* response_429;
    os_calloc(1, sizeof(curl_response), response_429);
    response_429->status_code = 429;
    response_429->max_size_reached = false;
    os_strdup("", response_429->body);
    os_strdup("Retry-After: 5", response_429->header);

    curl_response* response_200;
    os_calloc(1, sizeof(curl_response), response_200);
    response_200->status_code = 200;
    response_200->max_size_reached = false;
    os_strdup("{\"value\":[]}", response_200->body);
    os_strdup("test", response_200->header);

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_429);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Received HTTP 429 for relationship 'alerts_v2'. Retrying after 5s (attempt 1/3).");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_200);

    curl_response* result = wm_ms_graph_http_get_with_retry(headers, "https://example.com", 1024, "alerts_v2");

    assert_non_null(result);
    assert_int_equal(result->status_code, 200);
    wurl_free_response(result);
    os_free(headers[0]);
}

static void test_wm_ms_graph_http_get_with_retry_429_exhausted(void **state) {
    char *headers[] = { NULL, NULL };
    os_strdup("Authorization: Bearer token", headers[0]);

    // Attempt 1/3
    curl_response* response_429_1;
    os_calloc(1, sizeof(curl_response), response_429_1);
    response_429_1->status_code = 429;
    response_429_1->max_size_reached = false;
    os_strdup("", response_429_1->body);
    os_strdup("Retry-After: 5", response_429_1->header);

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_429_1);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Received HTTP 429 for relationship 'alerts_v2'. Retrying after 5s (attempt 1/3).");

    // Attempt 2/3
    curl_response* response_429_2;
    os_calloc(1, sizeof(curl_response), response_429_2);
    response_429_2->status_code = 429;
    response_429_2->max_size_reached = false;
    os_strdup("", response_429_2->body);
    os_strdup("Retry-After: 5", response_429_2->header);

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_429_2);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Received HTTP 429 for relationship 'alerts_v2'. Retrying after 5s (attempt 2/3).");

    // Attempt 3/3
    curl_response* response_429_3;
    os_calloc(1, sizeof(curl_response), response_429_3);
    response_429_3->status_code = 429;
    response_429_3->max_size_reached = false;
    os_strdup("", response_429_3->body);
    os_strdup("Retry-After: 5", response_429_3->header);

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_429_3);

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Received HTTP 429 for relationship 'alerts_v2'. Retrying after 5s (attempt 3/3).");

    // Final attempt — retries exhausted, returns 429
    curl_response* response_final;
    os_calloc(1, sizeof(curl_response), response_final);
    response_final->status_code = 429;
    response_final->max_size_reached = false;
    os_strdup("", response_final->body);
    os_strdup("test", response_final->header);

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_final);

    curl_response* result = wm_ms_graph_http_get_with_retry(headers, "https://example.com", 1024, "alerts_v2");

    assert_non_null(result);
    assert_int_equal(result->status_code, 429);
    wurl_free_response(result);
    os_free(headers[0]);
}

static void test_wm_ms_graph_http_get_with_retry_429_retry_after_exceeds_warn(void **state) {
    char *headers[] = { NULL, NULL };
    os_strdup("Authorization: Bearer token", headers[0]);

    curl_response* response_429;
    os_calloc(1, sizeof(curl_response), response_429);
    response_429->status_code = 429;
    response_429->max_size_reached = false;
    os_strdup("", response_429->body);
    os_strdup("Retry-After: 400", response_429->header);

    curl_response* response_200;
    os_calloc(1, sizeof(curl_response), response_200);
    response_200->status_code = 200;
    response_200->max_size_reached = false;
    os_strdup("{\"value\":[]}", response_200->body);
    os_strdup("test", response_200->header);

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_429);

    expect_string(__wrap__mtwarn, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtwarn, formatted_msg, "Retry-After value (400s) for relationship 'alerts_v2' exceeds (300s).");

    expect_string(__wrap__mtdebug1, tag, "wazuh-modulesd:ms-graph");
    expect_string(__wrap__mtdebug1, formatted_msg, "Received HTTP 429 for relationship 'alerts_v2'. Retrying after 300s (attempt 1/3).");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response_200);

    curl_response* result = wm_ms_graph_http_get_with_retry(headers, "https://example.com", 1024, "alerts_v2");

    assert_non_null(result);
    assert_int_equal(result->status_code, 200);
    wurl_free_response(result);
    os_free(headers[0]);
}

static void test_wm_ms_graph_ensure_valid_token_token_valid(void **state) {
    wm_ms_graph_auth auth = {0};
    auth.access_token = strdup("valid_token");
    auth.token_expiration_time = time(NULL) + 3600;

    bool token_changed = false;
    assert_true(wm_ms_graph_ensure_valid_token(&auth, 1024, &token_changed));
    assert_false(token_changed);
    os_free(auth.access_token);
}

static void test_wm_ms_graph_ensure_valid_token_token_expired_and_renewed(void **state) {
    wm_ms_graph_auth auth = {0};
    auth.access_token = strdup("expired_token");
    auth.token_expiration_time = time(NULL) - 10;
    auth.login_fqdn = strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN);
    auth.tenant_id = strdup("example_tenant");

    time_t new_token_expiration_time = time(NULL) + 3600;

    curl_response* response;
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    char response_body[256];
    snprintf(response_body, sizeof(response_body),
            "{\"access_token\":\"new_token\",\"expires_in\":%ld}", (long)new_token_expiration_time);

    os_strdup(response_body, response->body);

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Access token expired or missing. Requesting new token.");

    expect_string(__wrap__mtdebug1, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    bool token_changed = false;
    assert_true(wm_ms_graph_ensure_valid_token(&auth, 1024, &token_changed));
    assert_string_equal(auth.access_token, "new_token");
    assert_true(token_changed);
    os_free(auth.client_id);
    os_free(auth.tenant_id);
    os_free(auth.secret_value);
    os_free(auth.access_token);
    os_free(auth.login_fqdn);
    os_free(auth.query_fqdn);
}

static void test_wm_ms_graph_ensure_valid_token_token_missing_and_renewed(void **state) {
    wm_ms_graph_auth auth = {0};
    auth.token_expiration_time = time(NULL) - 10;
    auth.login_fqdn = strdup(WM_MS_GRAPH_GLOBAL_API_LOGIN_FQDN);
    auth.tenant_id = strdup("example_tenant");

    time_t new_token_expiration_time = time(NULL) + 3600;

    curl_response* response;
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 200;
    response->max_size_reached = false;
    char response_body[256];
    snprintf(response_body, sizeof(response_body),
            "{\"access_token\":\"new_token\",\"expires_in\":%ld}", (long)new_token_expiration_time);

    os_strdup(response_body, response->body);

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Access token expired or missing. Requesting new token.");

    expect_string(__wrap__mtdebug1, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtdebug1, formatted_msg, "Microsoft Graph API Access Token URL: 'https://login.microsoftonline.com/example_tenant/oauth2/v2.0/token'");

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    bool token_changed = false;
    assert_true(wm_ms_graph_ensure_valid_token(&auth, 1024, &token_changed));
    assert_string_equal(auth.access_token, "new_token");
    assert_true(token_changed);
    os_free(auth.client_id);
    os_free(auth.tenant_id);
    os_free(auth.secret_value);
    os_free(auth.access_token);
    os_free(auth.login_fqdn);
    os_free(auth.query_fqdn);
}

static void test_wm_ms_graph_ensure_valid_token_token_renewal_failed(void **state) {
    wm_ms_graph_auth auth = {0};
    auth.access_token = strdup("expired_token");
    auth.token_expiration_time = 0;

    expect_string(__wrap__mtinfo, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtinfo, formatted_msg, "Access token expired or missing. Requesting new token.");

    curl_response* response;
    os_calloc(1, sizeof(curl_response), response);
    response->status_code = 400;

    expect_any(__wrap_wurl_http_request, method);
    expect_any(__wrap_wurl_http_request, header);
    expect_any(__wrap_wurl_http_request, url);
    expect_any(__wrap_wurl_http_request, payload);
    expect_any(__wrap_wurl_http_request, max_size);
    expect_value(__wrap_wurl_http_request, timeout, WM_MS_GRAPH_DEFAULT_TIMEOUT);
    expect_any(__wrap_wurl_http_request, ssl_verify);
    will_return(__wrap_wurl_http_request, response);

    expect_string(__wrap__mtwarn, tag, WM_MS_GRAPH_LOGTAG);
    expect_string(__wrap__mtwarn, formatted_msg, "Failed to renew access token.");

    bool token_changed = false;
    assert_false(wm_ms_graph_ensure_valid_token(&auth, 1024, &token_changed));
    assert_string_equal(auth.access_token, "expired_token");
    assert_false(token_changed);
    os_free(auth.access_token);
}

void test_audit_relationship_filter_selection(void **state) {
    (void)state;
    assert_true(wm_ms_graph_is_provisioning("auditLogs", "provisioning"));
    assert_false(wm_ms_graph_is_provisioning("auditLogs", "directoryAudits"));
    assert_false(wm_ms_graph_is_provisioning("other", "provisioning"));
    assert_true(wm_ms_graph_is_directory_audit("auditLogs", "directoryAudits"));
    assert_false(wm_ms_graph_is_directory_audit("auditLogs", "signIns"));
    assert_false(wm_ms_graph_is_directory_audit("other", "directoryAudits"));
}

void test_provisioning_filter_window_boundary(void **state) {
    (void)state;
    char provisioning[WM_MS_GRAPH_TIMESTAMP_SIZE_80] = {0};
    char ordinary[WM_MS_GRAPH_TIMESTAMP_SIZE_80] = {0};
    // 2026-01-01T00:00:00Z: exercise both an exact second and a year boundary.
    filter_test_seen_count = 0;
    // strftime is wrapped by the existing Wazuh test harness.
    will_return(__wrap_strftime, "2025-12-31T23:59:59.9999999Z");
    will_return(__wrap_strftime, 28);
    will_return(__wrap_strftime, "2026-01-01T00:00:00Z");
    will_return(__wrap_strftime, 20);
    use_real_gmtime_for_filter_test = true;
    wm_ms_graph_format_start_time((time_t)1767225600, true, provisioning, sizeof(provisioning));
    wm_ms_graph_format_start_time((time_t)1767225600, false, ordinary, sizeof(ordinary));
    use_real_gmtime_for_filter_test = false;
    assert_int_equal(filter_test_seen_count, 2);
    assert_int_equal(filter_test_seen[0], (time_t)1767225599);
    assert_int_equal(filter_test_seen[1], (time_t)1767225600);
    assert_string_equal(provisioning, "2025-12-31T23:59:59.9999999Z");
    assert_string_equal(ordinary, "2026-01-01T00:00:00Z");
    assert_non_null(strstr(WM_MS_GRAPH_API_URL_FILTER_PROVISIONING_DATE, "activityDateTime+gt+%s"));
    assert_non_null(strstr(WM_MS_GRAPH_API_URL_FILTER_PROVISIONING_DATE, "activityDateTime+lt+%s"));
}

int main(void) {
    const struct CMUnitTest tests_without_startup[] = {
        cmocka_unit_test(test_audit_relationship_filter_selection),
        cmocka_unit_test(test_provisioning_filter_window_boundary),
        cmocka_unit_test(test_cleanup),
        cmocka_unit_test_setup_teardown(test_bad_tag, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_empty_module, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_enabled, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_enabled_no, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_only_future_events, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_disabled_only_future_events, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_curl_max_size, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_negative_curl_max_size, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_value_curl_max_size, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_run_on_start, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_disabled_run_on_start, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_version, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_missing_api_auth, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_empty_api_auth, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_client_id, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_missing_client_id, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_tenant_id, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_missing_tenant_id, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_secret_value, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_missing_secret_value, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_api_type, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_missing_api_type, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_empty_api_type, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_attribute_api_type, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_missing_resource, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_empty_resource, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_missing_name, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_empty_name, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_missing_relationship, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_empty_relationship, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_invalid_attribute_resource, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_normal_config, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_normal_config_api_type_gcc, setup_test_read, teardown_test_read),
        cmocka_unit_test_setup_teardown(test_normal_config_api_type_dod, setup_test_read, teardown_test_read)
    };
    const struct CMUnitTest tests_with_startup[] = {
        cmocka_unit_test_setup_teardown(test_setup_complete, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_main_token, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_main_relationships, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_main_only_future_events_every_tenant, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_main_only_future_events_tenant_without_token, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_main_only_future_events_token_fails_several_scans, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_main_tenant_without_token_only_future_events_no, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_save_first_bookmarks, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_disabled, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_no_resources, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_no_relationships, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_dump, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_dump_gcc_configuration, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_dump_dod_configuration, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_dump_never_prints_a_secret_value, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_dump_reports_secret_values_in_clear_when_unmasked, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_dump_reports_each_tenant_separately, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_dump_reports_every_relationship_of_a_resource, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_get_access_token_no_response, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_get_access_token_unsuccessful_status_code, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_get_access_token_curl_max_size, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_get_access_token_parse_json_fail, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_get_access_token_success, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_get_access_token_no_access_token, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_get_access_token_no_expire_time, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_initial_only_no, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_initial_only_yes_fail_write, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_slash_in_relationship_name, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_initial_only_no_next_time_no_response, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_no_initial_no_timestamp, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_unsuccessful_status_code, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_reached_curl_size, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_failed_parse, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_no_logs, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_success_one_log, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_queue_lost_keeps_bookmark, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_stopping_starts_no_window, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_stopping_mid_window_starts_no_other_window, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_success_two_logs, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_success_two_pages, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_next_page_out_of_host, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_next_page_out_of_host_bookmark, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_single_success_two_resources, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_renew_token, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_relationships_renew_token_failed, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_apps_devices_renew_token, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_apps_devices_renew_token_failed, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_apps_devices_unsuccessful_status_code, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_apps_devices_401_invalidates_token, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_apps_devices_reached_curl_size, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_scan_apps_devices_next_page_out_of_host, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_http_get_with_retry_success_first_attempt, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_http_get_with_retry_429_then_success, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_http_get_with_retry_429_exhausted, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_http_get_with_retry_429_retry_after_exceeds_warn, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_ensure_valid_token_token_valid, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_ensure_valid_token_token_expired_and_renewed, setup_conf, teardown_conf),
        cmocka_unit_test_setup_teardown(test_wm_ms_graph_ensure_valid_token_token_missing_and_renewed, setup_conf, teardown_conf)
    };
    int result = 0;
    result = cmocka_run_group_tests(tests_without_startup, NULL, NULL);
    result += cmocka_run_group_tests(tests_with_startup, NULL, NULL);
    return result;
}
