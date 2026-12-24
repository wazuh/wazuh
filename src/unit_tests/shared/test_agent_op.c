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
#include <stdlib.h>
#include <errno.h>
#include <string.h>

#include "shared.h"
#include "sec.h"

#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/wazuhdb_queries_op_wrappers.h"
#include "../wrappers/wazuh/os_net/os_net_wrappers.h"
#include "../wrappers/libc/string_wrappers.h"
#include "../wrappers/posix/unistd_wrappers.h"
#include "../wrappers/libc/stdio_wrappers.h"

#include "cJSON.h"

#include "../wrappers/wazuh/shared/validate_op_wrappers.h"
#ifdef WIN32
#include "../wrappers/windows/winsock_wrappers.h"
#endif

/* redefinitons/wrapping */

extern cJSON* w_create_agent_add_payload(const char *name, const char *ip, const char *groups, const char *key_hash, const char *key, const char *id, authd_force_options_t *force_options, const char *token_id, const char *reenroll_kid, const char *reenroll_bearer, const char *source, int64_t deadline_ms);
extern cJSON* w_create_agent_remove_payload(const char *id, const int purge);
extern cJSON* w_create_sendsync_payload(const char *daemon_name, cJSON *message);
extern int w_parse_agent_add_response(const char* buffer, char *err_response, char* id, char* key, char* reenroll_secret, const int json_format, const int exit_on_error, int *error_code);
extern int w_parse_agent_remove_response(const char* buffer, char *err_response, const int json_format, const int exit_on_error);
extern char *w_get_agent_profile_from_config(OS_XML *xml);

static void test_create_agent_add_payload(void **state) {
    char* agent = "agent1";
    char* ip = "192.0.0.0";
    char* groups = "Group1,Group2";
    char* key = "1234";
    char* key_hash = "7110eda4d09e062aa5e4a390b0a572ac0d2c0220";
    authd_force_options_t force_options = {0};
    char* id = "001";
    cJSON* payload = NULL;
    char* expected_force_payload = "{\"disconnected_time\":{\"enabled\":false,\"value\":0},"
                                   "\"enabled\":true,\"key_mismatch\":false,\"after_registration_time\":0}";

    force_options.disconnected_time_enabled = false;
    force_options.disconnected_time = 0;
    force_options.enabled = true;
    force_options.key_mismatch = false;
    force_options.after_registration_time = 0;

    payload = w_create_agent_add_payload(agent, ip, groups, key_hash, key, id, &force_options, NULL, NULL, NULL, NULL, 0);

    assert_non_null(payload);
    cJSON* function = cJSON_GetObjectItem(payload, "function");
    assert_non_null(function);
    assert_string_equal(function->valuestring, "add");

    cJSON* arguments = cJSON_GetObjectItem(payload, "arguments");
    assert_non_null(arguments);

    cJSON* item = NULL;
    item = cJSON_GetObjectItem(arguments, "groups");
    assert_non_null(item);
    assert_string_equal(item->valuestring, groups);

    item = cJSON_GetObjectItem(arguments, "key");
    assert_non_null(item);
    assert_string_equal(item->valuestring, key);

    item = cJSON_GetObjectItem(arguments, "key_hash");
    assert_non_null(item);
    assert_string_equal(item->valuestring, key_hash);

    item = cJSON_GetObjectItem(arguments, "id");
    assert_non_null(item);
    assert_string_equal(item->valuestring, id);

    cJSON* j_force = cJSON_GetObjectItem(arguments, "force");
    assert_non_null(j_force);

    char* str_force = cJSON_PrintUnformatted(j_force);
    assert_string_equal(str_force, expected_force_payload);

    // No enrollment token was presented: the member must be absent, not null. Nor a re-enrollment,
    // nor a network source.
    assert_null(cJSON_GetObjectItem(arguments, "token_id"));
    assert_null(cJSON_GetObjectItem(arguments, "reenroll"));
    assert_null(cJSON_GetObjectItem(arguments, "source"));

    cJSON_Delete(payload);
    os_free(str_force);
}

// An enrollment presented with a token (#38993): the worker forwards the token id so the master can
// count the use; the master's local_dispatch reads it back as `arguments.token_id`. Built on every
// target, like test_create_agent_add_payload: the payload builder is plain cJSON.
static void test_create_agent_add_payload_carries_token_id(void **state) {
    (void)state;
    cJSON* payload = w_create_agent_add_payload("agent1", "any", NULL, NULL, NULL, NULL, NULL, "AAECAwQFBgcICQoLDA0ODw", NULL, NULL, NULL, 0);
    assert_non_null(payload);
    cJSON* arguments = cJSON_GetObjectItem(payload, "arguments");
    assert_non_null(arguments);
    cJSON* token_id = cJSON_GetObjectItem(arguments, "token_id");
    assert_non_null(token_id);
    assert_string_equal(token_id->valuestring, "AAECAwQFBgcICQoLDA0ODw");
    assert_null(cJSON_GetObjectItem(arguments, "groups"));
    assert_null(cJSON_GetObjectItem(arguments, "id"));
    cJSON_Delete(payload);
}

// A re-enrollment (#38993): the worker forwards the agent id the bearer names and the bearer itself,
// verbatim and unverified -- the master, which holds the agent's secret, reads them back as
// `arguments.reenroll.{kid,bearer}`. A kid without a bearer (or the reverse) travels as nothing.
static void test_create_agent_add_payload_carries_reenroll_credential(void **state) {
    (void)state;
    cJSON* payload = w_create_agent_add_payload("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, "001", "eyJ.claims.sig", NULL, 0);
    assert_non_null(payload);
    cJSON* arguments = cJSON_GetObjectItem(payload, "arguments");
    assert_non_null(arguments);
    cJSON* reenroll = cJSON_GetObjectItem(arguments, "reenroll");
    assert_true(cJSON_IsObject(reenroll));
    assert_string_equal(cJSON_GetObjectItem(reenroll, "kid")->valuestring, "001");
    assert_string_equal(cJSON_GetObjectItem(reenroll, "bearer")->valuestring, "eyJ.claims.sig");
    assert_null(cJSON_GetObjectItem(arguments, "token_id"));
    assert_null(cJSON_GetObjectItem(arguments, "id"));
    cJSON_Delete(payload);

    payload = w_create_agent_add_payload("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, "001", NULL, NULL, 0);
    assert_null(cJSON_GetObjectItem(cJSON_GetObjectItem(payload, "arguments"), "reenroll"));
    cJSON_Delete(payload);
}

// An enrollment that arrived over the network: the worker forwards the agent's peer address so the
// master's log names it, and the master reads it back as `arguments.source`. It never replaces `ip`.
static void test_create_agent_add_payload_carries_source(void **state) {
    (void)state;
    cJSON* payload = w_create_agent_add_payload("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, "192.168.60.71", 0);
    assert_non_null(payload);
    cJSON* arguments = cJSON_GetObjectItem(payload, "arguments");
    assert_non_null(arguments);
    assert_string_equal(cJSON_GetObjectItem(arguments, "source")->valuestring, "192.168.60.71");
    assert_string_equal(cJSON_GetObjectItem(arguments, "ip")->valuestring, "any");
    cJSON_Delete(payload);
}

// The re-enrollment deadline (epoch ms) travels as `arguments.deadline_ms` only when positive; zero means
// "no deadline" and the member is absent.
static void test_create_agent_add_payload_carries_deadline_ms(void **state) {
    (void)state;
    cJSON* payload = w_create_agent_add_payload("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 1760000000000LL);
    assert_non_null(payload);
    cJSON* arguments = cJSON_GetObjectItem(payload, "arguments");
    assert_non_null(arguments);
    cJSON* deadline = cJSON_GetObjectItem(arguments, "deadline_ms");
    assert_true(cJSON_IsNumber(deadline));
    assert_true((int64_t)deadline->valuedouble == 1760000000000LL);
    cJSON_Delete(payload);

    payload = w_create_agent_add_payload("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0);
    assert_non_null(payload);
    assert_null(cJSON_GetObjectItem(cJSON_GetObjectItem(payload, "arguments"), "deadline_ms"));
    cJSON_Delete(payload);
}

#ifndef WIN32
static void test_create_agent_remove_payload(void **state) {
    char* id = "001";
    int purge = 1;
    cJSON* payload = NULL;
    payload = w_create_agent_remove_payload(id, purge);

    assert_non_null(payload);
    cJSON* function = cJSON_GetObjectItem(payload, "function");
    assert_non_null(function);
    assert_string_equal(function->valuestring, "remove");

    cJSON* arguments = cJSON_GetObjectItem(payload, "arguments");
    assert_non_null(arguments);

    cJSON* item = NULL;
    item = cJSON_GetObjectItem(arguments, "id");
    assert_non_null(item);
    assert_string_equal(item->valuestring, id);


    item = cJSON_GetObjectItem(arguments, "purge");
    assert_non_null(item);
    assert_int_equal(item->valueint, purge);

    cJSON_Delete(payload);
}

static void test_create_sendsync_payload(void **state) {
    char* daemon = "daemon_test";
    char* id = "001";
    int purge = 1;
    cJSON* payload = NULL;
    cJSON* message = NULL;
    cJSON* item = NULL;
    /* NULL message */
    payload = w_create_sendsync_payload(daemon, message);

    assert_non_null(payload);

    item = cJSON_GetObjectItem(payload, "daemon_name");
    assert_non_null(item);
    assert_string_equal(item->valuestring, daemon);

    item = cJSON_GetObjectItem(payload, "message");
    assert_null(item);

    cJSON_Delete(payload);

    /* non NULL message */
    message = w_create_agent_remove_payload(id,purge);
    payload = w_create_sendsync_payload(daemon, message);

    assert_non_null(payload);

    item = cJSON_GetObjectItem(payload, "daemon_name");
    assert_non_null(item);
    assert_string_equal(item->valuestring, daemon);

    item = cJSON_GetObjectItem(payload, "message");
    assert_non_null(item);

    cJSON_Delete(payload);
}

static void test_parse_agent_remove_response(void **state) {
    char* success_response = "{\"error\":0}";
    char* error_response = "{\"error\":9009,\"message\":\"ERROR_MESSAGE\"}";
    char* unknown_response = "{\"message \":\"any_message\"}";
    int err = 0;
    char err_response[OS_MAXSTR + 1];

    // Remove _merror checks
    expect_any_always(__wrap__merror, formatted_msg);

    /* Success parse */
    err = w_parse_agent_remove_response(success_response, err_response, FALSE, FALSE);
    assert_int_equal(err, 0);

    /* Error parse */
    err = w_parse_agent_remove_response(error_response, err_response, FALSE, FALSE);
    assert_int_equal(err, -1);
    assert_string_equal(err_response, "ERROR: ERROR_MESSAGE");

    /* Unknown parse */
    err = w_parse_agent_remove_response(unknown_response, err_response, FALSE, FALSE);
    assert_int_equal(err, -2);
    assert_string_equal(err_response, "ERROR: Invalid message format");
}

/* Tests w_send_clustered_message */

void test_w_send_clustered_message_connection_error(void **state) {
    char response[OS_MAXSTR + 1];

    for (int i=0; i < CLUSTER_SEND_MESSAGE_ATTEMPTS; ++i) {
        will_return(__wrap_external_socket_connect, -1);

        will_return(__wrap_strerror, "ERROR");
        expect_string(__wrap__mdebug1, formatted_msg, "Could not connect to socket 'queue/sockets/cluster-internal.sock': ERROR (0).");
    }
    expect_value_count(__wrap_sleep, seconds, 1, 9);

    expect_string(__wrap__mwarn, formatted_msg, "Could not send message through the cluster after '10' attempts.");

    assert_int_equal(w_send_clustered_message("command", "payload", response), -2);
}

void test_w_send_clustered_message_send_error(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    for (int i=0; i < CLUSTER_SEND_MESSAGE_ATTEMPTS; ++i) {
        will_return(__wrap_external_socket_connect, sock_num);

        expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
        expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
        expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
        expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
        will_return(__wrap_OS_SendSecureTCPCluster, -1);

        will_return(__wrap_strerror, "ERROR");
        expect_string(__wrap__mdebug1, formatted_msg, "OS_SendSecureTCPCluster(): ERROR");
    }
    expect_value_count(__wrap_sleep, seconds, 1, 9);

    expect_string(__wrap__mwarn, formatted_msg, "Could not send message through the cluster after '10' attempts.");

    assert_int_equal(w_send_clustered_message(command, payload, response), -2);
}

void test_w_send_clustered_message_recv_cluster_error_detected(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    for (int i=0; i < CLUSTER_SEND_MESSAGE_ATTEMPTS; ++i) {
        will_return(__wrap_external_socket_connect, sock_num);

        expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
        expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
        expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
        expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
        will_return(__wrap_OS_SendSecureTCPCluster, 1);

        expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
        expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
        will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
        will_return(__wrap_OS_RecvSecureClusterTCP, -2);

        expect_string(__wrap__mdebug1, formatted_msg, "Cluster error detected");
    }
    expect_value_count(__wrap_sleep, seconds, 1, 9);

    expect_string(__wrap__mwarn, formatted_msg, "Could not send message through the cluster after '10' attempts.");

    assert_int_equal(w_send_clustered_message(command, payload, response), -1);
}

void test_w_send_clustered_message_recv_error(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    for (int i=0; i < CLUSTER_SEND_MESSAGE_ATTEMPTS; ++i) {
        will_return(__wrap_external_socket_connect, sock_num);

        expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
        expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
        expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
        expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
        will_return(__wrap_OS_SendSecureTCPCluster, 1);

        expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
        expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
        will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
        will_return(__wrap_OS_RecvSecureClusterTCP, -1);

        will_return(__wrap_strerror, "ERROR");
        expect_string(__wrap__mdebug1, formatted_msg, "OS_RecvSecureClusterTCP(): ERROR");
    }
    expect_value_count(__wrap_sleep, seconds, 1, 9);

    expect_string(__wrap__mwarn, formatted_msg, "Could not send message through the cluster after '10' attempts.");

    assert_int_equal(w_send_clustered_message(command, payload, response), -1);
}

void test_w_send_clustered_message_recv_empty_message(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, 0);

    expect_string(__wrap__mdebug1, formatted_msg, "Empty message from local client.");

    assert_int_equal(w_send_clustered_message(command, payload, response), -1);
}

void test_w_send_clustered_message_recv_max_len(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, OS_MAXLEN);

    expect_string(__wrap__merror, formatted_msg, "Received message > 65536");

    assert_int_equal(w_send_clustered_message(command, payload, response), -1);
}

void test_w_send_clustered_message_success(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, strlen(recv_response));

    assert_int_equal(w_send_clustered_message(command, payload, response), 0);
    assert_string_equal(recv_response, response);
}

void test_w_send_clustered_message_success_after_connection_error(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    will_return(__wrap_external_socket_connect, -1);

    will_return(__wrap_strerror, "ERROR");
    expect_string(__wrap__mdebug1, formatted_msg, "Could not connect to socket 'queue/sockets/cluster-internal.sock': ERROR (0).");
    expect_value(__wrap_sleep, seconds, 1);

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, strlen(recv_response));

    assert_int_equal(w_send_clustered_message(command, payload, response), 0);
    assert_string_equal(recv_response, response);
}

void test_w_send_clustered_message_success_after_send_error(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, -1);

    will_return(__wrap_strerror, "ERROR");
    expect_string(__wrap__mdebug1, formatted_msg, "OS_SendSecureTCPCluster(): ERROR");

    expect_value(__wrap_sleep, seconds, 1);

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, strlen(recv_response));

    assert_int_equal(w_send_clustered_message(command, payload, response), 0);
    assert_string_equal(recv_response, response);
}

void test_w_send_clustered_message_success_after_cluster_error(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, -2);

    expect_string(__wrap__mdebug1, formatted_msg, "Cluster error detected");
    expect_value(__wrap_sleep, seconds, 1);

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, strlen(recv_response));

    assert_int_equal(w_send_clustered_message(command, payload, response), 0);
    assert_string_equal(recv_response, response);
}

void test_w_send_clustered_message_success_after_recv_error(void **state) {
    char response[OS_MAXSTR + 1];
    char *command = "command";
    char *payload = "payload";
    char *recv_response = "response";
    size_t payload_size = strlen(payload);
    int sock_num = 3;

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, -1);

    will_return(__wrap_strerror, "ERROR");
    expect_string(__wrap__mdebug1, formatted_msg, "OS_RecvSecureClusterTCP(): ERROR");
    expect_value(__wrap_sleep, seconds, 1);

    will_return(__wrap_external_socket_connect, sock_num);

    expect_value(__wrap_OS_SendSecureTCPCluster, sock, sock_num);
    expect_value(__wrap_OS_SendSecureTCPCluster, command, command);
    expect_string(__wrap_OS_SendSecureTCPCluster, payload, payload);
    expect_value(__wrap_OS_SendSecureTCPCluster, length, payload_size);
    will_return(__wrap_OS_SendSecureTCPCluster, 1);

    expect_value(__wrap_OS_RecvSecureClusterTCP, sock, sock_num);
    expect_value(__wrap_OS_RecvSecureClusterTCP, length, OS_MAXSTR);
    will_return(__wrap_OS_RecvSecureClusterTCP, recv_response);
    will_return(__wrap_OS_RecvSecureClusterTCP, strlen(recv_response));

    assert_int_equal(w_send_clustered_message(command, payload, response), 0);
    assert_string_equal(recv_response, response);
}

#endif

static void test_parse_agent_add_response(void **state) {
    char* success_response = "{\"error\":0,\"data\":{\"id\":\"001\",\"name\":\"agent1\",\"ip\":\"any\",\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}";
    char* missingdata_response = "{\"error\":0}";
    char* missingkey_response = "{\"error\":0,\"data\":{\"id\":\"001\",\"name\":\"agent1\",\"ip\":\"any\"}}";
    char* missingid_response = "{\"error\":0,\"data\":{\"name\":\"agent1\",\"ip\":\"any\",\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}";
    char* error_response = "{\"error\":9009,\"message\":\"ERROR_MESSAGE\"}";
    char* unknown_response = "{\"message \":\"any_message\"}";
    char new_id[FILE_SIZE+1] = { '\0' };
    char new_key[KEYSIZE+1] = { '\0' };
    int err = 0;
    char err_response[OS_MAXSTR + 1];
    int error_code = 0;

    // Remove _mwarn checks
    expect_any_always(__wrap__mwarn, formatted_msg);

    /* Success parse */
    err = w_parse_agent_add_response(success_response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
    assert_string_equal(new_id, "001");
    assert_string_equal(new_key, "347e2dc688148aec8544c9777ff291b8868b885");

    err = w_parse_agent_add_response(success_response, err_response, new_id, NULL, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
    assert_string_equal(new_id, "001");

    err = w_parse_agent_add_response(success_response, err_response, NULL, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
    assert_string_equal(new_key, "347e2dc688148aec8544c9777ff291b8868b885");

    /* Error parse */
    err = w_parse_agent_add_response(error_response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -1);
    assert_string_equal(err_response, "ERROR: ERROR_MESSAGE");

    /* Error parse: the master's own numeric code is captured when the caller asks for it */
    error_code = 0;
    err = w_parse_agent_add_response(error_response, err_response, new_id, new_key, NULL, FALSE, FALSE, &error_code);
    assert_int_equal(err, -1);
    assert_int_equal(error_code, 9009);
    assert_string_equal(err_response, "ERROR: ERROR_MESSAGE");

    /* Unknown parse */
    err = w_parse_agent_add_response(unknown_response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);
    assert_string_equal(err_response, "ERROR: Invalid message format");

    /* Unknown parse: error_code must stay untouched on a non-business failure */
    error_code = 0;
    err = w_parse_agent_add_response(unknown_response, err_response, new_id, new_key, NULL, FALSE, FALSE, &error_code);
    assert_int_equal(err, -2);
    assert_int_equal(error_code, 0);

    /* Missing Data parse */
    err = w_parse_agent_add_response(missingdata_response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);
    assert_string_equal(err_response, "ERROR: Invalid message format");

    /* Missing ID parse */
    err = w_parse_agent_add_response(missingid_response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);
    assert_string_equal(err_response, "ERROR: Invalid message format");

    /* Missing key parse */
    err = w_parse_agent_add_response(missingkey_response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);
    assert_string_equal(err_response, "ERROR: Invalid message format");

    /* Re-enrollment secret (#38993): copied when the master sends it, empty (not an error) when it does not */
    char* secret_response = "{\"error\":0,\"data\":{\"id\":\"001\",\"name\":\"agent1\",\"ip\":\"any\",\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\",\
\"reenroll_secret\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}}";
    char new_secret[AGENT_REENROLL_SECRET_HEX_CHARS + 1] = "stale";
    err = w_parse_agent_add_response(secret_response, err_response, new_id, new_key, new_secret, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
    assert_string_equal(new_secret, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    assert_string_equal(new_key, "347e2dc688148aec8544c9777ff291b8868b885");

    strcpy(new_secret, "stale");
    err = w_parse_agent_add_response(success_response, err_response, new_id, new_key, new_secret, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
    assert_string_equal(new_secret, "");

    /* A caller that does not ask for it (NULL) is unaffected either way */
    err = w_parse_agent_add_response(secret_response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
}

static void test_parse_agent_add_response_logs_only_without_error_code(void **state) {
    (void) state;
    char* error_response = "{\"error\":9026,\"message\":\"Unknown agent or no re-enrollment credential\"}";
    char err_response[OS_MAXSTR + 1];
    int error_code = 0;

    /* A caller that asks for the master's code reports the rejection itself: no warning here, or the
     * rejection is logged twice on a worker (issue #40482) */
    int err = w_parse_agent_add_response(error_response, err_response, NULL, NULL, NULL, FALSE, FALSE, &error_code);
    assert_int_equal(err, -1);
    assert_int_equal(error_code, 9026);
    assert_string_equal(err_response, "ERROR: Unknown agent or no re-enrollment credential");

    /* A caller that does not ask for it keeps the warning as its only log line (the 1515 path) */
    expect_string(__wrap__mwarn, formatted_msg, "9026: Unknown agent or no re-enrollment credential");
    err = w_parse_agent_add_response(error_response, err_response, NULL, NULL, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -1);
    assert_string_equal(err_response, "ERROR: Unknown agent or no re-enrollment credential");
}

/* w_parse_agent_add_response: fields of an unexpected type */

#define ADD_RESPONSE_TYPE_FMT "Invalid agent addition response: field '%s' has an unexpected type."
#define ADD_RESPONSE_TYPE_MSG(field) "Invalid agent addition response: field '" field "' has an unexpected type."
#define ADD_RESPONSE_INVALID_FORMAT "ERROR: Invalid message format"

static void set_add_response_last_report(time_t value) {
    extern time_t agent_add_response_last_report;
#ifdef WIN32
    /* On Windows time() is replaced by a mock that starts at 0: give it a real-looking value */
    time_mock_value = 1700000000;
#endif
    agent_add_response_last_report = value;
}

/* Calls the parser with the report limit reset and the output buffers seeded with "stale". When `field` is
 * not NULL the unexpected-type line for it is expected. The call must fail with -2 and leave the buffers
 * untouched. */
static void check_add_response_rejected(const char *buffer, const char *field, int with_error_code) {
    char new_id[FILE_SIZE + 1] = "stale";
    char new_key[KEYSIZE + 1] = "stale";
    char err_response[OS_MAXSTR + 1] = "";
    int error_code = 0;
    char expected[256];

    set_add_response_last_report(0);
    if (field) {
        snprintf(expected, sizeof(expected), ADD_RESPONSE_TYPE_FMT, field);
        expect_string(__wrap__merror, formatted_msg, expected);
    }
    int err = w_parse_agent_add_response(buffer, err_response, new_id, new_key, NULL, FALSE, FALSE,
                                         with_error_code ? &error_code : NULL);
    assert_int_equal(err, -2);
    assert_string_equal(err_response, ADD_RESPONSE_INVALID_FORMAT);
    assert_string_equal(new_id, "stale");
    assert_string_equal(new_key, "stale");
    assert_int_equal(error_code, 0);
}

static void test_parse_agent_add_response_rejects_non_string_id(void **state) {
    (void) state;
    const char *responses[] = {
        "{\"error\":0,\"data\":{\"id\":1,\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
        "{\"error\":0,\"data\":{\"id\":null,\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
        "{\"error\":0,\"data\":{\"id\":{},\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
        "{\"error\":0,\"data\":{\"id\":true,\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
    };

    for (size_t i = 0; i < sizeof(responses) / sizeof(responses[0]); i++) {
        check_add_response_rejected(responses[i], "data.id", FALSE);
    }
}

static void test_parse_agent_add_response_rejects_non_string_key(void **state) {
    (void) state;
    const char *responses[] = {
        "{\"error\":0,\"data\":{\"id\":\"001\",\"key\":1}}",
        "{\"error\":0,\"data\":{\"id\":\"001\",\"key\":null}}",
        "{\"error\":0,\"data\":{\"id\":\"001\",\"key\":{}}}",
    };

    for (size_t i = 0; i < sizeof(responses) / sizeof(responses[0]); i++) {
        check_add_response_rejected(responses[i], "data.key", FALSE);
    }
}

static void test_parse_agent_add_response_rejects_non_numeric_error(void **state) {
    (void) state;
    const char *responses[] = {
        "{\"error\":\"0\",\"data\":{\"id\":\"001\",\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
        "{\"error\":null,\"data\":{\"id\":\"001\",\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
        "{\"error\":{},\"data\":{\"id\":\"001\",\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
        "{\"error\":true,\"data\":{\"id\":\"001\",\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
    };

    /* No mwarn is declared: an unexpected warning fails the case */
    for (size_t i = 0; i < sizeof(responses) / sizeof(responses[0]); i++) {
        check_add_response_rejected(responses[i], "error", TRUE);
    }
}

static void test_parse_agent_add_response_rejects_non_object_data(void **state) {
    (void) state;
    const char *responses[] = {
        "{\"error\":0,\"data\":[{\"id\":\"001\",\"key\":\"k\"}]}",
        "{\"error\":0,\"data\":\"x\"}",
        "{\"error\":0,\"data\":5}",
        "{\"error\":0,\"data\":null}",
    };

    for (size_t i = 0; i < sizeof(responses) / sizeof(responses[0]); i++) {
        check_add_response_rejected(responses[i], "data", FALSE);
    }
}

static void test_parse_agent_add_response_non_string_message_is_undefined(void **state) {
    (void) state;
    const char *responses[] = {
        "{\"error\":9009,\"message\":5}",
        "{\"error\":9009,\"message\":null}",
        "{\"error\":9009,\"message\":{}}",
    };
    char err_response[OS_MAXSTR + 1];
    int error_code;
    int err;

    for (size_t i = 0; i < sizeof(responses) / sizeof(responses[0]); i++) {
        /* The caller asks for the code: no mwarn */
        error_code = 0;
        set_add_response_last_report(0);
        expect_string(__wrap__merror, formatted_msg, ADD_RESPONSE_TYPE_MSG("message"));
        err = w_parse_agent_add_response(responses[i], err_response, NULL, NULL, NULL, FALSE, FALSE, &error_code);
        assert_int_equal(err, -1);
        assert_int_equal(error_code, 9009);
        assert_string_equal(err_response, "ERROR: (undefined)");

        /* The caller does not ask for it: the warning is the only other line */
        set_add_response_last_report(0);
        expect_string(__wrap__merror, formatted_msg, ADD_RESPONSE_TYPE_MSG("message"));
        expect_string(__wrap__mwarn, formatted_msg, "9009: (undefined)");
        err = w_parse_agent_add_response(responses[i], err_response, NULL, NULL, NULL, FALSE, FALSE, NULL);
        assert_int_equal(err, -1);
        assert_string_equal(err_response, "ERROR: (undefined)");
    }

    /* The type is checked with the JSON output format as well */
    error_code = 0;
    set_add_response_last_report(0);
    expect_string(__wrap__merror, formatted_msg, ADD_RESPONSE_TYPE_MSG("message"));
    err = w_parse_agent_add_response(responses[0], err_response, NULL, NULL, NULL, TRUE, FALSE, &error_code);
    printf("\n"); /* the response is printed without a line break */
    assert_int_equal(err, -1);
    assert_int_equal(error_code, 9009);
    assert_string_equal(err_response, "ERROR: (undefined)");

    /* A missing message is not an unexpected type */
    error_code = 0;
    set_add_response_last_report(0);
    err = w_parse_agent_add_response("{\"error\":9009}", err_response, NULL, NULL, NULL, FALSE, FALSE, &error_code);
    assert_int_equal(err, -1);
    assert_int_equal(error_code, 9009);
    assert_string_equal(err_response, "ERROR: (undefined)");
}

static void test_parse_agent_add_response_reports_only_the_first_field(void **state) {
    (void) state;

    /* (a) both fields are wrong: only the first one in reading order is named */
    check_add_response_rejected("{\"error\":0,\"data\":{\"id\":1,\"key\":1}}", "data.id", FALSE);

    /* (b) id missing and key wrong: nothing is reported */
    check_add_response_rejected("{\"error\":0,\"data\":{\"key\":1}}", NULL, FALSE);
}

static void test_parse_agent_add_response_report_is_rate_limited(void **state) {
    (void) state;
    const char *response = "{\"error\":0,\"data\":{\"id\":1,\"key\":\"k\"}}";
    char new_id[FILE_SIZE + 1] = "stale";
    char new_key[KEYSIZE + 1] = "stale";
    char err_response[OS_MAXSTR + 1];
    int err;

    /* First one is reported */
    set_add_response_last_report(0);
    expect_string(__wrap__merror, formatted_msg, ADD_RESPONSE_TYPE_MSG("data.id"));
    err = w_parse_agent_add_response(response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);

    /* The next ones, inside the interval, are silent */
    err = w_parse_agent_add_response(response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);
    assert_string_equal(err_response, ADD_RESPONSE_INVALID_FORMAT);
    err = w_parse_agent_add_response(response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);
    assert_string_equal(err_response, ADD_RESPONSE_INVALID_FORMAT);

    /* Half an interval later it is still silent */
    set_add_response_last_report(time(NULL) - 30);
    err = w_parse_agent_add_response(response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);

    /* One interval later it is reported again */
    set_add_response_last_report(time(NULL) - 60);
    expect_string(__wrap__merror, formatted_msg, ADD_RESPONSE_TYPE_MSG("data.id"));
    err = w_parse_agent_add_response(response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);

    /* A last report in the future (clock stepped back) does not silence it */
    set_add_response_last_report(time(NULL) + 3600);
    expect_string(__wrap__merror, formatted_msg, ADD_RESPONSE_TYPE_MSG("data.id"));
    err = w_parse_agent_add_response(response, err_response, new_id, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, -2);
}

static void test_parse_agent_add_response_missing_key_copies_nothing(void **state) {
    (void) state;
    char* missingkey_response = "{\"error\":0,\"data\":{\"id\":\"001\",\"name\":\"agent1\",\"ip\":\"any\"}}";

    /* A missing field is not an unexpected type: no line is declared */
    check_add_response_rejected(missingkey_response, NULL, FALSE);
}

static void test_parse_agent_add_response_unrequested_fields_are_not_checked(void **state) {
    (void) state;
    char new_id[FILE_SIZE + 1] = "stale";
    char new_key[KEYSIZE + 1] = "stale";
    char err_response[OS_MAXSTR + 1];
    int err;

    /* (a) key is wrong but the caller does not ask for it */
    set_add_response_last_report(0);
    err = w_parse_agent_add_response("{\"error\":0,\"data\":{\"id\":\"001\",\"key\":1}}", err_response,
                                     new_id, NULL, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
    assert_string_equal(new_id, "001");
    assert_string_equal(new_key, "stale");

    /* (b) id is wrong but the caller does not ask for it */
    set_add_response_last_report(0);
    err = w_parse_agent_add_response("{\"error\":0,\"data\":{\"id\":1,\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\"}}",
                                     err_response, NULL, new_key, NULL, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
    assert_string_equal(new_key, "347e2dc688148aec8544c9777ff291b8868b885");
}

static void test_parse_agent_add_response_non_object_root(void **state) {
    (void) state;
    const char *responses[] = {
        "[]",
        "[{\"error\":0}]",
        "7",
        "\"text\"",
    };

    for (size_t i = 0; i < sizeof(responses) / sizeof(responses[0]); i++) {
        check_add_response_rejected(responses[i], NULL, FALSE);
    }
}

static void test_parse_agent_add_response_non_string_secret_is_empty(void **state) {
    (void) state;
    char* response = "{\"error\":0,\"data\":{\"id\":\"001\",\"key\":\"347e2dc688148aec8544c9777ff291b8868b885\",\"reenroll_secret\":5}}";
    char new_id[FILE_SIZE + 1] = "stale";
    char new_key[KEYSIZE + 1] = "stale";
    char new_secret[AGENT_REENROLL_SECRET_HEX_CHARS + 1] = "stale";
    char err_response[OS_MAXSTR + 1];

    set_add_response_last_report(0);
    int err = w_parse_agent_add_response(response, err_response, new_id, new_key, new_secret, FALSE, FALSE, NULL);
    assert_int_equal(err, 0);
    assert_string_equal(new_secret, "");
    assert_string_equal(new_id, "001");
    assert_string_equal(new_key, "347e2dc688148aec8544c9777ff291b8868b885");
}

/* merror_exit() is mocked with mock_assert(), which jumps out of the parser before it releases the parsed
 * response. These cJSON hooks keep track of what the parser allocated so that the test can release it. */
#define TRACKED_ALLOCATIONS_MAX 64
static void *tracked_allocations[TRACKED_ALLOCATIONS_MAX];
static size_t tracked_allocations_count = 0;

static void *tracking_malloc(size_t size) {
    void *ptr = malloc(size);
    if (ptr && tracked_allocations_count < TRACKED_ALLOCATIONS_MAX) {
        tracked_allocations[tracked_allocations_count++] = ptr;
    }
    return ptr;
}

static void tracking_free(void *ptr) {
    for (size_t i = 0; i < tracked_allocations_count; i++) {
        if (tracked_allocations[i] == ptr) {
            tracked_allocations[i] = tracked_allocations[--tracked_allocations_count];
            break;
        }
    }
    free(ptr);
}

static void release_tracked_allocations(void) {
    while (tracked_allocations_count > 0) {
        free(tracked_allocations[--tracked_allocations_count]);
    }
}

static void test_parse_agent_add_response_exits_after_logging_when_asked(void **state) {
    (void) state;
    const struct {
        const char *response;
        const char *field;
        const char *exit_text;
    } cases[] = {
        {"{\"error\":\"0\",\"data\":{\"id\":\"001\",\"key\":\"k\"}}", "error", "No such status from response."},
        {"{\"error\":0,\"data\":5}", "data", "No data received."},
        {"{\"error\":0,\"data\":{\"id\":1,\"key\":\"k\"}}", "data.id", "No id received."},
        {"{\"error\":0,\"data\":{\"id\":\"001\",\"key\":1}}", "data.key", "No key received."},
    };
    char new_id[FILE_SIZE + 1] = "stale";
    char new_key[KEYSIZE + 1] = "stale";
    char expected[256];
    cJSON_Hooks tracking_hooks = { tracking_malloc, tracking_free };

    cJSON_InitHooks(&tracking_hooks);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        set_add_response_last_report(0);
        snprintf(expected, sizeof(expected), ADD_RESPONSE_TYPE_FMT, cases[i].field);
        expect_string(__wrap__merror, formatted_msg, expected);
        expect_string(__wrap__merror_exit, formatted_msg, cases[i].exit_text);
        expect_assert_failure(w_parse_agent_add_response(cases[i].response, NULL, new_id, new_key, NULL, FALSE, TRUE, NULL));
        assert_true(tracked_allocations_count > 0);
        release_tracked_allocations();
    }
    cJSON_InitHooks(NULL);
}

static void test_os_write_agent_info_success(void **state) {
    FILE *fp = (FILE*)0x1234;

    test_mode = 1;

    expect_string(__wrap_wfopen, path, AGENT_INFO_FILE);
    expect_string(__wrap_wfopen, mode, "w");
    will_return(__wrap_wfopen, fp);

    expect_fprintf(fp, "agent\n-\n001\n-\n", 0);

    expect_value(__wrap_fclose, _File, fp);
    will_return(__wrap_fclose, 0);

    int ret = os_write_agent_info("agent", "192.168.56.10", "001", NULL);

    test_mode = 0;
    assert_int_equal(ret, 1);
}

/* os_read_agent_profile */

static char *get_profile_from_string(const char *config) {
    OS_XML xml;
    char *profile;

    assert_int_equal(OS_ReadXMLString(config, &xml), 0);
    profile = w_get_agent_profile_from_config(&xml);
    OS_ClearXML(&xml);

    return profile;
}

static void test_w_get_agent_profile_from_config_set(void **state) {
    char *profile = get_profile_from_string(
        "<" WAZUHCONFIG "><agent><manager><endpoint>1.1.1.1</endpoint></manager>"
        "<config-profile>profA,profB</config-profile></agent></" WAZUHCONFIG ">");

    assert_string_equal(profile, "profA,profB");
    free(profile);
}

static void test_w_get_agent_profile_from_config_not_set(void **state) {
    char *profile = get_profile_from_string(
        "<" WAZUHCONFIG "><agent><manager><endpoint>1.1.1.1</endpoint></manager></agent>"
        "<labels><label key=\"config-profile\">profA</label></labels></" WAZUHCONFIG ">");

    assert_string_equal(profile, "-");
    free(profile);
}

static void test_w_get_agent_profile_from_config_empty(void **state) {
    char *profile = get_profile_from_string(
        "<" WAZUHCONFIG "><agent><config-profile></config-profile></agent></" WAZUHCONFIG ">");

    assert_string_equal(profile, "");
    free(profile);
}

static void test_w_get_agent_profile_from_config_last_wins(void **state) {
    char *profile = get_profile_from_string(
        "<" WAZUHCONFIG "><agent><config-profile>profA</config-profile></agent></" WAZUHCONFIG ">"
        "<" WAZUHCONFIG "><agent><config-profile>profB</config-profile></agent>"
        "<agent><notify_time>10</notify_time></agent></" WAZUHCONFIG ">");

    assert_string_equal(profile, "profB");
    free(profile);
}

static void test_w_get_agent_profile_from_config_later_agent_block(void **state) {
    char *profile = get_profile_from_string(
        "<" WAZUHCONFIG "><agent><manager><endpoint>1.1.1.1</endpoint></manager></agent>"
        "<agent><config-profile>profB</config-profile></agent></" WAZUHCONFIG ">");

    assert_string_equal(profile, "profB");
    free(profile);
}

static void test_w_get_agent_profile_from_config_agent_blocks_split_by_section(void **state) {
    char *profile = get_profile_from_string(
        "<" WAZUHCONFIG "><agent><notify_time>10</notify_time></agent>"
        "<logging><log_format>plain</log_format></logging>"
        "<agent><config-profile>profB</config-profile></agent></" WAZUHCONFIG ">");

    assert_string_equal(profile, "profB");
    free(profile);
}

static void test_w_get_agent_profile_from_config_last_wins_across_agent_blocks(void **state) {
    char *profile = get_profile_from_string(
        "<" WAZUHCONFIG "><agent><config-profile>profA</config-profile><notify_time>10</notify_time></agent>"
        "<agent><config-profile>profB</config-profile></agent></" WAZUHCONFIG ">");

    assert_string_equal(profile, "profB");
    free(profile);
}

static void test_w_get_agent_profile_from_config_legacy_client_ignored(void **state) {
    char *profile = get_profile_from_string(
        "<" WAZUHCONFIG "><client><server><address>1.1.1.1</address></server>"
        "<config-profile>profA</config-profile></client></" WAZUHCONFIG ">");

    assert_string_equal(profile, "-");
    free(profile);
}

static void test_os_read_agent_profile_no_config(void **state) {
    char message[OS_MAXSTR];

    test_mode = 1;

    expect_string(__wrap__mdebug2, formatted_msg, "Calling os_read_agent_profile().");
    expect_string(__wrap_wfopen, path, WAZUHCONF);
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, NULL);

    snprintf(message, sizeof(message), "(1226): Error reading XML file '%s': XMLERR: File '%s' not found. (line 0).",
             WAZUHCONF, WAZUHCONF);
    expect_string(__wrap__merror, formatted_msg, message);

    char *profile = os_read_agent_profile();

    test_mode = 0;
    assert_null(profile);
}

static void test_os_read_agent_profile_success(void **state) {
    const char *config = "<" WAZUHCONFIG "><agent><config-profile>profA</config-profile></agent></" WAZUHCONFIG ">";
    /* fgetc() and fclose() are mocked; only fileno() in w_file_cloexec() needs a real stream */
#ifdef WIN32
    FILE *fp = (FILE *)0x1234;
#else
    FILE *fp = tmpfile();
    assert_non_null(fp);
#endif

    test_mode = 1;

    expect_string(__wrap__mdebug2, formatted_msg, "Calling os_read_agent_profile().");
    expect_string(__wrap_wfopen, path, WAZUHCONF);
    expect_string(__wrap_wfopen, mode, "r");
    will_return(__wrap_wfopen, fp);

    for (const char *c = config; *c; c++) {
        will_return(__wrap_fgetc, (int)*c);
    }
    will_return(__wrap_fgetc, EOF);

    expect_value(__wrap_fclose, _File, fp);
    will_return(__wrap_fclose, 0);

    expect_string(__wrap__mdebug2, formatted_msg, "os_read_agent_profile() = [profA]");

    char *profile = os_read_agent_profile();

    test_mode = 0;
#ifndef WIN32
    fclose(fp);
#endif
    assert_string_equal(profile, "profA");
    free(profile);
}

/* getPrimaryIP: socket(), connect() and getsockname() are wrapped by the linker on Unix and by
 * winsock_wrappers.h on Windows. The destination of the last connect() is kept to check the probe. */
#ifdef WIN32
#define MOCK_SOCKET wrap_socket
#define MOCK_CONNECT wrap_connect
#define MOCK_GETSOCKNAME wrap_getsockname
#define last_connect_addr wrap_connect_addr
#else
#define MOCK_SOCKET __wrap_socket
#define MOCK_CONNECT __wrap_connect
#define MOCK_GETSOCKNAME __wrap_getsockname

static struct sockaddr_storage last_connect_addr;
static int last_socket_type;

int __wrap_socket(__attribute__((unused)) int domain, int type, __attribute__((unused)) int protocol) {
    last_socket_type = type;
    return mock();
}

int __wrap_connect(__attribute__((unused)) int fd, const struct sockaddr * addr, socklen_t len) {
    memset(&last_connect_addr, 0, sizeof(last_connect_addr));
    memcpy(&last_connect_addr, addr, len);
    return mock();
}

/* Copies the sockaddr given with will_return (NULL leaves it untouched), then returns the next mock value. */
int __wrap_getsockname(__attribute__((unused)) int fd, struct sockaddr * addr, socklen_t * len) {
    const struct sockaddr * source = mock_ptr_type(const struct sockaddr *);

    if (source) {
        const socklen_t size = AF_INET6 == source->sa_family ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
        memcpy(addr, source, size < *len ? size : *len);
        *len = size;
    }

    return mock();
}

/* setsockopt() is best effort: records the call and returns setsockopt_retval. */
static int setsockopt_calls;
static int last_setsockopt_level;
static int last_setsockopt_name;
static int last_setsockopt_value;
static int setsockopt_retval;

int __wrap_setsockopt(__attribute__((unused)) int fd, int level, int optname, const void * optval, socklen_t optlen) {
    setsockopt_calls++;
    last_setsockopt_level = level;
    last_setsockopt_name = optname;
    last_setsockopt_value = optlen == sizeof(int) ? *(const int *)optval : -1;
    return setsockopt_retval;
}
#endif

/* will_return() stringifies its first argument, so the mock name has to be expanded first. */
#define will_return_mock(function, value) will_return(function, value)

static const uint8_t PROBE_V4[4] = { 1, 1, 1, 1 };
static const uint8_t PROBE_V6[16] = { 0x26, 0x06, 0x47, 0x00, [14] = 0x11, [15] = 0x11 };
static const uint8_t SOURCE_V4[4] = { 192, 168, 1, 10 };
static const uint8_t SOURCE_V6[16] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 0x10 };
static const uint8_t LINK_LOCAL_V6[16] = { 0xfe, 0x80, [15] = 0x01 };
static const char * SOURCE_V6_EXPANDED = "2001:0DB8:0000:0000:0000:0000:0000:0010";

static struct sockaddr_in route_source_v4(const uint8_t address[4]) {
    struct sockaddr_in src;
    memset(&src, 0, sizeof(src));
    src.sin_family = AF_INET;
    memcpy(&src.sin_addr, address, 4);
    return src;
}

static struct sockaddr_in6 route_source_v6(const uint8_t address[16]) {
    struct sockaddr_in6 src;
    memset(&src, 0, sizeof(src));
    src.sin6_family = AF_INET6;
    memcpy(&src.sin6_addr, address, 16);
    return src;
}

/* The source of an IPv6 lookup is never an IPv4-mapped address. */
static void expect_not_ipv4_mapped(const char * address) {
    expect_string(__wrap_OS_GetIPv4FromIPv6, ip_address, address);
    expect_value(__wrap_OS_GetIPv4FromIPv6, size, IPSIZE);
    will_return(__wrap_OS_GetIPv4FromIPv6, 0);
}

/* Queue a route lookup of one family that fails at connect(). */
static void expect_route_lookup_unreachable() {
    will_return_mock(MOCK_SOCKET, 3);
    will_return_mock(MOCK_CONNECT, -1);
}

/* Queue a route lookup of one family that gives a source address. */
static void expect_route_lookup_source(const void * source) {
    will_return_mock(MOCK_SOCKET, 3);
    will_return_mock(MOCK_CONNECT, 0);
    will_return_mock(MOCK_GETSOCKNAME, source);
    will_return_mock(MOCK_GETSOCKNAME, 0);
}

static void assert_connected_to(int family) {
    assert_int_equal(last_connect_addr.ss_family, family);

    if (AF_INET6 == family) {
        const struct sockaddr_in6 * dst = (const struct sockaddr_in6 *)&last_connect_addr;
        assert_memory_equal(&dst->sin6_addr, PROBE_V6, sizeof(PROBE_V6));
        assert_int_equal(ntohs(dst->sin6_port), 53);
    } else {
        const struct sockaddr_in * dst = (const struct sockaddr_in *)&last_connect_addr;
        assert_memory_equal(&dst->sin_addr, PROBE_V4, sizeof(PROBE_V4));
        assert_int_equal(ntohs(dst->sin_port), 53);
    }
}

static int setup_getPrimaryIP(void ** state) {
#ifdef __linux__
    setsockopt_calls = 0;
    last_setsockopt_level = 0;
    last_setsockopt_name = 0;
    last_setsockopt_value = 0;
    setsockopt_retval = 0;
#endif
    return 0;
}

static void test_getPrimaryIP_ipv4_route(void ** state) {
    struct sockaddr_in src = route_source_v4(SOURCE_V4);

    expect_route_lookup_source(&src);

    char * ip = getPrimaryIP();

    assert_connected_to(AF_INET);
#if !defined(WIN32) && defined(SOCK_CLOEXEC)
    assert_true(last_socket_type & SOCK_CLOEXEC);
#endif
#ifdef __linux__
    assert_int_equal(setsockopt_calls, 0);
#endif
    assert_string_equal(ip, "192.168.1.10");
    os_free(ip);
}

static void test_getPrimaryIP_ipv6_route_when_no_ipv4_route(void ** state) {
    struct sockaddr_in6 src = route_source_v6(SOURCE_V6);

    expect_route_lookup_unreachable();
    expect_route_lookup_source(&src);
    expect_not_ipv4_mapped("2001:db8::10");

    char * ip = getPrimaryIP();

    assert_connected_to(AF_INET6);
#ifdef __linux__
    // IPV6_ADDR_PREFERENCES and IPV6_PREFER_SRC_PUBLIC, from linux/in6.h.
    assert_int_equal(setsockopt_calls, 1);
    assert_int_equal(last_setsockopt_level, IPPROTO_IPV6);
    assert_int_equal(last_setsockopt_name, 72);
    assert_int_equal(last_setsockopt_value, 0x0002);
#endif
    assert_string_equal(ip, SOURCE_V6_EXPANDED);
    os_free(ip);
}

#ifdef __linux__
static void test_getPrimaryIP_ipv6_source_preference_unsupported(void ** state) {
    struct sockaddr_in6 src = route_source_v6(SOURCE_V6);

    setsockopt_retval = -1;
    expect_route_lookup_unreachable();
    expect_route_lookup_source(&src);
    expect_not_ipv4_mapped("2001:db8::10");

    char * ip = getPrimaryIP();

    assert_int_equal(setsockopt_calls, 1);
    assert_string_equal(ip, SOURCE_V6_EXPANDED);
    os_free(ip);
}
#endif

static void test_getPrimaryIP_no_route(void ** state) {
    expect_route_lookup_unreachable();
    expect_route_lookup_unreachable();

    assert_null(getPrimaryIP());
}

static void test_getPrimaryIP_no_socket(void ** state) {
    // For example, IPv6 disabled in the kernel.
    expect_route_lookup_unreachable();
    will_return_mock(MOCK_SOCKET, -1);

    assert_null(getPrimaryIP());
}

static void test_getPrimaryIP_getsockname_error(void ** state) {
    struct sockaddr_in6 src = route_source_v6(SOURCE_V6);

    will_return_mock(MOCK_SOCKET, 3);
    will_return_mock(MOCK_CONNECT, 0);
    will_return_mock(MOCK_GETSOCKNAME, NULL);
    will_return_mock(MOCK_GETSOCKNAME, -1);
    expect_route_lookup_source(&src);
    expect_not_ipv4_mapped("2001:db8::10");

    char * ip = getPrimaryIP();

    assert_string_equal(ip, SOURCE_V6_EXPANDED);
    os_free(ip);
}

static void test_getPrimaryIP_unspecified_source(void ** state) {
    const uint8_t any[16] = { 0 };
    struct sockaddr_in src4 = route_source_v4(any);
    struct sockaddr_in6 src6 = route_source_v6(any);

    expect_route_lookup_source(&src4);
    expect_route_lookup_source(&src6);

    assert_null(getPrimaryIP());
}

static void test_getPrimaryIP_ipv6_link_local_source(void ** state) {
    struct sockaddr_in6 src = route_source_v6(LINK_LOCAL_V6);

    expect_route_lookup_unreachable();
    expect_route_lookup_source(&src);

    assert_null(getPrimaryIP());
}

static void test_getPrimaryIP_family_mismatch(void ** state) {
    struct sockaddr_in6 src6 = route_source_v6(SOURCE_V6);
    struct sockaddr_in src4 = route_source_v4(SOURCE_V4);

    expect_route_lookup_source(&src6);
    expect_route_lookup_source(&src4);

    assert_null(getPrimaryIP());
}

/* w_validate_group_name */

#define GROUP_RESPONSE_SIZE OS_SIZE_2048
#define GROUP_SENTINEL      'X'
#define GROUP_ERR_PREFIX    "ERROR: Invalid group name: "
#define GROUP_PROHIBITED    "... characters '\\/:*?\"<>|,' are prohibited"
#define GROUP_TOO_LARGE     "... group is too large"
#define GROUP_DBG_EMPTY     "At w_validate_group_name(): Group length is 0"
#define GROUP_DBG_TOO_LARGE "At w_validate_group_name(): Group length is over 255 characters"
#define GROUP_DBG_MULTI     "At w_validate_group_name(): Multigroup length is over 65536 characters"

/* Returns prefix + n chars cycling over pattern + suffix. */
static char *build_group(const char *prefix, const char *pattern, size_t n, const char *suffix) {
    size_t plen = strlen(prefix);
    size_t pat_len = strlen(pattern);
    char *group = calloc(plen + n + strlen(suffix) + 1, 1);

    strcpy(group, prefix);
    for (size_t i = 0; i < n; i++) {
        group[plen + i] = pattern[i % pat_len];
    }
    strcpy(group + plen + n, suffix);
    return group;
}

static void fill_group_sentinel(char *response) {
    memset(response, GROUP_SENTINEL, GROUP_RESPONSE_SIZE - 1);
    response[GROUP_RESPONSE_SIZE - 1] = '\0';
}

static void assert_group_sentinel_from(const char *response, size_t from) {
    for (size_t i = from; i < GROUP_RESPONSE_SIZE - 1; i++) {
        assert_int_equal(response[i], GROUP_SENTINEL);
    }
}

/* Checks return and full response for quoted (first 255 chars of quoted, as the source formats it), then the
 * same call with a NULL response. dbg is the mdebug1 message the branch logs, or NULL. */
static void check_group_error(const char *group, int expected_ret, const char *quoted, const char *suffix,
                              const char *dbg) {
    char response[GROUP_RESPONSE_SIZE];
    char expected[GROUP_RESPONSE_SIZE];

    snprintf(expected, sizeof(expected), "%s%.255s%s", GROUP_ERR_PREFIX, quoted, suffix);

    if (dbg) {
        expect_string(__wrap__mdebug1, formatted_msg, dbg);
    }
    fill_group_sentinel(response);
    assert_int_equal(w_validate_group_name(group, response), expected_ret);
    assert_string_equal(response, expected);
    assert_group_sentinel_from(response, strlen(expected) + 1);

    if (dbg) {
        expect_string(__wrap__mdebug1, formatted_msg, dbg);
    }
    assert_int_equal(w_validate_group_name(group, NULL), expected_ret);
}

static void check_group_valid(const char *group) {
    char response[GROUP_RESPONSE_SIZE];

    fill_group_sentinel(response);
    assert_int_equal(w_validate_group_name(group, response), 0);
    assert_group_sentinel_from(response, 0);

    assert_int_equal(w_validate_group_name(group, NULL), 0);
}

static void test_w_validate_group_name_valid_single(void **state) {
    check_group_valid("group1");
}

static void test_w_validate_group_name_valid_multi(void **state) {
    check_group_valid("g1,g2");
    check_group_valid("g1,g2,g3");
}

static void test_w_validate_group_name_allowed_punctuation(void **state) {
    check_group_valid("a.:;_-=+!@()b");
}

static void test_w_validate_group_name_single_max_length(void **state) {
    char *group = build_group("", "a", MAX_GROUP_NAME, "");
    check_group_valid(group);
    free(group);
}

static void test_w_validate_group_name_multi_three_max_length(void **state) {
    char group[3 * (MAX_GROUP_NAME + 1)];

    memset(group, 'a', sizeof(group) - 1);
    group[MAX_GROUP_NAME] = ',';
    group[2 * MAX_GROUP_NAME + 1] = ',';
    group[sizeof(group) - 1] = '\0';

    check_group_valid(group);
}

static void test_w_validate_group_name_empty(void **state) {
    char response[GROUP_RESPONSE_SIZE];
    const char *expected = GROUP_ERR_PREFIX "Empty Group";

    expect_string(__wrap__mdebug1, formatted_msg, GROUP_DBG_EMPTY);
    fill_group_sentinel(response);
    assert_int_equal(w_validate_group_name("", response), -8);
    assert_string_equal(response, expected);
    assert_group_sentinel_from(response, strlen(expected) + 1);

    expect_string(__wrap__mdebug1, formatted_msg, GROUP_DBG_EMPTY);
    assert_int_equal(w_validate_group_name("", NULL), -8);
}

static void test_w_validate_group_name_single_too_large(void **state) {
    char *group = build_group("", "a", MAX_GROUP_NAME + 1, "");
    check_group_error(group, -2, group, GROUP_TOO_LARGE, GROUP_DBG_TOO_LARGE);
    free(group);
}

static void test_w_validate_group_name_multigroup_too_large(void **state) {
    char *group = build_group("", "a,", OS_SIZE_65536, "");
    check_group_error(group, -3, group, "... multigroup is too large", GROUP_DBG_MULTI);
    free(group);
}

static void test_w_validate_group_name_white_space(void **state) {
    check_group_error("a b,c", -4, "a b,c", "... white spaces are not allowed", NULL);
    check_group_error("a,b c,d", -4, "a,b c,d", "... white spaces are not allowed", NULL);
    check_group_error("a,b c", -4, "a,b c", "... white spaces are not allowed", NULL);
}

static void test_w_validate_group_name_white_space_before_oversized(void **state) {
    char *group = build_group("a b,", "a", MAX_GROUP_NAME + 1, "");
    check_group_error(group, -4, group, "... white spaces are not allowed", NULL);
    free(group);
}

static void test_w_validate_group_name_consecutive_commas(void **state) {
    check_group_error("a,,b", -5, "a,,b", "... consecutive ',' are not allowed", NULL);
}

static void test_w_validate_group_name_only_commas_multi(void **state) {
    check_group_error(",,,", -5, ",,,", "... consecutive ',' are not allowed", NULL);
}

static void test_w_validate_group_name_only_one_comma(void **state) {
    check_group_error(",", -1, ",", GROUP_PROHIBITED, NULL);
}

static void test_w_validate_group_name_leading_trailing_comma(void **state) {
    check_group_error(",a", -6, ",a", "... cannot start or end with ','", NULL);
    check_group_error("a,b,", -6, "a,b,", "... cannot start or end with ','", NULL);
}

static void test_w_validate_group_name_invalid_char_single(void **state) {
    check_group_error("a/b", -1, "a/b", GROUP_PROHIBITED, NULL);
    check_group_error("a*b", -1, "a*b", GROUP_PROHIBITED, NULL);
    check_group_error("a\"b", -1, "a\"b", GROUP_PROHIBITED, NULL);
    check_group_error("a\\b", -1, "a\\b", GROUP_PROHIBITED, NULL);
}

static void test_w_validate_group_name_invalid_char_multi(void **state) {
    check_group_error("a,b/c", -1, "a,b/c", GROUP_PROHIBITED, NULL);
}

static void test_w_validate_group_name_max_length_in_multigroup(void **state) {
    char *group = build_group("", "a", MAX_GROUP_NAME, ",b");
    check_group_valid(group);
    free(group);
}

/* Oversized group inside a multigroup: the response quotes that group's own token. */

static void test_w_validate_group_name_oversized_null_response(void **state) {
    char *group = build_group("", "a", MAX_GROUP_NAME + 1, ",b");
    assert_int_equal(w_validate_group_name(group, NULL), -7);
    free(group);
}

static void test_w_validate_group_name_oversized_first(void **state) {
    char *token = build_group("", "a", MAX_GROUP_NAME + 1, "");
    char *group = build_group("", "a", MAX_GROUP_NAME + 1, ",b");

    check_group_error(group, -7, token, GROUP_TOO_LARGE, NULL);
    free(group);
    free(token);
}

static void test_w_validate_group_name_oversized_middle(void **state) {
    char *token = build_group("", "a", MAX_GROUP_NAME + 1, "");
    char *group = build_group("a,", "a", MAX_GROUP_NAME + 1, ",c");

    check_group_error(group, -7, token, GROUP_TOO_LARGE, NULL);
    free(group);
    free(token);
}

static void test_w_validate_group_name_oversized_last(void **state) {
    char *token = build_group("", "a", MAX_GROUP_NAME + 1, "");
    char *group = build_group("a,b,", "a", MAX_GROUP_NAME + 1, "");

    check_group_error(group, -7, token, GROUP_TOO_LARGE, NULL);
    free(group);
    free(token);
}

/* The 256th char differs, so it must not appear in the response. */
static void test_w_validate_group_name_oversized_one_past_limit(void **state) {
    char *token = build_group("", "a", MAX_GROUP_NAME, "b");
    char *group = build_group("", "a", MAX_GROUP_NAME, "b,c");

    check_group_error(group, -7, token, GROUP_TOO_LARGE, NULL);
    free(group);
    free(token);
}

static void test_w_validate_group_name_oversized_far_over_limit(void **state) {
    char *token = build_group("", "a", 4000, "");
    char *group = build_group("", "a", 4000, ",b");

    check_group_error(group, -7, token, GROUP_TOO_LARGE, NULL);
    free(group);
    free(token);
}

/* Non-uniform bytes, so a corrupted read shows as a wrong character. */
static void test_w_validate_group_name_oversized_distinct_bytes(void **state) {
    char *token = build_group("", "0123456789", 300, "");
    char *group = build_group("", "0123456789", 300, ",b");

    check_group_error(group, -7, token, GROUP_TOO_LARGE, NULL);
    free(group);
    free(token);
}

/* Total length OS_SIZE_65536 - 1: the multigroup size check passes and the group check fires. */
static void test_w_validate_group_name_oversized_near_multigroup_cap(void **state) {
    const size_t token_len = MAX_GROUP_NAME + 2;
    const size_t filler = (OS_SIZE_65536 - 1 - token_len) / 2;
    char *token = build_group("", "a", token_len, "");
    char *fill = build_group("", ",b", 2 * filler, "");
    char *group = build_group(token, "", 0, fill);

    assert_int_equal(strlen(group), OS_SIZE_65536 - 1);
    check_group_error(group, -7, token, GROUP_TOO_LARGE, NULL);
    free(group);
    free(fill);
    free(token);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_create_agent_add_payload),
        cmocka_unit_test(test_create_agent_add_payload_carries_token_id),
        cmocka_unit_test(test_create_agent_add_payload_carries_reenroll_credential),
        cmocka_unit_test(test_create_agent_add_payload_carries_source),
        cmocka_unit_test(test_create_agent_add_payload_carries_deadline_ms),
        cmocka_unit_test(test_parse_agent_add_response),
        cmocka_unit_test(test_parse_agent_add_response_logs_only_without_error_code),
        cmocka_unit_test(test_parse_agent_add_response_rejects_non_string_id),
        cmocka_unit_test(test_parse_agent_add_response_rejects_non_string_key),
        cmocka_unit_test(test_parse_agent_add_response_rejects_non_numeric_error),
        cmocka_unit_test(test_parse_agent_add_response_rejects_non_object_data),
        cmocka_unit_test(test_parse_agent_add_response_non_string_message_is_undefined),
        cmocka_unit_test(test_parse_agent_add_response_reports_only_the_first_field),
        cmocka_unit_test(test_parse_agent_add_response_report_is_rate_limited),
        cmocka_unit_test(test_parse_agent_add_response_missing_key_copies_nothing),
        cmocka_unit_test(test_parse_agent_add_response_unrequested_fields_are_not_checked),
        cmocka_unit_test(test_parse_agent_add_response_non_object_root),
        cmocka_unit_test(test_parse_agent_add_response_non_string_secret_is_empty),
        cmocka_unit_test(test_parse_agent_add_response_exits_after_logging_when_asked),
        cmocka_unit_test(test_os_write_agent_info_success),
        cmocka_unit_test(test_w_get_agent_profile_from_config_set),
        cmocka_unit_test(test_w_get_agent_profile_from_config_not_set),
        cmocka_unit_test(test_w_get_agent_profile_from_config_empty),
        cmocka_unit_test(test_w_get_agent_profile_from_config_last_wins),
        cmocka_unit_test(test_w_get_agent_profile_from_config_later_agent_block),
        cmocka_unit_test(test_w_get_agent_profile_from_config_agent_blocks_split_by_section),
        cmocka_unit_test(test_w_get_agent_profile_from_config_last_wins_across_agent_blocks),
        cmocka_unit_test(test_w_get_agent_profile_from_config_legacy_client_ignored),
        cmocka_unit_test(test_os_read_agent_profile_no_config),
        cmocka_unit_test(test_os_read_agent_profile_success),
        #ifndef WIN32
        cmocka_unit_test(test_create_agent_remove_payload),
        cmocka_unit_test(test_create_sendsync_payload),
        cmocka_unit_test(test_parse_agent_remove_response),
        // Tests w_send_clustered_message
        cmocka_unit_test(test_w_send_clustered_message_connection_error),
        cmocka_unit_test(test_w_send_clustered_message_send_error),
        cmocka_unit_test(test_w_send_clustered_message_recv_cluster_error_detected),
        cmocka_unit_test(test_w_send_clustered_message_recv_error),
        cmocka_unit_test(test_w_send_clustered_message_recv_empty_message),
        cmocka_unit_test(test_w_send_clustered_message_recv_max_len),
        cmocka_unit_test(test_w_send_clustered_message_success),
        cmocka_unit_test(test_w_send_clustered_message_success_after_connection_error),
        cmocka_unit_test(test_w_send_clustered_message_success_after_send_error),
        cmocka_unit_test(test_w_send_clustered_message_success_after_cluster_error),
        cmocka_unit_test(test_w_send_clustered_message_success_after_recv_error),
        #endif
        // Tests getPrimaryIP
        cmocka_unit_test_setup(test_getPrimaryIP_ipv4_route, setup_getPrimaryIP),
        cmocka_unit_test_setup(test_getPrimaryIP_ipv6_route_when_no_ipv4_route, setup_getPrimaryIP),
#ifdef __linux__
        cmocka_unit_test_setup(test_getPrimaryIP_ipv6_source_preference_unsupported, setup_getPrimaryIP),
#endif
        cmocka_unit_test(test_getPrimaryIP_no_route),
        cmocka_unit_test(test_getPrimaryIP_no_socket),
        cmocka_unit_test(test_getPrimaryIP_getsockname_error),
        cmocka_unit_test(test_getPrimaryIP_unspecified_source),
        cmocka_unit_test(test_getPrimaryIP_ipv6_link_local_source),
        cmocka_unit_test(test_getPrimaryIP_family_mismatch),
        // Tests w_validate_group_name
        cmocka_unit_test(test_w_validate_group_name_valid_single),
        cmocka_unit_test(test_w_validate_group_name_valid_multi),
        cmocka_unit_test(test_w_validate_group_name_allowed_punctuation),
        cmocka_unit_test(test_w_validate_group_name_single_max_length),
        cmocka_unit_test(test_w_validate_group_name_multi_three_max_length),
        cmocka_unit_test(test_w_validate_group_name_empty),
        cmocka_unit_test(test_w_validate_group_name_single_too_large),
        cmocka_unit_test(test_w_validate_group_name_multigroup_too_large),
        cmocka_unit_test(test_w_validate_group_name_white_space),
        cmocka_unit_test(test_w_validate_group_name_white_space_before_oversized),
        cmocka_unit_test(test_w_validate_group_name_consecutive_commas),
        cmocka_unit_test(test_w_validate_group_name_only_commas_multi),
        cmocka_unit_test(test_w_validate_group_name_only_one_comma),
        cmocka_unit_test(test_w_validate_group_name_leading_trailing_comma),
        cmocka_unit_test(test_w_validate_group_name_invalid_char_single),
        cmocka_unit_test(test_w_validate_group_name_invalid_char_multi),
        cmocka_unit_test(test_w_validate_group_name_max_length_in_multigroup),
        // Oversized group in a multigroup: kept last so a sanitizer abort does not hide the cases above
        cmocka_unit_test(test_w_validate_group_name_oversized_null_response),
        cmocka_unit_test(test_w_validate_group_name_oversized_first),
        cmocka_unit_test(test_w_validate_group_name_oversized_middle),
        cmocka_unit_test(test_w_validate_group_name_oversized_last),
        cmocka_unit_test(test_w_validate_group_name_oversized_one_past_limit),
        cmocka_unit_test(test_w_validate_group_name_oversized_far_over_limit),
        cmocka_unit_test(test_w_validate_group_name_oversized_distinct_bytes),
        cmocka_unit_test(test_w_validate_group_name_oversized_near_multigroup_cap),
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
