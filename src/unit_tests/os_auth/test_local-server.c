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
#include <string.h>

#include "auth.h"
#include "shared.h"
#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/config/mconf-config_wrappers.h"
#include "../wrappers/wazuh/shared/validate_op_wrappers.h"
#include "../wrappers/posix/dirent_wrappers.h"
#include <dirent.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "sec.h"
#include "enrollment_token.h"
#include "enrollment_token_store.h"
#include "reenroll_verify.h"
#include "manager_task_op.h"
#include "../wrappers/wazuh/shared/wazuhdb_queries_op_wrappers.h"

#include "cJSON.h"

/* local_add_clustered() bridges a worker's local-socket "add" request to the master over the
 * cluster. It is declared (non-static) in auth.h and defined in local-server.c; these tests
 * exercise its three outcomes by mocking its only external dependency,
 * w_request_agent_add_clustered(). */

/* authd_lib (see os_auth/CMakeLists.txt) deliberately excludes main-server.c from the unit-test
 * library, since it owns main(). Linking any symbol out of local-server.c.o pulls in the whole
 * object file, including run_local_server()/local_add()/local_remove()/local_get() -- none of
 * which this suite calls -- and those reference globals that normally live in main-server.c.
 * Stub them here purely to satisfy the linker; their values are never exercised. */
volatile int write_pending = 0;
volatile int running = 0;
pthread_mutex_t mutex_keys = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t cond_pending = PTHREAD_COND_INITIALIZER;
void authd_sigblock(void) {}

// STATIC in local-server.c (empty under WAZUH_UNIT_TESTING): the token cases drive the protocol end to end.
char* local_dispatch(const char *input);

/* wraps */

int __wrap_w_request_agent_add_clustered(char *err_response,
                                         const char *name,
                                         const char *ip,
                                         __attribute__((unused)) const char *groups,
                                         __attribute__((unused)) const char *key_hash,
                                         char **id,
                                         char **key,
                                         char **reenroll_secret,
                                         authd_force_options_t *force_options,
                                         const char *agent_id,
                                         const char *token_id,
                                         const char *reenroll_kid,
                                         const char *reenroll_bearer,
                                         const char *source,
                                         int64_t deadline_ms,
                                         int *master_error_code) {
    check_expected(name);
    check_expected(ip);
    // NULL when the enrollment carried no token; the id text otherwise (#38993).
    check_expected(token_id);
    // NULL for a first enrollment; the agent id and its bearer, verbatim, for a re-enrollment (#38993).
    check_expected(reenroll_kid);
    check_expected(reenroll_bearer);
    // NULL for a local request; the agent's peer address when the request came from the network.
    check_expected(source);
    // 0 means "no deadline"; otherwise the re-enrollment deadline in epoch ms.
    check_expected(deadline_ms);

    // Mirrors local_add_clustered()'s contract: no caller-supplied id/key/force is ever
    // forwarded on a worker, and the master's re-enrollment secret is always asked for.
    assert_null(force_options);
    assert_null(agent_id);
    assert_non_null(reenroll_secret);

    int result = mock_type(int);

    if (result == 0) {
        const char *mock_id = mock_ptr_type(const char *);
        const char *mock_key = mock_ptr_type(const char *);
        // "" = a master that sent none (the real function os_strdup()s the empty buffer then).
        const char *mock_secret = mock_ptr_type(const char *);
        os_strdup(mock_id, *id);
        os_strdup(mock_key, *key);
        os_strdup(mock_secret, *reenroll_secret);
    } else {
        int code = mock_type(int);
        if (code > 0) {
            *master_error_code = code;
        }
        const char *message = mock_ptr_type(const char *);
        if (message) {
            strncpy(err_response, message, OS_SIZE_2048 - 1);
        }
    }

    return result;
}

// The C++ bridge over the shared verifier (test_reenroll_verify.c drives the real one): here only its
// verdict matters, and that the master hands it exactly the bearer, the agent id and the row's secret.
int __wrap_w_reenroll_verify(const char *bearer,
                             const char *agent_id,
                             const char *secret_hex,
                             __attribute__((unused)) long now,
                             __attribute__((unused)) int jwt_max_age,
                             __attribute__((unused)) int jwt_clock_skew) {
    check_expected(bearer);
    check_expected(agent_id);
    check_expected(secret_hex);
    return mock_type(int);
}

/* tests */

static void test_local_add_clustered_success(void **state) {
    (void) state;
    cJSON *response;
    cJSON *data;

    expect_any_always(__wrap__mdebug2, formatted_msg);
    // The dispatch line is debug, not info: any peer that reaches the worker's enrollment endpoints fires it.
    expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
    expect_string(__wrap_w_request_agent_add_clustered, name, "agent1");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "003");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");

    response = local_add_clustered("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, 0);
    assert_non_null(response);

    assert_int_equal(cJSON_GetObjectItem(response, "error")->valueint, 0);
    data = cJSON_GetObjectItem(response, "data");
    assert_non_null(data);
    assert_string_equal(cJSON_GetObjectItem(data, "id")->valuestring, "003");
    assert_string_equal(cJSON_GetObjectItem(data, "name")->valuestring, "agent1");
    assert_string_equal(cJSON_GetObjectItem(data, "ip")->valuestring, "any");
    assert_string_equal(cJSON_GetObjectItem(data, "key")->valuestring,
                        "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    // The master's re-enrollment secret (#38993) is handed through verbatim...
    assert_string_equal(cJSON_GetObjectItem(data, "reenroll_secret")->valuestring,
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    cJSON_Delete(response);

    // ...and a master that sent none (an older master) leaves the field out, as before.
    expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
    expect_string(__wrap_w_request_agent_add_clustered, name, "agent1");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "004");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, "");
    response = local_add_clustered("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, 0);
    assert_non_null(response);
    data = cJSON_GetObjectItem(response, "data");
    assert_string_equal(cJSON_GetObjectItem(data, "id")->valuestring, "004");
    assert_null(cJSON_GetObjectItem(data, "reenroll_secret"));
    cJSON_Delete(response);
}

static void test_local_add_clustered_business_rejection_preserves_master_code(void **state) {
    (void) state;
    cJSON *response;

    expect_any_always(__wrap__mdebug2, formatted_msg);
    expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
    // Business rejections forwarded by the master (9008 EDUPNAME here) log at warning, not error.
    expect_any_always(__wrap__mwarn, formatted_msg);
    expect_string(__wrap_w_request_agent_add_clustered, name, "agent1");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, -1);
    will_return(__wrap_w_request_agent_add_clustered, 9008);
    will_return(__wrap_w_request_agent_add_clustered, "ERROR: Duplicate name");

    response = local_add_clustered("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, 0);
    assert_non_null(response);

    // The master's own numeric code (9008, Duplicate name) must be surfaced verbatim --
    // not collapsed into the generic 9016 -- and the redundant "ERROR: " prefix stripped.
    assert_int_equal(cJSON_GetObjectItem(response, "error")->valueint, 9008);
    assert_string_equal(cJSON_GetObjectItem(response, "message")->valuestring, "Duplicate name");

    cJSON_Delete(response);
}

static void test_local_add_clustered_reenrollment_refusal_logs_at_debug(void **state) {
    (void) state;
    const int codes[] = { 9026, 9027, 9028, 9030 };
    const char *messages[] = {
        "ERROR: Unknown agent or no re-enrollment credential",
        "ERROR: Invalid re-enrollment credential",
        "ERROR: Re-enrollment credential outside the accepted time window",
        "ERROR: Re-enrollment already in progress",
    };

    expect_any_always(__wrap__mdebug2, formatted_msg);

    // The master's verdict on a re-enrollment bearer is logged at debug there, and the relay follows: one
    // line, at debug, and no warning (the parser's own line is the caller's to emit when it asks for the code).
    for (size_t i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        char expected[OS_SIZE_256];
        snprintf(expected, sizeof(expected), "Error %d: %s.", codes[i], messages[i] + 7);
        expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
        expect_string(__wrap__mdebug1, formatted_msg, expected);
        expect_string(__wrap_w_request_agent_add_clustered, name, "agent1");
        expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
        expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
        expect_string(__wrap_w_request_agent_add_clustered, reenroll_kid, "001");
        expect_string(__wrap_w_request_agent_add_clustered, reenroll_bearer, "bearer");
        expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
        expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
        will_return(__wrap_w_request_agent_add_clustered, -1);
        will_return(__wrap_w_request_agent_add_clustered, codes[i]);
        will_return(__wrap_w_request_agent_add_clustered, messages[i]);

        cJSON *response = local_add_clustered("agent1", "any", NULL, NULL, NULL, "001", "bearer", NULL, 0);
        assert_non_null(response);
        assert_int_equal(cJSON_GetObjectItem(response, "error")->valueint, codes[i]);
        assert_string_equal(cJSON_GetObjectItem(response, "message")->valuestring, messages[i] + 7);
        cJSON_Delete(response);
    }
}

/* The master's 9032 is relayed at throttled INFO, as the master logs it, not at one WARNING per
 * forwarded request: with the master's clock ahead, every forwarded request gets one. No _mwarn
 * expectation is set, so a warning fails the test. */
static void test_local_add_clustered_relays_master_deadline_discard_at_throttled_info(void **state) {
    (void) state;
    w_auth_client_rejection_log_reset();

    expect_any_always(__wrap__mdebug2, formatted_msg);

    const char *kids[] = { NULL, "001" };
    const char *bearers[] = { NULL, "bearer" };
    const char *lines[] = {
        "Enrollment of 'agent1' discarded by the master node: the deadline had already passed on its "
        "clock. If this repeats, check that the clocks of both nodes agree.",
        "Re-enrollment of agent '001' discarded by the master node: the deadline had already passed on "
        "its clock. If this repeats, check that the clocks of both nodes agree.",
    };

    // Each shape twice: the first is INFO, the second, inside the throttle window, debug.
    for (size_t i = 0; i < 4; i++) {
        const size_t shape = i / 2;
        expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
        if (i % 2 == 0) {
            expect_string(__wrap__minfo, formatted_msg, lines[shape]);
        } else {
            expect_string(__wrap__mdebug1, formatted_msg, lines[shape]);
        }
        expect_string(__wrap_w_request_agent_add_clustered, name, "agent1");
        expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
        expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
        if (kids[shape]) {
            expect_string(__wrap_w_request_agent_add_clustered, reenroll_kid, kids[shape]);
            expect_string(__wrap_w_request_agent_add_clustered, reenroll_bearer, bearers[shape]);
        } else {
            expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
            expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
        }
        expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
        expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
        will_return(__wrap_w_request_agent_add_clustered, -1);
        will_return(__wrap_w_request_agent_add_clustered, 9032);
        will_return(__wrap_w_request_agent_add_clustered, "ERROR: Enrollment deadline expired");

        cJSON *response = local_add_clustered("agent1", "any", NULL, NULL, NULL, kids[shape], bearers[shape], NULL, 0);
        assert_non_null(response);
        // The answer itself is unchanged: the master's code and message, prefix stripped.
        assert_int_equal(cJSON_GetObjectItem(response, "error")->valueint, 9032);
        assert_string_equal(cJSON_GetObjectItem(response, "message")->valuestring, "Enrollment deadline expired");
        cJSON_Delete(response);
    }

    w_auth_client_rejection_log_reset();
}

static void test_local_add_clustered_transport_failure_maps_to_9016(void **state) {
    (void) state;
    cJSON *response;

    expect_any_always(__wrap__mdebug2, formatted_msg);
    expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
    expect_any_always(__wrap__merror, formatted_msg);
    expect_string(__wrap_w_request_agent_add_clustered, name, "agent1");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, -2);
    will_return(__wrap_w_request_agent_add_clustered, 0); // master_error_code left untouched
    will_return(__wrap_w_request_agent_add_clustered, "ERROR: Cannot communicate with master");

    response = local_add_clustered("agent1", "any", NULL, NULL, NULL, NULL, NULL, NULL, 0);
    assert_non_null(response);

    // No well-formed business code came back -- transport failure and a malformed/unparseable
    // master response are indistinguishable from here, and both map to the new 9016.
    assert_int_equal(cJSON_GetObjectItem(response, "error")->valueint, 9016);
    assert_string_equal(cJSON_GetObjectItem(response, "message")->valuestring,
                        "Cannot communicate with master node");

    cJSON_Delete(response);
}

/* STATIC in local-server.c, visible here under WAZUH_UNIT_TESTING. Guards the one invariant every
 * caller must satisfy: the name has to survive a round trip through client.keys' line format. */
int is_storable_agent_name(const char *name);

/* A caller-supplied key that is not 64 lowercase hex chars is refused up front with 9019, before any
 * keystore lookup: stored as-is it would only fail later, on every request, as an unusable key. */
static void test_local_add_rejects_a_malformed_explicit_key(void **state) {
    (void) state;
    cJSON *response;

    expect_any_always(__wrap__mdebug2, formatted_msg);

    response = local_add(NULL, "agent1", "any", NULL, "2b7e151628aed2a6abf7158809cf4f3c", NULL, &config.force_options, NULL);
    assert_non_null(response);
    assert_int_equal(cJSON_GetObjectItem(response, "error")->valueint, 9019);
    assert_string_equal(cJSON_GetObjectItem(response, "message")->valuestring, "Invalid agent key");
    cJSON_Delete(response);

    response = local_add(NULL, "agent1", "any", NULL,
                         "0030557A9FC4E90E33587DA2C7EC11365B80A5CAEF14395E83A8CDF2173C61FF", NULL, &config.force_options, NULL);
    assert_non_null(response);
    assert_int_equal(cJSON_GetObjectItem(response, "error")->valueint, 9019);
    cJSON_Delete(response);
}

/* A caller-supplied id above AGENT_INSERT_ID_MAX, or equal to 0, is refused up front with 9020,
 * before any keystore lookup: the seven-digit cap keeps the automatic ids that follow an insertion
 * within the eight digits agents accept */
static void test_local_add_rejects_an_out_of_range_or_reserved_id(void **state) {
    (void) state;
    cJSON *response;
    const char *invalid_ids[] = {"10000000", "99999999", "2147483647", "2147483648", "4294967296", "0", "000", "abc"};
    unsigned int keysize = keys.keysize;
    int id_counter = keys.id_counter;
    size_t i;

    expect_any_always(__wrap__mdebug2, formatted_msg);

    for (i = 0; i < sizeof(invalid_ids) / sizeof(invalid_ids[0]); i++) {
        response = local_add(invalid_ids[i], "agent1", "any", NULL, NULL, NULL, &config.force_options, NULL);
        assert_non_null(response);
        assert_int_equal(cJSON_GetObjectItem(response, "error")->valueint, 9020);
        assert_string_equal(cJSON_GetObjectItem(response, "message")->valuestring, "Invalid agent ID");
        cJSON_Delete(response);
    }
    assert_int_equal(keys.keysize, keysize);
    assert_int_equal(keys.id_counter, id_counter);
}

static void test_storable_agent_name_accepts_ordinary_names(void **state) {
    (void) state;

    assert_int_equal(is_storable_agent_name("agent1"), 1);
    assert_int_equal(is_storable_agent_name("web-01.example.com"), 1);
    assert_int_equal(is_storable_agent_name("host_name.2"), 1);
}

static void test_storable_agent_name_accepts_names_os_isvalidname_rejects(void **state) {
    (void) state;

    /* The point of not reusing OS_IsValidName(): the API's contract is `^[\w\-.%]+$` with no
     * minimum length, so these have always been accepted here and corrupt nothing. */
    assert_int_equal(is_storable_agent_name("a"), 1);          // single character
    assert_int_equal(is_storable_agent_name("100%cpu"), 1);    // '%' is outside OS_IsValidName()
    assert_int_equal(is_storable_agent_name(".hidden"), 1);    // leading '.'
}

static void test_storable_agent_name_rejects_whitespace_and_control_bytes(void **state) {
    (void) state;

    /* client.keys is whitespace-delimited: any of these splits the name into extra fields and
     * shifts every later column, leaving the agent with a bogus IP and an undecodable key. */
    assert_int_equal(is_storable_agent_name("web 01"), 0);
    assert_int_equal(is_storable_agent_name("web\t01"), 0);
    assert_int_equal(is_storable_agent_name("web\n01"), 0);
    assert_int_equal(is_storable_agent_name("web\r01"), 0);
    assert_int_equal(is_storable_agent_name("web\x01" "01"), 0);
    assert_int_equal(is_storable_agent_name("web\x7f" "01"), 0);
    assert_int_equal(is_storable_agent_name(" leading"), 0);
    assert_int_equal(is_storable_agent_name("trailing "), 0);
}

static void test_storable_agent_name_rejects_removed_entry_markers(void **state) {
    (void) state;

    /* A leading '#'/'!' is the removed-entry marker: readers skip the line, dropping the agent. */
    assert_int_equal(is_storable_agent_name("#agent"), 0);
    assert_int_equal(is_storable_agent_name("!agent"), 0);

    /* Only in the FIRST position -- these are storable. */
    assert_int_equal(is_storable_agent_name("agent#1"), 1);
    assert_int_equal(is_storable_agent_name("agent!1"), 1);
}

static void test_storable_agent_name_rejects_empty_and_overlong(void **state) {
    (void) state;
    char overlong[130];
    char at_limit[129];

    assert_int_equal(is_storable_agent_name(NULL), 0);
    assert_int_equal(is_storable_agent_name(""), 0);

    memset(at_limit, 'a', 128);
    at_limit[128] = '\0';
    assert_int_equal(is_storable_agent_name(at_limit), 1); // exactly 128 is allowed

    memset(overlong, 'a', 129);
    overlong[129] = '\0';
    assert_int_equal(is_storable_agent_name(overlong), 0);
}

/* STATIC in local-server.c, visible here under WAZUH_UNIT_TESTING. Keeps a non-string JSON value
 * (valuestring is NULL for those) from becoming a NULL deref in the dispatcher. */
int get_optional_string_arg(cJSON *arguments, const char *key, char **out);

static void test_optional_string_arg_absent_or_null_means_not_supplied(void **state) {
    (void) state;
    cJSON *arguments = cJSON_Parse("{\"other\": \"x\", \"key\": null}");
    char *out = (char *)0x1; // poisoned: the function must always write *out

    assert_non_null(arguments);

    assert_int_equal(get_optional_string_arg(arguments, "missing", &out), 0);
    assert_null(out);

    out = (char *)0x1;
    /* Explicit null is how a client spells "unset": absent, not a type error. */
    assert_int_equal(get_optional_string_arg(arguments, "key", &out), 0);
    assert_null(out);

    cJSON_Delete(arguments);
}

static void test_optional_string_arg_returns_string_values(void **state) {
    (void) state;
    cJSON *arguments = cJSON_Parse("{\"id\": \"003\", \"empty\": \"\"}");
    char *out = NULL;

    assert_non_null(arguments);

    assert_int_equal(get_optional_string_arg(arguments, "id", &out), 0);
    assert_string_equal(out, "003");

    assert_int_equal(get_optional_string_arg(arguments, "empty", &out), 0);
    assert_string_equal(out, "");

    cJSON_Delete(arguments);
}

static void test_optional_string_arg_rejects_non_string_types(void **state) {
    (void) state;
    cJSON *arguments = cJSON_Parse("{\"n\": 5, \"b\": true, \"o\": {}, \"a\": []}");
    char *out = NULL;

    assert_non_null(arguments);

    /* Each leaves valuestring NULL. Rejecting rather than treating them as absent matters most for
     * "id"/"key", where dropping a malformed value would add a different agent and report success. */
    assert_int_equal(get_optional_string_arg(arguments, "n", &out), -1);
    assert_null(out);
    assert_int_equal(get_optional_string_arg(arguments, "b", &out), -1);
    assert_null(out);
    assert_int_equal(get_optional_string_arg(arguments, "o", &out), -1);
    assert_null(out);
    assert_int_equal(get_optional_string_arg(arguments, "a", &out), -1);
    assert_null(out);

    cJSON_Delete(arguments);
}


// ---------------------------------------------------------------- enrollment tokens (#38993)
//
// The store and the X509 checks run for real on files under a private temporary directory (the
// same way test_purge_journal.c drives the deletion journal); only the `remote` section of the
// configuration is handed in through __wrap_w_mconf_section, pointing at those files. Certificates
// are the frozen E4 fixtures: the CA whose SPKI pin is 6091dc36...0aa2, the leaf it signed for
// `wazuh-1` (SAN 127.0.0.1, wazuh-manager, localhost, host.docker.internal, wazuh-1) and a
// self-signed certificate that only names loopback.

static const char CA_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDSzCCAjOgAwIBAgIUJP7/SAPLSdxLbWKDzjDp88k4AAAwDQYJKoZIhvcNAQEL\n"
    "BQAwNTEOMAwGA1UECwwFV2F6dWgxDjAMBgNVBAoMBVdhenVoMRMwEQYDVQQHDApD\n"
    "YWxpZm9ybmlhMB4XDTI2MDQxNDEzNTAzN1oXDTM2MDQxMTEzNTAzN1owNTEOMAwG\n"
    "A1UECwwFV2F6dWgxDjAMBgNVBAoMBVdhenVoMRMwEQYDVQQHDApDYWxpZm9ybmlh\n"
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtQFyQMfZg9BkCde6Sa6O\n"
    "8834rzeI81clYfEuDjflnwUTyp6BwHZTZ4F/cOBchKt2ZtnNR7Vx2wU5muDdF1QR\n"
    "xnzDEV3vqETcGN7dxarYQtNCuvi/V0Zm0rme9Q9tW8u4iVwhva/jB5VJuDxlREfH\n"
    "RL9pcjf9Dmvr1A9QRBgN0gsofAPri6gi8fLOfqddyNhLDHVd4BhYvB4wgxN5gXs/\n"
    "KOCPGBhIuBb7BbdZDXMm+1PrBebZ1PgL1NEN4dtLQEq7/JXsJpeh8HGsH+WA91V7\n"
    "HRI6O2nsT7YEiw4lGK/DfNroPrQ+G5Qq+Ouy5Z+8NnWV/WJu6tsv2TtqVCNG2Ift\n"
    "vwIDAQABo1MwUTAdBgNVHQ4EFgQU2CaFfHEP1s0zMeo5QL/yLQl69EAwHwYDVR0j\n"
    "BBgwFoAU2CaFfHEP1s0zMeo5QL/yLQl69EAwDwYDVR0TAQH/BAUwAwEB/zANBgkq\n"
    "hkiG9w0BAQsFAAOCAQEAW2F0iQS92w4Q1im3ijS9qg2rnLuzrFeLkbhDNc1P4UIR\n"
    "Wst/FKUV0MsYBvbotf2gNWSZEsKqDV5kYB4Ad1RUFIJGq0HEnrLEIgXZDgUkHaLQ\n"
    "2FXSWDbq4Q3tROB2SiXk61Md6HOvfgT4/MYx/IoZB3fE8pP0vINA/TPw6WZsbz+K\n"
    "93PEjHaMASUlUoowImFgV4uxzgfVWYWcUwi+IUehMqBgU3apvZ1ntUgw8CZTR7BQ\n"
    "E3f6uPqaFJnQg2NZpc0bST6iF/bwKemDhdtd0pwgTivB3RrgSDjBqcR0DGTCKydU\n"
    "gifB+SqxOI0UFNS5zvIQzUTRxMVDcdnB4NnkcZ/CBQ==\n"
    "-----END CERTIFICATE-----\n";

static const char LEAF_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIID2DCCAsCgAwIBAgIUQcNO9z95jw8UN2qvaK01c2ct7b0wDQYJKoZIhvcNAQEL\n"
    "BQAwNTEOMAwGA1UECwwFV2F6dWgxDjAMBgNVBAoMBVdhenVoMRMwEQYDVQQHDApD\n"
    "YWxpZm9ybmlhMB4XDTI2MDkwNzIzMDgyMloXDTM2MDkwNDIzMDgyMlowVDELMAkG\n"
    "A1UEBhMCVVMxEzARBgNVBAcMCkNhbGlmb3JuaWExDjAMBgNVBAoMBVdhenVoMQ4w\n"
    "DAYDVQQLDAVXYXp1aDEQMA4GA1UEAwwHd2F6dWgtMTCCASIwDQYJKoZIhvcNAQEB\n"
    "BQADggEPADCCAQoCggEBAMvfNwpc9p1Jle9xYGqevBKluw8mM2zMJTsCuIFTLkPF\n"
    "dPs+LJTPLsALsVq7up0CZidtjliywLumwzC+oKWp1nPC6UoQb6M5jvtl0VuVHvKB\n"
    "j1jSGRej886pggeytBdPO6Cp2todUtLvHM+uwseb4qtyjEQutk6CbEaFpkngGsCB\n"
    "/NZ4kOL1GQhnq2raT3B/AlsW8RN26iJikBhrHRaqqqGLRFa7XYj39wjPtx2Urs4p\n"
    "qkQNSgR+xtDYCkNX5PHdzKiMmdWwoLZIwPxMG3RSB0ixEUQO8DFtOKvk4WHoeKoU\n"
    "3wxkAhofWJbM2S5HbVOH9cnewyzNmvWxBJYG8aI2qo0CAwEAAaOBwDCBvTAfBgNV\n"
    "HSMEGDAWgBTYJoV8cQ/WzTMx6jlAv/ItCXr0QDAdBgNVHQ4EFgQU8hFY3dAJ/GsP\n"
    "PKyzLSDkb51VonkwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBaAwEwYDVR0l\n"
    "BAwwCgYIKwYBBQUHAwEwSAYDVR0RBEEwP4cEfwAAAYINd2F6dWgtbWFuYWdlcoIJ\n"
    "bG9jYWxob3N0ghRob3N0LmRvY2tlci5pbnRlcm5hbIIHd2F6dWgtMTANBgkqhkiG\n"
    "9w0BAQsFAAOCAQEAWv+qe+VgCsESlg8ubbx7Ftzci0Wco8x399OLanQuKvp8560k\n"
    "nf0T5+kghdj6KxRshgTmVXgEpd1G9tiVFk2z2phy90LGgat2HYwzaIfzuA7DqbyM\n"
    "v5DNnF7UcqhRC5WOL3XDb2zWQMfYScyvUAF58B1MEFPATkdi6zN6/0yroX9B6SLe\n"
    "iPTDEB8jFG9R6qtMYftP+7ZOacKo0Fy0rRdhlQZNl1i5gunUWrpD2w+9EYfYDrXn\n"
    "MykvRq++INuyYbizQMFYSHiYmjpm7XJwlgH1F8p5YxxSs0RagtH0ZERlC8yv7NEK\n"
    "cdIcE8DrGEViL31/r8a6SCRb1c8Tdi7ukLQCXg==\n"
    "-----END CERTIFICATE-----\n";

static const char LOOPBACK_PEM[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDQDCCAiigAwIBAgIUThyXoTqzjTsSr+M69T0+JScLXu8wDQYJKoZIhvcNAQEL\n"
    "BQAwGDEWMBQGA1UEAwwNbG9vcGJhY2stb25seTAeFw0yNjA5MDgwMjI0MzJaFw0z\n"
    "NjA5MDUwMjI0MzJaMBgxFjAUBgNVBAMMDWxvb3BiYWNrLW9ubHkwggEiMA0GCSqG\n"
    "SIb3DQEBAQUAA4IBDwAwggEKAoIBAQDq+eTb7H0adqFTdCDrNvie0ev96Lyp8Ylq\n"
    "dJ2Z4XsVxuwktn2HiSjwVyHy5VSaXwMcgv2Rruvi6e5Qd8vohic9+n134KKOmdF2\n"
    "yC3WwACxncNJ7NFHnAwhxJ/Rr/v0pjzKPwlL0p4HvdlpU44C3jH9FMeO0hpWnmhd\n"
    "9Kkdu3ddBl7EelF3Ci4JssrDfJNZeCVlmA5fvSZm4K8OGVlZ1ey8pLsvYyiUnDEp\n"
    "Y0/9ycSnK8Qq2Wd8S4OREozjOBIyvtjEtboFGZ0ZqaNeL08bRJVAX1iN95bfMxps\n"
    "PG4ZFYe30CGnDcmJwequYqISProAdzOh7qu0paABUqPYIDgsiY4dAgMBAAGjgYEw\n"
    "fzAdBgNVHQ4EFgQUOhrcgGqECnVp3LH1+Lwio2kaySQwHwYDVR0jBBgwFoAUOhrc\n"
    "gGqECnVp3LH1+Lwio2kaySQwDwYDVR0TAQH/BAUwAwEB/zAsBgNVHREEJTAjggls\n"
    "b2NhbGhvc3SHBH8AAAGHEAAAAAAAAAAAAAAAAAAAAAEwDQYJKoZIhvcNAQELBQAD\n"
    "ggEBADvvvKOjfrZLUneG7igz8rZgKa8a0+TxUYDr/3524zX+tlalDpB9JAhicYe+\n"
    "gfm47kKn91UM07MT0X25iln5EfYA2gCWTF/4OTr+L+6ISIQDhbgxh5FmPworp7tT\n"
    "eDP5CDhsutAzbTCsnEZw9pa/E2QK6CkgIwipWEnKwit0VaXVr/y+M0d6szbPBuS9\n"
    "sMgW5tGQkTdhnsnrrOwuTrGjwqyJa25zM+a53gRi0C07h/2b+5a4oguqAQT0BkHN\n"
    "T5quif12xKlcTs7Mlp/MpPgf4JNyiA6SVgeHqN2PFzph62mm+UIlEh8LX9MZlubo\n"
    "suHg+PvT3ygd27X96wMZ11OhRYI=\n"
    "-----END CERTIFICATE-----\n";

#define TOKEN_PIN_HEX "6091dc3665ed5e833c8d945f93ebbf14b37020ccee77334e4497ac2ef3590aa2"
#define TOKENS_FILE "etc/enrollment_tokens.json"
#define IDENTITY_JOURNAL_PATH "queue/authd/pending-identities"
#define LEAF_FILE "etc/certs/remoted.pem"
#define CA_FILE "etc/certs/root-ca.pem"
#define LOOPBACK_FILE "etc/certs/loopback.pem"

// The writer queue a successful add appends to: its tail pointers are initialised in main(), which
// authd_lib does not carry (README §Layout), so the fixture does it, like test_auth_add.c.
extern struct keynode *queue_insert;
extern struct keynode *queue_remove;
extern struct keynode * volatile *insert_tail;
extern struct keynode * volatile *remove_tail;

static void free_keynode_queue(struct keynode **queue) {
    struct keynode *node = *queue;
    while (node) {
        struct keynode *next = node->next;
        free(node->id);
        free(node->name);
        free(node->ip);
        free(node->raw_key);
        free(node->group);
        free(node->reenroll_secret);
        free(node);
        node = next;
    }
    *queue = NULL;
}

static char token_env_dir[] = "/tmp/authd_tokens_XXXXXX";
static char token_env_cwd[4096];

static void write_file(const char *path, const char *text) {
    FILE *fp = fopen(path, "w");
    assert_non_null(fp);
    assert_true(fputs(text, fp) >= 0);
    assert_int_equal(fclose(fp), 0);
}

static void token_keys_init(void) {
    keys.keytree_id = rbtree_init();
    keys.keytree_ip = rbtree_init();
    keys.keytree_sock = rbtree_init();
    assert_non_null(keys.keytree_id);
    assert_non_null(keys.keytree_ip);
    assert_non_null(keys.keytree_sock);
    os_calloc(1, sizeof(keyentry *), keys.keyentries);
    keys.keysize = 0;
    keys.id_counter = 0;
    keys.flags.key_mode = W_RAW_KEY;
    keys.flags.save_removed = 0;
    os_calloc(1, sizeof(keyentry), keys.keyentries[keys.keysize]);
    w_mutex_init(&keys.keyentries[keys.keysize]->mutex, NULL);
}

static int setup_token_env(void **state) {
    (void)state;
    assert_non_null(getcwd(token_env_cwd, sizeof(token_env_cwd)));
    assert_non_null(mkdtemp(token_env_dir));
    assert_int_equal(chdir(token_env_dir), 0);
    assert_int_equal(mkdir("etc", 0770), 0);
    assert_int_equal(mkdir("etc/certs", 0770), 0);
    // Every add and every rotation journals its credential before answering (issue #39078, H03),
    // so without this directory the whole suite would answer 9031.
    assert_int_equal(mkdir("queue", 0770), 0);
    assert_int_equal(mkdir("queue/authd", 0750), 0);
    identity_journal_init(IDENTITY_JOURNAL_PATH);
    write_file(LEAF_FILE, LEAF_PEM);
    write_file(CA_FILE, CA_PEM);
    write_file(LOOPBACK_FILE, LOOPBACK_PEM);
    token_keys_init();
    queue_insert = NULL;
    queue_remove = NULL;
    insert_tail = &queue_insert;
    remove_tail = &queue_remove;
    config.worker_node = FALSE;
    config.max_agents = 0;
    // An empty, valid store on disk from the start: every later write rewrites an existing file
    // (TempFile() logs FSTAT_ERROR at debug level when the target does not exist yet) and the one
    // load log is consumed right here, so the cases only declare what their own paths emit.
    write_file(TOKENS_FILE, "{\"version\":1,\"tokens\":[]}\n");
    etoken_store_init(TOKENS_FILE);
    expect_any(__wrap__mdebug1, formatted_msg);
    assert_int_equal(etoken_store_load(), 0);
    return 0;
}

static int teardown_token_env(void **state) {
    (void)state;
    etoken_store_free();
    OS_FreeKeys(&keys);
    free_keynode_queue(&queue_insert);
    free_keynode_queue(&queue_remove);
    insert_tail = &queue_insert;
    remove_tail = &queue_remove;
    identity_journal_init(NULL);
    unlink(IDENTITY_JOURNAL_PATH);
    rmdir("queue/authd");
    rmdir("queue");
    unlink(TOKENS_FILE);
    unlink(LEAF_FILE);
    unlink(CA_FILE);
    unlink(LOOPBACK_FILE);
    rmdir("etc/certs");
    rmdir("etc");
    assert_int_equal(chdir(token_env_cwd), 0);
    rmdir(token_env_dir);
    return 0;
}

// Every log line the code under test emits must be declared (see the README §Tests), and an
// "always" expectation that is never reached fails the case too, so each case declares exactly
// the severities its paths emit -- the wording is not what these cases pin. Sources: a mint logs
// minfo; a 9025 refusal mwarn (plus mint_prepare's mwarn for an IP address); every `goto fail`
// in local_dispatch() merror; the store logs mdebug2 on a consumed/released use and mdebug1 on
// a refused one or an unknown id; local_add() logs mdebug2 and minfo.
/* Deadlines well clear of any real clock reading, so these cases never race it. */
#define PAST_DEADLINE_MS   1760000000000LL  /* October 2025 */
#define FUTURE_DEADLINE_MS 4000000000000LL  /* year 2096 */

#define EXPECT_LOG_DEBUG1() expect_any_always(__wrap__mdebug1, formatted_msg)
#define EXPECT_LOG_DEBUG2() expect_any_always(__wrap__mdebug2, formatted_msg)
#define EXPECT_LOG_INFO()   expect_any_always(__wrap__minfo, formatted_msg)
#define EXPECT_LOG_WARN()   expect_any_always(__wrap__mwarn, formatted_msg)
#define EXPECT_LOG_ERROR()  expect_any_always(__wrap__merror, formatted_msg)

// The `remote` section the mint reads: one fresh object per call, the mint owns and frees it.
static void expect_remote(const char *cert, const char *ca, int port, const char *prefix) {
    cJSON *remote = cJSON_CreateObject();
    cJSON *https = cJSON_AddObjectToObject(remote, "https");
    cJSON_AddNumberToObject(https, "port", port);
    cJSON_AddStringToObject(https, "global_prefix", prefix);
    cJSON_AddStringToObject(https, "certificate", cert);
    cJSON_AddStringToObject(https, "ca_certificate", ca);
    expect_string(__wrap_w_mconf_section, section, "remote");
    will_return(__wrap_w_mconf_section, remote);
}

static void expect_default_remote(void) {
    expect_remote(LEAF_FILE, CA_FILE, 1517, "/wazuh-manager/");
}

static cJSON *dispatch(const char *request) {
    // Client rejections are throttled per reason across the process: every request starts from a quiet
    // log, so a refusal logs at the level its test expects rather than at debug as a repeat.
    w_auth_client_rejection_log_reset();
    char *output = local_dispatch(request);
    assert_non_null(output);
    cJSON *response = cJSON_Parse(output);
    free(output);
    assert_non_null(response);
    return response;
}

static int response_error(cJSON *response) {
    cJSON *error = cJSON_GetObjectItem(response, "error");
    assert_true(cJSON_IsNumber(error));
    return error->valueint;
}

static const char *response_message(cJSON *response) {
    cJSON *message = cJSON_GetObjectItem(response, "message");
    assert_true(cJSON_IsString(message));
    return message->valuestring;
}

static const char *data_string(cJSON *response, const char *key) {
    cJSON *item = cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), key);
    assert_true(cJSON_IsString(item));
    return item->valuestring;
}

// Mints with the default listener and returns the response (error 0 asserted).
static cJSON *mint(const char *arguments_json) {
    char request[2048];
    snprintf(request, sizeof(request), "{\"function\":\"token_create\",\"arguments\":%s}", arguments_json);
    expect_default_remote();
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    return response;
}

static unsigned int uses_on_disk(const char *id) {
    cJSON *file = json_fread(TOKENS_FILE, 0);
    assert_non_null(file);
    cJSON *tokens = cJSON_GetObjectItem(file, "tokens");
    cJSON *token = NULL;
    unsigned int uses = UINT_MAX;
    cJSON_ArrayForEach(token, tokens) {
        cJSON *item = cJSON_GetObjectItem(token, "id");
        if (cJSON_IsString(item) && strcmp(item->valuestring, id) == 0) {
            uses = (unsigned int)cJSON_GetObjectItem(token, "uses")->valueint;
        }
    }
    cJSON_Delete(file);
    assert_int_not_equal(uses, UINT_MAX);
    return uses;
}

static void test_token_create_ok(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    time_t before = time(NULL);
    cJSON *response = mint("{\"address\":\"wazuh-1\",\"description\":\"ci\"}");

    assert_string_equal(data_string(response, "adr"), "wazuh-1");
    assert_string_equal(data_string(response, "pin_hex"), TOKEN_PIN_HEX);
    assert_int_equal(strlen(data_string(response, "id")), ETOKEN_ID_CHARS);
    cJSON *expires = cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "expires");
    assert_true(cJSON_IsNumber(expires));
    assert_in_range((long)expires->valuedouble, (long)before + ETOKEN_DEFAULT_TTL, (long)before + ETOKEN_DEFAULT_TTL + 5);

    // The token text is the E4 codec's: adr, pin and id||secret round-trip.
    w_etoken_t token;
    assert_int_equal(w_etoken_decode(data_string(response, "token"), &token), ETOKEN_OK);
    assert_string_equal(token.adr, "wazuh-1");
    assert_true(token.has_pin);
    assert_true(token.has_key);
    char pin_hex[65];
    for (int i = 0; i < 32; i++) {
        snprintf(pin_hex + 2 * i, 3, "%02x", token.pin[i]);
    }
    assert_string_equal(pin_hex, TOKEN_PIN_HEX);
    char *id_b64 = w_b64url_encode(token.id, W_ETOKEN_ID_BYTES);
    assert_string_equal(id_b64, data_string(response, "id"));
    free(id_b64);
    w_etoken_free(&token);
    assert_int_equal(uses_on_disk(data_string(response, "id")), 0);
    cJSON_Delete(response);
}

static void test_token_create_refusals_9025(void **state) {
    (void)state;
    EXPECT_LOG_WARN();
    int before = etoken_store_count();
    struct {
        const char *cert;
        const char *ca;
        const char *address;
        const char *detail;
    } cases[] = {
        {LEAF_FILE, CA_FILE, "evil", "SAN"},
        {LOOPBACK_FILE, CA_FILE, "localhost", "loopback"},
        {LEAF_FILE, LOOPBACK_FILE, "wazuh-1", "does not sign"},
        {LEAF_FILE, "etc/certs/missing-ca.pem", "wazuh-1", "ca_certificate"},
        {"etc/certs/missing-leaf.pem", CA_FILE, "wazuh-1", "listener certificate"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char request[512];
        snprintf(request, sizeof(request), "{\"function\":\"token_create\",\"arguments\":{\"address\":\"%s\"}}", cases[i].address);
        expect_remote(cases[i].cert, cases[i].ca, 1517, "/wazuh-manager/");
        cJSON *response = dispatch(request);
        assert_int_equal(response_error(response), 9025);
        cJSON *message = cJSON_GetObjectItem(response, "message");
        assert_true(cJSON_IsString(message));
        assert_non_null(strstr(message->valuestring, "Enrollment token refused: "));
        assert_non_null(strstr(message->valuestring, cases[i].detail));
        cJSON_Delete(response);
    }
    // Nothing was minted and the store was not touched.
    assert_int_equal(etoken_store_count(), before);
}

static void test_token_create_ip_warns_and_overrides(void **state) {
    (void)state;
    EXPECT_LOG_WARN();
    EXPECT_LOG_INFO();
    cJSON *response = mint("{\"address\":\"127.0.0.1\",\"port\":8443,\"prefix\":\"gw\"}");
    assert_string_equal(data_string(response, "adr"), "127.0.0.1:8443/gw");
    cJSON_Delete(response);

    // The configured prefix and port are what the mint writes when the caller gives none: a
    // manager serving no prefix yields the explicit "host/" form, the default port is dropped.
    expect_remote(LEAF_FILE, CA_FILE, 1517, "/");
    response = dispatch("{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\"}}");
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "adr"), "wazuh-1/");
    cJSON_Delete(response);
}

static void test_token_create_embed_ca_no_credential(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    cJSON *response = mint("{\"address\":\"wazuh-1\",\"embed_ca\":true,\"no_credential\":true,\"max_uses\":7}");
    assert_null(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "pin_hex"));

    w_etoken_t token;
    assert_int_equal(w_etoken_decode(data_string(response, "token"), &token), ETOKEN_OK);
    assert_false(token.has_pin);
    assert_false(token.has_key);
    assert_non_null(token.ca_pem);
    // The certificate, re-serialized from the parsed object rather than copied out of the file.
    // Byte-identical here because the fixture's file IS just that certificate.
    assert_string_equal(token.ca_pem, CA_PEM);
    w_etoken_free(&token);
    cJSON_Delete(response);
}

static void test_token_create_embed_ca_never_carries_a_private_key(void **state) {
    (void)state;
    EXPECT_LOG_INFO();

    // The misprovisioned input of issue #39078 (H01): the CA and its private key in one file. What
    // the operator asked to embed is the trust anchor, and that is all that may travel.
    char *combined = NULL;
    os_calloc(strlen(CA_PEM) + 128, sizeof(char), combined);
    strcpy(combined, CA_PEM);
    strcat(combined, "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQ==\n-----END PRIVATE KEY-----\n");
    write_file(CA_FILE, combined);

    cJSON *response = mint("{\"address\":\"wazuh-1\",\"embed_ca\":true}");
    assert_int_equal(response_error(response), 0);

    w_etoken_t token;
    assert_int_equal(w_etoken_decode(data_string(response, "token"), &token), ETOKEN_OK);
    assert_non_null(token.ca_pem);
    assert_non_null(strstr(token.ca_pem, "BEGIN CERTIFICATE"));
    assert_null(strstr(token.ca_pem, "PRIVATE KEY"));
    w_etoken_free(&token);
    cJSON_Delete(response);

    write_file(CA_FILE, CA_PEM);
    os_free(combined);
}

static void test_token_create_embed_ca_accepts_a_bundle_signed_by_its_second_certificate(void **state) {
    (void)state;
    EXPECT_LOG_INFO();

    // A bundle whose signer is NOT the first certificate. Reading only the first one -- what
    // w_x509_load_pem() does -- refused this mint with "ca does not sign the listener certificate".
    char *bundle = NULL;
    os_calloc(strlen(LOOPBACK_PEM) + strlen(CA_PEM) + 1, sizeof(char), bundle);
    strcpy(bundle, LOOPBACK_PEM);
    strcat(bundle, CA_PEM);
    write_file(CA_FILE, bundle);

    cJSON *response = mint("{\"address\":\"wazuh-1\",\"embed_ca\":true}");
    assert_int_equal(response_error(response), 0);

    w_etoken_t token;
    assert_int_equal(w_etoken_decode(data_string(response, "token"), &token), ETOKEN_OK);
    assert_non_null(token.ca_pem);
    assert_non_null(strstr(token.ca_pem, "BEGIN CERTIFICATE"));
    w_etoken_free(&token);
    cJSON_Delete(response);

    write_file(CA_FILE, CA_PEM);
    os_free(bundle);
}

static void test_token_create_embed_ca_refuses_a_bundle_too_large_to_embed(void **state) {
    (void)state;
    EXPECT_LOG_WARN();
    int before = etoken_store_count();

    // A bundle past the 64 KiB ceiling: the operator's file is what is wrong, so the answer is the
    // 9025 refusal with the reason -- not a 9001 "Internal error" blaming the manager.
    size_t copies = (64 * 1024) / strlen(CA_PEM) + 2;
    char *bundle = NULL;
    os_calloc(copies * strlen(CA_PEM) + 1, sizeof(char), bundle);
    for (size_t i = 0; i < copies; i++) {
        strcat(bundle, CA_PEM);
    }
    write_file(CA_FILE, bundle);

    expect_default_remote();
    cJSON *response = dispatch("{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"embed_ca\":true}}");
    assert_int_equal(response_error(response), 9025);
    cJSON *message = cJSON_GetObjectItem(response, "message");
    assert_true(cJSON_IsString(message));
    assert_non_null(strstr(message->valuestring, "Enrollment token refused: "));
    assert_non_null(strstr(message->valuestring, "too large to embed"));
    cJSON_Delete(response);
    assert_int_equal(etoken_store_count(), before);

    write_file(CA_FILE, CA_PEM);
    os_free(bundle);
}

static void test_token_create_bad_arguments(void **state) {
    (void)state;
    EXPECT_LOG_INFO(); // caller-fault refusals log at INFO
    // No address: 9004 No such argument. A wrongly typed optional: 9002 Parsing JSON input.
    cJSON *response = dispatch("{\"function\":\"token_create\",\"arguments\":{\"ttl\":60}}");
    assert_int_equal(response_error(response), 9004);
    cJSON_Delete(response);
    response = dispatch("{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"port\":\"8443\"}}");
    assert_int_equal(response_error(response), 9002);
    cJSON_Delete(response);
    response = dispatch("{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"embed_ca\":\"yes\"}}");
    assert_int_equal(response_error(response), 9002);
    cJSON_Delete(response);
    response = dispatch("{\"function\":\"token_create\"}");
    assert_int_equal(response_error(response), 9004);
    cJSON_Delete(response);
}

// A refusal of the REQUEST, decided before a certificate is opened -- which is why none of these
// cases declares a `remote` section: expect_remote() sets a cmocka expectation, and one that went
// unused would fail the case. That is the assertion, not an omission.
static void test_token_create_refuses_a_lifetime_out_of_range(void **state) {
    (void)state;
    EXPECT_LOG_WARN();
    // The last case below is refused by the JSON layer instead, a caller fault logged at INFO.
    EXPECT_LOG_INFO();
    int before = etoken_store_count();
    // 9223372036854774784 is the nearest double below 2^63: it passes get_optional_long_arg()'s
    // `> (double)LONG_MAX` check and converts to a long exactly, so `now + ttl` wrapped into a
    // negative expiry the store's own loader refuses -- and the mint answered SUCCESS.
    const char *out_of_range[] = {
        "9223372036854774784",
        "315360001",  // one second above the cap
    };

    for (size_t i = 0; i < sizeof(out_of_range) / sizeof(out_of_range[0]); i++) {
        char request[256];
        snprintf(request, sizeof(request),
                 "{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"ttl\":%s}}",
                 out_of_range[i]);
        cJSON *response = dispatch(request);
        assert_int_equal(response_error(response), 9025);
        cJSON *message = cJSON_GetObjectItem(response, "message");
        assert_true(cJSON_IsString(message));
        assert_non_null(strstr(message->valuestring, "ttl must be between"));
        cJSON_Delete(response);
    }

    // Above what a long can even hold, the JSON layer answers first: either way nothing is minted.
    cJSON *response = dispatch("{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"ttl\":1e30}}");
    assert_int_equal(response_error(response), 9002);
    cJSON_Delete(response);

    assert_int_equal(etoken_store_count(), before);
}

static void test_token_create_accepts_the_longest_lifetime(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    time_t before = time(NULL);
    // The ceiling itself mints: what is refused is a lifetime that cannot be stored, not a long one.
    cJSON *response = mint("{\"address\":\"wazuh-1\",\"ttl\":315360000}");
    cJSON *expires = cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "expires");

    assert_true(cJSON_IsNumber(expires));
    assert_true(expires->valuedouble >= (double)(before + 315360000));
    cJSON_Delete(response);
}

static void test_token_create_refuses_a_description_that_could_forge_a_log_line(void **state) {
    (void)state;
    EXPECT_LOG_WARN();
    int before = etoken_store_count();
    // The mint writes `description` into the INFO line that records who minted which token. A
    // newline there writes a SECOND line into the manager's log indistinguishable from a real mint,
    // which is the one thing that line exists to make possible: auditing. The API's
    // `alphanumeric_symbols` format does not stop it (its `\s` matches a newline) and the command
    // line applies no format at all, so the refusal has to live where both paths meet.
    const char *forgeries[] = {
        "rollout\\n2026/09/09 12:00:00 wazuh-manager-authd: INFO: Enrollment token minted",
        "rollout\\r\\nsecond line",
        "rollout\\u001b[2K",  // a terminal escape: the same record, rewritten on the reader's screen
    };

    for (size_t i = 0; i < sizeof(forgeries) / sizeof(forgeries[0]); i++) {
        char request[512];
        snprintf(request, sizeof(request),
                 "{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"description\":\"%s\"}}",
                 forgeries[i]);
        cJSON *response = dispatch(request);
        assert_int_equal(response_error(response), 9025);
        cJSON *message = cJSON_GetObjectItem(response, "message");
        assert_true(cJSON_IsString(message));
        assert_non_null(strstr(message->valuestring, "description contains a control character"));
        cJSON_Delete(response);
    }

    assert_int_equal(etoken_store_count(), before);
}

// A warning that holds a single line: no control byte anywhere in what reaches the log.
static int check_single_line(const LargestIntegralType value, __attribute__((unused)) const LargestIntegralType data) {
    for (const char *c = (const char *)value; *c != '\0'; c++) {
        if ((unsigned char)*c < 0x20 || (unsigned char)*c == 0x7F) {
            return 0;
        }
    }

    return 1;
}

static void test_token_create_refuses_an_address_that_could_forge_a_log_line(void **state) {
    (void)state;
    int before = etoken_store_count();
    // A refused mint is logged WITH the address it was asked for, and an address carrying a newline
    // is always refused -- no certificate names it. Refusing it for the control character is not
    // enough on its own: the warning that records the refusal must not write the address either,
    // or the refusal is itself the forged line.
    const char *forgeries[] = {
        "wazuh-1\\n2026/09/09 12:00:00 wazuh-manager-authd: INFO: Enrollment token minted",
        "wazuh-1\\r\\nsecond line",
        "wazuh-1\\u001b[2K",
    };

    for (size_t i = 0; i < sizeof(forgeries) / sizeof(forgeries[0]); i++) {
        char request[512];
        snprintf(request, sizeof(request),
                 "{\"function\":\"token_create\",\"arguments\":{\"address\":\"%s\"}}", forgeries[i]);
        expect_check(__wrap__mwarn, formatted_msg, check_single_line, NULL);
        cJSON *response = dispatch(request);
        assert_int_equal(response_error(response), 9025);
        cJSON *message = cJSON_GetObjectItem(response, "message");
        assert_true(cJSON_IsString(message));
        assert_non_null(strstr(message->valuestring, "address contains a control character"));
        cJSON_Delete(response);
    }

    // Bounded like the other free text, to the longest DNS name: the command line has no format.
    char address[ETOKEN_ADDRESS_MAX + 2];
    char request[ETOKEN_ADDRESS_MAX + 128];
    memset(address, 'a', ETOKEN_ADDRESS_MAX + 1);
    address[ETOKEN_ADDRESS_MAX + 1] = '\0';
    snprintf(request, sizeof(request), "{\"function\":\"token_create\",\"arguments\":{\"address\":\"%s\"}}", address);
    expect_check(__wrap__mwarn, formatted_msg, check_single_line, NULL);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 9025);
    cJSON *message = cJSON_GetObjectItem(response, "message");
    assert_true(cJSON_IsString(message));
    assert_non_null(strstr(message->valuestring, "address is longer than"));
    cJSON_Delete(response);

    assert_int_equal(etoken_store_count(), before);
}

static void test_token_create_bounds_the_free_text_it_persists(void **state) {
    (void)state;
    EXPECT_LOG_WARN();
    int before = etoken_store_count();
    // 60 KB of description is 60 KB written into etc/enrollment_tokens.json, re-serialized on every
    // consumed use and shipped to every worker by the cluster -- for one token.
    char *request = NULL;
    char *description = NULL;
    cJSON *response = NULL;
    cJSON *message = NULL;
    const size_t huge = 60 * 1024;

    os_calloc(huge + 1, sizeof(char), description);
    memset(description, 'A', huge);
    os_calloc(huge + 512, sizeof(char), request);
    snprintf(request, huge + 512,
             "{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"description\":\"%s\"}}",
             description);

    response = dispatch(request);
    assert_int_equal(response_error(response), 9025);
    message = cJSON_GetObjectItem(response, "message");
    assert_true(cJSON_IsString(message));
    assert_non_null(strstr(message->valuestring, "description is longer than"));
    cJSON_Delete(response);

    // The prefix is bounded for the same reason: it travels into every token's endpoint.
    memset(description, 'p', ETOKEN_PREFIX_MAX + 1);
    description[ETOKEN_PREFIX_MAX + 1] = '\0';
    snprintf(request, huge + 512,
             "{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"prefix\":\"%s\"}}",
             description);
    response = dispatch(request);
    assert_int_equal(response_error(response), 9025);
    message = cJSON_GetObjectItem(response, "message");
    assert_true(cJSON_IsString(message));
    assert_non_null(strstr(message->valuestring, "prefix is longer than"));
    cJSON_Delete(response);

    os_free(description);
    os_free(request);
    assert_int_equal(etoken_store_count(), before);
}

static void test_token_create_counts_the_description_in_characters(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_WARN();
    // The API's maxLength counts characters: 256 four-byte characters (1024 bytes) mint, 257 do not.
    const char *emoji = "\xF0\x9F\x98\x80";
    char description[(ETOKEN_DESCRIPTION_MAX + 1) * 4 + 1] = "";
    char arguments[sizeof(description) + 64];

    for (int i = 0; i < ETOKEN_DESCRIPTION_MAX; i++) {
        strcat(description, emoji);
    }
    snprintf(arguments, sizeof(arguments), "{\"address\":\"wazuh-1\",\"description\":\"%s\"}", description);
    cJSON *response = mint(arguments);
    const char *id = data_string(response, "id");

    cJSON *list = dispatch("{\"function\":\"token_list\"}");
    cJSON *token = NULL;
    const char *stored = NULL;
    cJSON_ArrayForEach(token, cJSON_GetObjectItem(list, "data")) {
        if (strcmp(cJSON_GetObjectItem(token, "id")->valuestring, id) == 0) {
            stored = cJSON_GetStringValue(cJSON_GetObjectItem(token, "description"));
        }
    }
    assert_string_equal(stored, description);
    cJSON_Delete(list);
    cJSON_Delete(response);

    int before = etoken_store_count();
    strcat(description, emoji);
    char request[sizeof(arguments) + 64];
    snprintf(request, sizeof(request),
             "{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"description\":\"%s\"}}",
             description);
    response = dispatch(request);
    assert_int_equal(response_error(response), 9025);
    assert_non_null(strstr(response_message(response), "description is longer than the 256 characters accepted"));
    cJSON_Delete(response);

    // Stray continuation bytes start no character, but they still cannot outgrow 4 bytes a character.
    memset(description, 0x80, ETOKEN_DESCRIPTION_MAX * 4 + 1);
    description[ETOKEN_DESCRIPTION_MAX * 4 + 1] = '\0';
    snprintf(request, sizeof(request),
             "{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\",\"description\":\"%s\"}}",
             description);
    response = dispatch(request);
    assert_int_equal(response_error(response), 9025);
    assert_non_null(strstr(response_message(response), "description is longer than"));
    cJSON_Delete(response);
    assert_int_equal(etoken_store_count(), before);
}

static void test_token_verbs_on_worker_9015(void **state) {
    (void)state;
    EXPECT_LOG_INFO(); // caller-fault refusals log at INFO
    config.worker_node = TRUE;
    // No __wrap_w_mconf_section expectation: a worker must refuse before reading anything.
    cJSON *response = dispatch("{\"function\":\"token_create\",\"arguments\":{\"address\":\"wazuh-1\"}}");
    assert_int_equal(response_error(response), 9015);
    cJSON_Delete(response);
    response = dispatch("{\"function\":\"token_revoke\",\"arguments\":{\"id\":\"AAECAwQFBgcICQoLDA0ODw\"}}");
    assert_int_equal(response_error(response), 9015);
    cJSON_Delete(response);
    // Listing is read-only: the replica answers.
    response = dispatch("{\"function\":\"token_list\"}");
    assert_int_equal(response_error(response), 0);
    assert_true(cJSON_IsArray(cJSON_GetObjectItem(response, "data")));
    cJSON_Delete(response);
    config.worker_node = FALSE;
}

/* The store outlives a case: these three read what is there first and assert on the change, not on
 * absolute counts -- the suite mints tokens all the way through and the fixture keeps the file. */
static int token_list_size(void) {
    cJSON *response = dispatch("{\"function\":\"token_list\"}");
    int size = cJSON_GetArraySize(cJSON_GetObjectItem(response, "data"));

    cJSON_Delete(response);

    return size;
}

static void test_token_purge_removes_and_reports(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    // Two tokens, one of them revoked: the purge takes the revoked one and leaves the other.
    cJSON *keep = mint("{\"address\":\"wazuh-1\",\"description\":\"stays\"}");
    cJSON *drop = mint("{\"address\":\"wazuh-1\",\"description\":\"goes\"}");
    char keep_id[ETOKEN_ID_CHARS + 1];
    char drop_id[ETOKEN_ID_CHARS + 1];
    char request[256];

    snprintf(keep_id, sizeof(keep_id), "%s", data_string(keep, "id"));
    snprintf(drop_id, sizeof(drop_id), "%s", data_string(drop, "id"));
    cJSON_Delete(keep);
    cJSON_Delete(drop);

    snprintf(request, sizeof(request), "{\"function\":\"token_revoke\",\"arguments\":{\"id\":\"%s\"}}", drop_id);
    cJSON_Delete(dispatch(request));

    cJSON *response = dispatch("{\"function\":\"token_purge\",\"arguments\":{\"scope\":\"dead\"}}");
    assert_int_equal(response_error(response), 0);
    cJSON *data = cJSON_GetObjectItem(response, "data");
    char *ids = cJSON_PrintUnformatted(cJSON_GetObjectItem(data, "ids"));

    // At least the one this case revoked; earlier cases may have left dead tokens of their own.
    assert_true(cJSON_GetObjectItem(data, "removed")->valueint >= 1);
    assert_non_null(strstr(ids, drop_id));
    assert_null(strstr(ids, keep_id));
    free(ids);
    cJSON_Delete(response);

    // What the operator sees afterwards: the revoked one is gone, not marked -- that is the whole
    // difference between revoking and purging -- and the live one is untouched.
    response = dispatch("{\"function\":\"token_list\"}");
    char *printed = cJSON_PrintUnformatted(cJSON_GetObjectItem(response, "data"));
    assert_null(strstr(printed, drop_id));
    assert_non_null(strstr(printed, keep_id));
    free(printed);
    cJSON_Delete(response);
}

static void test_token_purge_all_and_default_scope(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    cJSON_Delete(mint("{\"address\":\"wazuh-1\"}"));

    // No arguments at all: the harmless scope, so a caller can never empty the store by omission.
    // Nothing here is dead (the previous case purged), so the store must come out untouched.
    int before = token_list_size();
    cJSON *response = dispatch("{\"function\":\"token_purge\"}");
    assert_int_equal(response_error(response), 0);
    assert_int_equal(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "removed")->valueint, 0);
    assert_int_equal(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "remaining")->valueint, before);
    cJSON_Delete(response);

    response = dispatch("{\"function\":\"token_purge\",\"arguments\":{\"scope\":\"all\"}}");
    assert_int_equal(response_error(response), 0);
    assert_int_equal(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "removed")->valueint, before);
    assert_int_equal(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "remaining")->valueint, 0);
    cJSON_Delete(response);
}

static void test_token_purge_unknown_scope_is_refused(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    cJSON_Delete(mint("{\"address\":\"wazuh-1\"}"));

    int before = token_list_size();

    // "expired" is a scope somebody could reasonably expect: answering it as "dead" would purge more
    // than they asked for, so it is an error and the store is left alone.
    cJSON *response = dispatch("{\"function\":\"token_purge\",\"arguments\":{\"scope\":\"expired\"}}");
    // 9002: the same "the arguments do not make sense" the rest of the verbs answer with.
    assert_int_equal(response_error(response), 9002);
    cJSON_Delete(response);

    assert_int_equal(token_list_size(), before);
}

static void test_token_purge_on_worker_9015(void **state) {
    (void)state;
    EXPECT_LOG_INFO(); // caller-fault refusals log at INFO
    config.worker_node = TRUE;
    cJSON *response = dispatch("{\"function\":\"token_purge\",\"arguments\":{\"scope\":\"all\"}}");
    assert_int_equal(response_error(response), 9015);
    cJSON_Delete(response);
    config.worker_node = FALSE;
}

static void test_token_list_and_revoke(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    cJSON *minted = mint("{\"address\":\"wazuh-1\",\"description\":\"to revoke\"}");
    char id[ETOKEN_ID_CHARS + 1];
    strncpy(id, data_string(minted, "id"), sizeof(id) - 1);
    id[sizeof(id) - 1] = '\0';
    // The secret as it would appear anywhere it leaked: base64url of the second half of `key`.
    w_etoken_t token;
    assert_int_equal(w_etoken_decode(data_string(minted, "token"), &token), ETOKEN_OK);
    char *secret_b64 = w_b64url_encode(token.secret, W_ETOKEN_SECRET_BYTES);
    w_etoken_free(&token);
    cJSON_Delete(minted);

    cJSON *response = dispatch("{\"function\":\"token_list\"}");
    assert_int_equal(response_error(response), 0);
    cJSON *list = cJSON_GetObjectItem(response, "data");
    assert_true(cJSON_IsArray(list));
    assert_true(cJSON_GetArraySize(list) >= 1);
    char *printed = cJSON_PrintUnformatted(list);
    assert_null(strstr(printed, secret_b64));
    assert_null(strstr(printed, "\"secret\""));
    assert_null(strstr(printed, "\"token\""));
    assert_non_null(strstr(printed, id));
    assert_non_null(strstr(printed, "\"revoked\":false"));
    free(printed);
    cJSON_Delete(response);

    char request[256];
    snprintf(request, sizeof(request), "{\"function\":\"token_revoke\",\"arguments\":{\"id\":\"%s\"}}", id);
    response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    response = dispatch("{\"function\":\"token_list\"}");
    cJSON *entry = NULL;
    int seen = 0;
    cJSON_ArrayForEach(entry, cJSON_GetObjectItem(response, "data")) {
        if (strcmp(cJSON_GetObjectItem(entry, "id")->valuestring, id) == 0) {
            assert_true(cJSON_IsTrue(cJSON_GetObjectItem(entry, "revoked")));
            seen = 1;
        }
    }
    assert_true(seen);
    cJSON_Delete(response);

    // Unknown id and an id of the wrong shape are the same 9022; a missing id is 9004.
    response = dispatch("{\"function\":\"token_revoke\",\"arguments\":{\"id\":\"AAECAwQFBgcICQoLDA0ODw\"}}");
    assert_int_equal(response_error(response), 9022);
    cJSON_Delete(response);
    response = dispatch("{\"function\":\"token_revoke\",\"arguments\":{\"id\":\"not-a-token-id\"}}");
    assert_int_equal(response_error(response), 9022);
    cJSON_Delete(response);
    response = dispatch("{\"function\":\"token_revoke\",\"arguments\":{}}");
    assert_int_equal(response_error(response), 9004);
    cJSON_Delete(response);
    free(secret_b64);
}

static void test_add_with_token_consumes_and_releases(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    cJSON *minted = mint("{\"address\":\"wazuh-1\",\"max_uses\":1}");
    char id[ETOKEN_ID_CHARS + 1];
    strncpy(id, data_string(minted, "id"), sizeof(id) - 1);
    id[sizeof(id) - 1] = '\0';
    cJSON_Delete(minted);
    assert_int_equal(uses_on_disk(id), 0);

    char request[512];
    // The only add that reaches the keystore: OS_AddKey() validates the ip through OS_IsValidIP(),
    // wrapped here like in test_auth_add.c (the real one needs the pcre2 mocks).
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    snprintf(request, sizeof(request), "{\"function\":\"add\",\"arguments\":{\"name\":\"tok-agent\",\"ip\":\"any\",\"token_id\":\"%s\"}}", id);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "name"), "tok-agent");
    cJSON_Delete(response);
    assert_int_equal(uses_on_disk(id), 1);

    // max_uses 1 reached: the next enrollment with this token is refused before the keystore is touched.
    snprintf(request, sizeof(request), "{\"function\":\"add\",\"arguments\":{\"name\":\"tok-agent-2\",\"ip\":\"any\",\"token_id\":\"%s\"}}", id);
    response = dispatch(request);
    assert_int_equal(response_error(response), 9024);
    cJSON_Delete(response);
    assert_int_equal(uses_on_disk(id), 1);
    assert_int_equal(OS_IsAllowedName(&keys, "tok-agent-2"), -1);

    // A token with room whose enrollment fails afterwards gives the use back: the duplicate name is
    // refused by local_add() with force disabled (self-contained: no wazuh-db, no regex), 9008.
    minted = mint("{\"address\":\"wazuh-1\",\"max_uses\":5}");
    char id2[ETOKEN_ID_CHARS + 1];
    strncpy(id2, data_string(minted, "id"), sizeof(id2) - 1);
    id2[sizeof(id2) - 1] = '\0';
    cJSON_Delete(minted);
    snprintf(request, sizeof(request), "{\"function\":\"add\",\"arguments\":{\"name\":\"tok-agent\",\"ip\":\"any\",\"token_id\":\"%s\"}}", id2);
    response = dispatch(request);
    assert_int_equal(response_error(response), 9008);
    cJSON_Delete(response);
    assert_int_equal(uses_on_disk(id2), 0);

    // A token id of the wrong shape never reaches the store: 9022.
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"tok-agent-3\",\"ip\":\"any\",\"token_id\":\"short\"}}");
    assert_int_equal(response_error(response), 9022);
    cJSON_Delete(response);
}

static void test_token_revoke_storage_failure_is_not_a_missing_token(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_ERROR();
    cJSON *minted = mint("{\"address\":\"wazuh-1\",\"description\":\"storage\"}");
    char id[ETOKEN_ID_CHARS + 1];
    char request[256];

    snprintf(id, sizeof(id), "%s", data_string(minted, "id"));
    cJSON_Delete(minted);

    // Point the store at a directory that does not exist: every write fails from here on. The
    // token is still there, so answering 9022 would send the operator looking for a token that
    // exists when what they have to do is retry (issue #39078, H04).
    etoken_store_init("etc/no-such-directory/enrollment_tokens.json");

    snprintf(request, sizeof(request), "{\"function\":\"token_revoke\",\"arguments\":{\"id\":\"%s\"}}", id);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 9029);
    cJSON_Delete(response);

    // An id that is genuinely unknown still answers 9022, even while storage is broken.
    response = dispatch("{\"function\":\"token_revoke\",\"arguments\":{\"id\":\"AAAAAAAAAAAAAAAAAAAAAA\"}}");
    assert_int_equal(response_error(response), 9022);
    cJSON_Delete(response);

    // Storage back: the pending revocation is written and the verb answers success.
    etoken_store_init(TOKENS_FILE);
    response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
}

/* A first enrollment applied past its caller's deadline registers an agent the caller never learns
 * about: its retry is then refused as a duplicate and a single-use token has been spent for nothing.
 * Refused instead, with the token use given back so the retry can still enrol. */
static void test_add_past_deadline_registers_nothing_and_keeps_the_token_use(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    cJSON *minted = mint("{\"address\":\"wazuh-1\",\"max_uses\":1}");
    char token[ETOKEN_ID_CHARS + 1];
    strncpy(token, data_string(minted, "id"), sizeof(token) - 1);
    token[sizeof(token) - 1] = '\0';
    cJSON_Delete(minted);
    assert_int_equal(uses_on_disk(token), 0);

    const int keys_before = keys.keysize;
    char request[512];
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"late-first\",\"ip\":\"any\","
             "\"token_id\":\"%s\",\"deadline_ms\":%lld}}", token, (long long)PAST_DEADLINE_MS);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 9032);
    cJSON_Delete(response);

    /* Nothing registered, and the use is still available for the retry. */
    assert_int_equal(keys.keysize, keys_before);
    assert_true(OS_IsAllowedName(&keys, "late-first") < 0);
    assert_int_equal(uses_on_disk(token), 0);
}

/* The same enrollment in time: registers, and spends the use. */
static void test_add_within_deadline_registers_and_spends_the_use(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    cJSON *minted = mint("{\"address\":\"wazuh-1\",\"max_uses\":1}");
    char token[ETOKEN_ID_CHARS + 1];
    strncpy(token, data_string(minted, "id"), sizeof(token) - 1);
    token[sizeof(token) - 1] = '\0';
    cJSON_Delete(minted);

    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    char request[512];
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"in-time-first\",\"ip\":\"any\","
             "\"token_id\":\"%s\",\"deadline_ms\":%lld}}", token, (long long)FUTURE_DEADLINE_MS);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    assert_true(OS_IsAllowedName(&keys, "in-time-first") >= 0);
    assert_int_equal(uses_on_disk(token), 1);
}

static void test_add_with_token_closes_the_reservation(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    cJSON *minted = mint("{\"address\":\"wazuh-1\",\"max_uses\":1}");
    char id[ETOKEN_ID_CHARS + 1];
    char request[512];

    snprintf(id, sizeof(id), "%s", data_string(minted, "id"));
    cJSON_Delete(minted);

    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"committed-agent\",\"ip\":\"any\",\"token_id\":\"%s\"}}", id);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    // The enrollment is over, so the use is spent for good: a purge takes the token away. While the
    // add was running the store would have kept it, which is what stops a concurrent purge from
    // deleting a token whose use is about to be given back.
    response = dispatch("{\"function\":\"token_purge\",\"arguments\":{\"scope\":\"dead\"}}");
    assert_int_equal(response_error(response), 0);

    char *ids = cJSON_PrintUnformatted(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "ids"));
    assert_non_null(strstr(ids, id));
    free(ids);
    cJSON_Delete(response);
}

static void test_add_with_revoked_or_expired_token(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    cJSON *minted = mint("{\"address\":\"wazuh-1\"}");
    char id[ETOKEN_ID_CHARS + 1];
    strncpy(id, data_string(minted, "id"), sizeof(id) - 1);
    id[sizeof(id) - 1] = '\0';
    cJSON_Delete(minted);
    char request[512];
    snprintf(request, sizeof(request), "{\"function\":\"token_revoke\",\"arguments\":{\"id\":\"%s\"}}", id);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
    snprintf(request, sizeof(request), "{\"function\":\"add\",\"arguments\":{\"name\":\"rev-agent\",\"ip\":\"any\",\"token_id\":\"%s\"}}", id);
    response = dispatch(request);
    assert_int_equal(response_error(response), 9022);
    cJSON_Delete(response);

    // ttl 1: expired one second later.
    minted = mint("{\"address\":\"wazuh-1\",\"ttl\":1}");
    strncpy(id, data_string(minted, "id"), sizeof(id) - 1);
    cJSON_Delete(minted);
    sleep(2);
    snprintf(request, sizeof(request), "{\"function\":\"add\",\"arguments\":{\"name\":\"exp-agent\",\"ip\":\"any\",\"token_id\":\"%s\"}}", id);
    response = dispatch(request);
    assert_int_equal(response_error(response), 9023);
    cJSON_Delete(response);
    // Neither agent was created.
    assert_int_equal(OS_IsAllowedName(&keys, "rev-agent"), -1);
    assert_int_equal(OS_IsAllowedName(&keys, "exp-agent"), -1);
}

/* The one wazuh-db call purge_is_pending() makes, wrapped so a caller-supplied id can be followed
 * through it: the id it is asked about is the one every later check and client.keys will see. */
int __wrap_manager_task_agent_status(const char *agent_id, const char *task_type, int timeout) {
    check_expected(agent_id);
    (void)task_type;
    (void)timeout;
    return mock_type(int);
}

/* An agent id is a string: "0042" and "042" would be two identities for one number, which remoted
 * resolves to the same agent while the agent claims, and the indexer stores, "042". So a caller-supplied
 * id is stored canonically, and normalized BEFORE the purge and duplicate checks, which match by string. */
static void test_local_add_stores_a_caller_supplied_id_in_its_canonical_spelling(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_WARN();
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    expect_string(__wrap_manager_task_agent_status, agent_id, "042");
    will_return(__wrap_manager_task_agent_status, MANAGER_TASK_STATUS_NONE);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"canon-agent\",\"ip\":\"any\",\"id\":\"0042\"}}");
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "id"), "042");
    cJSON_Delete(response);
    assert_true(OS_IsAllowedID(&keys, "042") >= 0);
    assert_int_equal(OS_IsAllowedID(&keys, "0042"), -1);

    /* Another spelling of the same number is the same id: refused as a duplicate. */
    expect_string(__wrap_manager_task_agent_status, agent_id, "042");
    will_return(__wrap_manager_task_agent_status, MANAGER_TASK_STATUS_NONE);
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"alias-agent\",\"ip\":\"any\",\"id\":\"42\"}}");
    assert_int_equal(response_error(response), 9012);
    cJSON_Delete(response);
}

/* The highest insertable id is stored as given. It raises the group's shared id counter, so the case
 * puts the counter back. */
static void test_local_add_accepts_the_highest_insertable_id(void **state) {
    (void)state;
    int id_counter = keys.id_counter;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    expect_string(__wrap_manager_task_agent_status, agent_id, "9999999");
    will_return(__wrap_manager_task_agent_status, MANAGER_TASK_STATUS_NONE);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"cap-agent\",\"ip\":\"any\",\"id\":\"9999999\"}}");
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "id"), "9999999");
    cJSON_Delete(response);
    assert_true(OS_IsAllowedID(&keys, "9999999") >= 0);

    keys.id_counter = id_counter;
}

/* An exhausted id counter is not the operator's max_agents: it answers 9033, not 9013. */
static void test_local_add_reports_an_exhausted_id_counter_as_9033(void **state) {
    (void)state;
    unsigned int keysize = keys.keysize;
    int id_counter = keys.id_counter;
    keys.id_counter = AGENT_ID_MAX;
    EXPECT_LOG_DEBUG2();
    expect_string(__wrap__merror, formatted_msg,
                  "Unable to add agent: full-agent. No automatic agent ID is left (the last one is 99999999).");

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"full-agent\",\"ip\":\"any\"}}");
    assert_int_equal(response_error(response), 9033);
    assert_string_equal(cJSON_GetObjectItem(response, "message")->valuestring, "No agent ID left");
    cJSON_Delete(response);
    assert_int_equal(keys.keysize, keysize);
    assert_int_equal(keys.id_counter, AGENT_ID_MAX);

    keys.id_counter = id_counter;
}

/* An agent whose client.keys line was left out for its address is still registered: its id and its name
 * stay taken, and it is deleted like any other, the removal queued with what its line says. */
static void test_a_skipped_agent_keeps_its_id_and_name_and_can_be_deleted(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_WARN();

    free_keynode_queue(&queue_remove);
    remove_tail = &queue_remove;

    // An id no earlier test of the group was given: the agent is only in the skipped line
    assert_int_equal(OS_IsAllowedID(&keys, "88888"), -1);

    os_realloc(keys.removed_keys, (keys.removed_keys_size + 1) * sizeof(char *), keys.removed_keys);
    os_strdup("88888 skipped-agent 300.1.1.1 2b7e151628aed2a6abf7158809cf4f3c2b7e151628aed2a6abf7158809cf4f3c",
              keys.removed_keys[keys.removed_keys_size]);
    keys.removed_keys_size++;

    expect_string(__wrap_manager_task_agent_status, agent_id, "88888");
    will_return(__wrap_manager_task_agent_status, MANAGER_TASK_STATUS_NONE);
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"other-agent\",\"ip\":\"any\",\"id\":\"88888\"}}");
    assert_int_equal(response_error(response), 9012);
    cJSON_Delete(response);

    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"skipped-agent\",\"ip\":\"any\"}}");
    assert_int_equal(response_error(response), 9008);
    cJSON_Delete(response);
    assert_int_equal(OS_IsSkippedKey(&keys, "88888", "skipped-agent"), 1);
    assert_null(queue_remove);

    response = dispatch("{\"function\":\"remove\",\"arguments\":{\"id\":\"88888\",\"purge\":true}}");
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
    assert_int_equal(OS_IsSkippedKey(&keys, "88888", NULL), 0);
    assert_non_null(queue_remove);
    assert_string_equal(queue_remove->id, "88888");
    assert_string_equal(queue_remove->name, "skipped-agent");
    assert_string_equal(queue_remove->ip, "300.1.1.1");

    response = dispatch("{\"function\":\"remove\",\"arguments\":{\"id\":\"88888\",\"purge\":true}}");
    assert_int_equal(response_error(response), 9011);
    cJSON_Delete(response);

    free_keynode_queue(&queue_remove);
    remove_tail = &queue_remove;
}

static void test_local_add_returns_and_queues_a_reenroll_secret(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    // The only add that reaches the keystore: OS_AddKey() validates the ip through OS_IsValidIP().
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"rs-agent\",\"ip\":\"any\"}}");
    assert_int_equal(response_error(response), 0);
    const char *secret = data_string(response, "reenroll_secret");
    // 64 lowercase hex chars (#38993), generated next to the key...
    assert_true(OS_IsValidReenrollSecret(secret));
    assert_string_not_equal(secret, data_string(response, "key"));
    // ...and queued for the writer, which is the only way it reaches global.db (never client.keys).
    // The group fixture keeps one queue for every case, so look for this add's node, not the head.
    struct keynode *node = queue_insert;
    while (node && strcmp(node->name, "rs-agent") != 0) {
        node = node->next;
    }
    assert_non_null(node);
    assert_non_null(node->reenroll_secret);
    assert_string_equal(node->reenroll_secret, secret);
    cJSON_Delete(response);
}

// A worker forwarding a port-1515 enrollment marks it `legacy`: that protocol cannot deliver a
// re-enrollment secret, so the master issues none -- none in the answer, none queued for global.db --
// exactly like a direct port-1515 enrollment.
static void test_local_add_legacy_forward_issues_no_reenroll_secret(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"legacy-agent\",\"ip\":\"any\","
                               "\"source\":\"192.0.2.10\",\"legacy\":true}}");
    assert_int_equal(response_error(response), 0);
    assert_non_null(data_string(response, "key"));
    assert_null(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "reenroll_secret"));

    struct keynode *node = queue_insert;
    while (node && strcmp(node->name, "legacy-agent") != 0) {
        node = node->next;
    }
    assert_non_null(node);
    assert_null(node->reenroll_secret);
    cJSON_Delete(response);

    // A `legacy` that is not a boolean is a malformed request (a caller fault: INFO, expected above)
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"legacy-agent-2\",\"ip\":\"any\",\"legacy\":\"yes\"}}");
    assert_int_equal(response_error(response), 9002);
    cJSON_Delete(response);
}

static void test_local_get_never_returns_the_secret(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"get-agent\",\"ip\":\"any\"}}");
    assert_int_equal(response_error(response), 0);
    char id[16];
    strncpy(id, data_string(response, "id"), sizeof(id) - 1);
    id[sizeof(id) - 1] = '\0';
    cJSON_Delete(response);

    // `get` serves manage_agents and the API: the key, yes; the agent's re-enrollment secret, never.
    char request[128];
    snprintf(request, sizeof(request), "{\"function\":\"get\",\"arguments\":{\"id\":\"%s\"}}", id);
    response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "name"), "get-agent");
    assert_non_null(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "key"));
    assert_null(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "reenroll_secret"));
    cJSON_Delete(response);
}

// A group list naming no group is no list: the agent is queued with none, which the writer turns into
// `default` -- what remoted tells the agent. Queued as "" it was registered with no group at all.
static void test_local_add_with_an_empty_group_list_goes_to_default(void **state) {
    (void)state;
    static const char *const lists[] = { "", ",", ",," };
    static const char *const names[] = { "empty-groups-1", "empty-groups-2", "empty-groups-3" };
    char request[256];

    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
        // The only add that reaches the keystore: OS_AddKey() validates the ip through OS_IsValidIP().
        expect_any(__wrap_OS_IsValidIP, ip_address);
        expect_any(__wrap_OS_IsValidIP, final_ip);
        will_return(__wrap_OS_IsValidIP, -1);
        snprintf(request, sizeof(request),
                 "{\"function\":\"add\",\"arguments\":{\"name\":\"%s\",\"ip\":\"any\",\"groups\":\"%s\"}}", names[i], lists[i]);
        cJSON *response = dispatch(request);
        assert_int_equal(response_error(response), 0);
        cJSON_Delete(response);

        struct keynode *node = queue_insert;
        while (node && strcmp(node->name, names[i]) != 0) {
            node = node->next;
        }
        assert_non_null(node);
        assert_null(node->group);
    }
}

// A leading '!' is a negation to OS_IsValidIP(), which skips it: the socket used to register the
// address it negates. Refused before anything is parsed, like 1515 and POST /enroll refuse it.
static void test_local_add_refuses_a_negated_ip(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_WARN();
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"negated-agent\",\"ip\":\"!10.31.0.5\"}}");
    assert_int_equal(response_error(response), 9006);
    cJSON_Delete(response);
    assert_int_equal(OS_IsAllowedName(&keys, "negated-agent"), -1);
}

// A worker refuses it too, instead of forwarding it to the master.
static void test_add_on_worker_refuses_a_negated_ip(void **state) {
    (void)state;
    EXPECT_LOG_WARN();
    EXPECT_LOG_INFO(); // caller-fault refusals log at INFO
    config.worker_node = TRUE;
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"wk-negated\",\"ip\":\"!10.31.0.5\"}}");
    assert_int_equal(response_error(response), 9006);
    cJSON_Delete(response);
    config.worker_node = FALSE;
}

static void test_add_with_token_on_worker_forwards_it(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1(); // the dispatch line
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_INFO(); // the 9022 refusal, a caller fault
    config.worker_node = TRUE;
    expect_string(__wrap_w_request_agent_add_clustered, name, "wk-agent");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_string(__wrap_w_request_agent_add_clustered, token_id, "AAECAwQFBgcICQoLDA0ODw");
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "007");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, "");
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"wk-agent\",\"ip\":\"any\",\"token_id\":\"AAECAwQFBgcICQoLDA0ODw\"}}");
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "id"), "007");
    cJSON_Delete(response);
    // The shape check runs on the worker too: garbage never travels to the master.
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"wk-agent\",\"ip\":\"any\",\"token_id\":\"nope\"}}");
    assert_int_equal(response_error(response), 9022);
    cJSON_Delete(response);
    config.worker_node = FALSE;
}

// The re-enrollment deadline (epoch ms) sent by the caller reaches the master dispatch.
static void test_add_parses_deadline_ms(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1(); // the dispatch line
    EXPECT_LOG_DEBUG2();
    config.worker_node = TRUE;
    expect_string(__wrap_w_request_agent_add_clustered, name, "wk-agent");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, FUTURE_DEADLINE_MS);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "007");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, "");
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"wk-agent\",\"ip\":\"any\",\"deadline_ms\":4000000000000}}");
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
    config.worker_node = FALSE;
}

// A malformed deadline_ms is fail-safe: it reads as "no deadline" and the enrollment proceeds
// (never an EJSON 9002 refusal).
static void test_add_with_non_numeric_deadline_ms_is_no_deadline(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1(); // the dispatch line
    EXPECT_LOG_DEBUG2();
    config.worker_node = TRUE;
    expect_string(__wrap_w_request_agent_add_clustered, name, "wk-agent");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "007");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, "");
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"wk-agent\",\"ip\":\"any\",\"deadline_ms\":\"x\"}}");
    assert_int_not_equal(response_error(response), 9002);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
    config.worker_node = FALSE;
}

// An enrollment that came over the network names the agent's peer address (`source`), not "requested
// locally", and the token line counts the uses spent against the limit instead of saying "consumed"
// (tokens are unlimited by default). Unlike the cases above, these pin the wording: it is the fix.
static void test_add_logs_its_source_and_the_token_use_count(void **state) {
    (void)state;
    char id[ETOKEN_ID_CHARS + 1];
    char limited[ETOKEN_ID_CHARS + 1];
    char request[512];
    char expected_unlimited[256];
    char expected_limited[256];
    cJSON *minted;
    cJSON *response;

    EXPECT_LOG_DEBUG2();

    expect_any(__wrap__minfo, formatted_msg); // the mint's own summary line
    minted = mint("{\"address\":\"wazuh-1\"}");
    snprintf(id, sizeof(id), "%s", data_string(minted, "id"));
    cJSON_Delete(minted);

    expect_any(__wrap__minfo, formatted_msg);
    minted = mint("{\"address\":\"wazuh-1\",\"max_uses\":3}");
    snprintf(limited, sizeof(limited), "%s", data_string(minted, "id"));
    cJSON_Delete(minted);

    // Unlimited token, from the network
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    expect_string(__wrap__minfo, formatted_msg, "Agent key generated for agent 'src-agent' (requested by 192.168.60.71)");
    snprintf(expected_unlimited, sizeof(expected_unlimited),
             "Enrollment token '%s' used by agent 'src-agent' (1/unlimited).", id);
    expect_string(__wrap__minfo, formatted_msg, expected_unlimited);
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"src-agent\",\"ip\":\"any\",\"token_id\":\"%s\",\"source\":\"192.168.60.71\"}}", id);
    response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    // Limited token, from an IPv6 peer
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    expect_string(__wrap__minfo, formatted_msg, "Agent key generated for agent 'src-agent-6' (requested by 2001:db8::71)");
    snprintf(expected_limited, sizeof(expected_limited),
             "Enrollment token '%s' used by agent 'src-agent-6' (1/3).", limited);
    expect_string(__wrap__minfo, formatted_msg, expected_limited);
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"src-agent-6\",\"ip\":\"any\",\"token_id\":\"%s\",\"source\":\"2001:db8::71\"}}", limited);
    response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    // No source: manage_agents or the API, which is what "requested locally" means
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    expect_string(__wrap__minfo, formatted_msg, "Agent key generated for agent 'api-agent' (requested locally)");
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"api-agent\",\"ip\":\"any\"}}");
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    // A source that could forge a log line is dropped, and costs the agent nothing
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    expect_string(__wrap__mdebug1, formatted_msg, "Ignoring an unprintable enrollment source for agent 'forged-agent'.");
    expect_string(__wrap__minfo, formatted_msg, "Agent key generated for agent 'forged-agent' (requested locally)");
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"forged-agent\",\"ip\":\"any\",\"source\":\"10.0.0.1\\nwazuh-manager-authd: INFO: forged\"}}");
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    // A source of the wrong type is a malformed request, like every other optional argument: a caller
    // fault, logged at INFO
    EXPECT_LOG_INFO();
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"typed-agent\",\"ip\":\"any\",\"source\":5}}");
    assert_int_equal(response_error(response), 9002);
    cJSON_Delete(response);
}

// A worker forwards the agent's peer address so the master's log can name it.
static void test_add_on_worker_forwards_its_source(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
    config.worker_node = TRUE;
    expect_string(__wrap_w_request_agent_add_clustered, name, "wk-src-agent");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_string(__wrap_w_request_agent_add_clustered, source, "192.168.60.71");
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "008");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, "");
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"wk-src-agent\",\"ip\":\"any\",\"source\":\"192.168.60.71\"}}");
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "id"), "008");
    cJSON_Delete(response);
    config.worker_node = FALSE;
}

// ---------------------------------------------------------------- re-enrollment (#38993)

#define REENROLL_BEARER "eyJhbGciOiJIUzI1NiIsImtpZCI6IjAwMSIsInR5cCI6IndhenVoLWVucm9sbCtqd3QifQ.claims.signature"
#define REENROLL_SECRET "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// One first enrollment through the socket; the add reaches the keystore, so OS_AddKey()'s OS_IsValidIP() is
// expected once. Returns the id (and the key, when asked) the answer carried.
static void add_agent(const char *name, char *id_out, size_t id_size, char *key_out, size_t key_size) {
    char request[256];
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    snprintf(request, sizeof(request), "{\"function\":\"add\",\"arguments\":{\"name\":\"%s\",\"ip\":\"any\"}}", name);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    strncpy(id_out, data_string(response, "id"), id_size - 1);
    id_out[id_size - 1] = '\0';
    if (key_out) {
        strncpy(key_out, data_string(response, "key"), key_size - 1);
        key_out[key_size - 1] = '\0';
    }
    cJSON_Delete(response);
}

// The get-agent-info answer wazuh-db gives for one row: an array holding the row (the caller frees it).
static cJSON *agent_row(int id, const char *reenroll_secret) {
    cJSON *rows = cJSON_CreateArray();
    cJSON *row = cJSON_CreateObject();
    cJSON_AddNumberToObject(row, "id", id);
    cJSON_AddStringToObject(row, "name", "whatever");
    if (reenroll_secret) {
        cJSON_AddStringToObject(row, "reenroll_secret", reenroll_secret);
    }
    cJSON_AddItemToArray(rows, row);
    return rows;
}

static cJSON *reenroll(const char *kid, const char *name) {
    char request[1024];
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"%s\",\"ip\":\"any\",\"reenroll\":{\"kid\":\"%s\",\"bearer\":\"" REENROLL_BEARER "\"}}}",
             name, kid);
    return dispatch(request);
}

/* reenroll() cannot carry the field, and giving it a parameter would touch its 16 call sites. */
static cJSON *reenroll_with_deadline(const char *kid, const char *name, int64_t deadline_ms) {
    char request[1024];
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"%s\",\"ip\":\"any\",\"deadline_ms\":%lld,"
             "\"reenroll\":{\"kid\":\"%s\",\"bearer\":\"" REENROLL_BEARER "\"}}}",
             name, (long long)deadline_ms, kid);
    return dispatch(request);
}

static void expect_verify(const char *kid, const char *secret, int verdict) {
    expect_string(__wrap_w_reenroll_verify, bearer, REENROLL_BEARER);
    expect_string(__wrap_w_reenroll_verify, agent_id, kid);
    expect_string(__wrap_w_reenroll_verify, secret_hex, secret);
    will_return(__wrap_w_reenroll_verify, verdict);
}

// The LAST node of `queue` for `id`: the group fixture keeps one queue for every case, so an agent's first
// enrollment (an insert node) precedes its rotation in the same queue.
static struct keynode *find_node(struct keynode *queue, const char *id) {
    struct keynode *found = NULL;
    for (; queue; queue = queue->next) {
        if (strcmp(queue->id, id) == 0) {
            found = queue;
        }
    }
    return found;
}

static void test_reenroll_unknown_agent_9026(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    // No row at all: wazuh-db answers the query with an empty array. Nothing to verify against, and the
    // bearer is never looked at.
    expect_value(__wrap_wdb_get_agent_info, id, 999);
    will_return(__wrap_wdb_get_agent_info, cJSON_CreateArray());
    cJSON *response = reenroll("999", "ghost-agent");
    assert_int_equal(response_error(response), 9026);
    cJSON_Delete(response);
}

static void test_reenroll_wdb_error_9001(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char old_key[128];
    char expected_log[OS_SIZE_256];
    add_agent("wdb-error-agent", id, sizeof(id), old_key, sizeof(old_key));

    // The query fails (wazuh-db answered an error or could not be reached): a failure of this manager, not a
    // verdict on the agent. 9026 would make the agent discard a valid secret; 9001 lets it retry with it, and
    // the bearer is never looked at.
    snprintf(expected_log, sizeof(expected_log),
             "Re-enrollment of agent '%s' failed: its record could not be read from wazuh-db. Nothing was "
             "rotated; the agent keeps its credentials and may retry.", id);
    expect_string(__wrap__merror, formatted_msg, expected_log);
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, NULL);

    cJSON *failed = reenroll(id, "wdb-error-agent");
    assert_int_equal(response_error(failed), 9001);
    assert_string_equal(response_message(failed), "Internal error");
    cJSON_Delete(failed);

    // Nothing rotated: the keystore entry still holds the key the agent already has, and no rotation was
    // queued behind the agent's enrollment.
    int index = OS_IsAllowedID(&keys, id);
    assert_true(index >= 0);
    assert_string_equal(keys.keyentries[index]->raw_key, old_key);
    struct keynode *node = find_node(queue_insert, id);
    assert_non_null(node);
    assert_string_equal(node->raw_key, old_key);
    assert_null(find_node(node->next, id));

    // And the reservation was released: once wazuh-db answers again, the same secret
    // re-enrolls at once instead of meeting 9030.
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *accepted = reenroll(id, "wdb-error-agent");
    assert_int_equal(response_error(accepted), 0);
    cJSON_Delete(accepted);
}

static void test_reenroll_wdb_error_during_shutdown_logs_debug(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    char expected_log[OS_SIZE_256];

    // The same failure while the daemon stops is wazuh-db closing under the request, as wdbc_fail() treats the
    // read itself: debug, not error. The answer does not change.
    snprintf(expected_log, sizeof(expected_log),
             "Re-enrollment of agent '%s' failed: its record could not be read from wazuh-db. Nothing was "
             "rotated; the agent keeps its credentials and may retry.", "043");
    expect_string(__wrap__mdebug1, formatted_msg, expected_log);
    expect_value(__wrap_wdb_get_agent_info, id, 43);
    will_return(__wrap_wdb_get_agent_info, NULL);

    w_shutdown_requested_set(true);
    cJSON *response = reenroll("043", "stopping-agent");
    w_shutdown_requested_set(false);
    assert_int_equal(response_error(response), 9001);
    assert_string_equal(response_message(response), "Internal error");
    cJSON_Delete(response);
}

static void test_reenroll_without_secret_9026(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    // A row without reenroll_secret (a worker's mirror of client.keys, an agent enrolled over 1515): same
    // answer as no row -- the caller cannot tell the two apart, by design.
    expect_value(__wrap_wdb_get_agent_info, id, 42);
    will_return(__wrap_wdb_get_agent_info, agent_row(42, NULL));
    cJSON *response = reenroll("042", "legacy-agent");
    assert_int_equal(response_error(response), 9026);
    cJSON_Delete(response);
}

static void test_reenroll_with_invalid_stored_secret_9026(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    // A row whose reenroll_secret is not a usable secret answers like a row without one, and the bearer is
    // never verified against it (no w_reenroll_verify() expectation is set).
    const char *const invalid[] = {
        "",
        "abc123",
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        expect_value(__wrap_wdb_get_agent_info, id, 44);
        will_return(__wrap_wdb_get_agent_info, agent_row(44, invalid[i]));
        cJSON *response = reenroll("044", "bad-secret-agent");
        assert_int_equal(response_error(response), 9026);
        cJSON_Delete(response);
    }

    // Not a string at all.
    cJSON *rows = agent_row(44, NULL);
    cJSON_AddNumberToObject(rows->child, "reenroll_secret", 12345);
    expect_value(__wrap_wdb_get_agent_info, id, 44);
    will_return(__wrap_wdb_get_agent_info, rows);
    cJSON *response = reenroll("044", "bad-secret-agent");
    assert_int_equal(response_error(response), 9026);
    cJSON_Delete(response);
}

static void test_reenroll_invalid_bearer_9027(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    expect_value(__wrap_wdb_get_agent_info, id, 7);
    will_return(__wrap_wdb_get_agent_info, agent_row(7, REENROLL_SECRET));
    expect_verify("007", REENROLL_SECRET, W_REENROLL_INVALID);
    cJSON *response = reenroll("007", "some-agent");
    assert_int_equal(response_error(response), 9027);
    cJSON_Delete(response);
}

static void test_reenroll_stale_9028(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    expect_value(__wrap_wdb_get_agent_info, id, 7);
    will_return(__wrap_wdb_get_agent_info, agent_row(7, REENROLL_SECRET));
    expect_verify("007", REENROLL_SECRET, W_REENROLL_STALE);
    cJSON *response = reenroll("007", "some-agent");
    assert_int_equal(response_error(response), 9028);
    cJSON_Delete(response);
}

static void test_reenroll_rotates_key_and_secret_keeping_the_id(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char old_key[128];
    add_agent("rot-agent", id, sizeof(id), old_key, sizeof(old_key));
    const unsigned int keysize_before = keys.keysize;

    // The row wazuh-db holds for it, its secret verified for real by the bridge (wrapped: verdict OK), then
    // OS_AddNewAgent() re-adds the entry -> OS_AddKey() -> OS_IsValidIP() once more.
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response = reenroll(id, "rot-agent");
    assert_int_equal(response_error(response), 0);
    // Same id, a fresh key, a fresh secret -- the five fields of a first enrollment.
    assert_string_equal(data_string(response, "id"), id);
    assert_string_equal(data_string(response, "name"), "rot-agent");
    const char *new_key = data_string(response, "key");
    const char *new_secret = data_string(response, "reenroll_secret");
    assert_true(OS_IsValidAgentKey(new_key));
    assert_string_not_equal(new_key, old_key);
    assert_true(OS_IsValidReenrollSecret(new_secret));
    assert_string_not_equal(new_secret, REENROLL_SECRET);

    // The keystore: the same id, now with the new key; nothing added, nothing removed.
    int index = OS_IsAllowedID(&keys, id);
    assert_true(index >= 0);
    assert_string_equal(keys.keyentries[index]->raw_key, new_key);
    assert_string_equal(keys.keyentries[index]->name, "rot-agent");
    assert_int_equal(keys.keysize, keysize_before);
    assert_int_equal(OS_IsAllowedName(&keys, "rot-agent"), index);

    // The writer's queues: one rotation node (UPDATE, groups untouched) and no removal -- no purge.
    struct keynode *node = find_node(queue_insert, id);
    assert_non_null(node);
    assert_int_equal(node->rotate, 1);
    assert_null(node->group);
    assert_string_equal(node->raw_key, new_key);
    assert_string_equal(node->reenroll_secret, new_secret);
    assert_null(find_node(queue_remove, id));
    cJSON_Delete(response);
}

// A re-enrollment keeps the groups of the existing record: the groups the request names are neither
// checked (opendir() is wrapped and given no answer, so looking one up fails the case) nor queued for
// the writer, whose rotation node carries no group and so leaves the agent's groups as they are.
static void test_reenroll_keeps_the_groups_of_the_record(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char request[1024];
    add_agent("grp-rot-agent", id, sizeof(id), NULL, 0);

    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"grp-rot-agent\",\"ip\":\"any\","
             "\"groups\":\"other-group,missing-group\",\"reenroll\":{\"kid\":\"%s\",\"bearer\":\"" REENROLL_BEARER "\"}}}",
             id);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "id"), id);

    struct keynode *node = find_node(queue_insert, id);
    assert_non_null(node);
    assert_int_equal(node->rotate, 1);
    assert_null(node->group);
    cJSON_Delete(response);
}

// A first enrollment applies the groups it names: each one is checked (its directory exists) and the
// list is queued for the writer, which assigns it to the new agent.
static void test_local_add_queues_the_groups_it_names(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    will_return(__wrap_opendir, (DIR *)1);
    will_return(__wrap_closedir, 0);
    will_return(__wrap_opendir, (DIR *)1);
    will_return(__wrap_closedir, 0);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response =
        dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"grp-first-agent\",\"ip\":\"any\",\"groups\":\"web,db\"}}");
    assert_int_equal(response_error(response), 0);

    struct keynode *node = find_node(queue_insert, data_string(response, "id"));
    assert_non_null(node);
    assert_int_equal(node->rotate, 0);
    assert_non_null(node->group);
    assert_string_equal(node->group, "web,db");
    cJSON_Delete(response);
}

/* --- The credential is written down before it is handed out (issue #39078, H03) -------------- */

static void test_an_accepted_enrollment_is_journaled_with_its_credential(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"journaled-agent\",\"ip\":\"any\"}}");
    assert_int_equal(response_error(response), 0);

    // The same key and the same secret the caller was just given: what the journal holds is what
    // the database owes, and it is the credential itself -- a digest would restore nothing.
    size_t count = 0;
    identity_journal_entry_t *entries = identity_journal_snapshot(0, 0, &count);
    identity_journal_entry_t *mine = NULL;
    for (size_t i = 0; i < count; i++) {
        if (!strcmp(entries[i].id, data_string(response, "id"))) {
            mine = &entries[i];
        }
    }
    assert_non_null(mine);
    assert_string_equal(mine->key, data_string(response, "key"));
    assert_string_equal(mine->secret, data_string(response, "reenroll_secret"));
    assert_false(mine->rotate);
    identity_journal_free(entries, count);
    cJSON_Delete(response);
}

static void test_an_enrollment_that_cannot_be_journaled_is_refused(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_ERROR();
    const unsigned int keysize_before = keys.keysize;
    identity_journal_init("queue/no-such-directory/pending-identities");

    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"unrecorded-agent\",\"ip\":\"any\"}}");
    // No credential is handed out: an agent whose secret nothing durable holds could never
    // re-enroll, and nobody would ever know it had one.
    assert_int_equal(response_error(response), 9031);
    assert_null(cJSON_GetObjectItem(cJSON_GetObjectItem(response, "data"), "key"));
    // And the addition is undone rather than left half-done.
    assert_int_equal(keys.keysize, keysize_before);
    assert_int_equal(OS_IsAllowedName(&keys, "unrecorded-agent"), -1);
    cJSON_Delete(response);

    identity_journal_init(IDENTITY_JOURNAL_PATH);
}

static void test_a_full_journal_refuses_before_a_replacement_destroys_the_previous_agent(void **state) {
    (void)state;
    // The successful add logs minfo, the refusal mwarn, and local_dispatch mdebug2 -- and no
    // merror, because the refusal returns before the dispatcher's failure path. An undeclared
    // severity aborts inside the store mutex and HANGS the run; a declared one that never fires
    // fails the case (see the note above).
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_WARN();

    // The agent the enrollment below would replace: same name, and <force> deletes it. The manager
    // default is what decides here, so the request needs no force block of its own.
    const authd_force_options_t saved_force = config.force_options;
    config.force_options.enabled = true;
    config.force_options.key_mismatch = false;
    config.force_options.disconnected_time_enabled = false;
    config.force_options.after_registration_time = 0;

    char victim_id[16];
    add_agent("victim", victim_id, sizeof(victim_id), NULL, 0);

    // A journal with no room left. The cases before this one left their own transitions in it,
    // so what is filled is the room that remains.
    char filler[16];
    for (size_t room = IDENTITY_JOURNAL_MAX_ENTRIES - identity_journal_pending(); room > 0; room--) {
        snprintf(filler, sizeof(filler), "%zu", room);
        assert_true(identity_journal_append(filler, "filler", "any", REENROLL_SECRET, REENROLL_SECRET, false, NULL));
    }
    assert_true(identity_journal_full());

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"victim\",\"ip\":\"any\"}}");

    // Refused, and refused EARLY -- no OS_IsValidIP is even consumed, because the keystore is never
    // reached: once the duplicate checks admit the request the previous agent is deleted
    // (w_auth_remove_replaced_agent()), so a refusal discovered after that point would answer 9031
    // with that agent already gone and queued for the indexer purge.
    assert_int_equal(response_error(response), 9031);
    cJSON_Delete(response);

    assert_true(OS_IsAllowedID(&keys, victim_id) >= 0);
    assert_true(OS_IsAllowedName(&keys, "victim") >= 0);
    assert_null(find_node(queue_remove, victim_id));

    identity_journal_init(IDENTITY_JOURNAL_PATH);
    config.force_options = saved_force;
}

// The get-agent-info row the <force> guards read: a never-connected agent, so with the guards below
// it is replaceable.
static cJSON *replaceable_row(int id) {
    cJSON *rows = cJSON_CreateArray();
    cJSON *row = cJSON_CreateObject();
    cJSON_AddNumberToObject(row, "id", id);
    cJSON_AddStringToObject(row, "connection_status", "never_connected");
    cJSON_AddNumberToObject(row, "disconnection_time", 0);
    cJSON_AddNumberToObject(row, "date_add", 1632255744);
    cJSON_AddItemToArray(rows, row);
    return rows;
}

/* ---- The row of the agent a request collides with is read with the keystore lock released ---- */

// What the keystore lock looked like from inside each wazuh-db read. The answer is kept and asserted by
// the case once local_add() has returned: an assertion in here would fire with the lock held by the code
// under test and hang every case after it.
static int lock_probe_reads = 0;
static int lock_probe_busy = 0;

static void probe_keystore_lock(int id) {
    (void)id;
    lock_probe_reads++;
    if (pthread_mutex_trylock(&mutex_keys) == 0) {
        pthread_mutex_unlock(&mutex_keys);
    } else {
        lock_probe_busy++;
    }
}

static void use_force_for_duplicates(void) {
    config.force_options.enabled = true;
    config.force_options.key_mismatch = false;
    config.force_options.disconnected_time_enabled = false;
    config.force_options.after_registration_time = 0;
    lock_probe_reads = 0;
    lock_probe_busy = 0;
    // A case that failed inside local_add() left the lock taken, by this same thread; the ones after
    // it must not hang on it. Taken here or already held, it is this thread's to release.
    (void)pthread_mutex_trylock(&mutex_keys);
    assert_int_equal(pthread_mutex_unlock(&mutex_keys), 0);
}

static void assert_keystore_lock_is_free(void) {
    assert_int_equal(pthread_mutex_trylock(&mutex_keys), 0);
    pthread_mutex_unlock(&mutex_keys);
}

static void fill_identity_journal(void) {
    char filler[16];
    for (size_t room = IDENTITY_JOURNAL_MAX_ENTRIES - identity_journal_pending(); room > 0; room--) {
        snprintf(filler, sizeof(filler), "%zu", room);
        assert_true(identity_journal_append(filler, "filler", "any", REENROLL_SECRET, REENROLL_SECRET, false, NULL));
    }
}

static void test_local_add_reads_duplicate_name_without_the_keystore_lock(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    add_agent("probe-name", old_id, sizeof(old_id), NULL, 0);

    wdb_get_agent_info_hook = probe_keystore_lock;
    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id)));
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"probe-name\",\"ip\":\"any\"}}");
    wdb_get_agent_info_hook = NULL;

    // The read happened, and the lock every enrollment and the writer take was free while it did.
    assert_int_equal(lock_probe_reads, 1);
    assert_int_equal(lock_probe_busy, 0);
    assert_keystore_lock_is_free();

    // And the replacement went through as it always has: the old agent is queued for removal, the new
    // one holds the name.
    assert_int_equal(response_error(response), 0);
    assert_string_not_equal(data_string(response, "id"), old_id);
    cJSON_Delete(response);
    assert_int_equal(OS_IsAllowedID(&keys, old_id), -1);
    assert_non_null(find_node(queue_remove, old_id));

    config.force_options = saved_force;
}

static void test_local_add_reads_duplicate_ip_without_the_keystore_lock(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 2);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 2);
    will_return(__wrap_OS_IsValidIP, -3);
    will_return(__wrap_OS_IsValidIP, -1);
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"probe-ip-old\",\"ip\":\"10.44.0.1\"}}");
    assert_int_equal(response_error(response), 0);
    snprintf(old_id, sizeof(old_id), "%s", data_string(response, "id"));
    cJSON_Delete(response);

    // Two passes under the lock (one finds the holder without its row, one judges it), then the add.
    wdb_get_agent_info_hook = probe_keystore_lock;
    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id)));
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 3);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 3);
    will_return_count(__wrap_OS_IsValidIP, -3, 2);
    will_return(__wrap_OS_IsValidIP, -1);

    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"probe-ip-new\",\"ip\":\"10.44.0.1\"}}");
    wdb_get_agent_info_hook = NULL;

    assert_int_equal(lock_probe_reads, 1);
    assert_int_equal(lock_probe_busy, 0);
    assert_keystore_lock_is_free();

    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
    assert_int_equal(OS_IsAllowedID(&keys, old_id), -1);
    assert_non_null(find_node(queue_remove, old_id));

    config.force_options = saved_force;
}

static void test_local_add_purge_pending_after_a_read_is_refused(void **state) {
    // An insertion with its own id that also collides by name. The id owes no deletion when the request
    // arrives and does by the time the holder's row has been read: the question is asked again after
    // every read, so the request is refused, and the agent it would have replaced stays.
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_WARN();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    add_agent("purge-after-read", old_id, sizeof(old_id), NULL, 0);

    expect_string(__wrap_manager_task_agent_status, agent_id, "777");
    will_return(__wrap_manager_task_agent_status, MANAGER_TASK_STATUS_NONE);
    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id)));
    expect_string(__wrap_manager_task_agent_status, agent_id, "777");
    will_return(__wrap_manager_task_agent_status, MANAGER_TASK_STATUS_OUTSTANDING);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"purge-after-read\",\"ip\":\"any\",\"id\":\"777\"}}");
    assert_int_equal(response_error(response), 9018);
    cJSON_Delete(response);

    assert_keystore_lock_is_free();
    assert_true(OS_IsAllowedID(&keys, old_id) >= 0);
    assert_int_equal(OS_IsAllowedID(&keys, "777"), -1);
    assert_null(find_node(queue_remove, old_id));

    config.force_options = saved_force;
}

static void fill_journal_while_reading(int id) {
    (void)id;
    fill_identity_journal();
}

static void test_local_add_journal_full_after_a_read_keeps_every_holder(void **state) {
    // The journal has room when the request arrives and none once the holder's row has been read. The
    // room is asked for again after every read, before the lock: refused, holder intact.
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_WARN();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    add_agent("journal-after-read", old_id, sizeof(old_id), NULL, 0);

    // The address is checked once per pass under the keystore lock, and exactly one such check is
    // declared: the refusal has to come from the question asked again BEFORE the lock, not from a
    // second pass under it.
    wdb_get_agent_info_hook = fill_journal_while_reading;
    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id)));
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -3);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"journal-after-read\",\"ip\":\"10.45.0.8\"}}");
    wdb_get_agent_info_hook = NULL;

    assert_int_equal(response_error(response), 9031);
    cJSON_Delete(response);
    assert_keystore_lock_is_free();
    assert_true(OS_IsAllowedID(&keys, old_id) >= 0);
    assert_null(find_node(queue_remove, old_id));

    identity_journal_init(IDENTITY_JOURNAL_PATH);
    config.force_options = saved_force;
}

static int address_checks = 0;

static void fill_journal_on_second_address_check(void) {
    if (++address_checks == 2) {
        fill_identity_journal();
    }
}

static void test_local_add_journal_full_under_the_lock_keeps_every_holder(void **state) {
    // The narrower window: the journal fills AFTER the request asked for room the last time and before
    // it removes the agent it replaces. The address check runs under the keystore lock on every pass,
    // so filling the journal from its second call lands exactly there. Room is asked for once more,
    // under the lock, before anything is removed: refused, holder intact.
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_WARN();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    add_agent("journal-under-lock", old_id, sizeof(old_id), NULL, 0);

    address_checks = 0;
    OS_IsValidIP_hook = fill_journal_on_second_address_check;
    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id)));
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 2);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 2);
    will_return_count(__wrap_OS_IsValidIP, -3, 2);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"journal-under-lock\",\"ip\":\"10.45.0.9\"}}");
    OS_IsValidIP_hook = NULL;

    assert_int_equal(address_checks, 2);
    assert_int_equal(response_error(response), 9031);
    cJSON_Delete(response);
    assert_keystore_lock_is_free();
    assert_true(OS_IsAllowedID(&keys, old_id) >= 0);
    assert_true(OS_IsAllowedName(&keys, "journal-under-lock") >= 0);
    assert_null(find_node(queue_remove, old_id));

    identity_journal_init(IDENTITY_JOURNAL_PATH);
    config.force_options = saved_force;
}

static size_t queued_removals(void) {
    size_t count = 0;
    for (struct keynode *node = queue_remove; node; node = node->next) {
        count++;
    }
    return count;
}

// Another request takes over what `name` holds while a row is being read: its holder is deleted and a
// new agent holds the same name (and the same address). No OS_IsValidIP is declared here: the cases
// declare every call of theirs in the order it happens.
static const char *churn_name = NULL;
static const char *churn_ip = NULL;
static bool churn_only_once = false;

static void churn_the_holder(int id) {
    (void)id;
    lock_probe_reads++;
    if (churn_only_once && lock_probe_reads > 1) {
        return;
    }
    int index = OS_IsAllowedName(&keys, churn_name);
    char holder_id[16];
    assert_true(index >= 0);
    snprintf(holder_id, sizeof(holder_id), "%s", keys.keyentries[index]->id);
    assert_true(OS_DeleteKey(&keys, holder_id, 1) >= 0);
    assert_true(OS_AddNewAgent(&keys, NULL, churn_name, churn_ip, NULL, 0) >= 0);
}

static void test_local_add_unreadable_row_is_refused(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    add_agent("unreadable-holder", old_id, sizeof(old_id), NULL, 0);
    const size_t queued = queued_removals();

    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, NULL);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"unreadable-holder\",\"ip\":\"any\"}}");
    assert_int_equal(response_error(response), 9008);
    cJSON_Delete(response);

    assert_keystore_lock_is_free();
    assert_true(OS_IsAllowedID(&keys, old_id) >= 0);
    assert_int_equal(queued_removals(), queued);

    config.force_options = saved_force;
}

static void test_local_add_holder_replaced_once_is_judged_again(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    add_agent("once-holder", old_id, sizeof(old_id), NULL, 0);
    const int next_id = atoi(old_id) + 1;

    churn_name = "once-holder";
    churn_ip = "any";
    churn_only_once = true;
    wdb_get_agent_info_hook = churn_the_holder;
    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id)));
    expect_value(__wrap_wdb_get_agent_info, id, next_id);
    will_return(__wrap_wdb_get_agent_info, replaceable_row(next_id));
    // The agent that takes the name over, then the one this request adds.
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 2);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 2);
    will_return_count(__wrap_OS_IsValidIP, -1, 2);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"once-holder\",\"ip\":\"any\"}}");
    wdb_get_agent_info_hook = NULL;

    // The row of the agent that was gone said nothing about the one holding the name by then: that one
    // was read too, and it is the one this request replaced.
    assert_int_equal(lock_probe_reads, 2);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
    assert_keystore_lock_is_free();

    char replaced_id[16];
    snprintf(replaced_id, sizeof(replaced_id), "%03d", next_id);
    assert_non_null(find_node(queue_remove, replaced_id));
    assert_null(find_node(queue_remove, old_id));

    config.force_options = saved_force;
}

static void test_local_add_changing_name_holder_is_refused_after_the_retries(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    add_agent("churn-name-holder", old_id, sizeof(old_id), NULL, 0);
    const size_t queued = queued_removals();
    const unsigned int keysize = keys.keysize;

    churn_name = "churn-name-holder";
    churn_ip = "any";
    churn_only_once = false;
    wdb_get_agent_info_hook = churn_the_holder;
    for (int read = 0; read < 1 + AUTH_HOLDER_RETRIES; read++) {
        expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id) + read);
        will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id) + read));
    }
    // One per agent that takes the name over; this request adds none.
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 1 + AUTH_HOLDER_RETRIES);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 1 + AUTH_HOLDER_RETRIES);
    will_return_count(__wrap_OS_IsValidIP, -1, 1 + AUTH_HOLDER_RETRIES);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"churn-name-holder\",\"ip\":\"any\"}}");
    wdb_get_agent_info_hook = NULL;

    // The first read and AUTH_HOLDER_RETRIES more, and then it ends: a duplicate name, nothing added
    // and nothing removed by this request, the lock released.
    assert_int_equal(lock_probe_reads, 1 + AUTH_HOLDER_RETRIES);
    assert_int_equal(response_error(response), 9008);
    cJSON_Delete(response);
    assert_keystore_lock_is_free();
    assert_int_equal(keys.keysize, keysize);
    assert_true(OS_IsAllowedName(&keys, "churn-name-holder") >= 0);
    assert_int_equal(queued_removals(), queued);

    config.force_options = saved_force;
}

static void test_local_add_changing_ip_holder_is_refused_after_the_retries(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 2);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 2);
    will_return(__wrap_OS_IsValidIP, -3);
    will_return(__wrap_OS_IsValidIP, -1);
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"churn-ip-holder\",\"ip\":\"10.46.0.1\"}}");
    assert_int_equal(response_error(response), 0);
    snprintf(old_id, sizeof(old_id), "%s", data_string(response, "id"));
    cJSON_Delete(response);
    const size_t queued = queued_removals();
    const unsigned int keysize = keys.keysize;

    churn_name = "churn-ip-holder";
    churn_ip = "10.46.0.1";
    churn_only_once = false;
    wdb_get_agent_info_hook = churn_the_holder;
    for (int read = 0; read < 1 + AUTH_HOLDER_RETRIES; read++) {
        expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id) + read);
        will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id) + read));
    }
    // In the order they happen: the request's address check on each pass under the lock (-3), and after
    // each read but the last pass, the agent that takes the address over (-1). The last pass finds the
    // holder changed once more and refuses.
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 2 * (1 + AUTH_HOLDER_RETRIES) + 1);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 2 * (1 + AUTH_HOLDER_RETRIES) + 1);
    for (int read = 0; read < 1 + AUTH_HOLDER_RETRIES; read++) {
        will_return(__wrap_OS_IsValidIP, -3);
        will_return(__wrap_OS_IsValidIP, -1);
    }
    will_return(__wrap_OS_IsValidIP, -3);

    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"churn-ip-newcomer\",\"ip\":\"10.46.0.1\"}}");
    wdb_get_agent_info_hook = NULL;

    // Refused for the address, which is the holder that could not be pinned down.
    assert_int_equal(lock_probe_reads, 1 + AUTH_HOLDER_RETRIES);
    assert_int_equal(response_error(response), 9007);
    cJSON_Delete(response);
    assert_keystore_lock_is_free();
    assert_int_equal(keys.keysize, keysize);
    assert_int_equal(OS_IsAllowedName(&keys, "churn-ip-newcomer"), -1);
    assert_int_equal(queued_removals(), queued);

    config.force_options = saved_force;
}

// While one request waits for its holder's row, another one inserts an agent under an id of its choice.
static void insert_with_a_chosen_id(int id) {
    (void)id;
    if (++lock_probe_reads == 1) {
        cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"chosen-id-agent\",\"ip\":\"any\",\"id\":\"901\"}}");
        assert_int_equal(response_error(response), 0);
        cJSON_Delete(response);
    }
}

static void test_local_add_with_a_chosen_id_discards_the_rows_other_requests_read(void **state) {
    // An id chosen by the caller may have belonged to another agent before, so once such an insertion
    // is admitted, a row another request read earlier can no longer be matched to its agent by id. The
    // waiting request reads its holder's row again instead of deciding on the one it had.
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();

    const authd_force_options_t saved_force = config.force_options;
    use_force_for_duplicates();

    char old_id[16];
    add_agent("reuse-holder", old_id, sizeof(old_id), NULL, 0);

    wdb_get_agent_info_hook = insert_with_a_chosen_id;
    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id)));
    expect_string(__wrap_manager_task_agent_status, agent_id, "901");
    will_return(__wrap_manager_task_agent_status, MANAGER_TASK_STATUS_NONE);
    expect_value(__wrap_wdb_get_agent_info, id, atoi(old_id));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(old_id)));
    // The insertion with the chosen id, then the agent this request adds.
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 2);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 2);
    will_return_count(__wrap_OS_IsValidIP, -1, 2);

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"reuse-holder\",\"ip\":\"any\"}}");
    wdb_get_agent_info_hook = NULL;

    assert_int_equal(lock_probe_reads, 2);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
    assert_keystore_lock_is_free();
    assert_true(OS_IsAllowedID(&keys, "901") >= 0);
    assert_non_null(find_node(queue_remove, old_id));

    config.force_options = saved_force;
}

static void test_a_refused_enrollment_removes_no_agent(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();

    const authd_force_options_t saved_force = config.force_options;
    config.force_options.enabled = true;
    config.force_options.key_mismatch = false;
    config.force_options.disconnected_time_enabled = false;
    config.force_options.after_registration_time = 0;

    // A holds the IP the request carries; B holds the name. OS_IsValidIP() runs in the duplicate-IP
    // check (the registered form of the address, which reads the parsed netmask: -3) and again in
    // OS_AddKey().
    char id_a[16];
    char id_b[16];
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 2);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 2);
    will_return(__wrap_OS_IsValidIP, -3);
    will_return(__wrap_OS_IsValidIP, -1);
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"ip-holder\",\"ip\":\"10.9.9.9\"}}");
    assert_int_equal(response_error(response), 0);
    snprintf(id_a, sizeof(id_a), "%s", data_string(response, "id"));
    cJSON_Delete(response);
    add_agent("name-holder", id_b, sizeof(id_b), NULL, 0);
    const unsigned int keysize = keys.keysize;

    // A is replaceable, B is not (no agent-info to judge it by): the request is refused for B's name,
    // and A must survive it. Judging A and removing it before the name check deleted it here.
    // The address is put in its registered form on every pass under the keystore lock, and there are
    // three: one finds A without its row, one finds B without its row, one judges them.
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 3);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 3);
    will_return_count(__wrap_OS_IsValidIP, -3, 3);
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id_a));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(id_a)));
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id_b));
    will_return(__wrap_wdb_get_agent_info, NULL);
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"name-holder\",\"ip\":\"10.9.9.9\"}}");
    assert_int_equal(response_error(response), 9008);
    cJSON_Delete(response);

    assert_int_equal(keys.keysize, keysize);
    assert_true(OS_IsAllowedID(&keys, id_a) >= 0);
    assert_true(OS_IsAllowedIP(&keys, "10.9.9.9") >= 0);
    assert_true(OS_IsAllowedID(&keys, id_b) >= 0);
    assert_null(find_node(queue_remove, id_a));
    assert_null(find_node(queue_remove, id_b));

    // The same request once B is replaceable too: admitted, and both holders are removed by it.
    expect_any_count(__wrap_OS_IsValidIP, ip_address, 4);
    expect_any_count(__wrap_OS_IsValidIP, final_ip, 4);
    will_return_count(__wrap_OS_IsValidIP, -3, 3);
    will_return(__wrap_OS_IsValidIP, -1);
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id_a));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(id_a)));
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id_b));
    will_return(__wrap_wdb_get_agent_info, replaceable_row(atoi(id_b)));
    response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"name-holder\",\"ip\":\"10.9.9.9\"}}");
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    assert_int_equal(keys.keysize, keysize - 1);
    assert_true(OS_IsAllowedID(&keys, id_a) < 0);
    assert_true(OS_IsAllowedID(&keys, id_b) < 0);
    assert_non_null(find_node(queue_remove, id_a));
    assert_non_null(find_node(queue_remove, id_b));

    config.force_options = saved_force;
}

static void test_a_rotation_that_cannot_be_journaled_is_refused_and_frees_the_reservation(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    EXPECT_LOG_ERROR();
    char id[16];
    char old_key[128];
    add_agent("unrecorded-rot", id, sizeof(id), old_key, sizeof(old_key));

    identity_journal_init("queue/no-such-directory/pending-identities");
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);

    cJSON *response = reenroll(id, "unrecorded-rot");
    assert_int_equal(response_error(response), 9031);
    // The keystore is untouched: the entry still holds the key the agent already has.
    int index = OS_IsAllowedID(&keys, id);
    assert_true(index >= 0);
    assert_string_equal(keys.keyentries[index]->raw_key, old_key);
    cJSON_Delete(response);

    // And the reservation was released, so the very next attempt goes through -- 9031 is a
    // "come back", not a state that locks the agent out.
    identity_journal_init(IDENTITY_JOURNAL_PATH);
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    response = reenroll(id, "unrecorded-rot");
    assert_int_equal(response_error(response), 0);
    assert_string_not_equal(data_string(response, "key"), old_key);
    cJSON_Delete(response);
}

static void test_reenroll_twice_with_the_same_bearer_rotates_once(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char old_key[128];
    add_agent("twice-agent", id, sizeof(id), old_key, sizeof(old_key));

    // First rotation: accepted, queued, and NOT yet persisted -- the writer does not run in these
    // tests, which is exactly the window the finding is about (issue #39078, H02).
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *first = reenroll(id, "twice-agent");
    assert_int_equal(response_error(first), 0);
    const char *first_key = data_string(first, "key");
    assert_string_not_equal(first_key, old_key);

    // The same bearer again. The row still says the old secret -- that is the point -- so before
    // this the request verified again and handed out a SECOND credential for one agent. No
    // wdb_get_agent_info() is expected now: the reservation refuses it before the database is asked.
    cJSON *second = reenroll(id, "twice-agent");
    assert_int_equal(response_error(second), 9030);

    // One key, and it is the first answer's: the second caller got nothing to remember.
    int index = OS_IsAllowedID(&keys, id);
    assert_true(index >= 0);
    assert_string_equal(keys.keyentries[index]->raw_key, first_key);

    // One rotation node queued, not two.
    struct keynode *node = find_node(queue_insert, id);
    assert_non_null(node);
    assert_string_equal(node->raw_key, first_key);
    assert_null(find_node(node->next, id));

    cJSON_Delete(first);
    cJSON_Delete(second);
}

/* A deadline already in the past when the master gets to apply the request: refused under the
 * keystore lock, and nothing is rotated. The clock is the real one -- the deadline is simply an
 * instant that has gone by. */
static void test_reenroll_past_deadline_does_not_rotate(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char old_key[128];
    add_agent("late-agent", id, sizeof(id), old_key, sizeof(old_key));

    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);

    cJSON *response = reenroll_with_deadline(id, "late-agent", PAST_DEADLINE_MS);
    assert_int_equal(response_error(response), 9032);

    /* OS_DeleteKey/add_rotate/identity_journal_append are NOT wrapped in this suite: they would run
     * for real, so the only honest assertion is the state they would have changed. */
    int index = OS_IsAllowedID(&keys, id);
    assert_true(index >= 0);
    assert_string_equal(keys.keyentries[index]->raw_key, old_key);
    assert_string_equal(keys.keyentries[index]->name, "late-agent");
    /* add_agent() queued this agent's creation, so a node exists; what must NOT exist is a second
     * one carrying a rotated key. */
    struct keynode *node = find_node(queue_insert, id);
    assert_non_null(node);
    assert_string_equal(node->raw_key, old_key);
    assert_null(find_node(node->next, id));

    cJSON_Delete(response);
}

/* The discard must be reported by the node that decided it. local_reenroll() answers with a
 * response object instead of going through the dispatcher's fail path, so without its own line the
 * master would refuse the rotation and say nothing: only the worker that forwarded it would log
 * anything, and on a single-node manager nothing at all. INFO, because the request is not at
 * fault -- a caller cannot forge a deadline that has passed. */
static void test_reenroll_past_deadline_reports_the_discard(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    expect_value(__wrap_wdb_get_agent_info, id, 42);
    will_return(__wrap_wdb_get_agent_info, agent_row(42, REENROLL_SECRET));
    expect_verify("042", REENROLL_SECRET, W_REENROLL_OK);
    expect_string(__wrap__minfo, formatted_msg,
                  "Re-enrollment of agent '042' discarded: the deadline the request carried had "
                  "already passed, so nothing was rotated.");

    cJSON *response = reenroll_with_deadline("042", "late-agent", PAST_DEADLINE_MS);
    assert_int_equal(response_error(response), 9032);
    cJSON_Delete(response);
}

/* The same for a first enrollment, which is decided in another function and would otherwise be
 * just as silent. No token here on purpose: minting one logs a line of its own. */
static void test_add_past_deadline_reports_the_discard(void **state) {
    (void)state;
    /* No EXPECT_LOG_DEBUG1(): nothing on this path logs at debug1, and this suite's
     * expect_any_always() is reported as an unchecked expectation when it never fires. */
    EXPECT_LOG_DEBUG2();
    expect_string(__wrap__minfo, formatted_msg,
                  "Enrollment of 'late-first-quiet' discarded: the deadline the request carried had "
                  "already passed, so no agent was registered.");

    char request[256];
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"late-first-quiet\",\"ip\":\"any\","
             "\"deadline_ms\":%lld}}", (long long)PAST_DEADLINE_MS);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 9032);
    assert_true(OS_IsAllowedName(&keys, "late-first-quiet") < 0);
    cJSON_Delete(response);
}

/* Still in time: rotates exactly as it did before deadlines existed. */
static void test_reenroll_within_deadline_rotates(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char old_key[128];
    add_agent("in-time", id, sizeof(id), old_key, sizeof(old_key));

    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response = reenroll_with_deadline(id, "in-time", FUTURE_DEADLINE_MS);
    assert_int_equal(response_error(response), 0);
    assert_string_not_equal(data_string(response, "key"), old_key);

    cJSON_Delete(response);
}

/* No deadline at all: the path every pre-deadline caller takes -- an older remoted, port 1515, the
 * local socket, the Server API's own `add` -- and it must behave exactly as before. */
static void test_reenroll_without_deadline_rotates(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char old_key[128];
    add_agent("no-deadline", id, sizeof(id), old_key, sizeof(old_key));

    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *response = reenroll(id, "no-deadline");
    assert_int_equal(response_error(response), 0);
    assert_string_not_equal(data_string(response, "key"), old_key);

    cJSON_Delete(response);
}

static void test_reenroll_reservation_is_released_when_the_request_is_rejected(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char old_key[128];
    add_agent("released-agent", id, sizeof(id), old_key, sizeof(old_key));

    // A bearer that does not verify: nothing was handed out, so the agent must be free to try again
    // at once -- a reservation left behind here would lock it out until authd restarts.
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_INVALID);

    cJSON *rejected = reenroll(id, "released-agent");
    assert_int_equal(response_error(rejected), 9027);
    cJSON_Delete(rejected);

    // And now a good one goes through.
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *accepted = reenroll(id, "released-agent");
    assert_int_equal(response_error(accepted), 0);
    cJSON_Delete(accepted);
}

static void test_reenroll_after_the_writer_persists_needs_the_new_secret(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    char id[16];
    char old_key[128];
    add_agent("persisted-agent", id, sizeof(id), old_key, sizeof(old_key));

    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_OK);
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);

    cJSON *first = reenroll(id, "persisted-agent");
    assert_int_equal(response_error(first), 0);
    cJSON_Delete(first);

    // What the writer does when the credentials reach the database: the reservation is released and
    // the generation moves on.
    w_reenroll_complete(id);

    // The old bearer now meets the NEW secret in the row, so it is a plain signature failure (9027)
    // -- not "already in progress": there is nothing in flight any more.
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id), REENROLL_SECRET));
    expect_verify(id, REENROLL_SECRET, W_REENROLL_INVALID);

    cJSON *second = reenroll(id, "persisted-agent");
    assert_int_equal(response_error(second), 9027);
    cJSON_Delete(second);
}

static void test_reenroll_duplicate_name_of_another_agent_9008(void **state) {
    (void)state;
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG1();
    EXPECT_LOG_DEBUG2();
    char id_a[16];
    char key_a[128];
    char id_b[16];
    add_agent("dup-a", id_a, sizeof(id_a), key_a, sizeof(key_a));
    add_agent("dup-b", id_b, sizeof(id_b), NULL, 0);

    // A valid credential for dup-a asking to be called dup-b: another agent's name, refused like a first
    // enrollment would be; dup-a keeps its key.
    expect_value(__wrap_wdb_get_agent_info, id, atoi(id_a));
    will_return(__wrap_wdb_get_agent_info, agent_row(atoi(id_a), REENROLL_SECRET));
    expect_verify(id_a, REENROLL_SECRET, W_REENROLL_OK);
    cJSON *response = reenroll(id_a, "dup-b");
    assert_int_equal(response_error(response), 9008);
    cJSON_Delete(response);
    int index = OS_IsAllowedID(&keys, id_a);
    assert_true(index >= 0);
    assert_string_equal(keys.keyentries[index]->raw_key, key_a);
    assert_string_equal(keys.keyentries[index]->name, "dup-a");
}

static void test_reenroll_malformed_or_with_token_id_9027(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG1(); // re-enrollment verdicts log at debug level
    static const char *const requests[] = {
        // not an object
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"reenroll\":\"001\"}}",
        // no kid
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"reenroll\":{\"bearer\":\"x.y.z\"}}}",
        // kid that is not an agent id
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"reenroll\":{\"kid\":\"abc\",\"bearer\":\"x.y.z\"}}}",
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"reenroll\":{\"kid\":\"\",\"bearer\":\"x.y.z\"}}}",
        // no bearer / empty bearer / bearer of the wrong type
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"reenroll\":{\"kid\":\"001\"}}}",
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"reenroll\":{\"kid\":\"001\",\"bearer\":\"\"}}}",
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"reenroll\":{\"kid\":\"001\",\"bearer\":5}}}",
        // combined with another credential or a caller-chosen identity
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"token_id\":\"AAECAwQFBgcICQoLDA0ODw\",\"reenroll\":{\"kid\":\"001\",\"bearer\":\"x.y.z\"}}}",
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"id\":\"001\",\"reenroll\":{\"kid\":\"001\",\"bearer\":\"x.y.z\"}}}",
        "{\"function\":\"add\",\"arguments\":{\"name\":\"a\",\"ip\":\"any\",\"key\":\"" REENROLL_SECRET "\",\"reenroll\":{\"kid\":\"001\",\"bearer\":\"x.y.z\"}}}",
    };
    // None of these reaches wazuh-db or the bridge: no expectations on either wrap.
    for (size_t i = 0; i < sizeof(requests) / sizeof(requests[0]); i++) {
        cJSON *response = dispatch(requests[i]);
        assert_int_equal(response_error(response), 9027);
        cJSON_Delete(response);
    }
    // An explicit null is "not supplied", the classic add.
    EXPECT_LOG_INFO();
    EXPECT_LOG_DEBUG2();
    expect_any(__wrap_OS_IsValidIP, ip_address);
    expect_any(__wrap_OS_IsValidIP, final_ip);
    will_return(__wrap_OS_IsValidIP, -1);
    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"null-reenroll\",\"ip\":\"any\",\"reenroll\":null}}");
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);
}

/* A worker refuses a re-enrollment whose deadline has gone by without spending a cluster round
 * trip on it: the wrap is NOT expected, so cmocka aborts if the request is forwarded anyway. The
 * worker is the node that decided, so it is the one that reports it. */
static void test_worker_refuses_a_late_reenrollment_without_forwarding(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    expect_string(__wrap__minfo, formatted_msg,
                  "Re-enrollment of agent '001' discarded: the deadline the request carried had "
                  "already passed, so nothing was rotated.");
    config.worker_node = TRUE;

    cJSON *response = reenroll_with_deadline("001", "wk-late", PAST_DEADLINE_MS);
    assert_int_equal(response_error(response), 9032);
    cJSON_Delete(response);

    config.worker_node = FALSE;
}

/* A FIRST enrollment that arrives late is refused on the worker too, and never reaches the master
 * with the tolerance added: the master would refuse it anyway, and applying it late would register
 * an agent its caller never learns about. The wrap is NOT expected, so cmocka aborts if it is
 * forwarded. */
static void test_worker_refuses_a_late_first_enrollment_without_forwarding(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    expect_string(__wrap__minfo, formatted_msg,
                  "Enrollment of 'wk-first-late' discarded: the deadline the request carried had "
                  "already passed, so no agent was registered.");
    config.worker_node = TRUE;
    config.enroll_deadline_tolerance = 5;

    char request[256];
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"wk-first-late\",\"ip\":\"any\","
             "\"deadline_ms\":%lld}}", (long long)PAST_DEADLINE_MS);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 9032);
    cJSON_Delete(response);

    config.enroll_deadline_tolerance = 0;
    config.worker_node = FALSE;
}

/* A request still in time is forwarded with the tolerance added, so the master judges it against a
 * bound that absorbs the difference between the two nodes' clocks. */
static void test_worker_adds_the_tolerance_to_a_deadline_still_ahead(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
    config.worker_node = TRUE;
    config.enroll_deadline_tolerance = 5;

    expect_string(__wrap_w_request_agent_add_clustered, name, "wk-in-time");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, FUTURE_DEADLINE_MS + 5000);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "009");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, "");

    char request[256];
    snprintf(request, sizeof(request),
             "{\"function\":\"add\",\"arguments\":{\"name\":\"wk-in-time\",\"ip\":\"any\","
             "\"deadline_ms\":%lld}}", (long long)FUTURE_DEADLINE_MS);
    cJSON *response = dispatch(request);
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    config.enroll_deadline_tolerance = 0;
    config.worker_node = FALSE;
}

/* The tolerance absorbs the difference between the two nodes' clocks, and is added only when there
 * is a deadline to add it to: a request without one must still arrive with 0, or the master would
 * read an instant just past 1970 and refuse it. This is the case that guards that. */
static void test_worker_adds_the_tolerance_only_when_there_is_a_deadline(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
    config.worker_node = TRUE;
    config.enroll_deadline_tolerance = 5;

    expect_string(__wrap_w_request_agent_add_clustered, name, "wk-no-deadline");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_kid, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, reenroll_bearer, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "010");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, "");

    cJSON *response = dispatch("{\"function\":\"add\",\"arguments\":{\"name\":\"wk-no-deadline\",\"ip\":\"any\"}}");
    assert_int_equal(response_error(response), 0);
    cJSON_Delete(response);

    config.enroll_deadline_tolerance = 0;
    config.worker_node = FALSE;
}

static void test_reenroll_on_worker_forwards_kid_and_bearer(void **state) {
    (void)state;
    EXPECT_LOG_DEBUG2();
    expect_string(__wrap__mdebug1, formatted_msg, "Dispatching enrollment request to master node");
    config.worker_node = TRUE;
    // The worker verifies nothing (it has no secret to verify against): kid and bearer travel verbatim, and
    // the master's rotated credentials come back as they are.
    expect_string(__wrap_w_request_agent_add_clustered, name, "wk-reenroll");
    expect_string(__wrap_w_request_agent_add_clustered, ip, "any");
    expect_value(__wrap_w_request_agent_add_clustered, token_id, NULL);
    expect_string(__wrap_w_request_agent_add_clustered, reenroll_kid, "001");
    expect_string(__wrap_w_request_agent_add_clustered, reenroll_bearer, REENROLL_BEARER);
    expect_value(__wrap_w_request_agent_add_clustered, source, NULL);
    expect_value(__wrap_w_request_agent_add_clustered, deadline_ms, 0);
    will_return(__wrap_w_request_agent_add_clustered, 0);
    will_return(__wrap_w_request_agent_add_clustered, "001");
    will_return(__wrap_w_request_agent_add_clustered, "675aaf366e6827ee7a77b2f7b4d89e603a21333c09afbb02c40191f199d7c915");
    will_return(__wrap_w_request_agent_add_clustered, REENROLL_SECRET);
    cJSON *response = reenroll("001", "wk-reenroll");
    assert_int_equal(response_error(response), 0);
    assert_string_equal(data_string(response, "id"), "001");
    assert_string_equal(data_string(response, "reenroll_secret"), REENROLL_SECRET);
    cJSON_Delete(response);
    config.worker_node = FALSE;
}

/* A well-formed request naming a function authd does not serve is answered as such, not as an
 * internal error. issue_reenroll_secret is one of them: authd no longer serves it. */
static void test_local_dispatch_unknown_function_is_9003(void **state) {
    (void)state;
    static const char *const requests[] = {
        "{\"function\":\"no_such_function\",\"arguments\":{\"id\":\"001\"}}",
        "{\"function\":\"issue_reenroll_secret\",\"arguments\":{\"id\":\"001\"}}",
    };
    EXPECT_LOG_INFO(); // caller-fault refusals log at INFO

    for (size_t i = 0; i < sizeof(requests) / sizeof(requests[0]); i++) {
        cJSON *response = dispatch(requests[i]);
        char *printed = cJSON_PrintUnformatted(response);
        assert_string_equal(printed, "{\"error\":9003,\"message\":\"No such function\"}");
        free(printed);
        cJSON_Delete(response);
    }
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_local_add_clustered_success),
        cmocka_unit_test(test_local_add_clustered_business_rejection_preserves_master_code),
        cmocka_unit_test(test_local_add_clustered_reenrollment_refusal_logs_at_debug),
        cmocka_unit_test(test_local_add_clustered_relays_master_deadline_discard_at_throttled_info),
        cmocka_unit_test(test_local_add_clustered_transport_failure_maps_to_9016),
        cmocka_unit_test(test_local_add_rejects_a_malformed_explicit_key),
        cmocka_unit_test(test_local_add_rejects_an_out_of_range_or_reserved_id),
        cmocka_unit_test(test_storable_agent_name_accepts_ordinary_names),
        cmocka_unit_test(test_storable_agent_name_accepts_names_os_isvalidname_rejects),
        cmocka_unit_test(test_storable_agent_name_rejects_whitespace_and_control_bytes),
        cmocka_unit_test(test_storable_agent_name_rejects_removed_entry_markers),
        cmocka_unit_test(test_storable_agent_name_rejects_empty_and_overlong),
        cmocka_unit_test(test_optional_string_arg_absent_or_null_means_not_supplied),
        cmocka_unit_test(test_optional_string_arg_returns_string_values),
        cmocka_unit_test(test_optional_string_arg_rejects_non_string_types),
    };

    const struct CMUnitTest token_tests[] = {
        cmocka_unit_test(test_token_create_ok),
        cmocka_unit_test(test_token_create_refusals_9025),
        cmocka_unit_test(test_token_create_ip_warns_and_overrides),
        cmocka_unit_test(test_token_create_embed_ca_no_credential),
        cmocka_unit_test(test_token_create_embed_ca_never_carries_a_private_key),
        cmocka_unit_test(test_token_create_embed_ca_accepts_a_bundle_signed_by_its_second_certificate),
        cmocka_unit_test(test_token_create_embed_ca_refuses_a_bundle_too_large_to_embed),
        cmocka_unit_test(test_token_create_bad_arguments),
        cmocka_unit_test(test_token_create_refuses_a_lifetime_out_of_range),
        cmocka_unit_test(test_token_create_accepts_the_longest_lifetime),
        cmocka_unit_test(test_token_create_refuses_a_description_that_could_forge_a_log_line),
        cmocka_unit_test(test_token_create_refuses_an_address_that_could_forge_a_log_line),
        cmocka_unit_test(test_token_create_bounds_the_free_text_it_persists),
        cmocka_unit_test(test_token_create_counts_the_description_in_characters),
        cmocka_unit_test(test_token_verbs_on_worker_9015),
        cmocka_unit_test(test_token_list_and_revoke),
        cmocka_unit_test(test_token_purge_removes_and_reports),
        cmocka_unit_test(test_token_purge_all_and_default_scope),
        cmocka_unit_test(test_token_purge_unknown_scope_is_refused),
        cmocka_unit_test(test_token_purge_on_worker_9015),
        cmocka_unit_test(test_add_with_token_consumes_and_releases),
        cmocka_unit_test(test_token_revoke_storage_failure_is_not_a_missing_token),
        cmocka_unit_test(test_add_past_deadline_registers_nothing_and_keeps_the_token_use),
        cmocka_unit_test(test_add_within_deadline_registers_and_spends_the_use),
        cmocka_unit_test(test_add_with_token_closes_the_reservation),
        cmocka_unit_test(test_add_with_revoked_or_expired_token),
        cmocka_unit_test(test_add_with_token_on_worker_forwards_it),
        cmocka_unit_test(test_add_parses_deadline_ms),
        cmocka_unit_test(test_add_with_non_numeric_deadline_ms_is_no_deadline),
        cmocka_unit_test(test_add_logs_its_source_and_the_token_use_count),
        cmocka_unit_test(test_add_on_worker_forwards_its_source),
        cmocka_unit_test(test_local_add_returns_and_queues_a_reenroll_secret),
        cmocka_unit_test(test_local_add_legacy_forward_issues_no_reenroll_secret),
        cmocka_unit_test(test_local_add_stores_a_caller_supplied_id_in_its_canonical_spelling),
        cmocka_unit_test(test_local_get_never_returns_the_secret),
        cmocka_unit_test(test_local_add_with_an_empty_group_list_goes_to_default),
        cmocka_unit_test(test_local_add_refuses_a_negated_ip),
        cmocka_unit_test(test_add_on_worker_refuses_a_negated_ip),
        cmocka_unit_test(test_reenroll_unknown_agent_9026),
        cmocka_unit_test(test_reenroll_wdb_error_9001),
        cmocka_unit_test(test_reenroll_wdb_error_during_shutdown_logs_debug),
        cmocka_unit_test(test_reenroll_without_secret_9026),
        cmocka_unit_test(test_reenroll_with_invalid_stored_secret_9026),
        cmocka_unit_test(test_reenroll_invalid_bearer_9027),
        cmocka_unit_test(test_reenroll_stale_9028),
        cmocka_unit_test(test_reenroll_rotates_key_and_secret_keeping_the_id),
        cmocka_unit_test(test_reenroll_keeps_the_groups_of_the_record),
        cmocka_unit_test(test_local_add_queues_the_groups_it_names),
        cmocka_unit_test(test_an_accepted_enrollment_is_journaled_with_its_credential),
        cmocka_unit_test(test_an_enrollment_that_cannot_be_journaled_is_refused),
        cmocka_unit_test(test_a_rotation_that_cannot_be_journaled_is_refused_and_frees_the_reservation),
        cmocka_unit_test(test_a_full_journal_refuses_before_a_replacement_destroys_the_previous_agent),
        cmocka_unit_test(test_a_refused_enrollment_removes_no_agent),
        cmocka_unit_test(test_local_add_reads_duplicate_name_without_the_keystore_lock),
        cmocka_unit_test(test_local_add_reads_duplicate_ip_without_the_keystore_lock),
        cmocka_unit_test(test_local_add_purge_pending_after_a_read_is_refused),
        cmocka_unit_test(test_local_add_journal_full_after_a_read_keeps_every_holder),
        cmocka_unit_test(test_local_add_journal_full_under_the_lock_keeps_every_holder),
        cmocka_unit_test(test_local_add_unreadable_row_is_refused),
        cmocka_unit_test(test_local_add_holder_replaced_once_is_judged_again),
        cmocka_unit_test(test_local_add_changing_name_holder_is_refused_after_the_retries),
        cmocka_unit_test(test_local_add_changing_ip_holder_is_refused_after_the_retries),
        cmocka_unit_test(test_local_add_with_a_chosen_id_discards_the_rows_other_requests_read),
        cmocka_unit_test(test_reenroll_twice_with_the_same_bearer_rotates_once),
        cmocka_unit_test(test_reenroll_past_deadline_does_not_rotate),
        cmocka_unit_test(test_reenroll_past_deadline_reports_the_discard),
        cmocka_unit_test(test_add_past_deadline_reports_the_discard),
        cmocka_unit_test(test_reenroll_within_deadline_rotates),
        cmocka_unit_test(test_reenroll_without_deadline_rotates),
        cmocka_unit_test(test_reenroll_reservation_is_released_when_the_request_is_rejected),
        cmocka_unit_test(test_reenroll_after_the_writer_persists_needs_the_new_secret),
        cmocka_unit_test(test_reenroll_duplicate_name_of_another_agent_9008),
        cmocka_unit_test(test_reenroll_malformed_or_with_token_id_9027),
        cmocka_unit_test(test_worker_refuses_a_late_reenrollment_without_forwarding),
        cmocka_unit_test(test_worker_refuses_a_late_first_enrollment_without_forwarding),
        cmocka_unit_test(test_worker_adds_the_tolerance_to_a_deadline_still_ahead),
        cmocka_unit_test(test_worker_adds_the_tolerance_only_when_there_is_a_deadline),
        cmocka_unit_test(test_reenroll_on_worker_forwards_kid_and_bearer),
        cmocka_unit_test(test_local_dispatch_unknown_function_is_9003),
        cmocka_unit_test(test_local_add_accepts_the_highest_insertable_id),
        cmocka_unit_test(test_local_add_reports_an_exhausted_id_counter_as_9033),
        cmocka_unit_test(test_a_skipped_agent_keeps_its_id_and_name_and_can_be_deleted),
    };
    int failed = cmocka_run_group_tests(tests, NULL, NULL);
    failed += cmocka_run_group_tests(token_tests, setup_token_env, teardown_token_env);
    return failed;
}
