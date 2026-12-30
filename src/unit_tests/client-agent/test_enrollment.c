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
#include <string.h>

#include <sys/stat.h>

#include "shared.h"
#include "agentd.h"
#include "enrollment.h"
#include "reenroll_secret.h"
#include "cJSON.h"
#include "../wrappers/wazuh/shared/debug_op_wrappers.h"
#include "../wrappers/wazuh/shared/validate_op_wrappers.h"

/* Exported only under WAZUH_UNIT_TESTING (enrollment.c's STATIC). */
int w_enrollment_store_key_entry(const char *line);

/* ---- hooks on the staged client.keys ----
 *
 * The filesystem stays real. These record the name TempFile() chose and count chmod() calls on it
 * and, when a test asks, make a step fail the way the disk or the directory could. */

static char g_staged_name[PATH_MAX] = {0};
static int g_staged_chmods = 0;
static bool g_staged_disk_full = false;
static int g_staged_fd = -1;
static bool g_fail_staged_rename = false;
static bool g_busy_staged_rename = false;

#define SWAP_TARGET "etc/swap-target"
#define SWAP_TARGET_CONTENT "not client.keys\n"

int __real_TempFile(File *file, const char *source, int copy);

int __wrap_TempFile(File *file, const char *source, int copy) {
    int result = __real_TempFile(file, source, copy);

    if (result == 0) {
        snprintf(g_staged_name, sizeof(g_staged_name), "%s", file->name);
        g_staged_fd = fileno(file->fp);
    }

    return result;
}

/* The disk fills once the staged copy has its mode: every write through its stream fails from
 * then on. After the real fchmod(), which would otherwise land on /dev/full instead. */
int __real_fchmod(int fd, mode_t mode);

int __wrap_fchmod(int fd, mode_t mode) {
    int result = __real_fchmod(fd, mode);

    if (g_staged_disk_full && fd == g_staged_fd) {
        int full = open("/dev/full", O_WRONLY);

        assert_true(full >= 0);
        assert_int_equal(dup2(full, fd), fd);
        close(full);
    }

    return result;
}

int __real_chmod(const char *path, mode_t mode);

int __wrap_chmod(const char *path, mode_t mode) {
    if (g_staged_name[0] != '\0' && strcmp(path, g_staged_name) == 0) {
        g_staged_chmods++;
    }

    return __real_chmod(path, mode);
}

/* Makes the move of the staged copy fail: with a directory at its name, pointing the destination's
 * name at SWAP_TARGET, which has to come through untouched; or with EBUSY, as when client.keys is
 * a single-file bind mount. */
int __real_rename(const char *oldpath, const char *newpath);

int __wrap_rename(const char *oldpath, const char *newpath) {
    if (g_busy_staged_rename && strcmp(oldpath, g_staged_name) == 0) {
        errno = EBUSY;
        return -1;
    }

    if (g_fail_staged_rename && strcmp(oldpath, g_staged_name) == 0) {
        g_fail_staged_rename = false;
        assert_int_equal(unlink(oldpath), 0);
        assert_int_equal(mkdir(oldpath, 0700), 0);
        unlink(newpath);
        assert_int_equal(symlink("swap-target", newpath), 0);
    }

    return __real_rename(oldpath, newpath);
}

static void reset_staged_hooks(void) {
    if (g_staged_name[0] != '\0') {
        rmdir(g_staged_name);
    }

    unlink(SWAP_TARGET);
    g_staged_name[0] = '\0';
    g_staged_chmods = 0;
    g_staged_disk_full = false;
    g_staged_fd = -1;
    g_fail_staged_rename = false;
    g_busy_staged_rename = false;
}

/* For expect_check() on a log line: whether it carries @p check_data, the part a test pins */
static int log_line_contains(const LargestIntegralType value, const LargestIntegralType check_data) {
    return strstr((const char *) value, (const char *) check_data) != NULL;
}

/* setup/teardown */

/* The password file some tests write in the working directory; teardown_test() removes it. */
#define TEST_PASSWORD_FILE "test_enrollment_password.tmp"

static int setup_test(void **state) {
    (void)state;
    agt = (agent *)calloc(1, sizeof(agent));
    memset(&keys, 0, sizeof(keys));
    w_enrollment_clear_outcome_unknown();
    /* The refusal throttle is process-wide: without this, whether a refusal logs an ERROR or a
     * debug line would depend on which test ran before. */
    w_enrollment_refusal_reset();

    /* Every build_request test configures an explicit agent_name: sidesteps
     * gethostname()/OS_ConvertToValidAgentName() (no shared cmocka wrapper
     * exists for either), which is not the point of these tests. */
    os_strdup("test-agent", agt->enrollment.agent_name);

    return 0;
}

static int teardown_test(void **state) {
    (void)state;
    /* Here rather than at the end of the tests that write it: a failed assert returns before that. */
    unlink(TEST_PASSWORD_FILE);
    if (agt) {
        os_free(agt->enrollment.agent_name);
        os_free(agt->enrollment.groups);
        os_free(agt->enrollment.agent_address);
        os_free(agt->enrollment.authorization_pass_path);
        free(agt);
        agt = NULL;
    }
    if (keys.keyentries) {
        if (keys.keyentries[0]) {
            os_free(keys.keyentries[0]->id);
            os_free(keys.keyentries[0]->name);
            os_free(keys.keyentries[0]->raw_key);
            os_free(keys.keyentries[0]);
        }
        os_free(keys.keyentries);
    }
    return 0;
}

static cJSON *parse_body(const w_enroll_request_t *request) {
    assert_non_null(request->body_json);
    cJSON *body = cJSON_Parse(request->body_json);
    assert_non_null(body);
    return body;
}

/* No authorization_pass_path configured in these tests -> build_request
 * always reaches the "no password" branch, which always logs. */
static void expect_no_password_logged(void) {
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");
}

/* build_request names the identity it is about to present, before either password
 * line. Every test here configures the same agent_name in setup. */
static void expect_identity_logged(void) {
    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.");
}

static void expect_valid_ip(const char *ip) {
    expect_string(__wrap_OS_IsValidIP, ip_address, ip);
    expect_value(__wrap_OS_IsValidIP, final_ip, NULL);
    will_return(__wrap_OS_IsValidIP, 1);
}

/* /enroll's error envelope: {"error":{"code":<code>,"message":"<msg>"}}. `code` is passed already
 * rendered, since it is a JSON string on a 401 and a number everywhere else. */
static void set_error_body(hc_enroll_result_t *result, long http_code, const char *code,
                           const char *message) {
    result->http_code = http_code;
    snprintf(result->body, sizeof(result->body), "{\"error\":{\"code\":%s,\"message\":\"%s\"}}",
             code, message);
}

static void expect_invalid_ip(const char *ip) {
    expect_string(__wrap_OS_IsValidIP, ip_address, ip);
    expect_value(__wrap_OS_IsValidIP, final_ip, NULL);
    will_return(__wrap_OS_IsValidIP, 0);
}

/* w_enrollment_build_request */

/* w_enrollment_build_request() announces the identity it is about to present before it picks a
 * credential (#38678, merged from 5.0.0), so it is the first minfo() any test that reaches it sees.
 * Declared once here rather than repeated literally: what these tests assert is the credential
 * choice that follows, and this line is only in the way of it. */
#define expect_enrolling_as_line() \
    expect_string(__wrap__minfo, formatted_msg, "Enrolling as 'test-agent'. Groups: none.")

static void test_build_request_minimal_body(void **state) {
    (void)state;
    w_enroll_request_t request;

    expect_identity_logged();
    expect_no_password_logged();
    assert_int_equal(w_enrollment_build_request(&request), 0);

    cJSON *body = parse_body(&request);
    assert_string_equal(cJSON_GetObjectItem(body, "name")->valuestring, "test-agent");
    assert_non_null(cJSON_GetObjectItem(body, "version"));
    assert_null(cJSON_GetObjectItem(body, "groups"));
    assert_null(cJSON_GetObjectItem(body, "ip"));
    assert_null(cJSON_GetObjectItem(body, "key_hash"));
    assert_null(request.password);
    assert_string_equal(request.agent_name, "test-agent");

    cJSON_Delete(body);
    w_enroll_request_destroy(&request);
}

static void test_build_request_includes_groups(void **state) {
    (void)state;
    os_strdup("default,web-servers", agt->enrollment.groups);
    w_enroll_request_t request;

    expect_string(__wrap__minfo, formatted_msg,
                  "Enrolling as 'test-agent'. Groups: default,web-servers.");
    expect_no_password_logged();
    assert_int_equal(w_enrollment_build_request(&request), 0);

    cJSON *body = parse_body(&request);
    assert_string_equal(cJSON_GetObjectItem(body, "groups")->valuestring, "default,web-servers");

    cJSON_Delete(body);
    w_enroll_request_destroy(&request);
}

static void test_build_request_explicit_agent_address(void **state) {
    (void)state;
    os_strdup("10.0.0.15", agt->enrollment.agent_address);
    w_enroll_request_t request;

    expect_valid_ip("10.0.0.15");
    expect_identity_logged();
    expect_no_password_logged();
    assert_int_equal(w_enrollment_build_request(&request), 0);

    cJSON *body = parse_body(&request);
    assert_string_equal(cJSON_GetObjectItem(body, "ip")->valuestring, "10.0.0.15");

    cJSON_Delete(body);
    w_enroll_request_destroy(&request);
}

static void test_build_request_use_source_ip_sends_src_literal(void **state) {
    (void)state;
    agt->enrollment.use_source_ip = true;
    w_enroll_request_t request;

    expect_identity_logged();
    expect_no_password_logged();
    assert_int_equal(w_enrollment_build_request(&request), 0);

    cJSON *body = parse_body(&request);
    assert_string_equal(cJSON_GetObjectItem(body, "ip")->valuestring, "src");

    cJSON_Delete(body);
    w_enroll_request_destroy(&request);
}

static void test_build_request_rejects_incompatible_address_and_source_ip(void **state) {
    (void)state;
    os_strdup("10.0.0.15", agt->enrollment.agent_address);
    agt->enrollment.use_source_ip = true;
    w_enroll_request_t request;

    expect_string(__wrap__merror, formatted_msg,
                  "Incompatible agent_address/use_source_ip options: forcing an IP "
                  "while also requesting the connection's source IP.");

    assert_int_equal(w_enrollment_build_request(&request), -1);
}

static void test_build_request_rejects_invalid_agent_address(void **state) {
    (void)state;
    os_strdup("not-an-ip", agt->enrollment.agent_address);
    w_enroll_request_t request;

    expect_invalid_ip("not-an-ip");
    expect_string(__wrap__merror, formatted_msg, "Invalid IP address provided for agent_address.");

    assert_int_equal(w_enrollment_build_request(&request), -1);
}

static void test_build_request_rejects_invalid_agent_name(void **state) {
    (void)state;
    os_free(agt->enrollment.agent_name);
    os_strdup("invalid name with spaces!", agt->enrollment.agent_name);
    w_enroll_request_t request;

    expect_string(__wrap__merror, formatted_msg,
                  "Invalid agent name \"invalid name with spaces!\". Please pick a valid name.");

    assert_int_equal(w_enrollment_build_request(&request), -1);
}

static void test_build_request_includes_key_hash_when_a_key_exists(void **state) {
    (void)state;
    os_calloc(1, sizeof(keyentry *), keys.keyentries);
    os_calloc(1, sizeof(keyentry), keys.keyentries[0]);
    os_strdup("001", keys.keyentries[0]->id);
    os_strdup("test-agent", keys.keyentries[0]->name);
    os_strdup("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
              keys.keyentries[0]->raw_key);
    keys.keysize = 1;

    os_sha1 expected_hash;
    assert_int_equal(w_get_key_hash(keys.keyentries[0], expected_hash), OS_SUCCESS);

    w_enroll_request_t request;
    expect_identity_logged();
    expect_no_password_logged();
    assert_int_equal(w_enrollment_build_request(&request), 0);

    cJSON *body = parse_body(&request);
    assert_string_equal(cJSON_GetObjectItem(body, "key_hash")->valuestring, expected_hash);

    cJSON_Delete(body);
    w_enroll_request_destroy(&request);
}

static void test_build_request_reads_password_from_file(void **state) {
    (void)state;
    const char *path = "test_enrollment_password.tmp";
    FILE *fp = fopen(path, "w");
    assert_non_null(fp);
    fprintf(fp, "s3cr3tpass\n");
    fclose(fp);

    os_strdup(path, agt->enrollment.authorization_pass_path);

    expect_identity_logged();
    expect_string(__wrap__minfo, formatted_msg, "Using password specified on file: test_enrollment_password.tmp");

    w_enroll_request_t request;
    assert_int_equal(w_enrollment_build_request(&request), 0);
    assert_string_equal(request.password, "s3cr3tpass");

    cJSON *body = parse_body(&request);
    cJSON_Delete(body);
    w_enroll_request_destroy(&request);
    remove(path);
}

static void test_build_request_no_password_file_yields_null_password(void **state) {
    (void)state;
    os_strdup("/nonexistent/authd.pass", agt->enrollment.authorization_pass_path);

    expect_identity_logged();
    expect_string(__wrap__minfo, formatted_msg, "No authentication password provided");

    w_enroll_request_t request;
    assert_int_equal(w_enrollment_build_request(&request), 0);
    assert_null(request.password);

    cJSON *body = parse_body(&request);
    cJSON_Delete(body);
    w_enroll_request_destroy(&request);
}

/* w_enrollment_process_response */

static void test_process_response_no_http_status_is_transport_error(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 0;

    /* No transport_error: the attempt never reached libcurl, so the module has
     * already logged the real reason and the coarse wording is all that is left. */
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment request could not be sent: transport or configuration error.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_TRANSPORT);
}

static void test_process_response_transport_error_names_the_cause(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 0;
    strncpy(result.transport_error, "(60) SSL peer certificate or SSH remote key was not OK",
            sizeof(result.transport_error) - 1);

    /* The whole point: a misconfigured CA and an unreachable manager are both
     * http_code == 0, and only this string tells them apart. */
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment request could not be sent: (60) SSL peer certificate or SSH remote key was not OK.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_TRANSPORT);
}

static void test_process_response_400_is_invalid_request(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 400;

    expect_string(__wrap__merror, formatted_msg, "Enrollment rejected by the manager: invalid request.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_INVALID_REQUEST);
}

/* A 401 with no readable class is the fail-safe case: retry, never touch the credential
 * (design §2.9 rule 3). This is also what an older manager sends. */
static void test_process_response_401_without_a_class_is_retryable(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 401;

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: invalid or missing authentication, with no "
                  "failure class named. Retrying without changing the credential.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* #39064: /enroll nests its error envelope, so the class is at error.code -- NOT the top-level
 * `code` every other route uses. A parser that read the flat shape here would find nothing and
 * treat every classified 401 as unclassified. */
static void test_process_response_401_reads_the_class_from_the_nested_envelope(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    set_error_body(&result, 401, "\"unknown_agent\"", "no such agent");

    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_IDENTITY_GONE);

    /* The flat shape the other endpoints use must NOT be read here: it is not what /enroll sends,
     * and accepting it would mean trusting a body this endpoint never produces. */
    hc_enroll_result_t flat = {0};
    flat.http_code = 401;
    strncpy(flat.body, "{\"error\":\"nope\",\"code\":\"unknown_agent\"}", sizeof(flat.body) - 1);
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&flat, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* unknown_agent is the ONLY class that may cost an identity, and on /enroll it can only come from
 * authd's 9026 -- which only a re-enrollment bearer can provoke. */
static void test_process_response_401_unknown_agent_is_identity_gone(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    set_error_body(&result, 401, "\"unknown_agent\"", "agent not found");

    expect_string(__wrap__merror, formatted_msg,
                  "The manager does not know the agent this re-enrollment was signed for: agent not "
                  "found. The stored re-enrollment secret is no longer usable.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_IDENTITY_GONE);
}

/* invalid_signature never re-enrolls -- a new identity fixes none of what it reports -- but it is
 * still a 401, and #39064 splits retry from stop by STATUS: "surface 403 to operators with token
 * ID; retry 401". The fix for this one lives on the manager (its authd.pass corrected to match
 * this endpoint's, or a re-enrollment secret restored), and an agent that stopped would never
 * notice it arriving. */
static void test_process_response_401_invalid_signature_retries_without_re_enrolling(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    set_error_body(&result, 401, "\"invalid_signature\"", "bad signature");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: the credential's signature was refused: bad "
                  "signature. This will keep failing until the credential is corrected on the "
                  "manager; the agent is keeping the one it has and retrying.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* An agent removed on the manager tries its own re-enrollment secret first and is told it is
 * unknown. That is the first step of an ordinary recovery -- the agent drops the secret and enrolls
 * again right after -- so it is a warning in plain words, not an ERROR. */
static void test_process_response_401_unknown_agent_with_reenroll_kid_is_a_warning(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    set_error_body(&result, 401, "\"unknown_agent\"", "agent not found");

    expect_string(__wrap__mwarn, formatted_msg,
                  "The manager does not recognize this agent's re-enrollment credential (agent not "
                  "found); usually the agent was removed on the manager. The agent discards its stored "
                  "re-enrollment credential and enrolls again.");

    assert_int_equal(w_enrollment_process_response(&result, "001", NULL), W_ENROLL_ERR_IDENTITY_GONE);
}

/* With a password file, a refused signature is a password mismatch: the line names the file this
 * agent read, which is the one an operator is most likely to have got wrong. */
static void test_process_response_401_invalid_signature_with_password_names_the_file(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    const char *path = "test_enrollment_password.tmp";
    FILE *fp = fopen(path, "w");

    assert_non_null(fp);
    fprintf(fp, "s3cr3tpass\n");
    fclose(fp);
    os_strdup(path, agt->enrollment.authorization_pass_path);

    set_error_body(&result, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: the enrollment password in "
                  "'test_enrollment_password.tmp' does not match the manager's (Invalid client "
                  "authentication). Set the same enrollment password on this agent and on the "
                  "manager.");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);

    /* The retry ramp repeats it every minute at most: only the first is an ERROR. */
    expect_string(__wrap__mdebug1, formatted_msg,
                  "Enrollment still rejected by the manager: the enrollment password in "
                  "'test_enrollment_password.tmp' does not match the manager's; retrying.");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* A manager that requires a password, asked by an agent that has none: an ERROR naming where the
 * password goes, not an INFO "Retrying". */
static void test_process_response_401_invalid_request_without_credential_names_the_file(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    os_strdup("/nonexistent/authd.pass", agt->enrollment.authorization_pass_path);
    set_error_body(&result, 401, "\"invalid_request\"", "Invalid client authentication");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: it requires an enrollment password or token, "
                  "and this agent has neither (Invalid client authentication). Put the manager's "
                  "enrollment password in '/nonexistent/authd.pass', or enroll with an enrollment "
                  "token.");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* A password file the agent skipped (too short here; unreadable takes the same branch) is not
 * "no password": the line says the file is there and cannot be used. It is its own refusal, so an
 * operator who answers "no password" with such a file gets that ERROR at once, not in an hour. */
static void test_process_response_401_invalid_request_with_unusable_password_file(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    FILE *fp = NULL;

    unlink(TEST_PASSWORD_FILE);
    os_strdup(TEST_PASSWORD_FILE, agt->enrollment.authorization_pass_path);
    set_error_body(&result, 401, "\"invalid_request\"", "Invalid client authentication");

    /* No file yet: the "neither" ERROR starts its own hour. */
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: it requires an enrollment password or token, "
                  "and this agent has neither (Invalid client authentication). Put the manager's "
                  "enrollment password in 'test_enrollment_password.tmp', or enroll with an "
                  "enrollment token.");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);

    fp = fopen(TEST_PASSWORD_FILE, "w");
    assert_non_null(fp);
    fprintf(fp, "a\n"); /* Two bytes with the newline: too short for w_enrollment_load_password(). */
    fclose(fp);

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: it requires an enrollment password or token, "
                  "and the agent could not use its password file 'test_enrollment_password.tmp' "
                  "(Invalid client authentication). The file cannot be read by the agent, or it is too "
                  "short to hold a password. Fix its permissions or its contents, or enroll with an "
                  "enrollment token.");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);

    expect_string(__wrap__mdebug1, formatted_msg,
                  "Enrollment still rejected by the manager: it requires an enrollment password or "
                  "token, and the agent could not use its password file; retrying.");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* authd's 9014 names no group: the agent names the ones it asked for. The first refusal is an
 * ERROR, the retries in between are debug lines, and a stored key starts the count again. */
static void test_process_response_400_unknown_group_names_the_configured_groups(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    static const char *const first =
        "Enrollment rejected by the manager: a group in <enrollment><groups> ('web,db') does not "
        "exist on the manager, or its name is not valid there (Invalid Group(s) Name(s)). Create the "
        "group on the manager, or fix <groups> in this agent's configuration.";

    os_strdup("web,db", agt->enrollment.groups);
    set_error_body(&result, 400, "9014", "Invalid Group(s) Name(s)");

    expect_string(__wrap__merror, formatted_msg, first);
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_INVALID_REQUEST);

    expect_string(__wrap__mdebug1, formatted_msg,
                  "Enrollment still rejected by the manager: a group in <enrollment><groups> "
                  "('web,db') does not exist on the manager, or its name is not valid there; "
                  "retrying.");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_INVALID_REQUEST);

    /* What a stored key does: the next refusal is new, and reported as one. */
    w_enrollment_refusal_reset();
    expect_string(__wrap__merror, formatted_msg, first);
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_INVALID_REQUEST);
}

/* Any other 400 keeps the generic line, and so does a 9014 to a request that named no group. */
static void test_process_response_400_other_codes_keep_the_generic_line(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    set_error_body(&result, 400, "9014", "Invalid Group(s) Name(s)");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: invalid request. Invalid Group(s) Name(s)");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_INVALID_REQUEST);

    os_strdup("web", agt->enrollment.groups);
    set_error_body(&result, 400, "9001", "Invalid request");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: invalid request. Invalid request");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_INVALID_REQUEST);
}

/* The reminder: the same refusal is due again an hour after it was last logged, at once when it
 * changes, and at once after the clock goes back. */
static void test_refusal_is_due_once_an_hour_per_kind(void **state) {
    (void)state;

    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, 10000));
    assert_false(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, 10000 + 60));
    assert_false(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, 10000 + 3599));
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, 10000 + 3600));
    assert_false(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, 10000 + 3601));

    /* Another kind is news the first time, whatever the time; after that each keeps its own hour,
     * so two kinds that alternate do not report each other as new. */
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_PASSWORD, NULL, 10000 + 3602));
    assert_false(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, 10000 + 3603));
    assert_false(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_PASSWORD, NULL, 10000 + 3604));
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_PASSWORD, NULL, 10000 + 3602 + 3600));

    /* A clock set back must not hold the reminder off for the time it went back. */
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, 500));

    w_enrollment_refusal_reset();
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_GROUP, NULL, 501));
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_PASSWORD, NULL, 502));

    /* Another reason is news at once, and starts its own hour. */
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_DUPLICATE, "9008 Duplicate name", 1000));
    assert_false(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_DUPLICATE, "9008 Duplicate name", 1010));
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_DUPLICATE, "9007 Duplicate IP", 1020));
    assert_false(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_DUPLICATE, "9007 Duplicate IP", 1020 + 3599));
    assert_true(w_enrollment_refusal_is_due(W_ENROLL_REFUSAL_DUPLICATE, "9007 Duplicate IP", 1020 + 3600));
}

/* The generic 400, 403 and 409: an ERROR for the first refusal and for one with another reason,
 * debug lines for the repeats, and the count starts again after a stored key. */
static void test_process_response_repeated_refusal_is_an_error_once(void **state) {
    (void)state;
    static const struct {
        long http_code;
        const char *code;
        const char *message;
        const char *error_line;
        const char *debug_line;
        w_enroll_status_t status;
    } cases[] = {
        {400, "9017", "Invalid agent name", "Enrollment rejected by the manager: invalid request. Invalid agent name",
         "Enrollment still rejected by the manager (HTTP 400): Invalid agent name; retrying.",
         W_ENROLL_ERR_INVALID_REQUEST},
        {400, "9001", "Invalid request", "Enrollment rejected by the manager: invalid request. Invalid request",
         "Enrollment still rejected by the manager (HTTP 400): Invalid request; retrying.",
         W_ENROLL_ERR_INVALID_REQUEST},
        {403, "9099", "Refused", "Enrollment rejected by the manager (HTTP 403, code 9099): Refused.",
         "Enrollment still rejected by the manager (HTTP 403): Refused; retrying.", W_ENROLL_ERR_FORBIDDEN},
        {403, "\"proxy\"", "Refused", "Enrollment rejected by the manager (HTTP 403): Refused.",
         "Enrollment still rejected by the manager (HTTP 403): Refused; retrying.", W_ENROLL_ERR_FORBIDDEN},
        {409, "9008", "Duplicate name", "Enrollment rejected by the manager: duplicate agent. Duplicate name",
         "Enrollment still rejected by the manager (HTTP 409): Duplicate name; retrying.", W_ENROLL_ERR_DUPLICATE},
        {409, "9007", "Duplicate IP", "Enrollment rejected by the manager: duplicate agent. Duplicate IP",
         "Enrollment still rejected by the manager (HTTP 409): Duplicate IP; retrying.", W_ENROLL_ERR_DUPLICATE},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        hc_enroll_result_t result = {0};

        set_error_body(&result, cases[i].http_code, cases[i].code, cases[i].message);

        expect_string(__wrap__merror, formatted_msg, cases[i].error_line);
        assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), cases[i].status);

        expect_string(__wrap__mdebug1, formatted_msg, cases[i].debug_line);
        assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), cases[i].status);
    }

    hc_enroll_result_t empty = {0};
    empty.http_code = 409;

    expect_string(__wrap__merror, formatted_msg, "Enrollment rejected by the manager: duplicate agent.");
    assert_int_equal(w_enrollment_process_response(&empty, NULL, NULL), W_ENROLL_ERR_DUPLICATE);

    expect_string(__wrap__mdebug1, formatted_msg, "Enrollment still rejected by the manager (HTTP 409); retrying.");
    assert_int_equal(w_enrollment_process_response(&empty, NULL, NULL), W_ENROLL_ERR_DUPLICATE);

    w_enrollment_refusal_reset();
    expect_string(__wrap__merror, formatted_msg, "Enrollment rejected by the manager: duplicate agent.");
    assert_int_equal(w_enrollment_process_response(&empty, NULL, NULL), W_ENROLL_ERR_DUPLICATE);
}

/* Only the 401s that refuse the token itself stop the loop; no other class does. */
static void test_process_response_no_other_401_class_is_fatal(void **state) {
    (void)state;
    /* The ones that report at ERROR say something an operator has to act on (an invalid_request
     * does when the attempt carried no credential at all, as here); the rest are ordinary retries
     * and report at INFO. Queued per class rather than queueing both, because a cmocka
     * expectation nothing consumes fails the run on its own. */
    static const struct {
        const char *name;
        bool logs_error;
    } classes[] = {
        {"unknown_agent", true},  {"invalid_signature", true},
        {"stale_token", false},   {"invalid_request", true},
        {"enrollment_key_unavailable", false}, {"token_unknown", false},
    };
    size_t i;

    for (i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        hc_enroll_result_t result = {0};
        char quoted[64];

        snprintf(quoted, sizeof(quoted), "\"%s\"", classes[i].name);
        set_error_body(&result, 401, quoted, "refused");

        if (classes[i].logs_error) {
            expect_any(__wrap__merror, formatted_msg);
        } else {
            expect_any(__wrap__minfo, formatted_msg);
        }
        assert_int_not_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_FATAL);
    }
}

/* Every other class retries. token_unknown included: the node's replica of the token store may
 * not have the token yet. */
static void test_process_response_401_other_classes_are_retryable(void **state) {
    (void)state;
    static const char *const classes[] = {"stale_token", "token_unknown", "enrollment_key_unavailable",
                                          "invalid_request", "a_class_from_the_future"};
    size_t i;

    for (i = 0; i < sizeof(classes) / sizeof(classes[0]); i++) {
        hc_enroll_result_t result = {0};
        char quoted[64];

        snprintf(quoted, sizeof(quoted), "\"%s\"", classes[i]);
        set_error_body(&result, 401, quoted, "refused");

        /* Without any credential, invalid_request is the manager asking for one: an ERROR. */
        if (strcmp(classes[i], "invalid_request") == 0) {
            expect_any(__wrap__merror, formatted_msg);
        } else {
            expect_any(__wrap__minfo, formatted_msg);
        }
        assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_RETRY);
    }
}

/* remoted answers an expired or revoked token itself, so this 401 is the only refusal such a token
 * ever gets: it must stop the loop and name the token, as authd's 403 does. */
static void test_process_response_401_token_expired_or_revoked_is_fatal(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    set_error_body(&result, 401, "\"token_expired\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment token AAECAwQFBgcICQoLDA0ODw has expired (token_expired). A new "
                  "enrollment token is needed.");
    assert_int_equal(w_enrollment_process_response(&result, "AAECAwQFBgcICQoLDA0ODw", NULL),
                     W_ENROLL_ERR_AUTH_FATAL);

    set_error_body(&result, 401, "\"token_revoked\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment token AAECAwQFBgcICQoLDA0ODw was revoked (token_revoked). A new "
                  "enrollment token is needed.");
    assert_int_equal(w_enrollment_process_response(&result, "AAECAwQFBgcICQoLDA0ODw", NULL),
                     W_ENROLL_ERR_AUTH_FATAL);
}

/* w_enrollment_token_refusal */

static void test_token_refusal_names_each_verdict_on_the_token(void **state) {
    (void)state;
    static const struct {
        long http_code;
        const char *code;
        const char *words;
        const char *reason;
    } cases[] = {
        {401, "\"token_expired\"", "has expired", "token_expired"},
        {401, "\"token_revoked\"", "was revoked", "token_revoked"},
        {403, "9022", "is unknown to the manager or was revoked", "code 9022"},
        {403, "9023", "has expired", "code 9023"},
        {403, "9024", "has no uses left", "code 9024"},
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        hc_enroll_result_t result = {0};
        w_enroll_error_t error;
        char reason[32] = "";

        set_error_body(&result, cases[i].http_code, cases[i].code, "refused");
        w_enrollment_parse_error(&result, &error);

        assert_string_equal(w_enrollment_token_refusal(result.http_code, &error, reason, sizeof(reason)),
                            cases[i].words);
        assert_string_equal(reason, cases[i].reason);
    }
}

/* Not a verdict on the token: a store that may still catch up, a disabled enrollment, a code that
 * is not a token's, or a class or code on a status that never carries it. */
static void test_token_refusal_is_null_for_anything_else(void **state) {
    (void)state;
    static const struct {
        long http_code;
        const char *code;
    } cases[] = {
        {401, "\"token_unknown\""}, {401, "\"stale_token\""}, {401, "9023"},
        {403, "0"},                 {403, "9026"},            {403, "\"token_expired\""},
        {409, "9008"},
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        hc_enroll_result_t result = {0};
        w_enroll_error_t error;
        char reason[32] = "";

        set_error_body(&result, cases[i].http_code, cases[i].code, "refused");
        w_enrollment_parse_error(&result, &error);

        assert_null(w_enrollment_token_refusal(result.http_code, &error, reason, sizeof(reason)));
        assert_string_equal(reason, "");
    }
}

/* A 403 carrying authd's own verdict on an enrollment token: the signature already verified, so
 * this is an authoritative "no" about the credential and only a new token fixes it. */
static void test_process_response_403_with_an_authd_code_is_fatal(void **state) {
    (void)state;
    static const int codes[] = {9022, 9023, 9024};
    size_t i;

    for (i = 0; i < sizeof(codes) / sizeof(codes[0]); i++) {
        hc_enroll_result_t result = {0};
        char code[16];

        snprintf(code, sizeof(code), "%d", codes[i]);
        set_error_body(&result, 403, code, "token refused");

        expect_any(__wrap__merror, formatted_msg);
        assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_FATAL);
    }
}

/* "Surface 403 to operators with token ID" (#39064). Without the id an operator cannot tell which
 * token to mint a replacement for, which is the only action this message exists to prompt -- and a
 * fleet mid-rollout may be enrolling with several. */
static void test_process_response_403_names_the_refused_token(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    set_error_body(&result, 403, "9024", "uses exhausted");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment token AAECAwQFBgcICQoLDA0ODw has no uses left (code 9024). A new "
                  "enrollment token is needed.");

    assert_int_equal(w_enrollment_process_response(&result, "AAECAwQFBgcICQoLDA0ODw", NULL),
                     W_ENROLL_ERR_AUTH_FATAL);
}

/* A 403 can also reach an agent that presented no keyed credential at all (an mTLS or open-mode
 * enrollment). The message must still be readable rather than printing "(null)". */
static void test_process_response_403_without_a_token_id_still_reads(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    set_error_body(&result, 403, "9022", "not found");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment token (id unknown) is unknown to the manager or was revoked (code 9022). "
                  "A new enrollment token is needed.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_AUTH_FATAL);
}

/* Only a kid that IS a token id is named. A re-enrollment bearer's kid is the agent's own id, and
 * printing "Enrollment token 001" would send an operator looking for a token that never existed.
 * Unreachable against a real manager -- those verdicts come back as 401s -- but the message must
 * not depend on that to be truthful. */
static void test_process_response_403_never_names_an_agent_id_as_a_token(void **state) {
    (void)state;
    static const char *const not_token_ids[] = {"001", "4294967295", "short",
                                                "AAECAwQFBgcICQoLDA0OD", "AAECAwQFBgcICQoLDA0OD!"};
    size_t i;

    for (i = 0; i < sizeof(not_token_ids) / sizeof(not_token_ids[0]); i++) {
        hc_enroll_result_t result = {0};
        set_error_body(&result, 403, "9023", "expired");

        expect_string(__wrap__merror, formatted_msg,
                      "Enrollment token (id unknown) has expired (code 9023). A new enrollment token "
                      "is needed.");

        assert_int_equal(w_enrollment_process_response(&result, not_token_ids[i], NULL),
                         W_ENROLL_ERR_AUTH_FATAL);
    }
}

/* The other 403: enrollment administratively disabled, which the /enroll handler marks with a
 * nested envelope and code 0. Still its own status and still retryable -- an operator can
 * re-enable it. The manager's message only restates it, so it is not appended a second time. */
static void test_process_response_403_is_disabled_not_an_error(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    set_error_body(&result, 403, "0", "Enrollment is disabled on this manager");

    /* Administratively disabled: logged at INFO, not ERROR -- the caller must
     * be able to tell this apart from a transport hiccup (#38465 R12). */
    expect_string(__wrap__minfo, formatted_msg, "Enrollment is disabled on the manager.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_DISABLED);
}

/* With <verification_mode>full</verification_mode> the HTTPS server refuses a connection whose
 * client certificate does not list the peer address before /enroll runs, in the flat envelope.
 * That is not "disabled": reporting it as such sends the operator to the wrong setting. */
static void test_process_response_403_flat_certificate_mismatch_is_not_disabled(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 403;
    snprintf(result.body, sizeof(result.body), "%s",
             "{\"error\":\"Client certificate does not match the peer address\",\"code\":403}");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager (HTTP 403): Client certificate does not "
                  "match the peer address.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_FORBIDDEN);
}

/* "Disabled" needs the manager to say so. A 403 with no readable body -- a proxy in between, a
 * truncated answer -- is reported as an unexplained refusal, not as disabled. */
static void test_process_response_403_without_a_body_is_not_disabled(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 403;

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager (HTTP 403): no reason given.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_FORBIDDEN);
}

/* A nested envelope whose code is missing is not the disabled marker either: only code 0 is. */
static void test_process_response_403_nested_without_a_code_is_not_disabled(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 403;
    snprintf(result.body, sizeof(result.body), "%s", "{\"error\":{\"message\":\"Forbidden\"}}");

    expect_string(__wrap__merror, formatted_msg, "Enrollment rejected by the manager (HTTP 403): Forbidden.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_FORBIDDEN);
}

/* The flat top-level `code` is the HTTP status repeated, not an authd code: a flat body carrying
 * one of the token-verdict numbers must not be read as a refused token and stop the agent. */
static void test_process_response_403_flat_code_is_not_an_authd_code(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 403;
    snprintf(result.body, sizeof(result.body), "%s", "{\"error\":\"Forbidden\",\"code\":9022}");

    expect_string(__wrap__merror, formatted_msg, "Enrollment rejected by the manager (HTTP 403): Forbidden.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_FORBIDDEN);
}

/* A nested 403 with a code this agent does not know is not "disabled" either, and the code is
 * kept in the log: it is the one thing an operator can look up. */
static void test_process_response_403_unknown_code_is_logged_with_it(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 403;
    snprintf(result.body, sizeof(result.body), "%s", "{\"error\":{\"code\":9099,\"message\":\"Refused\"}}");

    expect_string(__wrap__merror, formatted_msg, "Enrollment rejected by the manager (HTTP 403, code 9099): Refused.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_FORBIDDEN);
}

/* A prefix mismatch is reported here or nowhere: on a fresh install the /control
 * stream that reports it for every other endpoint never runs. */
static void test_process_response_404_names_the_configured_path(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 404;

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: it serves no /enroll route under the "
                  "configured path '/'. The path in <endpoint> must match the global prefix "
                  "the manager serves.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
}

/* The transport's own answer to an unknown route is a flat {"error":"not_found"}: a token, not a
 * reason, so the line ends where the empty-body one does. */
static void test_process_response_404_router_body_is_not_a_reason(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 404;
    snprintf(result.body, sizeof(result.body), "%s", "{\"error\":\"not_found\"}");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: it serves no /enroll route under the "
                  "configured path '/'. The path in <endpoint> must match the global prefix "
                  "the manager serves.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
}

/* w_enrollment_parse_error() is what wazuh-agent-auth's "The manager said:" line comes from, so
 * its reading of each envelope is pinned on its own, not only through the log lines above. */
static void test_parse_error_flat_envelope_gives_the_message_only(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    w_enroll_error_t error;
    result.http_code = 403;
    snprintf(result.body, sizeof(result.body), "%s",
             "{\"error\":\"Client certificate does not match the peer address\",\"code\":403}");

    w_enrollment_parse_error(&result, &error);

    assert_string_equal(error.message, "Client certificate does not match the peer address");
    assert_string_equal(error.auth_class, "");
    assert_int_equal(error.authd_code, 0);
    assert_false(error.has_numeric_code);
}

static void test_parse_error_nested_numeric_code(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    w_enroll_error_t error;
    result.http_code = 403;
    snprintf(result.body, sizeof(result.body), "%s",
             "{\"error\":{\"code\":0,\"message\":\"Enrollment is disabled on this manager\"}}");

    w_enrollment_parse_error(&result, &error);

    assert_string_equal(error.message, "Enrollment is disabled on this manager");
    assert_string_equal(error.auth_class, "");
    assert_int_equal(error.authd_code, 0);
    assert_true(error.has_numeric_code);
}

static void test_parse_error_nested_class(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    w_enroll_error_t error;
    result.http_code = 401;
    snprintf(result.body, sizeof(result.body), "%s",
             "{\"error\":{\"code\":\"token_unknown\",\"message\":\"Invalid client authentication\"}}");

    w_enrollment_parse_error(&result, &error);

    assert_string_equal(error.message, "Invalid client authentication");
    assert_string_equal(error.auth_class, "token_unknown");
    assert_false(error.has_numeric_code);
}

/* A flat 401's class sits in the top-level `code`. /enroll never answers that way; if it did, the
 * class stays unread and the 401 is handled as one that names none: retried, credential kept. */
static void test_parse_error_flat_401_class_is_not_read(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    w_enroll_error_t error;
    result.http_code = 401;
    snprintf(result.body, sizeof(result.body), "%s",
             "{\"error\":\"Invalid client authentication\",\"code\":\"unknown_agent\"}");

    w_enrollment_parse_error(&result, &error);

    assert_string_equal(error.message, "Invalid client authentication");
    assert_string_equal(error.auth_class, "");
}

static void test_parse_error_unreadable_body_is_empty(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    w_enroll_error_t error;
    result.http_code = 403;
    snprintf(result.body, sizeof(result.body), "%s", "<html>Forbidden</html>");

    w_enrollment_parse_error(&result, &error);

    assert_string_equal(error.message, "");
    assert_string_equal(error.auth_class, "");
    assert_false(error.has_numeric_code);
}

static void test_process_response_409_is_duplicate(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 409;

    expect_string(__wrap__merror, formatted_msg, "Enrollment rejected by the manager: duplicate agent.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_DUPLICATE);
}

/* A possibly-applied earlier attempt (no answer, or 503/-2) changes how the next refusal reads. */
#define LOST_ROTATION_MSG \
    "Re-enrollment was refused for this agent's own credential after an earlier attempt timed out or " \
    "got no answer. The manager most likely applied that attempt and rotated the credential after the " \
    "agent gave up, so the stored one is stale. The agent keeps retrying, and every retry will be " \
    "refused until this agent is deleted on the manager and enrolled again with a new enrollment token."
#define ROTATION_PENDING_MSG \
    "A re-enrollment is already in progress on the manager after an earlier attempt of this agent " \
    "timed out or got no answer. That attempt most likely rotated the credential. The agent keeps " \
    "retrying; if the retries are then refused as an invalid signature, delete this agent on the " \
    "manager and enroll it again with a new enrollment token."
#define LOST_REGISTRATION_MSG \
    "Enrollment was refused as a duplicate after an earlier attempt in this start timed out or got no " \
    "answer. The manager most likely registered this agent from that attempt. The agent keeps retrying " \
    "with the same enrollment token; delete the agent on the manager so a retry can succeed."
#define LOST_TOKEN_USE_MSG \
    "An earlier attempt with this token timed out or got no answer. It most likely registered this " \
    "agent and used the token's last use. Delete the agent on the manager before enrolling again " \
    "with a new enrollment token."
#define UNREADABLE_CLAUSE "got an answer from the manager that could not be read"
#define UNSTORED_CLAUSE \
    "got a credential from the manager that the agent could not store (see the earlier error in ossec.log)"
#define LOST_ROTATION_ANSWERED_MSG(clause) \
    "Re-enrollment was refused for this agent's own credential after an earlier attempt " clause ". The " \
    "manager most likely applied that attempt and rotated the credential when it answered, so the stored " \
    "one is stale. The agent keeps retrying, and every retry will be refused until this agent is deleted " \
    "on the manager and enrolled again with a new enrollment token."
#define LOST_TOKEN_REGISTRATION_CAUSE_MSG(clause) \
    "Enrollment was refused as a duplicate after an earlier attempt in this start " clause ". The manager " \
    "most likely registered this agent from that attempt. The agent keeps retrying with the same " \
    "enrollment token; delete the agent on the manager so a retry can succeed."
#define LOST_KEYLESS_REGISTRATION_CAUSE_MSG(clause) \
    "Enrollment was refused as a duplicate after an earlier attempt in this start " clause ". The manager " \
    "most likely registered this agent from that attempt, unless another agent already uses this name or " \
    "address. The agent keeps retrying; if the agent the manager lists under this name has never " \
    "connected, delete it so a retry can succeed."
#define LOST_KEYLESS_REGISTRATION_MSG LOST_KEYLESS_REGISTRATION_CAUSE_MSG("timed out or got no answer")
#define LOST_TOKEN_USE_CAUSE_MSG(clause) \
    "An earlier attempt with this token " clause ". It most likely registered this agent and used the " \
    "token's last use. Delete the agent on the manager before enrolling again with a new enrollment token."
#define TOKEN_USE_EXHAUSTED_MSG \
    "Enrollment token " TEST_TOKEN_KID " has no uses left (code 9024). A new enrollment token is needed."
#define GENERIC_DUPLICATE_MSG "Enrollment rejected by the manager: duplicate agent. Duplicate name"
#define GENERIC_SIGNATURE_MSG \
    "Enrollment rejected by the manager: the credential's signature was refused: Invalid client " \
    "authentication. This will keep failing until the credential is corrected on the manager; the " \
    "agent is keeping the one it has and retrying."
#define TEST_TOKEN_KID "AAAAAAAAAAAAAAAAAAAAAA"
#define OTHER_TOKEN_KID "BBBBBBBBBBBBBBBBBBBBBB"

static void note_timed_out_attempt(const char *kid, const char *name) {
    hc_enroll_result_t lost = {0};

    lost.request_sent = true;
    strncpy(lost.transport_error, "(28) Timeout was reached", sizeof(lost.transport_error) - 1);
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&lost, kid, name), W_ENROLL_ERR_TRANSPORT);
}

/* A 200 that is not JSON: the manager applied the attempt and the agent cannot read the result. */
static void note_unreadable_answer(const char *kid, const char *name) {
    hc_enroll_result_t unusable = {0};

    unusable.http_code = 200;
    strncpy(unusable.body, "not json", sizeof(unusable.body) - 1);
    expect_string(__wrap__merror, formatted_msg, "Enrollment response is not valid JSON.");
    assert_int_equal(w_enrollment_process_response(&unusable, kid, name), W_ENROLL_ERR_SERVER);
}

static void note_unsent_failure(const char *kid, const char *error) {
    hc_enroll_result_t unsent = {0};

    strncpy(unsent.transport_error, error, sizeof(unsent.transport_error) - 1);
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&unsent, kid, NULL), W_ENROLL_ERR_TRANSPORT);
}

static void test_lost_answer_then_invalid_signature_explains_the_rotation(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    note_timed_out_attempt("001", NULL);
    set_error_body(&result, 401, "\"invalid_signature\"", "Invalid client authentication");

    expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_MSG);
    assert_int_equal(w_enrollment_process_response(&result, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

static void test_invalid_signature_without_a_lost_answer_keeps_the_generic_advice(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    set_error_body(&result, 401, "\"invalid_signature\"", "Invalid client authentication");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: the credential's signature was refused: Invalid "
                  "client authentication. This will keep failing until the credential is corrected on "
                  "the manager; the agent is keeping the one it has and retrying.");
    assert_int_equal(w_enrollment_process_response(&result, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* A token-signed attempt is not retried by its callers, so the line must not claim it is. */
static void test_invalid_signature_on_an_enrollment_token_does_not_claim_a_retry(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    set_error_body(&result, 401, "\"invalid_signature\"", "Invalid client authentication");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: the enrollment token's signature was refused: "
                  "Invalid client authentication.");
    assert_int_equal(w_enrollment_process_response(&result, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_AUTH_RETRY);
}

static void test_a_request_that_never_left_the_agent_is_not_a_lost_answer(void **state) {
    (void)state;
    hc_enroll_result_t never_sent = {0};
    hc_enroll_result_t result = {0};

    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&never_sent, NULL, NULL), W_ENROLL_ERR_TRANSPORT);

    set_error_body(&result, 409, "9030", "Re-enrollment already in progress");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Re-enrollment already in progress");
    assert_int_equal(w_enrollment_process_response(&result, "001", NULL), W_ENROLL_ERR_DUPLICATE);
}

static void test_outcome_unknown_503_then_pending_rotation_is_explained(void **state) {
    (void)state;
    hc_enroll_result_t unknown = {0};
    hc_enroll_result_t pending = {0};

    set_error_body(&unknown, 503, "-2", "Enrollment outcome unknown");
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&unknown, "001", NULL), W_ENROLL_ERR_SERVER);

    set_error_body(&pending, 409, "9030", "Re-enrollment already in progress");
    expect_string(__wrap__merror, formatted_msg, ROTATION_PENDING_MSG);
    assert_int_equal(w_enrollment_process_response(&pending, "001", NULL), W_ENROLL_ERR_DUPLICATE);
}

static void test_503_that_never_reached_authd_is_not_a_lost_answer(void **state) {
    (void)state;
    hc_enroll_result_t unavailable = {0};
    hc_enroll_result_t pending = {0};

    set_error_body(&unavailable, 503, "-1", "Enrollment service temporarily unavailable");
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&unavailable, "001", NULL), W_ENROLL_ERR_SERVER);

    set_error_body(&pending, 409, "9030", "Re-enrollment already in progress");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Re-enrollment already in progress");
    assert_int_equal(w_enrollment_process_response(&pending, "001", NULL), W_ENROLL_ERR_DUPLICATE);
}

static void test_lost_answer_then_duplicate_name_for_a_token_names_the_cause(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    const char *codes[] = {"9007", "9008"};
    size_t i;

    for (i = 0; i < 2; i++) {
        note_timed_out_attempt(TEST_TOKEN_KID, NULL);
        set_error_body(&result, 409, codes[i], "Duplicate name");
        expect_string(__wrap__merror, formatted_msg, LOST_REGISTRATION_MSG);
        assert_int_equal(w_enrollment_process_response(&result, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_DUPLICATE);
    }
}

/* The advice for a lost answer is logged once too, and a generic refusal logged just before with the
 * same reason does not hold it off. */
static void test_repeated_duplicate_after_a_lost_answer_is_an_error_once(void **state) {
    (void)state;
    static const struct {
        const char *kid;
        const char *name;
        const char *code;
        const char *error_line;
    } cases[] = {
        {TEST_TOKEN_KID, NULL, "9008", LOST_REGISTRATION_MSG},
        {NULL, "test-agent", "9007", LOST_KEYLESS_REGISTRATION_MSG},
        {"001", NULL, "9030", ROTATION_PENDING_MSG},
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        hc_enroll_result_t result = {0};

        set_error_body(&result, 409, cases[i].code, "Refused");

        expect_string(__wrap__merror, formatted_msg, "Enrollment rejected by the manager: duplicate agent. Refused");
        assert_int_equal(w_enrollment_process_response(&result, cases[i].kid, cases[i].name), W_ENROLL_ERR_DUPLICATE);

        note_timed_out_attempt(cases[i].kid, cases[i].name);

        expect_string(__wrap__merror, formatted_msg, cases[i].error_line);
        assert_int_equal(w_enrollment_process_response(&result, cases[i].kid, cases[i].name), W_ENROLL_ERR_DUPLICATE);

        expect_string(__wrap__mdebug1, formatted_msg,
                      "Enrollment still rejected by the manager (HTTP 409): Refused; retrying.");
        assert_int_equal(w_enrollment_process_response(&result, cases[i].kid, cases[i].name), W_ENROLL_ERR_DUPLICATE);
    }
}

/* The security-relevant half: without an ambiguous predecessor, or without a kid or a name to tie
 * it to, a duplicate is reported as before. */
static void test_duplicate_name_without_a_lost_answer_stays_generic(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    set_error_body(&result, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Duplicate name");
    assert_int_equal(w_enrollment_process_response(&result, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_DUPLICATE);

    note_timed_out_attempt(NULL, NULL);
    w_enrollment_refusal_reset(); /* The same refusal again: without this it is a debug line. */
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Duplicate name");
    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_DUPLICATE);
}

static void test_clearing_the_lost_answer_restores_the_generic_message(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    note_timed_out_attempt(TEST_TOKEN_KID, NULL);
    w_enrollment_clear_outcome_unknown();

    set_error_body(&result, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment rejected by the manager: duplicate agent. Duplicate name");
    assert_int_equal(w_enrollment_process_response(&result, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_DUPLICATE);
}

/* Connection refused, DNS failure and a connect timeout never reached the manager, so they must
 * not make a later genuine refusal read as the consequence of a lost answer. */
static void test_a_failure_before_the_request_was_sent_keeps_later_refusals_generic(void **state) {
    (void)state;
    hc_enroll_result_t signature = {0};
    hc_enroll_result_t duplicate = {0};

    note_unsent_failure("001", "(7) Failed to connect to 192.168.1.10 port 1515: Connection refused");
    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, GENERIC_SIGNATURE_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);

    note_unsent_failure(TEST_TOKEN_KID, "(6) Could not resolve host: manager.example");
    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, GENERIC_DUPLICATE_MSG);
    assert_int_equal(w_enrollment_process_response(&duplicate, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_DUPLICATE);
}

/* The agent's client certificate refused after the request went out (TLS 1.3 reports it on the
 * first read) is a verdict, not a lost answer. */
static void test_a_tls_rejection_is_not_a_lost_answer(void **state) {
    (void)state;
    hc_enroll_result_t rejected = {0};
    hc_enroll_result_t duplicate = {0};

    rejected.request_sent = true;
    strncpy(rejected.transport_error, "error:0A00045C:SSL routines::tlsv13 alert certificate required",
            sizeof(rejected.transport_error) - 1);
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&rejected, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_TRANSPORT);

    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, GENERIC_DUPLICATE_MSG);
    assert_int_equal(w_enrollment_process_response(&duplicate, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_DUPLICATE);
}

static void test_a_lost_answer_does_not_explain_another_credentials_refusal(void **state) {
    (void)state;
    hc_enroll_result_t duplicate = {0};
    hc_enroll_result_t signature = {0};

    note_timed_out_attempt(TEST_TOKEN_KID, NULL);
    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, GENERIC_DUPLICATE_MSG);
    assert_int_equal(w_enrollment_process_response(&duplicate, OTHER_TOKEN_KID, NULL), W_ENROLL_ERR_DUPLICATE);

    note_timed_out_attempt("001", NULL);
    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, GENERIC_SIGNATURE_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "002", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* The retry loop goes on refusing the same stale credential: every refusal is the one incident,
 * so each is explained, not only the first. */
static void test_repeated_refusals_of_the_same_credential_are_all_explained(void **state) {
    (void)state;
    hc_enroll_result_t signature = {0};
    hc_enroll_result_t pending = {0};
    hc_enroll_result_t exhausted = {0};
    int i;

    note_timed_out_attempt("001", NULL);
    set_error_body(&pending, 409, "9030", "Re-enrollment already in progress");
    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");

    expect_string(__wrap__merror, formatted_msg, ROTATION_PENDING_MSG);
    assert_int_equal(w_enrollment_process_response(&pending, "001", NULL), W_ENROLL_ERR_DUPLICATE);

    for (i = 0; i < 2; i++) {
        expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_MSG);
        assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
    }

    note_timed_out_attempt(TEST_TOKEN_KID, NULL);
    set_error_body(&exhausted, 403, "9024", "Token has no uses left");

    for (i = 0; i < 2; i++) {
        expect_string(__wrap__merror, formatted_msg,
                      "Enrollment token " TEST_TOKEN_KID " has no uses left (code 9024). A new enrollment token is needed.");
        expect_string(__wrap__merror, formatted_msg, LOST_TOKEN_USE_MSG);
        assert_int_equal(w_enrollment_process_response(&exhausted, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_AUTH_FATAL);
    }
}

/* A later ambiguous attempt for another credential replaces the record, so the first one's
 * refusals are no longer blamed on a lost answer. */
static void test_a_lost_answer_for_another_credential_replaces_the_record(void **state) {
    (void)state;
    hc_enroll_result_t signature = {0};

    note_timed_out_attempt("001", NULL);
    note_timed_out_attempt("002", NULL);
    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");

    expect_string(__wrap__merror, formatted_msg, GENERIC_SIGNATURE_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* A 4xx verdict settles the earlier attempt: a refusal that comes later is not its consequence. */
static void test_a_verdict_clears_the_lost_answer(void **state) {
    (void)state;
    hc_enroll_result_t other = {0};
    hc_enroll_result_t signature = {0};

    note_timed_out_attempt("001", NULL);
    other.http_code = 400;
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&other, "001", NULL), W_ENROLL_ERR_INVALID_REQUEST);

    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, GENERIC_SIGNATURE_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* A rate limit, a request timeout or a server error is not a verdict on the lost attempt, so the
 * explanation holds. */
static void test_a_rate_limit_timeout_or_server_error_keeps_the_lost_answer(void **state) {
    (void)state;
    hc_enroll_result_t rate_limited = {0};
    hc_enroll_result_t timed_out = {0};
    hc_enroll_result_t proxy_auth = {0};
    hc_enroll_result_t failing = {0};
    hc_enroll_result_t signature = {0};

    note_timed_out_attempt("001", NULL);

    rate_limited.http_code = 429;
    expect_any(__wrap__minfo, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&rate_limited, "001", NULL), W_ENROLL_ERR_SERVER);

    timed_out.http_code = 408;
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&timed_out, "001", NULL), W_ENROLL_ERR_SERVER);

    proxy_auth.http_code = 407;
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&proxy_auth, "001", NULL), W_ENROLL_ERR_SERVER);

    failing.http_code = 500;
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&failing, "001", NULL), W_ENROLL_ERR_SERVER);

    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

static void test_lost_answer_then_token_use_exhausted_names_the_cause(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    note_timed_out_attempt(TEST_TOKEN_KID, NULL);
    set_error_body(&result, 403, "9024", "Token has no uses left");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment token " TEST_TOKEN_KID " has no uses left (code 9024). A new enrollment token is needed.");
    expect_string(__wrap__merror, formatted_msg, LOST_TOKEN_USE_MSG);
    assert_int_equal(w_enrollment_process_response(&result, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_AUTH_FATAL);
}

static void test_token_use_exhausted_without_a_lost_answer_or_for_another_token_is_generic(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    set_error_body(&result, 403, "9024", "Token has no uses left");
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment token " TEST_TOKEN_KID " has no uses left (code 9024). A new enrollment token is needed.");
    assert_int_equal(w_enrollment_process_response(&result, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_AUTH_FATAL);

    note_timed_out_attempt(OTHER_TOKEN_KID, NULL);
    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment token " TEST_TOKEN_KID " has no uses left (code 9024). A new enrollment token is needed.");
    assert_int_equal(w_enrollment_process_response(&result, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_AUTH_FATAL);
}

static void test_is_token_kid_tells_a_token_id_from_a_reenrollment_one(void **state) {
    (void)state;
    assert_true(w_enrollment_is_token_kid(TEST_TOKEN_KID));
    assert_true(w_enrollment_is_token_kid("ab-_CD0123456789abcdEF"));
    assert_false(w_enrollment_is_token_kid("001"));
    assert_false(w_enrollment_is_token_kid(""));
    assert_false(w_enrollment_is_token_kid(NULL));
    assert_false(w_enrollment_is_token_kid("AAAAAAAAAAAAAAAAAAAA!A"));
    assert_string_equal(w_enrollment_token_id_or_unknown(TEST_TOKEN_KID), TEST_TOKEN_KID);
    assert_string_equal(w_enrollment_token_id_or_unknown("001"), "(id unknown)");
}

/* A 200 the agent cannot use: the manager applied the enrollment, so the retry is refused, and the
 * explanation names the unreadable answer rather than a timeout. */
static void test_an_unusable_200_then_invalid_signature_names_an_unreadable_answer(void **state) {
    (void)state;
    hc_enroll_result_t signature = {0};

    note_unreadable_answer("001", NULL);

    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_ANSWERED_MSG(UNREADABLE_CLAUSE));
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

static void test_an_invalid_200_then_duplicate_names_an_unreadable_answer(void **state) {
    (void)state;
    hc_enroll_result_t invalid = {0};
    hc_enroll_result_t duplicate = {0};

    invalid.http_code = 200;
    strncpy(invalid.body, "{\"id\":\"001\"}", sizeof(invalid.body) - 1);
    expect_string(__wrap__merror, formatted_msg, "Enrollment response has a missing or invalid field.");
    assert_int_equal(w_enrollment_process_response(&invalid, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_SERVER);

    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg,
                  LOST_TOKEN_REGISTRATION_CAUSE_MSG(UNREADABLE_CLAUSE));
    assert_int_equal(w_enrollment_process_response(&duplicate, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_DUPLICATE);
}

/* A proxy that answers 504 may have forwarded the request before it gave up. */
static void test_a_504_then_invalid_signature_explains_the_rotation(void **state) {
    (void)state;
    hc_enroll_result_t gateway = {0};
    hc_enroll_result_t signature = {0};

    gateway.http_code = 504;
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&gateway, "001", NULL), W_ENROLL_ERR_SERVER);

    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* A 502 is an intermediary's own failure, not a request it forwarded. */
static void test_a_502_is_not_a_lost_answer(void **state) {
    (void)state;
    hc_enroll_result_t gateway = {0};
    hc_enroll_result_t duplicate = {0};

    gateway.http_code = 502;
    gateway.request_sent = true;
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&gateway, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_SERVER);

    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, GENERIC_DUPLICATE_MSG);
    assert_int_equal(w_enrollment_process_response(&duplicate, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_DUPLICATE);
}

/* Without a kid (a token without a key, the password, open enrollment) the attempt is tied to the
 * name it requested. 9007 comes first when the agent requests a fixed address. */
static void test_lost_keyless_answer_then_duplicate_for_the_same_name_names_the_cause(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    const char *codes[] = {"9007", "9008"};
    const char *kids[] = {NULL, ""};
    size_t i, k;

    for (k = 0; k < 2; k++) {
        for (i = 0; i < 2; i++) {
            note_timed_out_attempt(kids[k], "test-agent");
            set_error_body(&result, 409, codes[i], "Duplicate name");
            expect_string(__wrap__merror, formatted_msg, LOST_KEYLESS_REGISTRATION_MSG);
            assert_int_equal(w_enrollment_process_response(&result, kids[k], "test-agent"), W_ENROLL_ERR_DUPLICATE);
        }
    }
}

static void test_outcome_unknown_503_then_keyless_duplicate_keeps_the_timeout_wording(void **state) {
    (void)state;
    hc_enroll_result_t unknown = {0};
    hc_enroll_result_t duplicate = {0};

    set_error_body(&unknown, 503, "-2", "Enrollment outcome unknown");
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&unknown, NULL, "test-agent"), W_ENROLL_ERR_SERVER);

    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, LOST_KEYLESS_REGISTRATION_MSG);
    assert_int_equal(w_enrollment_process_response(&duplicate, NULL, "test-agent"), W_ENROLL_ERR_DUPLICATE);
}

static void test_a_keyless_lost_answer_does_not_explain_another_name(void **state) {
    (void)state;
    hc_enroll_result_t duplicate = {0};

    note_timed_out_attempt(NULL, "test-agent");
    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, GENERIC_DUPLICATE_MSG);
    assert_int_equal(w_enrollment_process_response(&duplicate, NULL, "other-agent"), W_ENROLL_ERR_DUPLICATE);
}

/* A name and a kid never match each other, even when they read the same. */
static void test_a_keyless_lost_answer_does_not_explain_a_keyed_refusal(void **state) {
    (void)state;
    hc_enroll_result_t signature = {0};
    hc_enroll_result_t duplicate = {0};

    note_timed_out_attempt(NULL, "001");
    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, GENERIC_SIGNATURE_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "001", "001"), W_ENROLL_ERR_AUTH_RETRY);

    note_timed_out_attempt(NULL, TEST_TOKEN_KID);
    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, GENERIC_DUPLICATE_MSG);
    assert_int_equal(w_enrollment_process_response(&duplicate, TEST_TOKEN_KID, TEST_TOKEN_KID),
                     W_ENROLL_ERR_DUPLICATE);

    note_timed_out_attempt(TEST_TOKEN_KID, "test-agent");
    w_enrollment_refusal_reset(); /* The same refusal again: without this it is a debug line. */
    expect_string(__wrap__merror, formatted_msg, GENERIC_DUPLICATE_MSG);
    assert_int_equal(w_enrollment_process_response(&duplicate, NULL, TEST_TOKEN_KID), W_ENROLL_ERR_DUPLICATE);
}

static void test_a_malformed_secret_200_then_invalid_signature_names_an_unreadable_answer(void **state) {
    (void)state;
    hc_enroll_result_t malformed = {0};
    hc_enroll_result_t signature = {0};

    malformed.http_code = 200;
    strncpy(malformed.body,
            "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\","
            "\"reenroll_secret\":\"tooshort\"}",
            sizeof(malformed.body) - 1);
    expect_valid_ip("10.0.0.1");
    expect_string(__wrap__merror, formatted_msg, "Enrollment response carries a malformed re-enrollment secret.");
    assert_int_equal(w_enrollment_process_response(&malformed, "001", NULL), W_ENROLL_ERR_SERVER);

    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_ANSWERED_MSG(UNREADABLE_CLAUSE));
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

static void test_an_unusable_200_then_token_use_exhausted_names_an_unreadable_answer(void **state) {
    (void)state;
    hc_enroll_result_t exhausted = {0};

    note_unreadable_answer(TEST_TOKEN_KID, NULL);

    set_error_body(&exhausted, 403, "9024", "Token has no uses left");
    expect_string(__wrap__merror, formatted_msg, TOKEN_USE_EXHAUSTED_MSG);
    expect_string(__wrap__merror, formatted_msg, LOST_TOKEN_USE_CAUSE_MSG(UNREADABLE_CLAUSE));
    assert_int_equal(w_enrollment_process_response(&exhausted, TEST_TOKEN_KID, NULL), W_ENROLL_ERR_AUTH_FATAL);
}

static void test_an_unusable_200_then_pending_rotation_names_an_unreadable_answer(void **state) {
    (void)state;
    hc_enroll_result_t pending = {0};

    note_unreadable_answer("001", NULL);

    set_error_body(&pending, 409, "9030", "Re-enrollment already in progress");
    expect_string(__wrap__merror, formatted_msg,
                  "A re-enrollment is already in progress on the manager after an earlier attempt of this "
                  "agent " UNREADABLE_CLAUSE ". That attempt most likely rotated the credential. The agent "
                  "keeps retrying; if the retries are then refused as an invalid signature, delete this "
                  "agent on the manager and enroll it again with a new enrollment token.");
    assert_int_equal(w_enrollment_process_response(&pending, "001", NULL), W_ENROLL_ERR_DUPLICATE);
}

/* The answer that could not be used is known to have been applied: a retry that then goes
 * unanswered does not turn it into a timeout. */
static void test_an_unanswered_retry_does_not_hide_an_unusable_200(void **state) {
    (void)state;
    hc_enroll_result_t unknown = {0};
    hc_enroll_result_t duplicate = {0};

    note_unreadable_answer(NULL, "test-agent");

    set_error_body(&unknown, 503, "-2", "Enrollment outcome unknown");
    expect_any(__wrap__merror, formatted_msg);
    assert_int_equal(w_enrollment_process_response(&unknown, NULL, "test-agent"), W_ENROLL_ERR_SERVER);
    note_timed_out_attempt(NULL, "test-agent");

    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, LOST_KEYLESS_REGISTRATION_CAUSE_MSG(UNREADABLE_CLAUSE));
    assert_int_equal(w_enrollment_process_response(&duplicate, NULL, "test-agent"), W_ENROLL_ERR_DUPLICATE);
}

static void test_an_unusable_200_after_a_timeout_names_the_answer(void **state) {
    (void)state;
    hc_enroll_result_t signature = {0};

    note_timed_out_attempt("001", NULL);
    note_unreadable_answer("001", NULL);

    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_ANSWERED_MSG(UNREADABLE_CLAUSE));
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* That precedence holds only for the same credential: a lost answer for another one replaces it. */
static void test_a_timeout_for_another_credential_replaces_an_unusable_200(void **state) {
    (void)state;
    hc_enroll_result_t signature = {0};

    note_unreadable_answer("001", NULL);
    note_timed_out_attempt("002", NULL);

    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "002", NULL), W_ENROLL_ERR_AUTH_RETRY);

    note_unreadable_answer("001", NULL);
    note_timed_out_attempt("002", NULL);
    expect_string(__wrap__merror, formatted_msg, GENERIC_SIGNATURE_MSG);
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

/* A 429 is the manager's node-wide enrollment rate limit, not a verdict on this request: retryable
 * (W_ENROLL_ERR_SERVER, which both enrollment loops ramp on), and named at info level so a mass
 * enrollment does not read as a failure of each agent. */
static void test_process_response_429_is_rate_limited_and_retryable(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 429;

    expect_string(__wrap__minfo, formatted_msg, "Enrollment is being rate-limited by the manager; retrying.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
}

static void test_process_response_unrecognized_status_is_server_error(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 500;

    expect_string(__wrap__merror, formatted_msg, "Enrollment failed with unexpected HTTP status 500.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
}

/* The HTTPS server's own 500 (an exception caught at the transport barrier) uses the flat
 * envelope; its message must reach the log instead of being dropped by the nested-only parser. */
static void test_process_response_flat_500_logs_the_manager_message(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 500;
    snprintf(result.body, sizeof(result.body), "%s", "{\"error\":\"Internal server error\",\"code\":500}");

    expect_string(__wrap__merror, formatted_msg,
                  "Enrollment failed with unexpected HTTP status 500. Internal server error");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
}

/* An authd failure that /enroll maps to 500 keeps the nested envelope; its message still shows. */
static void test_process_response_nested_500_logs_the_manager_message(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    set_error_body(&result, 500, "9999", "authd failure");

    expect_string(__wrap__merror, formatted_msg, "Enrollment failed with unexpected HTTP status 500. authd failure");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
}

static void test_process_response_200_with_malformed_json_is_server_error(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 200;
    strncpy(result.body, "not json", sizeof(result.body) - 1);

    expect_string(__wrap__merror, formatted_msg, "Enrollment response is not valid JSON.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
}

static void test_process_response_200_missing_field_is_server_error(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};
    result.http_code = 200;
    strncpy(result.body, "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\"}", sizeof(result.body) - 1);

    expect_string(__wrap__merror, formatted_msg, "Enrollment response has a missing or invalid field.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
}

/* ---- the 200 path: client.keys and the re-enrollment secret (#39064) ----
 *
 * KEYS_FILE and AGENT_REENROLL_SECRET are relative paths, so these run the real writers against
 * real files under etc/, the same way test_token_bootstrap.c does. The write ORDER is the point of
 * several of them, and a mocked filesystem would prove nothing about it.
 */

#define VALID_SECRET "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static void remove_200_paths(void) {
    reset_staged_hooks();
    unlink(KEYS_FILE);
    unlink(AGENT_REENROLL_SECRET);
    unlink(AGENT_ENROLLMENT_TOKEN_FILE);
    unlink(AUTHD_PASS);
}

static int setup_200_test(void **state) {
    mkdir("etc", 0755);
    remove_200_paths();
    return setup_test(state);
}

/* Only the debug channel, and only for the 200-path tests: the two TempFile() calls (the secret
 * and client.keys) each log an FSTAT_ERROR mdebug1 when replacing a file that does not exist yet,
 * and the store logs one of its own. None of that is what these tests assert. Declared in the test
 * body, not the fixture: cmocka checks a setup function's queue when setup returns, and an
 * "always" entry left there is reported as an unchecked leftover. */
#define ignore_debug_lines() expect_any_always(__wrap__mdebug1, formatted_msg)
/* Used only by the tests that actually write a file: cmocka reports an "always" entry that never
 * matched a call as a leftover, so the tests that refuse the response before anything is written
 * must not declare one. */

static int teardown_200_test(void **state) {
    remove_200_paths();
    return teardown_test(state);
}

/* The key HKDF-SHA256 derives from VALID_SECRET under the label WAZUH-REENROLL-KEY. Frozen: it
 * must equal what deriveReenrollKey() produces on the manager side. */
#define DERIVED_FROM_VALID_SECRET "c0e0fa3373094b56e0465367044a0126c4bd82329868053b8f063b9badd20b1e"

static void write_text_file(const char *path, const char *contents) {
    FILE *fp = fopen(path, "w");
    assert_non_null(fp);
    fputs(contents, fp);
    fclose(fp);
}

static void set_key_entry(const char *id, const char *name, const char *raw_key) {
    os_calloc(1, sizeof(keyentry *), keys.keyentries);
    os_calloc(1, sizeof(keyentry), keys.keyentries[0]);
    os_strdup(id, keys.keyentries[0]->id);
    os_strdup(name, keys.keyentries[0]->name);
    os_strdup(raw_key, keys.keyentries[0]->raw_key);
    keys.keysize = 1;
}

static void set_body(hc_enroll_result_t *result, const char *body) {
    result->http_code = 200;
    strncpy(result->body, body, sizeof(result->body) - 1);
}

static char *read_file_line(const char *path) {
    static char buffer[512];
    FILE *fp = fopen(path, "r");
    assert_non_null(fp);
    memset(buffer, 0, sizeof(buffer));
    assert_non_null(fgets(buffer, sizeof(buffer), fp));
    fclose(fp);
    return buffer;
}

/* ---- build_request: the credential it chooses (#39064) ---- */

/* The agent's own secret beats the fleet-wide password. Both are on disk here, and the request
 * must carry the keyed credential and no password at all -- signing with both would misreport to
 * the manager, and to any audit trail, what actually authenticated the request. */
static void test_build_request_prefers_the_reenroll_secret_over_the_password(void **state) {
    (void)state;
    w_enroll_request_t request;

    ignore_debug_lines();
    assert_int_equal(w_reenroll_secret_store("001", VALID_SECRET), 0);
    os_strdup(AUTHD_PASS, agt->enrollment.authorization_pass_path);
    write_text_file(AUTHD_PASS, "fleet-secret\n");

    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "Re-enrolling with this agent's own re-enrollment secret.");

    assert_int_equal(w_enrollment_build_request(&request), 0);
    assert_null(request.password);
    assert_string_equal(request.enroll_kid, "001");
    /* The frozen vector: HKDF of the stored secret under WAZUH-REENROLL-KEY. Asserted as a value,
     * not just as non-empty, because this is the one place the agent's derivation has to agree
     * with authd's -- jwt/testVectors.hpp holds the same pair. */
    assert_string_equal(request.enroll_key_hex, DERIVED_FROM_VALID_SECRET);

    w_enroll_request_destroy(&request);
    unlink(AUTHD_PASS);
}

/* With no secret stored, nothing changes: the password path is exactly as it was. */
static void test_build_request_without_a_secret_uses_the_password(void **state) {
    (void)state;
    w_enroll_request_t request;

    os_strdup(AUTHD_PASS, agt->enrollment.authorization_pass_path);
    write_text_file(AUTHD_PASS, "fleet-secret\n");

    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "Using password specified on file: etc/authd.pass");

    assert_int_equal(w_enrollment_build_request(&request), 0);
    assert_string_equal(request.password, "fleet-secret");
    assert_null(request.enroll_kid);
    assert_null(request.enroll_key_hex);

    w_enroll_request_destroy(&request);
    unlink(AUTHD_PASS);
}

/* The `kid` comes from the STORE, not from client.keys: the store is what the manager verifies
 * the secret against, and the case this credential exists for is the one where client.keys is
 * gone or stale. A disagreement is a warning, not a reason to present the other id. */
static void test_build_request_kid_comes_from_the_store_not_client_keys(void **state) {
    (void)state;
    w_enroll_request_t request;

    ignore_debug_lines();
    assert_int_equal(w_reenroll_secret_store("007", VALID_SECRET), 0);
    set_key_entry("001", "agent01", "abc123");

    expect_string(__wrap__mwarn, formatted_msg,
                  "The re-enrollment secret is stored for agent '007' but client.keys holds '001'; "
                  "re-enrolling as '007', which is the id the manager verifies the secret against.");
    expect_enrolling_as_line();
    expect_string(__wrap__minfo, formatted_msg, "Re-enrolling with this agent's own re-enrollment secret.");

    assert_int_equal(w_enrollment_build_request(&request), 0);
    assert_string_equal(request.enroll_kid, "007");

    w_enroll_request_destroy(&request);
}

static void test_process_response_200_stores_the_reenroll_secret(void **state) {
    (void)state;
    ignore_debug_lines();
    hc_enroll_result_t result = {0};
    char id[W_REENROLL_ID_SIZE];
    char secret[W_REENROLL_SECRET_SIZE];

    set_body(&result,
             "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\","
             "\"reenroll_secret\":\"" VALID_SECRET "\"}");
    expect_valid_ip("10.0.0.1");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_OK);

    assert_int_equal(w_reenroll_secret_load(id, sizeof(id), secret, sizeof(secret)), 1);
    assert_string_equal(id, "001");
    assert_string_equal(secret, VALID_SECRET);
    assert_string_equal(read_file_line(KEYS_FILE), "001 agent01 10.0.0.1 abc123\n");
}

/* An older manager, or a path that mints none: the four required fields still enroll the agent.
 * Absent is not malformed. */
static void test_process_response_200_without_a_secret_still_enrolls(void **state) {
    (void)state;
    ignore_debug_lines();
    hc_enroll_result_t result = {0};

    set_body(&result, "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\"}");
    expect_valid_ip("10.0.0.1");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_OK);
    assert_int_equal(IsFile(AGENT_REENROLL_SECRET), -1);
    assert_string_equal(read_file_line(KEYS_FILE), "001 agent01 10.0.0.1 abc123\n");
}

/* A secret that arrives unusable fails the WHOLE response. The manager rotated its own copy before
 * answering, so a secret we cannot store is one nobody holds any more -- and accepting the key
 * alone is exactly how an agent ends up enrolled but unrecoverable. */
static void test_process_response_200_malformed_secret_is_server_error(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    set_body(&result,
             "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\","
             "\"reenroll_secret\":\"tooshort\"}");
    expect_valid_ip("10.0.0.1");
    expect_string(__wrap__merror, formatted_msg, "Enrollment response carries a malformed re-enrollment secret.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);

    /* And client.keys was never written: the refusal has to come BEFORE the key lands, or the
     * agent is left holding a key whose secret it rejected. */
    assert_int_equal(IsFile(KEYS_FILE), -1);
    assert_int_equal(IsFile(AGENT_REENROLL_SECRET), -1);
}

/* A `reenroll_secret` of the wrong JSON type is refused the same way -- not silently skipped as
 * though it were absent. */
static void test_process_response_200_non_string_secret_is_server_error(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    set_body(&result,
             "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\","
             "\"reenroll_secret\":42}");
    expect_valid_ip("10.0.0.1");
    expect_string(__wrap__merror, formatted_msg, "Enrollment response carries a malformed re-enrollment secret.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);
    assert_int_equal(IsFile(KEYS_FILE), -1);
}

/* The DoD's interrupted-rotation guarantee, asserted through the observable order rather than
 * assumed: with the store already holding the previous secret, a response whose secret is refused
 * must leave that previous secret intact and write no key. */
static void test_process_response_200_refusal_leaves_the_previous_secret_usable(void **state) {
    (void)state;
    ignore_debug_lines();
    hc_enroll_result_t result = {0};
    char id[W_REENROLL_ID_SIZE];
    char secret[W_REENROLL_SECRET_SIZE];

    assert_int_equal(w_reenroll_secret_store("001", VALID_SECRET), 0);

    set_body(&result,
             "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\","
             "\"reenroll_secret\":\"nothex\"}");
    expect_valid_ip("10.0.0.1");
    expect_string(__wrap__merror, formatted_msg, "Enrollment response carries a malformed re-enrollment secret.");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_ERR_SERVER);

    assert_int_equal(w_reenroll_secret_load(id, sizeof(id), secret, sizeof(secret)), 1);
    assert_string_equal(secret, VALID_SECRET);
    assert_int_equal(IsFile(KEYS_FILE), -1);
}

/* Rotation: the second enrollment's secret replaces the first, keyed to the same id. */
static void test_process_response_200_rotates_the_stored_secret(void **state) {
    (void)state;
    ignore_debug_lines();
    hc_enroll_result_t result = {0};
    char id[W_REENROLL_ID_SIZE];
    char secret[W_REENROLL_SECRET_SIZE];
    const char *rotated = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    assert_int_equal(w_reenroll_secret_store("001", VALID_SECRET), 0);

    set_body(&result,
             "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"def456\","
             "\"reenroll_secret\":\"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210\"}");
    expect_valid_ip("10.0.0.1");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_OK);

    assert_int_equal(w_reenroll_secret_load(id, sizeof(id), secret, sizeof(secret)), 1);
    assert_string_equal(secret, rotated);
}

/* ---- the fleet password is NOT the agent's to remove (#39064) ---- */

/* #39064 puts the removal in the package upgrade (DEB postinst, RPM %post, macOS postinstall, the
 * MSI's RemoveFleetEnrollmentPassword), explicitly "not the agent binary", so it happens once at
 * upgrade rather than on a condition that may never occur. An earlier revision of this branch had
 * the agent shred the file on the first enrollment that stored a secret; this test is what keeps
 * that from coming back, because nothing else would notice a file quietly deleted twice over. */
static void test_process_response_200_leaves_the_fleet_password_alone(void **state) {
    (void)state;
    hc_enroll_result_t result = {0};

    ignore_debug_lines();
    os_strdup(AUTHD_PASS, agt->enrollment.authorization_pass_path);
    write_text_file(AUTHD_PASS, "fleet-secret\n");

    set_body(&result,
             "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\","
             "\"reenroll_secret\":\"" VALID_SECRET "\"}");
    expect_valid_ip("10.0.0.1");
    expect_string(__wrap__minfo, formatted_msg, "Valid key received");

    assert_int_equal(w_enrollment_process_response(&result, NULL, NULL), W_ENROLL_OK);
    assert_int_equal(IsFile(AUTHD_PASS), 0);

    unlink(AUTHD_PASS);
}

/* ---- w_enrollment_apply_policy: the decision itself (#39064) ---- */

/* Everything that is or may be transient keeps the loop going. DISABLED is in this list on
 * purpose: an operator can re-enable enrollment, so waiting is the right answer. FORBIDDEN too:
 * a certificate or proxy the manager refused is also fixed by an operator, not by this agent. */
static void test_policy_retries_every_transient_status(void **state) {
    (void)state;
    static const w_enroll_status_t retryable[] = {
        W_ENROLL_ERR_TRANSPORT, W_ENROLL_ERR_INVALID_REQUEST, W_ENROLL_ERR_AUTH_RETRY,
        W_ENROLL_ERR_DISABLED, W_ENROLL_ERR_FORBIDDEN, W_ENROLL_ERR_DUPLICATE, W_ENROLL_ERR_SERVER};
    size_t i;

    for (i = 0; i < sizeof(retryable) / sizeof(retryable[0]); i++) {
        assert_int_equal(w_enrollment_apply_policy(retryable[i]), W_ENROLL_ACTION_RETRY);
    }
}

/* A credential the manager judged and refused: stop. This is the lab loop #39064 removes -- the
 * old code retried this for ever at the top of the ramp. */
static void test_policy_stops_on_a_fatal_rejection(void **state) {
    (void)state;
    assert_int_equal(w_enrollment_apply_policy(W_ENROLL_ERR_AUTH_FATAL), W_ENROLL_ACTION_STOP);
}

/* IDENTITY_GONE shreds the dead secret -- while it is on disk, build_request keeps preferring it
 * over the credential that still works -- and then continues, because a password is configured. */
static void test_policy_clears_the_dead_secret_and_falls_back_to_the_password(void **state) {
    (void)state;
    char id[W_REENROLL_ID_SIZE];
    char secret[W_REENROLL_SECRET_SIZE];

    ignore_debug_lines();
    assert_int_equal(w_reenroll_secret_store("001", VALID_SECRET), 0);
    os_strdup(AUTHD_PASS, agt->enrollment.authorization_pass_path);
    write_text_file(AUTHD_PASS, "fleet-secret\n");

    expect_string(__wrap__minfo, formatted_msg,
                  "The re-enrollment secret was rejected by the manager and has been removed.");
    expect_string(__wrap__minfo, formatted_msg, "Falling back to the configured enrollment credential.");

    assert_int_equal(w_enrollment_apply_policy(W_ENROLL_ERR_IDENTITY_GONE), W_ENROLL_ACTION_RETRY);

    assert_int_equal(IsFile(AGENT_REENROLL_SECRET), -1);
    assert_int_equal(w_reenroll_secret_load(id, sizeof(id), secret, sizeof(secret)), 0);

    unlink(AUTHD_PASS);
}

/* A still-unconsumed enrollment token is also a fallback: the bootstrap has not used it, so the
 * next start can. */
static void test_policy_falls_back_to_an_unconsumed_enrollment_token(void **state) {
    (void)state;

    ignore_debug_lines();
    assert_int_equal(w_reenroll_secret_store("001", VALID_SECRET), 0);
    write_text_file(AGENT_ENROLLMENT_TOKEN_FILE, "some-token-text\n");

    expect_any(__wrap__minfo, formatted_msg); /* secret removed */
    expect_string(__wrap__minfo, formatted_msg, "Falling back to the configured enrollment credential.");

    assert_int_equal(w_enrollment_apply_policy(W_ENROLL_ERR_IDENTITY_GONE), W_ENROLL_ACTION_RETRY);

    unlink(AGENT_ENROLLMENT_TOKEN_FILE);
}

/* Nothing configured to enroll with: retry anyway. Shredding the dead secret has already turned the
 * next attempt into a different request -- a credential-less one, which is exactly how an
 * open-enrolment agent got its identity in the first place -- so this is not the loop #39064
 * removed. Stopping here would strand a whole fleet whose manager was rebuilt, on a manager that
 * would re-enrol every one of them. The refusal that does stop the agent is a 403
 * (W_ENROLL_ERR_AUTH_FATAL), tested above. */
static void test_policy_retries_credential_less_when_nothing_is_configured(void **state) {
    (void)state;

    ignore_debug_lines();
    assert_int_equal(w_reenroll_secret_store("001", VALID_SECRET), 0);

    expect_any(__wrap__minfo, formatted_msg); /* secret removed */
    expect_string(__wrap__minfo, formatted_msg,
                  "No enrollment credential is configured; retrying enrollment without one. "
                  "This succeeds only where the manager accepts credential-less enrollment.");

    assert_int_equal(w_enrollment_apply_policy(W_ENROLL_ERR_IDENTITY_GONE), W_ENROLL_ACTION_RETRY);

    /* The retry is only defensible because the dead secret is gone: while it was on disk
     * build_request() would have signed with it again and earned the same rejection. */
    assert_int_equal(IsFile(AGENT_REENROLL_SECRET), -1);
}

/* An empty authd.pass is not a credential: a zero-byte file left behind by a failed install must
 * not make the agent announce a fallback it does not have. The action is RETRY either way, so what
 * this pins is which of the two the operator is told. */
static void test_policy_treats_an_empty_password_file_as_no_credential(void **state) {
    (void)state;

    ignore_debug_lines();
    assert_int_equal(w_reenroll_secret_store("001", VALID_SECRET), 0);
    os_strdup(AUTHD_PASS, agt->enrollment.authorization_pass_path);
    write_text_file(AUTHD_PASS, "");

    expect_any(__wrap__minfo, formatted_msg); /* secret removed */
    expect_string(__wrap__minfo, formatted_msg,
                  "No enrollment credential is configured; retrying enrollment without one. "
                  "This succeeds only where the manager accepts credential-less enrollment.");

    assert_int_equal(w_enrollment_apply_policy(W_ENROLL_ERR_IDENTITY_GONE), W_ENROLL_ACTION_RETRY);

    unlink(AUTHD_PASS);
}

/* ---- w_enrollment_store_key_entry(): the staged client.keys ---- */

#define STORED_KEY_LINE "001 test-agent any 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define PREVIOUS_KEY_LINE "007 old-agent any fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"

/* The staged copy gets client.keys's mode through the descriptor TempFile() returned, never by
 * name: by then the name can point at another file. */
static void test_store_key_entry_sets_the_mode_through_the_descriptor(void **state) {
    (void)state;
    struct stat info;

    ignore_debug_lines();

    assert_int_equal(w_enrollment_store_key_entry(STORED_KEY_LINE), 0);

    assert_int_equal(g_staged_chmods, 0);
    assert_int_equal(stat(KEYS_FILE, &info), 0);
    assert_int_equal(info.st_mode & 0777, 0640);
    assert_string_equal(read_file_line(KEYS_FILE), STORED_KEY_LINE "\n");
}

/* A staged copy that can be neither moved nor copied, here because its name no longer holds a
 * regular file, is a failed store, and nothing goes through client.keys' name: whatever that name
 * points at comes through untouched. */
static void test_store_key_entry_never_writes_through_a_swapped_name(void **state) {
    (void)state;

    write_text_file(KEYS_FILE, PREVIOUS_KEY_LINE "\n");
    write_text_file(SWAP_TARGET, SWAP_TARGET_CONTENT);
    g_fail_staged_rename = true;

    /* Allowed, not required: a regression should fail on the target below, not on a log line. */
    expect_any_count(__wrap__mdebug1, formatted_msg, -2);
    expect_any_count(__wrap__merror, formatted_msg, -2);
    expect_any_count(__wrap__mferror, formatted_msg, -2);

    assert_int_equal(w_enrollment_store_key_entry(STORED_KEY_LINE), -1);

    assert_false(g_fail_staged_rename);
    assert_string_equal(read_file_line(SWAP_TARGET), SWAP_TARGET_CONTENT);
}

/* A client.keys that rename() can't replace, as when it is a single-file bind mount, still gets the
 * key: copied into it, by a copy that never follows a link at either name. */
static void test_store_key_entry_copies_into_a_client_keys_rename_cannot_replace(void **state) {
    char content[128] = {0};
    int held;
    (void)state;

    write_text_file(KEYS_FILE, PREVIOUS_KEY_LINE "\n");
    /* The file a bind mount pins: the key has to land in it, not in one renamed over its name */
    held = open(KEYS_FILE, O_RDONLY);
    assert_int_not_equal(held, -1);
    g_busy_staged_rename = true;

    expect_any(__wrap__mdebug1, formatted_msg);

    assert_int_equal(w_enrollment_store_key_entry(STORED_KEY_LINE), 0);

    assert_true(pread(held, content, sizeof(content) - 1, 0) > 0);
    close(held);
    assert_string_equal(content, STORED_KEY_LINE "\n");
    assert_string_equal(read_file_line(KEYS_FILE), STORED_KEY_LINE "\n");
    assert_int_equal(IsFile(g_staged_name), -1);
}

#ifdef __linux__
/* A key that could not be written in full is not installed: client.keys keeps the key it had. */
static void test_store_key_entry_keeps_the_previous_key_when_the_write_fails(void **state) {
    (void)state;

    write_text_file(KEYS_FILE, PREVIOUS_KEY_LINE "\n");
    g_staged_disk_full = true;

    /* With the errno of the write that failed */
    expect_check(__wrap__merror, formatted_msg, log_line_contains,
                 (LargestIntegralType)(uintptr_t)"[(28)-(No space left on device)]");

    assert_int_equal(w_enrollment_store_key_entry(STORED_KEY_LINE), -1);

    assert_string_equal(read_file_line(KEYS_FILE), PREVIOUS_KEY_LINE "\n");
    assert_int_equal(IsFile(g_staged_name), -1);
}

/* The secret is written first, so the full disk hits it and client.keys is never reached. */
static void test_a_secret_store_failure_then_invalid_signature_names_the_local_store(void **state) {
    (void)state;
    ignore_debug_lines();
    hc_enroll_result_t result = {0};
    hc_enroll_result_t signature = {0};

    g_staged_disk_full = true;
    set_body(&result,
             "{\"id\":\"001\",\"name\":\"agent01\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\","
             "\"reenroll_secret\":\"" VALID_SECRET "\"}");
    expect_valid_ip("10.0.0.1");
    expect_check(__wrap__merror, formatted_msg, log_line_contains,
                 (LargestIntegralType)(uintptr_t)"[(28)-(No space left on device)]");
    assert_int_equal(w_enrollment_process_response(&result, "001", NULL), W_ENROLL_ERR_SERVER);
    assert_int_equal(IsFile(AGENT_REENROLL_SECRET), -1);
    assert_int_equal(IsFile(KEYS_FILE), -1);

    set_error_body(&signature, 401, "\"invalid_signature\"", "Invalid client authentication");
    expect_string(__wrap__merror, formatted_msg, LOST_ROTATION_ANSWERED_MSG(UNSTORED_CLAUSE));
    assert_int_equal(w_enrollment_process_response(&signature, "001", NULL), W_ENROLL_ERR_AUTH_RETRY);
}

static void test_a_key_store_failure_then_keyless_duplicate_names_the_local_store(void **state) {
    (void)state;
    ignore_debug_lines();
    hc_enroll_result_t result = {0};
    hc_enroll_result_t duplicate = {0};

    g_staged_disk_full = true;
    set_body(&result, "{\"id\":\"001\",\"name\":\"test-agent\",\"ip\":\"10.0.0.1\",\"key\":\"abc123\"}");
    expect_valid_ip("10.0.0.1");
    expect_check(__wrap__merror, formatted_msg, log_line_contains,
                 (LargestIntegralType)(uintptr_t)"[(28)-(No space left on device)]");
    assert_int_equal(w_enrollment_process_response(&result, NULL, "test-agent"), W_ENROLL_ERR_SERVER);
    assert_int_equal(IsFile(KEYS_FILE), -1);

    set_error_body(&duplicate, 409, "9008", "Duplicate name");
    expect_string(__wrap__merror, formatted_msg, LOST_KEYLESS_REGISTRATION_CAUSE_MSG(UNSTORED_CLAUSE));
    assert_int_equal(w_enrollment_process_response(&duplicate, NULL, "test-agent"), W_ENROLL_ERR_DUPLICATE);
}
#endif

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_build_request_minimal_body, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_includes_groups, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_explicit_agent_address, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_use_source_ip_sends_src_literal, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_rejects_incompatible_address_and_source_ip, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_rejects_invalid_agent_address, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_rejects_invalid_agent_name, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_includes_key_hash_when_a_key_exists, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_reads_password_from_file, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_no_password_file_yields_null_password, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_no_http_status_is_transport_error, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_transport_error_names_the_cause, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_400_is_invalid_request, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_without_a_class_is_retryable, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_reads_the_class_from_the_nested_envelope, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_unknown_agent_is_identity_gone, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_invalid_signature_retries_without_re_enrolling, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_unknown_agent_with_reenroll_kid_is_a_warning, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_invalid_signature_with_password_names_the_file, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_invalid_request_without_credential_names_the_file, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_invalid_request_with_unusable_password_file, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_400_unknown_group_names_the_configured_groups, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_400_other_codes_keep_the_generic_line, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_refusal_is_due_once_an_hour_per_kind, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_repeated_refusal_is_an_error_once, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_repeated_duplicate_after_a_lost_answer_is_an_error_once, setup_test,
                                        teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_no_other_401_class_is_fatal, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_other_classes_are_retryable, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_401_token_expired_or_revoked_is_fatal, setup_test, teardown_test),
        cmocka_unit_test(test_token_refusal_names_each_verdict_on_the_token),
        cmocka_unit_test(test_token_refusal_is_null_for_anything_else),
        cmocka_unit_test_setup_teardown(test_process_response_403_with_an_authd_code_is_fatal, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_names_the_refused_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_without_a_token_id_still_reads, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_never_names_an_agent_id_as_a_token, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_is_disabled_not_an_error, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_flat_certificate_mismatch_is_not_disabled, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_without_a_body_is_not_disabled, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_nested_without_a_code_is_not_disabled, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_flat_code_is_not_an_authd_code, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_403_unknown_code_is_logged_with_it, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_404_names_the_configured_path, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_404_router_body_is_not_a_reason, setup_test, teardown_test),
        cmocka_unit_test(test_parse_error_flat_envelope_gives_the_message_only),
        cmocka_unit_test(test_parse_error_nested_numeric_code),
        cmocka_unit_test(test_parse_error_nested_class),
        cmocka_unit_test(test_parse_error_flat_401_class_is_not_read),
        cmocka_unit_test(test_parse_error_unreadable_body_is_empty),
        cmocka_unit_test_setup_teardown(test_process_response_409_is_duplicate, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_lost_answer_then_invalid_signature_explains_the_rotation, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_invalid_signature_without_a_lost_answer_keeps_the_generic_advice, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_invalid_signature_on_an_enrollment_token_does_not_claim_a_retry, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_request_that_never_left_the_agent_is_not_a_lost_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_outcome_unknown_503_then_pending_rotation_is_explained, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_503_that_never_reached_authd_is_not_a_lost_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_lost_answer_then_duplicate_name_for_a_token_names_the_cause, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_duplicate_name_without_a_lost_answer_stays_generic, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_clearing_the_lost_answer_restores_the_generic_message, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_failure_before_the_request_was_sent_keeps_later_refusals_generic, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_tls_rejection_is_not_a_lost_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_lost_answer_does_not_explain_another_credentials_refusal, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_repeated_refusals_of_the_same_credential_are_all_explained, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_lost_answer_for_another_credential_replaces_the_record, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_an_unusable_200_then_invalid_signature_names_an_unreadable_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_an_invalid_200_then_duplicate_names_an_unreadable_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_504_then_invalid_signature_explains_the_rotation, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_502_is_not_a_lost_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_lost_keyless_answer_then_duplicate_for_the_same_name_names_the_cause, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_outcome_unknown_503_then_keyless_duplicate_keeps_the_timeout_wording, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_keyless_lost_answer_does_not_explain_another_name, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_keyless_lost_answer_does_not_explain_a_keyed_refusal, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_malformed_secret_200_then_invalid_signature_names_an_unreadable_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_an_unusable_200_then_token_use_exhausted_names_an_unreadable_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_an_unusable_200_then_pending_rotation_names_an_unreadable_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_an_unanswered_retry_does_not_hide_an_unusable_200, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_an_unusable_200_after_a_timeout_names_the_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_timeout_for_another_credential_replaces_an_unusable_200, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_verdict_clears_the_lost_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_a_rate_limit_timeout_or_server_error_keeps_the_lost_answer, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_lost_answer_then_token_use_exhausted_names_the_cause, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_token_use_exhausted_without_a_lost_answer_or_for_another_token_is_generic, setup_test, teardown_test),
        cmocka_unit_test(test_is_token_kid_tells_a_token_id_from_a_reenrollment_one),
        cmocka_unit_test_setup_teardown(test_process_response_429_is_rate_limited_and_retryable, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_unrecognized_status_is_server_error, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_flat_500_logs_the_manager_message, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_nested_500_logs_the_manager_message, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_with_malformed_json_is_server_error, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_missing_field_is_server_error, setup_test, teardown_test),
        cmocka_unit_test_setup_teardown(test_build_request_prefers_the_reenroll_secret_over_the_password, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_build_request_without_a_secret_uses_the_password, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_build_request_kid_comes_from_the_store_not_client_keys, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_stores_the_reenroll_secret, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_without_a_secret_still_enrolls, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_malformed_secret_is_server_error, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_non_string_secret_is_server_error, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_refusal_leaves_the_previous_secret_usable, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_rotates_the_stored_secret, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_process_response_200_leaves_the_fleet_password_alone, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_policy_retries_every_transient_status, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_policy_stops_on_a_fatal_rejection, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_policy_clears_the_dead_secret_and_falls_back_to_the_password, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_policy_falls_back_to_an_unconsumed_enrollment_token, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_policy_retries_credential_less_when_nothing_is_configured, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_policy_treats_an_empty_password_file_as_no_credential, setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_store_key_entry_sets_the_mode_through_the_descriptor, setup_200_test,
                                        teardown_200_test),
        cmocka_unit_test_setup_teardown(test_store_key_entry_never_writes_through_a_swapped_name, setup_200_test,
                                        teardown_200_test),
        cmocka_unit_test_setup_teardown(test_store_key_entry_copies_into_a_client_keys_rename_cannot_replace,
                                        setup_200_test, teardown_200_test),
#ifdef __linux__
        cmocka_unit_test_setup_teardown(test_store_key_entry_keeps_the_previous_key_when_the_write_fails,
                                        setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_a_secret_store_failure_then_invalid_signature_names_the_local_store,
                                        setup_200_test, teardown_200_test),
        cmocka_unit_test_setup_teardown(test_a_key_store_failure_then_keyless_duplicate_names_the_local_store,
                                        setup_200_test, teardown_200_test),
#endif
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
