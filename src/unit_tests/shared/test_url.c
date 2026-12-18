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
#include <stdlib.h>
#include "../headers/shared.h"
#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/wazuh/os_net/os_net_wrappers.h"
#ifndef TEST_WINAGENT
#include "../wrappers/posix/unistd_wrappers.h"
#endif

#if LIBCURL_VERSION_NUM >= 0x075500
#define EXPECTED_PROTOCOLS_OPT CURLOPT_PROTOCOLS_STR
#else
#define EXPECTED_PROTOCOLS_OPT CURLOPT_PROTOCOLS
#endif

#ifndef TEST_WINAGENT
ssize_t __wrap_send(__attribute__((unused)) int sockfd, const void *buf, size_t len, __attribute__((unused)) int flags) {
    check_expected(buf);
    return len;
}

ssize_t __wrap_recv(__attribute__((unused)) int sockfd, void *buf, __attribute__((unused)) size_t len, __attribute__((unused)) int flags) {
    const char * reply = mock_type(const char *);
    memcpy(buf, reply, strlen(reply));
    return strlen(reply);
}
#endif

/* setup/teardown */
static int group_setup(void ** state) {
    test_mode = 1;
    return 0;
}

static int group_teardown(void ** state) {
    test_mode = 0;
    return 0;
}

/* tests */
// Test wurl_http_request
void test_wurl_http_request_url_null(void **state)
{
    curl_response *response = NULL;
    char **headers = NULL;
    char *url = NULL;
    size_t max_size = 1;

    expect_string(__wrap__mdebug1, formatted_msg, "url not defined");

    response = wurl_http_request(NULL, headers, url, NULL, max_size, 0, NULL, true);
    assert_null(response);
}

void test_wurl_http_request_init_failure(void **state)
{
    curl_response *response = NULL;
    CURL* curl = NULL;
    char **headers = NULL;
    char *url = "http://test.com";
    size_t max_size = 1;

    #ifdef TEST_WINAGENT
        will_return(wrap_curl_easy_init, curl);
    #else
        will_return(__wrap_curl_easy_init, curl);
    #endif

    expect_string(__wrap__mdebug1, formatted_msg, "curl initialization failure");

    response = wurl_http_request(NULL, headers, url, NULL, max_size, 0, NULL, true);
    assert_null(response);
}

void test_wurl_http_request_headers_list_null(void **state)
{
    curl_response *response = NULL;
    CURL *curl = (CURL *) 1;
    char **headers = NULL;
    char *url = "https://test.com";
    size_t max_size = 1;

    #ifdef TEST_WINAGENT
        will_return(wrap_curl_easy_init, curl);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_string(wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(wrap_curl_slist_append, list, NULL);
        will_return(wrap_curl_slist_append, headers);

        expect_value(wrap_curl_easy_cleanup, curl, curl);
    #else
        will_return(__wrap_curl_easy_init, curl);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CAINFO);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_string(__wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(__wrap_curl_slist_append, list, NULL);
        will_return(__wrap_curl_slist_append, headers);

        expect_value(__wrap_curl_easy_cleanup, curl, curl);
    #endif

    expect_string(__wrap__mdebug1, formatted_msg, "curl append header failure");

    response = wurl_http_request(NULL, headers, url, NULL, max_size, 0, NULL, true);
    assert_null(response);
}

void test_wurl_http_request_headers_tmp_null(void **state)
{
    curl_response *response = NULL;
    struct curl_slist* headers = (struct curl_slist*) 1;
    CURL *curl = (CURL *) 1;
    char *pheaders = "headers";
    char *url = "http://test.com";
    size_t max_size = 1;

    #ifdef TEST_WINAGENT
        will_return(wrap_curl_easy_init, curl);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_string(wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(wrap_curl_slist_append, list, NULL);
        will_return(wrap_curl_slist_append, headers);

        expect_string(wrap_curl_slist_append, data, "headers");
        expect_value(wrap_curl_slist_append, list, headers);
        will_return(wrap_curl_slist_append, NULL);

        expect_value(wrap_curl_slist_free_all, list, headers);
        expect_value(wrap_curl_easy_cleanup, curl, curl);
    #else
        will_return(__wrap_curl_easy_init, curl);

        expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_string(__wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(__wrap_curl_slist_append, list, NULL);
        will_return(__wrap_curl_slist_append, headers);

        expect_string(__wrap_curl_slist_append, data, "headers");
        expect_value(__wrap_curl_slist_append, list, headers);
        will_return(__wrap_curl_slist_append, NULL);

        expect_value(__wrap_curl_slist_free_all, list, headers);
        expect_value(__wrap_curl_easy_cleanup, curl, curl);
    #endif

    expect_string(__wrap__mdebug1, formatted_msg, "curl append custom header failure");

    response = wurl_http_request(NULL, &pheaders, url, NULL, max_size, 0, NULL, true);

    assert_null(response);
}

void test_wurl_http_request_curl_easy_perform_fail_with_headers(void **state)
{
    curl_response *response = NULL;
    struct curl_slist* headers = (struct curl_slist*) 1;
    CURL *curl = (CURL *) 1;
    char *url = "http://test.com";
    size_t max_size = 1;

    char auth_header[OS_SIZE_8192];
    snprintf(auth_header, OS_SIZE_8192 -1, "Content-Type: application/x-www-form-urlencoded");
    char **pheaders = NULL;
    os_calloc(2, sizeof(char*), pheaders);
    pheaders[0] = auth_header;
    pheaders[1] = NULL;

    #ifdef TEST_WINAGENT
        will_return(wrap_curl_easy_init, curl);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_string(wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(wrap_curl_slist_append, list, NULL);
        will_return(wrap_curl_slist_append, headers);

        expect_string(wrap_curl_slist_append, data, "Content-Type: application/x-www-form-urlencoded");
        expect_value(wrap_curl_slist_append, list, headers);
        will_return(wrap_curl_slist_append, headers);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_perform, curl, curl);
        will_return(wrap_curl_easy_perform, (CURLcode) 9);

        expect_value(wrap_curl_slist_free_all, list, headers);
        expect_value(wrap_curl_easy_cleanup, curl, curl);
    #else
        will_return(__wrap_curl_easy_init, curl);

        expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_string(__wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(__wrap_curl_slist_append, list, NULL);
        will_return(__wrap_curl_slist_append, headers);

        expect_string(__wrap_curl_slist_append, data, "Content-Type: application/x-www-form-urlencoded");
        expect_value(__wrap_curl_slist_append, list, headers);
        will_return(__wrap_curl_slist_append, headers);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_perform, curl, curl);
        will_return(__wrap_curl_easy_perform, (CURLcode) 9);

        expect_value(__wrap_curl_slist_free_all, list, headers);
        expect_value(__wrap_curl_easy_cleanup, curl, curl);
    #endif

    expect_string(__wrap__mdebug1, formatted_msg, "curl_easy_perform() failed: Access denied to remote resource");

    response = wurl_http_request(NULL, pheaders, url, NULL, max_size, 0, NULL, true);
    os_free(pheaders);
    assert_null(response);
}

void test_wurl_http_request_curl_easy_perform_fail_with_payload(void **state)
{
    curl_response *response = NULL;
    struct curl_slist* headers = (struct curl_slist*) 1;
    CURL *curl = (CURL *) 1;
    char *pheaders = NULL;
    char *url = "http://test.com";
    const char *payload = "payload test";
    size_t max_size = 1;

    #ifdef TEST_WINAGENT
        will_return(wrap_curl_easy_init, curl);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_string(wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(wrap_curl_slist_append, list, NULL);
        will_return(wrap_curl_slist_append, headers);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_POSTFIELDS);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_perform, curl, curl);
        will_return(wrap_curl_easy_perform, (CURLcode) 9);

        expect_value(wrap_curl_slist_free_all, list, headers);
        expect_value(wrap_curl_easy_cleanup, curl, curl);
    #else
        will_return(__wrap_curl_easy_init, curl);

        expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_string(__wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(__wrap_curl_slist_append, list, NULL);
        will_return(__wrap_curl_slist_append, headers);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_POSTFIELDS);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_perform, curl, curl);
        will_return(__wrap_curl_easy_perform, (CURLcode) 9);

        expect_value(__wrap_curl_slist_free_all, list, headers);
        expect_value(__wrap_curl_easy_cleanup, curl, curl);
    #endif

    expect_string(__wrap__mdebug1, formatted_msg, "curl_easy_perform() failed: Access denied to remote resource");

    response = wurl_http_request(NULL, &pheaders, url, payload, max_size, 0, NULL, true);
    assert_null(response);
}

void test_wurl_http_request_curl_easy_perform_fail_timeout(void **state)
{
    curl_response *response = NULL;
    struct curl_slist* headers = (struct curl_slist*) 1;
    CURL *curl = (CURL *) 1;
    char *pheaders = NULL;
    char *url = "http://test.com";
    const char *payload = "payload test";
    size_t max_size = 1;
    long timeout = 1L;

    #ifdef TEST_WINAGENT
        will_return(wrap_curl_easy_init, curl);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_string(wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(wrap_curl_slist_append, list, NULL);
        will_return(wrap_curl_slist_append, headers);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_POSTFIELDS);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_TIMEOUT);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_perform, curl, curl);
        will_return(wrap_curl_easy_perform, (CURLcode) 28);

        expect_value(wrap_curl_slist_free_all, list, headers);
        expect_value(wrap_curl_easy_cleanup, curl, curl);
    #else
        will_return(__wrap_curl_easy_init, curl);

        expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_string(__wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(__wrap_curl_slist_append, list, NULL);
        will_return(__wrap_curl_slist_append, headers);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_POSTFIELDS);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_TIMEOUT);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_perform, curl, curl);
        will_return(__wrap_curl_easy_perform, (CURLcode) 28);

        expect_value(__wrap_curl_slist_free_all, list, headers);
        expect_value(__wrap_curl_easy_cleanup, curl, curl);
    #endif

    expect_string(__wrap__mdebug1, formatted_msg, "curl_easy_perform() failed: Timeout was reached");

    response = wurl_http_request(NULL, &pheaders, url, payload, max_size, 1, NULL, true);
    assert_null(response);
}

void test_wurl_http_request_curl_easy_setopt_fail(void **state)
{
    curl_response *response = NULL;
    struct curl_slist* headers = (struct curl_slist*) 1;
    CURL *curl = (CURL *) 1;
    char *pheaders = NULL;
    char *url = "http://test.com";
    const char *payload = "payload test";
    size_t max_size = 1;

    #ifdef TEST_WINAGENT
        will_return(wrap_curl_easy_init, curl);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_string(wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(wrap_curl_slist_append, list, NULL);
        will_return(wrap_curl_slist_append, headers);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_POSTFIELDS);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, (CURLcode) 49);

        expect_value(wrap_curl_slist_free_all, list, headers);
        expect_value(wrap_curl_easy_cleanup, curl, curl);
    #else
        will_return(__wrap_curl_easy_init, curl);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);

        expect_string(__wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(__wrap_curl_slist_append, list, NULL);
        will_return(__wrap_curl_slist_append, headers);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_POSTFIELDS);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, (CURLcode) 49);

        expect_value(__wrap_curl_slist_free_all, list, headers);
        expect_value(__wrap_curl_easy_cleanup, curl, curl);
    #endif

    expect_string(__wrap__mdebug1, formatted_msg, "Parameter setup error at CURL");

    response = wurl_http_request(NULL, &pheaders, url, payload, max_size, 0, NULL, true);
    assert_null(response);
}

void test_wurl_http_request_success(void **state)
{
    curl_response *response = NULL;
    struct curl_slist* headers = (struct curl_slist*) 1;
    CURL *curl = (CURL *) 1;
    char *pheaders = NULL;
    char *url = "http://test.com";
    const char *payload = "payload test";
    const char *userpass = "wazuh:wazuh";
    size_t max_size = 1;

    #ifdef TEST_WINAGENT
        will_return(wrap_curl_easy_init, curl);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_string(wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(wrap_curl_slist_append, list, NULL);
        will_return(wrap_curl_slist_append, headers);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_USERPWD);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_setopt, option, CURLOPT_POSTFIELDS);
        expect_value(wrap_curl_easy_setopt, curl, curl);
        will_return(wrap_curl_easy_setopt, CURLE_OK);

        expect_value(wrap_curl_easy_perform, curl, curl);
        will_return(wrap_curl_easy_perform, CURLE_OK);

        expect_value(wrap_curl_easy_getinfo, curl, curl);
        expect_value(wrap_curl_easy_getinfo, option, CURLINFO_RESPONSE_CODE);
        will_return(wrap_curl_easy_getinfo, CURLE_OK);

        expect_value(wrap_curl_slist_free_all, list, headers);
        expect_value(wrap_curl_easy_cleanup, curl, curl);

    #else
        will_return(__wrap_curl_easy_init, curl);

        expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CUSTOMREQUEST);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_string(__wrap_curl_slist_append, data, "User-Agent: curl/7.58.0");
        expect_value(__wrap_curl_slist_append, list, NULL);
        will_return(__wrap_curl_slist_append, headers);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HTTPHEADER);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERFUNCTION);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_HEADERDATA);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_URL);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_USERPWD);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_setopt, option, CURLOPT_POSTFIELDS);
        expect_value(__wrap_curl_easy_setopt, curl, curl);
        will_return(__wrap_curl_easy_setopt, CURLE_OK);

        expect_value(__wrap_curl_easy_perform, curl, curl);
        will_return(__wrap_curl_easy_perform, CURLE_OK);

        expect_value(__wrap_curl_easy_getinfo, curl, curl);
        expect_value(__wrap_curl_easy_getinfo, option, CURLINFO_RESPONSE_CODE);
        will_return(__wrap_curl_easy_getinfo, CURLE_OK);

        expect_value(__wrap_curl_slist_free_all, list, headers);
        expect_value(__wrap_curl_easy_cleanup, curl, curl);
    #endif

    response = wurl_http_request(NULL, &pheaders, url, payload, max_size, 0, userpass, 1);
    assert_non_null(response);
    os_free(response->header);
    os_free(response->body);
    os_free(response);
}

#ifndef TEST_WINAGENT
// Test wurl_request
void test_wurl_request_escape_delimiter(void **state)
{
    expect_string(__wrap_OS_ConnectUnixDomain, path, WM_DOWNLOAD_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, 4);

    expect_string(__wrap_send, buf, "download http://host/a%7Cb%7Cc%20d|var/download/x\\|y|H\\|1|d\\|2|5|");
    will_return(__wrap_recv, "ok");

    assert_int_equal(wurl_request("http://host/a|b|c d", "var/download/x|y", "H|1", "d|2", 5), 0);
}

// The escape character of the URL must not be able to hide the delimiter
void test_wurl_request_encode_url_escape_char(void **state)
{
    expect_string(__wrap_OS_ConnectUnixDomain, path, WM_DOWNLOAD_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, 4);

    expect_string(__wrap_send, buf, "download http://host/a%5C%7Cb%5C|var/download/f|||0|");
    will_return(__wrap_recv, "ok");

    assert_int_equal(wurl_request("http://host/a\\|b\\", "var/download/f", NULL, NULL, 0), 0);
}

void test_wurl_request_invalid_file_path(void **state)
{
    expect_string(__wrap_OS_ConnectUnixDomain, path, WM_DOWNLOAD_SOCK);
    expect_value(__wrap_OS_ConnectUnixDomain, type, SOCK_STREAM);
    expect_value(__wrap_OS_ConnectUnixDomain, max_msg_size, OS_MAXSTR);
    will_return(__wrap_OS_ConnectUnixDomain, 4);

    expect_string(__wrap_send, buf, "download http://host/f|var/download/a/b|||0|");
    will_return(__wrap_recv, "err invalid file path");

    assert_int_equal(wurl_request("http://host/f", "var/download/a/b", NULL, NULL, 0), OS_FILERR);
}

static void expect_curl_setopt(CURL * curl, CURLoption option) {
    expect_value(__wrap_curl_easy_setopt, option, option);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);
}

// curl_easy_init() and the CA bundle lookup run before the destination is opened
static void expect_wurl_get_init(CURL * curl) {
    will_return(__wrap_curl_easy_init, curl);
    expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);
}

// Options set by wurl_get() for an https URL without header, data or timeout
static void expect_wurl_get_setopts(CURL * curl) {
    expect_curl_setopt(curl, CURLOPT_URL);
    expect_curl_setopt(curl, EXPECTED_PROTOCOLS_OPT);
    expect_curl_setopt(curl, CURLOPT_WRITEFUNCTION);
    expect_curl_setopt(curl, CURLOPT_WRITEDATA);
    expect_curl_setopt(curl, CURLOPT_CAINFO);
    expect_curl_setopt(curl, CURLOPT_ERRORBUFFER);
    expect_curl_setopt(curl, CURLOPT_FAILONERROR);
}

// Test wurl_get
void test_wurl_get_success(void **state)
{
    CURL * curl = (CURL *) 1;
    // wurl_get() closes it with the real fclose()
    FILE * fp = tmpfile();

    assert_non_null(fp);

    expect_wurl_get_init(curl);
    expect_w_fopen_nofollow_ex("var/upgrade", "a.wpk", "wb", 0666, fp);
    expect_wurl_get_setopts(curl);

    expect_value(__wrap_curl_easy_perform, curl, curl);
    will_return(__wrap_curl_easy_perform, CURLE_OK);
    expect_value(__wrap_curl_easy_cleanup, curl, curl);

    // The file is opened with others masked out, and the caller's umask is put back
    const mode_t old_mask = umask(0022);

    test_w_fopen_nofollow_ex_umask = 0;
    assert_int_equal(wurl_get("https://host/a.wpk", "var/upgrade/a.wpk", NULL, NULL, 0), 0);
    assert_int_equal(test_w_fopen_nofollow_ex_umask, 0006);
    assert_int_equal(umask(old_mask), 0022);
}

void test_wurl_get_dest_without_directory(void **state)
{
    CURL * curl = (CURL *) 1;
    char msg[OS_SIZE_1024];

    expect_wurl_get_init(curl);
    snprintf(msg, sizeof(msg), FOPEN_ERROR, "a.wpk", EINVAL, strerror(EINVAL));
    expect_string(__wrap__mdebug1, formatted_msg, msg);
    expect_value(__wrap_curl_easy_cleanup, curl, curl);

    assert_int_equal(wurl_get("https://host/a.wpk", "a.wpk", NULL, NULL, 0), OS_FILERR);
}

void test_wurl_get_open_symlink(void **state)
{
    CURL * curl = (CURL *) 1;
    char msg[OS_SIZE_1024];

    expect_wurl_get_init(curl);
    expect_w_fopen_nofollow_ex_errno("var/upgrade", "a.wpk", "wb", 0666, NULL, ELOOP);
    snprintf(msg, sizeof(msg), FOPEN_ERROR, "var/upgrade/a.wpk", ELOOP, strerror(ELOOP));
    expect_string(__wrap__mdebug1, formatted_msg, msg);
    expect_value(__wrap_curl_easy_cleanup, curl, curl);

    assert_int_equal(wurl_get("https://host/a.wpk", "var/upgrade/a.wpk", NULL, NULL, 0), OS_FILERR);
}

void test_wurl_get_unsupported_protocol(void **state)
{
    CURL * curl = (CURL *) 1;
    // wurl_get() closes it with the real fclose()
    FILE * fp = tmpfile();

    assert_non_null(fp);

    expect_wurl_get_init(curl);
    expect_w_fopen_nofollow_ex("var/upgrade", "a.wpk", "wb", 0666, fp);
    expect_wurl_get_setopts(curl);

    expect_value(__wrap_curl_easy_perform, curl, curl);
    will_return(__wrap_curl_easy_perform, CURLE_UNSUPPORTED_PROTOCOL);
    expect_string(__wrap__mdebug1, formatted_msg, "CURL ERROR: ");
    expect_value(__wrap_curl_easy_cleanup, curl, curl);
    expect_string(__wrap_unlink, file, "var/upgrade/a.wpk");
    will_return(__wrap_unlink, 0);

    assert_int_equal(wurl_get("https://host/a.wpk", "var/upgrade/a.wpk", NULL, NULL, 0), OS_CONNERR);
}

// Test wurl_http_get
void test_wurl_http_get_protocols(void **state)
{
    CURL * curl = (CURL *) 1;
    char * response;

    will_return(__wrap_curl_easy_init, curl);
    expect_FileSize("/etc/ssl/certs/ca-certificates.crt", 1);

    expect_curl_setopt(curl, CURLOPT_URL);
    expect_curl_setopt(curl, EXPECTED_PROTOCOLS_OPT);
    expect_curl_setopt(curl, CURLOPT_WRITEFUNCTION);
    expect_curl_setopt(curl, CURLOPT_WRITEDATA);
    expect_curl_setopt(curl, CURLOPT_CAINFO);
    expect_curl_setopt(curl, CURLOPT_ERRORBUFFER);
    expect_curl_setopt(curl, CURLOPT_FAILONERROR);

    expect_value(__wrap_curl_easy_perform, curl, curl);
    will_return(__wrap_curl_easy_perform, CURLE_OK);
    expect_value(__wrap_curl_easy_cleanup, curl, curl);

    response = wurl_http_get("https://host/versions", 1024, 0);
    assert_non_null(response);
    os_free(response);
}
#endif

int main(void)
{
    const struct CMUnitTest tests[] = {
        // Tests wurl_http_request
        cmocka_unit_test(test_wurl_http_request_url_null),
        cmocka_unit_test(test_wurl_http_request_init_failure),
        cmocka_unit_test(test_wurl_http_request_headers_list_null),
        cmocka_unit_test(test_wurl_http_request_headers_tmp_null),
        cmocka_unit_test(test_wurl_http_request_curl_easy_perform_fail_with_headers),
        cmocka_unit_test(test_wurl_http_request_curl_easy_perform_fail_with_payload),
        cmocka_unit_test(test_wurl_http_request_curl_easy_perform_fail_timeout),
        cmocka_unit_test(test_wurl_http_request_curl_easy_setopt_fail),
        cmocka_unit_test(test_wurl_http_request_success),
#ifndef TEST_WINAGENT
        // Tests wurl_request
        cmocka_unit_test(test_wurl_request_escape_delimiter),
        cmocka_unit_test(test_wurl_request_encode_url_escape_char),
        cmocka_unit_test(test_wurl_request_invalid_file_path),
        // Tests wurl_get
        cmocka_unit_test(test_wurl_get_success),
        cmocka_unit_test(test_wurl_get_dest_without_directory),
        cmocka_unit_test(test_wurl_get_open_symlink),
        cmocka_unit_test(test_wurl_get_unsupported_protocol),
        // Tests wurl_http_get
        cmocka_unit_test(test_wurl_http_get_protocols),
#endif
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
