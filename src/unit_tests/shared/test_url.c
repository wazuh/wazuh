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
#include "shared.h"
#include "../wrappers/common.h"
#include "../wrappers/wazuh/shared/file_op_wrappers.h"
#include "../wrappers/wazuh/shared/os_cert_bundle_wrappers.h"

#if LIBCURL_VERSION_NUM >= 0x075500
#define EXPECTED_PROTOCOLS_OPT CURLOPT_PROTOCOLS_STR
#else
#define EXPECTED_PROTOCOLS_OPT CURLOPT_PROTOCOLS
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

        // Windows has no CA file to point at: curl is asked for the system stores.
        expect_value(wrap_curl_easy_setopt, option, CURLOPT_SSL_OPTIONS);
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

        expect_os_find_ca_bundle("/etc/ssl/certs/ca-certificates.crt");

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
void test_wurl_get_restricts_protocols_and_succeeds(void **state)
{
    CURL *curl = (CURL *) 1;
    FILE *fp = (FILE *) 1;
    const char *url = "https://packages.wazuh.com/test.wpk";
    const char *dest = "/tmp/test.wpk";

    will_return(__wrap_curl_easy_init, curl);
    expect_os_find_ca_bundle("/etc/ssl/certs/ca-certificates.crt");

    expect_string(__wrap_wfopen, path, dest);
    expect_string(__wrap_wfopen, mode, "wb");
    will_return(__wrap_wfopen, fp);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_URL);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_CAINFO);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_ERRORBUFFER);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_FAILONERROR);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_perform, curl, curl);
    will_return(__wrap_curl_easy_perform, CURLE_OK);

    expect_value(__wrap_curl_easy_cleanup, curl, curl);
    expect_value(__wrap_fclose, _File, fp);
    will_return(__wrap_fclose, 0);

    assert_int_equal(wurl_get(url, dest, NULL, NULL, 0), 0);
}

void test_wurl_get_disallowed_scheme_fails(void **state)
{
    CURL *curl = (CURL *) 1;
    FILE *fp = (FILE *) 1;
    const char *url = "file:///etc/passwd";
    const char *dest = "/tmp/test.wpk";

    will_return(__wrap_curl_easy_init, curl);
    expect_os_find_ca_bundle("/etc/ssl/certs/ca-certificates.crt");

    expect_string(__wrap_wfopen, path, dest);
    expect_string(__wrap_wfopen, mode, "wb");
    will_return(__wrap_wfopen, fp);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_URL);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, EXPECTED_PROTOCOLS_OPT);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEFUNCTION);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_WRITEDATA);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_ERRORBUFFER);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_setopt, option, CURLOPT_FAILONERROR);
    expect_value(__wrap_curl_easy_setopt, curl, curl);
    will_return(__wrap_curl_easy_setopt, CURLE_OK);

    expect_value(__wrap_curl_easy_perform, curl, curl);
    will_return(__wrap_curl_easy_perform, CURLE_UNSUPPORTED_PROTOCOL);

    expect_string(__wrap__mdebug1, formatted_msg, "CURL ERROR: ");
    expect_value(__wrap_curl_easy_cleanup, curl, curl);
    expect_value(__wrap_fclose, _File, fp);
    will_return(__wrap_fclose, 0);
    expect_string(__wrap_unlink, __name, dest);
    will_return(__wrap_unlink, 0);

    assert_int_equal(wurl_get(url, dest, NULL, NULL, 0), OS_CONNERR);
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
        // Tests wurl_get
        cmocka_unit_test(test_wurl_get_restricts_protocols_and_succeeds),
        cmocka_unit_test(test_wurl_get_disallowed_scheme_fails),
#endif
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
