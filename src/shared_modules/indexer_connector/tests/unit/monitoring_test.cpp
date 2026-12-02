/*
 * Wazuh Indexer Connector - Monitoring tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "healthBody.hpp"
#include "mocks/MockHTTPRequest.hpp"
#include "monitoring.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <functional>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

// Healt check interval for the servers
constexpr auto MONITORING_HEALTH_CHECK_INTERVAL {1u};
constexpr auto MONITORING_HEALTH_CHECK_INTERVAL_ZERO {0u};

// The canned probe answers and the response-body factory live in healthBody.hpp so that every test
// file shares one definition of what the health endpoint returns.
using probe_test::answer;
using probe_test::BREAKER;
using probe_test::GREEN;
using probe_test::healthBody;
using probe_test::healthBodyWithoutStatus;
using probe_test::PERMANENT_BREAKER;
using probe_test::ProbeAnswer;
using probe_test::UNAVAILABLE;

/**
 * @brief Runs unit tests for Monitoring class
 */
class MonitoringTest : public ::testing::Test
{
protected:
    MockHTTPRequest m_mockHttpRequest; ///< Mock HTTP request object

    using TestMonitoring = TMonitoring<MockHTTPRequest>;
};

/**
 * @brief Test instantiation and check the availability of valid servers.
 *
 */
TEST_F(MonitoringTest, TestInstantiationWithValidServers)
{
    std::vector<std::string> servers;
    servers.emplace_back("http://localhost:9000");
    servers.emplace_back("http://localhost:9110");
    servers.emplace_back("http://localhost:9200");

    const auto& hostGreenServer {servers.at(0)};
    const auto& hostRedServer {servers.at(1)};
    const auto& hostYellowServer {servers.at(2)};

    // Set up mock expectations for different server responses
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [](const auto& requestParams, const auto& postParams, const auto& /*configParams*/)
            {
                const auto& url = std::get<TRequestParameters<std::string>>(requestParams).url.url();
                if (url.find("localhost:9000") != std::string::npos)
                {
                    // Green server - healthy response
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(healthBody("green"));
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("green"));
                    }
                }
                else if (url.find("localhost:9110") != std::string::npos)
                {
                    // Red server - unhealthy response
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Connection failed", 503, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Connection failed", 503, "");
                    }
                }
                else if (url.find("localhost:9200") != std::string::npos)
                {
                    // Yellow server - warning but available
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onSuccess(healthBody("yellow"));
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("yellow"));
                    }
                }
                else if (url.find("localhost:9300") != std::string::npos)
                {
                    // Green server with delay - healthy response
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(healthBody("green"));
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("green"));
                    }
                }
            }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL, SecureCommunication {}, &m_mockHttpRequest));

    // All servers have their corresponding status the first time
    EXPECT_TRUE(monitoring->isAvailable(hostGreenServer));
    EXPECT_FALSE(monitoring->isAvailable(hostRedServer));
    EXPECT_TRUE(monitoring->isAvailable(hostYellowServer));
}

/**
 * @brief Test instantiation without servers.
 *
 */
TEST_F(MonitoringTest, TestInstantiationWithoutServers)
{
    std::vector<std::string> servers;

    // No HTTP calls should be made for empty server list
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_)).Times(0);

    // It doesn't throw an exception because the class Monitoring accepts vector without servers
    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL, SecureCommunication {}, &m_mockHttpRequest));
}

/**
 * @brief Test instantiation and check the availability of an unregistered server.
 *
 */
TEST_F(MonitoringTest, TestCheckIfAnUnregisteredServerIsAvailable)
{
    std::vector<std::string> servers;
    servers.emplace_back("http://localhost:9000");
    servers.emplace_back("http://localhost:9110");
    servers.emplace_back("http://localhost:9200");
    servers.emplace_back("http://localhost:9300");

    const auto unregisteredServer {"http://localhost:1000"};
    const auto& hostGreenServer {servers.at(0)};
    const auto& hostRedServer {servers.at(1)};

    // Set up mock expectations for registered servers
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [](const auto& requestParams, const auto& postParams, const auto& /*configParams*/)
            {
                const auto& url = std::get<TRequestParameters<std::string>>(requestParams).url.url();
                if (url.find("localhost:9000") != std::string::npos)
                {
                    // Green server - healthy response
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(healthBody("green"));
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("green"));
                    }
                }
                else if (url.find("localhost:9110") != std::string::npos)
                {
                    // Red server - unhealthy response
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Connection failed", 503, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Connection failed", 503, "");
                    }
                }
                else
                {
                    // Other servers return success by default
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(healthBody("green"));
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("green"));
                    }
                }
            }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL, SecureCommunication {}, &m_mockHttpRequest));

    // All servers have their corresponding status the first time
    EXPECT_TRUE(monitoring->isAvailable(hostGreenServer));
    EXPECT_FALSE(monitoring->isAvailable(hostRedServer));

    // It throws an exception because this is an unregistered server
    EXPECT_THROW(monitoring->isAvailable(unregisteredServer), std::out_of_range);
}

/**
 * @brief Test instantiation and check an HTTP error.
 *
 */
TEST_F(MonitoringTest, TestHTTPError)
{
    const auto errorServer {"http://localhost:9400"};

    std::vector<std::string> servers;
    servers.emplace_back(errorServer);

    // Set up mock to simulate HTTP error
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [](const auto& /*requestParams*/, const auto& postParams, const auto& /*configParams*/)
            {
                // Simulate HTTP error (503 Service Unavailable)
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onError("Service Unavailable", 503, "");
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Service Unavailable", 503, "");
                }
            }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL, SecureCommunication {}, &m_mockHttpRequest));

    // All servers have their corresponding status the first time
    EXPECT_FALSE(monitoring->isAvailable(errorServer));
}

/**
 * @brief A 200 whose body cannot be parsed leaves the host down, and says why.
 *
 * The probe's parser throws on an unparseable body (`.at(0)` over a discarded value raises
 * nlohmann::json::type_error.304). In production that throw never reaches the caller: HTTPRequest::get
 * catches it and reports it through onError, which is why constructing the monitor against such a
 * host must SUCCEED and simply mark it down. Delivering the body through answer() is what makes the
 * double behave that way -- see healthBody.hpp.
 *
 * Asserting the reason is the point, not decoration: HostState starts at Down, so a host that was
 * never probed at all also reads as unavailable. What distinguishes "the probe ran and onError filled
 * in a reason" from "nothing happened" is that the stored reason is NOT the fallback text the monitor
 * writes when it has none. Hence the Not(HasSubstr(...)): getUnavailableServersDetails() returns
 * "<host>: <reason>", so comparing the whole string for inequality would pass on the fallback path too
 * and assert nothing.
 */
TEST_F(MonitoringTest, TestBadResponseFromServer)
{
    const std::string badResponseServer {"http://localhost:9500"};

    const std::vector<std::string> servers {badResponseServer};

    // Set up mock to simulate bad response (malformed JSON)
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(
            ::testing::Invoke([](const auto& /*requestParams*/, const auto& postParams, const auto& /*configParams*/)
                              { answer(postParams, ProbeAnswer {200, "{ invalid json }"}); }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL, SecureCommunication {}, &m_mockHttpRequest));
    ASSERT_NE(monitoring, nullptr);

    EXPECT_FALSE(monitoring->isAvailable(badResponseServer));

    const auto details = monitoring->getUnavailableServersDetails();
    EXPECT_THAT(details, ::testing::HasSubstr(badResponseServer + ": "));
    EXPECT_THAT(details, ::testing::Not(::testing::HasSubstr("Cluster reported unhealthy status")));
}

/**
 * @brief A health answer nested deeper than the connector handles marks the host down instead of being parsed.
 *
 * The probe runs at every start and every interval against whatever answers on the configured address, and
 * such a body is only about 100 KB.
 */
TEST_F(MonitoringTest, TestHealthResponseNestedTooDeep)
{
    const std::string server {"http://localhost:9501"};
    const std::string deepBody = std::string(100000, '[') + std::string(100000, ']');

    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&deepBody](const auto& /*requestParams*/, const auto& postParams, const auto& /*configParams*/)
            { answer(postParams, ProbeAnswer {200, deepBody}); }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                                  MONITORING_HEALTH_CHECK_INTERVAL,
                                                                  SecureCommunication {},
                                                                  &m_mockHttpRequest));
    ASSERT_NE(monitoring, nullptr);

    EXPECT_FALSE(monitoring->isAvailable(server));
    EXPECT_THAT(monitoring->getUnavailableServersDetails(),
                ::testing::HasSubstr("Malformed health response (nested too deep)"));
}

/**
 * @brief An error body nested too deep is ignored like any other unparseable one: the status decides.
 */
TEST_F(MonitoringTest, TestErrorBodyNestedTooDeepIsIgnored)
{
    const std::string server {"http://localhost:9502"};
    const std::string deepBody = std::string(100000, '{') + std::string(100000, '}');

    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&deepBody](const auto& /*requestParams*/, const auto& postParams, const auto& /*configParams*/)
            { answer(postParams, ProbeAnswer {401, deepBody}); }));

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);

    EXPECT_FALSE(monitoring->isAvailable(server));
    EXPECT_THAT(monitoring->getUnavailableServersDetails(),
                ::testing::HasSubstr("Unauthorized - Check indexer credentials"));
}

/**
 * @brief The indexer's error text reaches the log and the selector's exception as one bounded line.
 *
 * `error.reason` is whatever the answering host wrote. A line break in it would start a forged log line, and
 * its length is the host's choice.
 */
TEST_F(MonitoringTest, TestErrorTextFromTheIndexerIsOneBoundedLine)
{
    const std::string server {"http://localhost:9503"};
    const std::string reason =
        "bad credentials\\n2026/01/01 00:00:00 wazuh-manager-modulesd: INFO: forged" + std::string(4096, 'x');
    const std::string body = R"({"error":{"type":"security_exception","reason":")" + reason + R"("},"status":401})";

    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&body](const auto& /*requestParams*/, const auto& postParams, const auto& /*configParams*/)
            { answer(postParams, ProbeAnswer {401, body}); }));

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);

    const auto details = monitoring->getUnavailableServersDetails();
    EXPECT_THAT(details, ::testing::HasSubstr("Unauthorized (security_exception: bad credentials\\n2026"));
    EXPECT_EQ(details.find('\n'), std::string::npos) << "the reason must not break the line";
    EXPECT_LT(details.size(), 1024u) << "the reason must be cut";
}

/**
 * @brief The probe bounds the answer it keeps and does not follow a redirection.
 *
 * The request carries the indexer credentials: a redirection would hand them to the host it names.
 */
TEST_F(MonitoringTest, TheProbeBoundsItsAnswerAndFollowsNoRedirection)
{
    const std::string server {"http://localhost:9504"};

    std::once_flag captureOnce;
    size_t maxResponseSize {0};
    bool followRedirects {true};

    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&](const auto& /*requestParams*/, const auto& postParams, const auto& configParams)
            {
                std::call_once(captureOnce,
                               [&]()
                               {
                                   maxResponseSize = configParams.maxResponseSize;
                                   followRedirects = configParams.followRedirects;
                               });
                answer(postParams, GREEN);
            }));

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);

    EXPECT_TRUE(monitoring->isAvailable(server));
    EXPECT_EQ(maxResponseSize, size_t {1024} * 1024);
    EXPECT_FALSE(followRedirects);
}

/**
 * @brief The health probe must ask for the health endpoint, and only for it.
 *
 * Nothing else in this suite looks at the path: every other mock dispatches on the host part of the
 * URL, so the probe could be pointed anywhere and the whole suite would stay green. This case pins
 * the full URL -- not a substring, so that neither a prefix nor a suffix can be appended unnoticed.
 *
 * The capture is one-shot: the monitor thread re-issues the request every interval, and the
 * constructor's own synchronous round is the one whose URL is asserted.
 */
TEST_F(MonitoringTest, TheProbeRequestsTheHealthUrl)
{
    const std::string server {"http://localhost:9250"};

    std::once_flag captureOnce;
    std::string probedUrl;

    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&captureOnce, &probedUrl](const auto& requestParams, const auto& postParams, const auto& /*configParams*/)
            {
                std::call_once(captureOnce,
                               [&] { probedUrl = std::get<TRequestParameters<std::string>>(requestParams).url.url(); });
                answer(postParams, GREEN);
            }));

    // The constructor probes synchronously on this thread, so the capture is complete once it returns.
    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);

    // The complete URL, pattern included: this is the one assertion that pins the pattern that ships.
    EXPECT_EQ(probedUrl, server + "/_cluster/health/wazuh-*,.wazuh-*");
}

/**
 * @brief Every element of the manager's index pattern must be a wildcard.
 *
 * A wildcard that matches nothing answers `green` at once, but a concrete index that does not exist
 * makes `_cluster/health` wait and answer `408`/`red` after 30 seconds, so adding one concrete name to
 * the pattern would mark every host unavailable on a fresh install. This guards the rule independently
 * of the exact string pinned above.
 */
TEST_F(MonitoringTest, EveryElementOfTheManagerIndexPatternIsAWildcard)
{
    const std::string pattern {MANAGER_INDEX_PATTERN};
    ASSERT_FALSE(pattern.empty());

    std::size_t begin = 0;
    while (begin <= pattern.size())
    {
        const auto end = std::min(pattern.find(',', begin), pattern.size());
        const auto element = pattern.substr(begin, end - begin);

        if (element.empty())
        {
            ADD_FAILURE() << "empty element in '" << pattern << "'";
        }
        else
        {
            EXPECT_EQ(element.back(), '*') << "element '" << element << "' of '" << pattern << "' is not a wildcard";
        }

        begin = end + 1;
    }
}

/**
 * @brief Test JSON response with missing status field.
 *
 */
TEST_F(MonitoringTest, TestMissingStatusField)
{
    const auto serverWithMissingField {"http://localhost:9600"};

    std::vector<std::string> servers;
    servers.emplace_back(serverWithMissingField);

    // Set up mock to simulate response without status field
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [](const auto& /*requestParams*/, const auto& postParams, const auto& /*configParams*/)
            {
                // JSON response without status field
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(healthBodyWithoutStatus());
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBodyWithoutStatus());
                }
            }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL, SecureCommunication {}, &m_mockHttpRequest));

    // Should be false because status field is missing
    EXPECT_FALSE(monitoring->isAvailable(serverWithMissingField));
}

/**
 * @brief Test different HTTP status codes.
 *
 */
TEST_F(MonitoringTest, TestDifferentHTTPStatusCodes)
{
    const auto server404 {"http://localhost:9700"};
    const auto server500 {"http://localhost:9800"};

    std::vector<std::string> servers;
    servers.emplace_back(server404);
    servers.emplace_back(server500);

    // Set up mock to simulate different HTTP errors
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [](const auto& requestParams, const auto& postParams, const auto& /*configParams*/)
            {
                const auto& url = std::get<TRequestParameters<std::string>>(requestParams).url.url();
                if (url.find("localhost:9700") != std::string::npos)
                {
                    // 404 Not Found
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams).onError("Not Found", 404, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams).onError("Not Found", 404, "");
                    }
                }
                else if (url.find("localhost:9800") != std::string::npos)
                {
                    // 500 Internal Server Error
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams)
                            .onError("Internal Server Error", 500, "");
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams)
                            .onError("Internal Server Error", 500, "");
                    }
                }
            }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL, SecureCommunication {}, &m_mockHttpRequest));

    // Both servers should be unavailable due to HTTP errors
    EXPECT_FALSE(monitoring->isAvailable(server404));
    EXPECT_FALSE(monitoring->isAvailable(server500));
}

/**
 * @brief Test red cluster status.
 *
 */
TEST_F(MonitoringTest, TestRedClusterStatus)
{
    const auto redServer {"http://localhost:9900"};

    std::vector<std::string> servers;
    servers.emplace_back(redServer);

    // Set up mock to simulate red cluster status
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [](const auto& /*requestParams*/, const auto& postParams, const auto& /*configParams*/)
            {
                // Red cluster status - should be unavailable
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams)
                        .onSuccess(healthBody("red", R"(,"cluster":"test")"));
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams)
                        .onSuccess(healthBody("red", R"(,"cluster":"test")"));
                }
            }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL, SecureCommunication {}, &m_mockHttpRequest));

    // Should be false because red status indicates unavailable
    EXPECT_FALSE(monitoring->isAvailable(redServer));
}

/**
 * @brief Test change server status from green to red.
 *
 */
TEST_F(MonitoringTest, TestChangeServerStatusFromGreenToRed)
{
    const auto greenServer {"http://localhost:1000"};
    const auto redServer {"http://localhost:1010"};

    std::vector<std::string> servers;
    servers.emplace_back(greenServer);
    servers.emplace_back(redServer);

    std::atomic<uint32_t> callCount {0};
    std::atomic<uint32_t> phase {0};

    // Set up mock to simulate green server status
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&callCount, &phase, &redServer](
                const auto& requestParams, const auto& postParams, const auto& /*configParams*/)
            {
                callCount++;
                if (phase == 0)
                {
                    if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                    {
                        std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(healthBody("green"));
                    }
                    else
                    {
                        std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("green"));
                    }
                }
                else if (phase == 1)
                {
                    if (std::get<TRequestParameters<std::string>>(requestParams).url.url().find(redServer) !=
                        std::string::npos)
                    {
                        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                        {
                            std::get<TPostRequestParameters<const std::string&>>(postParams)
                                .onSuccess(healthBody("red"));
                        }
                        else
                        {
                            std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("red"));
                        }
                    }
                    else
                    {
                        if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                        {
                            std::get<TPostRequestParameters<const std::string&>>(postParams)
                                .onSuccess(healthBody("green"));
                        }
                        else
                        {
                            std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("green"));
                        }
                    }
                }
            }));

    std::shared_ptr<TestMonitoring> monitoring;
    EXPECT_NO_THROW(monitoring = std::make_shared<TestMonitoring>(
                        servers, MONITORING_HEALTH_CHECK_INTERVAL_ZERO, SecureCommunication {}, &m_mockHttpRequest));

    // Should be true because green server is available
    EXPECT_TRUE(monitoring->isAvailable(greenServer));
    EXPECT_TRUE(monitoring->isAvailable(redServer));

    phase = 1;
    callCount = 0;
    while (callCount < 3)
    {
        std::this_thread::yield();
    }

    // Should be false because red server is unavailable
    EXPECT_FALSE(monitoring->isAvailable(redServer));

    // Should be true because green server is still available
    EXPECT_TRUE(monitoring->isAvailable(greenServer));
}

namespace
{
    /// One-shot gate: lets a test hold a health check open for as long as it wants.
    class HealthCheckGate final
    {
    public:
        /// Called from the monitor thread, inside the mocked HTTP request.
        void blockUntilReleased()
        {
            m_entered.store(true);
            std::unique_lock lock {m_mutex};
            m_condition.wait(lock, [this] { return m_released; });
        }

        void waitUntilEntered() const
        {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {5};
            while (!m_entered.load() && std::chrono::steady_clock::now() < deadline)
            {
                std::this_thread::yield();
            }
        }

        bool entered() const
        {
            return m_entered.load();
        }

        void release()
        {
            {
                std::scoped_lock lock {m_mutex};
                m_released = true;
            }
            m_condition.notify_all();
        }

        /**
         * @brief Answers the FIRST health check green, then blocks every later one.
         *
         * The first one must succeed: TMonitoring's constructor runs a synchronous round on the
         * CALLING thread, so blocking that one just hangs the test inside make_shared, with the
         * monitor thread not yet in existence. Letting it through means the constructor returns and
         * everything that blocks afterwards is the monitor thread -- which is what these tests are
         * about. It also leaves a known-good value published for a reader to find.
         */
        void answerFirstThenBlock(const auto& postParams)
        {
            answerThroughRoundThenBlock(postParams, 1);
        }

        /**
         * @brief Answers the first \p greenAnswers health checks green, then blocks every later one.
         *
         * The generalization of answerFirstThenBlock() for tests that monitor several hosts: the
         * constructor's synchronous round makes one call PER HOST on the calling thread, and every
         * one of them must be answered for the constructor to return and the monitor thread to
         * exist.
         */
        void answerThroughRoundThenBlock(const auto& postParams, std::size_t greenAnswers)
        {
            if (static_cast<std::size_t>(m_calls.fetch_add(1)) < greenAnswers)
            {
                if (std::holds_alternative<TPostRequestParameters<const std::string&>>(postParams))
                {
                    std::get<TPostRequestParameters<const std::string&>>(postParams).onSuccess(healthBody("green"));
                }
                else
                {
                    std::get<TPostRequestParameters<std::string&&>>(postParams).onSuccess(healthBody("green"));
                }
                return;
            }
            blockUntilReleased();
        }

        /// Total get() calls seen so far, green and blocked alike.
        int calls() const
        {
            return m_calls.load();
        }

    private:
        mutable std::atomic<bool> m_entered {false};
        std::atomic<int> m_calls {0};
        std::mutex m_mutex;
        std::condition_variable m_condition;
        bool m_released {false};
    };
} // namespace

/**
 * @brief A reader must not queue behind a health-check round.
 *
 * The regression this pins is the one that froze inventory_sync_server's whole HTTP transport: the
 * monitor held one mutex for an entire round -- up to HEALTH_CHECK_TIMEOUT_MS per host -- and
 * isAvailable() took that same mutex. Since isAvailable() is on the path of every getNext(), it was on
 * the path of every bulk and search of every consumer.
 *
 * Written as a latency assertion because that is the actual requirement. It cannot be expressed by
 * inspecting state: the old code returned the same VALUES, it just took seconds to do it.
 */
TEST_F(MonitoringTest, AReaderIsNotBlockedByAHealthCheckRoundInProgress)
{
    const auto server {"http://localhost:1200"};
    const std::vector<std::string> servers {server};

    HealthCheckGate gate;

    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&gate](const auto&, const auto& postParams, const auto&)
            {
                // Green once, then block: stands in for a host that accepts the connection and then
                // never replies.
                gate.answerFirstThenBlock(postParams);
            }));

    // Interval 0 so the periodic round starts -- and blocks -- immediately after construction.
    auto monitoring = std::make_shared<TestMonitoring>(
        servers, MONITORING_HEALTH_CHECK_INTERVAL_ZERO, SecureCommunication {}, &m_mockHttpRequest);

    gate.waitUntilEntered();
    ASSERT_TRUE(gate.entered()) << "the monitor never started a blocking health check";

    const auto before = std::chrono::steady_clock::now();
    const bool available = monitoring->isAvailable(server);
    const auto elapsed =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - before);

    // The value is the one published by the completed first check; the point is that reading it did
    // not wait for the blocked one.
    EXPECT_TRUE(available);
    EXPECT_LT(elapsed, std::chrono::milliseconds {500})
        << "isAvailable() took " << elapsed.count()
        << " ms while a health check was in flight; readers are queueing behind the round again";

    // Release before destroying: the destructor joins the monitor thread.
    gate.release();
}

/// The destructor must not wait out the round just to ask the monitor to stop. It used to take the
/// same mutex the round held, which pushed up to 5 s per host into modulesd's shutdown budget.
TEST_F(MonitoringTest, TheDestructorDoesNotWaitForTheRoundToRequestStop)
{
    const auto server {"http://localhost:1201"};
    const std::vector<std::string> servers {server};

    HealthCheckGate gate;
    std::atomic<bool> stopRequested {false};

    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&gate, &stopRequested](const auto&, const auto& postParams, const auto&)
            {
                gate.answerFirstThenBlock(postParams);
                // Only meaningful for the blocked checks: it proves the destructor reached the stop
                // flag while a check was still in flight, instead of having to wait for it.
                if (gate.entered())
                {
                    EXPECT_TRUE(stopRequested.load());
                }
            }));

    auto monitoring = std::make_unique<TestMonitoring>(
        servers, MONITORING_HEALTH_CHECK_INTERVAL_ZERO, SecureCommunication {}, &m_mockHttpRequest);

    gate.waitUntilEntered();
    ASSERT_TRUE(gate.entered());

    // Destroy from another thread so this one can time how long it takes to reach the flag.
    std::thread destroyer {[&monitoring] { monitoring.reset(); }};

    std::this_thread::sleep_for(std::chrono::milliseconds {100});
    stopRequested.store(true);
    gate.release();

    destroyer.join();
}

/// Once stop is requested, the monitor must abandon the rest of the round: hosts not yet probed must
/// not be probed at all. The destructor joins the monitor thread, so without this guard a shutdown
/// landing mid-round paid up to HEALTH_CHECK_TIMEOUT_MS for every remaining host -- which, with
/// several hosts configured, pushed modulesd and analysisd past wazuh-manager-control's 30 s budget
/// and into `kill -9`.
TEST_F(MonitoringTest, TheDestructorDoesNotWaitOutTheRemainingRound)
{
    const std::vector<std::string> servers {
        "http://localhost:1301", "http://localhost:1302", "http://localhost:1303", "http://localhost:1304"};

    HealthCheckGate gate;

    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&gate, hostCount = servers.size()](const auto&, const auto& postParams, const auto&)
            {
                // Green for the constructor's synchronous round, then block: the periodic round's
                // first check stands in for a host that accepts the connection and never replies.
                gate.answerThroughRoundThenBlock(postParams, hostCount);
            }));

    // Interval 0 so the periodic round starts -- and blocks on its first host -- immediately.
    auto monitoring = std::make_unique<TestMonitoring>(
        servers, MONITORING_HEALTH_CHECK_INTERVAL_ZERO, SecureCommunication {}, &m_mockHttpRequest);

    gate.waitUntilEntered();
    ASSERT_TRUE(gate.entered()) << "the monitor never started a blocking health check";

    std::thread destroyer {[&monitoring] { monitoring.reset(); }};

    // Give the destructor time to publish the stop flag (same pattern as the test above), then let
    // ONLY the in-flight check finish. The gate stays open once released, so a regression cannot
    // hang the test: the remaining hosts' checks sail straight through it -- and get counted.
    std::this_thread::sleep_for(std::chrono::milliseconds {500});
    gate.release();
    destroyer.join();

    // Constructor round (one call per host) plus the single periodic check that was in flight when
    // stop was requested. Anything above that means the round kept probing hosts after stop.
    EXPECT_EQ(gate.calls(), static_cast<int>(servers.size()) + 1)
        << "the monitor kept probing hosts after stop was requested";
}

/**
 * @brief Monitoring tests that read the log: the global log function is swapped for a recorder and
 * restored afterwards.
 */
class MonitoringLogTest : public MonitoringTest
{
protected:
    struct LogLine
    {
        int level;
        std::string message;
    };

    std::mutex m_logMutex;
    std::vector<LogLine> m_logLines;
    std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>
        m_previousLogFunction;
    std::atomic<size_t> m_probes {0};

    void SetUp() override
    {
        m_previousLogFunction = Log::GLOBAL_LOG_FUNCTION;
        Log::deassignLogFunction();
        Log::assignLogFunction(
            [this](const int level, const char*, const char*, const int, const char*, const char* format, va_list args)
            {
                char buffer[2048];
                va_list copy;
                va_copy(copy, args);
                vsnprintf(buffer, sizeof(buffer), format, copy);
                va_end(copy);
                std::scoped_lock lock(m_logMutex);
                m_logLines.push_back({level, buffer});
            });
    }

    void TearDown() override
    {
        Log::deassignLogFunction();
        Log::assignLogFunction(m_previousLogFunction);
    }

    /// Answers the probes in order and repeats the last answer forever.
    void scriptProbes(std::vector<ProbeAnswer> script)
    {
        EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
            .WillRepeatedly(::testing::Invoke(
                [this, script](const auto& /*requestParams*/, const auto& postParams, const auto& /*configParams*/)
                {
                    const auto index = m_probes++;
                    answer(postParams, script.at(std::min(index, script.size() - 1)));
                }));
    }

    void waitForProbes(size_t count)
    {
        while (m_probes < count)
        {
            std::this_thread::yield();
        }
    }

    size_t countLines(int level, const std::string& needle)
    {
        std::scoped_lock lock(m_logMutex);
        return std::count_if(m_logLines.begin(),
                             m_logLines.end(),
                             [&](const LogLine& line)
                             { return line.level == level && line.message.find(needle) != std::string::npos; });
    }
};

TEST_F(MonitoringLogTest, A429ProbeKeepsTheHostAvailable)
{
    const std::string server {"http://localhost:9201"};
    scriptProbes({BREAKER});

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);

    EXPECT_TRUE(monitoring->isAvailable(server));
    EXPECT_EQ(monitoring->getUnavailableServersDetails(), "no error details available");
}

TEST_F(MonitoringLogTest, A429ProbeIsLoggedWithTheStatusAndBreakerType)
{
    const std::string server {"http://localhost:9202"};
    scriptProbes({BREAKER});

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);

    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is throttling requests (HTTP 429 circuit_breaking_exception"), 1);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is no longer available"), 0);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "Client error"), 0);
    EXPECT_EQ(countLines(Log::LOGLEVEL_WARNING, "PERMANENT"), 0);
}

TEST_F(MonitoringLogTest, APermanentBreakerWarnsOncePerSustainedEpisode)
{
    const std::string server {"http://localhost:9203"};
    // Episode one reaches the threshold and keeps going; episode two starts after a green probe and
    // repeats its last answer forever.
    scriptProbes(
        {PERMANENT_BREAKER, PERMANENT_BREAKER, PERMANENT_BREAKER, PERMANENT_BREAKER, GREEN, PERMANENT_BREAKER});

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL_ZERO,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);
    waitForProbes(12);

    EXPECT_EQ(countLines(Log::LOGLEVEL_WARNING, "has reported a PERMANENT circuit breaker on 3 consecutive"), 2);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is throttling requests"), 2);
    EXPECT_TRUE(monitoring->isAvailable(server));
}

/// A parent breaker is labelled PERMANENT whenever fielddata outweighs the transient children, so one
/// trip between two of OpenSearch's forced GCs (at most one per 5 s) must not become heap advice. Seen
/// on a rolling restart: one 429 on a 1.8 GB heap that a GC brought down to 0.7 GB moments later.
TEST_F(MonitoringLogTest, APermanentBreakerThatDoesNotPersistOnlyLogsTheThrottlingLine)
{
    const std::string server {"http://localhost:9206"};
    scriptProbes({PERMANENT_BREAKER,
                  PERMANENT_BREAKER,
                  GREEN,
                  PERMANENT_BREAKER,
                  PERMANENT_BREAKER,
                  BREAKER,
                  PERMANENT_BREAKER,
                  UNAVAILABLE,
                  PERMANENT_BREAKER,
                  PERMANENT_BREAKER,
                  GREEN});

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL_ZERO,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);
    waitForProbes(14);

    // A green probe, a TRANSIENT trip and a down probe each end the streak before it reaches three.
    EXPECT_EQ(countLines(Log::LOGLEVEL_WARNING, "PERMANENT"), 0);
    EXPECT_GE(countLines(Log::LOGLEVEL_INFO, "is throttling requests"), 3);
}

TEST_F(MonitoringLogTest, ThrottledToAvailableIsEdgeTriggered)
{
    const std::string server {"http://localhost:9204"};
    scriptProbes({GREEN, BREAKER, BREAKER, GREEN});

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL_ZERO,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);
    waitForProbes(7);

    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is throttling requests"), 1);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "accepts requests again"), 1);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is available again"), 0);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is no longer available"), 0);
}

TEST_F(MonitoringLogTest, ADownHostThatAnswers429IsBackInRotation)
{
    const std::string server {"http://localhost:9205"};
    scriptProbes({UNAVAILABLE, BREAKER});

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server},
                                                             MONITORING_HEALTH_CHECK_INTERVAL_ZERO,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);
    waitForProbes(4);

    EXPECT_TRUE(monitoring->isAvailable(server));
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is no longer available"), 1);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is throttling requests"), 1);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is available again"), 0);
}

TEST_F(MonitoringLogTest, A4xxOtherThan429StillMarksTheHostDown)
{
    const std::string server400 {"http://localhost:9206"};
    const std::string server404 {"http://localhost:9207"};
    EXPECT_CALL(m_mockHttpRequest, get(::testing::_, ::testing::_, ::testing::_))
        .WillRepeatedly(::testing::Invoke(
            [&server400](const auto& requestParams, const auto& postParams, const auto& /*configParams*/)
            {
                const auto& url = std::get<TRequestParameters<std::string>>(requestParams).url.url();
                answer(postParams, ProbeAnswer {url.find(server400) != std::string::npos ? 400L : 404L, ""});
            }));

    const auto monitoring = std::make_shared<TestMonitoring>(std::vector<std::string> {server400, server404},
                                                             MONITORING_HEALTH_CHECK_INTERVAL,
                                                             SecureCommunication {},
                                                             &m_mockHttpRequest);

    EXPECT_FALSE(monitoring->isAvailable(server400));
    EXPECT_FALSE(monitoring->isAvailable(server404));
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is no longer available"), 2);
    EXPECT_EQ(countLines(Log::LOGLEVEL_INFO, "is throttling requests"), 0);
}
