// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <functional>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

#include <api/event/identityWarningGate.hpp>
#include <base/eventParser.hpp>
#include <base/logging.hpp>
#include <memory>
#include <string>

#include <api/event/handlers.hpp>
#include <api/event/ndJsonParser.hpp>
#include <base/json.hpp>
#include <base/logging.hpp>
#include <dumper/mockDumper.hpp>
#include <fastmetrics/registry.hpp>
#include <router/mockRouter.hpp>

using namespace api::event;
using namespace api::event::handlers;
using namespace router::mocks;

namespace
{
// Register fastmetrics manager once for all tests in this file
struct FastMetricsInit
{
    FastMetricsInit() { fastmetrics::registerManager(); }
};
static FastMetricsInit fastMetricsInit_;

// Agent metadata cache instance for the parser/handler, mirroring production (5-minute TTL).
std::shared_ptr<agentcache::AgentMetadataCache> makeAgentMetadataCache()
{
    return std::make_shared<agentcache::AgentMetadataCache>(std::chrono::seconds {300});
}

// Build the same error JSON the handler builds, but without hardcoding the parser message.
// This keeps the test resilient to tweaks in parseNDJson() error wording.
std::string makeBadRequestBody(std::string_view message)
{
    json::Json body;
    body.setString(message, "/error");
    body.setInt(400, "/code");
    return body.str();
}

std::string makeBadRequestBodyFromParser(std::string_view body)
{
    try
    {
        // Single-hook API: pass an empty hook to validate parsing only.
        protocol::EventHook noop {};
        protocol::parseNDJson(body, "000", noop, makeAgentMetadataCache());

        // If it didn't throw, this helper was used incorrectly for a "bad request" test.
        return makeBadRequestBody("Expected parser error but parseNDJson() succeeded");
    }
    catch (const std::exception& e)
    {
        return makeBadRequestBody(e.what());
    }
}

/// Builds a request the way the transport hands it over: header names lower-cased, a repeated name
/// keeping its last value and listed in repeatedHeaders.
struct RequestBuilder
{
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;

    RequestBuilder() = default;
    RequestBuilder(std::initializer_list<std::pair<std::string, std::string>> list, std::string requestBody = {})
        : headers {list}
        , body {std::move(requestBody)}
    {
    }

    operator httpsrv::Request() const
    {
        auto request = httpsrv::Request::fromOwned(httpsrv::Method::POST, "/events/enriched", body);
        for (const auto& [name, value] : headers)
        {
            std::string lowered {name};
            std::transform(
                lowered.begin(), lowered.end(), lowered.begin(), [](unsigned char c) { return std::tolower(c); });
            if (request.headers.count(lowered) != 0)
            {
                request.repeatedHeaders.insert(lowered);
            }
            request.headers.insert_or_assign(lowered, value);
        }
        return request;
    }
};

using Headers = std::vector<std::pair<std::string, std::string>>;

using ReqGetter = std::function<httpsrv::Request()>;
using ResGetter = std::function<httpsrv::Response()>;
using HandlerGetter = std::function<httpsrv::RouteHandler(const std::shared_ptr<::router::IRouterAPI>&)>;
using Mocker = std::function<void(MockRouterAPI&)>;
using HandlerT = std::tuple<ReqGetter, HandlerGetter, ResGetter, Mocker>;

class EventHandlerTest : public ::testing::TestWithParam<HandlerT>
{
protected:
    std::shared_ptr<MockRouterAPI> m_mockHandler;
    std::shared_ptr<::router::IRouterAPI> m_iHandler;

    void SetUp() override
    {
        logging::testInit();
        m_mockHandler = std::make_shared<MockRouterAPI>();
        m_iHandler = m_mockHandler;
    }
};
} // namespace

TEST_P(EventHandlerTest, Handler)
{
    auto [reqGetter, handlerGetter, resGetter, mocker] = GetParam();
    const auto request = reqGetter();
    const auto expected = resGetter();
    httpsrv::RouteHandler routeHandler;
    ASSERT_NO_THROW(routeHandler = handlerGetter(m_iHandler));
    mocker(*m_mockHandler);

    httpsrv::Response response;
    ASSERT_NO_THROW(routeHandler(request, response));
    EXPECT_EQ(response.status, expected.status);
    EXPECT_EQ(response.body, expected.body);
    EXPECT_EQ(response.contentType, expected.contentType);

    // Once the router is gone the handler answers 500 instead of failing.
    m_iHandler.reset();
    m_mockHandler.reset();
    httpsrv::Response expired;
    ASSERT_NO_THROW(routeHandler(request, expired));
    EXPECT_EQ(expired.status, 500);
}

// Valid NDJson payloads:
//  - First line: H {json}\n
//  - Each event starts with: E <ossec_event>
// The enriched-event header is wrapped under a top-level "wazuh" object; the AgentMetadataCache
// validates /wazuh/agent/id against the explicit trusted id carried by the request.
static const std::string HDR1 = R"({"wazuh":{"agent":{"name":"worker","id":"000"}}})";
static const std::string EV1 = "1:/etc/passwd:File modified md5=abc";
static const std::string EV2 = "2:/var/log/auth.log:sshd[12345]: Failed password for root from 1.2.3.4 port 22";

INSTANTIATE_TEST_SUITE_P(Api,
                         EventHandlerTest,
                         ::testing::Values(
                             /***********************************************************************
                              * PushEvent
                              **********************************************************************/
                             // Success (1 event)
                             HandlerT(
                                 []()
                                 {
                                     RequestBuilder req;
                                     req.headers.emplace_back("X-Wazuh-Agent-Id", "000");
                                     req.headers.emplace_back("Content-Type", "plain/text");
                                     req.body = std::string("H ") + HDR1 + "\n" + "E " + EV1 + "\n";
                                     return req;
                                 },
                                 [](const std::shared_ptr<::router::IRouterAPI>& orchestrator)
                                 {
                                     // Nice mock: handler always may call dump->dump()
                                     auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();
                                     return pushEvent(orchestrator, dumper, makeAgentMetadataCache());
                                 },
                                 []()
                                 {
                                     httpsrv::Response res;
                                     res.status = 200;
                                     res.contentType.clear(); // an accepted batch carries no Content-Type
                                     return res;
                                 },
                                 [](auto& mock) { EXPECT_CALL(mock, postEvent(testing::_)); }),

                             // Error parsing event (invalid NDJson body -> parser throws -> handler returns 400)
                             HandlerT(
                                 []()
                                 {
                                     RequestBuilder req;
                                     req.headers.emplace_back("X-Wazuh-Agent-Id", "000");
                                     req.headers.emplace_back("Content-Type", "application/json");
                                     req.body = "event"; // invalid: missing newline after header
                                     return req;
                                 },
                                 [](const std::shared_ptr<::router::IRouterAPI>& orchestrator)
                                 {
                                     auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();
                                     return pushEvent(orchestrator, dumper, makeAgentMetadataCache());
                                 },
                                 []()
                                 {
                                     httpsrv::Response res;
                                     res.status = 400;

                                     const std::string expectedBody = makeBadRequestBodyFromParser("event");
                                     res.setContent(expectedBody, "application/json");

                                     return res;
                                 },
                                 [](auto& mock) { /* no postEvent expected */ }),

                             // Success multiple events
                             HandlerT(
                                 []()
                                 {
                                     RequestBuilder req;
                                     req.headers.emplace_back("X-Wazuh-Agent-Id", "000");
                                     req.headers.emplace_back("Content-Type", "plain/text");
                                     req.body = std::string("H ") + HDR1 + "\n" + "E " + EV1 + "\n" + "E " + EV2 + "\n";
                                     return req;
                                 },
                                 [](const std::shared_ptr<::router::IRouterAPI>& orchestrator)
                                 {
                                     auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();
                                     return pushEvent(orchestrator, dumper, makeAgentMetadataCache());
                                 },
                                 []()
                                 {
                                     httpsrv::Response res;
                                     res.status = 200;
                                     res.contentType.clear(); // an accepted batch carries no Content-Type
                                     return res;
                                 },
                                 [](auto& mock) { EXPECT_CALL(mock, postEvent(testing::_)).Times(2); }),

                             // Error parsing event (second header found where parser expects event marker)
                             HandlerT(
                                 []()
                                 {
                                     RequestBuilder req;
                                     req.headers.emplace_back("X-Wazuh-Agent-Id", "000");
                                     req.headers.emplace_back("Content-Type", "plain/text");
                                     req.body =
                                         std::string("H ") + HDR1 + "\n" + "H " + HDR1 + "\n" + "E " + EV1 + "\n";
                                     return req;
                                 },
                                 [](const std::shared_ptr<::router::IRouterAPI>& orchestrator)
                                 {
                                     auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();
                                     return pushEvent(orchestrator, dumper, makeAgentMetadataCache());
                                 },
                                 []()
                                 {
                                     httpsrv::Response res;
                                     res.status = 400;

                                     const std::string badBody =
                                         std::string("H ") + HDR1 + "\n" + "H " + HDR1 + "\n" + "E " + EV1 + "\n";
                                     const std::string expectedBody = makeBadRequestBodyFromParser(badBody);
                                     res.setContent(expectedBody, "application/json");

                                     return res;
                                 },
                                 [](auto& mock) { /* no postEvent expected */ }),

                             // Success with trailing newline: dump receives body without final newline
                             HandlerT(
                                 []()
                                 {
                                     RequestBuilder req;
                                     req.headers.emplace_back("X-Wazuh-Agent-Id", "000");
                                     req.headers.emplace_back("Content-Type", "plain/text");
                                     req.body = std::string("H ") + HDR1 + "\n" + "E " + EV1 + "\n";
                                     return req;
                                 },
                                 [](const std::shared_ptr<::router::IRouterAPI>& orchestrator)
                                 {
                                     auto dumper = std::make_shared<testing::StrictMock<dumper::mocks::MockDumper>>();

                                     const std::string expectedDumped = std::string("H ") + HDR1 + "\n" + "E " + EV1;

                                     EXPECT_CALL(*dumper, dump(testing::A<std::string_view>()))
                                         .WillOnce(
                                             testing::Invoke([expectedDumped](std::string_view v)
                                                             { EXPECT_EQ(v, std::string_view {expectedDumped}); }));

                                     // inner handler stores only weak_ptr, so keep dump alive by capturing it
                                     auto inner = pushEvent(orchestrator, dumper, makeAgentMetadataCache());
                                     return [dumper, inner](const httpsrv::Request& req, httpsrv::Response& res) mutable
                                     {
                                         inner(req, res);
                                     };
                                 },
                                 []()
                                 {
                                     httpsrv::Response res;
                                     res.status = 200;
                                     res.contentType.clear(); // an accepted batch carries no Content-Type
                                     return res;
                                 },
                                 [](auto& mock) { EXPECT_CALL(mock, postEvent(testing::_)); }),

                             // Success multiple events: ensure postEvent called twice
                             HandlerT(
                                 []()
                                 {
                                     RequestBuilder req;
                                     req.headers.emplace_back("X-Wazuh-Agent-Id", "000");
                                     req.headers.emplace_back("Content-Type", "plain/text");
                                     req.body = std::string("H ") + HDR1 + "\n" + "E " + EV1 + "\n" + "E " + EV2 + "\n";
                                     return req;
                                 },
                                 [](const std::shared_ptr<::router::IRouterAPI>& orchestrator)
                                 {
                                     auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();
                                     return pushEvent(orchestrator, dumper, makeAgentMetadataCache());
                                 },
                                 []()
                                 {
                                     httpsrv::Response res;
                                     res.status = 200;
                                     res.contentType.clear(); // an accepted batch carries no Content-Type
                                     return res;
                                 },
                                 [](auto& mock) { EXPECT_CALL(mock, postEvent(testing::_)).Times(2); })));

class EventIdentityTest : public ::testing::Test
{
protected:
    std::shared_ptr<testing::NiceMock<MockRouterAPI>> router = std::make_shared<testing::NiceMock<MockRouterAPI>>();
    std::shared_ptr<agentcache::AgentMetadataCache> cache = makeAgentMetadataCache();
    httpsrv::RouteHandler handler;
    std::shared_ptr<fastmetrics::ICounter> rejected;

    void SetUp() override
    {
        logging::testInit();
        handler = pushEvent(router, {}, cache);
        rejected = fastmetrics::manager().getOrCreateCounter(fastmetrics::names::AGENT_CACHE_REJECTED_IDENTITY);
    }

    static std::string batch(std::string_view id = "001")
    {
        return "H {\"wazuh\":{\"agent\":{\"id\":\"" + std::string(id) + "\"}}}\nE 1:syslog:hello\n";
    }

    httpsrv::Response send(const Headers& headers, std::string body = batch())
    {
        RequestBuilder request;
        request.headers = headers;
        request.body = std::move(body);
        httpsrv::Response response;
        handler(request, response);
        return response;
    }

    void expectIdentityRejection(const Headers& headers, std::string body = batch())
    {
        const auto before = rejected->get();
        const auto size = cache->size();
        const auto response = send(headers, std::move(body));
        EXPECT_EQ(response.status, 400);
        EXPECT_EQ(cache->size(), size);
        EXPECT_EQ(rejected->get(), before + 1);
        json::Json error {std::string_view(response.body)};
        EXPECT_EQ(error.getInt("/code"), 400);
        std::string_view message;
        ASSERT_EQ(error.getString(message, "/error"), json::RetGet::Success);
        EXPECT_EQ(message.find("NDJson parser error, "), 0u);
        EXPECT_EQ(message.find("NDJson parser error, ", 1), std::string_view::npos);
    }
};

TEST_F(EventIdentityTest, RejectsMissingRepeatedOrInvalidCarrier)
{
    EXPECT_CALL(*router, postEvent(testing::_)).Times(0);
    expectIdentityRejection({});
    expectIdentityRejection({{"X-Wazuh-Agent-Id", "001"}, {"x-wazuh-agent-id", "001"}});
    expectIdentityRejection({{"X-Wazuh-Agent-Id", "001"}, {"X-Wazuh-Agent-Id", "002"}});
    for (const auto id : {"", "1", "0001", "abc", "001,002", "4294967296", "10000000000", "001\r\n"})
    {
        SCOPED_TRACE(id);
        expectIdentityRejection({{"X-Wazuh-Agent-Id", id}});
    }
}

TEST_F(EventIdentityTest, AcceptsCanonicalCarrierAndPreservesIdentity)
{
    const auto before = rejected->get();
    for (const auto id : {"000", "001", "1000", "4294967295"})
    {
        EXPECT_CALL(*router, postEvent(testing::_))
            .WillOnce(
                [id](::router::IngestEvent&& event)
                {
                    std::string_view actual;
                    ASSERT_EQ(event.header->getString(actual, "/wazuh/agent/id"), json::RetGet::Success);
                    EXPECT_EQ(actual, id);
                    auto merged = base::eventParsers::parseLegacyEvent(event.rawEvent, *event.header);
                    ASSERT_EQ(merged->getString(actual, "/wazuh/agent/id"), json::RetGet::Success);
                    EXPECT_EQ(actual, id);
                });
        EXPECT_EQ(send({{"x-wazuh-agent-id", id}}, batch(id)).status, 200);
    }
    EXPECT_EQ(rejected->get(), before);
}

TEST_F(EventIdentityTest, RegistryMetadataCarrierSetsNameAndGroupsOfTheEvents)
{
    const std::string body = "H {\"wazuh\":{\"agent\":{\"id\":\"001\",\"name\":\"reported\",\"groups\":[\"reported\"],"
                             "\"version\":\"v5.0.0\"}}}\nE 1:syslog:hello\n";
    EXPECT_CALL(*router, postEvent(testing::_))
        .WillOnce(
            [](::router::IngestEvent&& event)
            {
                auto merged = base::eventParsers::parseLegacyEvent(event.rawEvent, *event.header);
                std::string_view actual;
                ASSERT_EQ(merged->getString(actual, "/wazuh/agent/name"), json::RetGet::Success);
                EXPECT_EQ(actual, "web-01");
                ASSERT_EQ(merged->getString(actual, "/wazuh/agent/groups/0"), json::RetGet::Success);
                EXPECT_EQ(actual, "dmz");
                EXPECT_EQ(merged->size("/wazuh/agent/groups"), 1u);
                ASSERT_EQ(merged->getString(actual, "/wazuh/agent/version"), json::RetGet::Success);
                EXPECT_EQ(actual, "v5.0.0");
            });

    EXPECT_EQ(
        send({{"X-Wazuh-Agent-Id", "001"}, {"X-Wazuh-Agent-Metadata", R"({"name":"web-01","groups":["dmz"]})"}}, body)
            .status,
        200);
}

TEST_F(EventIdentityTest, WithoutTheRegistryMetadataCarrierTheHeaderIsKept)
{
    const std::string body = "H {\"wazuh\":{\"agent\":{\"id\":\"001\",\"name\":\"web-01\"}}}\nE 1:syslog:hello\n";
    EXPECT_CALL(*router, postEvent(testing::_))
        .WillOnce(
            [](::router::IngestEvent&& event)
            {
                std::string_view actual;
                ASSERT_EQ(event.header->getString(actual, "/wazuh/agent/name"), json::RetGet::Success);
                EXPECT_EQ(actual, "web-01");
            });

    EXPECT_EQ(send({{"X-Wazuh-Agent-Id", "001"}}, body).status, 200);
}

TEST_F(EventIdentityTest, RejectsRepeatedOrMalformedRegistryMetadataCarrier)
{
    EXPECT_CALL(*router, postEvent(testing::_)).Times(0);
    expectIdentityRejection({{"X-Wazuh-Agent-Id", "001"},
                             {"X-Wazuh-Agent-Metadata", R"({"name":"a"})"},
                             {"x-wazuh-agent-metadata", R"({"name":"a"})"}});
    for (const auto metadata : {"", "web-01", "[]", R"({"name":1})", R"({"groups":"default"})"})
    {
        SCOPED_TRACE(metadata);
        expectIdentityRejection({{"X-Wazuh-Agent-Id", "001"}, {"X-Wazuh-Agent-Metadata", metadata}});
    }
}

TEST_F(EventIdentityTest, RejectsAmbiguousOrMismatchedHeader)
{
    EXPECT_CALL(*router, postEvent(testing::_)).Times(0);
    for (const auto header : {R"({})",
                              R"({"wazuh":{"agent":{"id":1}}})",
                              R"({"wazuh":{"agent":{"id":"1"}}})",
                              R"({"wazuh":{"agent":{"id":"002"}}})",
                              R"({"wazuh":{"agent":{"id":"001","id":"001"}}})",
                              R"({"wazuh":{"agent":{"id":"001"},"agent":{"id":"002"}}})",
                              R"({"wazuh":{"agent":{"id":"001"}},"wazuh":{"agent":{"id":"001"}}})",
                              R"({"wazuh":{"agent":{"id":"001"}},"\u0077azuh":{"agent":{"id":"002"}}})"})
    {
        expectIdentityRejection({{"X-Wazuh-Agent-Id", "001"}}, std::string("H ") + header + "\nE 1:syslog:hello\n");
    }
}

TEST_F(EventIdentityTest, RejectsDottedIdentityAliasesBeforeEnqueueing)
{
    EXPECT_CALL(*router, postEvent(testing::_)).Times(0);
    for (const auto& limits : {agentcache::Limits {}, agentcache::Limits {1, 0}, agentcache::Limits {0, 1}})
    {
        cache = std::make_shared<agentcache::AgentMetadataCache>(std::chrono::seconds {300}, limits);
        handler = pushEvent(router, {}, cache);
        for (const bool warm : {false, true})
        {
            if (warm)
            {
                cache->getOrParse("001", R"({"wazuh":{"agent":{"id":"001"}}})");
            }
            for (const auto header : {R"({"wazuh":{"agent":{"id":"001"}},"wazuh.agent.id":"002"})",
                                      R"({"wazuh":{"agent":{"id":"001"}},"wazuh.agent.id.":"002"})",
                                      R"({"wazuh":{"agent":{"id":"001"},"agent.id..":"002"}})",
                                      R"({"wazuh":{"agent":{"id":"001","id\u002e":"002"}}})",
                                      R"({"wazuh.agent":{"id":"002"},"wazuh":{"agent":{"id":"001"}}})",
                                      R"({"wazuh":{"agent":{"id":"001"},"agent.id":"002"}})",
                                      R"({"wazuh":{"agent":{"id":"001"}},"wazuh\u002eagent\u002eid":["002"]})",
                                      R"({"wazuh":{"agent\u002eid":"002","agent":{"id":"001"}}})",
                                      R"({"wazuh":{"agent":{"id":"001"}},"wazuh.agent.id":"001"})"})
            {
                SCOPED_TRACE(header);
                expectIdentityRejection({{"X-Wazuh-Agent-Id", "001"}},
                                        std::string("H ") + header + "\nE 1:syslog:hello\n");
            }
        }
    }
}

TEST_F(EventIdentityTest, CachedHeaderCannotBypassCarrierValidation)
{
    EXPECT_CALL(*router, postEvent(testing::_)).Times(1);
    EXPECT_EQ(send({{"X-Wazuh-Agent-Id", "001"}}).status, 200);
    const auto original = cache->getOrParse("001", R"({"wazuh":{"agent":{"id":"001"}}})").first;
    expectIdentityRejection({});
    expectIdentityRejection({{"X-Wazuh-Agent-Id", "001"}, {"x-wazuh-agent-id", "001"}});
    expectIdentityRejection({{"X-Wazuh-Agent-Id", "002"}});
    EXPECT_EQ(cache->getOrParse("001", R"({"wazuh":{"agent":{"id":"001"}}})").first, original);
}

TEST_F(EventIdentityTest, AcceptsOffPathMetadata)
{
    EXPECT_CALL(*router, postEvent(testing::_)).Times(1);
    const auto before = rejected->get();
    const std::string body =
        R"(H {"wazuh":{"agent":{"id":"001"},"x":1,"x":2},"wazuh\u0000x":{},"wazuh/agent":{},"deep":)"
        + std::string(json::Json::MAX_DEPTH - 1, '[') + "0" + std::string(json::Json::MAX_DEPTH - 1, ']')
        + "}\nE 1:syslog:hello\n";
    EXPECT_EQ(send({{"X-Wazuh-Agent-Id", "001"}}, body).status, 200);
    EXPECT_EQ(rejected->get(), before);
}

TEST_F(EventIdentityTest, GenericParserFailuresDoNotCountAsIdentity)
{
    const auto before = rejected->get();
    for (const auto body :
         {"H {invalid\nE 1:syslog:x\n", "H {}", "not an H line\n", "H {\"wazuh\":{\"agent\":{\"id\":\"001\"}}}\nstray"})
    {
        const auto response = send({{"X-Wazuh-Agent-Id", "001"}}, body);
        EXPECT_EQ(response.status, 400);
        EXPECT_NO_THROW((void)json::Json(std::string_view(response.body)));
    }
    EXPECT_CALL(*router, postEvent(testing::_))
        .WillOnce([](::router::IngestEvent&&) { throw std::runtime_error("hook \"failure\"\n"); });
    const auto response = send({{"X-Wazuh-Agent-Id", "001"}});
    EXPECT_EQ(response.status, 400);
    EXPECT_NO_THROW((void)json::Json(std::string_view(response.body)));
    EXPECT_EQ(rejected->get(), before);
}

TEST_F(EventIdentityTest, ParseFailureWarningIsThrottled)
{
    const auto before = rejected->get();
    testing::internal::CaptureStderr();
    for (int i = 0; i < 2; ++i)
    {
        EXPECT_EQ(send({{"X-Wazuh-Agent-Id", "001"}}, "H {invalid\nE 1:syslog:x\n").status, 400);
    }
    const auto output = testing::internal::GetCapturedStderr();
    const std::string warning = "Failed to parse request {\"agent_id\":\"001\"}";
    const auto first = output.find(warning);
    EXPECT_NE(first, std::string::npos) << output;
    EXPECT_EQ(output.find(warning, first + 1), std::string::npos) << output;
    EXPECT_EQ(rejected->get(), before);
}

TEST_F(EventIdentityTest, HeaderOnlyAndLaterInvalidBatchesRetainValidHeader)
{
    EXPECT_CALL(*router, postEvent(testing::_)).Times(0);
    const auto before = rejected->get();
    const auto headerOnly = batch().substr(0, batch().find('\n') + 1);
    EXPECT_EQ(send({{"X-Wazuh-Agent-Id", "001"}}, headerOnly).status, 200);
    EXPECT_EQ(cache->size(), 1u);
    cache->clear();
    EXPECT_EQ(send({{"X-Wazuh-Agent-Id", "001"}}, headerOnly + "stray").status, 400);
    EXPECT_EQ(cache->size(), 1u);
    EXPECT_EQ(rejected->get(), before);
}

TEST(IdentityWarningGateTest, ThrottlesAcrossThreadsAndAtBoundary)
{
    IdentityWarningGate gate;
    const auto start = std::chrono::steady_clock::time_point(std::chrono::milliseconds(750));
    std::atomic<int> warnings {0};
    std::vector<std::thread> threads;
    for (int i = 0; i < 16; ++i)
    {
        threads.emplace_back(
            [&]()
            {
                if (gate.allow(start))
                {
                    ++warnings;
                }
            });
    }
    for (auto& thread : threads)
    {
        thread.join();
    }
    EXPECT_EQ(warnings.load(), 1);
    EXPECT_FALSE(gate.allow(start + std::chrono::seconds(89)));
    EXPECT_FALSE(gate.allow(start + std::chrono::seconds(90) - std::chrono::nanoseconds(1)));
    EXPECT_TRUE(gate.allow(start + std::chrono::seconds(90)));
    EXPECT_FALSE(gate.allow(start + std::chrono::seconds(90)));
}

TEST_F(EventIdentityTest, UnavailableRouterRemainsServerError)
{
    const auto before = rejected->get();
    router.reset();
    EXPECT_EQ(send({}).status, 500);
    EXPECT_EQ(rejected->get(), before);
}

// The 400 body is valid JSON even when the error message contains a double quote
TEST(EventHandlerErrorBodyTest, BadRequestBodyEscapesQuotes)
{
    auto orchestrator = std::make_shared<testing::NiceMock<MockRouterAPI>>();
    EXPECT_CALL(*orchestrator, postEvent(testing::_))
        .WillOnce(testing::Throw(std::runtime_error {"bad \"quoted\" value"}));
    auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();

    auto handler = pushEvent(orchestrator, dumper, makeAgentMetadataCache());

    RequestBuilder req;
    req.headers.emplace_back("X-Wazuh-Agent-Id", "000");
    req.body = std::string("H ") + HDR1 + "\n" + "E " + EV1 + "\n";
    httpsrv::Response res;
    handler(req, res);

    EXPECT_EQ(res.status, 400);

    json::Json body;
    ASSERT_NO_THROW(body = json::Json {res.body.c_str()});
    std::string error;
    ASSERT_EQ(body.getString(error, "/error"), json::RetGet::Success);
    EXPECT_NE(error.find("bad \"quoted\" value"), std::string::npos);
    EXPECT_EQ(body.getInt("/code"), 400);
}

// The limits of a batch: over the event cap it is refused whole with 413; an event over the byte limit and an empty
// event line are left out of a batch that is otherwise queued.
TEST(EventHandlerLimitsTest, ABatchOverTheEventCapIs413AndQueuesNothing)
{
    logging::testInit();
    auto orchestrator = std::make_shared<testing::StrictMock<MockRouterAPI>>();
    auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();
    auto handler = pushEvent(orchestrator, dumper, makeAgentMetadataCache(), protocol::BatchLimits {2, 0});

    RequestBuilder req;
    req.headers.emplace_back("X-Wazuh-Agent-Id", "001");
    req.body = "H {\"wazuh\":{\"agent\":{\"id\":\"001\"}}}\nE 1:a:b\nE 1:c:d\nE 1:e:f\n";

    EXPECT_CALL(*orchestrator, postEvent(testing::_)).Times(0);
    httpsrv::Response res;
    handler(req, res);

    // 413, not 400: the producer splits the batch and sends it again.
    EXPECT_EQ(res.status, 413);
    EXPECT_NE(res.body.find("more than 2 events"), std::string::npos) << res.body;
    EXPECT_EQ(json::Json {std::string_view(res.body)}.getInt("/code"), 413);
}

TEST(EventHandlerLimitsTest, OversizedAndEmptyEventsAreLeftOutOfAQueuedBatch)
{
    logging::testInit();
    auto orchestrator = std::make_shared<testing::StrictMock<MockRouterAPI>>();
    auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();
    auto handler = pushEvent(orchestrator, dumper, makeAgentMetadataCache(), protocol::BatchLimits {0, 16});
    const auto oversized = fastmetrics::manager().getOrCreateCounter(fastmetrics::names::SERVER_EVENTS_OVERSIZED);
    const auto before = oversized->get();

    RequestBuilder req;
    req.headers.emplace_back("X-Wazuh-Agent-Id", "001");
    req.body = "H {\"wazuh\":{\"agent\":{\"id\":\"001\"}}}\nE 1:a:b\nE \nE 1:a:" + std::string(32, 'x') + "\nE 1:c:d\n";

    std::vector<std::string> queued;
    EXPECT_CALL(*orchestrator, postEvent(testing::_))
        .Times(2)
        .WillRepeatedly([&queued](::router::IngestEvent&& event) { queued.push_back(event.rawEvent); });
    httpsrv::Response res;
    handler(req, res);

    EXPECT_EQ(res.status, 200);
    EXPECT_EQ(queued, (std::vector<std::string> {"1:a:b", "1:c:d"}));
    EXPECT_EQ(oversized->get() - before, 1u);
}

// A flood of rejected batches logs one WARNING per window, not one per batch; every request is still answered 400
TEST(EventHandlerErrorLogTest, RejectedBatchWarningIsThrottled)
{
    logging::testInit();
    auto orchestrator = std::make_shared<testing::NiceMock<MockRouterAPI>>();
    auto dumper = std::make_shared<testing::NiceMock<dumper::mocks::MockDumper>>();
    auto handler = pushEvent(orchestrator, dumper, makeAgentMetadataCache());

    RequestBuilder req;
    req.headers.emplace_back("X-Wazuh-Agent-Id", "001");
    req.body = "event"; // invalid: missing newline after header

    testing::internal::CaptureStderr();
    for (int i = 0; i < 5; ++i)
    {
        httpsrv::Response res;
        handler(req, res);
        EXPECT_EQ(res.status, 400);
    }
    const auto logs = testing::internal::GetCapturedStderr();

    const std::string marker {"Failed to parse request"};
    std::size_t lines = 0;
    auto pos = logs.find(marker);
    while (pos != std::string::npos)
    {
        ++lines;
        pos = logs.find(marker, pos + 1);
    }
    EXPECT_EQ(lines, 1u) << logs;
}
