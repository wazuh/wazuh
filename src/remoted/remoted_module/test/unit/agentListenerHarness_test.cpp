/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// Checks of the wire matrix's own harness (agentListenerHarness.hpp) and of the fakes behind it: the scripted
// authd, the scripted HTTP service's header fields, and each read-only synchronisation signal changing in the
// state it names. None of them pins what the listener answers on the wire -- that is the matrix's business; the
// two that reach /cacerts and /enroll only check that the request got past the route table.

#include "agentListenerHarness.hpp"
#include "fakeAuthdServer.hpp"
#include "fakeUdsServer.hpp"
#include "vdHttpClient.hpp"
#include "wireCases.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

using namespace remoted::test::wire;
using remoted::test::AuthdScript;
using remoted::test::FakeAuthdServer;
using remoted::test::makeUniqueSocketPath;

namespace
{
    /// Collects AuthdClient results, in any order, and waits for them with a deadline. The callbacks own the
    /// shared state, so a result delivered after the test gave up waiting never writes into freed memory.
    class AuthdResults
    {
    public:
        std::function<void(remoted::enrollment::AuthdResult)> callback(const std::string& name)
        {
            return [state = m_state, name](remoted::enrollment::AuthdResult result)
            {
                {
                    std::lock_guard<std::mutex> lock {state->mutex};
                    state->results.emplace_back(name, std::move(result));
                }
                state->cv.notify_all();
            };
        }

        std::optional<remoted::enrollment::AuthdResult> await(const std::string& name, Millis timeout)
        {
            std::unique_lock<std::mutex> lock {m_state->mutex};
            std::optional<remoted::enrollment::AuthdResult> found;
            m_state->cv.wait_for(lock,
                                 timeout,
                                 [&]
                                 {
                                     for (const auto& [resultName, result] : m_state->results)
                                     {
                                         if (resultName == name)
                                         {
                                             found = result;
                                             return true;
                                         }
                                     }
                                     return false;
                                 });
            return found;
        }

        bool has(const std::string& name)
        {
            std::lock_guard<std::mutex> lock {m_state->mutex};
            for (const auto& entry : m_state->results)
            {
                if (entry.first == name)
                {
                    return true;
                }
            }
            return false;
        }

    private:
        struct State
        {
            std::mutex mutex;
            std::condition_variable cv;
            std::vector<std::pair<std::string, remoted::enrollment::AuthdResult>> results;
        };

        std::shared_ptr<State> m_state {std::make_shared<State>()};
    };

    std::int64_t wallMs()
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(WallClock::now().time_since_epoch()).count();
    }

    remoted::enrollment::AuthdAddRequest addRequest(const std::string& name, std::int64_t arrivalMs)
    {
        remoted::enrollment::AuthdAddRequest request;
        request.name = name;
        request.ip = "any";
        request.arrivalMs = arrivalMs;
        return request;
    }

    /**
     * @brief One exchange with a size-header socket, framed as AuthdClient frames it: `[uint32 size][payload]`
     *        out, the same back. Every read and write has a 5 s deadline.
     *
     * @return The reply's payload, or nullopt when the exchange did not complete.
     */
    std::optional<std::string> sizeHeaderExchange(const std::string& socketPath, const std::string& payload)
    {
        const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0)
        {
            return std::nullopt;
        }
        struct CloseOnExit
        {
            int fd;
            ~CloseOnExit()
            {
                ::close(fd);
            }
        } closeOnExit {fd};
        const timeval deadline {5, 0};
        ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof(deadline));
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &deadline, sizeof(deadline));
        sockaddr_un address {};
        address.sun_family = AF_UNIX;
        if (socketPath.size() >= sizeof(address.sun_path))
        {
            return std::nullopt;
        }
        std::memcpy(address.sun_path, socketPath.data(), socketPath.size());
        if (::connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0)
        {
            return std::nullopt;
        }
        const auto size = static_cast<std::uint32_t>(payload.size());
        std::string frame(reinterpret_cast<const char*>(&size), sizeof(size));
        frame += payload;
        for (std::size_t sent = 0; sent < frame.size();)
        {
            const auto n = ::send(fd, frame.data() + sent, frame.size() - sent, MSG_NOSIGNAL);
            if (n <= 0)
            {
                return std::nullopt;
            }
            sent += static_cast<std::size_t>(n);
        }
        const auto readExactly = [fd](char* buffer, std::size_t length)
        {
            for (std::size_t got = 0; got < length;)
            {
                const auto n = ::recv(fd, buffer + got, length - got, 0);
                if (n <= 0)
                {
                    return false;
                }
                got += static_cast<std::size_t>(n);
            }
            return true;
        };
        std::uint32_t replySize = 0;
        if (!readExactly(reinterpret_cast<char*>(&replySize), sizeof(replySize)))
        {
            return std::nullopt;
        }
        std::string reply(replySize, '\0');
        if (replySize > 0 && !readExactly(reply.data(), reply.size()))
        {
            return std::nullopt;
        }
        return reply;
    }

    /// The transport's own 404 for a path it has no route for: no Server and no Date (T1).
    bool isTransport404(const WireResponse& response)
    {
        return response.status() == 404 && response.values("Server").empty() && response.values("Date").empty();
    }

    /// An enrollment request in the open mode: no credential, the protocol version and a valid body.
    std::string openEnrollment(const std::string& name)
    {
        RequestSpec spec;
        spec.target = "/enroll";
        spec.headers = {{"protocol-version", "1"}};
        spec.body = R"({"name":")" + name + R"(","version":"5.0.0"})";
        return renderRequest(spec);
    }

    /// The configuration of a harness whose /enroll is enabled in the open mode.
    remoted_module_config_t openEnrollmentConfig()
    {
        auto config = baseModuleConfig();
        config.enrollment_enabled = true;
        config.enroll_use_password = false;
        return config;
    }

    class AgentWireHarnessTest : public ::testing::TestWithParam<BackendParam>
    {
    protected:
        std::unique_ptr<AgentListenerHarness> startHarness(const remoted_module_config_t& config)
        {
            auto harness = std::make_unique<AgentListenerHarness>(GetParam().profile, config);
            const auto error = harness->start();
            EXPECT_TRUE(error.empty()) << error;
            return error.empty() ? std::move(harness) : nullptr;
        }

        /// One connection: writes @p bytes and reads one whole response.
        static std::optional<WireResponse> exchange(AgentListenerHarness& harness, const std::string& bytes)
        {
            WireTlsClient client {harness.port()};
            if (!client.connect() || !client.write(bytes))
            {
                return std::nullopt;
            }
            auto outcome = client.readResponse(Millis {10000});
            if (outcome.status != ReadStatus::Complete)
            {
                return std::nullopt;
            }
            return outcome.response;
        }
    };
} // namespace

TEST_P(AgentWireHarnessTest, TheFakeAuthdAnswersByNameAndClosesAfterEachReply)
{
    const auto socketPath = makeUniqueSocketPath("harness_authd");
    FakeAuthdServer authd {socketPath};
    authd.script("granted-agent", AuthdScript::grant("042", "abcd", std::string {"secret"}));
    authd.script("rejected-agent", AuthdScript::reject(9008, "ERROR: Duplicate agent name"));
    authd.script("silent-agent", AuthdScript::silent());
    authd.holdWhere("held-agent");

    // Declared before the clients: on any early return their destructors join their workers first.
    AuthdResults results;

    // A response timeout above the HTTP budget left to the grant below, so the HTTP budget is its deadline; the
    // requests that arrive "now" keep their whole HTTP budget, so theirs is the connection + the response timeout.
    constexpr std::uint32_t kResponseTimeoutMs {15000};
    constexpr std::uint32_t kHttpRequestTimeoutMs {30000};
    remoted::enrollment::AuthdClient client {
        socketPath, /*isWorkerNode=*/false, 0, kResponseTimeoutMs, 0, 0, kHttpRequestTimeoutMs};
    // Declared after the client: on an early return it ends authd's holds first, so the client's destructor does
    // not wait out a held request's reply budget.
    struct EndHoldsOnExit
    {
        FakeAuthdServer& authd;
        ~EndHoldsOnExit()
        {
            authd.shutdown();
        }
    } endHolds {authd};

    // Each exchange stamps its own arrival right before it is sent. The grant's arrived 20 s ago: 10 s of its HTTP
    // budget are left, well under the 15 s reply budget, so arrival + 30 s is the deadline that must travel.
    const auto grantArrivalMs = wallMs() - 20000;
    const auto sentWall = wallMs();
    client.addAgent(addRequest("granted-agent", grantArrivalMs), results.callback("granted-agent"));
    const auto granted = results.await("granted-agent", Millis {kResponseTimeoutMs * 2});
    const auto answeredWall = wallMs();
    ASSERT_TRUE(granted.has_value());
    EXPECT_EQ(granted->errorCode, 0);
    EXPECT_EQ(granted->id, "042");
    EXPECT_EQ(granted->name, "granted-agent");
    EXPECT_EQ(granted->ip, "any");
    EXPECT_EQ(granted->key, "abcd");
    EXPECT_EQ(granted->reenrollSecret, "secret");
    // The fake closes the connection once its reply is written.
    EXPECT_TRUE(authd.awaitReplyClosed("granted-agent", Millis {5000}).has_value());

    const auto rejectedArrivalMs = wallMs();
    client.addAgent(addRequest("rejected-agent", rejectedArrivalMs), results.callback("rejected-agent"));
    const auto rejected = results.await("rejected-agent", Millis {kResponseTimeoutMs * 2});
    const auto rejectedAnsweredWall = wallMs();
    ASSERT_TRUE(rejected.has_value());
    EXPECT_EQ(rejected->errorCode, 9008);
    EXPECT_EQ(rejected->message, "Duplicate agent name");
    EXPECT_TRUE(authd.awaitReplyClosed("rejected-agent", Millis {5000}).has_value());

    // Held: it arrives and stays unanswered until released.
    const auto heldArrivalMs = wallMs();
    client.addAgent(addRequest("held-agent", heldArrivalMs), results.callback("held-agent"));
    ASSERT_TRUE(authd.awaitArrivals("held-agent", 1, Millis {5000}));
    ASSERT_TRUE(authd.awaitHeldCount("held-agent", 1, Millis {5000}));
    EXPECT_FALSE(results.has("held-agent"));
    EXPECT_FALSE(authd.awaitReplyClosed("held-agent", Millis {0}).has_value());
    const auto released = SteadyClock::now();
    authd.releaseWhere("held-agent");
    const auto held = results.await("held-agent", Millis {kResponseTimeoutMs * 2});
    ASSERT_TRUE(held.has_value());
    EXPECT_EQ(held->errorCode, 0);
    const auto closedAt = authd.awaitReplyClosed("held-agent", Millis {5000});
    ASSERT_TRUE(closedAt.has_value());
    EXPECT_GE(*closedAt, released);

    // Silent: a client with a short response timeout gives up with "outcome unknown".
    remoted::enrollment::AuthdClient shortClient {
        socketPath, /*isWorkerNode=*/false, 0, /*responseTimeoutMs=*/1000, 0, 0, /*httpRequestTimeoutMs=*/30000};
    shortClient.addAgent(addRequest("silent-agent", wallMs()), results.callback("silent-agent"));
    const auto silent = results.await("silent-agent", Millis {10000});
    ASSERT_TRUE(silent.has_value());
    EXPECT_EQ(silent->errorCode, remoted::enrollment::kAuthdOutcomeUnknownErrorCode);
    EXPECT_FALSE(authd.awaitReplyClosed("silent-agent", Millis {0}).has_value());

    const auto requests = authd.requests();
    ASSERT_EQ(requests.size(), 4U);
    EXPECT_EQ(requests[0].name, "granted-agent");
    EXPECT_EQ(requests[0].function, "add");
    ASSERT_TRUE(requests[0].deadlineMs.has_value());
    EXPECT_EQ(*requests[0].deadlineMs, grantArrivalMs + kHttpRequestTimeoutMs);
    EXPECT_GE(requests[0].arrivalWallMs, sentWall);
    EXPECT_LE(requests[0].arrivalWallMs, answeredWall);
    EXPECT_TRUE(requests[0].replyClosedAt.has_value());
    EXPECT_EQ(requests[1].name, "rejected-agent");
    ASSERT_TRUE(requests[1].deadlineMs.has_value());
    // Connected between its arrival and its answer: the deadline is that instant + the response timeout.
    EXPECT_GE(*requests[1].deadlineMs, rejectedArrivalMs + kResponseTimeoutMs);
    EXPECT_LE(*requests[1].deadlineMs, rejectedAnsweredWall + kResponseTimeoutMs);
    EXPECT_EQ(requests[2].name, "held-agent");
    EXPECT_TRUE(requests[2].deadlineMs.has_value());
    EXPECT_EQ(requests[3].name, "silent-agent");

    // Stopped: the socket is gone, so nothing reaches it any more.
    authd.stop();
    client.addAgent(addRequest("after-stop", wallMs()), results.callback("after-stop"));
    const auto afterStop = results.await("after-stop", Millis {10000});
    ASSERT_TRUE(afterStop.has_value());
    EXPECT_EQ(afterStop->errorCode, remoted::enrollment::kAuthdRequestNotSentErrorCode);
    EXPECT_EQ(authd.requests().size(), 4U);
    client.stop();
    shortClient.stop();
}

TEST_P(AgentWireHarnessTest, TheFakeAuthdRefusesEveryFunctionButAdd)
{
    const auto socketPath = makeUniqueSocketPath("harness_authd_function");
    FakeAuthdServer authd {socketPath};
    const nlohmann::json arguments {{"name", "function-agent"}, {"ip", "any"}};

    // Anything but the operation /enroll sends is malformed, spelling variants included.
    const std::vector<std::string> refused {"remove", "ADD", "add ", ""};
    for (const auto& function : refused)
    {
        const auto reply =
            sizeHeaderExchange(socketPath, nlohmann::json {{"function", function}, {"arguments", arguments}}.dump());
        ASSERT_TRUE(reply.has_value()) << "function='" << function << "'";
        const auto parsed = nlohmann::json::parse(*reply, nullptr, /*allow_exceptions=*/false);
        ASSERT_TRUE(parsed.is_object()) << *reply;
        EXPECT_EQ(parsed.value("error", 0), FakeAuthdServer::kMalformedRequestCode)
            << "function='" << function << "' reply " << *reply;
    }
    const auto added =
        sizeHeaderExchange(socketPath, nlohmann::json {{"function", "add"}, {"arguments", arguments}}.dump());
    ASSERT_TRUE(added.has_value());
    const auto grant = nlohmann::json::parse(*added, nullptr, /*allow_exceptions=*/false);
    ASSERT_TRUE(grant.is_object()) << *added;
    EXPECT_EQ(grant.value("error", -1), 0) << *added;

    EXPECT_EQ(authd.malformedRequests(), refused.size());
    const auto requests = authd.requests();
    ASSERT_EQ(requests.size(), refused.size() + 1);
    for (std::size_t i = 0; i < refused.size(); ++i)
    {
        EXPECT_EQ(requests[i].function, refused[i]);
        EXPECT_FALSE(requests[i].malformed.empty()) << "function='" << refused[i] << "' was not marked malformed";
    }
    EXPECT_EQ(requests.back().function, "add");
    EXPECT_TRUE(requests.back().malformed.empty()) << requests.back().malformed;
}

TEST_P(AgentWireHarnessTest, TheFakeServiceEmitsTheScriptedHeaders)
{
    const auto socketPath = makeUniqueSocketPath("harness_service");
    FakeHttpService service {socketPath, "FakeService", {"/stateful"}, ScriptedResponse {200, "{}"}};
    service.setResponseForOrdinal(7, ScriptedResponse {503, R"({"x":1})", "application/json", {{"Retry-After", "30"}}});
    auto client = remoted::test::makeVdHttpClient();

    const auto send = [&](const std::string& body)
    {
        auto keep = std::make_shared<std::string>(body);
        remoted::downstream::DownstreamRequest request;
        request.socketPath = socketPath;
        request.path = "/stateful";
        request.contentType = "application/json";
        request.body = *keep;
        request.responseTimeoutMs = 5000;
        request.writeTimeoutMs = 5000;
        // Owned by the callback too: an answer that arrives after the wait gave up never writes into freed memory.
        struct Answer
        {
            std::mutex mutex;
            std::condition_variable cv;
            std::optional<remoted::downstream::DownstreamResponse> response;
        };
        const auto answer = std::make_shared<Answer>();
        client->sendAsync(
            std::move(request),
            keep,
            [answer](remoted::downstream::DownstreamError error, remoted::downstream::DownstreamResponse response)
            {
                {
                    std::lock_guard<std::mutex> lock {answer->mutex};
                    if (error == remoted::downstream::DownstreamError::None)
                    {
                        answer->response = std::move(response);
                    }
                    else
                    {
                        answer->response = remoted::downstream::DownstreamResponse {};
                    }
                }
                answer->cv.notify_all();
            });
        std::unique_lock<std::mutex> lock {answer->mutex};
        answer->cv.wait_for(lock, Millis {10000}, [&] { return answer->response.has_value(); });
        return answer->response;
    };

    const auto headerValues = [](const remoted::downstream::DownstreamResponse& response, const std::string& name)
    {
        std::vector<std::string> values;
        for (const auto& [field, value] : response.headers)
        {
            if (field.size() == name.size() &&
                std::equal(field.begin(),
                           field.end(),
                           name.begin(),
                           [](char a, char b) { return std::tolower(a) == std::tolower(b); }))
            {
                values.push_back(value);
            }
        }
        return values;
    };

    const auto scripted = send(R"({"ordinal":7})");
    ASSERT_TRUE(scripted.has_value());
    EXPECT_EQ(scripted->status, 503);
    EXPECT_EQ(scripted->body, R"({"x":1})");
    EXPECT_EQ(headerValues(*scripted, "Retry-After"), std::vector<std::string> {"30"});
    EXPECT_EQ(headerValues(*scripted, "Content-Type"), std::vector<std::string> {"application/json"});

    // Without headers of its own, the default answer carries none of them.
    const auto plain = send(R"({"ordinal":8})");
    ASSERT_TRUE(plain.has_value());
    EXPECT_EQ(plain->status, 200);
    EXPECT_TRUE(headerValues(*plain, "Retry-After").empty());
}

TEST_P(AgentWireHarnessTest, TheBaseConfigurationFixesTheHostSizedThreadPools)
{
    // A 0 in any of these is resolved from the host's CPU count: the base fixes all four.
    const auto config = baseModuleConfig();
    EXPECT_GT(config.io_threads, 0);
    EXPECT_GT(config.http_worker_threads, 0);
    EXPECT_GT(config.downstream_io_threads, 0);
    EXPECT_GT(config.downstream_post_process_threads, 0);

    // And the transport runs exactly those, not a host-derived size.
    auto harness = startHarness(config);
    ASSERT_NE(harness, nullptr);
    const auto release = harness->releaseOnExit();
    EXPECT_EQ(harness->httpConfig().ioThreads, static_cast<std::size_t>(config.io_threads));
    EXPECT_EQ(harness->httpConfig().workerThreads, static_cast<std::size_t>(config.http_worker_threads));
}

TEST_P(AgentWireHarnessTest, CountedRequestsInFlightFollowTheBudgetHold)
{
    auto harness = startHarness(baseModuleConfig());
    ASSERT_NE(harness, nullptr);
    const auto release = harness->releaseOnExit();
    ASSERT_EQ(harness->countedRequestsInFlight(), 0U);

    WireTlsClient client {harness->port()};
    ASSERT_TRUE(client.connect());
    RequestSpec spec;
    spec.target = kBudgetRoute;
    spec.body = R"({"ordinal":1})";
    ASSERT_TRUE(client.write(renderRequest(spec)));
    ASSERT_TRUE(harness->awaitHeld(TestRoute::Budget, 1, Millis {5000}));
    EXPECT_EQ(harness->heldOrdinals(TestRoute::Budget), std::vector<long> {1});
    EXPECT_TRUE(harness->heldOrdinals(TestRoute::Hold).empty());
    EXPECT_TRUE(harness->awaitCountedRequestsInFlight(1, Millis {5000}));

    EXPECT_FALSE(harness->sendHeld(TestRoute::Budget, 2, ordinalResponse(2)));
    ASSERT_TRUE(harness->sendHeld(TestRoute::Budget, 1, ordinalResponse(1)));
    const auto outcome = client.readResponse(Millis {10000});
    ASSERT_EQ(outcome.status, ReadStatus::Complete);
    EXPECT_TRUE(harness->awaitCountedRequestsInFlight(0, Millis {5000}));
    EXPECT_TRUE(harness->heldOrdinals(TestRoute::Budget).empty());
}

TEST_P(AgentWireHarnessTest, TheAuthdQueueDepthCountsAWaitingEnrollment)
{
    auto config = openEnrollmentConfig();
    config.authd_worker_threads = 1;
    auto harness = startHarness(config);
    ASSERT_NE(harness, nullptr);
    const auto release = harness->releaseOnExit();
    ASSERT_EQ(harness->authdQueueDepth(), 0U);

    harness->authd().holdWhere("queued-first");
    WireTlsClient first {harness->port()};
    ASSERT_TRUE(first.connect());
    ASSERT_TRUE(first.write(openEnrollment("queued-first")));
    ASSERT_TRUE(harness->authd().awaitHeldCount("queued-first", 1, Millis {5000}));
    EXPECT_EQ(harness->authdQueueDepth(), 0U);

    // The only worker is busy with the first: the second waits in the queue.
    WireTlsClient second {harness->port()};
    ASSERT_TRUE(second.connect());
    ASSERT_TRUE(second.write(openEnrollment("queued-second")));
    EXPECT_TRUE(harness->awaitAuthdQueueDepth(1, Millis {5000}));

    harness->authd().releaseWhere("queued-first");
    ASSERT_EQ(first.readResponse(Millis {10000}).status, ReadStatus::Complete);
    ASSERT_EQ(second.readResponse(Millis {10000}).status, ReadStatus::Complete);
    EXPECT_TRUE(harness->awaitAuthdQueueDepth(0, Millis {5000}));
    EXPECT_TRUE(harness->authd().awaitArrivals("queued-second", 1, Millis {5000}));
}

TEST_P(AgentWireHarnessTest, TheBlockedWorkerMarksTheEndOfItsHandler)
{
    auto harness = startHarness(baseModuleConfig());
    ASSERT_NE(harness, nullptr);
    const auto release = harness->releaseOnExit();

    WireTlsClient client {harness->port()};
    ASSERT_TRUE(client.connect());
    RequestSpec spec;
    spec.target = kBlockRoute;
    spec.body = R"({"ordinal":1})";
    ASSERT_TRUE(client.write(renderRequest(spec)));
    ASSERT_TRUE(harness->awaitHeld(TestRoute::Block, 1, Millis {5000}));
    EXPECT_FALSE(harness->awaitBlockHandlerEnd(1, Millis {0}).has_value());

    const auto released = SteadyClock::now();
    harness->releaseBlocked();
    const auto finished = harness->awaitBlockHandlerEnd(1, Millis {5000});
    ASSERT_TRUE(finished.has_value());
    EXPECT_GE(*finished, released);
    EXPECT_EQ(client.readResponse(Millis {10000}).status, ReadStatus::Complete);
}

TEST_P(AgentWireHarnessTest, TheSlotAndDeferredCountersReturnToZero)
{
    auto harness = startHarness(baseModuleConfig());
    ASSERT_NE(harness, nullptr);
    const auto release = harness->releaseOnExit();
    ASSERT_TRUE(harness->awaitAgentSlotsAndDeferredReleased(Millis {0}));

    harness->engine().holdWhere([](const RecordedRequest&) { return true; });
    WireTlsClient client {harness->port()};
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(client.write(agentRequest(agentA(), "/stateless", cases::statelessBody(1))));
    ASSERT_TRUE(harness->engine().awaitHeldCount(1, Millis {5000}));
    EXPECT_FALSE(harness->awaitAgentSlotsAndDeferredReleased(Millis {0}));

    harness->engine().releaseAll();
    ASSERT_EQ(client.readResponse(Millis {10000}).status, ReadStatus::Complete);
    EXPECT_TRUE(harness->awaitAgentSlotsAndDeferredReleased(Millis {5000}));
}

TEST_P(AgentWireHarnessTest, CacertsAndEnrollReachTheirHandlers)
{
    auto harness = startHarness(openEnrollmentConfig());
    ASSERT_NE(harness, nullptr);
    const auto release = harness->releaseOnExit();

    RequestSpec cacerts;
    cacerts.method = "GET";
    cacerts.target = "/cacerts";
    const auto cacertsResponse = exchange(*harness, renderRequest(cacerts));
    ASSERT_TRUE(cacertsResponse.has_value());
    EXPECT_FALSE(isTransport404(*cacertsResponse)) << cacertsResponse->raw;

    const auto enrollResponse = exchange(*harness, openEnrollment("harness-agent"));
    ASSERT_TRUE(enrollResponse.has_value());
    EXPECT_FALSE(isTransport404(*enrollResponse)) << enrollResponse->raw;
    EXPECT_TRUE(harness->authd().awaitArrivals("harness-agent", 1, Millis {5000}));
}

INSTANTIATE_TEST_SUITE_P(Backend, AgentWireHarnessTest, ::testing::ValuesIn(backendParams()), backendName);
