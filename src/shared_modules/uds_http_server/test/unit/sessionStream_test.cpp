/*
 * Wazuh shared UDS HTTP server library - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

/*
 * How a Session uses its stream: every initiation -- the request read, the interim write, the peer
 * watch during a deferral and the response write -- hands the Session itself as the owner and starts
 * on the session strand; every path that ends the session closes the stream and lets the Session go.
 *
 * A real Session runs over a ProbeStream wrapping the Unix stream, brought up the way the server
 * brings up an accepted connection (configuration resolved as start() resolves it, a socket created
 * on an acceptor strand, the counters bumped, the session registered and start() posted to its
 * strand). The fixture holds the Session strongly until it has checked the owners, and lets it go
 * before checking that it is destroyed.
 */

// ServerState holds LogThrottles, which the library hides from the dynamic symbol table; outside the
// library's own hidden-by-default build that difference in visibility only draws -Wattributes.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wattributes"
#include "serverState.hpp"
#include "session.hpp"
#include <uds_http_server/inFlightBudget.hpp>
#pragma GCC diagnostic pop

#include "probeStream.hpp"
#include "udsTestClient.hpp"
#include "unixStream.hpp"
#include <uds_http_server/IUdsHttpServer.hpp>

#include <asio.hpp>

#include <gtest/gtest.h>

#include <poll.h>
#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

using wazuh::uds_http::HttpRequest;
using wazuh::uds_http::HttpResponse;
using wazuh::uds_http::IHttpResponder;
using wazuh::uds_http::InFlightBudget;
using wazuh::uds_http::Method;
using wazuh::uds_http::RouteHandler;
using wazuh::uds_http::RouteOptions;
using wazuh::uds_http::detail::makeUnixStream;
using wazuh::uds_http::detail::Route;
using wazuh::uds_http::detail::Runtime;
using wazuh::uds_http::detail::ServerState;
using wazuh::uds_http::detail::Session;
using wazuh::uds_http::detail::SessionStrand;
using wazuh::uds_http::test::operationName;
using wazuh::uds_http::test::peerRequest;
using wazuh::uds_http::test::ProbeLog;
using wazuh::uds_http::test::ProbeOperation;
using wazuh::uds_http::test::ProbeRecord;
using wazuh::uds_http::test::ProbeStream;

namespace
{
    using stream_protocol = asio::local::stream_protocol;

    constexpr auto WAIT_TIMEOUT = std::chrono::seconds {5};

    /// Stands in for the per-request overhead the server derives from its limits at start().
    constexpr std::size_t PER_REQUEST_OVERHEAD {64U * 1024U};

    /// The largest body these cases admit.
    constexpr std::size_t MAX_BODY {64U * 1024U};

    constexpr auto INTERIM_CONTINUE = "HTTP/1.1 100 Continue\r\n\r\n";

    bool sendAll(int fd, const std::string& bytes)
    {
        std::size_t sent {0};
        while (sent < bytes.size())
        {
            const auto n = ::send(fd, bytes.data() + sent, bytes.size() - sent, MSG_NOSIGNAL);
            if (n < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                return false;
            }
            sent += static_cast<std::size_t>(n);
        }
        return true;
    }

    /// Reads until @p expected bytes arrived or the bound passed.
    std::string receive(int fd, std::size_t expected)
    {
        std::string received;
        std::array<char, 4096> chunk {};
        const auto deadline = std::chrono::steady_clock::now() + WAIT_TIMEOUT;
        while (received.size() < expected)
        {
            const auto remaining =
                std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (remaining.count() <= 0)
            {
                break;
            }
            pollfd entry {fd, POLLIN, 0};
            if (::poll(&entry, 1, static_cast<int>(remaining.count())) <= 0)
            {
                continue;
            }
            const auto n = ::recv(fd, chunk.data(), std::min(chunk.size(), expected - received.size()), MSG_DONTWAIT);
            if (n > 0)
            {
                received.append(chunk.data(), static_cast<std::size_t>(n));
            }
            else if (n == 0 || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))
            {
                break;
            }
        }
        return received;
    }

    /// Reads until EOF or the bound; true on EOF. @p out collects what arrived before it.
    bool readToEof(int fd, std::string& out)
    {
        std::array<char, 4096> chunk {};
        const auto deadline = std::chrono::steady_clock::now() + WAIT_TIMEOUT;
        for (;;)
        {
            const auto remaining =
                std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            if (remaining.count() <= 0)
            {
                return false;
            }
            pollfd entry {fd, POLLIN, 0};
            if (::poll(&entry, 1, static_cast<int>(remaining.count())) <= 0)
            {
                continue;
            }
            const auto n = ::recv(fd, chunk.data(), chunk.size(), MSG_DONTWAIT);
            if (n == 0)
            {
                return true;
            }
            if (n > 0)
            {
                out.append(chunk.data(), static_cast<std::size_t>(n));
            }
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
            {
                return false;
            }
        }
    }
} // namespace

class SessionStreamTest : public ::testing::Test
{
protected:
    void TearDown() override
    {
        rescue();
        {
            std::lock_guard lock {m_state->registryMutex};
            m_state->sessions.clear();
        }
        {
            std::lock_guard lock {m_mutex};
            m_responder.reset();
        }
        m_session.reset();
    }

    void addRoute(const std::string& path, RouteHandler handler)
    {
        m_state->routes.push_back(Route {Method::Post, path, std::move(handler), RouteOptions {}, nullptr});
    }

    /// A route whose handler keeps the responder for the test to answer later.
    void addDeferringRoute(const std::string& path)
    {
        addRoute(path,
                 [this](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
                 {
                     {
                         std::lock_guard lock {m_mutex};
                         m_responder = std::move(responder);
                     }
                     m_deferred.notify_all();
                 });
    }

    bool waitDeferred()
    {
        std::unique_lock lock {m_mutex};
        return m_deferred.wait_for(lock, WAIT_TIMEOUT, [this] { return m_responder != nullptr; });
    }

    std::shared_ptr<IHttpResponder> takeResponder()
    {
        std::lock_guard lock {m_mutex};
        return std::move(m_responder);
    }

    /// Brings one connection up as the server does: start()'s resolved limits and budget, then
    /// what onAccepted() does with an accepted socket.
    void accept()
    {
        auto& config = m_state->config;
        config.dataPolicy.maxSessions = config.maxConnections - config.reservedControlConnections;
        m_state->perRequestOverhead = PER_REQUEST_OVERHEAD;
        config.maxInFlightBytes = PER_REQUEST_OVERHEAD + MAX_BODY;
        config.maxBodySize = config.maxInFlightBytes - PER_REQUEST_OVERHEAD;
        m_state->budget = std::make_unique<InFlightBudget>(config.maxInFlightBytes);
        m_state->accepting.store(true);

        stream_protocol::socket accepted {m_acceptorStrand};
        asio::local::connect_pair(accepted, m_peer);

        m_state->liveSessions.fetch_add(1);
        auto strand = asio::make_strand(m_runtime->ioc);
        auto stream = std::make_unique<ProbeStream>(makeUnixStream(std::move(accepted), strand), strand, m_probe);
        m_session = std::make_shared<Session>(m_runtime, m_state, std::move(strand), std::move(stream));
        m_watched = m_session;
        m_state->undispatched.fetch_add(1);
        {
            std::lock_guard lock {m_state->registryMutex};
            const auto id = m_state->nextSessionId++;
            m_session->setId(id);
            m_state->sessions.emplace(id, m_session);
        }
        asio::post(m_session->strand(), [session = m_session] { session->start(); });
    }

    void startThreads(std::size_t count)
    {
        m_work.emplace(asio::make_work_guard(m_runtime->ioc));
        for (std::size_t i = 0; i < count; ++i)
        {
            m_threads.emplace_back(
                [this]
                {
                    m_runtime->ioc.run();
                    {
                        std::lock_guard lock {m_exitMutex};
                        ++m_exited;
                    }
                    m_exitChanged.notify_all();
                });
        }
    }

    /// Lets the threads run out of work and joins them; a thread still busy after the bound is a
    /// failure, and the session is rescued.
    void drain()
    {
        if (!threadsRanOutOfWork())
        {
            ADD_FAILURE() << "the session still had work " << WAIT_TIMEOUT.count() << " s after it was released";
            rescue();
            return;
        }
        joinThreads();
    }

    /// Force-closes a session still alive, lets the peer go and stops whatever still runs after the
    /// bound, so no thread outlives the case. A session that finished without closing its stream --
    /// which only a regression in Session can produce -- is beyond this rescue: forceClose() returns
    /// early for it, and it stays alive, with its descriptor, until the process ends.
    void rescue()
    {
        if (auto session = m_watched.lock())
        {
            asio::post(session->strand(), [session] { session->forceClose(); });
        }
        std::error_code ignore;
        m_peer.close(ignore);
        if (m_threads.empty())
        {
            m_work.reset();
            m_runtime->ioc.restart();
            m_runtime->ioc.run_for(WAIT_TIMEOUT);
        }
        else if (!threadsRanOutOfWork())
        {
            m_runtime->ioc.stop();
        }
        joinThreads();
    }

    bool registryEmpty()
    {
        std::lock_guard lock {m_state->registryMutex};
        return m_state->sessions.empty();
    }

    int peerFd()
    {
        return m_peer.native_handle();
    }

    // m_runtime first, so it is destroyed last: the acceptor strand and the peer live on its context.
    std::shared_ptr<Runtime> m_runtime {std::make_shared<Runtime>()};
    std::shared_ptr<ServerState> m_state {std::make_shared<ServerState>()};
    SessionStrand m_acceptorStrand {asio::make_strand(m_runtime->ioc)};
    stream_protocol::socket m_peer {m_runtime->ioc};
    std::shared_ptr<ProbeLog> m_probe {std::make_shared<ProbeLog>()};
    std::shared_ptr<Session> m_session;
    std::weak_ptr<Session> m_watched;

    std::mutex m_mutex;
    std::condition_variable m_deferred;
    std::shared_ptr<IHttpResponder> m_responder;

    std::optional<asio::executor_work_guard<asio::io_context::executor_type>> m_work;

private:
    bool threadsRanOutOfWork()
    {
        m_work.reset();
        std::unique_lock lock {m_exitMutex};
        return m_exitChanged.wait_for(lock, WAIT_TIMEOUT, [this] { return m_exited == m_threads.size(); });
    }

    void joinThreads()
    {
        for (auto& thread : m_threads)
        {
            thread.join();
        }
        m_threads.clear();
        std::lock_guard lock {m_exitMutex};
        m_exited = 0;
    }

    std::vector<std::thread> m_threads;
    std::mutex m_exitMutex;
    std::condition_variable m_exitChanged;
    std::size_t m_exited {0};
};

TEST_F(SessionStreamTest, EveryOperationHandsTheSessionAsOwner)
{
    m_state->config.expectContinue = true;
    m_state->config.headerTimeoutSec = 30;
    m_state->config.bodyTimeoutSec = 30;
    m_state->config.responseTimeoutSec = 30;
    m_state->config.writeTimeoutSec = 30;
    addDeferringRoute("/defer");
    accept();
    startThreads(2);

    const std::string body {R"({"probe":true})"};
    EXPECT_TRUE(sendAll(peerFd(),
                        "POST /defer HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: " +
                            std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n"));
    const std::string interim {INTERIM_CONTINUE};
    EXPECT_EQ(interim, receive(peerFd(), interim.size())) << "the interim answer comes before the body is sent";
    EXPECT_TRUE(sendAll(peerFd(), body));

    ASSERT_TRUE(waitDeferred()) << "the request never reached its handler";
    auto responder = takeResponder();
    responder->send(HttpResponse::json(200, "{}"));
    responder.reset();

    std::string response;
    EXPECT_TRUE(readToEof(peerFd(), response)) << "the session must close the connection after its response";
    EXPECT_EQ(0U, response.rfind("HTTP/1.1 200 ", 0)) << response;

    const auto records = m_probe->records();
    const void* const self = m_session.get();
    std::size_t counts[4] {};
    for (const auto& record : records)
    {
        ++counts[static_cast<std::size_t>(record.operation)];
        EXPECT_NE(nullptr, record.owner) << operationName(record.operation) << ": the owner must not be empty";
        EXPECT_EQ(self, record.owner) << operationName(record.operation) << ": the owner must be the session";
        // The same address is not enough: an aliasing pointer with another control block would
        // compare equal and keep something else alive.
        EXPECT_TRUE(!record.watchedOwner.owner_before(m_session) && !m_session.owner_before(record.watchedOwner))
            << operationName(record.operation) << ": the owner must share the session's ownership";
        EXPECT_TRUE(record.onSessionStrand) << operationName(record.operation) << ": must start on the session strand";
    }
    EXPECT_GE(counts[static_cast<std::size_t>(ProbeOperation::Read)], 1U);
    EXPECT_EQ(1U, counts[static_cast<std::size_t>(ProbeOperation::Interim)]);
    EXPECT_EQ(1U, counts[static_cast<std::size_t>(ProbeOperation::PeerWatch)]);
    EXPECT_EQ(1U, counts[static_cast<std::size_t>(ProbeOperation::Response)]);
    EXPECT_GE(m_probe->closeCount(), 1U) << "the session must close its stream";

    // This reference outlives the drain on purpose: a completion that was handed no owner still
    // finds its session. That the handlers alone release it is what AForcedClose... pins.
    drain();
    m_session.reset();
    EXPECT_TRUE(m_watched.expired()) << "once every operation completed, nothing may hold the session";
    for (const auto& record : records)
    {
        EXPECT_TRUE(record.watchedOwner.expired()) << operationName(record.operation);
    }
}

TEST_F(SessionStreamTest, AThrowingWriteInitiationIsCleanedUpInTheSameTurn)
{
    m_state->config.headerTimeoutSec = 30;
    m_state->config.responseTimeoutSec = 30;
    m_state->config.writeTimeoutSec = 300;
    addRoute("/answer",
             [](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
             { responder->send(HttpResponse::json(200, "{}")); });
    m_probe->failWrites();
    accept();
    ASSERT_TRUE(sendAll(peerFd(), peerRequest("POST", "/answer", "x")));

    // One thread, this one, one handler at a time, until the response write is initiated and throws.
    m_work.emplace(asio::make_work_guard(m_runtime->ioc));
    bool escaped {false};
    bool ranOut {false};
    const auto deadline = std::chrono::steady_clock::now() + WAIT_TIMEOUT;
    while (!m_probe->writeThrew() && std::chrono::steady_clock::now() < deadline)
    {
        try
        {
            if (m_runtime->ioc.run_one_for(WAIT_TIMEOUT) == 0)
            {
                ranOut = true;
                break;
            }
        }
        catch (...)
        {
            escaped = true;
        }
    }

    // Read right after the invocation that threw returned, with no other handler run in between.
    const bool threw = m_probe->writeThrew();
    const auto closes = m_probe->closeCount();
    const bool unregistered = registryEmpty();
    const auto live = m_state->liveSessions.load();

    EXPECT_TRUE(threw) << "the response write was never initiated" << (ranOut ? " (no handler ran)" : "");
    EXPECT_FALSE(escaped) << "a throwing write initiation must not escape the handler that made it";
    EXPECT_GE(closes, 1U) << "the stream must be closed in the same turn";
    EXPECT_TRUE(unregistered) << "the session must leave the registry in the same turn";
    EXPECT_EQ(0U, live) << "the session must release its connection slot in the same turn";

    // Nothing may keep the session once what the cleanup cancelled has run: a write deadline left
    // armed would hold it, and its runtime, for the 300 s configured above.
    m_session.reset();
    m_work.reset();
    m_runtime->ioc.run_for(WAIT_TIMEOUT);
    EXPECT_TRUE(m_watched.expired()) << "the failed write's cleanup must leave nothing holding the session";

    rescue();
}

TEST_F(SessionStreamTest, AForcedCloseWithAPendingReadReleasesTheSession)
{
    m_state->config.headerTimeoutSec = 30;
    accept();
    startThreads(2);

    EXPECT_TRUE(m_probe->waitFor(
        [](const std::vector<ProbeRecord>& records)
        {
            return std::any_of(records.begin(),
                               records.end(),
                               [](const ProbeRecord& record) { return record.operation == ProbeOperation::Read; });
        },
        WAIT_TIMEOUT))
        << "the session never started its read";

    asio::post(m_session->strand(), [session = m_session] { session->forceClose(); });
    m_session.reset();
    drain();

    EXPECT_GE(m_probe->closeCount(), 1U) << "forceClose() must close the stream";
    EXPECT_TRUE(registryEmpty()) << "forceClose() must unregister the session";
    EXPECT_EQ(0U, m_state->liveSessions.load());
    EXPECT_TRUE(m_watched.expired()) << "the aborted read must release the session it owned";
}
