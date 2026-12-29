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
 * The Unix stream end to end, through a real server: a response far larger than the socket buffers
 * reaches a slow reader intact, a peer that leaves while its response is still being written frees
 * its session, and a handler answering after its peer left does nothing at all.
 */

#include "testLogRecorder.hpp"
#include "udsTestClient.hpp"
#include <uds_http_server/IUdsHttpServer.hpp>
#include <uds_http_server/udsHttpServerFactory.hpp>

#include <gtest/gtest.h>

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

using wazuh::uds_http::HttpRequest;
using wazuh::uds_http::HttpResponse;
using wazuh::uds_http::IHttpResponder;
using wazuh::uds_http::makeUdsHttpServer;
using wazuh::uds_http::Method;
using wazuh::uds_http::TransportDiagnostics;
using wazuh::uds_http::UdsHttpServerConfig;
using wazuh::uds_http::test::peerRequest;
using wazuh::uds_http::test::ReadEnd;
using wazuh::uds_http::test::roundTrip;
using wazuh::uds_http::test::uniqueSocketPath;

namespace
{
    constexpr auto WAIT_TIMEOUT = std::chrono::seconds {5};
    constexpr auto READ_TIMEOUT = std::chrono::seconds {10};

    constexpr std::size_t MIB {1024U * 1024U};

    UdsHttpServerConfig configFor(const std::string& socketPath)
    {
        UdsHttpServerConfig config;
        config.socketPath = socketPath;
        config.ioThreads = 2;
        config.headerTimeoutSec = 5;
        config.bodyTimeoutSec = 5;
        config.responseTimeoutSec = 300;
        config.writeTimeoutSec = 30;
        config.drainTimeoutSec = 1;
        return config;
    }

    /// @p size bytes whose value depends on the position, so a reordered or shifted byte shows.
    std::string pattern(std::size_t size)
    {
        std::string bytes(size, '\0');
        for (std::size_t i = 0; i < size; ++i)
        {
            bytes[i] = static_cast<char>((i * 31U + i / 251U) & 0xFFU);
        }
        return bytes;
    }

    wazuh::uds_http::RouteHandler answerWith(std::string body)
    {
        return [body = std::move(body)](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
        {
            HttpResponse response;
            response.status = 200;
            response.body = body;
            response.headers.emplace_back("Content-Type", "application/octet-stream");
            responder->send(std::move(response));
        };
    }

    bool waitFor(const std::function<bool()>& condition)
    {
        const auto deadline = std::chrono::steady_clock::now() + WAIT_TIMEOUT;
        while (!condition())
        {
            if (std::chrono::steady_clock::now() >= deadline)
            {
                return false;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        return true;
    }

    /// A raw Unix stream client that reads at its own pace, closed on destruction. The responses it
    /// asks for are far larger than the server's send buffer, which is what keeps the write pending:
    /// on a Unix socket the reader's receive buffer does not bound what the writer can queue.
    class PacedClient
    {
    public:
        PacedClient() = default;
        PacedClient(const PacedClient&) = delete;
        PacedClient& operator=(const PacedClient&) = delete;

        ~PacedClient()
        {
            close();
        }

        bool connect(const std::string& socketPath)
        {
            sockaddr_un address {};
            address.sun_family = AF_UNIX;
            if (socketPath.size() >= sizeof(address.sun_path))
            {
                return false;
            }
            std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);
            m_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (m_fd < 0)
            {
                return false;
            }
            return ::connect(m_fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0;
        }

        bool writeAll(const std::string& bytes)
        {
            std::size_t sent {0};
            while (sent < bytes.size())
            {
                const auto n = ::send(m_fd, bytes.data() + sent, bytes.size() - sent, MSG_NOSIGNAL);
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

        /**
         * @brief Reads at most @p chunk bytes per call, pausing @p pause between calls, until EOF,
         *        @p limit bytes, the bound, or an error.
         *
         * @return true when it stopped at EOF.
         */
        bool read(std::string& out,
                  std::size_t chunk,
                  std::chrono::milliseconds pause,
                  std::size_t limit,
                  std::chrono::milliseconds timeout)
        {
            std::vector<char> buffer(chunk);
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            while (out.size() < limit)
            {
                const auto remaining =
                    std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
                if (remaining.count() <= 0)
                {
                    return false;
                }
                pollfd entry {m_fd, POLLIN, 0};
                if (::poll(&entry, 1, static_cast<int>(remaining.count())) <= 0)
                {
                    continue;
                }
                const auto n = ::recv(m_fd, buffer.data(), std::min(buffer.size(), limit - out.size()), MSG_DONTWAIT);
                if (n == 0)
                {
                    return true;
                }
                if (n < 0)
                {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                    {
                        continue;
                    }
                    return false;
                }
                out.append(buffer.data(), static_cast<std::size_t>(n));
                if (pause.count() > 0)
                {
                    std::this_thread::sleep_for(pause);
                }
            }
            return false;
        }

        void close() noexcept
        {
            if (m_fd >= 0)
            {
                ::close(m_fd);
                m_fd = -1;
            }
        }

    private:
        int m_fd {-1};
    };

    void expectSameCounters(const TransportDiagnostics& before, const TransportDiagnostics& after)
    {
        EXPECT_EQ(before.budgetAvailableBytes, after.budgetAvailableBytes);
        EXPECT_EQ(before.budgetInFlightBytes, after.budgetInFlightBytes);
        EXPECT_EQ(before.budgetInFlightCount, after.budgetInFlightCount);
        EXPECT_EQ(before.liveSessions, after.liveSessions);
        for (std::size_t i = 0; i < wazuh::uds_http::ROUTE_CLASS_COUNT; ++i)
        {
            EXPECT_EQ(before.sessionsByClass[i], after.sessionsByClass[i]) << "class " << i;
        }
        EXPECT_EQ(before.rejectedBudgetExhausted, after.rejectedBudgetExhausted);
        EXPECT_EQ(before.rejectedSessionCap, after.rejectedSessionCap);
        EXPECT_EQ(before.rejectedShutdown, after.rejectedShutdown);
        EXPECT_EQ(before.rejectedNoResponse, after.rejectedNoResponse);
        EXPECT_EQ(before.rejectedConnectionCap, after.rejectedConnectionCap);
        EXPECT_EQ(before.rejectedTooLarge, after.rejectedTooLarge);
    }

    void expectServing(const std::string& path)
    {
        const auto next = roundTrip(path, peerRequest("POST", "/small", "y"), READ_TIMEOUT);
        EXPECT_EQ(ReadEnd::Eof, next.end);
        EXPECT_EQ(0U, next.bytes.rfind("HTTP/1.1 200 ", 0)) << "the server must keep serving:\n" << next.bytes;
    }

    /// What a Unix stream socket may queue is bounded by the sender's buffer, and the server leaves
    /// it at the system default, which any new socket shows. Returns it, or -1.
    int defaultSendBuffer()
    {
        const int probe = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (probe < 0)
        {
            return -1;
        }
        int sendBuffer {0};
        socklen_t length {sizeof(sendBuffer)};
        const int got = ::getsockopt(probe, SOL_SOCKET, SO_SNDBUF, &sendBuffer, &length);
        ::close(probe);
        return got == 0 ? sendBuffer : -1;
    }
} // namespace

TEST(UdsStreamPathTest, ALargeResponseReachesASlowReaderIntact)
{
    const auto path = uniqueSocketPath("slowread");
    // Sized well above what the server's socket may queue, so the server cannot finish writing
    // before the paced reader drains it: the write runs under backpressure on any host.
    const int sendBuffer = defaultSendBuffer();
    ASSERT_GT(sendBuffer, 0);
    const auto body = pattern(std::max(MIB, 4U * static_cast<std::size_t>(sendBuffer)));
    auto server = makeUdsHttpServer();
    server->addRoute(Method::Post, "/large", answerWith(body));
    server->start(configFor(path)); // its write deadline is 30 s; this read takes about 0.3 s

    PacedClient client;
    ASSERT_TRUE(client.connect(path));
    ASSERT_TRUE(client.writeAll(peerRequest("POST", "/large", "x")));
    std::string raw;
    // 64 paced reads whatever the size, so the read takes the same time on every host.
    const bool eof = client.read(raw, body.size() / 64U, std::chrono::milliseconds {5}, 2U * body.size(), READ_TIMEOUT);

    EXPECT_TRUE(eof) << "the server must close the connection once the whole response is written";
    ASSERT_EQ(0U, raw.rfind("HTTP/1.1 200 ", 0)) << raw.substr(0, 256);
    const auto headEnd = raw.find("\r\n\r\n");
    ASSERT_NE(std::string::npos, headEnd);
    const auto lengthAt = raw.find("\r\nContent-Length: ");
    ASSERT_LT(lengthAt, headEnd);
    EXPECT_EQ(std::to_string(body.size()), raw.substr(lengthAt + 18, raw.find("\r\n", lengthAt + 2) - lengthAt - 18));
    const auto received = raw.substr(headEnd + 4);
    EXPECT_EQ(body.size(), received.size());
    EXPECT_TRUE(received == body) << "the body must arrive byte for byte, in order";
}

TEST(UdsStreamPathTest, APeerLeavingMidResponseFreesTheSessionAndTheServerKeepsServing)
{
    const auto path = uniqueSocketPath("midleave");
    auto server = makeUdsHttpServer();
    // The response is sized well above what the server's socket may queue, so the write cannot
    // have completed when the peer leaves, whatever the host's default is.
    const int sendBuffer = defaultSendBuffer();
    ASSERT_GT(sendBuffer, 0);
    const std::size_t responseSize = std::max(4U * MIB, 4U * static_cast<std::size_t>(sendBuffer));
    server->addRoute(Method::Post, "/huge", answerWith(pattern(responseSize)));
    server->addRoute(Method::Post, "/small", answerWith("{}"));
    server->start(configFor(path));
    wazuh::uds_http::test::LogRecorder::clear();

    {
        PacedClient client;
        ASSERT_TRUE(client.connect(path));
        ASSERT_TRUE(client.writeAll(peerRequest("POST", "/huge", "x")));
        std::string first;
        client.read(first, 1024U, std::chrono::milliseconds {0}, 1024U, READ_TIMEOUT);
        EXPECT_EQ(1024U, first.size()) << "the response must have started";
        // Leaves with almost all of the response still unwritten: the write is pending.
    }

    EXPECT_TRUE(waitFor([&] { return server->diagnostics().liveSessions == 0; }))
        << "a peer leaving mid-response must free its session within " << WAIT_TIMEOUT.count() << " s";
    EXPECT_TRUE(wazuh::uds_http::test::LogRecorder::waitForMessageContaining("Failed to write 1 response(s)"))
        << "the session must have been freed by its response write failing, not by a completed write";
    expectServing(path);
}

TEST(UdsStreamPathTest, ALateSendAfterThePeerLeftADeferralIsHarmless)
{
    const auto path = uniqueSocketPath("latesend");
    std::mutex mutex;
    std::condition_variable deferredChanged;
    std::shared_ptr<IHttpResponder> deferred;

    auto server = makeUdsHttpServer();
    server->addRoute(Method::Post,
                     "/defer",
                     [&](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
                     {
                         {
                             std::lock_guard lock {mutex};
                             deferred = std::move(responder);
                         }
                         deferredChanged.notify_all();
                     });
    server->addRoute(Method::Post, "/small", answerWith("{}"));
    server->start(configFor(path)); // the response deadline is 300 s: only the peer leaving frees it

    {
        PacedClient client;
        ASSERT_TRUE(client.connect(path));
        ASSERT_TRUE(client.writeAll(peerRequest("POST", "/defer", "x")));
        std::unique_lock lock {mutex};
        ASSERT_TRUE(deferredChanged.wait_for(lock, WAIT_TIMEOUT, [&] { return deferred != nullptr; }))
            << "the request never reached its handler";
    }

    ASSERT_TRUE(waitFor([&] { return server->diagnostics().liveSessions == 0; }))
        << "the peer watch must free the session once the peer left";

    std::shared_ptr<IHttpResponder> late;
    {
        std::lock_guard lock {mutex};
        late = std::move(deferred);
    }
    const auto before = server->diagnostics();
    EXPECT_NO_THROW(late->send(HttpResponse::json(200, "{}")));
    expectSameCounters(before, server->diagnostics());
    late.reset();
    expectSameCounters(before, server->diagnostics());

    expectServing(path);
}
