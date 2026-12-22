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
 * Characterization of the Unix-socket path as it behaves today: response head bytes, status phrases,
 * protocol versions, the library's own error bodies, the configuration defaults and the thread that
 * runs a handler. Every expectation here is the CURRENT behaviour, pinned so that a refactor of the
 * transport that changes any of it fails a test instead of changing the wire unnoticed.
 *
 * Every read goes through UnixClient::readUntilEof(), which reports how it ended: a case only passes
 * when the server closed the connection (EOF), never because a deadline ran out.
 */

#include "testLogRecorder.hpp"
#include "udsTestClient.hpp"
#include <uds_http_server/IUdsHttpServer.hpp>
#include <uds_http_server/udsHttpServerFactory.hpp>

#include <gtest/gtest.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using wazuh::uds_http::ClassPolicy;
using wazuh::uds_http::HttpRequest;
using wazuh::uds_http::HttpResponse;
using wazuh::uds_http::IHttpResponder;
using wazuh::uds_http::makeUdsHttpServer;
using wazuh::uds_http::Method;
using wazuh::uds_http::ROUTE_CLASS_COUNT;
using wazuh::uds_http::RouteClass;
using wazuh::uds_http::RouteHandler;
using wazuh::uds_http::RouteOptions;
using wazuh::uds_http::UdsHttpServerConfig;
using wazuh::uds_http::test::DeadlineRead;
using wazuh::uds_http::test::LogRecorder;
using wazuh::uds_http::test::ReadEnd;
using wazuh::uds_http::test::roundTrip;
using wazuh::uds_http::test::uniqueSocketPath;
using wazuh::uds_http::test::UnixClient;

namespace
{
    constexpr auto READ_TIMEOUT = std::chrono::seconds {10};
    constexpr auto WAIT_TIMEOUT = std::chrono::seconds {10};

    /// The request every case starts from, before its own extra header lines and the blank line.
    const std::string BASE_REQUEST_HEAD {"GET /c HTTP/1.1\r\nHost: h\r\n"};

    /// The base request with @p extraHeaders (each ending in CRLF) and the closing blank line.
    std::string baseRequest(const std::string& extraHeaders = {})
    {
        return BASE_REQUEST_HEAD + extraHeaders + "\r\n";
    }

    UdsHttpServerConfig configFor(const std::string& socketPath)
    {
        UdsHttpServerConfig config;
        config.socketPath = socketPath;
        config.ioThreads = 2;
        // Short phases keep a misbehaving case quick; none of these cases waits on one, except the
        // header timeout of TheHandlerRunsOnTheIoThread, which sets its own.
        config.headerTimeoutSec = 2;
        config.bodyTimeoutSec = 2;
        config.responseTimeoutSec = 30;
        config.drainTimeoutSec = 1;
        return config;
    }

    RouteOptions liveness()
    {
        return RouteOptions {RouteClass::Liveness};
    }

    const char* endName(ReadEnd end)
    {
        switch (end)
        {
            case ReadEnd::Eof: return "Eof";
            case ReadEnd::Timeout: return "Timeout";
            case ReadEnd::Error: return "Error";
        }
        return "unknown";
    }

    std::string toLower(std::string value)
    {
        std::transform(value.begin(),
                       value.end(),
                       value.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return value;
    }

    /// A response split into its status line, its header lines in wire order and its body.
    struct WireResponse
    {
        bool hasHead {false};
        std::size_t headSize {0}; ///< Bytes up to and including the blank line.
        std::string statusLine;
        std::vector<std::string> headerLines;
        std::vector<std::pair<std::string, std::string>> headers;
        std::string body;

        /// How many header lines carry @p name, compared case-insensitively.
        std::size_t count(const std::string& name) const
        {
            const auto wanted = toLower(name);
            return static_cast<std::size_t>(std::count_if(
                headers.begin(), headers.end(), [&](const auto& header) { return toLower(header.first) == wanted; }));
        }

        /// The value of the first header line named @p name (case-insensitive), or "" when absent.
        std::string value(const std::string& name) const
        {
            const auto wanted = toLower(name);
            for (const auto& [headerName, headerValue] : headers)
            {
                if (toLower(headerName) == wanted)
                {
                    return headerValue;
                }
            }
            return {};
        }
    };

    WireResponse parseResponse(const std::string& raw)
    {
        WireResponse response;
        const auto separator = raw.find("\r\n\r\n");
        if (separator == std::string::npos)
        {
            return response;
        }
        response.hasHead = true;
        response.headSize = separator + 4;
        response.body = raw.substr(response.headSize);

        const auto head = raw.substr(0, separator);
        std::size_t lineStart {0};
        bool first {true};
        while (lineStart <= head.size())
        {
            auto lineEnd = head.find("\r\n", lineStart);
            if (lineEnd == std::string::npos)
            {
                lineEnd = head.size();
            }
            const auto line = head.substr(lineStart, lineEnd - lineStart);
            if (first)
            {
                response.statusLine = line;
                first = false;
            }
            else
            {
                response.headerLines.push_back(line);
                const auto colon = line.find(':');
                auto name = colon == std::string::npos ? line : line.substr(0, colon);
                auto value = colon == std::string::npos ? std::string {} : line.substr(colon + 1);
                const auto firstNonSpace = value.find_first_not_of(' ');
                value = firstNonSpace == std::string::npos ? std::string {} : value.substr(firstNonSpace);
                response.headers.emplace_back(std::move(name), std::move(value));
            }
            lineStart = lineEnd + 2;
        }
        return response;
    }

    /// The read ended on the server's close, not on the deadline or an error.
    ::testing::AssertionResult endedOnEof(const DeadlineRead& read)
    {
        if (read.end == ReadEnd::Eof)
        {
            return ::testing::AssertionSuccess();
        }
        return ::testing::AssertionFailure() << "the read ended on " << endName(read.end) << " (errno " << read.error
                                             << ") after " << read.bytes.size() << " byte(s): " << read.bytes;
    }

    /**
     * @brief One of the library's own error answers, checked whole: EOF, status, the JSON body and its
     *        single Content-Type, plus any extra header the entry names.
     */
    ::testing::AssertionResult isLibraryError(const DeadlineRead& read,
                                              int status,
                                              const std::string& text,
                                              const std::vector<std::pair<std::string, std::string>>& extraHeaders = {})
    {
        if (read.end != ReadEnd::Eof)
        {
            return ::testing::AssertionFailure() << "the read ended on " << endName(read.end) << " (errno "
                                                 << read.error << "); received: " << read.bytes;
        }
        const auto response = parseResponse(read.bytes);
        const auto expectedBody = R"({"error":")" + text + R"(","code":)" + std::to_string(status) + "}";
        if (!response.hasHead || response.statusLine.rfind("HTTP/1.1 " + std::to_string(status) + " ", 0) != 0 ||
            response.body != expectedBody || response.count("Content-Type") != 1 ||
            response.value("Content-Type") != "application/json")
        {
            return ::testing::AssertionFailure() << "received: " << read.bytes;
        }
        for (const auto& [name, value] : extraHeaders)
        {
            if (response.count(name) != 1 || response.value(name) != value)
            {
                return ::testing::AssertionFailure()
                       << "expected '" << name << ": " << value << "'; received: " << read.bytes;
            }
        }
        return ::testing::AssertionSuccess();
    }

    /// Polls @p condition until it holds or @p timeout passes.
    template<typename TCondition>
    bool waitUntil(TCondition condition, std::chrono::milliseconds timeout = WAIT_TIMEOUT)
    {
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (std::chrono::steady_clock::now() < deadline)
        {
            if (condition())
            {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds {10});
        }
        return condition();
    }

    /**
     * @brief Requests kept "in flight" without blocking an I/O thread: the handler parks its responder
     *        (and, when asked, its request) and returns.
     *
     * Declared BEFORE the server, since the handler refers to it; released by a ReleaseGuard declared
     * AFTER the server, so every exit path answers the parked requests before the server stops.
     */
    struct Parking
    {
        std::mutex mutex;
        std::condition_variable cv;
        std::vector<std::shared_ptr<IHttpResponder>> responders;
        std::vector<std::shared_ptr<const HttpRequest>> requests;
        std::vector<std::thread::id> threads;
        int entered {0};

        RouteHandler handler(bool keepRequest)
        {
            return [this, keepRequest](std::shared_ptr<const HttpRequest> request,
                                       std::shared_ptr<IHttpResponder> responder)
            {
                {
                    std::lock_guard<std::mutex> lock {mutex};
                    responders.push_back(std::move(responder));
                    if (keepRequest)
                    {
                        requests.push_back(std::move(request));
                    }
                    threads.push_back(std::this_thread::get_id());
                    ++entered;
                }
                cv.notify_all();
            };
        }

        bool waitForEntries(int count)
        {
            std::unique_lock<std::mutex> lock {mutex};
            return cv.wait_for(lock, WAIT_TIMEOUT, [&] { return entered >= count; });
        }

        int enteredCount()
        {
            std::lock_guard<std::mutex> lock {mutex};
            return entered;
        }

        std::optional<std::thread::id> firstThread()
        {
            std::lock_guard<std::mutex> lock {mutex};
            if (threads.empty())
            {
                return std::nullopt;
            }
            return threads.front();
        }

        /// Answers every parked request 200 and drops the parked requests. Idempotent.
        void releaseAll()
        {
            std::vector<std::shared_ptr<IHttpResponder>> toAnswer;
            std::vector<std::shared_ptr<const HttpRequest>> toDrop;
            {
                std::lock_guard<std::mutex> lock {mutex};
                toAnswer.swap(responders);
                toDrop.swap(requests);
            }
            for (auto& responder : toAnswer)
            {
                responder->send(HttpResponse::json(200, "{}"));
            }
        }
    };

    struct ReleaseGuard
    {
        Parking& parking;

        void release()
        {
            parking.releaseAll();
        }

        ~ReleaseGuard()
        {
            parking.releaseAll();
        }
    };

    /// Answers 200 text/plain with @p body, inline.
    RouteHandler plainHandler(std::string body)
    {
        return [body](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
        {
            HttpResponse response;
            response.status = 200;
            response.body = body;
            response.headers.emplace_back("Content-Type", "text/plain");
            responder->send(std::move(response));
        };
    }

    /// Answers HttpResponse::json(200, "{}") inline and counts its invocations.
    RouteHandler countingJsonHandler(std::atomic<int>& invocations)
    {
        return [&invocations](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
        {
            invocations.fetch_add(1);
            responder->send(HttpResponse::json(200, "{}"));
        };
    }

    /// Answers an empty-bodied response with status @p status, inline.
    RouteHandler statusHandler(int status)
    {
        return [status](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
        {
            HttpResponse response;
            response.status = status;
            responder->send(std::move(response));
        };
    }
} // namespace

// Keep-alive and content-coding requests change nothing on this path: one plain, Content-Length
// delimited answer, then the server closes. Two requests are pipelined on the connection and the header
// timeout outlasts the client's read deadline, so an EOF can only be the close that follows the first
// answer, never a second read that timed out.
TEST(UnixCharacterizationTest, KeepAliveAndAcceptEncodingAreIgnored)
{
    const auto path = uniqueSocketPath("ch_ka");
    const std::string payload(4096, 'a');
    std::atomic<int> invocations {0};

    auto server = makeUdsHttpServer();
    server->addRoute(
        Method::Get,
        "/c",
        [&invocations, handler = plainHandler(payload)](std::shared_ptr<const HttpRequest> request,
                                                        std::shared_ptr<IHttpResponder> responder)
        {
            invocations.fetch_add(1);
            handler(std::move(request), std::move(responder));
        },
        liveness());
    auto config = configFor(path);
    config.headerTimeoutSec = 30; // longer than READ_TIMEOUT
    server->start(config);

    const auto request = baseRequest("Connection: keep-alive\r\nAccept-Encoding: zstd, gzip, deflate\r\n");
    const auto read = roundTrip(path, request + request, READ_TIMEOUT);

    ASSERT_TRUE(endedOnEof(read));
    EXPECT_EQ(1, invocations.load());
    std::size_t statusLines {0};
    for (auto at = read.bytes.find("HTTP/1."); at != std::string::npos; at = read.bytes.find("HTTP/1.", at + 1))
    {
        ++statusLines;
    }
    EXPECT_EQ(1U, statusLines) << read.bytes;
    const auto response = parseResponse(read.bytes);
    ASSERT_TRUE(response.hasHead) << read.bytes;
    EXPECT_EQ("HTTP/1.1 200 OK", response.statusLine);
    EXPECT_EQ(1U, response.count("Connection"));
    EXPECT_EQ("close", response.value("Connection"));
    EXPECT_EQ(0U, response.count("Content-Encoding"));
    EXPECT_EQ(0U, response.count("Vary"));
    EXPECT_EQ(0U, response.count("Transfer-Encoding"));
    EXPECT_EQ(0U, response.count("Keep-Alive"));
    EXPECT_EQ(1U, response.count("Content-Length"));
    EXPECT_EQ("4096", response.value("Content-Length"));
    EXPECT_EQ(payload, response.body);
    EXPECT_EQ(response.headSize + 4096U, read.bytes.size()) << "the read must end exactly after head + body";
}

// The whole response, byte for byte, with the library defaults; only the date is matched by pattern.
TEST(UnixCharacterizationTest, ResponseHeadIsByteExact)
{
    const auto path = uniqueSocketPath("ch_head");

    auto server = makeUdsHttpServer();
    server->addRoute(
        Method::Get,
        "/c",
        [](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
        { responder->send(HttpResponse::json(200, "{}")); },
        liveness());
    UdsHttpServerConfig config;
    config.socketPath = path;
    server->start(config);

    const auto read = roundTrip(path, baseRequest(), READ_TIMEOUT);

    ASSERT_TRUE(endedOnEof(read));
    const std::regex expected {"HTTP/1\\.1 200 OK\r\n"
                               "Server: wazuh-manager-modulesd\r\n"
                               "Date: (Mon|Tue|Wed|Thu|Fri|Sat|Sun), [0-9]{2} "
                               "(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) [0-9]{4} "
                               "[0-9]{2}:[0-9]{2}:[0-9]{2} GMT\r\n"
                               "Content-Length: 2\r\n"
                               "Content-Type: application/json\r\n"
                               "Connection: close\r\n"
                               "\r\n"
                               "\\{\\}"};
    EXPECT_TRUE(std::regex_match(read.bytes, expected)) << read.bytes;
}

// A handler's headers are written as given: no merging, no case folding, no reordering.
TEST(UnixCharacterizationTest, HandlerHeadersGoOutVerbatimInOrderWithoutDeduplication)
{
    const auto path = uniqueSocketPath("ch_hdrs");

    auto server = makeUdsHttpServer();
    server->addRoute(
        Method::Get,
        "/c",
        [](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
        {
            HttpResponse response;
            response.status = 200;
            response.body = "z";
            response.headers.emplace_back("X-Dup", "1");
            response.headers.emplace_back("x-dup", "2");
            response.headers.emplace_back("X-Last", "z");
            responder->send(std::move(response));
        },
        liveness());
    auto config = configFor(path);
    config.serverHeader = "probe";
    server->start(config);

    const auto read = roundTrip(path, baseRequest(), READ_TIMEOUT);

    ASSERT_TRUE(endedOnEof(read));
    const auto response = parseResponse(read.bytes);
    ASSERT_TRUE(response.hasHead) << read.bytes;
    const auto& lines = response.headerLines;
    EXPECT_NE(lines.end(), std::find(lines.begin(), lines.end(), "Server: probe")) << read.bytes;

    const auto contentLength = std::find(lines.begin(), lines.end(), "Content-Length: 1");
    const auto connection = std::find(lines.begin(), lines.end(), "Connection: close");
    ASSERT_NE(lines.end(), contentLength) << read.bytes;
    ASSERT_NE(lines.end(), connection) << read.bytes;
    ASSERT_LT(contentLength, connection) << read.bytes;
    const std::vector<std::string> between(contentLength + 1, connection);
    EXPECT_EQ((std::vector<std::string> {"X-Dup: 1", "x-dup: 2", "X-Last: z"}), between) << read.bytes;
}

// The fourteen codes the library names: each goes out with its own reason phrase.
TEST(UnixCharacterizationTest, ListedStatusCodesCarryTheirPhrase)
{
    const std::vector<std::pair<int, std::string>> listed {{200, "OK"},
                                                           {202, "Accepted"},
                                                           {400, "Bad Request"},
                                                           {403, "Forbidden"},
                                                           {404, "Not Found"},
                                                           {405, "Method Not Allowed"},
                                                           {409, "Conflict"},
                                                           {411, "Length Required"},
                                                           {413, "Content Too Large"},
                                                           {414, "URI Too Long"},
                                                           {431, "Request Header Fields Too Large"},
                                                           {500, "Internal Server Error"},
                                                           {503, "Service Unavailable"},
                                                           {504, "Gateway Timeout"}};
    const auto path = uniqueSocketPath("ch_phr");

    auto server = makeUdsHttpServer();
    for (const auto& [code, phrase] : listed)
    {
        server->addRoute(Method::Get, "/s/" + std::to_string(code), statusHandler(code), liveness());
    }
    server->start(configFor(path));

    for (const auto& [code, phrase] : listed)
    {
        const auto read =
            roundTrip(path, "GET /s/" + std::to_string(code) + " HTTP/1.1\r\nHost: h\r\n\r\n", READ_TIMEOUT);
        ASSERT_TRUE(endedOnEof(read)) << code;
        EXPECT_EQ("HTTP/1.1 " + std::to_string(code) + " " + phrase, parseResponse(read.bytes).statusLine) << code;
    }
}

// Any other code keeps its number but borrows the phrase "OK".
TEST(UnixCharacterizationTest, UnlistedStatusCodesAreSentWithThePhraseOK)
{
    const std::vector<int> unlisted {201, 401, 418, 429, 502};
    const auto path = uniqueSocketPath("ch_unl");

    auto server = makeUdsHttpServer();
    for (const auto code : unlisted)
    {
        server->addRoute(Method::Get, "/s/" + std::to_string(code), statusHandler(code), liveness());
    }
    server->start(configFor(path));

    for (const auto code : unlisted)
    {
        const auto read =
            roundTrip(path, "GET /s/" + std::to_string(code) + " HTTP/1.1\r\nHost: h\r\n\r\n", READ_TIMEOUT);
        ASSERT_TRUE(endedOnEof(read)) << code;
        EXPECT_EQ("HTTP/1.1 " + std::to_string(code) + " OK", parseResponse(read.bytes).statusLine) << code;
    }
}

TEST(UnixCharacterizationTest, AnHttp10RequestGetsAnHttp11StatusLine)
{
    const auto path = uniqueSocketPath("ch_h10");
    std::atomic<int> invocations {0};

    auto server = makeUdsHttpServer();
    server->addRoute(Method::Get, "/c", countingJsonHandler(invocations), liveness());
    server->start(configFor(path));

    const auto read = roundTrip(path, "GET /c HTTP/1.0\r\n\r\n", READ_TIMEOUT);

    ASSERT_TRUE(endedOnEof(read));
    const auto response = parseResponse(read.bytes);
    EXPECT_EQ("HTTP/1.1 200 OK", response.statusLine) << read.bytes;
    EXPECT_EQ(1U, response.count("Connection")) << read.bytes;
    EXPECT_EQ("close", response.value("Connection")) << read.bytes;
}

// The parser does not act on the version it reads: a 2.0 request line is served like a 1.1 one.
TEST(UnixCharacterizationTest, AnHttp20RequestLineIsServedAsHttp11)
{
    const auto path = uniqueSocketPath("ch_h20");
    std::atomic<int> invocations {0};

    auto server = makeUdsHttpServer();
    server->addRoute(Method::Get, "/c", countingJsonHandler(invocations), liveness());
    server->start(configFor(path));

    const auto read = roundTrip(path, "GET /c HTTP/2.0\r\nHost: h\r\n\r\n", READ_TIMEOUT);

    ASSERT_TRUE(endedOnEof(read));
    EXPECT_EQ("HTTP/1.1 200 OK", parseResponse(read.bytes).statusLine) << read.bytes;
}

// No protocol switch: the upgrade headers reach an ordinary handler once and the answer closes.
TEST(UnixCharacterizationTest, AnUpgradeRequestIsServedAsAnOrdinaryRequest)
{
    const auto path = uniqueSocketPath("ch_upg");
    std::atomic<int> invocations {0};

    auto server = makeUdsHttpServer();
    server->addRoute(Method::Get, "/c", countingJsonHandler(invocations), liveness());
    server->start(configFor(path));

    const auto read = roundTrip(path, baseRequest("Connection: Upgrade\r\nUpgrade: websocket\r\n"), READ_TIMEOUT);

    ASSERT_TRUE(endedOnEof(read));
    const auto response = parseResponse(read.bytes);
    EXPECT_EQ("HTTP/1.1 200 OK", response.statusLine) << read.bytes;
    EXPECT_EQ(1U, response.count("Connection")) << read.bytes;
    EXPECT_EQ("close", response.value("Connection")) << read.bytes;
    EXPECT_EQ(0U, response.count("Upgrade")) << read.bytes;
    EXPECT_EQ(1, invocations.load());
}

// Every default of the public configuration types, value by value.
TEST(UnixCharacterizationTest, DefaultsAreFrozen)
{
    constexpr auto unlimited = UdsHttpServerConfig::UNLIMITED_BODY_SIZE;
    EXPECT_EQ(static_cast<std::size_t>(-1), unlimited);

    const UdsHttpServerConfig config {};
    // Fails to compile when a field is added to or removed from the configuration.
    [[maybe_unused]] const auto& [socketPath,
                                  socketMode,
                                  ioThreads,
                                  concurrentAccepts,
                                  bufferSize,
                                  maxBodySize,
                                  maxUrlSize,
                                  maxHeaderNameSize,
                                  maxHeaderValueSize,
                                  maxHeaderCount,
                                  expectContinue,
                                  headerTimeoutSec,
                                  bodyTimeoutSec,
                                  answerBodyTimeout,
                                  responseTimeoutSec,
                                  writeTimeoutSec,
                                  drainTimeoutSec,
                                  maxConnections,
                                  logTag,
                                  serverName,
                                  serverHeader,
                                  budgetOptionHint,
                                  connectionCapOptionHint,
                                  dataPolicy,
                                  controlPolicy,
                                  livenessPolicy,
                                  reservedControlConnections,
                                  maxInFlightBytes] = config;

    EXPECT_EQ("", socketPath);
    EXPECT_EQ(0660U, socketMode);
    EXPECT_EQ(0U, ioThreads);
    EXPECT_EQ(2U, concurrentAccepts);
    EXPECT_EQ(8192U, bufferSize);
    EXPECT_EQ(unlimited, maxBodySize);
    EXPECT_EQ(2048U, maxUrlSize);
    EXPECT_EQ(256U, maxHeaderNameSize);
    EXPECT_EQ(8192U, maxHeaderValueSize);
    EXPECT_EQ(32U, maxHeaderCount);
    EXPECT_FALSE(expectContinue);
    EXPECT_EQ(10U, headerTimeoutSec);
    EXPECT_EQ(30U, bodyTimeoutSec);
    EXPECT_FALSE(answerBodyTimeout);
    EXPECT_EQ(300U, responseTimeoutSec);
    EXPECT_EQ(10U, writeTimeoutSec);
    EXPECT_EQ(2U, drainTimeoutSec);
    EXPECT_EQ(1024U, maxConnections);
    EXPECT_EQ("wazuh-manager:uds-http-server", logTag);
    EXPECT_EQ("UDS HTTP", serverName);
    EXPECT_EQ("wazuh-manager-modulesd", serverHeader);
    EXPECT_EQ("", budgetOptionHint);
    EXPECT_EQ("", connectionCapOptionHint);
    EXPECT_TRUE(dataPolicy.chargeByteBudget);
    EXPECT_EQ(unlimited, dataPolicy.maxBodyBytes);
    EXPECT_EQ(0U, dataPolicy.maxSessions);
    EXPECT_FALSE(controlPolicy.chargeByteBudget);
    EXPECT_EQ(65536U, controlPolicy.maxBodyBytes);
    EXPECT_EQ(256U, controlPolicy.maxSessions);
    EXPECT_FALSE(livenessPolicy.chargeByteBudget);
    EXPECT_EQ(4096U, livenessPolicy.maxBodyBytes);
    EXPECT_EQ(64U, livenessPolicy.maxSessions);
    EXPECT_EQ(64U, reservedControlConnections);
    EXPECT_EQ(256U * 1024U * 1024U, maxInFlightBytes);

    // By value only: these two may gain opt-in fields.
    const ClassPolicy policy {};
    EXPECT_FALSE(policy.chargeByteBudget);
    EXPECT_EQ(0U, policy.maxBodyBytes);
    EXPECT_EQ(0U, policy.maxSessions);

    const RouteOptions options {};
    EXPECT_EQ(RouteClass::Data, options.cls);
    EXPECT_EQ(0U, options.maxBodyBytes);
    EXPECT_EQ(0U, options.maxSessions);
    EXPECT_EQ(0U, options.responseTimeoutSec);
    EXPECT_EQ("", options.payloadTooLargeBody);
    EXPECT_EQ("text/plain", options.payloadTooLargeContentType);

    EXPECT_EQ(0, static_cast<int>(RouteClass::Data));
    EXPECT_EQ(1, static_cast<int>(RouteClass::Control));
    EXPECT_EQ(2, static_cast<int>(RouteClass::Liveness));
    EXPECT_EQ(3U, ROUTE_CLASS_COUNT);
}

/*
 * Three independent witnesses of where the reactor runs: the session timer that closes an idle
 * connection, the handler of an admitted request, and the accept path that refuses a connection over
 * the cap. With one I/O thread all three must be that thread, and none of them the test's.
 *
 * maxConnections = 1 starts with the default reservedControlConnections: start() clamps the
 * reservation to a quarter of the cap, which is zero here, so the data plane gets the single slot.
 */
TEST(UnixCharacterizationTest, TheHandlerRunsOnTheIoThread)
{
    const auto path = uniqueSocketPath("ch_iot");
    LogRecorder::clear();

    Parking parking;
    auto server = makeUdsHttpServer();
    server->addRoute(Method::Get, "/c", parking.handler(false), liveness());
    UdsHttpServerConfig config;
    config.socketPath = path;
    config.ioThreads = 1;
    config.maxConnections = 1;
    config.headerTimeoutSec = 1;
    server->start(config);
    ReleaseGuard guard {parking};

    // Witness 1: a connection that never sends anything is closed by its header timer.
    {
        UnixClient idle;
        ASSERT_TRUE(idle.connect(path));
        const auto read = idle.readUntilEof(READ_TIMEOUT);
        ASSERT_TRUE(endedOnEof(read));
        EXPECT_EQ("", read.bytes);
    }
    const std::string timeoutLine {"timed out before a response was due"};
    ASSERT_TRUE(LogRecorder::waitForMessageContaining(timeoutLine, WAIT_TIMEOUT));
    const auto timerThread = LogRecorder::threadOfFirstMessageContaining(timeoutLine);
    ASSERT_TRUE(timerThread.has_value());
    ASSERT_TRUE(waitUntil([&] { return server->diagnostics().liveSessions == 0; })) << "the slot was not freed";

    // Witness 2: A reaches its handler, which records its thread and defers.
    UnixClient first;
    ASSERT_TRUE(first.connect(path));
    ASSERT_TRUE(first.writeAll(baseRequest()));
    ASSERT_TRUE(parking.waitForEntries(1)) << "A never reached its handler";
    const auto handlerThread = parking.firstThread();
    ASSERT_TRUE(handlerThread.has_value());

    // Witness 3: B, over the cap, is refused on the accept path before any byte is read.
    {
        UnixClient second;
        ASSERT_TRUE(second.connect(path));
        const auto read = second.readUntilEof(READ_TIMEOUT);
        EXPECT_TRUE(isLibraryError(read, 503, "Too many concurrent connections"));
    }
    const std::string capLine {"-connection limit is reached"};
    ASSERT_TRUE(LogRecorder::waitForMessageContaining(capLine, WAIT_TIMEOUT));
    const auto acceptThread = LogRecorder::threadOfFirstMessageContaining(capLine);
    ASSERT_TRUE(acceptThread.has_value());

    EXPECT_EQ(*timerThread, *handlerThread);
    EXPECT_EQ(*timerThread, *acceptThread);
    EXPECT_NE(std::this_thread::get_id(), *timerThread);

    guard.release();
    const auto read = first.readUntilEof(READ_TIMEOUT);
    ASSERT_TRUE(endedOnEof(read));
    EXPECT_EQ("HTTP/1.1 200 OK", parseResponse(read.bytes).statusLine) << read.bytes;
}

// The body of every error the library writes itself, entry by entry.
TEST(UnixCharacterizationTest, LibraryErrorBodiesAreByteExact)
{
    // Routing, parsing and dispatch errors, on one server.
    {
        const auto path = uniqueSocketPath("ch_err");
        std::atomic<int> invocations {0};
        std::atomic<int> throwerEntered {0};
        std::atomic<int> dropperEntered {0};

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Get, "/c", countingJsonHandler(invocations), liveness());
        server->addRoute(Method::Post,
                         "/p",
                         [&invocations](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder> responder)
                         {
                             invocations.fetch_add(1);
                             responder->send(HttpResponse::json(200, "{}"));
                         });
        server->addRoute(Method::Get,
                         "/throw",
                         [&](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder>)
                         {
                             invocations.fetch_add(1);
                             throwerEntered.fetch_add(1);
                             throw std::runtime_error {"characterization"};
                         });
        server->addRoute(Method::Get,
                         "/drop",
                         [&](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder>)
                         {
                             invocations.fetch_add(1);
                             dropperEntered.fetch_add(1);
                         });
        server->start(configFor(path));

        EXPECT_TRUE(isLibraryError(roundTrip(path, "GET /nope HTTP/1.1\r\nHost: h\r\n\r\n"), 404, "Unknown endpoint"))
            << "404";
        EXPECT_TRUE(isLibraryError(roundTrip(path, "POST /c HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\r\n"),
                                   405,
                                   "Method not allowed for this endpoint",
                                   {{"Allow", "GET"}}))
            << "405";
        EXPECT_TRUE(isLibraryError(roundTrip(path, "GARBAGE NOT HTTP\r\n\r\n"), 400, "Malformed HTTP request"))
            << "400";
        EXPECT_TRUE(isLibraryError(roundTrip(path, "POST /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"),
                                   411,
                                   "Content-Length is required; chunked transfer encoding is not supported"))
            << "411";
        EXPECT_TRUE(isLibraryError(roundTrip(path, "GET /throw HTTP/1.1\r\nHost: h\r\n\r\n"), 500, "Internal error"))
            << "500";
        EXPECT_EQ(1, throwerEntered.load()) << "500: the throwing handler never ran";
        EXPECT_TRUE(isLibraryError(
            roundTrip(path, "GET /drop HTTP/1.1\r\nHost: h\r\n\r\n"), 503, "Handler produced no response"))
            << "503 no response";
        EXPECT_EQ(1, dropperEntered.load()) << "503 no response: the dropping handler never ran";

        const auto before = invocations.load();
        EXPECT_TRUE(
            isLibraryError(roundTrip(path, "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\n\r\n"),
                           404,
                           "Unknown endpoint"))
            << "CONNECT";
        EXPECT_EQ(before, invocations.load()) << "CONNECT: no handler may run";
    }

    // CONNECT to an authority that IS a registered GET path: the target matches, the verb does not.
    {
        const auto path = uniqueSocketPath("ch_cnx");
        std::atomic<int> invocations {0};

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Get, "other.test:443", countingJsonHandler(invocations), liveness());
        server->start(configFor(path));

        EXPECT_TRUE(isLibraryError(roundTrip(path, "CONNECT other.test:443 HTTP/1.1\r\nHost: other.test:443\r\n\r\n"),
                                   405,
                                   "Method not allowed for this endpoint",
                                   {{"Allow", "GET"}}))
            << "CONNECT 405";
        EXPECT_EQ(0, invocations.load()) << "CONNECT 405: the GET handler may not run";
    }

    // Parser limits, each exceeded by exactly one byte while every other limit holds.
    {
        const auto path = uniqueSocketPath("ch_lim");
        auto config = configFor(path);
        config.maxUrlSize = 64;
        config.maxHeaderValueSize = 64;

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Get, "/c", plainHandler("ok"), liveness());
        server->start(config);

        const std::string target = "/" + std::string(64, 't');
        EXPECT_TRUE(isLibraryError(
            roundTrip(path, "GET " + target + " HTTP/1.1\r\nHost: h\r\n\r\n"), 414, "Request target is too long"))
            << "414";
        EXPECT_TRUE(isLibraryError(roundTrip(path, baseRequest("X-Big: " + std::string(65, 'v') + "\r\n")),
                                   431,
                                   "Request headers are too large"))
            << "431";
    }

    // Connection cap: every slot is held by an admitted, deferred request; the extra peer only reads.
    {
        const auto path = uniqueSocketPath("ch_cap");
        Parking parking;
        auto config = configFor(path);
        config.maxConnections = 2;

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Get, "/c", parking.handler(false), liveness());
        server->start(config);
        ReleaseGuard guard {parking};

        UnixClient first;
        UnixClient second;
        ASSERT_TRUE(first.connect(path));
        ASSERT_TRUE(first.writeAll(baseRequest()));
        ASSERT_TRUE(second.connect(path));
        ASSERT_TRUE(second.writeAll(baseRequest()));
        ASSERT_TRUE(parking.waitForEntries(2)) << "the slots were never all held";

        UnixClient extra;
        ASSERT_TRUE(extra.connect(path));
        EXPECT_TRUE(isLibraryError(extra.readUntilEof(READ_TIMEOUT), 503, "Too many concurrent connections"))
            << "503 connections";
    }

    // Byte budget: a deferred Data request holds its request (the reservation) and its responder; the
    // budget fits only one, while connection and class slots are free.
    {
        const auto path = uniqueSocketPath("ch_bud");
        Parking parking;
        auto config = configFor(path);
        config.maxBodySize = 32 * 1024;
        config.maxInFlightBytes = 1; // clamped up by start() to exactly one maximum-size request

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Post, "/d", parking.handler(true), RouteOptions {RouteClass::Data});
        server->start(config);
        ReleaseGuard guard {parking};

        const std::string body(32 * 1024, 'x');
        UnixClient holder;
        ASSERT_TRUE(holder.connect(path));
        ASSERT_TRUE(holder.writeAll("POST /d HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::to_string(body.size()) +
                                    "\r\n\r\n" + body));
        ASSERT_TRUE(parking.waitForEntries(1)) << "the holding request never reached its handler";

        EXPECT_TRUE(isLibraryError(
            roundTrip(path,
                      "POST /d HTTP/1.1\r\nHost: h\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n"),
            503,
            "Server is out of capacity"))
            << "503 capacity";
        EXPECT_EQ(1, parking.enteredCount()) << "503 capacity: the shed request reached the handler";
    }
}

// A repeated Accept-Encoding is not merged: the handler sees the last value and the name as repeated.
TEST(UnixCharacterizationTest, ARepeatedAcceptEncodingKeepsOnlyTheLastValue)
{
    const auto path = uniqueSocketPath("ch_ae");
    std::mutex seenMutex;
    std::string seenValue;
    bool seenRepeated {false};

    auto server = makeUdsHttpServer();
    server->addRoute(
        Method::Get,
        "/c",
        [&](std::shared_ptr<const HttpRequest> request, std::shared_ptr<IHttpResponder> responder)
        {
            {
                std::lock_guard<std::mutex> lock {seenMutex};
                const auto it = request->headers.find("accept-encoding");
                seenValue = it == request->headers.end() ? "<absent>" : it->second;
                seenRepeated = request->duplicateHeaders.count("accept-encoding") != 0;
            }
            responder->send(HttpResponse::json(200, "{}"));
        },
        liveness());
    server->start(configFor(path));

    const auto read = roundTrip(path, baseRequest("Accept-Encoding: gzip\r\nACCEPT-ENCODING: zstd\r\n"), READ_TIMEOUT);

    ASSERT_TRUE(endedOnEof(read));
    EXPECT_EQ("HTTP/1.1 200 OK", parseResponse(read.bytes).statusLine) << read.bytes;
    std::lock_guard<std::mutex> lock {seenMutex};
    EXPECT_EQ("zstd", seenValue);
    EXPECT_TRUE(seenRepeated);
}

// An unknown content coding is not interpreted: the handler gets the header and the raw body.
TEST(UnixCharacterizationTest, AnUnknownContentEncodingReachesTheHandlerUntouched)
{
    const auto path = uniqueSocketPath("ch_ce");
    static constexpr char RAW_BODY[] {"\x1f\x8b\x08\x00 probe body \xff\x00 end"};
    const std::string body {RAW_BODY, sizeof(RAW_BODY) - 1};
    std::mutex seenMutex;
    std::string seenEncoding;
    std::string seenBody;

    auto server = makeUdsHttpServer();
    server->addRoute(Method::Post,
                     "/u",
                     [&](std::shared_ptr<const HttpRequest> request, std::shared_ptr<IHttpResponder> responder)
                     {
                         {
                             std::lock_guard<std::mutex> lock {seenMutex};
                             const auto it = request->headers.find("content-encoding");
                             seenEncoding = it == request->headers.end() ? "<absent>" : it->second;
                             seenBody = request->body;
                         }
                         responder->send(HttpResponse::json(200, "{}"));
                     });
    server->start(configFor(path));

    const auto read = roundTrip(path,
                                "POST /u HTTP/1.1\r\nHost: h\r\nContent-Encoding: probe\r\nContent-Length: " +
                                    std::to_string(body.size()) + "\r\n\r\n" + body,
                                READ_TIMEOUT);

    ASSERT_TRUE(endedOnEof(read));
    EXPECT_EQ("HTTP/1.1 200 OK", parseResponse(read.bytes).statusLine) << read.bytes;
    std::lock_guard<std::mutex> lock {seenMutex};
    EXPECT_EQ("probe", seenEncoding);
    EXPECT_EQ(body, seenBody);
}

// The library's timeout and shutdown error bodies, entry by entry.
TEST(UnixCharacterizationTest, TimeoutAndShutdownErrorBodiesAreByteExact)
{
    // 504: the handler keeps the responder and never answers; the route's backstop is one second.
    {
        const auto path = uniqueSocketPath("ch_504");
        Parking parking;
        RouteOptions options = liveness();
        options.responseTimeoutSec = 1;

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Get, "/c", parking.handler(false), options);
        server->start(configFor(path));
        ReleaseGuard guard {parking};

        EXPECT_TRUE(
            isLibraryError(roundTrip(path, baseRequest(), READ_TIMEOUT), 504, "Handler did not respond in time"))
            << "504";
        EXPECT_EQ(1, parking.enteredCount()) << "504: the request never reached its handler";
    }

    // 503 shutdown: a connection still reading its head when stopAccepting() is called.
    {
        const auto path = uniqueSocketPath("ch_shd");
        std::atomic<int> invocations {0};
        auto config = configFor(path);
        config.headerTimeoutSec = 30; // longer than READ_TIMEOUT: only the shutdown answer can end the read

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Get, "/c", countingJsonHandler(invocations), liveness());
        server->start(config);

        UnixClient client;
        ASSERT_TRUE(client.connect(path));
        ASSERT_TRUE(client.writeAll(BASE_REQUEST_HEAD));
        ASSERT_TRUE(waitUntil([&] { return server->diagnostics().liveSessions == 1; })) << "no session was opened";
        server->stopAccepting();

        EXPECT_TRUE(isLibraryError(client.readUntilEof(READ_TIMEOUT), 503, "Server is shutting down"))
            << "503 shutdown";
        EXPECT_EQ(0, invocations.load()) << "503 shutdown: no handler may run";
    }

    // 503 Control session cap: the Control class admits one session; A holds it deferred, B is refused.
    {
        const auto path = uniqueSocketPath("ch_ctl");
        Parking parking;
        RouteOptions options {RouteClass::Control}; // route cap 0: the class cap is the one exercised
        auto config = configFor(path);
        config.controlPolicy.maxSessions = 1;

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Get, "/c", parking.handler(false), options);
        server->start(config);
        ReleaseGuard guard {parking};

        UnixClient first;
        ASSERT_TRUE(first.connect(path));
        ASSERT_TRUE(first.writeAll(baseRequest()));
        ASSERT_TRUE(parking.waitForEntries(1)) << "A never reached its handler";

        EXPECT_TRUE(isLibraryError(roundTrip(path, baseRequest(), READ_TIMEOUT), 503, "Control session limit reached"))
            << "503 control";
        EXPECT_EQ(1, parking.enteredCount()) << "503 control: B reached the handler";

        guard.release();
        const auto read = first.readUntilEof(READ_TIMEOUT);
        ASSERT_TRUE(endedOnEof(read));
        EXPECT_EQ("HTTP/1.1 200 OK", parseResponse(read.bytes).statusLine) << read.bytes;
    }

    // 400: answerBodyTimeout on, the head declares a body that never arrives.
    {
        const auto path = uniqueSocketPath("ch_bto");
        std::atomic<int> invocations {0};
        auto config = configFor(path);
        config.answerBodyTimeout = true;
        config.bodyTimeoutSec = 1;

        auto server = makeUdsHttpServer();
        server->addRoute(Method::Post, "/p", countingJsonHandler(invocations));
        server->start(config);

        EXPECT_TRUE(
            isLibraryError(roundTrip(path, "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 16\r\n\r\n", READ_TIMEOUT),
                           400,
                           "Request body not received in time"))
            << "400 body timeout";
        EXPECT_EQ(0, invocations.load()) << "400 body timeout: no handler may run";
    }
}
