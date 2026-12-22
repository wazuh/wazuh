/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

// The wire client's own contract (wireTlsClient.hpp), against a minimal asio + OpenSSL server of this
// file whose every move the test scripts: before the agent listener's tests trust what the client says
// about how a connection ended, the client is shown telling each ending apart on a server that ends it
// exactly that way.

#include "wireTlsClient.hpp"

#include <gtest/gtest.h>

#include <asio/ip/tcp.hpp>
#include <asio/ssl.hpp>
#include <asio/write.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

using namespace remoted::test::wire;

namespace
{
    using Stream = asio::ssl::stream<asio::ip::tcp::socket>;

    constexpr auto kResponse = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    constexpr auto kRequest = "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";

    /// A one-shot flag a test thread and the server thread meet on. Every wait has a deadline.
    class Signal
    {
    public:
        void set()
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_set = true;
            }
            m_cv.notify_all();
        }

        bool wait(Millis timeout)
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            return m_cv.wait_for(lock, timeout, [this] { return m_set; });
        }

    private:
        std::mutex m_mutex;
        std::condition_variable m_cv;
        bool m_set {false};
    };

    /// Reads from @p stream until @p count request heads have arrived (or the read fails).
    void readHeads(Stream& stream, int count = 1)
    {
        std::string data;
        char buffer[4096];
        int seen = 0;
        while (seen < count)
        {
            asio::error_code ec;
            const auto n = stream.read_some(asio::buffer(buffer), ec);
            if (ec)
            {
                return;
            }
            data.append(buffer, n);
            seen = 0;
            for (auto pos = data.find("\r\n\r\n"); pos != std::string::npos; pos = data.find("\r\n\r\n", pos + 4))
            {
                ++seen;
            }
        }
    }

    void writeAll(Stream& stream, const std::string& bytes)
    {
        asio::error_code ec;
        asio::write(stream, asio::buffer(bytes), ec);
    }

    int selectHttp11(
        SSL*, const unsigned char** out, unsigned char* outlen, const unsigned char* in, unsigned int inlen, void*)
    {
        static const unsigned char kServerList[] = "\x08http/1.1";
        unsigned char* selected = nullptr;
        if (SSL_select_next_proto(&selected, outlen, kServerList, sizeof(kServerList) - 1, in, inlen) !=
            OPENSSL_NPN_NEGOTIATED)
        {
            return SSL_TLSEXT_ERR_NOACK;
        }
        *out = selected;
        return SSL_TLSEXT_ERR_OK;
    }

    /**
     * @brief A TLS server that accepts ONE connection, completes the handshake and hands the stream to
     *        a scripted behaviour, on a thread of its own.
     *
     * Blocking calls on that thread are unblocked at teardown by shutting the sockets down, so a
     * behaviour that waits for a client that already went away never hangs the test.
     */
    class MiniTlsServer
    {
    public:
        using Configure = std::function<void(asio::ssl::context&)>;
        using Behaviour = std::function<void(Stream&)>;

        MiniTlsServer(Configure configure, Behaviour behaviour, int receiveBufferSize = 0)
            : m_context {asio::ssl::context::tls_server}
            , m_acceptor {m_io}
        {
            const auto& pki = sharedWirePki();
            m_context.use_certificate_chain_file(pki.serverCertPath);
            m_context.use_private_key_file(pki.serverKeyPath, asio::ssl::context::pem);
            if (configure)
            {
                configure(m_context);
            }

            // A free port from the kernel, retried in case another binder takes it in between.
            for (int attempt = 0; attempt < 5 && m_port == 0; ++attempt)
            {
                const auto candidate = remoted::test::findFreePort();
                asio::error_code ec;
                m_acceptor.open(asio::ip::tcp::v4(), ec);
                m_acceptor.set_option(asio::socket_base::reuse_address(true), ec);
                if (receiveBufferSize > 0)
                {
                    // Inherited by the accepted socket, so its window is small from the first segment.
                    m_acceptor.set_option(asio::socket_base::receive_buffer_size(receiveBufferSize), ec);
                }
                m_acceptor.bind({asio::ip::make_address("127.0.0.1"), candidate}, ec);
                if (!ec)
                {
                    m_acceptor.listen(asio::socket_base::max_listen_connections, ec);
                }
                if (ec)
                {
                    asio::error_code ignored;
                    m_acceptor.close(ignored);
                    continue;
                }
                m_port = candidate;
            }

            m_thread = std::thread(
                [this, behaviour = std::move(behaviour)]
                {
                    asio::error_code ec;
                    Stream stream {m_io, m_context};
                    m_acceptor.accept(stream.lowest_layer(), ec);
                    if (ec)
                    {
                        return;
                    }
                    {
                        std::lock_guard<std::mutex> lock {m_socketMutex};
                        m_socket = stream.lowest_layer().native_handle();
                        if (m_stopping)
                        {
                            ::shutdown(m_socket, SHUT_RDWR);
                        }
                    }
                    stream.handshake(asio::ssl::stream_base::server, ec);
                    m_handshakeError = ec;
                    if (!ec)
                    {
                        behaviour(stream);
                    }
                    closeSocket(stream);
                });
        }

        MiniTlsServer(const MiniTlsServer&) = delete;
        MiniTlsServer& operator=(const MiniTlsServer&) = delete;

        ~MiniTlsServer()
        {
            release.set();
            ::shutdown(m_acceptor.native_handle(), SHUT_RDWR);
            {
                std::lock_guard<std::mutex> lock {m_socketMutex};
                m_stopping = true;
                if (m_socket >= 0)
                {
                    ::shutdown(m_socket, SHUT_RDWR);
                }
            }
            m_thread.join();
            asio::error_code ignored;
            m_acceptor.close(ignored);
        }

        std::uint16_t port() const
        {
            return m_port;
        }

        /**
         * @brief Closes the accepted socket -- with a reset (SO_LINGER 0) when @p reset -- under the
         *        lock the teardown's interrupt takes, and forgets its descriptor: the teardown never
         *        shuts down a descriptor number that was closed and may since have been reused.
         *
         * The only way a behaviour closes the socket.
         */
        void closeSocket(Stream& stream, bool reset = false)
        {
            std::lock_guard<std::mutex> lock {m_socketMutex};
            asio::error_code ignored;
            if (reset)
            {
                stream.lowest_layer().set_option(asio::socket_base::linger(true, 0), ignored);
            }
            stream.lowest_layer().close(ignored);
            m_socket = -1;
        }

        /// Set by the test when the behaviour may go on (and at teardown).
        Signal release;

    private:
        asio::io_context m_io;
        asio::ssl::context m_context;
        asio::ip::tcp::acceptor m_acceptor;
        std::uint16_t m_port {0};
        /// The accepted socket's descriptor while it is open, -1 otherwise; published, closed and
        /// read by the teardown only under m_socketMutex, with m_stopping.
        std::mutex m_socketMutex;
        int m_socket {-1};
        bool m_stopping {false};
        asio::error_code m_handshakeError;
        std::thread m_thread;
    };

    /// The descriptor of this process's TCP socket connected to 127.0.0.1:@p port, or -1.
    int connectedSocketTo(std::uint16_t port)
    {
        for (int fd = 0; fd < 4096; ++fd)
        {
            sockaddr_in peer {};
            socklen_t length = sizeof(peer);
            if (::getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &length) == 0 && peer.sin_family == AF_INET &&
                ntohs(peer.sin_port) == port && ntohl(peer.sin_addr.s_addr) == INADDR_LOOPBACK)
            {
                return fd;
            }
        }
        return -1;
    }

    bool sigpipeIsPending()
    {
        sigset_t pending;
        sigemptyset(&pending);
        return ::sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1;
    }

    bool sigpipeIsBlocked()
    {
        sigset_t current;
        sigemptyset(&current);
        return ::pthread_sigmask(SIG_BLOCK, nullptr, &current) == 0 && sigismember(&current, SIGPIPE) == 1;
    }

    void requireTls13(asio::ssl::context& context)
    {
        SSL_CTX_set_min_proto_version(context.native_handle(), TLS1_3_VERSION);
    }

    class WireTlsClientTest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            ASSERT_TRUE(sharedWirePki().ok) << "the shared test PKI could not be built";
        }
    };
} // namespace

TEST_F(WireTlsClientTest, ReportsCloseNotify)
{
    MiniTlsServer server {{},
                          [](Stream& stream)
                          {
                              readHeads(stream);
                              writeAll(stream, kResponse);
                              asio::error_code ignored;
                              stream.shutdown(ignored); // close_notify first; then waits for the peer's
                          }};
    ASSERT_NE(server.port(), 0);

    WireTlsClient client {server.port()};
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(client.write(kRequest));
    const auto outcome = client.readResponse(Millis {5000});
    ASSERT_EQ(outcome.status, ReadStatus::Complete) << toString(outcome.status);
    EXPECT_EQ(outcome.response->raw, kResponse);
    ASSERT_TRUE(client.awaitEnd(Millis {5000}));
    EXPECT_EQ(client.endCause(), EndCause::CloseNotify) << client.readSide().describe();
    EXPECT_EQ(client.received(), kResponse) << "the bytes before the end are intact";
}

TEST_F(WireTlsClientTest, ReportsTruncation)
{
    MiniTlsServer server {{},
                          [&](Stream& stream)
                          {
                              readHeads(stream);
                              writeAll(stream, kResponse);
                              server.closeSocket(stream); // FIN, no alert
                          }};
    ASSERT_NE(server.port(), 0);

    WireTlsClient client {server.port()};
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(client.write(kRequest));
    const auto outcome = client.readResponse(Millis {5000});
    ASSERT_EQ(outcome.status, ReadStatus::Complete) << toString(outcome.status);
    ASSERT_TRUE(client.awaitEnd(Millis {5000}));
    EXPECT_EQ(client.endCause(), EndCause::Truncated) << client.readSide().describe();
    EXPECT_EQ(client.received(), kResponse);
}

TEST_F(WireTlsClientTest, ReportsReset)
{
    MiniTlsServer server {{},
                          [&](Stream& stream)
                          {
                              readHeads(stream);
                              writeAll(stream, kResponse);
                              // Wait for the client's acknowledgement that it read the response, so the
                              // reset can only land after those bytes.
                              char ack[16];
                              asio::error_code ec;
                              stream.read_some(asio::buffer(ack), ec);
                              server.closeSocket(stream, /*reset=*/true);
                          }};
    ASSERT_NE(server.port(), 0);

    WireTlsClient client {server.port()};
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(client.write(kRequest));
    const auto outcome = client.readResponse(Millis {5000});
    ASSERT_EQ(outcome.status, ReadStatus::Complete) << toString(outcome.status);
    ASSERT_TRUE(client.write("ack"));
    ASSERT_TRUE(client.awaitEnd(Millis {5000}));
    EXPECT_EQ(client.endCause(), EndCause::Reset) << client.readSide().describe();
    EXPECT_EQ(client.received(), kResponse);
}

TEST_F(WireTlsClientTest, ReportsTimeoutWithTheConnectionOpen)
{
    MiniTlsServer server {{},
                          [&](Stream& stream)
                          {
                              readHeads(stream);
                              server.release.wait(Millis {10000});
                          }};
    ASSERT_NE(server.port(), 0);

    WireTlsClient client {server.port()};
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(client.write(kRequest));
    const auto started = SteadyClock::now();
    const auto outcome = client.readResponse(Millis {1000});
    const auto elapsed = std::chrono::duration_cast<Millis>(SteadyClock::now() - started);
    EXPECT_EQ(outcome.status, ReadStatus::Timeout) << toString(outcome.status);
    EXPECT_GE(elapsed.count(), 500);
    EXPECT_LE(elapsed.count(), 1500);
    EXPECT_FALSE(client.ended()) << "a timeout must not close the connection";
    EXPECT_TRUE(client.readPending()) << "the read stays pending, to be continued";
    EXPECT_EQ(client.endCause(), EndCause::None);
    server.release.set();
}

TEST_F(WireTlsClientTest, ReportsTheSelectedAlpn)
{
    MiniTlsServer selecting {[](asio::ssl::context& context)
                             { SSL_CTX_set_alpn_select_cb(context.native_handle(), &selectHttp11, nullptr); },
                             [](Stream& stream)
                             {
                                 readHeads(stream);
                                 writeAll(stream, kResponse);
                             }};
    MiniTlsServer silent {{},
                          [](Stream& stream)
                          {
                              readHeads(stream);
                              writeAll(stream, kResponse);
                          }};
    ASSERT_NE(selecting.port(), 0);
    ASSERT_NE(silent.port(), 0);

    WireTlsClient::Options options;
    options.alpn = {"http/1.1"};
    WireTlsClient first {selecting.port(), options};
    ASSERT_TRUE(first.connect());
    EXPECT_EQ(first.selectedAlpn(), "http/1.1");

    WireTlsClient second {silent.port(), options};
    ASSERT_TRUE(second.connect());
    EXPECT_EQ(second.selectedAlpn(), "");
}

TEST_F(WireTlsClientTest, ReportsAHandshakeAlert)
{
    MiniTlsServer server {&requireTls13, [](Stream&) {}};
    ASSERT_NE(server.port(), 0);

    WireTlsClient::Options options;
    options.maxTlsVersion = TLS1_2_VERSION;
    WireTlsClient client {server.port(), options};
    EXPECT_FALSE(client.connect());
    EXPECT_EQ(client.endCause(), EndCause::HandshakeFailed) << client.readSide().describe();
    EXPECT_EQ(client.handshakeAlert(), SSL_AD_PROTOCOL_VERSION) << client.readSide().describe();
}

TEST_F(WireTlsClientTest, ClassifiesACloseWhileTheClientIsStillWriting)
{
    // The server never reads: with its receive window minimal and the client's send buffer small, the
    // client's write fills both and stalls. The server closes only once the client says its write has
    // started and stopped advancing.
    MiniTlsServer server {{},
                          [&](Stream& stream)
                          {
                              server.release.wait(Millis {10000});
                              server.closeSocket(stream);
                          },
                          /*receiveBufferSize=*/1024};
    ASSERT_NE(server.port(), 0);

    WireTlsClient::Options options;
    options.sendBufferSize = 4096;
    WireTlsClient client {server.port(), options};
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(client.beginWrite(std::string(64 * 1024, 'x'), /*repeat=*/4096)) << client.writeRefusal();
    ASSERT_TRUE(client.awaitWriteStall(Millis {300}, Millis {10000}))
        << "the write never stalled; accepted " << client.writtenBytes() << " bytes";
    ASSERT_TRUE(client.writePending()) << "the write must still be pending when the server closes";
    const auto acceptedAtStall = client.writtenBytes();

    // A write still pending (as one whose deadline passed stays) keeps its buffer: a second write is
    // refused at once, with its cause, and touches neither the pending write nor the byte count.
    EXPECT_FALSE(client.write(kRequest, Millis {100})) << "a second write was accepted over a pending one";
    EXPECT_FALSE(client.writeRefusal().empty()) << "the refusal carries no cause";
    EXPECT_FALSE(client.beginWrite(kRequest)) << "a second beginWrite() was accepted over a pending one";
    EXPECT_TRUE(client.writePending()) << "the refused write disturbed the pending one";
    EXPECT_EQ(client.writtenBytes(), acceptedAtStall) << "the refused write moved the byte count";
    EXPECT_FALSE(client.writeSide().error) << "a refusal is not a transport error: " << client.writeSide().describe();
    server.release.set();

    ASSERT_TRUE(client.awaitEnd(Millis {5000})) << "the client hung after the server closed";
    EXPECT_TRUE(client.awaitWriteSettled(Millis {5000})) << "the pending write never completed";
    const auto cause = client.endCause();
    EXPECT_TRUE(cause == EndCause::Truncated || cause == EndCause::Reset)
        << toString(cause) << " read=" << client.readSide().describe() << " write=" << client.writeSide().describe();
    if (detail::isReset(client.writeSide().error))
    {
        EXPECT_EQ(cause, EndCause::Reset) << "a reset seen while writing is never reported as a truncation";
    }
    EXPECT_GE(client.writtenBytes(), acceptedAtStall);
}

TEST_F(WireTlsClientTest, SplitsTwoContiguousResponses)
{
    const std::string chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    const std::string sized = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nworld";
    // A chunk-size token with a valid hexadecimal prefix and a trailing invalid character.
    const std::string badChunkSize = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5z\r\nhello\r\n0\r\n\r\n";
    MiniTlsServer server {{},
                          [&](Stream& stream)
                          {
                              readHeads(stream, 2);
                              writeAll(stream, chunked + sized + badChunkSize); // one write, one record
                              server.release.wait(Millis {10000});
                          }};
    ASSERT_NE(server.port(), 0);

    WireTlsClient client {server.port()};
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(client.write(std::string(kRequest) + kRequest));

    const auto first = client.readResponse(Millis {5000});
    ASSERT_EQ(first.status, ReadStatus::Complete) << toString(first.status);
    EXPECT_EQ(first.response->framing, Framing::Chunked);
    EXPECT_EQ(first.response->body, "hello");
    EXPECT_EQ(first.response->raw, chunked);
    // What is already buffered and unread is never silence.
    EXPECT_FALSE(client.silentFor(Millis {50})) << "unread bytes counted as silence";

    const auto second = client.readResponse(Millis {5000});
    ASSERT_EQ(second.status, ReadStatus::Complete) << toString(second.status);
    EXPECT_EQ(second.response->framing, Framing::ContentLength);
    EXPECT_EQ(second.response->body, "world");
    EXPECT_EQ(second.response->raw, sized);

    // The size must be the whole token: a prefix that parses is not enough.
    const auto third = client.readResponse(Millis {5000});
    EXPECT_EQ(third.status, ReadStatus::Incomplete) << toString(third.status);
    EXPECT_FALSE(third.response.has_value()) << "a malformed chunk size was read as a response";
    EXPECT_EQ(third.partial, badChunkSize);
    server.release.set();
}

TEST_F(WireTlsClientTest, ContinuesAReadAfterASilenceWindow)
{
    MiniTlsServer server {{},
                          [&](Stream& stream)
                          {
                              readHeads(stream);
                              if (server.release.wait(Millis {10000}))
                              {
                                  writeAll(stream, kResponse);
                              }
                          }};
    ASSERT_NE(server.port(), 0);

    WireTlsClient client {server.port()};
    ASSERT_TRUE(client.connect());
    ASSERT_TRUE(client.write(kRequest));
    ASSERT_TRUE(client.silentFor(Millis {500}));
    EXPECT_TRUE(client.readPending());
    EXPECT_FALSE(client.ended());
    server.release.set(); // the client observed the silence: now the server answers

    const auto outcome = client.readResponse(Millis {5000});
    ASSERT_EQ(outcome.status, ReadStatus::Complete) << toString(outcome.status);
    EXPECT_EQ(outcome.response->raw, kResponse);
}

TEST_F(WireTlsClientTest, ReportsAnAlertAfterTheHandshake)
{
    // TLS 1.3: the client finishes its side of the handshake before the server has judged the
    // (missing) client certificate, so the refusal arrives as an alert on the first read after it.
    MiniTlsServer server {[](asio::ssl::context& context)
                          {
                              requireTls13(context);
                              context.load_verify_file(sharedWirePki().caCertPath);
                              context.set_verify_mode(asio::ssl::verify_peer | asio::ssl::verify_fail_if_no_peer_cert);
                          },
                          [](Stream&) {}};
    ASSERT_NE(server.port(), 0);

    WireTlsClient client {server.port()};
    ASSERT_TRUE(client.connect()) << client.readSide().describe();
    const auto outcome = client.readResponse(Millis {5000});
    EXPECT_EQ(outcome.status, ReadStatus::TransportEnd) << toString(outcome.status);
    EXPECT_EQ(client.endCause(), EndCause::AlertAfterHandshake) << client.readSide().describe();
    EXPECT_EQ(client.alertOperation(), Operation::Read);
    EXPECT_EQ(client.readSide().alert, TLS13_AD_CERTIFICATE_REQUIRED) << client.readSide().describe();
}

TEST_F(WireTlsClientTest, AnUntilCloseBodyIsCompleteOnlyAfterCloseNotify)
{
    const std::string head = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";

    // Ended by close_notify: the body runs to the end of the data.
    {
        MiniTlsServer server {{},
                              [&](Stream& stream)
                              {
                                  readHeads(stream);
                                  writeAll(stream, head + "whole body");
                                  asio::error_code ignored;
                                  stream.shutdown(ignored);
                              }};
        ASSERT_NE(server.port(), 0);
        WireTlsClient client {server.port()};
        ASSERT_TRUE(client.connect());
        ASSERT_TRUE(client.write(kRequest));
        const auto outcome = client.readResponse(Millis {5000});
        ASSERT_EQ(outcome.status, ReadStatus::Complete) << toString(outcome.status);
        EXPECT_EQ(outcome.response->framing, Framing::UntilClose);
        EXPECT_EQ(outcome.response->body, "whole body");
        EXPECT_EQ(outcome.response->raw, head + "whole body");
        EXPECT_EQ(client.endCause(), EndCause::CloseNotify) << client.readSide().describe();
    }

    // Cut by a reset after part of the body: never a whole response.
    {
        MiniTlsServer server {{},
                              [&](Stream& stream)
                              {
                                  readHeads(stream);
                                  writeAll(stream, head + "partial");
                                  // The reset only once the client says it holds those bytes.
                                  char ack[16];
                                  asio::error_code ec;
                                  stream.read_some(asio::buffer(ack), ec);
                                  server.closeSocket(stream, /*reset=*/true);
                              }};
        ASSERT_NE(server.port(), 0);
        WireTlsClient client {server.port()};
        ASSERT_TRUE(client.connect());
        ASSERT_TRUE(client.write(kRequest));
        const auto waiting = client.readResponse(Millis {500});
        ASSERT_EQ(waiting.status, ReadStatus::Timeout) << toString(waiting.status);
        ASSERT_EQ(waiting.partial, head + "partial");
        ASSERT_TRUE(client.write("ack"));
        const auto outcome = client.readResponse(Millis {5000});
        EXPECT_EQ(outcome.status, ReadStatus::Incomplete) << toString(outcome.status);
        EXPECT_FALSE(outcome.response.has_value()) << "a body cut by a reset was read as a whole response";
        EXPECT_EQ(outcome.partial, head + "partial");
        EXPECT_EQ(client.endCause(), EndCause::Reset) << client.readSide().describe();
    }

    // Cut by a TCP FIN without close_notify: incomplete as well.
    {
        MiniTlsServer server {{},
                              [&](Stream& stream)
                              {
                                  readHeads(stream);
                                  writeAll(stream, head + "partial");
                                  server.closeSocket(stream);
                              }};
        ASSERT_NE(server.port(), 0);
        WireTlsClient client {server.port()};
        ASSERT_TRUE(client.connect());
        ASSERT_TRUE(client.write(kRequest));
        const auto outcome = client.readResponse(Millis {5000});
        EXPECT_EQ(outcome.status, ReadStatus::Incomplete) << toString(outcome.status);
        EXPECT_EQ(outcome.partial, head + "partial");
        EXPECT_EQ(client.endCause(), EndCause::Truncated) << client.readSide().describe();
    }
}

TEST_F(WireTlsClientTest, CloseCleanAfterAPeerResetFailsWithoutSigpipe)
{
    Signal closed;
    MiniTlsServer server {{},
                          [&](Stream& stream)
                          {
                              server.release.wait(Millis {10000});
                              server.closeSocket(stream, /*reset=*/true);
                              closed.set();
                          }};
    ASSERT_NE(server.port(), 0);
    ASSERT_FALSE(sigpipeIsPending());
    ASSERT_FALSE(sigpipeIsBlocked());

    WireTlsClient client {server.port()};
    ASSERT_TRUE(client.connect());
    const int fd = connectedSocketTo(server.port());
    ASSERT_GE(fd, 0) << "the client's socket was not found";

    // The client's io_context does not run from here on: nothing of the client sees the reset before
    // closeClean() does.
    server.release.set();
    ASSERT_TRUE(closed.wait(Millis {5000}));
    pollfd reset {fd, POLLIN, 0};
    ASSERT_EQ(::poll(&reset, 1, 5000), 1);
    // Collect the reset's error, as a read that ran first would have: the socket is then shut in both
    // directions with no error left, so the next write fails with EPIPE -- the case that raises SIGPIPE.
    int error = 0;
    socklen_t length = sizeof(error);
    ASSERT_EQ(::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length), 0);
    ASSERT_EQ(error, ECONNRESET);

    // Reaching the next line is the point: the close_notify write did not kill the process.
    EXPECT_FALSE(client.closeClean(Millis {1000}));
    EXPECT_FALSE(client.closeNotifyFailure().empty());
    EXPECT_NE(client.closeNotifyFailure().find("SSL_shutdown failed"), std::string::npos)
        << client.closeNotifyFailure();
    EXPECT_FALSE(sigpipeIsPending()) << "a SIGPIPE was left pending";
    EXPECT_FALSE(sigpipeIsBlocked()) << "the thread's signal mask was not restored";
}
