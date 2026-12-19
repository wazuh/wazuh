/*
 * Wazuh shared UDS HTTP server library - unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _WAZUH_UDS_TEST_UDS_TEST_CLIENT_HPP
#define _WAZUH_UDS_TEST_UDS_TEST_CLIENT_HPP

#include <asio.hpp>

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <mutex>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <system_error>
#include <thread>
#include <unistd.h>

namespace wazuh::uds_http::test
{
    using stream_protocol = asio::local::stream_protocol;

    /// A per-test socket path under /tmp. Short on purpose -- sockaddr_un::sun_path is ~107 bytes.
    inline std::string uniqueSocketPath(const char* tag)
    {
        static std::atomic<int> counter {0};
        return "/tmp/iss_" + std::string {tag} + "_" + std::to_string(::getpid()) + "_" +
               std::to_string(counter.fetch_add(1)) + ".sock";
    }

    /// A parsed HTTP response, as far as these tests need to look at one.
    struct Response
    {
        bool connected {false};
        int status {0};
        std::string body;
        std::string raw;

        /// Whether the response carries @p name, spelled exactly as the server writes it.
        bool hasHeader(const std::string& name) const
        {
            return raw.find("\r\n" + name + ":") != std::string::npos;
        }

        /// The value of @p name, or "" when absent.
        std::string header(const std::string& name) const
        {
            const auto at = raw.find("\r\n" + name + ":");
            if (at == std::string::npos)
            {
                return {};
            }
            const auto valueStart = raw.find(':', at) + 1;
            const auto valueEnd = raw.find("\r\n", valueStart);
            auto value = raw.substr(valueStart, valueEnd - valueStart);
            const auto firstNonSpace = value.find_first_not_of(' ');
            return firstNonSpace == std::string::npos ? std::string {} : value.substr(firstNonSpace);
        }
    };

    /**
     * @brief Sends raw bytes to a UDS and reads until EOF.
     *
     * Deliberately hand-rolled rather than reusing remoted's AsioUdsHttpClient: that lives in
     * remoted's private src/ and linking it here would recreate, inside the test target, exactly the
     * cross-module dependency the product must not have -- and would drag RESTinio, fmt and OpenSSL
     * into a binary that needs none of them.
     */
    inline Response sendRaw(const std::string& socketPath,
                            const std::string& bytes,
                            std::chrono::milliseconds timeout = std::chrono::seconds {10})
    {
        Response result;

        asio::io_context ioc;
        stream_protocol::socket socket {ioc};
        std::error_code ec;

        socket.connect(stream_protocol::endpoint {socketPath}, ec);
        if (ec)
        {
            return result;
        }
        result.connected = true;

        asio::write(socket, asio::buffer(bytes), ec);
        if (ec)
        {
            return result;
        }

        // A plain blocking read loop with a deadline enforced by a watchdog thread: simpler than an
        // async state machine, and a test that hangs is worse than one that fails.
        std::atomic_bool done {false};
        std::thread watchdog {[&]
                              {
                                  const auto deadline = std::chrono::steady_clock::now() + timeout;
                                  while (!done.load() && std::chrono::steady_clock::now() < deadline)
                                  {
                                      std::this_thread::sleep_for(std::chrono::milliseconds {5});
                                  }
                                  if (!done.load())
                                  {
                                      std::error_code ignore;
                                      socket.close(ignore);
                                  }
                              }};

        std::array<char, 4096> buffer {};
        for (;;)
        {
            const auto bytesRead = socket.read_some(asio::buffer(buffer), ec);
            if (ec)
            {
                break; // EOF or closed by the watchdog
            }
            result.raw.append(buffer.data(), bytesRead);
        }

        done.store(true);
        watchdog.join();

        if (result.raw.rfind("HTTP/1.1 ", 0) == 0)
        {
            result.status = std::stoi(result.raw.substr(9, 3));
        }
        const auto separator = result.raw.find("\r\n\r\n");
        if (separator != std::string::npos)
        {
            result.body = result.raw.substr(separator + 4);
        }

        return result;
    }

    /// What a peer saw before it sent the body, and everything it saw in total.
    struct HeadThenBodyResult
    {
        bool connected {false};
        std::string beforeBody; ///< Bytes received during the wait after the head.
        std::string raw;        ///< Every byte received until EOF (interim + final response).
    };

    /**
     * @brief Writes @p head, collects what arrives for @p wait, then writes @p body and reads to EOF.
     *
     * This is the exchange of a client that sends `Expect: 100-continue`: the interim response, if
     * any, lands in beforeBody. A reader thread drains the socket the whole time; the main thread
     * only writes.
     */
    inline HeadThenBodyResult sendHeadThenBody(const std::string& socketPath,
                                               const std::string& head,
                                               const std::string& body,
                                               std::chrono::milliseconds wait,
                                               std::chrono::milliseconds timeout = std::chrono::seconds {10})
    {
        HeadThenBodyResult result;

        asio::io_context ioc;
        stream_protocol::socket socket {ioc};
        std::error_code ec;
        socket.connect(stream_protocol::endpoint {socketPath}, ec);
        if (ec)
        {
            return result;
        }
        result.connected = true;

        std::mutex mutex;
        std::string received;
        std::atomic_bool eof {false};
        std::thread reader {[&]
                            {
                                std::array<char, 4096> buffer {};
                                std::error_code readEc;
                                for (;;)
                                {
                                    const auto n = socket.read_some(asio::buffer(buffer), readEc);
                                    if (readEc)
                                    {
                                        break;
                                    }
                                    std::lock_guard lock {mutex};
                                    received.append(buffer.data(), n);
                                }
                                eof.store(true);
                            }};

        asio::write(socket, asio::buffer(head), ec);
        std::this_thread::sleep_for(wait);
        {
            std::lock_guard lock {mutex};
            result.beforeBody = received;
        }
        if (!ec && !body.empty())
        {
            asio::write(socket, asio::buffer(body), ec);
        }

        const auto deadline = std::chrono::steady_clock::now() + timeout;
        while (!eof.load() && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds {5});
        }
        if (!eof.load())
        {
            std::error_code ignore;
            socket.shutdown(stream_protocol::socket::shutdown_both, ignore);
        }
        reader.join();
        result.raw = received;
        return result;
    }

    /// Builds the same bytes remoted's client emits (see its buildRequestHead()).
    inline std::string peerRequest(const std::string& method,
                                   const std::string& path,
                                   const std::string& body,
                                   const std::string& contentType = "application/octet-stream")
    {
        std::string head {method};
        head += ' ';
        head += path;
        head += " HTTP/1.1\r\nHost: localhost\r\n";
        if (!contentType.empty())
        {
            head += "Content-Type: " + contentType + "\r\n";
        }
        head += "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n";
        return head + body;
    }

    /// Why a deadline read stopped.
    enum class ReadEnd
    {
        Eof,     ///< recv() returned 0: the server closed its side after everything was drained.
        Timeout, ///< The absolute deadline passed first.
        Error    ///< poll() or recv() failed; see DeadlineRead::error.
    };

    /// Everything a deadline read collected, and why it stopped.
    struct DeadlineRead
    {
        std::string bytes;
        ReadEnd end {ReadEnd::Error};
        int error {0}; ///< errno of the failing call when end == ReadEnd::Error.
    };

    /**
     * @brief A Unix stream client on a raw descriptor, closed on destruction.
     *
     * Only readUntilEof() is bounded by a deadline; writeAll() uses a blocking send(), which can block
     * and has no deadline of its own.
     *
     * Unlike sendRaw() it keeps the three steps apart (connect, write, read) so a test can connect
     * and read WITHOUT writing, and it reports how the read ended instead of folding a timeout into
     * an EOF.
     */
    class UnixClient
    {
    public:
        UnixClient() = default;
        UnixClient(const UnixClient&) = delete;
        UnixClient& operator=(const UnixClient&) = delete;

        ~UnixClient()
        {
            close();
        }

        /// Connects to @p socketPath; false (with errno preserved) on any failure.
        bool connect(const std::string& socketPath)
        {
            close();
            sockaddr_un address {};
            address.sun_family = AF_UNIX;
            if (socketPath.size() >= sizeof(address.sun_path))
            {
                errno = ENAMETOOLONG;
                return false;
            }
            std::memcpy(address.sun_path, socketPath.c_str(), socketPath.size() + 1);

            m_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            if (m_fd < 0)
            {
                return false;
            }
            if (::connect(m_fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) != 0)
            {
                close();
                return false;
            }
            return true;
        }

        /// Writes every byte of @p bytes, retrying short writes and EINTR. Never raises SIGPIPE. send() may block
        /// and there is no deadline.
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
         * @brief Reads until recv() returns 0, the absolute deadline passes, or a call fails.
         *
         * The deadline is taken once on the monotonic clock and the remaining time is recomputed on
         * every turn, EINTR included, so an interrupted poll never extends the wait. POLLHUP does
         * not end the read on its own: recv() is called until it returns 0, so bytes queued before
         * the hang-up are never lost.
         */
        DeadlineRead readUntilEof(std::chrono::milliseconds timeout)
        {
            DeadlineRead result;
            const auto deadline = std::chrono::steady_clock::now() + timeout;
            std::array<char, 4096> buffer {};

            for (;;)
            {
                const auto remaining =
                    std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
                if (remaining.count() <= 0)
                {
                    result.end = ReadEnd::Timeout;
                    return result;
                }

                pollfd entry {m_fd, POLLIN, 0};
                const auto ready = ::poll(&entry, 1, static_cast<int>(remaining.count()));
                if (ready < 0)
                {
                    if (errno == EINTR)
                    {
                        continue;
                    }
                    result.end = ReadEnd::Error;
                    result.error = errno;
                    return result;
                }
                if (ready == 0)
                {
                    continue; // the next turn sees the deadline passed
                }

                const auto n = ::recv(m_fd, buffer.data(), buffer.size(), MSG_DONTWAIT);
                if (n > 0)
                {
                    result.bytes.append(buffer.data(), static_cast<std::size_t>(n));
                    continue;
                }
                if (n == 0)
                {
                    result.end = ReadEnd::Eof;
                    return result;
                }
                if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                {
                    continue;
                }
                result.end = ReadEnd::Error;
                result.error = errno;
                return result;
            }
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

    /// Connects, writes @p bytes (nothing when empty) and reads to EOF under one deadline.
    inline DeadlineRead roundTrip(const std::string& socketPath,
                                  const std::string& bytes,
                                  std::chrono::milliseconds timeout = std::chrono::seconds {10})
    {
        UnixClient client;
        if (!client.connect(socketPath))
        {
            return DeadlineRead {{}, ReadEnd::Error, errno};
        }
        if (!bytes.empty() && !client.writeAll(bytes))
        {
            return DeadlineRead {{}, ReadEnd::Error, errno};
        }
        return client.readUntilEof(timeout);
    }

} // namespace wazuh::uds_http::test

#endif // _WAZUH_UDS_TEST_UDS_TEST_CLIENT_HPP
