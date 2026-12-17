/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_WIRE_TLS_CLIENT_HPP
#define _REMOTED_TEST_WIRE_TLS_CLIENT_HPP

// A TLS client for the wire-level tests of the agent listener: what sendRawOverTls() in
// testTlsServer.hpp cannot tell, this one keeps.
//
//  - Why the connection ended, from BOTH directions: the bytes each side moved, the first error each
//    side saw, the operation it surfaced in, and the TLS alert behind it. A close_notify, a TCP FIN
//    without one, a reset, a refused handshake and an alert after a completed handshake are all
//    different answers.
//  - A deadline per operation that does NOT close the socket: a read that times out stays pending and
//    the next call continues it, so a test can observe a window of silence and then keep reading the
//    same connection.
//  - Responses delimited by their own framing (Content-Length, chunked, or until a clean TLS close), so
//    two responses that arrive back to back are never merged and the TLS buffer survives between them.
//    A body without a length ends only at the peer's close_notify: cut by a reset, a truncation, an
//    alert or a local abort, it is incomplete.
//
// Single-threaded by construction: every operation drives the client's own io_context from the
// calling thread, so nothing here needs a lock.

#include "ca_bundle/ca_bundle.hpp"
#include "testCertificates.hpp"
#include "testTlsServer.hpp"

#include <asio/connect.hpp>
#include <asio/io_context.hpp>
#include <asio/ip/tcp.hpp>
#include <asio/ssl.hpp>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/ssl.h>

#include <poll.h>
#include <pthread.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace remoted::test::wire
{
    using SteadyClock = std::chrono::steady_clock;
    using WallClock = std::chrono::system_clock;
    using Millis = std::chrono::milliseconds;

    /// Why a connection ended, as the client saw it.
    enum class EndCause
    {
        None,                ///< Still open.
        CloseNotify,         ///< The peer sent close_notify, then closed.
        Truncated,           ///< TCP FIN without close_notify.
        Reset,               ///< A reset (ECONNRESET or EPIPE) in any operation.
        HandshakeFailed,     ///< The TLS handshake did not complete (see the alert).
        AlertAfterHandshake, ///< A fatal alert arrived after the local handshake completed.
        ClientClosed,        ///< The client itself closed or aborted (a recorded local action).
        Other,               ///< Anything else (see the direction records).
    };

    inline const char* toString(EndCause cause)
    {
        switch (cause)
        {
            case EndCause::None: return "None";
            case EndCause::CloseNotify: return "CloseNotify";
            case EndCause::Truncated: return "Truncated";
            case EndCause::Reset: return "Reset";
            case EndCause::HandshakeFailed: return "HandshakeFailed";
            case EndCause::AlertAfterHandshake: return "AlertAfterHandshake";
            case EndCause::ClientClosed: return "ClientClosed";
            case EndCause::Other: return "Other";
        }
        return "Other";
    }

    /// The client operation an error surfaced in.
    enum class Operation
    {
        None,
        Connect,
        Handshake,
        Read,
        Write,
        Shutdown,
    };

    inline const char* toString(Operation operation)
    {
        switch (operation)
        {
            case Operation::None: return "none";
            case Operation::Connect: return "connect";
            case Operation::Handshake: return "handshake";
            case Operation::Read: return "read";
            case Operation::Write: return "write";
            case Operation::Shutdown: return "shutdown";
        }
        return "none";
    }

    /// What one direction of the connection did: bytes moved and the FIRST error it saw.
    struct DirectionRecord
    {
        std::size_t bytes {0};
        asio::error_code error;
        Operation operation {Operation::None};
        /// TLS alert description behind the error (RFC 8446 §6), or -1 when the error is not a received alert.
        int alert {-1};
        SteadyClock::time_point errorAt {};

        std::string describe() const
        {
            std::string out = std::to_string(bytes) + "B";
            if (error)
            {
                out += " " + std::string(toString(operation)) + ":" + error.category().name() + ":" +
                       std::to_string(error.value()) + "(" + error.message() + ")";
            }
            if (alert >= 0)
            {
                out += " alert=" + std::to_string(alert) + "(" + SSL_alert_desc_string_long(alert) + ")";
            }
            return out;
        }
    };

    /// How a response delimits its body.
    enum class Framing
    {
        ContentLength,
        Chunked,
        UntilClose,
    };

    inline const char* toString(Framing framing)
    {
        switch (framing)
        {
            case Framing::ContentLength: return "content-length";
            case Framing::Chunked: return "chunked";
            case Framing::UntilClose: return "until-close";
        }
        return "until-close";
    }

    /// One HTTP response exactly as it came off the wire.
    struct WireResponse
    {
        std::string raw;        ///< Every byte of the response, head and body, framing included.
        std::string statusLine; ///< Without its CRLF.
        /// Header fields in their order and spelling; the value without the optional whitespace around it.
        std::vector<std::pair<std::string, std::string>> headers;
        Framing framing {Framing::UntilClose};
        std::string body;                    ///< The payload (a chunked body de-chunked).
        std::vector<std::size_t> chunkSizes; ///< Chunked only: the size of each data chunk, in order.
        WallClock::time_point completedAtWall {};
        SteadyClock::time_point completedAt {};

        /// Every value of @p name (case-insensitive), in order.
        std::vector<std::string> values(std::string_view name) const
        {
            std::vector<std::string> out;
            for (const auto& [field, value] : headers)
            {
                if (field.size() == name.size() &&
                    std::equal(field.begin(),
                               field.end(),
                               name.begin(),
                               [](char a, char b) { return std::tolower(a) == std::tolower(b); }))
                {
                    out.push_back(value);
                }
            }
            return out;
        }

        /// The status code from the status line, or -1.
        int status() const
        {
            const auto space = statusLine.find(' ');
            if (space == std::string::npos || space + 4 > statusLine.size())
            {
                return -1;
            }
            try
            {
                return std::stoi(statusLine.substr(space + 1, 3));
            }
            catch (const std::exception&)
            {
                return -1;
            }
        }
    };

    enum class ReadStatus
    {
        Complete,     ///< A whole, framed response.
        Incomplete,   ///< Part of a response, then the transport ended: a failure, never a TransportEnd.
        TransportEnd, ///< The transport ended before any byte of a response.
        Timeout,      ///< The deadline passed with the read still pending (the socket stays open).
    };

    inline const char* toString(ReadStatus status)
    {
        switch (status)
        {
            case ReadStatus::Complete: return "Complete";
            case ReadStatus::Incomplete: return "Incomplete";
            case ReadStatus::TransportEnd: return "TransportEnd";
            case ReadStatus::Timeout: return "Timeout";
        }
        return "Timeout";
    }

    struct ReadOutcome
    {
        ReadStatus status {ReadStatus::Timeout};
        std::optional<WireResponse> response;
        std::string partial; ///< Unconsumed bytes when there is no complete response.
    };

    namespace detail
    {
        inline std::string trimOws(std::string_view text)
        {
            const auto first = text.find_first_not_of(" \t");
            if (first == std::string_view::npos)
            {
                return {};
            }
            const auto last = text.find_last_not_of(" \t");
            return std::string(text.substr(first, last - first + 1));
        }

        inline bool icontains(std::string_view haystack, std::string_view needle)
        {
            std::string h(haystack);
            std::string n(needle);
            std::transform(h.begin(), h.end(), h.begin(), [](unsigned char c) { return std::tolower(c); });
            std::transform(n.begin(), n.end(), n.begin(), [](unsigned char c) { return std::tolower(c); });
            return h.find(n) != std::string::npos;
        }

        /**
         * @brief Parses a chunk-size token: one or more hexadecimal digits and nothing else, without
         *        overflowing a size_t.
         *
         * @return false for an empty token, any other character, or a value that does not fit.
         */
        inline bool parseChunkSize(std::string_view token, std::size_t& size)
        {
            if (token.empty())
            {
                return false;
            }
            std::size_t value = 0;
            for (const char c : token)
            {
                std::size_t digit = 0;
                if (c >= '0' && c <= '9')
                {
                    digit = static_cast<std::size_t>(c - '0');
                }
                else if (c >= 'a' && c <= 'f')
                {
                    digit = static_cast<std::size_t>(c - 'a' + 10);
                }
                else if (c >= 'A' && c <= 'F')
                {
                    digit = static_cast<std::size_t>(c - 'A' + 10);
                }
                else
                {
                    return false;
                }
                if (value > (std::numeric_limits<std::size_t>::max() - digit) / 16)
                {
                    return false;
                }
                value = value * 16 + digit;
            }
            size = value;
            return true;
        }

        enum class ParseStatus
        {
            NeedMore,
            Complete,
            Malformed,
        };

        /**
         * @brief Parses one response at the start of @p data.
         *
         * @param closedCleanly The peer ended the transport with close_notify: an until-close body is
         *        complete at the end of the data. Any other end leaves it incomplete (NeedMore).
         * @param consumed Set to the response's length when Complete.
         */
        inline ParseStatus
        parseResponse(std::string_view data, bool closedCleanly, WireResponse& out, std::size_t& consumed)
        {
            const auto headEnd = data.find("\r\n\r\n");
            if (headEnd == std::string_view::npos)
            {
                return ParseStatus::NeedMore;
            }
            const std::string_view head = data.substr(0, headEnd);
            const auto firstLineEnd = head.find("\r\n");
            out = WireResponse {};
            out.statusLine = std::string(head.substr(0, firstLineEnd));
            if (out.statusLine.rfind("HTTP/", 0) != 0)
            {
                return ParseStatus::Malformed;
            }
            std::size_t pos = firstLineEnd == std::string_view::npos ? head.size() : firstLineEnd + 2;
            while (pos < head.size())
            {
                auto lineEnd = head.find("\r\n", pos);
                if (lineEnd == std::string_view::npos)
                {
                    lineEnd = head.size();
                }
                const auto line = head.substr(pos, lineEnd - pos);
                const auto colon = line.find(':');
                if (colon == std::string_view::npos)
                {
                    return ParseStatus::Malformed;
                }
                out.headers.emplace_back(std::string(line.substr(0, colon)), trimOws(line.substr(colon + 1)));
                pos = lineEnd + 2;
            }

            const std::size_t bodyStart = headEnd + 4;
            const int status = out.status();
            const bool noBody = (status >= 100 && status < 200) || status == 204 || status == 304;

            bool chunked = false;
            for (const auto& value : out.values("Transfer-Encoding"))
            {
                chunked = chunked || icontains(value, "chunked");
            }
            const auto lengths = out.values("Content-Length");

            if (noBody)
            {
                out.framing = Framing::ContentLength;
                consumed = bodyStart;
            }
            else if (chunked)
            {
                out.framing = Framing::Chunked;
                std::size_t index = bodyStart;
                while (true)
                {
                    const auto lineEnd = data.find("\r\n", index);
                    if (lineEnd == std::string_view::npos)
                    {
                        return ParseStatus::NeedMore;
                    }
                    auto sizeText = data.substr(index, lineEnd - index);
                    if (const auto semicolon = sizeText.find(';'); semicolon != std::string_view::npos)
                    {
                        sizeText = sizeText.substr(0, semicolon);
                    }
                    // The whole token must be the size: a valid prefix followed by anything else is a
                    // malformed response, not a size.
                    std::size_t chunkSize = 0;
                    if (!parseChunkSize(sizeText, chunkSize))
                    {
                        return ParseStatus::Malformed;
                    }
                    if (chunkSize == 0)
                    {
                        // The trailer section: header lines up to an empty one.
                        std::size_t trailer = lineEnd + 2;
                        while (true)
                        {
                            const auto trailerEnd = data.find("\r\n", trailer);
                            if (trailerEnd == std::string_view::npos)
                            {
                                return ParseStatus::NeedMore;
                            }
                            if (trailerEnd == trailer)
                            {
                                consumed = trailerEnd + 2;
                                break;
                            }
                            trailer = trailerEnd + 2;
                        }
                        break;
                    }
                    const auto dataStart = lineEnd + 2;
                    // dataStart <= data.size() here; compared by subtraction so a huge size cannot wrap.
                    const auto available = data.size() - dataStart;
                    if (chunkSize > available || available - chunkSize < 2)
                    {
                        return ParseStatus::NeedMore;
                    }
                    if (data.substr(dataStart + chunkSize, 2) != "\r\n")
                    {
                        return ParseStatus::Malformed;
                    }
                    out.body.append(data.substr(dataStart, chunkSize));
                    out.chunkSizes.push_back(chunkSize);
                    index = dataStart + chunkSize + 2;
                }
            }
            else if (!lengths.empty())
            {
                out.framing = Framing::ContentLength;
                // Decimal digits and nothing else: a value with a trailing character is not a length.
                const std::string& lengthText = lengths.front();
                if (lengthText.empty() || lengthText.size() > 18 ||
                    lengthText.find_first_not_of("0123456789") != std::string::npos)
                {
                    return ParseStatus::Malformed;
                }
                const auto length = static_cast<std::size_t>(std::stoull(lengthText));
                if (length > data.size() - bodyStart)
                {
                    return ParseStatus::NeedMore;
                }
                out.body = std::string(data.substr(bodyStart, length));
                consumed = bodyStart + length;
            }
            else
            {
                out.framing = Framing::UntilClose;
                if (!closedCleanly)
                {
                    return ParseStatus::NeedMore;
                }
                out.body = std::string(data.substr(bodyStart));
                consumed = data.size();
            }

            out.raw = std::string(data.substr(0, consumed));
            return ParseStatus::Complete;
        }

        /// The TLS alert description behind an OpenSSL error code, or -1 when it is not a received alert.
        inline int alertOf(const asio::error_code& ec)
        {
            if (!ec || ec.category() != asio::error::get_ssl_category())
            {
                return -1;
            }
            const int reason = ERR_GET_REASON(static_cast<unsigned long>(static_cast<unsigned int>(ec.value())));
            if (reason >= SSL_AD_REASON_OFFSET && reason < SSL_AD_REASON_OFFSET + 256)
            {
                return reason - SSL_AD_REASON_OFFSET;
            }
            return -1;
        }

        inline bool isReset(const asio::error_code& ec)
        {
            return ec == asio::error::connection_reset || ec == asio::error::broken_pipe;
        }

        /**
         * @brief While it lives, a write on the calling thread to a peer that is gone fails with EPIPE
         *        instead of raising SIGPIPE.
         *
         * SIGPIPE is blocked for this thread only (other threads keep their own mask); a SIGPIPE the
         * thread raised meanwhile is consumed before the previous mask is restored. One that was
         * already pending on entry is left alone.
         */
        class SigpipeSuppressor
        {
        public:
            SigpipeSuppressor()
            {
                sigemptyset(&m_pipe);
                sigaddset(&m_pipe, SIGPIPE);
                sigset_t pending;
                sigemptyset(&pending);
                m_wasPending = sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1;
                m_blocked = pthread_sigmask(SIG_BLOCK, &m_pipe, &m_previous) == 0;
            }

            ~SigpipeSuppressor()
            {
                if (!m_blocked)
                {
                    return;
                }
                const int savedErrno = errno;
                if (!m_wasPending)
                {
                    sigset_t pending;
                    sigemptyset(&pending);
                    if (sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1)
                    {
                        const timespec zero {0, 0};
                        while (sigtimedwait(&m_pipe, nullptr, &zero) == -1 && errno == EINTR)
                        {
                        }
                    }
                }
                pthread_sigmask(SIG_SETMASK, &m_previous, nullptr);
                errno = savedErrno;
            }

            SigpipeSuppressor(const SigpipeSuppressor&) = delete;
            SigpipeSuppressor& operator=(const SigpipeSuppressor&) = delete;

        private:
            sigset_t m_pipe {};
            sigset_t m_previous {};
            bool m_wasPending {false};
            bool m_blocked {false};
        };
    } // namespace detail

    class WireTlsClient
    {
    public:
        struct Options
        {
            std::string host {"127.0.0.1"};
            /// Highest TLS version offered (e.g. TLS1_2_VERSION); empty leaves the library default.
            std::optional<int> maxTlsVersion;
            /// ALPN protocols offered, in order; empty offers none.
            std::vector<std::string> alpn;
            /// Client certificate chain and key (PEM paths); empty presents none.
            std::string certificatePath;
            std::string privateKeyPath;
            /// SO_SNDBUF for the socket; 0 leaves the kernel default.
            int sendBufferSize {0};
        };

        explicit WireTlsClient(std::uint16_t port)
            : WireTlsClient(port, Options {})
        {
        }

        WireTlsClient(std::uint16_t port, Options options)
            : m_port {port}
            , m_options {std::move(options)}
            , m_context {makeContext(m_options)}
            , m_stream {m_io, m_context}
        {
        }

        WireTlsClient(const WireTlsClient&) = delete;
        WireTlsClient& operator=(const WireTlsClient&) = delete;

        ~WireTlsClient()
        {
            // Whatever is still pending completes with operation_aborted against a closed socket, and is
            // drained here so no handler outlives the members it touches.
            asio::error_code ignored;
            m_stream.lowest_layer().close(ignored);
            m_io.restart();
            m_io.run_for(Millis {500});
        }

        /**
         * @brief TCP connect plus TLS handshake. On success the read side is armed at once and stays
         *        armed, so nothing the server sends is missed while the test is busy elsewhere.
         *
         * @return true when the handshake completed. On false, endCause() says why.
         */
        bool connect(Millis timeout = Millis {5000})
        {
            const auto deadline = SteadyClock::now() + timeout;
            asio::ip::tcp::resolver resolver {m_io};
            asio::error_code ec;
            const auto endpoints = resolver.resolve(m_options.host, std::to_string(m_port), ec);
            if (ec)
            {
                record(m_read, ec, Operation::Connect);
                m_readEnded = true;
                return false;
            }

            // Completion state is shared with the handler, not borrowed from this frame: a handler still
            // pending at the deadline runs later (at the latest in the destructor's drain).
            auto connectState = std::make_shared<std::pair<bool, asio::error_code>>(false, asio::error_code {});
            asio::async_connect(m_stream.lowest_layer(),
                                endpoints,
                                [connectState](const asio::error_code& error, const asio::ip::tcp::endpoint&)
                                {
                                    connectState->first = true;
                                    connectState->second = error;
                                });
            if (!runUntil([&] { return connectState->first; }, deadline) || connectState->second)
            {
                record(m_read, connectState->first ? connectState->second : asio::error::timed_out, Operation::Connect);
                m_readEnded = true;
                return false;
            }
            if (m_options.sendBufferSize > 0)
            {
                m_stream.lowest_layer().set_option(asio::socket_base::send_buffer_size(m_options.sendBufferSize), ec);
            }

            if (!m_options.alpn.empty())
            {
                std::string wire;
                for (const auto& protocol : m_options.alpn)
                {
                    wire.push_back(static_cast<char>(protocol.size()));
                    wire += protocol;
                }
                // 0 is success. A list that was not set must not pass for "no protocol selected".
                if (SSL_set_alpn_protos(m_stream.native_handle(),
                                        reinterpret_cast<const unsigned char*>(wire.data()),
                                        static_cast<unsigned int>(wire.size())) != 0)
                {
                    const auto openssl = ERR_get_error();
                    record(m_read,
                           openssl != 0 ? asio::error_code(static_cast<int>(openssl), asio::error::get_ssl_category())
                                        : asio::error::invalid_argument,
                           Operation::Handshake);
                    return false;
                }
            }

            auto handshakeState = std::make_shared<std::pair<bool, asio::error_code>>(false, asio::error_code {});
            m_stream.async_handshake(asio::ssl::stream_base::client,
                                     [handshakeState](const asio::error_code& error)
                                     {
                                         handshakeState->first = true;
                                         handshakeState->second = error;
                                     });
            if (!runUntil([&] { return handshakeState->first; }, deadline))
            {
                // Still pending at the deadline: the handshake never finished.
                m_handshakeFailed = true;
                record(m_read, asio::error::timed_out, Operation::Handshake);
                return false;
            }
            if (handshakeState->second)
            {
                m_handshakeFailed = true;
                record(m_read, handshakeState->second, Operation::Handshake);
                m_readEnded = true;
                return false;
            }

            m_handshakeDone = true;
            m_handshakeDoneAt = SteadyClock::now();
            const unsigned char* selected = nullptr;
            unsigned int selectedLength = 0;
            SSL_get0_alpn_selected(m_stream.native_handle(), &selected, &selectedLength);
            m_selectedAlpn = selected != nullptr ? std::string(reinterpret_cast<const char*>(selected), selectedLength)
                                                 : std::string {};
            armRead();
            return true;
        }

        /// The TLS milestone of a connection: the protocol the server selected by ALPN ("" for none).
        const std::string& selectedAlpn() const
        {
            return m_selectedAlpn;
        }

        SteadyClock::time_point handshakeDoneAt() const
        {
            return m_handshakeDoneAt;
        }

        /**
         * @brief Writes @p bytes in ONE write operation and waits for it, within @p timeout.
         *
         * A failure does not abort anything: the error is recorded for the write direction and the read
         * side keeps draining, so whatever the server answered before closing is still read.
         *
         * @return true when every byte was accepted by the transport; false as well, at once, when an
         *         earlier write is still pending (see writeRefusal()).
         */
        bool write(std::string_view bytes, Millis timeout = Millis {5000})
        {
            if (!beginWrite(std::string(bytes)))
            {
                return false;
            }
            const auto deadline = SteadyClock::now() + timeout;
            runUntil([this] { return !m_writePending; }, deadline);
            return !m_writePending && !m_write.error;
        }

        /// Writes each piece as its own write operation, in order. Stops at the first failure.
        bool writePieces(const std::vector<std::string>& pieces, Millis timeout = Millis {5000})
        {
            for (const auto& piece : pieces)
            {
                if (!write(piece, timeout))
                {
                    return false;
                }
            }
            return true;
        }

        /**
         * @brief Starts writing @p bytes without waiting: the write advances whenever the client's
         *        io_context runs. Used to keep a write pending while the server stops reading.
         *
         * A write still pending (one that timed out included) owns the outgoing buffer until its
         * operation completes: a new one is refused without touching the buffer, its offset or any
         * counter, and the cause is kept in writeRefusal().
         *
         * @param repeat Write @p bytes this many times in a row (one buffer, many records).
         * @return false when the write was refused.
         */
        [[nodiscard]] bool beginWrite(std::string bytes, std::size_t repeat = 1)
        {
            if (m_writePending)
            {
                m_writeRefusal = "an earlier write is still pending (" + std::to_string(m_outgoingOffset) + " of " +
                                 std::to_string(m_outgoing.size()) + " bytes of its current pass written)";
                return false;
            }
            m_writeRefusal.clear();
            m_outgoing = std::move(bytes);
            m_outgoingRepeats = repeat;
            m_outgoingOffset = 0;
            if (!m_writeEnded && !m_outgoing.empty() && repeat > 0)
            {
                m_writePending = true;
                writeNext();
            }
            return true;
        }

        bool writePending() const
        {
            return m_writePending;
        }

        /// Why the last beginWrite() or write() was refused; empty when it was not.
        const std::string& writeRefusal() const
        {
            return m_writeRefusal;
        }

        /// Bytes the transport has accepted from the client so far.
        std::size_t writtenBytes() const
        {
            return m_write.bytes;
        }

        /**
         * @brief Waits until the pending write stops advancing: no byte accepted for @p quiet while a
         *        write is still outstanding -- the transport's buffers are full.
         *
         * The quiet interval is measured by running the io_context against a deadline, so it is a
         * predicate with a time bound, not a blind sleep: the wait ends early on any progress.
         *
         * @return true once stalled for a whole @p quiet; false when the write finished or failed, or
         *         when @p timeout passes first -- a quiet interval the deadline would cut short is never
         *         taken for a stall.
         */
        bool awaitWriteStall(Millis quiet, Millis timeout)
        {
            const auto deadline = SteadyClock::now() + timeout;
            while (true)
            {
                if (!m_writePending)
                {
                    return false;
                }
                const auto before = m_write.bytes;
                const auto quietEnd = SteadyClock::now() + quiet;
                if (quietEnd > deadline)
                {
                    return false;
                }
                runUntil([&] { return m_write.bytes != before || !m_writePending; }, quietEnd);
                if (m_writePending && m_write.bytes == before && SteadyClock::now() >= quietEnd)
                {
                    return true;
                }
            }
        }

        /// Waits for the pending write to finish or fail; true once nothing is pending.
        bool awaitWriteSettled(Millis timeout)
        {
            runUntil([this] { return !m_writePending; }, SteadyClock::now() + timeout);
            return !m_writePending;
        }

        /**
         * @brief Reads the next whole response, delimited by its framing.
         *
         * Bytes after it stay buffered for the next call. A timeout leaves the read pending. A body
         * without a length is complete only once the peer's close_notify ended the transport; any other
         * end makes it Incomplete.
         */
        ReadOutcome readResponse(Millis timeout = Millis {5000})
        {
            const auto deadline = SteadyClock::now() + timeout;
            ReadOutcome outcome;
            while (true)
            {
                WireResponse response;
                std::size_t consumed = 0;
                const std::string_view pending {m_rx.data() + m_consumed, m_rx.size() - m_consumed};
                const auto parsed = detail::parseResponse(pending, endedByCloseNotify(), response, consumed);
                if (parsed == detail::ParseStatus::Complete)
                {
                    response.completedAt = m_lastByteAt;
                    response.completedAtWall = m_lastByteWall;
                    m_consumed += consumed;
                    outcome.status = ReadStatus::Complete;
                    outcome.response = std::move(response);
                    return outcome;
                }
                if (parsed == detail::ParseStatus::Malformed || m_readEnded)
                {
                    outcome.partial = std::string(pending);
                    outcome.status = pending.empty() ? ReadStatus::TransportEnd : ReadStatus::Incomplete;
                    if (parsed == detail::ParseStatus::Malformed)
                    {
                        outcome.status = ReadStatus::Incomplete;
                    }
                    return outcome;
                }
                const auto before = m_rx.size();
                if (!runUntil([&] { return m_rx.size() != before || m_readEnded; }, deadline))
                {
                    outcome.partial = std::string(m_rx.data() + m_consumed, m_rx.size() - m_consumed);
                    outcome.status = ReadStatus::Timeout;
                    return outcome;
                }
            }
        }

        /**
         * @brief Silence: no byte and no end of the transport during @p window, with the read still
         *        pending when it closes. Says nothing about what happens after the window.
         *
         * Bytes already received and not yet read are not silence: with any at entry this is false at
         * once.
         */
        bool silentFor(Millis window)
        {
            if (m_rx.size() != m_consumed)
            {
                return false;
            }
            const auto before = m_rx.size();
            const bool endedBefore = m_readEnded;
            runUntil([&] { return m_rx.size() != before || m_readEnded; }, SteadyClock::now() + window);
            return !endedBefore && m_rx.size() == before && !m_readEnded && m_readPending;
        }

        /// Waits for the transport to end; true once the read side has ended.
        bool awaitEnd(Millis timeout)
        {
            runUntil([this] { return m_readEnded; }, SteadyClock::now() + timeout);
            return m_readEnded;
        }

        bool ended() const
        {
            return m_readEnded;
        }

        /// Bytes received and not yet consumed by readResponse().
        std::string unread() const
        {
            return std::string(m_rx.data() + m_consumed, m_rx.size() - m_consumed);
        }

        /// Every byte received on the connection.
        const std::string& received() const
        {
            return m_rx;
        }

        bool readPending() const
        {
            return m_readPending;
        }

        SteadyClock::time_point endedAt() const
        {
            return m_read.errorAt;
        }

        const DirectionRecord& readSide() const
        {
            return m_read;
        }

        const DirectionRecord& writeSide() const
        {
            return m_write;
        }

        /**
         * @brief The cause of the end, from both directions, with a fixed precedence: a refused
         *        handshake; then a reset seen in ANY operation (it wins over a truncation); then a local
         *        close; then an alert after the handshake; then close_notify or truncation on read.
         */
        EndCause endCause() const
        {
            if (m_handshakeFailed)
            {
                return EndCause::HandshakeFailed;
            }
            if (detail::isReset(m_read.error) || detail::isReset(m_write.error))
            {
                return EndCause::Reset;
            }
            if (m_localClose)
            {
                return EndCause::ClientClosed;
            }
            if (m_read.alert >= 0 || m_write.alert >= 0)
            {
                return EndCause::AlertAfterHandshake;
            }
            if (m_read.error == asio::error::eof)
            {
                return EndCause::CloseNotify;
            }
            if (m_read.error == asio::ssl::error::stream_truncated)
            {
                return EndCause::Truncated;
            }
            if (!m_read.error && !m_write.error)
            {
                return EndCause::None;
            }
            return EndCause::Other;
        }

        /// The operation the alert after the handshake surfaced in (Operation::None without one).
        Operation alertOperation() const
        {
            if (m_read.alert >= 0)
            {
                return m_read.operation;
            }
            if (m_write.alert >= 0)
            {
                return m_write.operation;
            }
            return Operation::None;
        }

        /// The handshake's alert (HandshakeFailed), or -1.
        int handshakeAlert() const
        {
            return m_handshakeFailed ? m_read.alert : -1;
        }

        /// Closes with a reset (SO_LINGER 0), recorded as a local action. Kept for the client-side
        /// aborts of the scenarios built on this harness next.
        void abort()
        {
            m_localClose = true;
            asio::error_code ignored;
            m_stream.lowest_layer().set_option(asio::socket_base::linger(true, 0), ignored);
            m_stream.lowest_layer().close(ignored);
            m_readEnded = true;
        }

        /**
         * @brief Sends close_notify (bounded by @p timeout), then closes; recorded as a local action.
         *
         * Only the sending half of the TLS shutdown is performed: the peer's close_notify is not waited
         * for. The alert is written straight to the socket (the TLS object's write side is pointed at
         * it), so success means the kernel accepted the whole close_notify record, not that it was
         * merely queued inside the TLS layer.
         *
         * @return true when close_notify was written; false otherwise (no completed handshake, the
         *         transport already ended, a write still pending, a write error, or @p timeout), with
         *         the cause in closeNotifyFailure(). The socket is closed either way.
         */
        bool closeClean(Millis timeout = Millis {1000})
        {
            m_localClose = true;
            m_closeNotifyFailure.clear();
            if (!m_handshakeDone)
            {
                m_closeNotifyFailure = "no completed handshake";
            }
            else if (m_readEnded)
            {
                m_closeNotifyFailure = "the transport had already ended";
            }
            else if (m_writePending)
            {
                // Bytes of that write may still sit in the TLS layer: the alert would overtake them.
                m_closeNotifyFailure = "a write is still pending";
            }
            else
            {
                sendCloseNotify(SteadyClock::now() + timeout);
            }
            asio::error_code ignored;
            m_stream.lowest_layer().shutdown(asio::ip::tcp::socket::shutdown_both, ignored);
            m_stream.lowest_layer().close(ignored);
            m_readEnded = true;
            return m_closeNotifyFailure.empty();
        }

        /// Why the last closeClean() did not write close_notify; empty when it did.
        const std::string& closeNotifyFailure() const
        {
            return m_closeNotifyFailure;
        }

        /**
         * @brief Bytes received and not yet consumed, after running every handler that is ready now:
         *        what the kernel already holds for the connection is read in first. Never blocks.
         */
        std::size_t pollUnread()
        {
            if (m_io.stopped())
            {
                m_io.restart();
            }
            while (m_io.poll() > 0)
            {
            }
            return m_rx.size() - m_consumed;
        }

    private:
        /// Everything an SSL object copies from its context at creation is set here, before the
        /// stream (and so the SSL object) exists.
        static asio::ssl::context makeContext(const Options& options)
        {
            asio::ssl::context context {asio::ssl::context::tls_client};
            context.set_verify_mode(asio::ssl::verify_none);
            if (!options.certificatePath.empty())
            {
                context.use_certificate_chain_file(options.certificatePath);
                context.use_private_key_file(options.privateKeyPath, asio::ssl::context::pem);
            }
            if (options.maxTlsVersion)
            {
                SSL_CTX_set_max_proto_version(context.native_handle(), *options.maxTlsVersion);
            }
            return context;
        }

        /// The read side ended with the peer's close_notify (asio reports it as eof on the TLS stream).
        bool endedByCloseNotify() const
        {
            return m_readEnded && m_read.error == asio::error::eof;
        }

        /// The sending half of the TLS shutdown, written synchronously to the socket. Sets
        /// m_closeNotifyFailure unless the whole close_notify record was accepted by the kernel.
        /// A peer that is already gone makes the write fail with EPIPE, never raise SIGPIPE.
        void sendCloseNotify(SteadyClock::time_point deadline)
        {
            // The socket BIO writes with write(2), which has no MSG_NOSIGNAL.
            const detail::SigpipeSuppressor noSigpipe;
            SSL* ssl = m_stream.native_handle();
            const int fd = m_stream.lowest_layer().native_handle();
            // The stream's own write BIO only reaches the socket through asio's pending operations;
            // a socket BIO on the same descriptor makes SSL_shutdown()'s result the write's result.
            BIO* socketBio = BIO_new_socket(fd, BIO_NOCLOSE);
            if (socketBio == nullptr)
            {
                m_closeNotifyFailure = "cannot create a socket BIO";
                return;
            }
            SSL_set0_wbio(ssl, socketBio);
            while (true)
            {
                ERR_clear_error();
                const int result = SSL_shutdown(ssl);
                if (result >= 0)
                {
                    return; // 0: sent, the peer's not seen yet; 1: both seen
                }
                const int error = SSL_get_error(ssl, result);
                if (error != SSL_ERROR_WANT_WRITE)
                {
                    const auto openssl = ERR_get_error();
                    m_closeNotifyFailure =
                        "SSL_shutdown failed: SSL_get_error=" + std::to_string(error) +
                        (openssl != 0 ? std::string(" ") + ERR_error_string(openssl, nullptr) : std::string {});
                    return;
                }
                const auto left = std::chrono::duration_cast<Millis>(deadline - SteadyClock::now()).count();
                pollfd writable {fd, POLLOUT, 0};
                if (left <= 0 || ::poll(&writable, 1, static_cast<int>(left)) <= 0)
                {
                    m_closeNotifyFailure = "close_notify was not written within the deadline";
                    return;
                }
            }
        }

        void record(DirectionRecord& side, const asio::error_code& ec, Operation operation)
        {
            if (side.error)
            {
                return; // the first error of a direction is the one that explains it
            }
            side.error = ec;
            side.operation = operation;
            side.alert = detail::alertOf(ec);
            side.errorAt = SteadyClock::now();
        }

        void armRead()
        {
            if (m_readPending || m_readEnded)
            {
                return;
            }
            m_readPending = true;
            m_stream.async_read_some(asio::buffer(m_readBuffer),
                                     [this](const asio::error_code& ec, std::size_t n)
                                     {
                                         m_readPending = false;
                                         if (n > 0)
                                         {
                                             m_rx.append(m_readBuffer.data(), n);
                                             m_read.bytes += n;
                                             m_lastByteAt = SteadyClock::now();
                                             m_lastByteWall = WallClock::now();
                                         }
                                         if (ec)
                                         {
                                             if (ec != asio::error::operation_aborted || !m_localClose)
                                             {
                                                 record(m_read, ec, Operation::Read);
                                             }
                                             m_readEnded = true;
                                             return;
                                         }
                                         armRead();
                                     });
        }

        void writeNext()
        {
            const std::string_view remaining {m_outgoing.data() + m_outgoingOffset,
                                              m_outgoing.size() - m_outgoingOffset};
            m_stream.async_write_some(asio::buffer(remaining.data(), remaining.size()),
                                      [this](const asio::error_code& ec, std::size_t n)
                                      {
                                          m_write.bytes += n;
                                          m_outgoingOffset += n;
                                          if (ec)
                                          {
                                              record(m_write, ec, Operation::Write);
                                              m_writeEnded = true;
                                              m_writePending = false;
                                              return;
                                          }
                                          if (m_outgoingOffset == m_outgoing.size())
                                          {
                                              m_outgoingOffset = 0;
                                              if (--m_outgoingRepeats == 0)
                                              {
                                                  m_writePending = false;
                                                  return;
                                              }
                                          }
                                          writeNext();
                                      });
        }

        /// Runs the io_context until @p done holds or @p deadline passes. Pending operations stay
        /// pending at the deadline: nothing is cancelled and the socket stays open.
        template<typename Predicate>
        bool runUntil(Predicate done, SteadyClock::time_point deadline)
        {
            while (!done())
            {
                if (SteadyClock::now() >= deadline)
                {
                    return false;
                }
                if (m_io.stopped())
                {
                    m_io.restart();
                }
                if (m_io.run_one_until(deadline) == 0 && m_io.stopped() && !done())
                {
                    // Nothing outstanding: no event can change the predicate any more.
                    m_io.restart();
                    return false;
                }
            }
            return true;
        }

        std::uint16_t m_port;
        Options m_options;
        asio::io_context m_io;
        asio::ssl::context m_context;
        asio::ssl::stream<asio::ip::tcp::socket> m_stream;

        bool m_handshakeDone {false};
        bool m_handshakeFailed {false};
        bool m_localClose {false};
        SteadyClock::time_point m_handshakeDoneAt {};
        std::string m_selectedAlpn;

        std::vector<char> m_readBuffer = std::vector<char>(64 * 1024);
        bool m_readPending {false};
        bool m_readEnded {false};
        std::string m_rx;
        std::size_t m_consumed {0};
        SteadyClock::time_point m_lastByteAt {};
        WallClock::time_point m_lastByteWall {};

        std::string m_outgoing;
        std::size_t m_outgoingRepeats {0};
        std::size_t m_outgoingOffset {0};
        bool m_writePending {false};
        bool m_writeEnded {false};
        std::string m_writeRefusal;
        std::string m_closeNotifyFailure;

        DirectionRecord m_read;
        DirectionRecord m_write;
    };

    /// The CA publication the shared PKI's CA document is stamped with: the generation every
    /// /control notify of the harness must report.
    constexpr std::int64_t kKnownCaGeneration {1789000000};

    /**
     * @brief TLS material for every wire test, built ONCE per process, in memory (no `openssl` CLI):
     *        a CA, the listener's leaf it signed, and two client certificates it signed -- one whose
     *        subjectAltName lists an address no test connects from, one that lists 127.0.0.1.
     */
    struct WirePki
    {
        std::string directory;
        std::string caCertPath;     ///< The CA alone (client-certificate verification).
        std::string caDocumentPath; ///< The CA stamped with kKnownCaGeneration (what GET /cacerts serves).
        std::string serverCertPath; ///< Leaf, CN=localhost, signed by the CA.
        std::string serverKeyPath;
        std::string clientMismatchCertPath; ///< SAN IP:203.0.113.5.
        std::string clientMismatchKeyPath;
        std::string clientLoopbackCertPath; ///< SAN IP:127.0.0.1.
        std::string clientLoopbackKeyPath;
        bool ok {false};
    };

    namespace detail
    {
        struct WirePkiHolder
        {
            WirePki pki;

            WirePkiHolder()
            {
                char pattern[] = "/tmp/rmt_wire_pki_XXXXXX";
                const char* created = ::mkdtemp(pattern);
                if (created == nullptr)
                {
                    return;
                }
                pki.directory = created;
                try
                {
                    build();
                    pki.ok = true;
                }
                catch (const std::exception&)
                {
                    pki.ok = false;
                }
            }

            ~WirePkiHolder()
            {
                if (!pki.directory.empty())
                {
                    std::error_code ignored;
                    std::filesystem::remove_all(pki.directory, ignored);
                }
            }

            void build()
            {
                const auto path = [this](const char* name)
                {
                    return pki.directory + "/" + name;
                };
                pki.caCertPath = path("ca.pem");
                pki.caDocumentPath = path("ca-document.pem");
                pki.serverCertPath = path("server.pem");
                pki.serverKeyPath = path("server.key");
                pki.clientMismatchCertPath = path("client-mismatch.pem");
                pki.clientMismatchKeyPath = path("client-mismatch.key");
                pki.clientLoopbackCertPath = path("client-loopback.pem");
                pki.clientLoopbackKeyPath = path("client-loopback.key");

                const auto caKey = makeTestKey();
                auto ca =
                    makeCertificate("wire-test-ca", -3600, 86400, caKey.get(), caKey.get(), nullptr, nullptr, true);
                const auto serverKey = makeTestKey();
                const auto server =
                    makeCertificate("localhost", -3600, 86400, serverKey.get(), caKey.get(), ca.get(), nullptr, false);
                const auto mismatchKey = makeTestKey();
                const auto mismatch = makeCertificate(
                    "wire-client", -3600, 86400, mismatchKey.get(), caKey.get(), ca.get(), "IP:203.0.113.5", false);
                const auto loopbackKey = makeTestKey();
                const auto loopback = makeCertificate(
                    "wire-client", -3600, 86400, loopbackKey.get(), caKey.get(), ca.get(), "IP:127.0.0.1", false);

                writePemFile(pki.caCertPath, {ca.get()});
                writePemFile(pki.serverCertPath, {server.get()});
                writePemFile(pki.clientMismatchCertPath, {mismatch.get()});
                writePemFile(pki.clientLoopbackCertPath, {loopback.get()});
                if (!writePemKey(pki.serverKeyPath, serverKey.get()) ||
                    !writePemKey(pki.clientMismatchKeyPath, mismatchKey.get()) ||
                    !writePemKey(pki.clientLoopbackKeyPath, loopbackKey.get()))
                {
                    throw std::runtime_error("cannot write the wire test keys");
                }

                // The document wazuh-manager-certs leaves behind: the block it stamps, then the CA.
                std::vector<ca_bundle::X509Ptr> certificates;
                certificates.push_back(std::move(ca));
                ca_bundle::PublicationBlock block;
                block.publication = kKnownCaGeneration;
                block.contentSha256 = ca_bundle::contentSha256(certificates);
                block.updated = "2026-09-18T00:00:00Z";
                block.writtenBy = "wire-tests";
                std::ofstream out {pki.caDocumentPath, std::ios::binary};
                out << ca_bundle::renderBlock(block) << ca_bundle::serializeCertificates(certificates);
                if (!out)
                {
                    throw std::runtime_error("cannot write the wire test CA document");
                }
            }
        };
    } // namespace detail

    /// The process-wide PKI; `ok` is false only if it could not be built (a test ASSERTs on it).
    inline const WirePki& sharedWirePki()
    {
        static const detail::WirePkiHolder holder;
        return holder.pki;
    }

} // namespace remoted::test::wire

#endif // _REMOTED_TEST_WIRE_TLS_CLIENT_HPP
