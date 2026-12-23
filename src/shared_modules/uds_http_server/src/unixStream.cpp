/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "unixStream.hpp"

#include "connectionStream.hpp"

#include <asio.hpp>

#include <array>
#include <cstddef>
#include <memory>
#include <system_error>
#include <utility>

namespace wazuh::uds_http::detail
{
    namespace
    {
        class UnixStream final : public IConnectionStream
        {
        public:
            UnixStream(asio::local::stream_protocol::socket&& socket, const SessionStrand& strand)
                : m_strand {strand}
                , m_socket {std::move(socket)}
            {
            }

            void asyncReadSome(asio::mutable_buffer buffer,
                               std::shared_ptr<void> owner,
                               IoCallback callback,
                               void* context) override
            {
                // Bound to the session strand: the accepted socket carries the acceptor's shared
                // strand, so an unbound handler would run there instead.
                m_socket.async_read_some(buffer,
                                         asio::bind_executor(m_strand,
                                                             [owner = std::move(owner), callback, context](
                                                                 const std::error_code& ec, std::size_t bytes)
                                                             { callback(context, ec, bytes); }));
            }

            void asyncWrite(std::array<asio::const_buffer, 2> buffers,
                            std::shared_ptr<void> owner,
                            IoCallback callback,
                            void* context) override
            {
                asio::async_write(m_socket,
                                  buffers,
                                  asio::bind_executor(m_strand,
                                                      [owner = std::move(owner), callback, context](
                                                          const std::error_code& ec, std::size_t bytes)
                                                      { callback(context, ec, bytes); }));
            }

            void close() noexcept override
            {
                std::error_code ignore;
                m_socket.shutdown(asio::local::stream_protocol::socket::shutdown_both, ignore);
                m_socket.close(ignore);
            }

        private:
            SessionStrand m_strand;
            asio::local::stream_protocol::socket m_socket;
        };
    } // namespace

    std::unique_ptr<IConnectionStream> makeUnixStream(asio::local::stream_protocol::socket&& socket,
                                                      const SessionStrand& strand)
    {
        return std::make_unique<UnixStream>(std::move(socket), strand);
    }
} // namespace wazuh::uds_http::detail
