/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _WAZUH_UDS_HTTP_CONNECTION_STREAM_HPP
#define _WAZUH_UDS_HTTP_CONNECTION_STREAM_HPP

#include <asio.hpp>

#include <array>
#include <cstddef>
#include <memory>
#include <system_error>

namespace wazuh::uds_http::detail
{
    /// The strand every handler of one Session runs on.
    using SessionStrand = asio::strand<asio::io_context::executor_type>;

    /**
     * @brief The byte stream of one accepted connection, as the Session sees it.
     *
     * Each completion invokes @p callback with @p context on the session strand the stream was
     * created with, never on the executor of the underlying socket, forwarding the error code and
     * the byte count exactly as the transport reported them. The completion handler owns @p owner
     * from the initiation until the callback returns or the handler is destroyed unrun.
     * Neither asynchronous operation invokes @p callback inside the initiating call, even when the
     * operation could complete at once: the Session initiates on its strand and relies on the
     * initiation returning before the completion runs.
     */
    class IConnectionStream
    {
    public:
        using IoCallback = void (*)(void* context, const std::error_code& ec, std::size_t bytes);

        virtual ~IConnectionStream() = default;

        virtual void
        asyncReadSome(asio::mutable_buffer buffer, std::shared_ptr<void> owner, IoCallback callback, void* context) = 0;

        /// Writes both buffers completely, in order; the second may be empty. They stay the caller's
        /// until the callback runs.
        virtual void asyncWrite(std::array<asio::const_buffer, 2> buffers,
                                std::shared_ptr<void> owner,
                                IoCallback callback,
                                void* context) = 0;

        /// Shuts both directions down and closes, ignoring errors. Synchronous and idempotent.
        virtual void close() noexcept = 0;
    };
} // namespace wazuh::uds_http::detail

#endif // _WAZUH_UDS_HTTP_CONNECTION_STREAM_HPP
