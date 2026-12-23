/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _WAZUH_UDS_HTTP_UNIX_STREAM_HPP
#define _WAZUH_UDS_HTTP_UNIX_STREAM_HPP

#include "connectionStream.hpp"

#include <asio.hpp>

#include <memory>

namespace wazuh::uds_http::detail
{
    /**
     * @brief Wraps an accepted Unix-domain socket as the stream of one Session.
     *
     * Takes ownership of @p socket only if it returns; if it throws, the socket is still the
     * caller's. Every completion is delivered on @p strand.
     */
    std::unique_ptr<IConnectionStream> makeUnixStream(asio::local::stream_protocol::socket&& socket,
                                                      const SessionStrand& strand);
} // namespace wazuh::uds_http::detail

#endif // _WAZUH_UDS_HTTP_UNIX_STREAM_HPP
