/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _WAZUH_UDS_HTTP_WIRE_HPP
#define _WAZUH_UDS_HTTP_WIRE_HPP

#include <uds_http_server/IUdsHttpServer.hpp>

#include <string>

namespace wazuh::uds_http::detail
{
    /// The exact inverse of the peer's buildRequestHead(): Content-Length delimited, Connection: close.
    std::string serializeHead(const wazuh::uds_http::HttpResponse& response, const std::string& serverHeader);

    wazuh::uds_http::HttpResponse errorResponse(int status, const char* message);
} // namespace wazuh::uds_http::detail

#endif // _WAZUH_UDS_HTTP_WIRE_HPP
