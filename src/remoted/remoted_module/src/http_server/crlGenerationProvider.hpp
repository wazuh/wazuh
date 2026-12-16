/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_HTTP_SERVER_CRL_GENERATION_PROVIDER_HPP
#define _REMOTED_HTTP_SERVER_CRL_GENERATION_PROVIDER_HPP

/**
 * @file crlGenerationProvider.hpp
 * @brief The link between the HTTPS listener's CrlSource and the control notify's
 *        `crl_generation` (control::Config::crlGenerationProvider).
 *
 * The facade installs it in one line, with no mailbox and no log:
 * `controlConfig.crlGenerationProvider = remoted::http::makeCrlGenerationProvider(m_httpServer);`
 */

#include "IHttpServer.hpp"

#include <functional>
#include <memory>
#include <optional>
#include <string>

namespace remoted::http
{
    /**
     * @brief The `crl_generation` provider over @p server.
     *
     * On every call: `server.lock()`; a null server (destroyed) yields nullopt; otherwise
     * `crlDescriptor().digest` -- nullopt when no CRL is served or the listener is gone (after
     * stop()), the digest `GET /crl` sends as `Wazuh-CRL-Digest` otherwise (at most
     * CrlSource::kDescriptorRefresh behind it). Never captures a shared_ptr: the provider does not
     * keep the server alive.
     */
    inline std::function<std::optional<std::string>()> makeCrlGenerationProvider(std::weak_ptr<IHttpServer> server)
    {
        return [weak = std::move(server)]() -> std::optional<std::string>
        {
            const auto locked = weak.lock();
            if (!locked)
            {
                return std::nullopt;
            }
            return locked->crlDescriptor().digest;
        };
    }
} // namespace remoted::http

#endif // _REMOTED_HTTP_SERVER_CRL_GENERATION_PROVIDER_HPP
