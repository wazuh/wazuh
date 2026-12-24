/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "crlEndpoint.hpp"

#include <memory>
#include <string>
#include <utility>

namespace remoted::endpoints::crl
{
    namespace
    {
        // Every 200 names the set it carries by its content digest, the same value the control
        // notify announces as `crl_generation`, so an agent can tell whether it already holds it.
        // The 404 does not come through here and carries no such header.
        remoted::http::HttpResponse pemResponse(std::string pem, std::string digest)
        {
            remoted::http::HttpResponse response;
            response.status = 200;
            response.body = std::move(pem);
            response.headers.emplace_back("Content-Type", PEM_CONTENT_TYPE);
            response.headers.emplace_back(CRL_DIGEST_HEADER, std::move(digest));
            return response;
        }
    } // namespace

    remoted::http::HttpResponse rateLimitedResponse()
    {
        return remoted::http::HttpResponse::json(429, R"({"error":"rate_limited"})");
    }

    remoted::http::RouteHandler makeHandler(std::function<remoted::http::CrlSnapshot()> snapshot,
                                            CrlMetrics metrics,
                                            const remoted::metrics::EndpointHttpMetrics* httpMetrics)
    {
        return [snapshotOf = std::move(snapshot), metrics = std::move(metrics), httpMetrics](
                   std::shared_ptr<const remoted::http::HttpRequest> /*request*/,
                   std::shared_ptr<remoted::http::IHttpResponder> responder)
        {
            // Wrapped once so every answer below lands in remoted.http.crl.responses.* (the WHAT);
            // the counters in `metrics` are the WHY. The request carries nothing this route reads.
            if (httpMetrics != nullptr)
            {
                responder = std::make_shared<remoted::metrics::MeteredResponder>(std::move(responder), *httpMetrics);
            }

            // One snapshot per request. It hands over the drops of every evaluation done since the
            // previous one, so adding them as they come counts each drop once, whatever the answer.
            auto current = snapshotOf ? snapshotOf() : remoted::http::CrlSnapshot {};
            addInvalidDropped(metrics, current.droppedPending);

            if (!current.digest)
            {
                incNotFound(metrics);
                responder->send(remoted::http::HttpResponse::json(404, R"({"error":"not_found"})"));
                return;
            }

            incServed(metrics);
            responder->send(pemResponse(std::move(current.pem), std::move(*current.digest)));
        };
    }

} // namespace remoted::endpoints::crl
