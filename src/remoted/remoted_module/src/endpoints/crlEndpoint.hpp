/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_ENDPOINTS_CRL_ENDPOINT_HPP
#define _REMOTED_ENDPOINTS_CRL_ENDPOINT_HPP

/**
 * @file crlEndpoint.hpp
 * @brief `GET /crl`: hands out the CRLs of `crl.pem` that some certificate of the current CA bundle
 *        signed, re-serialised (remoted::http::CrlSource), with their content digest.
 *
 * Unauthenticated, body-less and exempt from the in-flight byte budget, like `GET /cacerts`.
 *
 * Contract:
 *
 *   - `snapshot.digest` present -> 200, `Content-Type: application/x-pem-file`,
 *     `Wazuh-CRL-Digest: <digest>`, body = `snapshot.pem`. WHY: `remoted.crl.served` +1; WHAT:
 *     `remoted.http.crl.responses.2xx` +1.
 *   - `digest` absent -> 404 `{"error":"not_found"}`, WITHOUT `Wazuh-CRL-Digest`. WHY:
 *     `remoted.crl.not_found` +1; WHAT: `remoted.http.crl.responses.other` +1 (there is no 404 cell).
 *   - Rate limit exhausted -> 429 `{"error":"rate_limited"}` + `Retry-After`, answered by
 *     `ratelimit::wrap`: the handler never runs and no snapshot is taken. WHY:
 *     `remoted.crl.rate_limited` +1; WHAT: `remoted.http.crl.responses.429` +1.
 *   - `invalid_dropped`: adds `snapshot.droppedPending` as is, whatever the answer, with no state.
 *   - The handler takes ONE snapshot per request, never logs and has no logger dependency:
 *     the warnings are the source's. The 429 is warned about by the gate, as for `/cacerts`.
 *
 * Wiring (remotedModuleFacade.hpp):
 * `addRoute(Method::Get, "/crl", ratelimit::wrap(crl::makeHandler(<weak server -> crlSnapshot(), or {}
 * once gone>, m_crlMetrics, &m_crlHttpMetrics), m_crlRateLimiter, &crl::rateLimitedResponse,
 * m_crlMetrics.rateLimited, &m_crlHttpMetrics, "GET /crl"), countAgainstBudget = false)`, with
 * `m_crlRateLimiter = make_shared<EndpointRateLimiter>(ratelimit::buildCacertsSettings(m_config))` --
 * its OWN instance with the same settings as `/cacerts`, reset() on stop next to it, and pulls
 * `remoted.crl.rate_limit.{limit,burst,available}` -- and
 * `m_crlHttpMetrics = makeEndpointHttpMetrics(*m_metricsManager, "crl", false, "GET")`.
 */

#include "common/requestOutcomeMetrics.hpp" // remoted::metrics::EndpointHttpMetrics
#include "endpoints/crlMetrics.hpp"
#include "http_server/IHttpServer.hpp" // RouteHandler, HttpResponse, CrlSnapshot

#include <functional>

namespace remoted::endpoints::crl
{
    /// Media type of a successful answer.
    constexpr auto PEM_CONTENT_TYPE {"application/x-pem-file"};

    /// Header every 200 (and only a 200) carries: the served set's
    /// ca_bundle::crlContentSha256(), the same value the control notify announces as
    /// `crl_generation`.
    constexpr auto CRL_DIGEST_HEADER {"Wazuh-CRL-Digest"};

    /**
     * @brief Build the raw route handler for `GET /crl` (see the file comment for the answers).
     *
     * @param snapshot    Takes the CRL state once per request (typically
     *                    IHttpServer::crlSnapshot() through a weak_ptr, which consumes the pending
     *                    drops). A null function, or a snapshot without `digest`, answers 404.
     * @param metrics     The remoted.crl.* counters (the WHY). Copied in; a default-constructed set
     *                    counts nothing. `invalidDropped` gets `snapshot.droppedPending` on every
     *                    request that takes a snapshot.
     * @param httpMetrics The remoted.http.crl.responses.* family (the WHAT), counted once per
     *                    request through a MeteredResponder. May be null (counts nothing). Must
     *                    outlive the handler when non-null.
     */
    remoted::http::RouteHandler makeHandler(std::function<remoted::http::CrlSnapshot()> snapshot,
                                            CrlMetrics metrics,
                                            const remoted::metrics::EndpointHttpMetrics* httpMetrics);

    /**
     * @brief The 429 body this route answers when its rate limit refuses a request:
     *        `{"error":"rate_limited"}` (JSON). `Retry-After` is the gate's to add.
     */
    remoted::http::HttpResponse rateLimitedResponse();

} // namespace remoted::endpoints::crl

#endif // _REMOTED_ENDPOINTS_CRL_ENDPOINT_HPP
