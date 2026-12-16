/*
 * Wazuh remoted module - /crl endpoint metrics
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_ENDPOINTS_CRL_METRICS_HPP
#define _REMOTED_ENDPOINTS_CRL_METRICS_HPP

/**
 * @file crlMetrics.hpp
 * @brief The `GET /crl` counter catalog (`remoted.crl.*`) on the shared `wazuh_metrics` registry.
 *
 * Same shape as cacertsMetrics.hpp: resolve once via makeCrlMetrics() (cold path), every inc*
 * afterwards is a single relaxed atomic op, and a default-constructed struct is the null object
 * that counts nothing. NEVER exposed through the public HTTPS endpoint.
 *
 * These are the WHY behind the endpoint's answers; the WHAT (status cells) is the
 * `remoted.http.crl.responses.*` family the handler counts through a MeteredResponder. The
 * `remoted.crl.rate_limit.{limit,burst,available}` pulls are registered by the facade over the
 * route's own limiter.
 */

#include <cstdint>
#include <memory>

#include <wazuh_metrics/iManager.hpp>

namespace remoted::endpoints::crl
{
    // The remoted.crl.* name catalog.
    constexpr auto METRIC_CRL_SERVED {"remoted.crl.served"};
    constexpr auto METRIC_CRL_NOT_FOUND {"remoted.crl.not_found"};
    // Refused by the route's own rate limit (endpoints/rateLimitGate.hpp) before the handler ran,
    // so it is in neither outcome above -- the CRL snapshot was never even taken.
    constexpr auto METRIC_CRL_RATE_LIMITED {"remoted.crl.rate_limited"};
    // CRLs of crl.pem left out because no certificate of the CA bundle signed them: +N once per
    // EVALUATION of the file (CrlSnapshot::droppedPending), never per request. It only moves when
    // somebody asks GET /crl, since that is what hands the pending count over.
    constexpr auto METRIC_CRL_INVALID_DROPPED {"remoted.crl.invalid_dropped"};

    /**
     * @brief The /crl counter set, pre-resolved from one manager.
     *
     * Default-constructed (all null) it counts nothing -- the null object the tests rely on.
     */
    struct CrlMetrics
    {
        std::shared_ptr<wazuh::metrics::ICounter> served;         ///< 200s: a CRL set was handed out.
        std::shared_ptr<wazuh::metrics::ICounter> notFound;       ///< 404s: no CRL is served.
        std::shared_ptr<wazuh::metrics::ICounter> rateLimited;    ///< 429s: refused by the route's rate limit.
        std::shared_ptr<wazuh::metrics::ICounter> invalidDropped; ///< CRLs dropped, once per evaluation.
    };

    /// Resolves the remoted.crl.* family on @p manager, unit "count" (creating it on first call;
    /// totals carry over on later calls because getOrCreateCounter dedupes by name).
    inline CrlMetrics makeCrlMetrics(wazuh::metrics::IManager& manager)
    {
        return CrlMetrics {
            manager.getOrCreateCounter(METRIC_CRL_SERVED, "200s: the validated CRL set was served", "count"),
            manager.getOrCreateCounter(METRIC_CRL_NOT_FOUND, "404s: no CRL is served", "count"),
            manager.getOrCreateCounter(METRIC_CRL_RATE_LIMITED,
                                       "429s: refused by the endpoint's rate limit "
                                       "('remote.https.cacerts_rate_limit', own bucket)",
                                       "count"),
            manager.getOrCreateCounter(METRIC_CRL_INVALID_DROPPED,
                                       "CRLs of crl.pem not served because no certificate of the CA bundle "
                                       "signed them, counted once per evaluation",
                                       "count")};
    }

    // const&: called from the endpoint's value-capturing (non-mutable) lambda; add() mutates
    // the counter, not the struct.
    inline void incServed(const CrlMetrics& m)
    {
        if (m.served)
        {
            m.served->add();
        }
    }
    inline void incNotFound(const CrlMetrics& m)
    {
        if (m.notFound)
        {
            m.notFound->add();
        }
    }
    inline void incRateLimited(const CrlMetrics& m)
    {
        if (m.rateLimited)
        {
            m.rateLimited->add();
        }
    }
    /// Adds @p dropped (a snapshot's droppedPending) as is; 0 adds nothing.
    inline void addInvalidDropped(const CrlMetrics& m, std::uint64_t dropped)
    {
        if (m.invalidDropped && dropped > 0)
        {
            m.invalidDropped->add(dropped);
        }
    }

} // namespace remoted::endpoints::crl

#endif // _REMOTED_ENDPOINTS_CRL_METRICS_HPP
