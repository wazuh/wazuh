/*
 * Wazuh remoted module - GET /crl endpoint unit tests
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * The handler's own decision table -- a served set answers 200 with its digest, nothing served
 * answers 404 without one, an exhausted bucket answers 429 before the handler runs -- and that
 * every answer lands in both metric families (remoted.crl.* = why, remoted.http.crl.responses.* =
 * what). The 200 is driven by a REAL CrlSource over temporary files, so the header is checked
 * against a digest this test recomputes from the body; crlE2E_test.cpp drives the real listener.
 */

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include "ca_bundle/ca_bundle.hpp"
#include "common/requestOutcomeMetrics.hpp"
#include "endpoints/crlEndpoint.hpp"
#include "endpoints/crlMetrics.hpp"
#include "endpoints/rateLimitGate.hpp"
#include "http_server/IHttpServer.hpp"
#include "http_server/crlSource.hpp"
#include "http_server/endpointRateLimiter.hpp"
#include "testCrls.hpp"

#include <wazuh_metrics/manager.hpp>

using namespace remoted::endpoints::crl;
using remoted::http::CrlSnapshot;
using remoted::http::CrlSource;
using remoted::http::EndpointRateLimiter;
using remoted::http::HttpRequest;
using remoted::http::HttpResponse;
using remoted::http::IHttpResponder;
using remoted::http::IHttpServer;
using remoted::http::Method;
using namespace std::chrono_literals;
namespace ratelimit = remoted::endpoints::ratelimit;
namespace crls = remoted::test::crls;

namespace
{
    class CapturingResponder : public IHttpResponder
    {
    public:
        void send(HttpResponse response) override
        {
            std::lock_guard<std::mutex> lock(m_mu);
            if (m_done)
            {
                return;
            }
            m_response = std::move(response);
            m_done = true;
            m_cv.notify_all();
        }

        HttpResponse wait(std::chrono::milliseconds timeout = 2s)
        {
            std::unique_lock<std::mutex> lock(m_mu);
            EXPECT_TRUE(m_cv.wait_for(lock, timeout, [&] { return m_done; })) << "responder never called";
            return m_response;
        }

    private:
        std::mutex m_mu;
        std::condition_variable m_cv;
        bool m_done {false};
        HttpResponse m_response;
    };

    /// Case-insensitive lookup over a response's header list. Empty when absent.
    std::string responseHeader(const HttpResponse& response, std::string_view name)
    {
        for (const auto& [key, value] : response.headers)
        {
            if (key.size() == name.size() &&
                std::equal(key.begin(),
                           key.end(),
                           name.begin(),
                           [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); }))
            {
                return value;
            }
        }
        return {};
    }

    /// Whether the response carries @p name at all (even with an empty value).
    bool hasHeader(const HttpResponse& response, std::string_view name)
    {
        return std::any_of(response.headers.begin(),
                           response.headers.end(),
                           [&](const auto& header)
                           {
                               return header.first.size() == name.size() &&
                                      std::equal(header.first.begin(),
                                                 header.first.end(),
                                                 name.begin(),
                                                 [](unsigned char a, unsigned char b)
                                                 { return std::tolower(a) == std::tolower(b); });
                           });
    }

    HttpRequest getRequest()
    {
        HttpRequest request;
        request.method = Method::Get;
        request.target = "/crl";
        return request;
    }

    /// A snapshot that serves @p pem under @p digest.
    CrlSnapshot servedSnapshot(std::string pem = "-----BEGIN X509 CRL-----\nfake\n-----END X509 CRL-----\n",
                               std::string digest = std::string(64, 'a'))
    {
        CrlSnapshot snapshot;
        snapshot.pem = std::move(pem);
        snapshot.digest = std::move(digest);
        return snapshot;
    }

    // One real registry per test so the counters can be read back through the structs the handler
    // counts on.
    struct Fixture
    {
        wazuh::metrics::Manager manager;
        CrlMetrics metrics {makeCrlMetrics(manager)};
        remoted::metrics::EndpointHttpMetrics http {
            remoted::metrics::makeEndpointHttpMetrics(manager, "crl", /*withLatency=*/false, "GET")};

        HttpResponse run(const remoted::http::RouteHandler& handler)
        {
            auto responder = std::make_shared<CapturingResponder>();
            handler(std::make_shared<const HttpRequest>(getRequest()), responder);
            return responder->wait();
        }

        HttpResponse run(std::function<CrlSnapshot()> snapshot)
        {
            return run(makeHandler(std::move(snapshot), metrics, &http));
        }

        /// Every cell of the WHAT family but the ones named, all zero.
        void expectOtherCellsZero(std::initializer_list<const char*> except) const
        {
            const std::pair<const char*, std::shared_ptr<wazuh::metrics::ICounter>> cells[] = {
                {"2xx", http.responses.c2xx},
                {"400", http.responses.c400},
                {"403", http.responses.c403},
                {"409", http.responses.c409},
                {"413", http.responses.c413},
                {"429", http.responses.c429},
                {"500", http.responses.c500},
                {"503", http.responses.c503},
                {"other", http.responses.other}};
            for (const auto& [name, counter] : cells)
            {
                if (std::find_if(except.begin(),
                                 except.end(),
                                 [&](const char* skipped)
                                 { return std::string_view {skipped} == name; }) != except.end())
                {
                    continue;
                }
                ASSERT_NE(counter, nullptr) << name;
                EXPECT_EQ(counter->get(), 0U) << name;
            }
        }
    };
} // namespace

TEST(CrlEndpoint, Serves200WithTheDigestHeader)
{
    const auto pair = crls::makeInvertedPair("crl-endpoint");
    ASSERT_TRUE(crls::pairIsInverted(pair)) << "could not build two CRLs whose DER order inverts their IssuerId order";

    crls::TempDir dir {"wazuh-crlendpoint-test"};
    const auto bundlePath = dir.file("root-ca.pem");
    crls::replaceFile(bundlePath, crls::bundleOf({pair.first.certificate.get(), pair.second.certificate.get()}));
    crls::writeCrlFile(dir.file("crl.pem"), crls::setOf({&pair.secondCrl, &pair.firstCrl}));

    CrlSource source {bundlePath};
    Fixture f;
    const auto response = f.run([&] { return source.snapshot(); });

    EXPECT_EQ(response.status, 200);
    EXPECT_EQ(responseHeader(response, "content-type"), PEM_CONTENT_TYPE);
    EXPECT_EQ(std::string {PEM_CONTENT_TYPE}, "application/x-pem-file");
    EXPECT_EQ(response.body, crls::canonicalOf(crls::setOf({&pair.firstCrl, &pair.secondCrl})));

    // The header is what an agent recomputes from the body it received: DER of each block, sorted
    // byte-wise -- which for this pair is NOT the order of the body.
    const auto digest = responseHeader(response, CRL_DIGEST_HEADER);
    EXPECT_EQ(std::string {CRL_DIGEST_HEADER}, "Wazuh-CRL-Digest");
    EXPECT_EQ(digest, crls::recomputedDigestOfPem(response.body));
    EXPECT_NE(digest, crls::digestInTextOrder(response.body));
    EXPECT_EQ(crls::dersOfPem(response.body).size(), 2U);

    EXPECT_EQ(f.metrics.served->get(), 1U);
    EXPECT_EQ(f.metrics.notFound->get(), 0U);
    EXPECT_EQ(f.metrics.rateLimited->get(), 0U);
    EXPECT_EQ(f.metrics.invalidDropped->get(), 0U);
    EXPECT_EQ(f.http.responses.c2xx->get(), 1U);
    f.expectOtherCellsZero({"2xx"});
}

TEST(CrlEndpoint, Answers404WithoutTheHeader)
{
    Fixture f;

    // Nothing served -- also when the snapshot carries text or flags but no digest.
    CrlSnapshot withoutDigest;
    withoutDigest.pem = "leftover";
    withoutDigest.crlMalformed = true;
    for (const auto& snapshot : {CrlSnapshot {}, withoutDigest})
    {
        const auto response = f.run([snapshot] { return snapshot; });
        EXPECT_EQ(response.status, 404);
        EXPECT_EQ(response.body, R"({"error":"not_found"})");
        EXPECT_FALSE(hasHeader(response, CRL_DIGEST_HEADER));
    }

    EXPECT_EQ(f.metrics.notFound->get(), 2U);
    EXPECT_EQ(f.metrics.served->get(), 0U);
    // There is no 404 cell: the WHAT lands in "other".
    EXPECT_EQ(f.http.responses.other->get(), 2U);
    f.expectOtherCellsZero({"other"});
}

TEST(CrlEndpoint, RateLimitedAnswers429)
{
    Fixture f;
    std::atomic<int> snapshots {0};
    auto handler = ratelimit::wrap(makeHandler(
                                       [&]
                                       {
                                           ++snapshots;
                                           return servedSnapshot();
                                       },
                                       f.metrics,
                                       &f.http),
                                   std::make_shared<EndpointRateLimiter>(EndpointRateLimiter::Settings {0.001, 1.0}),
                                   &rateLimitedResponse,
                                   f.metrics.rateLimited,
                                   &f.http,
                                   "GET /crl");

    EXPECT_EQ(f.run(handler).status, 200);
    ASSERT_EQ(snapshots.load(), 1);

    const auto refused = f.run(handler);
    EXPECT_EQ(refused.status, 429);
    EXPECT_EQ(refused.body, R"({"error":"rate_limited"})");
    EXPECT_FALSE(responseHeader(refused, "Retry-After").empty());
    EXPECT_FALSE(hasHeader(refused, CRL_DIGEST_HEADER));

    // The handler never ran: no snapshot was taken.
    EXPECT_EQ(snapshots.load(), 1);
    EXPECT_EQ(f.metrics.rateLimited->get(), 1U);
    EXPECT_EQ(f.http.responses.c429->get(), 1U);
    EXPECT_EQ(f.metrics.served->get(), 1U);
    EXPECT_EQ(f.http.responses.c2xx->get(), 1U);
    f.expectOtherCellsZero({"2xx", "429"});

    // The body factory on its own.
    const auto body = rateLimitedResponse();
    EXPECT_EQ(body.status, 429);
    EXPECT_EQ(body.body, R"({"error":"rate_limited"})");
}

TEST(CrlEndpoint, CountsDroppedOncePerEvaluation)
{
    Fixture f;

    std::vector<CrlSnapshot> snapshots(3);
    snapshots[0] = servedSnapshot();
    snapshots[0].droppedPending = 2;
    snapshots[0].droppedNow = 2;
    snapshots[1] = servedSnapshot();
    snapshots[1].droppedPending = 0;
    snapshots[1].droppedNow = 2;
    snapshots[2].droppedPending = 3; // nothing served: a 404 still hands its drops over
    snapshots[2].droppedNow = 3;

    std::size_t next = 0;
    auto handler = makeHandler([&] { return snapshots.at(next++); }, f.metrics, &f.http);

    const std::uint64_t expected[] = {2U, 2U, 5U};
    for (std::size_t request = 0; request < snapshots.size(); ++request)
    {
        f.run(handler);
        EXPECT_EQ(f.metrics.invalidDropped->get(), expected[request]) << "request " << request;
    }
    EXPECT_EQ(f.metrics.served->get(), 2U);
    EXPECT_EQ(f.metrics.notFound->get(), 1U);
}

TEST(CrlEndpoint, NullMetricsAndServerGoneAreSafe)
{
    // The null-object contract: a default-constructed set and a null family count nothing and
    // break nothing.
    {
        auto handler = makeHandler([] { return servedSnapshot("pem body", "digest"); }, CrlMetrics {}, nullptr);
        auto responder = std::make_shared<CapturingResponder>();
        handler(std::make_shared<const HttpRequest>(getRequest()), responder);
        const auto response = responder->wait();
        EXPECT_EQ(response.status, 200);
        EXPECT_EQ(response.body, "pem body");
        EXPECT_EQ(responseHeader(response, CRL_DIGEST_HEADER), "digest");
    }

    // The facade's provider once the server is gone: an empty snapshot, so a 404.
    {
        std::weak_ptr<IHttpServer> gone;
        auto handler = makeHandler(
            [gone]() -> CrlSnapshot
            {
                if (const auto server = gone.lock())
                {
                    return server->crlSnapshot();
                }
                return {};
            },
            CrlMetrics {},
            nullptr);
        auto responder = std::make_shared<CapturingResponder>();
        handler(std::make_shared<const HttpRequest>(getRequest()), responder);
        const auto response = responder->wait();
        EXPECT_EQ(response.status, 404);
        EXPECT_FALSE(hasHeader(response, CRL_DIGEST_HEADER));
    }

    // No snapshot function at all.
    {
        auto handler = makeHandler(nullptr, CrlMetrics {}, nullptr);
        auto responder = std::make_shared<CapturingResponder>();
        handler(std::make_shared<const HttpRequest>(getRequest()), responder);
        EXPECT_EQ(responder->wait().status, 404);
    }

    // A handler built over a real set counts nothing it was not given.
    Fixture f;
    auto handler = makeHandler([] { return servedSnapshot(); }, CrlMetrics {}, nullptr);
    f.run(handler);
    EXPECT_EQ(f.metrics.served->get(), 0U);
    f.expectOtherCellsZero({});
}
