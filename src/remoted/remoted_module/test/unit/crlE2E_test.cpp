/*
 * Wazuh remoted module - GET /crl end-to-end test
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 *
 * Drives a REAL TLS RestinioHttpServer with /crl registered the way RemotedModuleFacade wires it
 * (behind its own rate-limit gate, budget-exempt, the snapshot read through the server) and the
 * control notify's provider built with makeCrlGenerationProvider() over the same server, to pin the
 * property the two exist for: the digest a notify announces is the `Wazuh-CRL-Digest` of the CRLs
 * GET /crl hands out, and an agent recomputes it from the body. Plus the lifecycle: no restart to
 * pick up a new `crl.pem`, and nullopt once the listener or the server is gone.
 *
 * The PKI is built in memory (testCrls.hpp): a bundle of two CAs, the first of which signs the
 * listener's leaf, and one CRL of each whose DER order inverts their IssuerId order.
 */

#include "endpoints/cacertsEndpoint.hpp"
#include "endpoints/crlEndpoint.hpp"
#include "endpoints/crlMetrics.hpp"
#include "endpoints/rateLimitGate.hpp"
#include "http_server/IHttpServer.hpp"
#include "http_server/crlGenerationProvider.hpp"
#include "http_server/endpointRateLimiter.hpp"
#include "http_server/httpServerFactory.hpp"

#include "ca_bundle/ca_bundle.hpp"

#include "testCrls.hpp"
#include "testTlsServer.hpp"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>

using namespace remoted::http;
namespace crls = remoted::test::crls;

namespace
{
    using remoted::test::findFreePort;

    int statusOf(const std::string& rawResponse)
    {
        const auto space = rawResponse.find(' ');
        if (space == std::string::npos)
        {
            return -1;
        }
        return std::atoi(rawResponse.c_str() + space + 1);
    }

    /// The value of @p name in a raw response head, or nullopt when the head does not carry it.
    std::optional<std::string> headerOf(const std::string& head, const std::string& name)
    {
        const auto needle = name + ": ";
        const auto at = head.find(needle);
        if (at == std::string::npos)
        {
            return std::nullopt;
        }
        const auto start = at + needle.size();
        const auto end = head.find("\r\n", start);
        return head.substr(start, end == std::string::npos ? std::string::npos : end - start);
    }

    class CrlE2ETest : public ::testing::Test
    {
    protected:
        void SetUp() override
        {
            m_pair = std::make_unique<crls::InvertedPair>(crls::makeInvertedPair("crl-e2e"));
            ASSERT_TRUE(crls::pairIsInverted(*m_pair))
                << "could not build two CRLs whose DER order inverts their IssuerId order";

            m_dir = std::make_unique<crls::TempDir>("wazuh-crl-e2e");
            m_bundlePath = m_dir->file("root-ca.pem");
            m_crlPath = m_dir->file("crl.pem");
            m_certificatePath = m_dir->file("leaf.pem");
            m_keyPath = m_dir->file("leaf-key.pem");

            const auto leafKey = remoted::test::makeTestKey();
            const auto leaf = remoted::test::makeCertificate("crl-e2e-leaf",
                                                             -60,
                                                             3600,
                                                             leafKey.get(),
                                                             m_pair->first.key.get(),
                                                             m_pair->first.certificate.get(),
                                                             "IP:127.0.0.1");
            remoted::test::writePemFile(m_certificatePath, {leaf.get()});
            ASSERT_TRUE(remoted::test::writePemKey(m_keyPath, leafKey.get()));
            crls::replaceFile(m_bundlePath,
                              crls::bundleOf({m_pair->first.certificate.get(), m_pair->second.certificate.get()}));
        }

        // The facade's slice: GET /cacerts and GET /crl, raw routes, budget-exempt, the state read
        // through the server the route belongs to; /crl behind its own gate.
        void startServer()
        {
            m_port = findFreePort();
            ASSERT_NE(m_port, 0);

            m_server = makeHttpServer();
            const std::weak_ptr<IHttpServer> weak = m_server;
            m_server->addRoute(Method::Get,
                               "/cacerts",
                               remoted::endpoints::cacerts::makeHandler(
                                   [weak]() -> CaCertificateSnapshot
                                   {
                                       if (const auto server = weak.lock())
                                       {
                                           return server->caCertificateSnapshot();
                                       }
                                       return {};
                                   },
                                   remoted::endpoints::cacerts::CacertsMetrics {},
                                   nullptr),
                               /*countAgainstBudget=*/false);
            m_server->addRoute(Method::Get,
                               "/crl",
                               remoted::endpoints::ratelimit::wrap(remoted::endpoints::crl::makeHandler(
                                                                       [weak]() -> CrlSnapshot
                                                                       {
                                                                           if (const auto server = weak.lock())
                                                                           {
                                                                               return server->crlSnapshot();
                                                                           }
                                                                           return {};
                                                                       },
                                                                       remoted::endpoints::crl::CrlMetrics {},
                                                                       nullptr),
                                                                   std::make_shared<EndpointRateLimiter>(
                                                                       EndpointRateLimiter::Settings {1000.0, 1000.0}),
                                                                   &remoted::endpoints::crl::rateLimitedResponse,
                                                                   nullptr,
                                                                   nullptr,
                                                                   "GET /crl"),
                               /*countAgainstBudget=*/false);

            HttpServerConfig config;
            config.port = m_port;
            config.certificatePath = m_certificatePath;
            config.privateKeyPath = m_keyPath;
            config.caCertificatePath = m_bundlePath;
            config.caPublicationRecordPath = "";
            ASSERT_NO_THROW(m_server->start(config));
        }

        void writeInvertedPair() const
        {
            crls::writeCrlFile(m_crlPath, crls::setOf({&m_pair->secondCrl, &m_pair->firstCrl}));
        }

        void TearDown() override
        {
            if (m_server)
            {
                m_server->stop();
            }
        }

        std::unique_ptr<crls::InvertedPair> m_pair;
        std::unique_ptr<crls::TempDir> m_dir;
        std::string m_bundlePath;
        std::string m_crlPath;
        std::string m_certificatePath;
        std::string m_keyPath;
        std::uint16_t m_port {0};
        std::shared_ptr<IHttpServer> m_server;
    };
} // namespace

TEST_F(CrlE2ETest, ServesOverTheRealListenerAndAnnouncesTheSameDigest)
{
    startServer();
    const auto provider = makeCrlGenerationProvider(m_server);

    const auto cacertsBefore = remoted::test::sendGetRequest(m_port, "/cacerts");
    ASSERT_EQ(statusOf(cacertsBefore), 200) << cacertsBefore;
    const auto caBefore = m_server->caDescriptor().generation;

    // No crl.pem yet: nothing served, nothing announced.
    const auto missing = remoted::test::sendGetRequest(m_port, "/crl");
    ASSERT_EQ(statusOf(missing), 404) << missing;
    EXPECT_FALSE(headerOf(remoted::test::splitResponse(missing).first, "Wazuh-CRL-Digest").has_value());
    EXPECT_EQ(remoted::test::splitResponse(missing).second, R"({"error":"not_found"})");
    EXPECT_FALSE(provider().has_value());

    // The file appears: served on the next request, no restart.
    writeInvertedPair();
    const auto present = remoted::test::sendGetRequest(m_port, "/crl");
    ASSERT_EQ(statusOf(present), 200) << present;
    const auto [head, body] = remoted::test::splitResponse(present);
    EXPECT_NE(head.find("Content-Type: application/x-pem-file"), std::string::npos) << head;
    EXPECT_EQ(body, crls::canonicalOf(crls::setOf({&m_pair->firstCrl, &m_pair->secondCrl})));

    const auto header = headerOf(head, "Wazuh-CRL-Digest");
    ASSERT_TRUE(header.has_value()) << head;
    EXPECT_EQ(*header, crls::recomputedDigestOfPem(body));
    EXPECT_NE(*header, crls::digestInTextOrder(body));

    // Once descriptor()'s window has passed, the notify announces exactly that digest.
    std::optional<std::string> announced;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds {10};
    while (!(announced = provider()).has_value() && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds {100});
    }
    ASSERT_TRUE(announced.has_value()) << "the provider never announced the served CRL set";
    EXPECT_EQ(*announced, *header);

    // The CA side did not move.
    const auto cacertsAfter = remoted::test::sendGetRequest(m_port, "/cacerts");
    ASSERT_EQ(statusOf(cacertsAfter), 200) << cacertsAfter;
    EXPECT_EQ(remoted::test::splitResponse(cacertsAfter).second, remoted::test::splitResponse(cacertsBefore).second);
    EXPECT_EQ(m_server->caDescriptor().generation, caBefore);
}

TEST_F(CrlE2ETest, ProviderIsNulloptOnceTheListenerOrTheServerIsGone)
{
    writeInvertedPair();
    startServer();
    const auto provider = makeCrlGenerationProvider(m_server);

    const auto served = remoted::test::sendGetRequest(m_port, "/crl");
    ASSERT_EQ(statusOf(served), 200) << served;
    const auto header = headerOf(remoted::test::splitResponse(served).first, "Wazuh-CRL-Digest");
    ASSERT_TRUE(header.has_value());
    const auto live = provider();
    ASSERT_TRUE(live.has_value());
    EXPECT_EQ(*live, *header);

    // The listener is gone; crl.pem is still there and still valid.
    m_server->stop();
    EXPECT_FALSE(m_server->crlDescriptor().digest.has_value());
    EXPECT_FALSE(provider().has_value());

    // The server itself is gone: the provider never kept it alive.
    m_server.reset();
    EXPECT_FALSE(provider().has_value());
}
