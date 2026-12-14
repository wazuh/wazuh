/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_RESTINIO_HTTP_SERVER_HPP
#define _REMOTED_RESTINIO_HTTP_SERVER_HPP

#include "IHttpServer.hpp"

#include <openssl/x509.h>

#include <cstddef>
#include <memory>
#include <optional>
#include <string>

namespace remoted::http
{
    /**
     * @brief Whether a peer address is listed among a certificate's subjectAltName IP entries.
     *
     * Split out of ClientVerificationMode::Full's handling so the comparison itself is
     * unit-testable from a plain X509* and a string, with no socket, TLS handshake or on-disk
     * fixture involved.
     *
     * @param certificate Peer (leaf) certificate. A null pointer never matches.
     * @param peerIp Textual IPv4 or IPv6 address, as reported by the connection's remote endpoint.
     * @return true when the certificate is non-null and lists that address.
     */
    bool certificateMatchesPeerIp(X509* certificate, const std::string& peerIp);

    /**
     * @brief Load the listener's TLS material the way start() does, without binding anything.
     *
     * The certificate chain and private key (and that they match), plus the CA that verifies agent
     * client certificates in the modes that load it (verificationMode other than None). Built
     * through the same helpers start() uses, so the configuration test refuses exactly the files
     * the start would. The CA published on GET /cacerts is not loaded here: the start does not
     * refuse it either (it only reports its status).
     *
     * @param config Resolved listener configuration.
     * @throws std::exception naming the file and the reason, on the first one that does not load.
     */
    void validateTlsMaterial(const HttpServerConfig& config);

    /**
     * @brief RESTinio + OpenSSL implementation of IHttpServer.
     *
     * All RESTinio/asio types are hidden behind a PImpl so this header (and every
     * translation unit that owns the server, e.g. the facade) stays free of the
     * transport library. Handlers run on a bounded worker pool and complete their
     * responses via a deferred responder, so the RESTinio I/O threads are never
     * blocked by slow handler work.
     */
    class RestinioHttpServer final : public IHttpServer
    {
    public:
        RestinioHttpServer();
        ~RestinioHttpServer() override;

        RestinioHttpServer(const RestinioHttpServer&) = delete;
        RestinioHttpServer& operator=(const RestinioHttpServer&) = delete;

        void addRoute(Method method,
                      const std::string& path,
                      RouteHandler handler,
                      bool countAgainstBudget = true,
                      ResponseMode mode = ResponseMode::Buffered) override;
        std::optional<InFlightBudget::Reservation> tryReserveInFlightBytes(std::size_t bytes) override;
        TransportDiagnostics diagnostics() const override;
        TlsCertificateSnapshot certificateStatus() const override;
        CaCertificateSnapshot caCertificateSnapshot() const override;
        CaCertificateSource::CaDescriptor caDescriptor() const override;
        CrlSnapshot crlSnapshot() const override;
        CrlSource::CrlDescriptor crlDescriptor() const override;
        int caLeafSignerPem(char* buffer, std::size_t capacity) const override;
        TlsInventory tlsInventory() const override;
        void start(const HttpServerConfig& config) override;
        void stopAccepting() noexcept override;
        void stop() noexcept override;

    private:
        struct Impl;
        std::unique_ptr<Impl> m_impl;
    };

} // namespace remoted::http

#endif // _REMOTED_RESTINIO_HTTP_SERVER_HPP
