/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_ENDPOINTS_STATELESS_ENDPOINT_HPP
#define _REMOTED_ENDPOINTS_STATELESS_ENDPOINT_HPP

#include "downstream/deferredForwarder.hpp" // DownstreamTarget, DownstreamError/DownstreamResponse, DeferredForwarder
#include "endpoint.hpp"                     // AuthenticatedHandler
#include "http_server/IHttpServer.hpp"      // HttpResponse
#include "iAgentGroupSource.hpp"

#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace remoted::endpoints::stateless
{

    /**
     * @brief Policy for the `POST /stateless` endpoint: what to forward downstream and how to map the
     *        downstream result back to the agent.
     *
     * This is per-endpoint policy, deliberately kept out of the generic `downstream/` machinery. The
     * facade injects the socket path (from config); the endpoint owns the engine ingest contract
     * (path + content-type) and the response mapping.
     */

    /**
     * @brief The engine event-ingress target reached over @p socketPath, carrying @p agentId as
     *        `X-Wazuh-Agent-Id`.
     *
     * @p agentId is the canonical id the gateway verified (AuthenticatedRequest::agentId, the token's
     * `sub`), never a value read from the agent's request: it tells the engine which agent the batch
     * belongs to outside the agent-written H line, the same way /stateful, /stats and /config already
     * do for their downstreams.
     */
    remoted::downstream::DownstreamTarget target(const std::string& socketPath, const std::string& agentId);

    /**
     * @brief Map the downstream result to the agent response.
     *
     * send-error / timeout / 5xx -> 503 (the agent retries); 2xx -> 202 Accepted (empty; the engine
     * enqueued the batch, it is not fully processed); 400 -> 400 (invalid batch, neutral body);
     * 413 -> 413.
     */
    remoted::http::HttpResponse postProcess(remoted::downstream::DownstreamError error,
                                            const remoted::downstream::DownstreamResponse& response);

    /**
     * @brief Checks the H-line prefix and byte limit before forwarding an authenticated batch.
     *
     * The body must start with literal "H ". The following bytes, up to the first LF or the end
     * of the body, must fit within 8 KiB. This is a length-aware slice, with no JSON parsing or
     * identity lookup. Empty, malformed and header-only slices are left for the engine to validate.
     *
     * The gateway already verified the JWT. The caller sends req.agentId as X-Wazuh-Agent-Id;
     * the engine checks that the H-line identity path is unique and equals that trusted id on a
     * cache miss. A cache hit reuses validation of the same id and exact header bytes.
     *
     * @param req Verified request; payload.bytes() must still be valid (call before any release()).
     * @return AuthError::None for an in-limit H-line slice, AuthError::PayloadAgentMismatch otherwise.
     */
    remoted::auth::AuthError validatePayloadIdentity(const remoted::auth::AuthenticatedRequest& req);

    /// Name of the header that carries registryMetadata() to the engine, beside `X-Wazuh-Agent-Id`.
    inline constexpr const char* kRegistryMetadataHeader = "X-Wazuh-Agent-Metadata";

    /// Longest registryMetadata() value sent. A header line has to fit the engine's HTTP parser; the
    /// agent's own H line is held to 8 KiB, and this travels next to it.
    inline constexpr std::size_t kMaxRegistryMetadataSize = 4096;

    /**
     * @brief Where the handler reads what the manager itself holds about an authenticated agent.
     *
     * Both are optional. A source that is absent, or that cannot answer for an agent, contributes
     * nothing: the field is then left out of registryMetadata(), never taken from the request.
     */
    struct RegistrySources
    {
        /// The name the agent is registered under (client.keys), or an empty string when the
        /// manager holds none. Called on the handler's thread; must not block.
        std::function<std::string(const std::string& agentId)> nameOf;
        /// The agent's established group membership. Only a GroupVerdictKind::Selector verdict
        /// names groups (its selector is their comma-separated list); every other verdict means
        /// the membership is not established now.
        std::shared_ptr<const remoted::endpoints::IAgentGroupSource> groups;
    };

    /**
     * @brief The value of the `X-Wazuh-Agent-Metadata` header: the agent's name and groups as the
     *        manager's registry holds them, as a compact JSON object.
     *
     * `{"name":"web-01","groups":["default","dmz"]}`. `name` is left out when @p name is empty and
     * `groups` when @p groups is nullopt, so `{}` says the registry vouches for neither. The engine
     * writes these members over `wazuh.agent.name` and `wazuh.agent.groups` of the batch header and
     * removes the ones left out, so the events never carry a name or a group the request stated.
     *
     * The text is ASCII only (other bytes are JSON-escaped; invalid UTF-8 is replaced), so it is a
     * valid header value whatever client.keys or the agent database hold. A value longer than
     * kMaxRegistryMetadataSize drops `groups` first, then `name`.
     */
    std::string registryMetadata(std::string_view name, const std::optional<std::vector<std::string>>& groups);

    /**
     * @brief Builds the complete `/stateless` AuthenticatedHandler: validate, resolve what the
     *        registry holds about the agent, then forward.
     *
     * On validation failure, answers via the same {"error","code"} shape every other auth rejection
     * uses (remoted::endpoints::errorResponseFor) and never calls forward(). On success, delegates to
     * forwarder.forward(req, responder, target(socketPath, req->agentId), postProcess), the target
     * also carrying registryMetadata() built from @p sources. The header is always sent: with no
     * source it is `{}`.
     *
     * The group membership is asked of @p sources.groups, which answers inline from a fresh registry
     * entry and otherwise after one coalesced, bounded lookup in the local agent database; the batch
     * is forwarded from that answer, on whichever thread delivers it. A batch is never refused or
     * held back because the membership is unknown: it is forwarded without groups.
     *
     * @warning The returned handler stores a reference to @p forwarder. The caller must guarantee
     * forwarder outlives every route registered with it -- i.e. the HTTP server (which owns the route
     * table holding this handler) must be stopped/destroyed before forwarder is destroyed.
     * RemotedModuleFacade::stop() already orders teardown this way.
     *
     * @param sources What the manager holds about the agent; see RegistrySources.
     * @param metrics This endpoint's remoted.http.stateless.* metric set, or null for none. Must
     * point at storage that outlives the handler (a facade value member -- see
     * DownstreamTarget::httpMetrics). The handler counts its own pre-forward 400 and hands the
     * pointer to the forwarder, which counts every delivered status and observes latency.
     */
    remoted::endpoints::AuthenticatedHandler makeHandler(remoted::downstream::DeferredForwarder& forwarder,
                                                         std::string socketPath,
                                                         const remoted::metrics::EndpointHttpMetrics* metrics = nullptr,
                                                         RegistrySources sources = {});

} // namespace remoted::endpoints::stateless

#endif // _REMOTED_ENDPOINTS_STATELESS_ENDPOINT_HPP
