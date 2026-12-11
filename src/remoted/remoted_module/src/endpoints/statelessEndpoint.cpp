/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "statelessEndpoint.hpp"

#include "httpsHeaderLine.hpp"

#include "json.hpp"

#include <exception>
#include <optional>
#include <string_view>
#include <utility>

namespace remoted::endpoints::stateless
{

    remoted::downstream::DownstreamTarget target(const std::string& socketPath, const std::string& agentId)
    {
        remoted::downstream::DownstreamTarget result {
            socketPath, remoted::http::Method::Post, "/events/enriched", "application/x-ndjson"};
        // Written by us, never by the agent: the value comes from the Authorization header the
        // gateway already authenticated, so it cannot be used to inject headers downstream.
        result.headers.emplace_back("X-Wazuh-Agent-Id", agentId);
        result.serviceName = "engine event ingress";
        return result;
    }

    remoted::http::HttpResponse postProcess(remoted::downstream::DownstreamError error,
                                            const remoted::downstream::DownstreamResponse& response)
    {
        using remoted::downstream::DownstreamError;
        using remoted::http::HttpResponse;

        if (error != DownstreamError::None)
        {
            // Could not reach the engine / no timely answer -> the agent retries.
            return HttpResponse::json(503, R"({"error":"Service unavailable","code":503})");
        }

        const int status = response.status;
        if (status >= 200 && status < 300)
        {
            // The engine accepted/enqueued the batch (it does not fully process it here).
            return HttpResponse {202, "", {}};
        }
        if (status == 400)
        {
            return HttpResponse::json(400, R"({"error":"Invalid event batch","code":400})");
        }
        if (status == 413)
        {
            return HttpResponse::json(413, R"({"error":"Request payload is too large","code":413})");
        }
        // 5xx / unexpected -> treat as a transient server-side failure.
        return HttpResponse::json(503, R"({"error":"Service unavailable","code":503})");
    }

    namespace
    {
        // Bound the H-line metadata on the HTTPS path without parsing JSON. The engine validates
        // its contents and identity before enqueueing any events. The agent trims its H line to the
        // same shared limit, so the two cannot drift apart.
        constexpr std::size_t kMaxHeaderLineJsonSize = HTTPS_HEADER_LINE_JSON_MAX_BYTES;

        // Slices the H-line's JSON substring out of the whole H/E body. Per the event-protocol's own
        // parsing rule ("split by \n, check first char, extract payload after space (index 2)"): the
        // body must start with the two literal characters 'H',' '; the JSON runs to the first '\n'
        // (or to the end of the body if there is none -- e.g. a header-only body with no events).
        std::optional<std::string_view> headerLineJson(std::string_view body)
        {
            constexpr std::string_view kPrefix = "H ";
            if (body.size() < kPrefix.size() || body.substr(0, kPrefix.size()) != kPrefix)
            {
                return std::nullopt;
            }
            const std::string_view rest = body.substr(kPrefix.size());
            const auto newline = rest.find('\n');
            const std::string_view result = newline == std::string_view::npos ? rest : rest.substr(0, newline);
            if (result.size() > kMaxHeaderLineJsonSize)
            {
                return std::nullopt;
            }
            return result;
        }

        std::string dumpAscii(const nlohmann::json& value)
        {
            // ensure_ascii, replacing invalid UTF-8: the result is a header value, and what it is
            // built from (client.keys, the agent database) is not held to any charset here.
            return value.dump(-1, ' ', true, nlohmann::json::error_handler_t::replace);
        }

        // A Selector verdict's selector is the membership as a comma-separated list (group names
        // cannot hold a comma); "default" stands for an agent with no group of its own.
        std::vector<std::string> splitSelector(std::string_view selector)
        {
            std::vector<std::string> groups;
            while (!selector.empty())
            {
                const auto comma = selector.find(',');
                const auto group = selector.substr(0, comma);
                if (!group.empty())
                {
                    groups.emplace_back(group);
                }
                selector = comma == std::string_view::npos ? std::string_view {} : selector.substr(comma + 1);
            }
            return groups;
        }

    } // namespace

    std::string registryMetadata(std::string_view name, const std::optional<std::vector<std::string>>& groups)
    {
        nlohmann::json metadata = nlohmann::json::object();
        if (!name.empty())
        {
            metadata["name"] = name;
        }
        if (groups)
        {
            metadata["groups"] = *groups;
        }

        auto text = dumpAscii(metadata);
        if (text.size() > kMaxRegistryMetadataSize && metadata.erase("groups") != 0)
        {
            text = dumpAscii(metadata);
        }
        if (text.size() > kMaxRegistryMetadataSize)
        {
            text = "{}";
        }
        return text;
    }

    remoted::auth::AuthError validatePayloadIdentity(const remoted::auth::AuthenticatedRequest& req)
    {
        using remoted::auth::AuthError;

        return headerLineJson(req.payload.bytes()) ? AuthError::None : AuthError::PayloadAgentMismatch;
    }

    remoted::endpoints::AuthenticatedHandler makeHandler(remoted::downstream::DeferredForwarder& forwarder,
                                                         std::string socketPath,
                                                         const remoted::metrics::EndpointHttpMetrics* metrics,
                                                         RegistrySources sources)
    {
        // The last step of every request, run inline or from the group source's answer. It never
        // lets an exception out: the second caller is a lookup thread that would not answer the
        // agent, so a failure here is answered as the transient 503 the agent retries.
        auto forwardBatch = [&forwarder, socketPath = std::move(socketPath), metrics](
                                std::shared_ptr<const remoted::auth::AuthenticatedRequest> authReq,
                                std::shared_ptr<remoted::http::IHttpResponder> responder,
                                const std::string& name,
                                const std::optional<std::vector<std::string>>& groups)
        {
            try
            {
                auto downstreamTarget = target(socketPath, authReq->agentId);
                // Written by us from the manager's own records, like the id above: the engine takes
                // the name and the groups of the events from here, not from the agent-written H line.
                downstreamTarget.headers.emplace_back(kRegistryMetadataHeader, registryMetadata(name, groups));
                downstreamTarget.httpMetrics = metrics;
                forwarder.forward(std::move(authReq), responder, std::move(downstreamTarget), postProcess);
            }
            catch (const std::exception&)
            {
                if (metrics != nullptr)
                {
                    metrics->responses.count(503);
                }
                responder->send(
                    remoted::http::HttpResponse::json(503, R"({"error":"Service unavailable","code":503})"));
            }
        };

        return [forwardBatch = std::move(forwardBatch), metrics, sources = std::move(sources)](
                   std::shared_ptr<const remoted::auth::AuthenticatedRequest> authReq,
                   std::shared_ptr<remoted::http::IHttpResponder> responder)
        {
            const auto err = validatePayloadIdentity(*authReq);
            if (err != remoted::auth::AuthError::None)
            {
                // Pass the authenticated agent id: this rejection happens AFTER the MAC verified, so
                // naming the agent that signed the request is what makes the resulting warning
                // actionable (see errorResponseFor()). errorResponseFor() counts the WHY
                // (remoted.auth.reject.payload_mismatch); the WHAT -- this endpoint answered a 400 --
                // is counted here, the single place this response is sent.
                auto rejection = remoted::endpoints::errorResponseFor(err, authReq->agentId);
                if (metrics != nullptr)
                {
                    metrics->responses.count(rejection.status);
                }
                responder->send(std::move(rejection));
                return;
            }

            std::string name = sources.nameOf ? sources.nameOf(authReq->agentId) : std::string {};
            if (!sources.groups)
            {
                forwardBatch(std::move(authReq), std::move(responder), name, std::nullopt);
                return;
            }

            // Only an established membership names groups. Any other verdict forwards the batch
            // without them: events are not held back for the agent database, and a membership the
            // manager cannot state is not replaced by the one the request states.
            const std::string agentId = authReq->agentId;
            sources.groups->resolveSelector(
                agentId,
                [forwardBatch, authReq = std::move(authReq), responder = std::move(responder), name = std::move(name)](
                    remoted::endpoints::GroupVerdict verdict) mutable
                {
                    std::optional<std::vector<std::string>> groups;
                    if (verdict.kind == remoted::endpoints::GroupVerdictKind::Selector)
                    {
                        groups = splitSelector(verdict.selector);
                    }
                    forwardBatch(std::move(authReq), std::move(responder), name, groups);
                });
        };
    }

} // namespace remoted::endpoints::stateless
