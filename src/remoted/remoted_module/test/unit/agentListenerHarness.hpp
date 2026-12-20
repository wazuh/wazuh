/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_TEST_AGENT_LISTENER_HARNESS_HPP
#define _REMOTED_TEST_AGENT_LISTENER_HARNESS_HPP

// The agent listener as RemotedModuleFacade builds it, on ANY IHttpServer a backend profile's factory
// returns: the wire matrix runs its sub-rows against this, and a later backend swaps only the profile.
//
// wire() copies the facade's startHttpServer() (remotedModuleFacade.hpp) piece by piece, in the same
// order, with the same builders and the same derivations, for every route of the agent listener:
// GET /, GET /cacerts, /stateless, /stats, /config, /stateful, /download, /control, /scan/vd and
// POST /enroll. What differs from the facade is marked, and only that, by "Forced deviation"
// comments: the facade reads fixed host paths and ports a test cannot use, and installs
// process-wide or log-only pieces a test must not.
//
// What holds the copy to the facade: agentWireFacade_test.cpp checks that both register the same
// routes and answer the same frozen rows where the facade can answer without the fake services. For
// the routes behind the bearer gateway that cross-check ends at the gateway's 401 (the facade reads
// the host's client.keys): which handler, downstream socket, response mode and decoder hang from each
// of those routes is the same here and in the facade by construction of this copy, not by a test.
//
// Declared deviation: the harness starts from a zeroed remoted_module_config_t, not from the defaults
// secure.c fills in production (enrollment disabled, every rate, timeout and pool size at 0, i.e. the
// module's own fallback). A sub-row that depends on one of those defaults sets it explicitly.
//
// Forced deviation: the four thread pools whose 0 the module resolves from the host's CPU count (the
// transport's I/O threads and handler workers, the downstream I/O and post-processing threads) are
// fixed small in baseModuleConfig(), so every harness runs the same pools on any host. A sub-row that
// needs another size sets it.
//
// The services behind the listener are the existing fakes, a scripted HTTP-over-UDS one for the
// engine and inventory sync, and a scripted authd (fakeAuthdServer.hpp); each records the request it
// received, and the engine, inventory sync and authd ones hold the requests the test selects. Each
// one can be stopped on its own. Test-only routes (/test/...) provide the holds, the throwing
// handler, the worker blocker and the budget holder the scenarios need.
//
// The read-only signals below (requests counted in flight, the authd client's queue depth, the
// instants a blocked worker and the fake authd finished, the slot and deferred counters) exist to
// synchronise a scenario on a state, never to be asserted as its outcome.
//
// Every wait in here has a deadline and waits on a predicate, never on arrival order.

#include "auth/authTypes.hpp"
#include "auth/keystore.hpp"
#include "auth/passwordKeySource.hpp"
#include "auth/tokenKeySource.hpp"
#include "common/requestOutcomeMetrics.hpp"
#include "common/vdClient.hpp"
#include "control/agentRegistry.hpp"
#include "control/controlConfig.hpp"
#include "control/controlHandler.hpp"
#include "control/hashCache.hpp"
#include "control/metrics.hpp"
#include "control/registryAgentGroupSource.hpp"
#include "control/registryLookup.hpp"
#include "control/taskClient.hpp"
#include "control/wazuhDBClient.hpp"
#include "decoding/bodyDecoder.hpp"
#include "downstream/asioUdsHttpClient.hpp"
#include "downstream/deferredForwarder.hpp"
#include "downstream/deferredWorkLimiter.hpp"
#include "downstream/downstreamConfig.hpp"
#include "downstream/forwarderMetrics.hpp"
#include "endpoints/agentRequestLimiter.hpp"
#include "endpoints/authGateway.hpp"
#include "endpoints/cacertsEndpoint.hpp"
#include "endpoints/configEndpoint.hpp"
#include "endpoints/controlEndpoint.hpp"
#include "endpoints/downloadEndpoint.hpp"
#include "endpoints/rateLimitGate.hpp"
#include "endpoints/scanVdEndpoint.hpp"
#include "endpoints/statefulEndpoint.hpp"
#include "endpoints/statelessEndpoint.hpp"
#include "endpoints/statsEndpoint.hpp"
#include "endpoints/taskManagerWpkAuthorizer.hpp"
#include "enrollment/authdClient.hpp"
#include "enrollment/enrollmentAuthenticator.hpp"
#include "enrollment/enrollmentConfig.hpp"
#include "enrollment/enrollmentEndpoint.hpp"
#include "enrollment/metrics.hpp"
#include "fakeAuthdServer.hpp"
#include "fakeTaskServer.hpp"
#include "fakeUdsServer.hpp"
#include "fakeVdServer.hpp"
#include "http_server/IHttpServer.hpp"
#include "http_server/caCertificateSource.hpp"
#include "http_server/caRecordEvents.hpp"
#include "http_server/endpointRateLimiter.hpp"
#include "http_server/httpServerConfig.hpp"
#include "jwt/base64Url.hpp"
#include "jwt/canonicalAgentId.hpp"
#include "jwt/hmacSha256.hpp"
#include "jwt/jwtRequestTokenSigner.hpp"
#include "jwt/secureBytes.hpp"
#include "remotedModuleFacade.hpp"
#include "remoted_module.h"
#include "scanvd/scanVdHandler.hpp"
#include "scanvd/scanVdMetrics.hpp"
#include "udsHttpTestServer.hpp"
#include "wireRow.hpp"
#include "wireTlsClient.hpp"

#include <wazuh_metrics/manager.hpp>

#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace remoted::test::wire
{
    // ---------------------------------------------------------------------------------------------
    // Agents of the harness's client.keys
    // ---------------------------------------------------------------------------------------------

    struct TestAgent
    {
        remoted::auth::AgentId id;
        std::string canonical; ///< Its id as client.keys and X-Wazuh-Agent-Id spell it.
        std::vector<std::uint8_t> key;
        std::string addressRule; ///< client.keys' third column.
    };

    /// Agent A: registered from `any` address.
    inline const TestAgent& agentA()
    {
        static const TestAgent agent {1, "001", std::vector<std::uint8_t>(32, 0x0A), "any"};
        return agent;
    }

    /// Agent B: registered from `any` address, a second identity next to A.
    inline const TestAgent& agentB()
    {
        static const TestAgent agent {2, "002", std::vector<std::uint8_t>(32, 0x0B), "any"};
        return agent;
    }

    /// Agent C: registered from an address no test connects from (the rule never matches).
    inline const TestAgent& agentC()
    {
        static const TestAgent agent {3, "003", std::vector<std::uint8_t>(32, 0x0C), "10.9.9.9"};
        return agent;
    }

    /// An id absent from client.keys.
    constexpr remoted::auth::AgentId kUnknownAgentId {999};

    /// A `wazuh-agent+jwt` for @p id signed with @p key, issued @p ageSeconds ago (negative: in the
    /// future). Exactly what the agent sends: the shared signer, a fresh jti per call.
    inline std::string bearerFor(remoted::auth::AgentId id, const std::vector<std::uint8_t>& key, long ageSeconds = 0)
    {
        const jwt_profile::v1::SecureBytes secret {key.data(), key.size()};
        const auto token = jwt_profile::v1::JwtRequestTokenSigner::sign(
            jwt_profile::v1::CanonicalAgentId::fromNumeric(id),
            secret,
            std::chrono::system_clock::now() - std::chrono::seconds {ageSeconds});
        return token ? *token : std::string {};
    }

    inline std::string bearerFor(const TestAgent& agent, long ageSeconds = 0)
    {
        return bearerFor(agent.id, agent.key, ageSeconds);
    }

    /// A token of the profile's exact shape whose `kid` is not an agent id: well-formed, signed with
    /// A's key over A's claims, but the key it names cannot be read.
    inline std::string bearerWithUnreadableKid()
    {
        using namespace jwt_profile::v1;
        const auto agent = CanonicalAgentId::fromNumeric(agentA().id);
        const auto iat = static_cast<std::int64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
                .count());
        const std::string header = R"({"alg":"HS256","kid":"not-an-agent","typ":"wazuh-agent+jwt"})";
        std::string signingInput =
            base64UrlEncode(header) + "." +
            base64UrlEncode(JwtRequestTokenSigner::payloadJson(agent, iat, "AAAAAAAAAAAAAAAAAAAAAA"));
        const SecureBytes secret {agentA().key.data(), agentA().key.size()};
        HmacSha256Digest mac {};
        hmacSha256(secret, signingInput, mac);
        return signingInput + "." + base64UrlEncode(mac.data(), mac.size());
    }

    // ---------------------------------------------------------------------------------------------
    // Request bytes
    // ---------------------------------------------------------------------------------------------

    /// One request as raw bytes: request line, `Host`, the extra fields in order, `Content-Length` when
    /// there is a body (unless @p contentLength says otherwise), the blank line and the body.
    struct RequestSpec
    {
        std::string method {"POST"};
        std::string target {"/"};
        std::string version {"HTTP/1.1"};
        std::vector<std::pair<std::string, std::string>> headers;
        std::string body;
        /// Overrides the Content-Length field: empty = the body size when there is a body; "-" = none.
        std::string contentLength;
    };

    inline std::string renderRequest(const RequestSpec& spec)
    {
        std::string out = spec.method + " " + spec.target + " " + spec.version + "\r\n";
        out += "Host: 127.0.0.1\r\n";
        for (const auto& [name, value] : spec.headers)
        {
            out += name + ": " + value + "\r\n";
        }
        if (spec.contentLength.empty())
        {
            if (!spec.body.empty())
            {
                out += "Content-Length: " + std::to_string(spec.body.size()) + "\r\n";
            }
        }
        else if (spec.contentLength != "-")
        {
            out += "Content-Length: " + spec.contentLength + "\r\n";
        }
        out += "\r\n";
        out += spec.body;
        return out;
    }

    /// The fields an agent puts on every bearer request: protocol-version 1 and its token.
    inline std::vector<std::pair<std::string, std::string>> agentHeaders(const TestAgent& agent)
    {
        return {{"protocol-version", "1"}, {"Authorization", "Bearer " + bearerFor(agent)}};
    }

    /// A bearer request of @p agent to @p target.
    inline std::string agentRequest(const TestAgent& agent,
                                    const std::string& target,
                                    const std::string& body,
                                    std::vector<std::pair<std::string, std::string>> extra = {})
    {
        RequestSpec spec;
        spec.target = target;
        spec.headers = agentHeaders(agent);
        spec.headers.insert(spec.headers.end(), extra.begin(), extra.end());
        spec.body = body;
        return renderRequest(spec);
    }

    /// The ordinal a request carries (`"ordinal":N` in its body, or `ordinal=N` in its query).
    inline std::optional<long> ordinalOf(const std::string& target, const std::string& body)
    {
        static const std::regex kBody {R"re("ordinal"\s*:\s*(\d+))re"};
        static const std::regex kQuery {R"re([?&]ordinal=(\d+))re"};
        std::smatch match;
        if (std::regex_search(body, match, kBody) || std::regex_search(target, match, kQuery))
        {
            return std::stol(match[1]);
        }
        return std::nullopt;
    }

    // ---------------------------------------------------------------------------------------------
    // Scripted HTTP-over-UDS service (engine, inventory sync)
    // ---------------------------------------------------------------------------------------------

    /// One request a fake service received.
    struct RecordedRequest
    {
        std::size_t arrival {0}; ///< 0-based position among this service's arrivals.
        std::string target;
        std::unordered_map<std::string, std::string> headers; ///< Lower-cased names.
        std::string body;
        std::optional<long> ordinal;
        std::string agentId; ///< X-Wazuh-Agent-Id.
    };

    struct ScriptedResponse
    {
        int status {200};
        std::string body;
        std::string contentType {"application/json"};
        /// Further header fields, in order, after Content-Type (e.g. Retry-After).
        std::vector<std::pair<std::string, std::string>> headers;
    };

    /**
     * @brief The engine's event ingress or the inventory sync server: answers each request with a
     *        fixed scripted response (or the one set for its ordinal), records it, and holds the ones a
     *        predicate selects until the test releases them.
     */
    class FakeHttpService
    {
    public:
        using Predicate = std::function<bool(const RecordedRequest&)>;

        FakeHttpService(std::string socketPath,
                        std::string name,
                        const std::vector<std::string>& paths,
                        ScriptedResponse defaultResponse)
            : m_defaultResponse {std::move(defaultResponse)}
            , m_server {std::make_unique<UdsHttpTestServer>(std::move(socketPath), std::move(name))}
        {
            for (const auto& path : paths)
            {
                m_server->addRoute(
                    wazuh::uds_http::Method::Post,
                    path,
                    wazuh::uds_http::RouteOptions {wazuh::uds_http::RouteClass::Data},
                    [](const wazuh::uds_http::HttpRequest&) {},
                    [this]
                    {
                        return TestHandler {
                            [this](const wazuh::uds_http::HttpRequest& request, wazuh::uds_http::HttpResponse& response)
                            { handle(request, response); }};
                    });
            }
            m_server->start();
        }

        FakeHttpService(const FakeHttpService&) = delete;
        FakeHttpService& operator=(const FakeHttpService&) = delete;

        ~FakeHttpService()
        {
            shutdown();
        }

        /// Ends every hold and stops the service: once this returns its socket is gone, so a client
        /// can no longer reach it. What it recorded stays readable.
        void stop()
        {
            shutdown();
            m_server.reset();
        }

        /// From now on, requests @p predicate selects are held until released.
        void holdWhere(Predicate predicate)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_hold = std::move(predicate);
        }

        /// Releases the held requests @p predicate selects (the hold predicate stays in force).
        void releaseWhere(const Predicate& predicate)
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                for (const auto arrival : m_held)
                {
                    if (predicate(m_requests[arrival]))
                    {
                        m_released.insert(arrival);
                    }
                }
            }
            m_cv.notify_all();
        }

        /// Drops the hold predicate and releases every held request.
        void releaseAll()
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_hold = nullptr;
                m_released.insert(m_held.begin(), m_held.end());
            }
            m_cv.notify_all();
        }

        /// Ends every hold for good (teardown).
        void shutdown()
        {
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                m_shutdown = true;
                m_hold = nullptr;
            }
            m_cv.notify_all();
        }

        /// Waits until at least @p count requests have arrived.
        bool awaitArrivals(std::size_t count, Millis timeout)
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            return m_cv.wait_for(lock, timeout, [&] { return m_requests.size() >= count; });
        }

        /// Waits until at least @p count requests are being held.
        bool awaitHeldCount(std::size_t count, Millis timeout)
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            return m_cv.wait_for(lock, timeout, [&] { return m_held.size() >= count; });
        }

        std::size_t heldCount() const
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            return m_held.size();
        }

        std::vector<RecordedRequest> requests() const
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            return m_requests;
        }

        void setResponseForOrdinal(long ordinal, ScriptedResponse response)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_byOrdinal[ordinal] = std::move(response);
        }

    private:
        /// Longest a request is ever held: a forgotten release fails the test, never hangs it.
        static constexpr Millis kMaxHold {30000};

        void handle(const wazuh::uds_http::HttpRequest& request, wazuh::uds_http::HttpResponse& response)
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            RecordedRequest record;
            record.arrival = m_requests.size();
            record.target = request.target;
            record.headers = request.headers;
            record.body = request.body;
            record.ordinal = ordinalOf(request.target, request.body);
            if (const auto it = request.headers.find("x-wazuh-agent-id"); it != request.headers.end())
            {
                record.agentId = it->second;
            }
            m_requests.push_back(record);
            const auto arrival = record.arrival;
            if (!m_shutdown && m_hold && m_hold(record))
            {
                m_held.insert(arrival);
                m_cv.notify_all();
                m_cv.wait_for(lock, kMaxHold, [&] { return m_shutdown || m_released.count(arrival) == 1; });
                m_held.erase(arrival);
            }
            else
            {
                m_cv.notify_all();
            }
            ScriptedResponse scripted = m_defaultResponse;
            if (record.ordinal)
            {
                if (const auto it = m_byOrdinal.find(*record.ordinal); it != m_byOrdinal.end())
                {
                    scripted = it->second;
                }
            }
            lock.unlock();
            response.status = scripted.status;
            response.body = scripted.body;
            if (!scripted.body.empty())
            {
                response.headers.emplace_back("Content-Type", scripted.contentType);
            }
            for (const auto& header : scripted.headers)
            {
                response.headers.push_back(header);
            }
        }

        mutable std::mutex m_mutex;
        std::condition_variable m_cv;
        ScriptedResponse m_defaultResponse;
        std::map<long, ScriptedResponse> m_byOrdinal;
        Predicate m_hold;
        std::set<std::size_t> m_held;
        std::set<std::size_t> m_released;
        std::vector<RecordedRequest> m_requests;
        bool m_shutdown {false};
        // Last on purpose: destroyed first, so its workers are joined while the state they use is here.
        std::unique_ptr<UdsHttpTestServer> m_server;
    };

    // ---------------------------------------------------------------------------------------------
    // Test-only routes
    // ---------------------------------------------------------------------------------------------

    enum class TestRoute
    {
        Hold,   ///< /test/hold: keeps each responder, by ordinal, until the test sends through it.
        Budget, ///< /test/budget: counts against the in-flight budget and keeps request AND responder.
        Block,  ///< /test/block: blocks its worker until released.
    };

    constexpr auto kThrowRoute = "/test/throw";
    constexpr auto kHoldRoute = "/test/hold";
    constexpr auto kBudgetRoute = "/test/budget";
    constexpr auto kBlockRoute = "/test/block";
    constexpr auto kPoolRoute = "/test/pool";

    /// The routes' shared state; the route lambdas co-own it, so it outlives the route table.
    struct TestRouteState
    {
        std::mutex mutex;
        std::condition_variable cv;
        std::map<long, std::shared_ptr<remoted::http::IHttpResponder>> held;
        std::map<long,
                 std::pair<std::shared_ptr<const remoted::http::HttpRequest>,
                           std::shared_ptr<remoted::http::IHttpResponder>>>
            budget;
        std::size_t blocked {0};
        bool blockReleased {false};
        /// Monotonic instant each /test/block handler finished (its response sent), in order.
        std::vector<SteadyClock::time_point> blockEnds;
        /// /test/pool handlers entered while blockReleased was still false.
        std::size_t poolEnteredBeforeRelease {0};
        bool shutdown {false};
        long anonymous {-1}; ///< Key for a held request without an ordinal (negative, decreasing).
    };

    inline remoted::http::HttpResponse ordinalResponse(long ordinal)
    {
        return remoted::http::HttpResponse::json(200, R"({"ordinal":)" + std::to_string(ordinal) + "}");
    }

    /// A no-op guard's callable runs on destruction: declared after the harness, it releases every
    /// hold on every exit path, before the harness itself goes.
    class ReleaseGuard
    {
    public:
        explicit ReleaseGuard(std::function<void()> release)
            : m_release {std::move(release)}
        {
        }
        ReleaseGuard(const ReleaseGuard&) = delete;
        ReleaseGuard& operator=(const ReleaseGuard&) = delete;
        ~ReleaseGuard()
        {
            if (m_release)
            {
                m_release();
            }
        }

    private:
        std::function<void()> m_release;
    };

    /**
     * @brief The module configuration every sub-row starts from: a zeroed struct (not secure.c's
     *        defaults: see the declared deviation at the top) plus the forced deviations -- the
     *        loopback bind address, the certificates of the shared PKI, the cluster and manager
     *        version /control needs, the four host-sized thread pools fixed (see the forced deviation
     *        at the top) -- and the two switches a zeroed struct would turn OFF but remoted always
     *        resolves ON (request and response content coding).
     */
    inline remoted_module_config_t baseModuleConfig()
    {
        const auto& pki = sharedWirePki();
        remoted_module_config_t config {};
        // Forced deviation: the bind address (the default listens on every interface; the test
        // listener, with its control routes, is reachable from this host only).
        std::snprintf(config.bind_address, sizeof(config.bind_address), "%s", "127.0.0.1");
        // Forced deviation: certificates (the facade reads /etc/wazuh-manager/certs/...).
        std::snprintf(config.certificate_path, sizeof(config.certificate_path), "%s", pki.serverCertPath.c_str());
        std::snprintf(config.private_key_path, sizeof(config.private_key_path), "%s", pki.serverKeyPath.c_str());
        std::snprintf(config.ca_path, sizeof(config.ca_path), "%s", pki.caCertPath.c_str());
        std::snprintf(config.ca_certificate_path, sizeof(config.ca_certificate_path), "%s", pki.caDocumentPath.c_str());
        std::snprintf(config.cluster_name, sizeof(config.cluster_name), "%s", "wazuh");
        // ControlConfig with a fixed manager version; allow_higher_versions stays false.
        std::snprintf(config.manager_version, sizeof(config.manager_version), "%s", "5.0.0");
        config.allow_higher_versions = false;
        // Forced deviation: thread pools (0 resolves to the host's CPU count, the handler workers to
        // twice that). Fixed at the member defaults of HttpServerConfig and DownstreamConfig: the
        // number of threads of a harness does not depend on the host.
        config.io_threads = 2;
        config.http_worker_threads = 4;
        config.downstream_io_threads = 1;
        config.downstream_post_process_threads = 4;
        config.http_content_encoding_enabled = true;
        config.http_response_content_encoding_enabled = true;
        return config;
    }

    /// What /download serves to agent A (group "default"): known, compressible, several chunks long.
    inline std::string downloadResourceContent()
    {
        std::string content;
        for (int i = 0; content.size() < 150 * 1024; ++i)
        {
            content += "agent.conf line " + std::to_string(i) + "\n";
        }
        return content;
    }

    /// The offset the fake vulnerability detector reports.
    constexpr std::uint64_t kVdFeedOffset {12345};

    /**
     * @brief The two files /enroll's key sources read, written verbatim into the harness's directory
     *        before anything is wired (both sources load them once, synchronously, as they are built).
     *        Empty: the file does not exist.
     */
    struct EnrollmentFiles
    {
        std::optional<std::string> authdPassword; ///< authd.pass, the password mode's secret.
        std::optional<std::string> tokenStore;    ///< enrollment_tokens.json, the enrollment tokens.
    };

    /// The fake services behind the listener, each of which can be stopped on its own.
    enum class FakeService
    {
        Engine,
        InventorySync,
        WazuhDb,
        TaskManager,
        VulnerabilityDetector,
        Authd,
    };

    class AgentListenerHarness
    {
    public:
        /**
         * @param profile The backend: its factory builds the IHttpServer everything is wired on.
         * @param config  Fixed here, before anything is derived from it (decoding switch, caps, quotas).
         * @param enrollmentFiles What /enroll's password and token sources find on disk.
         */
        AgentListenerHarness(const BackendProfile& profile,
                             const remoted_module_config_t& config,
                             EnrollmentFiles enrollmentFiles = {})
            : m_profile {profile}
            , m_config {config}
            , m_enrollmentFiles {std::move(enrollmentFiles)}
        {
            char pattern[] = "/tmp/rmt_wire_harness_XXXXXX";
            const char* created = ::mkdtemp(pattern);
            if (created == nullptr)
            {
                throw std::runtime_error("cannot create the harness directory");
            }
            m_root = created;
            try
            {
                prepareFiles();
                startServices();
                wire();
            }
            catch (...)
            {
                // The destructor does not run for a constructor that throws.
                releaseEverything(/*forGood=*/true);
                teardown();
                std::error_code ignored;
                std::filesystem::remove_all(m_root, ignored);
                throw;
            }
        }

        AgentListenerHarness(const AgentListenerHarness&) = delete;
        AgentListenerHarness& operator=(const AgentListenerHarness&) = delete;

        ~AgentListenerHarness()
        {
            releaseEverything(/*forGood=*/true);
            teardown();
            std::error_code ignored;
            std::filesystem::remove_all(m_root, ignored);
        }

        /// Phase one: the test may add routes or adjust the transport configuration before start().
        void configure(const std::function<void(remoted::http::IHttpServer&, remoted::http::HttpServerConfig&)>& fn)
        {
            fn(*m_server, m_httpConfig);
        }

        /**
         * @brief Phase two: installs the CA hook and starts the transport on a free port, retrying with
         *        another port when the one obtained was taken in between.
         *
         * @return Empty on success, the last start error otherwise.
         */
        std::string start()
        {
            // Installed last, just before the transport builds the source (as in the facade).
            m_httpConfig.onCaRecordReady = [sourceHandle = m_caSourceHandle, mailboxHandle = m_caMailboxHandle](
                                               std::shared_ptr<remoted::http::CaCertificateSource> source,
                                               std::shared_ptr<remoted::http::CaRecordEventMailbox> mailbox)
            {
                *sourceHandle = std::move(source);
                *mailboxHandle = std::move(mailbox);
            };

            std::string lastError = "no free port";
            for (int attempt = 0; attempt < 5; ++attempt)
            {
                // Forced deviation: port (the facade binds the configured one).
                const auto port = findFreePort();
                if (port == 0)
                {
                    continue;
                }
                m_httpConfig.port = port;
                try
                {
                    m_server->start(m_httpConfig);
                    m_port = port;
                    return {};
                }
                catch (const std::exception& e)
                {
                    lastError = e.what();
                }
            }
            return lastError;
        }

        std::uint16_t port() const
        {
            return m_port;
        }

        const BackendProfile& profile() const
        {
            return m_profile;
        }

        /// The transport configuration as derived (buildHttpServerConfig + agentByteShare + deviations).
        const remoted::http::HttpServerConfig& httpConfig() const
        {
            return m_httpConfig;
        }

        const remoted::auth::AuthConfig& authConfig() const
        {
            return m_authConfig;
        }

        std::size_t agentByteShare() const
        {
            return m_agentByteShare;
        }

        std::size_t maxRequestsPerAgent() const
        {
            return m_maxRequestsPerAgent;
        }

        /// The per-agent limiter the gateway admits through, for its read-only accessors.
        const remoted::endpoints::AgentRequestLimiter& agentLimiter() const
        {
            return *m_agentLimiter;
        }

        /**
         * @brief Waits until no agent holds a slot of the per-agent limiter, at most @p timeout.
         *
         * The limiter offers no notification, so its read-only count is polled against the deadline,
         * yielding between reads: the wait ends as soon as the count reaches zero.
         */
        bool awaitAgentSlotsReleased(Millis timeout) const
        {
            const auto deadline = SteadyClock::now() + timeout;
            while (m_agentLimiter->trackedAgents() != 0)
            {
                if (SteadyClock::now() >= deadline)
                {
                    return false;
                }
                std::this_thread::yield();
            }
            return true;
        }

        /**
         * @brief Waits until no agent holds a slot of the per-agent limiter AND no deferred-work slot is
         *        in use, at most @p timeout. Polled like awaitAgentSlotsReleased(): neither offers a
         *        notification.
         */
        bool awaitAgentSlotsAndDeferredReleased(Millis timeout) const
        {
            const auto deadline = SteadyClock::now() + timeout;
            while (m_agentLimiter->trackedAgents() != 0 || m_deferredLimiter->inFlight() != 0)
            {
                if (SteadyClock::now() >= deadline)
                {
                    return false;
                }
                std::this_thread::yield();
            }
            return true;
        }

        /// The listener's transport counters right now, read in one place: what the synchronisation
        /// predicates below look at, never an expectation.
        remoted::http::TransportDiagnostics transportCounters() const
        {
            return m_server->diagnostics();
        }

        /// Requests holding a reservation of the in-flight byte budget right now (a synchronisation
        /// predicate only, never an expectation).
        std::size_t countedRequestsInFlight() const
        {
            return transportCounters().budgetInFlightCount;
        }

        /// Connections the listener holds open right now, from the start of their TLS handshake until it
        /// has processed their close (a synchronisation predicate only, never an expectation).
        std::size_t openConnections() const
        {
            return transportCounters().connectionsOpen;
        }

        /// Waits until openConnections() is @p count, at most @p timeout (polled).
        bool awaitOpenConnections(std::size_t count, Millis timeout) const
        {
            const auto deadline = SteadyClock::now() + timeout;
            while (openConnections() != count)
            {
                if (SteadyClock::now() >= deadline)
                {
                    return false;
                }
                std::this_thread::yield();
            }
            return true;
        }

        /// Waits until countedRequestsInFlight() is @p count, at most @p timeout (polled).
        bool awaitCountedRequestsInFlight(std::size_t count, Millis timeout) const
        {
            const auto deadline = SteadyClock::now() + timeout;
            while (countedRequestsInFlight() != count)
            {
                if (SteadyClock::now() >= deadline)
                {
                    return false;
                }
                std::this_thread::yield();
            }
            return true;
        }

        /// Enrollment requests waiting in the authd client's queue for a worker right now (a
        /// synchronisation predicate only, never an expectation).
        std::size_t authdQueueDepth() const
        {
            return m_authdClient->queueDiagnostics().depth;
        }

        /// Waits until authdQueueDepth() is @p depth, at most @p timeout (polled).
        bool awaitAuthdQueueDepth(std::size_t depth, Millis timeout) const
        {
            const auto deadline = SteadyClock::now() + timeout;
            while (authdQueueDepth() != depth)
            {
                if (SteadyClock::now() >= deadline)
                {
                    return false;
                }
                std::this_thread::yield();
            }
            return true;
        }

        FakeHttpService& engine()
        {
            return *m_engine;
        }

        FakeHttpService& inventorySync()
        {
            return *m_inventorySync;
        }

        FakeTaskServer& taskManager()
        {
            return *m_taskServer;
        }

        FakeVdServer& vulnerabilityDetector()
        {
            return *m_vdServer;
        }

        /// The fake authd behind /enroll (its socket is the AuthdClient's).
        FakeAuthdServer& authd()
        {
            return *m_authd;
        }

        /**
         * @brief Stops one fake service: its socket goes away, so the listener's client for it can no
         *        longer connect. Engine, inventory sync, wazuh-db and authd keep their records readable;
         *        the task manager and the vulnerability detector are destroyed, and their accessors must
         *        not be used afterwards.
         */
        void stopService(FakeService service)
        {
            switch (service)
            {
                case FakeService::Engine: m_engine->stop(); break;
                case FakeService::InventorySync: m_inventorySync->stop(); break;
                case FakeService::WazuhDb: m_wdbServer->stop(); break;
                case FakeService::TaskManager: m_taskServer.reset(); break;
                case FakeService::VulnerabilityDetector: m_vdServer.reset(); break;
                case FakeService::Authd: m_authd->stop(); break;
            }
        }

        /// The commands wazuh-db received, in order.
        std::vector<std::string> wazuhDbRequests() const
        {
            std::lock_guard<std::mutex> lock {m_recordMutex};
            return m_wdbRequests;
        }

        /// Waits until the commands wazuh-db received satisfy @p predicate, at most @p timeout.
        bool awaitWazuhDbRequests(const std::function<bool(const std::vector<std::string>&)>& predicate, Millis timeout)
        {
            std::unique_lock<std::mutex> lock {m_recordMutex};
            return m_recordCv.wait_for(lock, timeout, [&] { return predicate(m_wdbRequests); });
        }

        /// Waits until the agent registry holds an established group membership for @p agent (what
        /// /stateless reads from memory and /download reuses), at most @p timeout.
        bool awaitGroupsEstablished(remoted::auth::AgentId agent, Millis timeout) const
        {
            const auto deadline = SteadyClock::now() + timeout;
            for (;;)
            {
                const auto entry = m_agentRegistry ? m_agentRegistry->get(agent) : nullptr;
                if (entry != nullptr && entry->groupsRefreshedAtSec != 0)
                {
                    return true;
                }
                if (SteadyClock::now() >= deadline)
                {
                    return false;
                }
                std::this_thread::yield();
            }
        }

        /// The bodies of the scans the vulnerability detector received, in order.
        std::vector<std::string> vdScanRequests() const
        {
            std::lock_guard<std::mutex> lock {m_recordMutex};
            return m_vdScanBodies;
        }

        /// The /download resource of group "default" (its path and content).
        std::string downloadResourcePath() const
        {
            return m_root + "/shared/default/merged.mg";
        }

        // --- Test routes ---------------------------------------------------------------------------

        /// Waits until @p route holds at least @p count requests.
        bool awaitHeld(TestRoute route, std::size_t count, Millis timeout)
        {
            std::unique_lock<std::mutex> lock {m_routes->mutex};
            return m_routes->cv.wait_for(lock, timeout, [&] { return heldLocked(route) >= count; });
        }

        std::size_t heldCount(TestRoute route)
        {
            std::lock_guard<std::mutex> lock {m_routes->mutex};
            return heldLocked(route);
        }

        /// The ordinals @p route (/test/hold or /test/budget) holds right now, ascending.
        std::vector<long> heldOrdinals(TestRoute route = TestRoute::Hold)
        {
            std::lock_guard<std::mutex> lock {m_routes->mutex};
            std::vector<long> out;
            if (route == TestRoute::Hold)
            {
                for (const auto& [ordinal, responder] : m_routes->held)
                {
                    out.push_back(ordinal);
                }
            }
            else if (route == TestRoute::Budget)
            {
                for (const auto& [ordinal, entry] : m_routes->budget)
                {
                    out.push_back(ordinal);
                }
            }
            return out;
        }

        /// Answers the request /test/hold holds under @p ordinal with @p response, ON THIS THREAD, and
        /// returns once send() has returned. False when nothing is held under that ordinal.
        bool sendHeld(long ordinal, remoted::http::HttpResponse response)
        {
            std::shared_ptr<remoted::http::IHttpResponder> responder;
            {
                std::lock_guard<std::mutex> lock {m_routes->mutex};
                const auto it = m_routes->held.find(ordinal);
                if (it == m_routes->held.end())
                {
                    return false;
                }
                responder = std::move(it->second);
                m_routes->held.erase(it);
            }
            responder->send(std::move(response));
            return true;
        }

        /// sendHeld() for @p route: /test/hold as above; /test/budget drops the request it kept (and so
        /// its reservation) before answering, as releaseEverything() does. Always false for /test/block.
        bool sendHeld(TestRoute route, long ordinal, remoted::http::HttpResponse response)
        {
            if (route == TestRoute::Hold)
            {
                return sendHeld(ordinal, std::move(response));
            }
            if (route != TestRoute::Budget)
            {
                return false;
            }
            std::pair<std::shared_ptr<const remoted::http::HttpRequest>, std::shared_ptr<remoted::http::IHttpResponder>>
                entry;
            {
                std::lock_guard<std::mutex> lock {m_routes->mutex};
                const auto it = m_routes->budget.find(ordinal);
                if (it == m_routes->budget.end())
                {
                    return false;
                }
                entry = std::move(it->second);
                m_routes->budget.erase(it);
            }
            entry.first.reset();
            entry.second->send(std::move(response));
            return true;
        }

        /**
         * @brief The monotonic instant the @p nth (1-based) /test/block handler finished, taken on its
         *        worker; waits at most @p timeout for it. Empty if it did not finish in time.
         */
        std::optional<SteadyClock::time_point> awaitBlockHandlerEnd(std::size_t nth, Millis timeout)
        {
            std::unique_lock<std::mutex> lock {m_routes->mutex};
            if (nth == 0 || !m_routes->cv.wait_for(lock, timeout, [&] { return m_routes->blockEnds.size() >= nth; }))
            {
                return std::nullopt;
            }
            return m_routes->blockEnds[nth - 1];
        }

        /**
         * @brief Lets every worker /test/block holds go on.
         *
         * @return How many /test/pool handlers had been entered before the release, read under the
         *         same lock that sets it: any at all ran while the blocked workers were held.
         */
        std::size_t releaseBlocked()
        {
            std::size_t poolEnteredBeforeRelease = 0;
            {
                std::lock_guard<std::mutex> lock {m_routes->mutex};
                poolEnteredBeforeRelease = m_routes->poolEnteredBeforeRelease;
                m_routes->blockReleased = true;
            }
            m_routes->cv.notify_all();
            return poolEnteredBeforeRelease;
        }

        /// Releases every hold (test routes and services) when it goes out of scope. Declare it after
        /// the harness.
        [[nodiscard]] std::unique_ptr<ReleaseGuard> releaseOnExit()
        {
            return std::make_unique<ReleaseGuard>([this] { releaseEverything(/*forGood=*/false); });
        }

        /// Releases every hold now: held responders answered 200, budget holds dropped, blocked workers
        /// freed, held service requests answered.
        void releaseEverything(bool forGood)
        {
            std::map<long, std::shared_ptr<remoted::http::IHttpResponder>> held;
            std::map<long,
                     std::pair<std::shared_ptr<const remoted::http::HttpRequest>,
                               std::shared_ptr<remoted::http::IHttpResponder>>>
                budget;
            {
                std::lock_guard<std::mutex> lock {m_routes->mutex};
                held.swap(m_routes->held);
                budget.swap(m_routes->budget);
                m_routes->blockReleased = true;
                m_routes->shutdown = m_routes->shutdown || forGood;
            }
            m_routes->cv.notify_all();
            for (auto& [ordinal, responder] : held)
            {
                responder->send(ordinalResponse(ordinal));
            }
            for (auto& [ordinal, entry] : budget)
            {
                entry.first.reset();
                entry.second->send(ordinalResponse(ordinal));
            }
            if (m_engine)
            {
                forGood ? m_engine->shutdown() : m_engine->releaseAll();
            }
            if (m_inventorySync)
            {
                forGood ? m_inventorySync->shutdown() : m_inventorySync->releaseAll();
            }
            if (m_authd)
            {
                forGood ? m_authd->shutdown() : m_authd->releaseAll();
            }
        }

    private:
        std::size_t heldLocked(TestRoute route) const
        {
            switch (route)
            {
                case TestRoute::Hold: return m_routes->held.size();
                case TestRoute::Budget: return m_routes->budget.size();
                case TestRoute::Block: return m_routes->blocked;
            }
            return 0;
        }

        static std::string hex(const std::vector<std::uint8_t>& bytes)
        {
            static const char* kDigits = "0123456789abcdef";
            std::string out;
            for (const auto byte : bytes)
            {
                out.push_back(kDigits[byte >> 4]);
                out.push_back(kDigits[byte & 0x0F]);
            }
            return out;
        }

        void prepareFiles()
        {
            // Forced deviation: client.keys (the facade reads /etc/wazuh-manager/client.keys).
            m_clientKeysPath = m_root + "/client.keys";
            {
                std::ofstream keys {m_clientKeysPath};
                for (const auto* agent : {&agentA(), &agentB(), &agentC()})
                {
                    keys << agent->canonical << " agent-" << agent->canonical << " " << agent->addressRule << " "
                         << hex(agent->key) << "\n";
                }
            }
            // Forced deviation: /download's resources and the group roots (the facade passes empty
            // ResourcePaths, i.e. the installation's fixed directories).
            std::filesystem::create_directories(m_root + "/shared/default");
            std::filesystem::create_directories(m_root + "/multigroups");
            std::filesystem::create_directories(m_root + "/upgrade");
            std::filesystem::create_directories(m_root + "/run");
            std::ofstream resource {downloadResourcePath(), std::ios::binary};
            resource << downloadResourceContent();
            // Forced deviation: authd.pass and the enrollment token store (the facade reads
            // /etc/wazuh-manager/authd.pass and /etc/wazuh-manager/enrollment_tokens.json).
            m_authdPasswordPath = m_root + "/authd.pass";
            m_tokenStorePath = m_root + "/enrollment_tokens.json";
            if (m_enrollmentFiles.authdPassword)
            {
                std::ofstream file {m_authdPasswordPath, std::ios::binary};
                file << *m_enrollmentFiles.authdPassword;
            }
            if (m_enrollmentFiles.tokenStore)
            {
                std::ofstream file {m_tokenStorePath, std::ios::binary};
                file << *m_enrollmentFiles.tokenStore;
            }
        }

        void startServices()
        {
            // Forced deviation: the services' socket paths (the facade uses the installation's
            // queue/sockets/, relative to remoted's cwd).
            m_engineSocket = m_root + "/engine.sock";
            m_inventorySocket = m_root + "/inventory.sock";
            m_wdbSocket = m_root + "/wdb.sock";
            m_taskSocket = m_root + "/task.sock";
            m_vdSocket = m_root + "/vd.sock";
            m_authdSocket = m_root + "/auth.sock";

            // Scripted, fixed answers: engine 200; inventory sync 200 {}.
            m_engine = std::make_unique<FakeHttpService>(m_engineSocket,
                                                         "FakeEngine",
                                                         std::vector<std::string> {"/events/enriched"},
                                                         ScriptedResponse {200, ""});
            m_inventorySync =
                std::make_unique<FakeHttpService>(m_inventorySocket,
                                                  "FakeInventorySync",
                                                  std::vector<std::string> {"/stats", "/config", "/stateful"},
                                                  ScriptedResponse {200, "{}"});
            m_wdbServer = std::make_unique<FakeUdsServer>(m_wdbSocket,
                                                          [this](const std::string& request) -> std::string
                                                          {
                                                              {
                                                                  std::lock_guard<std::mutex> lock {m_recordMutex};
                                                                  m_wdbRequests.push_back(request);
                                                              }
                                                              m_recordCv.notify_all();
                                                              if (request.rfind("global select-agent-group", 0) == 0)
                                                              {
                                                                  return R"(ok [{"group":"default"}])";
                                                              }
                                                              return "ok";
                                                          });
            m_taskServer = std::make_unique<FakeTaskServer>(m_taskSocket);
            m_taskServer->setBody(R"({"tasks":[]})");
            m_vdServer = std::make_unique<FakeVdServer>(m_vdSocket);
            m_vdServer->setOffset(kVdFeedOffset);
            m_vdServer->setScanHandler(
                [this](const wazuh::uds_http::HttpRequest& request, wazuh::uds_http::HttpResponse& response)
                {
                    {
                        std::lock_guard<std::mutex> lock {m_recordMutex};
                        m_vdScanBodies.push_back(request.body);
                    }
                    response = wazuh::uds_http::HttpResponse::json(200, "{}");
                });
            // Grants every name it has no script for.
            m_authd = std::make_unique<FakeAuthdServer>(m_authdSocket);
        }

        /// The facade's startHttpServer(), piece by piece.
        ///
        /// Not copied, and nothing on the wire depends on them: the facade's registerKeystoreDiagnostics,
        /// registerPasswordKeySourceDiagnostics, registerTokenKeySourceDiagnostics,
        /// registerAuthdQueueDiagnostics and registerRateLimitDiagnostics (pull metrics, /status
        /// reachability and log lines; the lock the facade takes around its rate limiters only guards
        /// those pulls), and the warnIf... checks of each endpoint's budget against the request
        /// deadline (log lines only).
        void wire()
        {
            m_httpConfig = remoted::http::buildHttpServerConfig(m_config);
            // Forced deviation: the CA publication record lives in the harness's directory (the facade
            // keeps the relative var/run/ default).
            m_httpConfig.caPublicationRecordPath = m_root + "/run/record.json";

            m_caSourceHandle = std::make_shared<std::shared_ptr<remoted::http::CaCertificateSource>>();
            m_caMailboxHandle = std::make_shared<std::shared_ptr<remoted::http::CaRecordEventMailbox>>();

            // Not copied: installAuthRejectMetrics(). It installs into a process-wide funnel; a harness
            // that installed its own counters there would leave them dangling once it is gone. It
            // only counts, so the wire does not change.

            m_server = m_profile.factory();

            const auto keystoreRefreshSeconds = m_config.keystore_refresh_interval > 0
                                                    ? m_config.keystore_refresh_interval
                                                    : remoted::auth::Keystore::kDefaultRefreshIntervalSeconds;
            auto keystore = std::make_shared<remoted::auth::Keystore>(m_clientKeysPath, keystoreRefreshSeconds);
            m_keystore = keystore;

            const auto authConfig = remoted::auth::buildAuthConfig(m_config);
            m_authConfig = authConfig;
            const auto bodyDecoder = std::make_shared<const remoted::decoding::BodyDecoder>(
                *m_server, m_config.http_content_encoding_enabled, authConfig.maxDecodedBodySize);
            // The facade's per-agent derivation, literal; its LOGFN_WARN lines (an explicit share below
            // the decoded cap, a share not below the budget) are log-only and left out.
            const auto maxRequestsPerAgent =
                m_config.max_requests_per_agent > 0
                    ? static_cast<std::size_t>(m_config.max_requests_per_agent)
                    : static_cast<std::size_t>(REMOTED_MODULE_DEFAULT_MAX_REQUESTS_PER_AGENT);
            const bool explicitShare = m_config.max_inflight_bytes_per_agent > 0;
            auto agentByteShare = explicitShare ? static_cast<std::size_t>(m_config.max_inflight_bytes_per_agent)
                                                : m_httpConfig.maxInFlightBytes / 2;
            if (agentByteShare < authConfig.maxDecodedBodySize)
            {
                agentByteShare = authConfig.maxDecodedBodySize;
            }
            m_httpConfig.agentByteShare = agentByteShare;
            m_agentByteShare = agentByteShare;
            m_maxRequestsPerAgent = maxRequestsPerAgent;
            // Kept by the harness as well, for its read-only accessors (the facade does not keep it).
            m_agentLimiter =
                std::make_shared<remoted::endpoints::AgentRequestLimiter>(maxRequestsPerAgent, agentByteShare);
            m_gateway =
                std::make_unique<remoted::endpoints::AuthGateway>(authConfig, m_keystore, bodyDecoder, m_agentLimiter);
            const auto statefulBodyDecoder = std::make_shared<const remoted::decoding::BodyDecoder>(
                *m_server, m_config.http_content_encoding_enabled, agentByteShare);

            // /enroll's own decoder, capped by the endpoint's own constant.
            const auto enrollBodyDecoder = std::make_shared<const remoted::decoding::BodyDecoder>(
                *m_server, m_config.http_content_encoding_enabled, remoted::enrollment::kMaxEnrollBodySize);

            const auto maxDeferred = m_config.max_deferred_requests > 0
                                         ? static_cast<std::size_t>(m_config.max_deferred_requests)
                                         : static_cast<std::size_t>(REMOTED_MODULE_DEFAULT_MAX_DEFERRED);
            m_deferredLimiter = std::make_shared<remoted::downstream::DeferredWorkLimiter>(maxDeferred);

            auto downstreamConfig = remoted::downstream::buildDownstreamConfig(m_config);
            // Forced deviation: the engine's and inventory sync's sockets.
            downstreamConfig.eventsSocketPath = m_engineSocket;
            downstreamConfig.inventorySyncSocketPath = m_inventorySocket;
            auto downstreamClient =
                std::make_shared<remoted::downstream::AsioUdsHttpClient>(downstreamConfig, "engine and inventory sync");
            downstreamClient->start();
            m_downstreamClient = downstreamClient;
            m_forwarder = std::make_unique<remoted::downstream::DeferredForwarder>(
                downstreamClient, m_deferredLimiter, downstreamConfig.postProcessThreads, m_forwarderMetrics);
            const std::string eventsSocketPath = downstreamConfig.eventsSocketPath;
            const std::string inventorySyncSocketPath = downstreamConfig.inventorySyncSocketPath;

            m_server->addRoute(
                remoted::http::Method::Get,
                "/",
                [](std::shared_ptr<const remoted::http::HttpRequest>,
                   std::shared_ptr<remoted::http::IHttpResponder> responder)
                { responder->send(remoted::http::HttpResponse::json(200, R"({"status":"ok","module":"remoted"})")); },
                /*countAgainstBudget=*/false);

            // Unlike the facade, the rate limiters are built without its diagnostics mutex: nothing reads
            // them from another thread here. No effect on the wire.
            m_cacertsRateLimiter = std::make_shared<remoted::http::EndpointRateLimiter>(
                remoted::endpoints::ratelimit::buildCacertsSettings(m_config));

            auto deliverCaRecordEvents = [caSourceHandle = m_caSourceHandle,
                                          caMailboxHandle = m_caMailboxHandle,
                                          emit = caRecordEmitter(cacertsRecordLogFn())]
            {
                const auto& mailbox = *caMailboxHandle;
                if (!mailbox)
                {
                    return;
                }
                if (const auto& source = *caSourceHandle)
                {
                    remoted::http::deliverAndPersistRecordEvents(*source, *mailbox, emit);
                }
                else
                {
                    mailbox->deliver(emit);
                }
            };

            m_server->addRoute(
                remoted::http::Method::Get,
                "/cacerts",
                remoted::endpoints::ratelimit::wrap(remoted::endpoints::cacerts::makeHandler(
                                                        [weak = std::weak_ptr<remoted::http::IHttpServer>(
                                                             m_server)]() -> remoted::http::CaCertificateSnapshot
                                                        {
                                                            if (const auto server = weak.lock())
                                                            {
                                                                return server->caCertificateSnapshot();
                                                            }
                                                            return {};
                                                        },
                                                        m_cacertsMetrics,
                                                        &m_cacertsHttpMetrics,
                                                        std::move(deliverCaRecordEvents)),
                                                    m_cacertsRateLimiter,
                                                    &remoted::endpoints::cacerts::rateLimitedResponse,
                                                    m_cacertsMetrics.rateLimited,
                                                    &m_cacertsHttpMetrics,
                                                    "GET /cacerts"),
                /*countAgainstBudget=*/false);

            // /stateless is registered further down, next to /download, as the facade does: its handler
            // shares /download's group source.

            auto agentRegistry = std::make_shared<remoted::control::AgentRegistry>();
            m_agentRegistry = agentRegistry;

            m_gateway->addAuthenticatedRoute(
                *m_server,
                remoted::http::Method::Post,
                "/stats",
                remoted::endpoints::stats::makeHandler(*m_forwarder, inventorySyncSocketPath, &m_statsHttpMetrics));

            m_gateway->addAuthenticatedRoute(
                *m_server,
                remoted::http::Method::Post,
                "/config",
                remoted::endpoints::config::makeHandler(*m_forwarder, inventorySyncSocketPath, &m_configHttpMetrics));

            m_gateway->addAuthenticatedRoute(
                *m_server,
                remoted::http::Method::Post,
                "/stateful",
                remoted::endpoints::stateful::makeHandler(*m_forwarder,
                                                          inventorySyncSocketPath,
                                                          downstreamConfig.statefulResponseTimeoutMs,
                                                          downstreamConfig.statefulRetryAfterSec,
                                                          &m_statefulHttpMetrics),
                remoted::http::ResponseMode::Buffered,
                statefulBodyDecoder);

            auto controlConfig = remoted::control::buildControlConfig(m_config);
            // Forced deviation: wazuh-db's and the task manager's sockets, and the group roots.
            controlConfig.wdbSocketPath = m_wdbSocket;
            controlConfig.taskSocketPath = m_taskSocket;
            controlConfig.sharedGroupsRoot = m_root + "/shared";
            controlConfig.multiGroupsRoot = m_root + "/multigroups";

            m_registryLookup =
                std::make_shared<remoted::control::RegistryLookup>(agentRegistry, controlConfig, m_controlMetrics);
            m_wpkAuthorizer = std::make_shared<remoted::endpoints::TaskManagerWpkAuthorizer>(
                controlConfig.taskSocketPath,
                controlConfig.tmDeadlineMs,
                static_cast<uint32_t>(remoted::control::kTaskConnectTimeoutMs));
            auto agentGroupSource = std::make_shared<remoted::control::RegistryAgentGroupSource>(
                agentRegistry, m_registryLookup, controlConfig.groupsRefreshIntervalSec);
            m_gateway->addAuthenticatedRoute(*m_server,
                                             remoted::http::Method::Post,
                                             "/download",
                                             remoted::endpoints::download::makeHandler(
                                                 // Forced deviation: the resource directories (the facade passes {}).
                                                 remoted::endpoints::download::ResourcePaths {
                                                     m_root + "/shared", m_root + "/multigroups", m_root + "/upgrade"},
                                                 m_downloadMetrics,
                                                 agentGroupSource,
                                                 m_wpkAuthorizer),
                                             remoted::http::ResponseMode::Streamable);

            remoted::endpoints::stateless::RegistrySources statelessSources;
            statelessSources.nameOf =
                [weakKeystore = std::weak_ptr<remoted::auth::Keystore>(keystore)](const std::string& agentId)
            {
                std::string name;
                remoted::auth::AgentId id = 0;
                const auto [end, ec] = std::from_chars(agentId.data(), agentId.data() + agentId.size(), id);
                if (ec == std::errc {} && end == agentId.data() + agentId.size())
                {
                    if (const auto strong = weakKeystore.lock())
                    {
                        name = strong->name(id).value_or(std::string {});
                    }
                }
                return name;
            };
            statelessSources.groups = agentGroupSource;
            m_gateway->addAuthenticatedRoute(
                *m_server,
                remoted::http::Method::Post,
                "/stateless",
                remoted::endpoints::stateless::makeHandler(
                    *m_forwarder, eventsSocketPath, &m_statelessHttpMetrics, std::move(statelessSources)));

            controlConfig.caGenerationProvider = [weak = std::weak_ptr<remoted::http::IHttpServer>(m_server),
                                                  caMailboxHandle = m_caMailboxHandle]() -> std::optional<std::int64_t>
            {
                const auto server = weak.lock();
                if (!server)
                {
                    return std::nullopt;
                }
                const auto descriptor = server->caDescriptor();
                if (const auto& mailbox = *caMailboxHandle)
                {
                    // Forced deviation: the facade emits these as log lines; the wire does not carry them.
                    mailbox->deliver([](remoted::http::RecordEventLevel, const std::string&) {});
                }
                return descriptor.generation;
            };

            m_vdHttpClient = std::make_shared<remoted::downstream::AsioUdsHttpClient>(
                remoted::common::VdClient::httpClientConfig(), "vulnerability detector");
            m_vdHttpClient->start();
            // Forced deviation: VD's socket (the facade takes VdClient's default, paths::kVdSocket).
            auto vdClient = std::make_shared<remoted::common::VdClient>(m_vdHttpClient, m_vdSocket);
            m_controlHandler = std::make_unique<remoted::control::ControlHandler>(
                agentRegistry,
                std::make_shared<remoted::control::WazuhDBClient>(controlConfig.wdbSocketPath,
                                                                  controlConfig.wdbRequestConnections,
                                                                  controlConfig.wdbRoundtripDeadlineMs,
                                                                  controlConfig.wdbMaxQueueSize,
                                                                  m_controlMetrics,
                                                                  controlConfig.wdbRequestDeadlineMs),
                std::make_shared<remoted::control::TaskClient>(controlConfig.taskSocketPath,
                                                               controlConfig.tmConcurrency,
                                                               controlConfig.tmDeadlineMs,
                                                               controlConfig.tmMaxQueueSize,
                                                               m_controlMetrics),
                std::make_shared<remoted::control::HashCache>(controlConfig),
                vdClient,
                m_controlMetrics,
                controlConfig);

            m_gateway->addAuthenticatedRoute(
                *m_server,
                remoted::http::Method::Post,
                "/control",
                remoted::endpoints::control::makeHandler(*m_controlHandler, m_controlMetrics));

            m_scanVdHandler = std::make_unique<remoted::scanvd::ScanVdHandlerImpl>(vdClient,
                                                                                   m_vdHttpClient,
                                                                                   m_scanVdMetrics,
                                                                                   m_vdSocket, // Forced deviation
                                                                                   m_config.vd_scan_read_timeout_sec,
                                                                                   m_config.vd_scan_write_timeout_sec);

            m_gateway->addAuthenticatedRoute(*m_server,
                                             remoted::http::Method::Post,
                                             "/scan/vd",
                                             remoted::endpoints::scanvd::makeHandler(*m_scanVdHandler));

            // Unlike the facade, none of the key sources nor the authd client is registered for diagnostics
            // (the admin server's /status and its pull metrics). No effect on the wire.
            const auto enrollConfig = remoted::enrollment::buildEnrollmentConfig(m_config);

            std::shared_ptr<remoted::auth::PasswordKeySource> enrollPasswordKeySource;
            if (enrollConfig.enrollmentEnabled && enrollConfig.usePassword)
            {
                // Forced deviation: authd.pass's path (PasswordKeySource::kDefaultPath in the facade).
                enrollPasswordKeySource = std::make_shared<remoted::auth::PasswordKeySource>(
                    m_authdPasswordPath, enrollConfig.passwordRefreshIntervalSec, enrollConfig.isWorkerNode);
            }

            std::shared_ptr<remoted::auth::TokenKeySource> enrollTokenKeySource;
            if (enrollConfig.enrollmentEnabled)
            {
                // Forced deviation: the token store's path (TokenKeySource::kDefaultPath in the facade).
                enrollTokenKeySource = std::make_shared<remoted::auth::TokenKeySource>(
                    m_tokenStorePath, enrollConfig.passwordRefreshIntervalSec, enrollConfig.isWorkerNode);
            }

            m_enrollmentAuthenticator = std::make_unique<remoted::enrollment::EnrollmentAuthenticator>(
                remoted::enrollment::EnrollmentAuthConfig {
                    enrollConfig.usePassword, enrollConfig.timePolicy, enrollConfig.maxBodySize},
                enrollPasswordKeySource,
                enrollTokenKeySource);

            // Taken from the HTTP configuration already resolved, where the facade reads its own copy of
            // it: the same request timeout, no effect on the wire.
            const auto resolvedHttpRequestTimeoutMs =
                static_cast<std::uint32_t>(static_cast<long long>(m_httpConfig.requestTimeoutSec) * 1000);
            m_authdClient = std::make_shared<remoted::enrollment::AuthdClient>(
                m_authdSocket, // Forced deviation: authd's socket (AuthdClient::kDefaultSocketPath in the facade).
                m_config.worker_node,
                enrollConfig.authdConnectTimeoutMs,
                enrollConfig.authdResponseTimeoutMs,
                enrollConfig.authdMaxQueueSize,
                enrollConfig.authdWorkerThreads,
                resolvedHttpRequestTimeoutMs);

            m_enrollRateLimiter = std::make_shared<remoted::http::EndpointRateLimiter>(
                remoted::endpoints::ratelimit::buildEnrollSettings(m_config));
            m_enrollUnverifiedRateLimiter = std::make_shared<remoted::http::EndpointRateLimiter>(
                remoted::endpoints::ratelimit::buildEnrollSettings(m_config));

            const auto admissionThrough = [](std::shared_ptr<const remoted::endpoints::ratelimit::Gate> gate)
                -> remoted::enrollment::RateGates::Admission
            {
                if (!gate->enabled())
                {
                    return nullptr;
                }
                return [gate = std::move(gate)](remoted::http::IHttpResponder& responder)
                {
                    return gate->admit(responder);
                };
            };

            remoted::enrollment::RateGates enrollRateGates;
            enrollRateGates.verified = admissionThrough(
                std::make_shared<const remoted::endpoints::ratelimit::Gate>(m_enrollRateLimiter,
                                                                            &remoted::enrollment::rateLimitedResponse,
                                                                            m_enrollmentMetrics.rateLimited,
                                                                            &m_enrollHttpMetrics,
                                                                            "POST /enroll (verified credential)"));
            enrollRateGates.unverified = admissionThrough(std::make_shared<const remoted::endpoints::ratelimit::Gate>(
                m_enrollUnverifiedRateLimiter,
                &remoted::enrollment::rateLimitedResponse,
                m_enrollmentMetrics.rateLimited,
                &m_enrollHttpMetrics,
                "POST /enroll (unverified: re-enrollment, no credential or spent token)"));

            m_server->addRoute(remoted::http::Method::Post,
                               "/enroll",
                               remoted::enrollment::makeHandler(*m_enrollmentAuthenticator,
                                                                *m_authdClient,
                                                                enrollConfig,
                                                                m_enrollmentMetrics,
                                                                enrollBodyDecoder,
                                                                m_enrollHttpMetrics,
                                                                std::move(enrollRateGates)));

            // The control routes only on a loopback listener: a sub-row that binds a wider address
            // (the dual-stack one) gets the facade's routes alone.
            if (m_httpConfig.bindAddress == "127.0.0.1" || m_httpConfig.bindAddress == "::1")
            {
                addTestRoutes();
            }
        }

        /// The test-only routes. Never part of the facade's route map.
        void addTestRoutes()
        {
            using remoted::http::HttpRequest;
            using remoted::http::IHttpResponder;
            using remoted::http::Method;
            const auto state = m_routes;

            for (const auto method : {Method::Get, Method::Post})
            {
                m_server->addRoute(
                    method,
                    kThrowRoute,
                    [](std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder>)
                    { throw std::runtime_error("test route failure"); },
                    /*countAgainstBudget=*/false);

                m_server->addRoute(
                    method,
                    kHoldRoute,
                    [state](std::shared_ptr<const HttpRequest> request, std::shared_ptr<IHttpResponder> responder)
                    {
                        std::lock_guard<std::mutex> lock {state->mutex};
                        const auto ordinal = ordinalOf(request->target, request->body).value_or(state->anonymous--);
                        state->held[ordinal] = std::move(responder);
                        state->cv.notify_all();
                    },
                    /*countAgainstBudget=*/false);

                m_server->addRoute(
                    method,
                    kBudgetRoute,
                    [state](std::shared_ptr<const HttpRequest> request, std::shared_ptr<IHttpResponder> responder)
                    {
                        std::lock_guard<std::mutex> lock {state->mutex};
                        const auto ordinal = ordinalOf(request->target, request->body).value_or(state->anonymous--);
                        // The request itself is kept: the budget reservation is the request's.
                        state->budget[ordinal] = {std::move(request), std::move(responder)};
                        state->cv.notify_all();
                    },
                    /*countAgainstBudget=*/true);

                m_server->addRoute(
                    method,
                    kBlockRoute,
                    [state](std::shared_ptr<const HttpRequest> request, std::shared_ptr<IHttpResponder> responder)
                    {
                        const auto ordinal = ordinalOf(request->target, request->body).value_or(0);
                        {
                            std::unique_lock<std::mutex> lock {state->mutex};
                            ++state->blocked;
                            state->cv.notify_all();
                            state->cv.wait_for(
                                lock, Millis {30000}, [&] { return state->blockReleased || state->shutdown; });
                            --state->blocked;
                        }
                        responder->send(ordinalResponse(ordinal));
                        // Taken on the worker, as the handler ends: the instant the worker is free again.
                        const auto finished = SteadyClock::now();
                        {
                            std::lock_guard<std::mutex> lock {state->mutex};
                            state->blockEnds.push_back(finished);
                        }
                        state->cv.notify_all();
                    },
                    /*countAgainstBudget=*/false);

                m_server->addRoute(
                    method,
                    kPoolRoute,
                    [state](std::shared_ptr<const HttpRequest> request, std::shared_ptr<IHttpResponder> responder)
                    {
                        {
                            // Entry is counted against the release of /test/block under its own lock.
                            std::lock_guard<std::mutex> lock {state->mutex};
                            if (!state->blockReleased)
                            {
                                ++state->poolEnteredBeforeRelease;
                            }
                        }
                        responder->send(ordinalResponse(ordinalOf(request->target, request->body).value_or(0)));
                    },
                    /*countAgainstBudget=*/false);
            }
        }

        /// The facade's stop() order, for what is wired here.
        void teardown()
        {
            if (m_registryLookup)
            {
                m_registryLookup->stop();
                m_registryLookup.reset();
            }
            if (m_wpkAuthorizer)
            {
                m_wpkAuthorizer->stop();
            }
            if (m_server)
            {
                m_server->stopAccepting();
            }
            m_controlHandler.reset();
            m_scanVdHandler.reset();
            m_enrollmentAuthenticator.reset();
            if (m_downstreamClient)
            {
                m_downstreamClient->stop();
            }
            if (m_vdHttpClient)
            {
                m_vdHttpClient->stop();
            }
            if (m_authdClient)
            {
                m_authdClient->stop();
            }
            m_forwarder.reset();
            m_downstreamClient.reset();
            m_vdHttpClient.reset();
            m_deferredLimiter.reset();
            m_authdClient.reset();
            m_wpkAuthorizer.reset();
            m_enrollRateLimiter.reset();
            m_enrollUnverifiedRateLimiter.reset();
            m_cacertsRateLimiter.reset();
            if (m_server)
            {
                m_server->stop();
            }
            m_server.reset();
            m_gateway.reset();
            m_keystore.reset();
            m_agentRegistry.reset();
        }

        BackendProfile m_profile;
        remoted_module_config_t m_config;
        EnrollmentFiles m_enrollmentFiles;
        std::string m_root;
        std::string m_authdPasswordPath;
        std::string m_tokenStorePath;
        std::string m_authdSocket;
        std::string m_clientKeysPath;
        std::string m_engineSocket;
        std::string m_inventorySocket;
        std::string m_wdbSocket;
        std::string m_taskSocket;
        std::string m_vdSocket;

        mutable std::mutex m_recordMutex;
        std::condition_variable m_recordCv;
        std::vector<std::string> m_wdbRequests;
        std::vector<std::string> m_vdScanBodies;

        // Services: declared before the listener's pieces, so they outlive every client of theirs.
        std::unique_ptr<FakeHttpService> m_engine;
        std::unique_ptr<FakeHttpService> m_inventorySync;
        std::unique_ptr<FakeUdsServer> m_wdbServer;
        std::unique_ptr<FakeTaskServer> m_taskServer;
        std::unique_ptr<FakeVdServer> m_vdServer;
        std::unique_ptr<FakeAuthdServer> m_authd;

        // Metrics, as the facade's members, for the pieces wired here.
        std::shared_ptr<wazuh::metrics::IManager> m_metricsManager {std::make_shared<wazuh::metrics::Manager>()};
        remoted::control::ControlMetrics m_controlMetrics {remoted::control::makeControlMetrics(*m_metricsManager)};
        remoted::scanvd::ScanVdMetrics m_scanVdMetrics {remoted::scanvd::makeScanVdMetrics(*m_metricsManager)};
        remoted::downstream::ForwarderMetrics m_forwarderMetrics {
            remoted::downstream::makeForwarderMetrics(*m_metricsManager)};
        remoted::endpoints::download::DownloadMetrics m_downloadMetrics {
            remoted::endpoints::download::makeDownloadMetrics(*m_metricsManager)};
        remoted::metrics::EndpointHttpMetrics m_statelessHttpMetrics {
            remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "stateless", /*withLatency=*/true)};
        remoted::metrics::EndpointHttpMetrics m_statefulHttpMetrics {
            remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "stateful", /*withLatency=*/true)};
        remoted::metrics::EndpointHttpMetrics m_statsHttpMetrics {
            remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "stats", /*withLatency=*/false)};
        remoted::metrics::EndpointHttpMetrics m_configHttpMetrics {
            remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "config", /*withLatency=*/false)};
        remoted::enrollment::EnrollmentMetrics m_enrollmentMetrics {
            remoted::enrollment::makeEnrollmentMetrics(*m_metricsManager)};
        remoted::endpoints::cacerts::CacertsMetrics m_cacertsMetrics {
            remoted::endpoints::cacerts::makeCacertsMetrics(*m_metricsManager)};
        remoted::metrics::EndpointHttpMetrics m_enrollHttpMetrics {
            remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "enroll", /*withLatency=*/true)};
        remoted::metrics::EndpointHttpMetrics m_cacertsHttpMetrics {
            remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "cacerts", /*withLatency=*/false, "GET")};

        std::shared_ptr<TestRouteState> m_routes {std::make_shared<TestRouteState>()};
        std::shared_ptr<std::shared_ptr<remoted::http::CaCertificateSource>> m_caSourceHandle;
        std::shared_ptr<std::shared_ptr<remoted::http::CaRecordEventMailbox>> m_caMailboxHandle;

        remoted::http::HttpServerConfig m_httpConfig;
        remoted::auth::AuthConfig m_authConfig;
        std::size_t m_agentByteShare {0};
        std::size_t m_maxRequestsPerAgent {0};
        std::uint16_t m_port {0};

        std::shared_ptr<remoted::http::IHttpServer> m_server;
        std::shared_ptr<remoted::auth::IAgentKeystore> m_keystore;
        std::shared_ptr<remoted::control::AgentRegistry> m_agentRegistry; ///< Read by awaitGroupsEstablished() only.
        std::shared_ptr<remoted::endpoints::AgentRequestLimiter> m_agentLimiter;
        std::unique_ptr<remoted::endpoints::AuthGateway> m_gateway;
        std::shared_ptr<remoted::downstream::DeferredWorkLimiter> m_deferredLimiter;
        std::shared_ptr<remoted::downstream::AsioUdsHttpClient> m_downstreamClient;
        std::unique_ptr<remoted::downstream::DeferredForwarder> m_forwarder;
        std::shared_ptr<remoted::control::RegistryLookup> m_registryLookup;
        std::shared_ptr<remoted::endpoints::TaskManagerWpkAuthorizer> m_wpkAuthorizer;
        std::shared_ptr<remoted::downstream::AsioUdsHttpClient> m_vdHttpClient;
        std::unique_ptr<remoted::control::ControlHandler> m_controlHandler;
        std::unique_ptr<remoted::scanvd::ScanVdHandlerImpl> m_scanVdHandler;
        std::unique_ptr<remoted::enrollment::EnrollmentAuthenticator> m_enrollmentAuthenticator;
        std::shared_ptr<remoted::enrollment::AuthdClient> m_authdClient;
        std::shared_ptr<remoted::http::EndpointRateLimiter> m_enrollRateLimiter;
        std::shared_ptr<remoted::http::EndpointRateLimiter> m_enrollUnverifiedRateLimiter;
        std::shared_ptr<remoted::http::EndpointRateLimiter> m_cacertsRateLimiter;
    };

} // namespace remoted::test::wire

#endif // _REMOTED_TEST_AGENT_LISTENER_HARNESS_HPP
