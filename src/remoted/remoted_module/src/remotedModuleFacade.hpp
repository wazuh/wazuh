/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_MODULE_FACADE_HPP
#define _REMOTED_MODULE_FACADE_HPP

#include <atomic>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <thread>

#include "admin/agentGroupsRoute.hpp"
#include "auth/keystore.hpp"
#include "auth/passwordKeySource.hpp"
#include "auth/tokenKeySource.hpp"
#include "common/installPaths.hpp"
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
#include "endpoints/authGateway.hpp"
#include "endpoints/cacertsEndpoint.hpp"
#include "endpoints/configEndpoint.hpp"
#include "endpoints/controlEndpoint.hpp"
#include "endpoints/crlEndpoint.hpp"
#include "endpoints/crlMetrics.hpp"
#include "endpoints/downloadEndpoint.hpp"
#include "endpoints/endpoint.hpp"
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
#include "http_server/IHttpServer.hpp"
#include "http_server/crlGenerationProvider.hpp"
#include "http_server/handshakeMetrics.hpp"
#include "http_server/httpServerConfig.hpp"
#include "http_server/httpServerFactory.hpp"
#include "loggerHelper.h"
#include "remoted_module.h"
#include "scanvd/scanVdHandler.hpp"
#include "singleton.hpp"

#include <uds_http_server/IUdsHttpServer.hpp>
#include <uds_http_server/udsHttpServerFactory.hpp>
#include <wazuh_metrics/jsonDump.hpp>
#include <wazuh_metrics/manager.hpp>

constexpr auto REMOTED_MODULE_LOGTAG {"wazuh-manager-remoted:communication"}; ///< Tag used for remoted module logging.

/// Not a member: LogFn has hidden ELF visibility (loggerHelper.h wraps everything in a visibility
/// pragma), so holding one as a field of this default-visibility class trips -Wattributes. A
/// function-local static also costs one allocation ever instead of one per log call.
inline const LogFn& moduleLogFn()
{
    static const LogFn instance {REMOTED_MODULE_LOGTAG};
    return instance;
}

/// Tag the CA publication events drained by the GET /cacerts handler come out under: the same one
/// the endpoint's own lines use (endpoints/cacertsEndpoint.cpp), because to an operator reading the
/// log they are that route talking -- the transport logs the same events under its own tag when it
/// is the one that drained them (at start, on the daily tick and when the listener closes).
/// Function-local static for the same visibility reason as moduleLogFn().
inline const LogFn& cacertsRecordLogFn()
{
    static const LogFn instance {LogFn {"wazuh-manager-remoted:endpoints"}.compose("cacerts")};
    return instance;
}

/// Tag for the same events when the CONTROL notify path is the one that drains them (issue #39319,
/// C26): in steady state a manager sees nothing but notifies, so that path is the only consumer
/// that will ever say them -- under the route that did, not under /cacerts'.
inline const LogFn& controlRecordLogFn()
{
    static const LogFn instance {LogFn {"wazuh-manager-remoted:endpoints"}.compose("control")};
    return instance;
}

/// Turns a CA publication event into a log line under @p logFn's tag. Handed to
/// CaRecordEventMailbox::deliver(), which owns the ordering (it serialises the drain with the
/// emission, C26); this only maps the level. @p logFn must outlive the emitter -- every caller
/// passes a function-local static above.
inline remoted::http::CaRecordEventMailbox::Emit caRecordEmitter(const LogFn& logFn)
{
    return [&logFn](remoted::http::RecordEventLevel level, const std::string& line)
    {
        if (level == remoted::http::RecordEventLevel::warn)
        {
            LOGFN_WARN(logFn, "%s", line.c_str());
        }
        else
        {
            LOGFN_INFO(logFn, "%s", line.c_str());
        }
    };
}

// Heartbeat period for the skeleton worker loop.
constexpr auto REMOTED_MODULE_HEARTBEAT_SECS {60};

// Default cap on requests parked awaiting a downstream service (used when the caller leaves
// remoted_module_config_t::max_deferred_requests <= 0).
constexpr int REMOTED_MODULE_DEFAULT_MAX_DEFERRED {128};

// Default cap on requests ONE authenticated agent may have open (used when the caller leaves
// remoted_module_config_t::max_requests_per_agent <= 0). An honest agent peaks at 5.
constexpr int REMOTED_MODULE_DEFAULT_MAX_REQUESTS_PER_AGENT {6};

// Fixed path of the module's LOCAL admin socket (GET / + GET /metrics + GET /status + GET /tls + POST
// /_internal/agents/groups). RELATIVE on purpose: remoted's cwd is the installation directory, so the
// bind lands at $WAZUH_HOME/queue/sockets/.
// Named "-admin" (not "-http"/"-stats"): remoted's HTTP identity is the public listener, this is
// a management plane, and it must not collide with remcom's legacy "queue/sockets/remote.sock". No
// config knob -- internal options only carry ints, the same criterion that fixed inventory
// sync's socket path.
constexpr auto REMOTED_MODULE_ADMIN_SOCKET_PATH {"queue/sockets/remote-admin-http.sock"};

/**
 * @brief Internal engine of the remoted module.
 *
 * Owns the worker std::thread and implements the canonical cooperative-shutdown
 * lifecycle (atomic flag + condition_variable + join), plus the HTTPS transport
 * (our IHttpServer) and the framework-agnostic auth layer wired on top of it, and
 * the optional local admin socket (shared uds_http_server) serving the module's
 * metrics.
 */
class RemotedModuleFacade final : public Singleton<RemotedModuleFacade>
{
public:
    /**
     * @brief Start the module: brings up the HTTPS transport synchronously and,
     *        only on success, launches the worker thread.
     *
     * Throws if the HTTPS transport fails to start (most commonly: the TLS
     * certificate/key are not in place, or unreadable). There is no retry: the
     * failure is logged (so the reason is visible in remoted's own log, since an
     * uncaught exception reaching secure.c/remoted.c's plain-C frames would
     * otherwise terminate the process with nothing but a bare libstdc++ message
     * on stderr) and then rethrown as-is. A missing certificate is fatal to the
     * module, and thus to remoted -- it must not start without it.
     */
    void
    start(const std::function<void(const int, const char*, const char*, const int, const char*, const char*, va_list)>&
              logFunction,
          const remoted_module_config_t& configuration)
    {
        std::lock_guard<std::mutex> lock(m_lifecycleMutex);

        // Route the module's LOGFN_* calls back through remoted's logger.
        Log::assignLogFunction(logFunction);

        if (m_running)
        {
            LOGFN_WARN(moduleLogFn(), "remoted module already started, ignoring start request.");
            return;
        }

        m_config = configuration;

        LOGFN_INFO(moduleLogFn(),
                   "Starting remoted module (port=%d, cluster='%s', workerNode=%s).",
                   m_config.port,
                   m_config.cluster_name,
                   m_config.worker_node ? "true" : "false");

        // Logged here and rethrown, NOT swallowed into a retry: a failure to start (e.g.
        // missing/unreadable certificate or key) must still reach the caller as an exception, but
        // without this log line it would otherwise crash the process with nothing but a bare
        // libstdc++ "terminate called..." on stderr -- which remoted's daemonized process
        // typically never surfaces anywhere the operator can see it.
        try
        {
            startHttpServer();
        }
        catch (const std::exception& e)
        {
            LOGFN_ERROR(moduleLogFn(), "remoted HTTP server failed to start: %s", e.what());
            throw;
        }
        LOGFN_INFO(moduleLogFn(), "remoted HTTP server started.");

        // The local admin socket comes up AFTER the public HTTPS server on purpose: the HTTPS
        // listener is what remoted exists for, the admin plane is optional observability.
        // startAdminServer() never throws -- a failure there is a WARN and the module continues.
        startAdminServer();

        // m_running is set only AFTER the worker thread exists. Setting it first meant that a
        // throwing std::thread constructor (EAGAIN / resource exhaustion) left the facade claiming
        // to run with no worker: every later start() then hit the "already started" guard above and
        // the module stayed permanently wedged, doing nothing.
        m_stopping = false;
        try
        {
            m_worker = std::thread(&RemotedModuleFacade::run, this);
        }
        catch (const std::exception& e)
        {
            LOGFN_ERROR(moduleLogFn(), "Could not launch the remoted module worker thread: %s.", e.what());
            resetHttpServerStack();
            throw;
        }

        m_running = true;
    }

    /**
     * @brief Whether `remote.https.ca_certificate` signs the certificate the listener serves.
     *
     * Reads the SAME snapshot `GET /cacerts` consults, rather than re-deriving the answer: the
     * certificate monitor already re-evaluates it on a timer, so a rotated CA is picked up here
     * too, and the two consumers can never disagree about the same file.
     *
     * Exported to C (remoted_module_tls_ca_matches_leaf()) for remoted's legacy task poller, which
     * must not hand a pre-v5.0.0 agent an anchor that cannot chain to this listener -- an agent
     * that pins one fails every handshake afterwards, which is worse than having no anchor.
     *
     * @return 1 the leaf chains to it, 0 explicitly does not, -1 unknown (listener down, never evaluated, or the
     *         CA file was unreadable at the last tick). Callers must treat -1 as "proceed", the same
     *         way the /cacerts route does: refusing on unknown turns one transient read failure into
     *         a fleet-wide loss of the trust bootstrap.
     */
    int tlsCaMatchesLeaf()
    {
        std::lock_guard<std::mutex> lock {m_publicDiagMutex};
        const auto server = m_publicDiagTarget.lock();
        if (!server)
        {
            return -1;
        }
        const auto status = server->certificateStatus();
        if (!status.caMatchesLeaf.has_value())
        {
            return -1;
        }
        return *status.caMatchesLeaf ? 1 : 0;
    }

    /**
     * @brief The one certificate of `remote.https.ca_certificate` the served leaf chains to,
     *        re-serialised into @p buffer.
     *
     * Exported to C (remoted_module_tls_leaf_signer_pem()) for remoted's legacy task poller: it
     * writes these bytes to a pre-v5.0.0 agent's `etc/certs/root-ca.pem` ahead of the upgrade, and
     * that agent's installer refuses a file with more than one certificate in it. So what leaves
     * here is ONE certificate, re-serialised by this process, with no publication block -- whatever
     * the bundle around it holds while a rotation overlaps (issue #39319, C7).
     *
     * @return Bytes written (> 0); 0 when the leaf chains to nothing in it, there is no servable bundle or
     *         the listener is down; -1 when @p capacity is too small. The caller delivers nothing
     *         on anything <= 0.
     */
    int tlsCaLeafSignerPem(char* buffer, std::size_t capacity)
    {
        std::lock_guard<std::mutex> lock {m_publicDiagMutex};
        const auto server = m_publicDiagTarget.lock();
        if (!server)
        {
            return 0;
        }
        return server->caLeafSignerPem(buffer, capacity);
    }

    void stop()
    {
        std::thread workerToJoin;

        {
            std::lock_guard<std::mutex> lock(m_lifecycleMutex);

            if (!m_running)
            {
                return;
            }

            LOGFN_INFO(moduleLogFn(), "Stopping remoted module.");

            // Phase 0: drain the /download fallback while the listener still runs. Its waiters
            // answer from a wazuh-db client worker, and a granted one starts its transfer on the
            // HTTP worker pool -- the pool phase 1 joins and frees. Stopped here, every in-flight
            // lookup completes (or times out) while that pool is alive, and phase 1's join drains
            // the transfers it started; a request that needs a lookup from now on is refused
            // inline (503). The object itself goes with the route table (phase 4).
            if (m_registryLookup)
            {
                m_registryLookup->stop();
                m_registryLookup.reset();
            }
            // The WPK authorizer, for the same reason: its answers run on its own I/O thread and a
            // grant streams the file through the HTTP worker pool. Stopped here, no answer can
            // arrive after that, and later WPK lookups answer Unavailable (503).
            if (m_wpkAuthorizer)
            {
                m_wpkAuthorizer->stop();
            }

            // Phase 1: stop ACCEPTING new connections/requests and drain the handler worker
            // pool. After this returns, no RouteHandler -- and therefore no forward() call --
            // will ever run again, but the HTTP server's I/O runtime is deliberately still
            // alive: a response to a request already forwarded before this point must still be
            // able to reach it safely (see phases 2-3).
            if (m_httpServer)
            {
                m_httpServer->stopAccepting();
            }

            // Same phase-1 contract for the local admin socket: after this, no admin handler
            // will ever run again. Its handlers only read m_metricsManager -- which is never
            // reset -- and, via /status, the Keystore/PasswordKeySource diag weak_ptrs -- which
            // outlive this call too -- but the discipline of closing accepts before ANY teardown
            // is kept uniform so the admin plane can never depend on teardown order by accident.
            if (m_adminServer)
            {
                m_adminServer->stopAccepting();
            }

            // Phase 1b: tear down the /control and /scan/vd state. The /control handler's dtor
            // stops the eviction thread, then drops the wdb/task async clients -- their dtors
            // join workers and fail any pending callbacks, which invoke the endpoint's
            // responder->send() with a 503 dependency_unavailable body. The HTTP server's I/O
            // runtime is still alive (phase 4 hasn't run), so those late sends are safe. This runs BEFORE the
            // downstream client stop so that its own stop() does not race with wdb-worker joins that touch the same
            // io_context runtime via the response send path.
            m_controlHandler.reset();
            // (The /download fallback was drained in phase 0, before the pool went.)
            m_scanVdHandler.reset();
            // /enroll has no async callback machinery of its own to race with a wdb-worker join
            // (unlike ControlHandler above) -- reset here anyway, alongside every other
            // per-request handler object, once stopAccepting() guarantees nothing can still call in.
            m_enrollmentAuthenticator.reset();

            // Phase 2: abort in-flight downstream UDS sessions (no new completions can arrive).
            // m_authdClient->stop() belongs in this phase for the same reason: it fails any
            // queued/in-flight /enroll->authd request right away rather than let it linger, and
            // the resulting responder->send() calls are still safe here (phase 4 hasn't run).
            if (m_downstreamClient)
            {
                m_downstreamClient->stop();
            }
            // VD's client may only stop now: phase 1b's ControlHandler teardown fails the task
            // client's queued requests, and each of those still answers through VdClient::getFeedState()
            // on this thread. Every such call is bounded on its own (see sendBlocking()), so stopping
            // it earlier would cost a timeout, not a hang -- this order just keeps that from happening.
            if (m_vdHttpClient)
            {
                m_vdHttpClient->stop();
            }
            if (m_authdClient)
            {
                m_authdClient->stop();
            }

            // Phase 3: drain the post-processing pool. Anything that was mid-flight when phase 1
            // ran completes here; its responder->send() is still safe -- the HTTP server's I/O
            // runtime hasn't been torn down yet (that's phase 4, below).
            m_forwarder.reset();
            m_downstreamClient.reset();
            m_vdHttpClient.reset();
            m_deferredLimiter.reset();
            m_authdClient.reset();
            m_wpkAuthorizer.reset();
            {
                std::lock_guard<std::mutex> lock {m_rateLimitDiagMutex};
                m_enrollRateLimiter.reset();
                m_enrollUnverifiedRateLimiter.reset();
                m_cacertsRateLimiter.reset();
                m_crlRateLimiter.reset();
            }

            // Phase 4: NOW it's safe to fully tear down the transport (releases the I/O
            // runtime). Nothing can still be touching a responder: worker pool B was drained in
            // phase 1, the post-processing pool D was drained in phase 3, and phase 2 stopped
            // the downstream client so nothing new can reach D either. This reset (like the
            // limiter's in phase 3) also expires the public transport-diagnostics weak targets,
            // so those pulls read 0 from here on.
            m_httpServer.reset();

            // The admin server is torn down in the same phase: accepts were already closed in
            // phase 1, nothing its handlers reach was destroyed in between (their only
            // dependency, m_metricsManager, outlives every stop()), so this stop() just drains
            // and releases its I/O runtime and unlinks the socket. After the reset, the
            // transport-diagnostics pulls read through an expired weak_ptr as 0 -- the
            // documented quiesced values -- so the final dump below can never touch a dead
            // server.
            if (m_adminServer)
            {
                m_adminServer->stop();
            }
            m_adminServer.reset();

            m_authGateway.reset();
            m_keystore.reset();

            {
                std::lock_guard<std::mutex> waitLock(m_waitMutex);
                m_stopping = true;
            }
            m_waitCv.notify_all();

            workerToJoin = std::move(m_worker);
            m_running = false;
        }

        // Join outside the lifecycle lock so a concurrent start() can't deadlock.
        if (workerToJoin.joinable())
        {
            workerToJoin.join();
        }

        // Final counter totals. The runtime exposure is GET /metrics on the local admin socket
        // (never the public HTTPS endpoint -- it is agent-facing, not an admin plane), but the
        // admin server is already down by this point (and is optional to begin with), so this
        // debug line is how the LAST totals are observed. The macro skips the dump entirely
        // when debug logging is inactive.
        LOGFN_DEBUG1(moduleLogFn(),
                     "remoted module metrics at stop: %s",
                     wazuh::metrics::dumpJson(*m_metricsManager, {"remoted"}).c_str());

        LOGFN_INFO(moduleLogFn(), "remoted module stopped.");
    }

private:
    void startHttpServer()
    {
        // Not const: the CA publication-record collaborator below is installed on it (a
        // std::function field of the config, like certificateStatusInterval is a plain value --
        // internal wiring, not a configuration option) before the transport is started.
        auto config = remoted::http::buildHttpServerConfig(m_config);

        // Where the transport will publish the CA source and its publication-event mailbox
        // (HttpServerConfig::onCaRecordReady, fired inside start() before anything is accepted).
        // Handles rather than the objects themselves because the route below is registered BEFORE
        // the server is started, so the handler captures the box and finds whatever start() put in
        // it -- including on a later restart, which replaces both with a fresh pair (C21b). Owned
        // by the facade, exactly like m_cacertsMetrics: no weak_ptr to the server is involved.
        auto caSourceHandle = std::make_shared<std::shared_ptr<remoted::http::CaCertificateSource>>();
        auto caMailboxHandle = std::make_shared<std::shared_ptr<remoted::http::CaRecordEventMailbox>>();

        // The auth-rejection counters live behind errorResponseFor()'s process-wide funnel, so
        // they are installed rather than threaded through the gateway/endpoints. Under the
        // lifecycle lock, before any route serves; idempotent across restarts (the counters
        // dedupe by name on the never-reset manager, so totals carry over).
        remoted::endpoints::installAuthRejectMetrics(remoted::endpoints::makeAuthRejectMetrics(*m_metricsManager));

        m_httpServer = remoted::http::makeHttpServer();

        // Framework-agnostic auth layer: reads agent keys from client.keys and
        // verifies the bearer token of every authenticated request. Wired on top of
        // OUR transport, so swapping the HTTP library never touches it. The keystore
        // hot-reloads client.keys on its own (background watcher, see keystore.hpp) --
        const auto keystoreRefreshSeconds = m_config.keystore_refresh_interval > 0
                                                ? m_config.keystore_refresh_interval
                                                : remoted::auth::Keystore::kDefaultRefreshIntervalSeconds;
        // Held as the CONCRETE type in a local so the health pulls can weak-point at it (the
        // health accessors are Keystore's, not IAgentKeystore's); m_keystore keeps only the
        // interface, and its reset in stop() expires the pulls to 0.
        auto keystore =
            std::make_shared<remoted::auth::Keystore>(remoted::auth::Keystore::kDefaultPath, keystoreRefreshSeconds);
        m_keystore = keystore;
        registerKeystoreDiagnostics(keystore);
        // The Content-Encoding contract is composed in here rather than built into the gateway, so
        // the auth layer stays about authentication only. Built ONCE and shared (BodyDecoder is
        // stateless -- see its own class comment) across every AuthGateway route, so they all get
        // the same policy and none can accidentally opt out or drift out of sync with each other.
        //
        // Capped at 'remoted.auth_max_decoded_body_size'. The credential gate keeps strangers away
        // from the decoder, but not an enrolled agent: uncapped, one agent's zstd frame of a few KB
        // could reserve nearly the whole in-flight budget and get every other agent a 503/413.
        const auto authConfig = remoted::auth::buildAuthConfig(m_config);
        const auto bodyDecoder = std::make_shared<const remoted::decoding::BodyDecoder>(
            *m_httpServer, m_config.http_content_encoding_enabled, authConfig.maxDecodedBodySize);
        // Per-agent open-request cap: every other capacity limit is fleet-wide, so without it one
        // agent could hold all of them. Owned by the routes (each captures it), not by the facade.
        const auto maxRequestsPerAgent = m_config.max_requests_per_agent > 0
                                             ? static_cast<std::size_t>(m_config.max_requests_per_agent)
                                             : static_cast<std::size_t>(REMOTED_MODULE_DEFAULT_MAX_REQUESTS_PER_AGENT);
        // Per-agent byte share: what one agent's decoded bodies may hold at once, across all its
        // requests. Half the in-flight budget by default -- enough for the whole inventory of a
        // vulnerability-detection first sync, which the agent cannot split, while every other agent
        // keeps the other half. Never below the decoded cap of the other routes, or a body legal there
        // could never be charged. Each warning names the key the operator actually set: the explicit
        // share when there is one, the budget it was derived from otherwise.
        const bool explicitShare = m_config.max_inflight_bytes_per_agent > 0;
        auto agentByteShare = explicitShare ? static_cast<std::size_t>(m_config.max_inflight_bytes_per_agent)
                                            : config.maxInFlightBytes / 2;
        if (agentByteShare < authConfig.maxDecodedBodySize)
        {
            if (explicitShare)
            {
                LOGFN_WARN(moduleLogFn(),
                           "'remoted.max_inflight_bytes_per_agent' (%zu) is below 'remoted.auth_max_decoded_body_size' "
                           "(%zu); using %zu.",
                           agentByteShare,
                           authConfig.maxDecodedBodySize,
                           authConfig.maxDecodedBodySize);
            }
            agentByteShare = authConfig.maxDecodedBodySize;
        }
        // A share as large as the whole budget bounds nothing: one agent could hold all of it again.
        // Kept rather than shrunk below what a legal body needs, but said out loud, naming the key
        // that causes it. (The derived default is half the budget, so it only gets here through the
        // decoded cap.)
        if (config.maxInFlightBytes != 0 && agentByteShare >= config.maxInFlightBytes)
        {
            if (authConfig.maxDecodedBodySize >= config.maxInFlightBytes)
            {
                LOGFN_WARN(moduleLogFn(),
                           "'remoted.auth_max_decoded_body_size' (%zu) is not below 'remoted.max_inflight_bytes' "
                           "(%zu): one agent can hold the whole in-flight budget.",
                           authConfig.maxDecodedBodySize,
                           config.maxInFlightBytes);
            }
            else
            {
                LOGFN_WARN(moduleLogFn(),
                           "'remoted.max_inflight_bytes_per_agent' (%zu) is not below 'remoted.max_inflight_bytes' "
                           "(%zu): one agent can hold the whole in-flight budget.",
                           agentByteShare,
                           config.maxInFlightBytes);
            }
        }
        config.agentByteShare = agentByteShare;
        m_authGateway = std::make_unique<remoted::endpoints::AuthGateway>(
            authConfig,
            m_keystore,
            bodyDecoder,
            std::make_shared<remoted::endpoints::AgentRequestLimiter>(maxRequestsPerAgent, agentByteShare));
        // /stateful's own decoder, capped at the agent's whole byte share instead of
        // auth_max_decoded_body_size: a vulnerability-detection first sync carries a host's entire
        // inventory in ONE session the agent cannot split. The share, not this cap, is what keeps one
        // agent from holding the budget.
        const auto statefulBodyDecoder = std::make_shared<const remoted::decoding::BodyDecoder>(
            *m_httpServer, m_config.http_content_encoding_enabled, agentByteShare);

        // /enroll gets its OWN BodyDecoder instance, not the shared one above: every AuthGateway
        // route requires a verified credential before decode() ever runs -- but /enroll's Open mode
        // has NO credential check at all by design, so an unauthenticated peer CAN reach decode()
        // there, and it gets a far tighter cap than an enrolled agent does.
        // Capped at kMaxEnrollBodySize (the same cap parseAndValidateBody() applies post-decode,
        // enrollmentEndpoint.hpp) so a small, highly-compressed frame can't hold much of the
        // shared in-flight byte budget (the same one /stateless and friends draw from) even
        // briefly while decompressing -- see makeHandler()'s and BodyDecoder's own doc comments.
        const auto enrollBodyDecoder = std::make_shared<const remoted::decoding::BodyDecoder>(
            *m_httpServer, m_config.http_content_encoding_enabled, remoted::enrollment::kMaxEnrollBodySize);

        // Deferred-work limiter: bounds requests parked awaiting a downstream service. A slot is
        // held from the moment a request enters the deferred stage until its reply is delivered;
        // when full, the forwarder sheds load with a plain 503 (the agent runs its own retry) -- the
        // second half of the two-phase backpressure (the byte budget covers receive+send, this the wait).
        const auto maxDeferred = m_config.max_deferred_requests > 0
                                     ? static_cast<std::size_t>(m_config.max_deferred_requests)
                                     : static_cast<std::size_t>(REMOTED_MODULE_DEFAULT_MAX_DEFERRED);
        m_deferredLimiter = std::make_shared<remoted::downstream::DeferredWorkLimiter>(maxDeferred);

        // Async UDS client + forwarder for the deferred stage. The client owns its own io_context
        // (RESTinio keeps its loop private); the forwarder owns a post-processing pool. Started here
        // so it is ready to forward as soon as the server accepts.
        const auto downstreamConfig = remoted::downstream::buildDownstreamConfig(m_config);
        auto downstreamClient =
            std::make_shared<remoted::downstream::AsioUdsHttpClient>(downstreamConfig, "engine and inventory sync");
        downstreamClient->start();
        m_downstreamClient = downstreamClient;
        m_forwarder = std::make_unique<remoted::downstream::DeferredForwarder>(
            downstreamClient, m_deferredLimiter, downstreamConfig.postProcessThreads, m_forwarderMetrics);
        const std::string eventsSocketPath = downstreamConfig.eventsSocketPath;
        const std::string inventorySyncSocketPath = downstreamConfig.inventorySyncSocketPath;

        // Unauthenticated health probe (no request body, no auth). Exempt from the in-flight
        // byte budget (countAgainstBudget=false) so liveness stays 200 even under memory pressure.
        m_httpServer->addRoute(
            remoted::http::Method::Get,
            "/",
            [](std::shared_ptr<const remoted::http::HttpRequest>,
               std::shared_ptr<remoted::http::IHttpResponder> responder)
            { responder->send(remoted::http::HttpResponse::json(200, R"({"status":"ok","module":"remoted"})")); },
            /*countAgainstBudget=*/false);

        // /cacerts: the CA that signs this listener's certificate (remote.https.ca_certificate),
        // published so an agent can bootstrap trust in the manager (RF-27). No auth (the caller has
        // no key yet), no body, no gateway; budget-exempt like the probe above, because a trust
        // bootstrap must not be shed under memory pressure. The transport hands over the CA file's
        // current state -- the certificates it re-serialised and whether they sign the served leaf,
        // from one read -- so the handler publishes a document we built (never the file's own
        // bytes) and refuses with 503 a CA agents could not chain this listener to. Weak server
        // pointer: the route must not keep the server alive, and after stop() resets m_httpServer
        // the snapshot is empty, which answers 404.
        //
        // Budget-exempt does NOT mean unbounded: the route is wrapped in its own rate limit
        // ('remote.https.cacerts_rate_limit'), a ceiling on how fast this endpoint is served at
        // all. The two bounds answer different questions and are complementary, not alternatives:
        // the byte budget is about the memory a request holds (and this route is exempt so a trust
        // bootstrap is never shed under memory pressure), the rate limit is about how often the
        // route may be served.
        {
            std::lock_guard<std::mutex> lock {m_rateLimitDiagMutex};
            m_cacertsRateLimiter = std::make_shared<remoted::http::EndpointRateLimiter>(
                remoted::endpoints::ratelimit::buildCacertsSettings(m_config));
            // GET /crl: the same configured rate, its OWN bucket, so neither route can starve the other.
            m_crlRateLimiter = std::make_shared<remoted::http::EndpointRateLimiter>(
                remoted::endpoints::ratelimit::buildCacertsSettings(m_config));
        }

        // Whatever the read a /cacerts request does notices about the bundle's PUBLICATION: said
        // once (delivering REMOVES the events, so the daily tick will not repeat them), in the
        // mailbox's own order and with the pending record persisted outside every lock, before the
        // answer goes out (issue #39319, C21b, C22, C26). A plain std::function, owned by the
        // handler: the source and the mailbox arrive through the handles above, so nothing here
        // holds the server alive.
        auto deliverCaRecordEvents = [caSourceHandle, caMailboxHandle, emit = caRecordEmitter(cacertsRecordLogFn())]
        {
            const auto& mailbox = *caMailboxHandle;
            if (!mailbox)
            {
                return;
            }
            if (const auto& source = *caSourceHandle)
            {
                // Deliver, flush, deliver: a record this request's own flush could not write is
                // said in this request instead of waiting up to a day for the next drain
                // (objection 3).
                remoted::http::deliverAndPersistRecordEvents(*source, *mailbox, emit);
            }
            else
            {
                mailbox->deliver(emit);
            }
        };

        m_httpServer->addRoute(
            remoted::http::Method::Get,
            "/cacerts",
            remoted::endpoints::ratelimit::wrap(remoted::endpoints::cacerts::makeHandler(
                                                    [weak = std::weak_ptr<remoted::http::IHttpServer>(
                                                         m_httpServer)]() -> remoted::http::CaCertificateSnapshot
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

        // /crl: the CRLs of the `crl.pem` next to the CA bundle that some certificate of the
        // current bundle signed, re-serialised by the transport, with their digest in
        // Wazuh-CRL-Digest. Same route class as /cacerts -- no auth, no body, budget-exempt, bounded
        // by its own rate limit -- and the same weak server pointer: after stop() the snapshot is
        // empty, which answers 404. The handler only counts; the warnings are the source's.
        m_httpServer->addRoute(
            remoted::http::Method::Get,
            "/crl",
            remoted::endpoints::ratelimit::wrap(
                remoted::endpoints::crl::makeHandler(
                    [weak = std::weak_ptr<remoted::http::IHttpServer>(m_httpServer)]() -> remoted::http::CrlSnapshot
                    {
                        if (const auto server = weak.lock())
                        {
                            return server->crlSnapshot();
                        }
                        return {};
                    },
                    m_crlMetrics,
                    &m_crlHttpMetrics),
                m_crlRateLimiter,
                &remoted::endpoints::crl::rateLimitedResponse,
                m_crlMetrics.rateLimited,
                &m_crlHttpMetrics,
                "GET /crl"),
            /*countAgainstBudget=*/false);

        // /stateless: the gateway runs the full bearer-token validation and only calls this handler once
        // auth succeeds; makeHandler() then only slices the H line (400 PayloadAgentMismatch when the
        // `H ` prefix is missing or the slice exceeds its cap; the engine rejects an id other than the
        // authenticated one, sent as X-Wazuh-Agent-Id, and that 400 is relayed), and on
        // success the forwarder acquires a deferred-work slot (plain 503 when full), forwards the H/E
        // batch to the engine's event ingress over UDS, and replies from the downstream result (202
        // accepted / 400 bad batch / 413 / 503). The payload + byte budget are freed once the send
        // completes. The 400/401/413 auth rejections are produced by the gateway.
        //
        // The route itself is registered further down, next to /download: the handler also sends
        // the engine the agent's name and groups as this manager holds them, and the group source it
        // shares with /download exists only once the control configuration has been built.

        // /download: streams merged.mg and WPK packages with chunked transfer encoding. Registered
        // ResponseMode::Streamable because the transport fixes a response's output mode when the
        // request is dispatched -- a Buffered registration would make every download answer 500.
        //
        // Created here, ahead of the routes, because /download authorizes against it as well as
        // /control filling it. Held in a local (not passed inline) so the registry-size pull metric
        // can weak-point at it.
        //
        // Ownership is SHARED, not the ControlHandler's alone: the /download handler holds it too,
        // through the RegistryAgentGroupSource captured into the route lambda that lives in the
        // server's route table. The last reference therefore drops when stop() phase 4 releases
        // m_httpServer -- NOT at phase 1b's m_controlHandler.reset() -- which is the quiesce point
        // registerControlRegistryDiagnostics() documents for the pull metric.
        auto agentRegistry = std::make_shared<remoted::control::AgentRegistry>();

        // POST /download is registered below, once controlConfig exists: its fallback lookup takes
        // the wazuh-db socket, deadlines and the refresh interval from it.

        // /stateless takes the client's default response deadline (its target leaves the override
        // at 0), so that is what gets checked against the transport's request cap. Only the
        // deadline of this target is read, so it is built without an agent id.
        warnIfDownstreamBudgetExceedsRequestTimeout(
            "/stateless", downstreamConfig, config, remoted::endpoints::stateless::target(eventsSocketPath, {}));

        // /stats and /config: same authenticated pipeline as /stateless, but forwarded to modulesd's
        // inventory sync server instead of the engine.
        m_authGateway->addAuthenticatedRoute(
            *m_httpServer,
            remoted::http::Method::Post,
            "/stats",
            remoted::endpoints::stats::makeHandler(*m_forwarder, inventorySyncSocketPath, &m_statsHttpMetrics));

        m_authGateway->addAuthenticatedRoute(
            *m_httpServer,
            remoted::http::Method::Post,
            "/config",
            remoted::endpoints::config::makeHandler(*m_forwarder, inventorySyncSocketPath, &m_configHttpMetrics));

        // Both leave the per-endpoint response override at 0 as well, so they are checked against the
        // same cap. The agent id passed here is irrelevant to the check -- only the timeouts matter --
        // so a placeholder keeps this from needing a real request.
        warnIfDownstreamBudgetExceedsRequestTimeout(
            "/stats", downstreamConfig, config, remoted::endpoints::stats::target(inventorySyncSocketPath, "0"));
        warnIfDownstreamBudgetExceedsRequestTimeout(
            "/config", downstreamConfig, config, remoted::endpoints::config::target(inventorySyncSocketPath, "0"));

        // /stateful: inventory synchronization sessions (FlatBuffer FullSession, opaque to
        // remoted). Same authenticated pipeline, forwarded to the sync server with the
        // authenticated agent id as X-Wazuh-Agent-Id; the downstream result is passed through to
        // the agent (status + body + Retry-After) -- it IS the session result, unlike the
        // enqueue-style endpoints above. Sessions index within the request, so the route carries
        // its own, longer response deadline (remoted.downstream_stateful_response_timeout).
        m_authGateway->addAuthenticatedRoute(
            *m_httpServer,
            remoted::http::Method::Post,
            "/stateful",
            remoted::endpoints::stateful::makeHandler(*m_forwarder,
                                                      inventorySyncSocketPath,
                                                      downstreamConfig.statefulResponseTimeoutMs,
                                                      downstreamConfig.statefulRetryAfterSec,
                                                      &m_statefulHttpMetrics),
            remoted::http::ResponseMode::Buffered,
            statefulBodyDecoder);

        warnIfDownstreamBudgetExceedsRequestTimeout(
            "/stateful",
            downstreamConfig,
            config,
            remoted::endpoints::stateful::target(
                inventorySyncSocketPath, "0", downstreamConfig.statefulResponseTimeoutMs));

        // /control: agent lifecycle (startup / notify / shutdown). Same auth path as /stateless
        // -- the gateway runs the full bearer-token validation and only calls this handler once auth
        // succeeds. controlEndpoint::makeHandler() parses the JSON body's "type" field and
        // dispatches to ControlHandler::handleStartup/handleNotify/handleShutdown; ControlHandler
        // then talks to wazuh-db and the task manager over UDS (its own async clients, NOT the
        // /stateless forwarder), so this endpoint's replies do not compete with H/E ingestion for
        // deferred-work slots. Registered AFTER /stateless so a startup failure here (e.g. bad
        // control_ define) unwinds via resetHttpServerStack() with the same state discipline.
        //
        // Lifetime: m_controlHandler outlives the route (see stop()/resetHttpServerStack()):
        // stopAccepting() drains the HTTP worker pool BEFORE m_controlHandler.reset(), so no
        // in-flight endpoint lambda can touch a destroyed handler. ControlMetrics is a value
        // member on this facade, so its address stays stable across HTTP-server retries; the
        // counters it caches live in m_metricsManager (created once, never reset), so totals
        // carry over too -- desirable for observability.
        auto controlConfig = remoted::control::buildControlConfig(m_config);

        // A config download is served from the selector this agent's own groups produce -- the same
        // string /control hands it as config_token. A resource_id in the request is optional and is
        // not taken on trust: when present it must equal that selector, and anything else is 403
        // (#38683). A fresh registry entry answers with no wazuh-db round trip; a missing, expired or
        // never established one is looked up in the local wazuh-db asynchronously (#39147): a row is
        // served; no row and a failed lookup are both 503. A WPK is served only when the task
        // manager reports an open upgrade task for that agent and that file; without one it is the
        // same 404 as a missing file, and when the task manager cannot answer it is 503.
        //
        // The lookup is shared: the route's source holds it until phase 4 releases the route
        // table (it must outlive any handler still inside lookup()); m_registryLookup is kept only
        // so stop() can drain it in phase 0, before phase 1 joins and frees the worker pool its
        // granted waiters stream on. The WPK authorizer follows the same rule: the route shares it,
        // m_wpkAuthorizer lets stop() halt it in phase 0.
        m_registryLookup =
            std::make_shared<remoted::control::RegistryLookup>(agentRegistry, controlConfig, m_controlMetrics);
        m_wpkAuthorizer = std::make_shared<remoted::endpoints::TaskManagerWpkAuthorizer>(
            controlConfig.taskSocketPath,
            controlConfig.tmDeadlineMs,
            static_cast<uint32_t>(remoted::control::kTaskConnectTimeoutMs));
        auto agentGroupSource = std::make_shared<remoted::control::RegistryAgentGroupSource>(
            agentRegistry, m_registryLookup, controlConfig.groupsRefreshIntervalSec);
        m_authGateway->addAuthenticatedRoute(
            *m_httpServer,
            remoted::http::Method::Post,
            "/download",
            remoted::endpoints::download::makeHandler({}, m_downloadMetrics, agentGroupSource, m_wpkAuthorizer),
            remoted::http::ResponseMode::Streamable);

        // /stateless (described above). The name is the client.keys one and the groups the
        // membership /control and /download work from: the engine writes both over what the batch
        // header states. The keystore is weak-pointed, as its health pulls do: the route table may
        // outlive stop()'s reset of m_keystore, and a batch forwarded then simply carries no name.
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
        m_authGateway->addAuthenticatedRoute(
            *m_httpServer,
            remoted::http::Method::Post,
            "/stateless",
            remoted::endpoints::stateless::makeHandler(
                *m_forwarder, eventsSocketPath, &m_statelessHttpMetrics, std::move(statelessSources)));
        // The WPK lookup's worst case is the connect timeout plus the write and the response deadlines.
        warnIfBudgetExceedsRequestTimeout("/download",
                                          "control_tm_deadline",
                                          static_cast<long long>(remoted::control::kTaskConnectTimeoutMs) +
                                              2LL * controlConfig.tmDeadlineMs,
                                          static_cast<long long>(config.requestTimeoutSec) * 1000);

        // The CA generation an agent is told about on every notify (RF-3). Same weak server pointer
        // as /cacerts above, for the same two reasons: the handler must not keep the listener alive,
        // and after stop() resets m_httpServer the provider answers "no servable bundle" instead of
        // touching a dead source. Resolved per call, never captured as a shared_ptr. The cost is the
        // source's to bound -- caDescriptor() revalidates at most once a second (C8/C18) -- so this
        // adds no file read to /control.
        controlConfig.caGenerationProvider =
            [weak = std::weak_ptr<remoted::http::IHttpServer>(m_httpServer),
             caMailboxHandle,
             emit = caRecordEmitter(controlRecordLogFn())]() -> std::optional<std::int64_t>
        {
            const auto server = weak.lock();
            if (!server)
            {
                return std::nullopt;
            }

            // The descriptor FIRST: its revalidation is what notices a rotated bundle and posts the
            // event, so draining before it would say nothing about the read this very notify did.
            const auto descriptor = server->caDescriptor();

            // And then it is said. In steady state a manager sees nothing but notifies -- no
            // /cacerts request, no tick for up to 24 h -- so without this the WARN about a bundle
            // that stopped being publishable waited a day and, past the mailbox's 32 events, was
            // dropped unread (issue #39319, C26, objection 2). Deliberately deliver() and NOT
            // deliverAndPersistRecordEvents(): the keepalive path says things, it never waits for a
            // disk (RNF-2, C22). The record is persisted by the tick, by the next /cacerts request
            // or at close -- and nothing is lost meanwhile, because the source keeps the entry
            // pending until a write succeeds.
            if (const auto& mailbox = *caMailboxHandle)
            {
                mailbox->deliver(emit);
            }

            return descriptor.generation;
        };

        // The digest of the CRL set GET /crl serves, announced as `crl_generation`. Weak server
        // pointer for the same reasons as above; the source rereads at most once a second.
        controlConfig.crlGenerationProvider = remoted::http::makeCrlGenerationProvider(m_httpServer);

        // VD's socket gets its own client: the forwarder's is tuned for the engine and inventory sync
        // (10 MiB answers, configurable deadlines), while VD's answers are a few bytes and its deadlines
        // are VdClient's and remoted.vd_scan_*. Stopped in stop() phase 2, after both handlers are gone.
        m_vdHttpClient = std::make_shared<remoted::downstream::AsioUdsHttpClient>(
            remoted::common::VdClient::httpClientConfig(), "vulnerability detector");
        m_vdHttpClient->start();
        auto vdClient = std::make_shared<remoted::common::VdClient>(m_vdHttpClient);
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

        m_authGateway->addAuthenticatedRoute(
            *m_httpServer,
            remoted::http::Method::Post,
            "/control",
            remoted::endpoints::control::makeHandler(*m_controlHandler, m_controlMetrics));

        // Not a DeferredForwarder, so it takes the shape-agnostic check. The two deadlines add
        // up rather than overlap: past the group-refresh window getAgentGroups() runs first and
        // gates the response. Its bound is the end-to-end request deadline (queue wait and
        // reconnection included), not the round trip alone. The wazuh-db write is
        // fire-and-forget and is not in the budget.
        warnIfBudgetExceedsRequestTimeout("/control",
                                          "control_wdb_request_deadline'/'control_tm_deadline",
                                          static_cast<long long>(controlConfig.wdbRequestDeadlineMs) +
                                              controlConfig.tmDeadlineMs,
                                          static_cast<long long>(config.requestTimeoutSec) * 1000);

        // /scan/vd: agent-initiated VD scans. Offset queries and scan triggers both travel to
        // VD's socket (queue/sockets/vd-http.sock -- see ScanVdHandlerImpl's and VdClient's default
        // arguments): since the socket unification, /offset starvation is prevented by the
        // server's route classes (offset is Liveness; scans are Control, deferred to a bounded
        // lane that never occupies a server thread), not by socket separation.
        m_scanVdHandler = std::make_unique<remoted::scanvd::ScanVdHandlerImpl>(vdClient,
                                                                               m_vdHttpClient,
                                                                               m_scanVdMetrics,
                                                                               remoted::paths::kVdSocket,
                                                                               m_config.vd_scan_read_timeout_sec,
                                                                               m_config.vd_scan_write_timeout_sec);

        m_authGateway->addAuthenticatedRoute(*m_httpServer,
                                             remoted::http::Method::Post,
                                             "/scan/vd",
                                             remoted::endpoints::scanvd::makeHandler(*m_scanVdHandler));

        // The budget also carries VdClient's fixed offset round trip and the fixed connect deadline of both
        // calls, so it exceeds the two options.
        warnIfBudgetExceedsRequestTimeout("/scan/vd",
                                          "vd_scan_read_timeout'/'vd_scan_write_timeout",
                                          m_scanVdHandler->getBudgetMs(),
                                          static_cast<long long>(config.requestTimeoutSec) * 1000);

        // /enroll: bridges to authd's local socket (see the Agent enrollment chapter of this
        // module's README). Registered directly on m_httpServer -- NOT through m_authGateway --
        // because an enrolling agent has no client.keys entry yet, so the agent<->manager
        // bearer-token profile cannot authenticate it. Always registered, regardless of
        // enrollment_enabled: the handler itself answers 403 when enrollment is administratively
        // disabled, so the route is never a bare 404.
        //
        // The listener's own client-certificate requirement (config.verificationMode, set below
        // via buildHttpServerConfig()) and authd's <use_password> are independent gates -- exactly
        // like legacy authd, which already enforces its own <ssl_verify_host> at the TLS handshake
        // and <use_password> while parsing the enrollment message as two separate checks on the
        // same connection (main-server.c). So EnrollmentAuthenticator only ever needs to know
        // whether it must additionally require the `wazuh-enroll+jwt` bearer; it has no notion of "mTLS
        // mode" at all, because a client certificate is never its concern -- the TLS listener
        // enforces (or doesn't) that entirely on its own, before any handler runs. PasswordKeySource
        // (constructed only when required) and TokenKeySource (constructed whenever enrollment is
        // enabled at all: an enrollment-token bearer is honoured in every mode, Open included --
        // see EnrollmentAuthenticator) are owned by m_enrollmentAuthenticator from here on -- their
        // background watcher threads' lifetimes are tied to the authenticator's.
        const auto enrollConfig = remoted::enrollment::buildEnrollmentConfig(m_config);

        std::shared_ptr<remoted::auth::PasswordKeySource> enrollPasswordKeySource;
        if (enrollConfig.enrollmentEnabled && enrollConfig.usePassword)
        {
            enrollPasswordKeySource =
                std::make_shared<remoted::auth::PasswordKeySource>(remoted::auth::PasswordKeySource::kDefaultPath,
                                                                   enrollConfig.passwordRefreshIntervalSec,
                                                                   enrollConfig.isWorkerNode);
        }

        // Same refresh interval as the password file: both are authd-written, cluster-synced secrets
        // the same watcher discipline applies to, and one knob ('remoted.enroll_password_refresh_interval')
        // is enough for the fallback poll of both.
        std::shared_ptr<remoted::auth::TokenKeySource> enrollTokenKeySource;
        if (enrollConfig.enrollmentEnabled)
        {
            enrollTokenKeySource =
                std::make_shared<remoted::auth::TokenKeySource>(remoted::auth::TokenKeySource::kDefaultPath,
                                                                enrollConfig.passwordRefreshIntervalSec,
                                                                enrollConfig.isWorkerNode);
        }

        m_enrollmentAuthenticator = std::make_unique<remoted::enrollment::EnrollmentAuthenticator>(
            remoted::enrollment::EnrollmentAuthConfig {
                enrollConfig.usePassword, enrollConfig.timePolicy, enrollConfig.maxBodySize},
            enrollPasswordKeySource,
            enrollTokenKeySource);

        // Reachability for GET /status on the admin server (see startAdminServer()). Null when
        // Password mode is disabled: the weak_ptr then stays permanently expired, which is exactly
        // the condition the handler uses to omit `enrollment_password` from its response.
        registerPasswordKeySourceDiagnostics(enrollPasswordKeySource);
        // The token store's health as pull metrics (remoted.enroll.token_store.*) plus the same
        // /status reachability; null when enrollment is disabled, omitted from /status then.
        registerTokenKeySourceDiagnostics(enrollTokenKeySource);

        // http_request_timeout bounds the WHOLE HTTP request, so it is the ceiling the AuthdClient's
        // connect-time deadline is capped by. Widened first and narrowed once at the
        // end, like its three siblings in this file.
        const auto resolvedHttpRequestTimeoutMs =
            static_cast<std::uint32_t>(static_cast<long long>(config.requestTimeoutSec) * 1000);
        m_authdClient =
            std::make_shared<remoted::enrollment::AuthdClient>(remoted::enrollment::AuthdClient::kDefaultSocketPath,
                                                               m_config.worker_node,
                                                               enrollConfig.authdConnectTimeoutMs,
                                                               enrollConfig.authdResponseTimeoutMs,
                                                               enrollConfig.authdMaxQueueSize,
                                                               enrollConfig.authdWorkerThreads,
                                                               resolvedHttpRequestTimeoutMs);

        registerAuthdQueueDiagnostics(m_authdClient);

        // Rate limit on the authd round trip ('remote.https.enroll_rate_limit'). This is the route
        // with the largest gap between what a request costs the CALLER (one HTTP request, no
        // credential required to reach the bridge in Open mode) and what it costs the MANAGER (an
        // authd round trip over the local socket and, on a worker, a cluster round trip to the
        // master). The AuthdClient queue already bounds the damage, but only once the work has been
        // queued; this refuses the excess before the bridge is touched at all, which is what keeps
        // an unauthenticated caller from turning /enroll into an amplifier onto the cluster's
        // internal socket.
        //
        // Charged by the handler once the credential is classified, not in front of the route, and
        // from two buckets of the same configured rate (enrollmentEndpoint.hpp, RateGates): one for
        // the enrollments whose password or token was verified here, charged after the body checks,
        // and one for everything authd still has to judge or nobody judges at all (re-enrollment
        // bearers, Open mode), charged before the body is decoded. A pre-auth bucket
        // shared by both let one unauthenticated source starve every enrollment on the node. The
        // price is that authd may be asked up to twice the configured rate when both classes run at
        // their ceiling at once; the AuthdClient queue still bounds what is in flight. Each bucket is
        // still the whole node's -- see endpointRateLimiter.hpp on what that does and does not buy.
        {
            std::lock_guard<std::mutex> lock {m_rateLimitDiagMutex};
            m_enrollRateLimiter = std::make_shared<remoted::http::EndpointRateLimiter>(
                remoted::endpoints::ratelimit::buildEnrollSettings(m_config));
            m_enrollUnverifiedRateLimiter = std::make_shared<remoted::http::EndpointRateLimiter>(
                remoted::endpoints::ratelimit::buildEnrollSettings(m_config));
        }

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

        m_httpServer->addRoute(remoted::http::Method::Post,
                               "/enroll",
                               remoted::enrollment::makeHandler(*m_enrollmentAuthenticator,
                                                                *m_authdClient,
                                                                enrollConfig,
                                                                m_enrollmentMetrics,
                                                                enrollBodyDecoder,
                                                                m_enrollHttpMetrics,
                                                                std::move(enrollRateGates)));

        registerRateLimitDiagnostics();

        // Same sanity check the other four endpoints get (see warnIfDownstreamBudgetExceedsRequestTimeout's
        // own comment) -- /enroll's downstream is AuthdClient, not the DeferredForwarder pair those
        // use, so it needs its own budget computed from AuthdClient's own (already worker-aware-
        // resolved) timeouts rather than DownstreamConfig's. At MAXIMUM configured values
        // (authd_connect_timeout=60s, authd_response_timeout=120s) this reaches 180s against a 30s
        // http_request_timeout default -- silent with the defaults (2s + 5s/15s), so this only fires
        // when an operator has pushed these up without also raising http_request_timeout.
        const auto resolvedAuthdConnectTimeoutMs =
            enrollConfig.authdConnectTimeoutMs != 0
                ? static_cast<long long>(enrollConfig.authdConnectTimeoutMs)
                : static_cast<long long>(remoted::enrollment::AuthdClient::kDefaultConnectTimeoutMs);
        const auto resolvedAuthdResponseTimeoutMs =
            static_cast<long long>(remoted::enrollment::AuthdClient::resolveResponseTimeoutMs(
                enrollConfig.authdResponseTimeoutMs, enrollConfig.isWorkerNode));
        warnIfBudgetExceedsRequestTimeout("/enroll",
                                          "authd_connect_timeout'/'authd_response_timeout",
                                          resolvedAuthdConnectTimeoutMs + resolvedAuthdResponseTimeoutMs,
                                          static_cast<long long>(config.requestTimeoutSec) * 1000);

        // Installed last, just before the transport builds the source: start() fires it with the
        // CA source and the mailbox it created, and the /cacerts handler registered above reads
        // both out of these handles from then on.
        config.onCaRecordReady =
            [caSourceHandle, caMailboxHandle](std::shared_ptr<remoted::http::CaCertificateSource> source,
                                              std::shared_ptr<remoted::http::CaRecordEventMailbox> mailbox)
        {
            *caSourceHandle = std::move(source);
            *caMailboxHandle = std::move(mailbox);
        };

        m_httpServer->start(config);

        registerPublicTransportDiagnostics();
        registerControlRegistryDiagnostics(agentRegistry, m_registryLookup);
    }

    /**
     * @brief Publish the keystore's health as pull metrics (remoted.auth.keystore.*).
     *
     * Same wiring as the other diagnostics: weak target repointed per start, registered once,
     * quiesced to 0 after stop() resets m_keystore. Answers: how many keys are loaded (did the
     * hot-reload pick up my re-enrolls?), and is client.keys unreadable/unstable in production
     * (reload_failures moving). The Keystore itself stays metrics-library-free -- it only
     * maintains plain atomics these getters read.
     */
    /**
     * @brief Publishes the /enroll -> authd queue as remoted.enroll.authd.queue.* pulls.
     *
     * Registered once, re-targeted on every start (the client is rebuilt per attempt), exactly
     * like the keystore/registry pulls below. The counter is what makes
     * remoted.enroll.authd_unavailable actionable: that counter fires for a full queue, an
     * unreachable authd and a shutdown alike, so the difference against this one is the share
     * that raising 'remoted.authd_max_queue_size' / 'remoted.authd_worker_threads' could fix.
     */
    void registerAuthdQueueDiagnostics(const std::shared_ptr<remoted::enrollment::AuthdClient>& client)
    {
        {
            std::lock_guard<std::mutex> lock {m_authdDiagMutex};
            m_authdDiagTarget = client;
        }
        if (m_authdPullsRegistered)
        {
            return;
        }
        m_authdPullsRegistered = true;

        const auto snapshot = [this]
        {
            std::lock_guard<std::mutex> lock {m_authdDiagMutex};
            const auto target = m_authdDiagTarget.lock();
            return target ? target->queueDiagnostics() : remoted::enrollment::AuthdClient::QueueDiagnostics {};
        };

        m_metricsManager->registerPullMetric(
            "remoted.enroll.authd.queue.depth",
            [snapshot] { return static_cast<uint64_t>(snapshot().depth); },
            "Enrollment requests waiting for an authd worker",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.enroll.authd.queue.capacity",
            [snapshot] { return static_cast<uint64_t>(snapshot().capacity); },
            "Configured depth of the authd request queue ('remoted.authd_max_queue_size')",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.enroll.authd.queue.rejected.total",
            [snapshot] { return snapshot().rejectedTotal; },
            "Enrollment requests refused because the authd queue was full (the saturation share of "
            "remoted.enroll.authd_unavailable)",
            "requests");
    }

    /**
     * @brief Publishes the four endpoint rate limiters (enroll, enroll.unverified, cacerts, crl) as
     * remoted.<endpoint>.rate_limit.* pulls.
     *
     * The REFUSALS are not here: those are the plain remoted.enroll.rate_limited /
     * remoted.cacerts.rate_limited counters the gate bumps, which belong with the rest of each
     * endpoint's outcomes. What is here is the headroom, which only a pull can answer: the
     * configured ceiling, and how much of this second's allowance is still unspent. `available`
     * hovering near zero is the route running at its limit -- the reading that says whether a
     * climbing `rate_limited` is a flood to investigate or simply a rate set too low for the fleet.
     *
     * Reading them never charges the bucket (EndpointRateLimiter::diagnostics() observes without
     * consuming), so scraping cannot cost an agent its enrollment.
     *
     * Same wiring as registerAuthdQueueDiagnostics(): registered once, re-read per start, and
     * quiescing to 0 once stop() drops the facade's handles.
     */
    void registerRateLimitDiagnostics()
    {
        if (m_rateLimitPullsRegistered)
        {
            return;
        }
        m_rateLimitPullsRegistered = true;

        using LimiterMember = std::shared_ptr<remoted::http::EndpointRateLimiter> RemotedModuleFacade::*;

        const auto snapshot = [this](LimiterMember member)
        {
            std::lock_guard<std::mutex> lock {m_rateLimitDiagMutex};
            const auto& limiter = this->*member;
            return limiter ? limiter->diagnostics() : remoted::http::EndpointRateLimiter::Diagnostics {};
        };

        const auto registerFor = [this, snapshot](LimiterMember enrollment, const char* endpoint, const char* route)
        {
            const std::string prefix = std::string {"remoted."} + endpoint + ".rate_limit.";
            const std::string routeName {route};

            m_metricsManager->registerPullMetric(
                prefix + "limit",
                [snapshot, enrollment] { return static_cast<uint64_t>(snapshot(enrollment).limitPerSecond); },
                routeName + " requests per second THIS NODE is willing to serve on the route "
                            "(0 when the limit is disabled)",
                "requests_per_second");
            m_metricsManager->registerPullMetric(
                prefix + "burst",
                [snapshot, enrollment] { return static_cast<uint64_t>(snapshot(enrollment).burst); },
                routeName + " requests servable back to back before the rate paces them",
                "requests");
            m_metricsManager->registerPullMetric(
                prefix + "available",
                [snapshot, enrollment] { return static_cast<uint64_t>(snapshot(enrollment).available); },
                routeName + " allowance left unspent right now: near zero means the route is at its "
                            "ceiling and further requests are being refused with 429",
                "requests");
        };

        registerFor(&RemotedModuleFacade::m_enrollRateLimiter, "enroll", "POST /enroll (verified credential)");
        registerFor(&RemotedModuleFacade::m_enrollUnverifiedRateLimiter,
                    "enroll.unverified",
                    "POST /enroll (unverified: re-enrollment, no credential or spent token)");
        registerFor(&RemotedModuleFacade::m_cacertsRateLimiter, "cacerts", "GET /cacerts");
        registerFor(&RemotedModuleFacade::m_crlRateLimiter, "crl", "GET /crl");
    }

    void registerKeystoreDiagnostics(const std::shared_ptr<remoted::auth::Keystore>& keystore)
    {
        {
            std::lock_guard<std::mutex> lock {m_keystoreDiagMutex};
            m_keystoreDiagTarget = keystore;
        }
        if (m_keystorePullsRegistered)
        {
            return;
        }
        m_keystorePullsRegistered = true;

        const auto target = [this]() -> std::shared_ptr<remoted::auth::Keystore>
        {
            std::lock_guard<std::mutex> lock {m_keystoreDiagMutex};
            return m_keystoreDiagTarget.lock();
        };

        m_metricsManager->registerPullMetric(
            "remoted.auth.keystore.agents",
            [target]
            {
                const auto keystore = target();
                return keystore ? static_cast<uint64_t>(keystore->agentsLoaded()) : 0U;
            },
            "Agents with a usable key after the last successful client.keys load",
            "agents");
        m_metricsManager->registerPullMetric(
            "remoted.auth.keystore.entries_skipped",
            [target]
            {
                const auto keystore = target();
                return keystore ? static_cast<uint64_t>(keystore->entriesSkipped()) : 0U;
            },
            "client.keys lines the last successful load could not use (bad field count, non-numeric id, "
            "unparseable ip column, or undecodable key); comments and removed entries excluded",
            "entries");
        m_metricsManager->registerPullMetric(
            "remoted.auth.keystore.reloads.total",
            [target]
            {
                const auto keystore = target();
                return keystore ? keystore->reloadsTotal() : 0U;
            },
            "Successful client.keys loads (startup load included)",
            "count");
        m_metricsManager->registerPullMetric(
            "remoted.auth.keystore.reload_failures.total",
            [target]
            {
                const auto keystore = target();
                return keystore ? keystore->reloadFailuresTotal() : 0U;
            },
            "Failed client.keys loads: unreadable file, or torn reads on every attempt",
            "count");
    }

    /**
     * @brief Register reachability to PasswordKeySource for GET /status on the admin server.
     *
     * Unlike registerKeystoreDiagnostics(), no pull metrics are added here -- just a weak_ptr the
     * /status handler can lock. @p source is null whenever Password-mode enrollment is disabled,
     * which leaves the weak_ptr permanently expired -- .lock() then always returns nullptr, which
     * is exactly the condition the handler uses to omit `enrollment_password` from its response.
     */
    void registerPasswordKeySourceDiagnostics(const std::shared_ptr<remoted::auth::PasswordKeySource>& source)
    {
        std::lock_guard<std::mutex> lock {m_passwordKeySourceDiagMutex};
        m_passwordKeySourceDiagTarget = source;
    }

    /**
     * @brief Publish the enrollment token store replica's health (remoted.enroll.token_store.*) and
     *        register its reachability for GET /status.
     *
     * Same wiring as registerAuthdQueueDiagnostics(): weak target repointed per start, pulls
     * registered once, quiescing to 0 when the authenticator (which owns the source) is torn down.
     * @p source is null whenever enrollment is administratively disabled -- the pulls then read 0
     * and /status omits `enrollment_tokens`. Purely diagnostic: `tokens` answers "how many
     * credential-bearing tokens does this node currently recognise", `reloads.total` /
     * `reload_failures.total` whether the file authd writes (and the cluster syncs) is being picked
     * up -- a rising failure count means a corrupt or hand-edited store, and the previous replica is
     * what keeps serving.
     */
    void registerTokenKeySourceDiagnostics(const std::shared_ptr<remoted::auth::TokenKeySource>& source)
    {
        {
            std::lock_guard<std::mutex> lock {m_tokenKeySourceDiagMutex};
            m_tokenKeySourceDiagTarget = source;
        }
        if (m_tokenKeySourcePullsRegistered)
        {
            return;
        }
        m_tokenKeySourcePullsRegistered = true;

        const auto snapshot = [this]
        {
            std::lock_guard<std::mutex> lock {m_tokenKeySourceDiagMutex};
            const auto target = m_tokenKeySourceDiagTarget.lock();
            return target ? target->diagnostics() : remoted::auth::TokenKeySource::Diagnostics {};
        };

        m_metricsManager->registerPullMetric(
            "remoted.enroll.token_store.tokens",
            [snapshot] { return static_cast<uint64_t>(snapshot().tokens); },
            "Enrollment tokens with a credential currently replicated from /etc/wazuh-manager/enrollment_tokens.json",
            "tokens");
        m_metricsManager->registerPullMetric(
            "remoted.enroll.token_store.reloads.total",
            [snapshot] { return snapshot().reloads; },
            "Successful loads of the enrollment token store (the initial one included)",
            "count");
        m_metricsManager->registerPullMetric(
            "remoted.enroll.token_store.reload_failures.total",
            [snapshot] { return snapshot().reloadFailures; },
            "Loads of the enrollment token store that kept the previous replica (malformed or torn file)",
            "count");
    }

    /**
     * @brief Publish the agent registry's live size as a pull metric
     *        (remoted.control.registry.agents).
     *
     * Same wiring as the transport diagnostics: weak target repointed per start, registered
     * once. The registry is SHARED by m_controlHandler and the /download handler (which holds it
     * through the RegistryAgentGroupSource captured into its route lambda), so the weak target
     * survives stop() phase 1b and expires only when phase 4 releases m_httpServer along with its
     * route table. Between those two phases this pull therefore still reports the live size rather
     * than 0 -- unobservable through the documented channel, because the admin socket stopped
     * accepting back in phase 1 and the final metrics dump runs after phase 4 with the target
     * already dead. size() sums the shards under shared locks -- dump-cadence only. Purely
     * diagnostic: it answers "how many agents does this node currently track"; there is no knob
     * behind it (the registry TTL and eviction cadence are compile-time constants -- see
     * controlConfig.hpp).
     */
    void registerControlRegistryDiagnostics(const std::shared_ptr<remoted::control::AgentRegistry>& registry,
                                            const std::shared_ptr<remoted::control::RegistryLookup>& lookup)
    {
        {
            std::lock_guard<std::mutex> lock {m_controlDiagMutex};
            m_registryDiagTarget = registry;
            m_lookupDiagTarget = lookup;
        }
        if (m_controlPullsRegistered)
        {
            return;
        }
        m_controlPullsRegistered = true;

        m_metricsManager->registerPullMetric(
            "remoted.control.registry.agents",
            [this]
            {
                std::lock_guard<std::mutex> lock {m_controlDiagMutex};
                const auto target = m_registryDiagTarget.lock();
                return target ? static_cast<uint64_t>(target->size()) : 0U;
            },
            "Agents currently tracked by the /control registry",
            "agents");

        // wazuh-db queries the /download fallback issued (one per coalesced lookup, not per waiting
        // request). Monotonic since the module started; reads 0 once the lookup is gone.
        m_metricsManager->registerPullMetric(
            "remoted.download.lookups",
            [this]
            {
                std::lock_guard<std::mutex> lock {m_controlDiagMutex};
                const auto target = m_lookupDiagTarget.lock();
                return target ? target->stats().queries : 0U;
            },
            "wazuh-db queries issued by the /download fallback lookup",
            "count");
    }

    /**
     * @brief Bring up the LOCAL admin socket (GET /, /metrics, /status, /tls and POST
     *        /_internal/agents/groups) -- best effort.
     *
     * Sibling of startHttpServer(), called after it: this is the module's management plane
     * (shared_modules/uds_http_server over REMOTED_MODULE_ADMIN_SOCKET_PATH), reachable only
     * from the local host -- agents can never reach it, and the public HTTPS server must never
     * grow these routes (it is agent-facing, not an admin plane). The four GET routes are Liveness
     * class: answered inline from resident state, exempt from the byte budget, so they respond
     * under any pressure. The membership publication route is the one Control route: it writes.
     *
     * Never throws. The admin plane is optional, so ANY failure here (most commonly:
     * queue/sockets/ missing outside an installed manager, or the path occupied by a non-socket
     * file the library rightly refuses to unlink) is a WARN and the module keeps running without
     * it -- remoted must never die for its metrics. Without it, clusterd's membership publications
     * are dropped too: the registry then follows wazuh-db only as entries expire (the /download
     * fallback and the /control refresh), which is the posture of a node that never had them.
     */
    void startAdminServer()
    {
        try
        {
            m_adminServer = wazuh::uds_http::makeUdsHttpServer();

            // Unauthenticated liveness probe, mirroring the public server's GET / (which stays:
            // agents probe THAT one; this one answers operators on the local socket).
            m_adminServer->addRoute(
                wazuh::uds_http::Method::Get,
                "/",
                [](std::shared_ptr<const wazuh::uds_http::HttpRequest>,
                   std::shared_ptr<wazuh::uds_http::IHttpResponder> responder)
                {
                    responder->send(
                        wazuh::uds_http::HttpResponse::json(200, R"({"status":"ok","module":"remoted_module"})"));
                },
                wazuh::uds_http::RouteOptions {wazuh::uds_http::RouteClass::Liveness});

            // GET /metrics: dump the module's whole registry (remoted.control.*, remoted.scanvd.*,
            // remoted.admin.server.*...), same envelope as the stop() debug dump. The manager is
            // captured weakly for consistency with inventory sync's metricsEndpoint (503 when
            // gone), even though this facade never resets its manager -- totals survive restart
            // retries on purpose.
            m_adminServer->addRoute(
                wazuh::uds_http::Method::Get,
                "/metrics",
                [weakManager = std::weak_ptr<wazuh::metrics::IManager>(m_metricsManager)](
                    std::shared_ptr<const wazuh::uds_http::HttpRequest>,
                    std::shared_ptr<wazuh::uds_http::IHttpResponder> responder)
                {
                    const auto manager = weakManager.lock();
                    if (!manager)
                    {
                        responder->send(
                            wazuh::uds_http::HttpResponse::json(503, R"({"error":"Service unavailable","code":503})"));
                        return;
                    }
                    responder->send(
                        wazuh::uds_http::HttpResponse::json(200, wazuh::metrics::dumpJson(*manager, {"remoted"})));
                },
                wazuh::uds_http::RouteOptions {wazuh::uds_http::RouteClass::Liveness});

            // GET /status: readiness, not bare liveness -- whether an enrollment password key is
            // currently available when Password-mode enrollment is enabled. `client.keys`/keystore
            // state is reported for information only and never gates `ready`: remoted cannot tell
            // an empty-but-fine client.keys apart from a stale one still serving the old table, so
            // gating on it would flap a healthy node. Both reads are resident, in-process state
            // (plain atomics behind lastLoadOk()/agentsLoaded()/entriesSkipped(), a mutex-guarded
            // cached key copy behind currentKey()) -- no I/O, no KDF, nothing that can block the
            // admin socket's fixed 2-thread reactor. `ready` always reflects the real current
            // state, never grace-window masked.
            m_adminServer->addRoute(
                wazuh::uds_http::Method::Get,
                "/status",
                [this](std::shared_ptr<const wazuh::uds_http::HttpRequest>,
                       std::shared_ptr<wazuh::uds_http::IHttpResponder> responder)
                {
                    std::shared_ptr<remoted::auth::Keystore> keystore;
                    {
                        std::lock_guard<std::mutex> lock {m_keystoreDiagMutex};
                        keystore = m_keystoreDiagTarget.lock();
                    }
                    if (!keystore)
                    {
                        responder->send(
                            wazuh::uds_http::HttpResponse::json(503, R"({"error":"Service unavailable","code":503})"));
                        return;
                    }

                    std::shared_ptr<remoted::auth::PasswordKeySource> passwordSource;
                    {
                        std::lock_guard<std::mutex> lock {m_passwordKeySourceDiagMutex};
                        passwordSource = m_passwordKeySourceDiagTarget.lock();
                    }
                    std::shared_ptr<remoted::auth::TokenKeySource> tokenSource;
                    {
                        std::lock_guard<std::mutex> lock {m_tokenKeySourceDiagMutex};
                        tokenSource = m_tokenKeySourceDiagTarget.lock();
                    }

                    // enrollment_password is the ONLY gating component. With Password-mode disabled
                    // (passwordSource null), there is nothing to gate on, so `ready` is true
                    // whenever this handler runs at all.
                    bool overallReady = true;
                    bool pwReady = false;
                    const bool hasPasswordSource = static_cast<bool>(passwordSource);
                    if (hasPasswordSource)
                    {
                        // .has_value() only -- currentKey() does make a transient, wiped-on-destroy
                        // copy internally (see passwordKeySource.cpp), but that copy is never
                        // serialized into the response or logged.
                        pwReady = passwordSource->currentKey().has_value();
                        overallReady = pwReady;
                    }

                    std::ostringstream body;
                    body << R"({"ready":)" << (overallReady ? "true" : "false");
                    if (hasPasswordSource)
                    {
                        body << R"(,"enrollment_password":{"ready":)" << (pwReady ? "true" : "false") << "}";
                    }
                    // keystore is informational ONLY -- never folded into overallReady.
                    // "readable", not "ready": it can't distinguish an empty-but-fine client.keys
                    // from a stale one still serving the old table, so it must not read as a
                    // readiness claim.
                    body << R"(,"keystore":{"readable":)" << (keystore->lastLoadOk() ? "true" : "false")
                         << R"(,"agents_loaded":)" << keystore->agentsLoaded() << R"(,"entries_skipped":)"
                         << keystore->entriesSkipped() << "}";
                    // enrollment_tokens is informational ONLY too -- never folded into overallReady: an
                    // empty replica is the normal state of a manager that minted no token (and of a
                    // worker awaiting the sync), not a readiness failure. Present whenever enrollment
                    // is enabled (the source exists), omitted otherwise. Placed after keystore so the
                    // `{"ready":...,"keystore":...}` prefix every existing consumer matches on is kept.
                    if (tokenSource)
                    {
                        const auto diag = tokenSource->diagnostics();
                        body << R"(,"enrollment_tokens":{"loaded":)" << diag.tokens << R"(,"last_reload_ok":)"
                             << (diag.lastLoadOk ? "true" : "false") << "}";
                    }
                    body << "}";

                    responder->send(wazuh::uds_http::HttpResponse::json(200, body.str()));
                },
                wazuh::uds_http::RouteOptions {wazuh::uds_http::RouteClass::Liveness});

            // GET /tls: the served certificate and the CA bundle as `GET /cacerts` would hand it out
            // right now (issue #39320) -- see http_server/tlsInventory.hpp for the document. ONE
            // tlsInventory() call per request: it is the one place the leaf and the CA verdict come
            // from the same instant, and the CA half costs a bounded read of a few KB under the
            // source's own mutex (regular files only, O_NONBLOCK), which is why this stays a Liveness
            // route like its siblings rather than the first Control route on the admin plane. Same
            // weak target as tlsCaMatchesLeaf(): 503 while the public listener is not up.
            m_adminServer->addRoute(
                wazuh::uds_http::Method::Get,
                "/tls",
                [this](std::shared_ptr<const wazuh::uds_http::HttpRequest>,
                       std::shared_ptr<wazuh::uds_http::IHttpResponder> responder)
                {
                    std::shared_ptr<remoted::http::IHttpServer> server;
                    {
                        std::lock_guard<std::mutex> lock {m_publicDiagMutex};
                        server = m_publicDiagTarget.lock();
                    }
                    const auto inventory = server ? server->tlsInventory() : remoted::http::TlsInventory {};
                    if (!inventory.listener.has_value())
                    {
                        responder->send(
                            wazuh::uds_http::HttpResponse::json(503, R"({"error":"Service unavailable","code":503})"));
                        return;
                    }
                    responder->send(wazuh::uds_http::HttpResponse::json(
                        200, remoted::http::renderTlsInventory(inventory, std::chrono::system_clock::now())));
                },
                wazuh::uds_http::RouteOptions {wazuh::uds_http::RouteClass::Liveness});

            // POST /_internal/agents/groups: the agents whose memberships clusterd just applied to this
            // node's wazuh-db (one publication per agent-groups chunk, on workers), invalidated in the
            // SAME AgentRegistry /control and /download use -- through the weak target the registry pull
            // already holds, repointed by this start()'s startHttpServer(), so ownership does not
            // change and a publication racing teardown is answered 503. Control class, the first on
            // this plane: it is small-bodied and another daemon depends on it, so data-plane pressure
            // never sheds it. Inline: validation plus O(batch) registry updates, no I/O.
            std::weak_ptr<remoted::control::AgentRegistry> registry;
            {
                std::lock_guard<std::mutex> lock {m_controlDiagMutex};
                registry = m_registryDiagTarget;
            }
            m_adminServer->addRoute(wazuh::uds_http::Method::Post,
                                    remoted::admin::AGENT_GROUPS_ROUTE_PATH,
                                    remoted::admin::makeAgentGroupsHandler(
                                        std::move(registry), remoted::control::makePushMetrics(*m_metricsManager)),
                                    wazuh::uds_http::RouteOptions {wazuh::uds_http::RouteClass::Control,
                                                                   remoted::admin::kAgentGroupsMaxBodyBytes});

            wazuh::uds_http::UdsHttpServerConfig config;
            config.socketPath = REMOTED_MODULE_ADMIN_SOCKET_PATH;
            // Identity: a NEW server with no prior wire contract, so the Server: header carries
            // remoted's own daemon name (unlike inventory sync, which kept its historical value).
            config.logTag = "wazuh-manager-remoted:remoted-module:admin";
            config.serverName = "remoted admin";
            config.serverHeader = "wazuh-manager-remoted";
            // Four liveness routes serving one local operator: sized far below the library's
            // data-plane defaults, everything else left at them.
            config.ioThreads = 2;
            config.maxConnections = 64;
            config.reservedControlConnections = 16;
            m_adminServer->start(config);

            registerAdminTransportDiagnostics();

            LOGFN_INFO(
                moduleLogFn(),
                "remoted admin server listening on '%s' (routes: GET /, GET /metrics, GET /status, GET /tls, and "
                "POST /_internal/agents/groups).",
                REMOTED_MODULE_ADMIN_SOCKET_PATH);
        }
        catch (const std::exception& e)
        {
            LOGFN_WARN(moduleLogFn(),
                       "remoted admin server failed to start on '%s': %s. Continuing without it; the "
                       "metrics dump stays reachable through the stop() debug log.",
                       REMOTED_MODULE_ADMIN_SOCKET_PATH,
                       e.what());
            m_adminServer.reset();
        }
    }

    /**
     * @brief Publish the admin server's bounded resources as pull metrics (remoted.admin.server.*).
     *
     * Same wiring as inventory sync's registerTransportDiagnostics() (U10): the weak target is
     * repointed at the new server after every successful start, while the pulls themselves are
     * registered exactly once -- IManager has no unregister. After stop() resets m_adminServer
     * the weak_ptr expires and every metric reads 0, the documented quiesced value, so a dump
     * can never touch a dead server. The budget and data lanes are structurally idle (no route
     * is Data class) and the control lane carries only the membership publications, but the full
     * set is published anyway so every uds_http_server consumer reports the same vocabulary.
     */
    void registerAdminTransportDiagnostics()
    {
        {
            std::lock_guard<std::mutex> lock {m_adminDiagMutex};
            m_adminDiagTarget = m_adminServer;
        }
        if (m_adminPullsRegistered)
        {
            return;
        }
        m_adminPullsRegistered = true;

        // Safe to capture this: the facade is a process-lifetime singleton, and diagnostics()
        // itself is lock-free relaxed loads -- callable from a dump at any time.
        const auto snapshot = [this]() -> wazuh::uds_http::TransportDiagnostics
        {
            std::lock_guard<std::mutex> lock {m_adminDiagMutex};
            if (const auto server = m_adminDiagTarget.lock())
            {
                return server->diagnostics();
            }
            return {};
        };

        m_metricsManager->registerPullMetric(
            "remoted.admin.server.budget.available.bytes",
            [snapshot] { return static_cast<uint64_t>(snapshot().budgetAvailableBytes); },
            "Bytes the admin server's in-flight payload budget can still admit",
            "bytes");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.budget.inflight.bytes",
            [snapshot] { return static_cast<uint64_t>(snapshot().budgetInFlightBytes); },
            "Bytes currently reserved by admitted admin requests",
            "bytes");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.budget.inflight.requests",
            [snapshot] { return static_cast<uint64_t>(snapshot().budgetInFlightCount); },
            "Admin requests currently holding a budget reservation",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.sessions.live",
            [snapshot] { return static_cast<uint64_t>(snapshot().liveSessions); },
            "Open admin socket connections, deferred replies included",
            "connections");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.sessions.data",
            [snapshot]
            {
                return static_cast<uint64_t>(
                    snapshot().sessionsByClass[static_cast<std::size_t>(wazuh::uds_http::RouteClass::Data)]);
            },
            "Admin sessions classified on data-class routes",
            "connections");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.sessions.control",
            [snapshot]
            {
                return static_cast<uint64_t>(
                    snapshot().sessionsByClass[static_cast<std::size_t>(wazuh::uds_http::RouteClass::Control)]);
            },
            "Admin sessions classified on control-class routes",
            "connections");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.sessions.liveness",
            [snapshot]
            {
                return static_cast<uint64_t>(
                    snapshot().sessionsByClass[static_cast<std::size_t>(wazuh::uds_http::RouteClass::Liveness)]);
            },
            "Admin sessions classified on liveness-class routes",
            "connections");

        // Why these cannot be derived from the endpoint families: TransportDiagnostics's own comment.
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.rejected.budget",
            [snapshot] { return static_cast<uint64_t>(snapshot().rejectedBudgetExhausted); },
            "Admin requests answered 503 because the in-flight payload budget was exhausted",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.rejected.session_cap",
            [snapshot] { return static_cast<uint64_t>(snapshot().rejectedSessionCap); },
            "Admin requests answered 503 because their class session cap was reached",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.rejected.shutdown",
            [snapshot] { return static_cast<uint64_t>(snapshot().rejectedShutdown); },
            "Admin requests answered 503 because the server was already stopping",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.admin.server.rejected.no_response",
            [snapshot] { return static_cast<uint64_t>(snapshot().rejectedNoResponse); },
            "Admin requests answered 503 because their handler produced no response",
            "requests");
    }

    /**
     * @brief Publish the PUBLIC transport's backpressure state as pull metrics
     *        (remoted.server.budget.* and remoted.forwarder.deferred.*).
     *
     * Sibling of registerAdminTransportDiagnostics(), same wiring: the weak targets are
     * repointed at the new server/limiter after every successful startHttpServer(), while the
     * pulls themselves are registered exactly once -- IManager has no unregister. After stop()
     * resets m_httpServer / m_deferredLimiter the weak_ptrs expire and every metric reads 0,
     * the documented quiesced value.
     *
     * Together these answer the sizing questions the two-phase backpressure raises: how close
     * the byte budget ('max_inflight_bytes') and the deferred-work limiter
     * ('max_deferred_requests') run to their ceilings, and how much each has shed. A budget
     * shed never appears in the per-endpoint remoted.http.*.responses.* cells (it is refused
     * before any route runs), so budget.rejected.total is its only record; a limiter shed
     * counts both here and as that endpoint's 503.
     */
    void registerPublicTransportDiagnostics()
    {
        {
            std::lock_guard<std::mutex> lock {m_publicDiagMutex};
            m_publicDiagTarget = m_httpServer;
            m_limiterDiagTarget = m_deferredLimiter;
        }
        if (m_publicPullsRegistered)
        {
            return;
        }
        m_publicPullsRegistered = true;

        // Safe to capture this: the facade is a process-lifetime singleton. The server snapshot
        // may take the transport's own lock -- fine at dump cadence.
        const auto snapshot = [this]() -> remoted::http::TransportDiagnostics
        {
            std::lock_guard<std::mutex> lock {m_publicDiagMutex};
            if (const auto server = m_publicDiagTarget.lock())
            {
                return server->diagnostics();
            }
            return {};
        };
        // Locks the weak limiter under the same mutex; the returned shared_ptr keeps it alive
        // for the duration of one metric read even if stop() races the dump.
        const auto limiter = [this]() -> std::shared_ptr<remoted::downstream::DeferredWorkLimiter>
        {
            std::lock_guard<std::mutex> lock {m_publicDiagMutex};
            return m_limiterDiagTarget.lock();
        };

        m_metricsManager->registerPullMetric(
            "remoted.server.budget.available.bytes",
            [snapshot] { return static_cast<uint64_t>(snapshot().budgetAvailableBytes); },
            "Bytes the public server's in-flight payload budget can still admit",
            "bytes");
        m_metricsManager->registerPullMetric(
            "remoted.server.budget.inflight.bytes",
            [snapshot] { return static_cast<uint64_t>(snapshot().budgetInFlightBytes); },
            "Bytes currently reserved by admitted public requests (payloads, zstd decode scratch, response compressor)",
            "bytes");
        m_metricsManager->registerPullMetric(
            "remoted.server.budget.inflight.requests",
            [snapshot] { return static_cast<uint64_t>(snapshot().budgetInFlightCount); },
            "Admitted public requests currently resident (one per request, compressed or not)",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.server.budget.rejected.total",
            [snapshot] { return snapshot().budgetRejectedTotal; },
            "Requests the byte budget refused to admit (503, before any route ran)",
            "requests");

        // The connection ceiling is the one capacity limit with NO rejection counter, because
        // reaching it rejects nothing: the transport postpones the accept and the connection waits
        // in the kernel backlog. Saturation is therefore invisible as an error and shows up only as
        // latency -- these two levels are the only way to see it coming, and the only basis on
        // which 'remoted.max_parallel_connections' can be sized rather than guessed.
        //
        // Not the same as budget.inflight.requests: that counts requests holding a byte
        // reservation, while a connection is held from accept to close -- for a streamed
        // POST /download, the whole transfer, which is what makes downloads the usual reason this
        // level climbs.
        m_metricsManager->registerPullMetric(
            "remoted.server.connections.open",
            [snapshot] { return static_cast<uint64_t>(snapshot().connectionsOpen); },
            "Connections currently open on the public HTTPS listener",
            "connections");
        m_metricsManager->registerPullMetric(
            "remoted.server.connections.max",
            [snapshot] { return static_cast<uint64_t>(snapshot().connectionsMax); },
            "Connections the listener accepts at once ('remoted.max_parallel_connections'); over it "
            "new connections wait in the backlog instead of being refused",
            "connections");

        // A connection holds its slot from accept, BEFORE the TLS handshake, so peers that connect
        // and never speak TLS fill the ceiling above without a single request -- invisible to every
        // request-level metric (issue #6883). These three show it: the level, and what the two
        // guards (the handshake deadline, the per-source cap) closed.
        m_metricsManager->registerPullMetric(
            remoted::http::metrics::METRIC_CONNECTIONS_HANDSHAKING,
            [snapshot] { return static_cast<uint64_t>(snapshot().connectionsHandshaking); },
            "Connections still in the TLS handshake (a subset of connections.open); an honest one leaves it "
            "in milliseconds",
            "connections");
        m_metricsManager->registerPullMetric(
            remoted::http::metrics::METRIC_HANDSHAKE_TIMEOUTS,
            [snapshot] { return snapshot().handshakeTimeoutsTotal; },
            "Connections closed for not completing the TLS handshake within 'remoted.http_read_timeout'",
            "connections");
        m_metricsManager->registerPullMetric(
            remoted::http::metrics::METRIC_HANDSHAKE_REJECTED_PER_SOURCE,
            [snapshot] { return snapshot().handshakeRejectedPerSourceTotal; },
            "Connections closed at once because their address already had 'remoted.max_handshakes_per_source' "
            "TLS handshakes in progress",
            "connections");
        // What making room closed, and the level it is decided on: a connection that never
        // authenticated and has been open for over a second gives way to a new one.
        m_metricsManager->registerPullMetric(
            remoted::http::metrics::METRIC_CONNECTIONS_UNAUTHENTICATED,
            [snapshot] { return static_cast<uint64_t>(snapshot().connectionsUnauthenticated); },
            "Open connections on which no request has authenticated yet (a subset of connections.open); "
            "they may hold half of 'remoted.max_parallel_connections'",
            "connections");
        m_metricsManager->registerPullMetric(
            remoted::http::metrics::METRIC_HANDSHAKE_EVICTED_PER_SOURCE,
            [snapshot] { return snapshot().handshakeEvictedPerSourceTotal; },
            "TLS handshakes in progress for over a second, closed to admit another from the same address",
            "connections");
        m_metricsManager->registerPullMetric(
            remoted::http::metrics::METRIC_CONNECTIONS_EVICTED_UNAUTHENTICATED,
            [snapshot] { return snapshot().connectionsEvictedUnauthenticatedTotal; },
            "Connections that had not authenticated for over a second, closed to make room for new ones",
            "connections");

        // The served certificate's health, read from the same weak target. Expiry is the
        // monitor's: evaluated by the transport at start and every certificateStatusInterval
        // (24 h). The CA half comes from the same CaCertificateSource GET /cacerts answers from,
        // re-read on every scrape, so it never lags the endpoint (issue #39078, H06). Double, not
        // uint64: the day count is NEGATIVE once expired, the whole point of alerting on it. Both
        // read 0 while the listener is down (the documented quiescent value), so a flat 0 on
        // ca_matches_leaf with the listener up is the mismatch signal.
        const auto certificateStatus = [this]() -> remoted::http::TlsCertificateSnapshot
        {
            std::lock_guard<std::mutex> lock {m_publicDiagMutex};
            if (const auto server = m_publicDiagTarget.lock())
            {
                return server->certificateStatus();
            }
            return {};
        };
        m_metricsManager->registerPullMetricDouble(
            remoted::endpoints::cacerts::METRIC_TLS_CERT_EXPIRY_DAYS,
            [certificateStatus] { return static_cast<double>(certificateStatus().expiryDays.value_or(0)); },
            "Days until the served TLS certificate expires (negative once expired; 0 while the listener is down)",
            "days");
        m_metricsManager->registerPullMetric(
            remoted::endpoints::cacerts::METRIC_TLS_CA_MATCHES_LEAF,
            [certificateStatus] { return static_cast<uint64_t>(certificateStatus().caMatchesLeaf == true ? 1 : 0); },
            "1 when the served certificate chains to remote.https.ca_certificate",
            "flag");
        m_metricsManager->registerPullMetric(
            "remoted.forwarder.deferred.inflight",
            [limiter]
            {
                const auto l = limiter();
                return l ? static_cast<uint64_t>(l->inFlight()) : 0U;
            },
            "Requests currently parked awaiting a downstream service",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.forwarder.deferred.capacity",
            [limiter]
            {
                const auto l = limiter();
                return l ? static_cast<uint64_t>(l->capacity()) : 0U;
            },
            "Configured deferred-work slot cap, 'remoted.max_deferred_requests' (reads 0 only while the module is "
            "stopped)",
            "requests");
        m_metricsManager->registerPullMetric(
            "remoted.forwarder.deferred.rejected.total",
            [limiter]
            {
                const auto l = limiter();
                return l ? l->rejectedTotal() : 0U;
            },
            "Requests shed with 503 because every deferred-work slot was taken",
            "requests");
    }

    /**
     * @brief Warns when an endpoint's downstream deadlines cannot actually be honored.
     *
     * RESTinio's handle_request_timeout (http_request_timeout) bounds the WHOLE request, and its
     * clock starts before the downstream call, so what matters is the sum of the three sequential
     * downstream phases -- connect, then write, then response. If that sum exceeds the cap, the HTTP
     * server tears the request down first and the downstream deadline never gets to fire, which
     * looks like an unexplained failure rather than a misconfiguration. Silent with the defaults
     * (2 + 5 + 5 = 12 s against a 30 s cap).
     */
    void warnIfDownstreamBudgetExceedsRequestTimeout(const char* path,
                                                     const remoted::downstream::DownstreamConfig& downstreamConfig,
                                                     const remoted::http::HttpServerConfig& serverConfig,
                                                     const remoted::downstream::DownstreamTarget& target)
    {
        const int responseTimeoutMs =
            target.responseTimeoutMs > 0 ? target.responseTimeoutMs : downstreamConfig.responseTimeoutMs;
        const long long budgetMs = static_cast<long long>(downstreamConfig.connectTimeoutMs) +
                                   downstreamConfig.writeTimeoutMs + responseTimeoutMs;
        const long long requestCapMs = static_cast<long long>(serverConfig.requestTimeoutSec) * 1000;

        warnIfBudgetExceedsRequestTimeout(
            path,
            "downstream_connect_timeout'/'downstream_write_timeout'/'downstream_response_timeout",
            budgetMs,
            requestCapMs);
    }

    /// Shared core of warnIfDownstreamBudgetExceedsRequestTimeout(): pulled out so /enroll, whose
    /// downstream is AuthdClient (a completely different config shape -- authd_connect_timeout +
    /// authd_response_timeout, no write phase) rather than the DeferredForwarder/DownstreamConfig
    /// pair every other endpoint here shares, can run the same sanity check without forcing that
    /// shape onto it.
    /// @param tunablesToReduce Options the operator could lower instead of raising the cap, or
    /// nullptr when the budget is fixed at compile time and only the cap can move.
    void warnIfBudgetExceedsRequestTimeout(const char* path,
                                           const char* tunablesToReduce,
                                           long long budgetMs,
                                           long long requestCapMs)
    {
        if (budgetMs <= requestCapMs)
        {
            return;
        }

        const std::string advice =
            tunablesToReduce
                ? "Consider increasing the value of 'http_request_timeout', or reducing '" +
                      std::string {tunablesToReduce} + "'."
                : std::string {"These deadlines are fixed, so only 'http_request_timeout' can be increased."};

        LOGFN_WARN(moduleLogFn(),
                   "Endpoint '%s': the downstream timeouts add up to %lld ms, which exceeds "
                   "'http_request_timeout' (%lld ms); the HTTP server will cut a slow request off before the "
                   "downstream deadline is reached. %s",
                   path,
                   budgetMs,
                   requestCapMs,
                   advice.c_str());
    }

    /// Unwinds a partially-built HTTPS stack after a failed/incomplete start().
    void resetHttpServerStack()
    {
        // The /download fallback first, for stop()'s phase-0 reason: its in-flight lookups answer
        // (and may start a transfer) while the listener and its worker pool are still alive.
        if (m_registryLookup)
        {
            m_registryLookup->stop();
            m_registryLookup.reset();
        }
        if (m_wpkAuthorizer)
        {
            m_wpkAuthorizer->stop();
            m_wpkAuthorizer.reset();
        }
        m_httpServer.reset();
        // The admin server (when it came up) goes with the stack; its dtor runs the two-phase
        // stop, and its handlers only reach m_metricsManager, which is never reset, and weak
        // targets (the registry, the keystore...), which they lock per request.
        m_adminServer.reset();
        // The control handler may have been partially built (its ctor spins up an eviction
        // thread and the wdb/task client workers) before startHttpServer() threw further down.
        // Reset it here so those threads join before the next retry constructs a fresh one.
        m_controlHandler.reset();
        // ScanVdHandlerImpl is stateless (a synchronous passthrough of VD's admission), but the
        // next retry constructs a fresh one, so drop the old instance alongside its siblings.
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
        m_authGateway.reset();
        m_keystore.reset();
    }

    void run()
    {
        // Exception barrier for the worker thread body: a throw escaping a bare std::thread
        // terminates the whole remoted daemon. The HTTPS transport is already up by the time this
        // thread starts (start() brought it up synchronously), so this really only covers
        // condition-variable and logging failures in the heartbeat loop.
        try
        {
            runLoop();
        }
        catch (const std::exception& e)
        {
            // Deliberately does NOT re-enter the loop: an exception that repeats every iteration
            // would spin forever writing to wazuh-manager.log, which is worse than a dead worker. The
            // module keeps serving whatever the HTTP server already started.
            LOGFN_ERROR(
                moduleLogFn(), "The remoted module worker thread stopped on an unexpected exception: %s.", e.what());
        }
        catch (...)
        {
            LOGFN_ERROR(moduleLogFn(), "The remoted module worker thread stopped on a non-standard exception.");
        }
    }

    void runLoop()
    {
        LOGFN_INFO(moduleLogFn(), "remoted module worker thread running.");

        while (true)
        {
            std::unique_lock<std::mutex> lock(m_waitMutex);
            if (m_stopping)
            {
                break;
            }

            LOGFN_DEBUG1(moduleLogFn(), "remoted module heartbeat.");
            m_waitCv.wait_for(
                lock, std::chrono::seconds(REMOTED_MODULE_HEARTBEAT_SECS), [this]() { return m_stopping.load(); });

            if (m_stopping)
            {
                break;
            }
        }

        LOGFN_INFO(moduleLogFn(), "remoted module worker thread finished.");
    }

    std::mutex m_lifecycleMutex;         ///< Serializes start()/stop().
    std::mutex m_waitMutex;              ///< Guards the heartbeat wait.
    std::condition_variable m_waitCv;    ///< Wakes the worker on stop.
    std::atomic_bool m_stopping {false}; ///< Cooperative-shutdown flag.
    bool m_running {false};              ///< Whether the worker is active.
    std::thread m_worker;                ///< The C++ thread launched for remoted.
    remoted_module_config_t m_config {}; ///< Copy of the caller's configuration.

    /// HTTPS transport (behind our interface). shared_ptr (not unique_ptr) solely so the
    /// transport-diagnostics pulls can hold a weak_ptr that expires when stop() resets it --
    /// nothing else shares ownership.
    std::shared_ptr<remoted::http::IHttpServer> m_httpServer;
    /// Local admin plane (fixed UDS socket, GET / + /metrics + /status + /tls, POST /_internal/agents/groups). OPTIONAL
    /// by policy: a failed start leaves it null and the module keeps running (see startAdminServer()).
    std::shared_ptr<wazuh::uds_http::IUdsHttpServer> m_adminServer;
    /// Pull-metric plumbing for the admin server's TransportDiagnostics: the weak target is
    /// repointed under its own mutex on every start; the pulls are registered exactly once per
    /// process because IManager has no unregister (see registerAdminTransportDiagnostics()).
    std::mutex m_adminDiagMutex;
    std::weak_ptr<wazuh::uds_http::IUdsHttpServer> m_adminDiagTarget;
    bool m_adminPullsRegistered {false};
    /// Same plumbing for the PUBLIC transport's backpressure state (the byte budget) and the
    /// deferred-work limiter (see registerPublicTransportDiagnostics()).
    std::mutex m_publicDiagMutex;
    std::weak_ptr<remoted::http::IHttpServer> m_publicDiagTarget;
    std::weak_ptr<remoted::downstream::DeferredWorkLimiter> m_limiterDiagTarget;
    bool m_publicPullsRegistered {false};
    /// Same plumbing for the /control agent registry (see registerControlRegistryDiagnostics()).
    std::mutex m_controlDiagMutex;
    std::weak_ptr<remoted::control::AgentRegistry> m_registryDiagTarget;
    std::weak_ptr<remoted::control::RegistryLookup> m_lookupDiagTarget;
    bool m_controlPullsRegistered {false};
    /// Same plumbing for the keystore's health (see registerKeystoreDiagnostics()).
    /// Weak target + guard for the authd queue pulls (same shape as the keystore ones below).
    std::mutex m_authdDiagMutex;
    std::weak_ptr<remoted::enrollment::AuthdClient> m_authdDiagTarget;
    bool m_authdPullsRegistered {false};

    /// The endpoint rate limiters (POST /enroll, GET /cacerts, GET /crl). Rebuilt on every start and
    /// dropped in stop()'s phase 3, like m_deferredLimiter: the routes that use them hold their own
    /// shared_ptr copies until the transport goes away in phase 4, so dropping these only quiesces
    /// the rate_limit.* pulls -- it never pulls the limiter out from under a request in flight.
    /// Guarded because those pulls are served on the admin server's threads.
    std::mutex m_rateLimitDiagMutex;
    std::shared_ptr<remoted::http::EndpointRateLimiter> m_enrollRateLimiter;
    /// Second /enroll bucket, same rate: re-enrollments and credential-less enrollments (RateGates).
    std::shared_ptr<remoted::http::EndpointRateLimiter> m_enrollUnverifiedRateLimiter;
    std::shared_ptr<remoted::http::EndpointRateLimiter> m_cacertsRateLimiter;
    /// GET /crl's own bucket: the same configured rate as /cacerts, never shared with it.
    std::shared_ptr<remoted::http::EndpointRateLimiter> m_crlRateLimiter;
    bool m_rateLimitPullsRegistered {false};

    std::mutex m_keystoreDiagMutex;
    std::weak_ptr<remoted::auth::Keystore> m_keystoreDiagTarget;
    bool m_keystorePullsRegistered {false};

    /// Same plumbing for PasswordKeySource reachability (see registerPasswordKeySourceDiagnostics()).
    /// No pull metrics of its own -- just lets GET /status reach currentKey().has_value().
    std::mutex m_passwordKeySourceDiagMutex;
    std::weak_ptr<remoted::auth::PasswordKeySource> m_passwordKeySourceDiagTarget;
    /// Same plumbing for the enrollment token store replica (see registerTokenKeySourceDiagnostics()):
    /// the remoted.enroll.token_store.* pulls plus /status' `enrollment_tokens`.
    std::mutex m_tokenKeySourceDiagMutex;
    std::weak_ptr<remoted::auth::TokenKeySource> m_tokenKeySourceDiagTarget;
    bool m_tokenKeySourcePullsRegistered {false};

    std::shared_ptr<remoted::auth::IAgentKeystore> m_keystore;      ///< Agent key lookup (client.keys).
    std::unique_ptr<remoted::endpoints::AuthGateway> m_authGateway; ///< Auth layer wired onto m_httpServer.
    std::shared_ptr<remoted::downstream::DeferredWorkLimiter> m_deferredLimiter; ///< Bounds parked downstream work.
    std::shared_ptr<remoted::downstream::AsioUdsHttpClient> m_downstreamClient;  ///< Async UDS client (own io_context).
    std::shared_ptr<remoted::downstream::AsioUdsHttpClient> m_vdHttpClient; ///< Client for VD's socket (offset, scans).
    std::unique_ptr<remoted::downstream::DeferredForwarder> m_forwarder;    ///< Forwards to the downstream service.

    // The module's metric registry (shared_modules/metrics). Created ONCE and NEVER reset in
    // stop(): counters must survive the HTTP server's restart retries (an operator reading a
    // dump after a retry wants totals, not a fresh zeroed registry). Declared BEFORE the metric
    // structs below -- their default member initializers resolve counters from it, and members
    // initialize in declaration order. NEVER exposed through the public HTTPS endpoint (it is
    // agent-facing, not an admin plane); the dump is served by GET /metrics on the local admin
    // socket (see startAdminServer()) and reaches the debug log on stop().
    const std::shared_ptr<wazuh::metrics::IManager> m_metricsManager {std::make_shared<wazuh::metrics::Manager>()};

    // /control lifecycle: the metric struct is a value member on the facade (stable address
    // across HTTP-server retries; ControlHandler holds a reference), caching counters that live
    // in m_metricsManager. m_controlHandler owns the HashCache, WazuhDBClient and TaskClient it
    // was constructed with; resetting it joins their threads in the right order (see
    // ControlHandler::Impl's dtor). The AgentRegistry is the exception: it is SHARED with the
    // /download handler, which authorizes against it (see startHttpServer()), so the map itself
    // outlives this reset and is released with m_httpServer in stop() phase 4. Nothing
    // thread-bearing outlives the reset, though: the eviction thread is ControlHandler::Impl's
    // own and is stopped and joined there before anything can touch the registry again, so what
    // survives into phase 4 is passive data with no thread behind it.
    remoted::control::ControlMetrics m_controlMetrics {
        remoted::control::makeControlMetrics(*m_metricsManager)};       ///< /control counters.
    std::unique_ptr<remoted::control::ControlHandler> m_controlHandler; ///< Startup/notify/shutdown pipeline.
    /// The /download fallback (#39147). Shared with the route's group source, which keeps it alive
    /// until the route table goes; this reference exists so stop() can drain it in phase 0.
    std::shared_ptr<remoted::control::RegistryLookup> m_registryLookup;

    // /download WPK authorization against the task manager. Shared with the /download route
    // lambda, which outlives this member's reset in stop() phase 3 until m_httpServer goes.
    std::shared_ptr<remoted::endpoints::TaskManagerWpkAuthorizer> m_wpkAuthorizer;

    // /scan/vd lifecycle: handles VD scan requests from agents. Metric struct on the facade for
    // the same reason as m_controlMetrics: a stable address across HTTP-server retries.
    remoted::scanvd::ScanVdMetrics m_scanVdMetrics {
        remoted::scanvd::makeScanVdMetrics(*m_metricsManager)};          ///< /scan/vd counters.
    std::unique_ptr<remoted::scanvd::ScanVdHandlerImpl> m_scanVdHandler; ///< VD scan handler.

    // /enroll lifecycle: bridges agent self-enrollment to authd's local socket. Metric struct on
    // the facade for the same reason as m_controlMetrics/m_scanVdMetrics. m_enrollmentAuthenticator
    // owns the PasswordKeySource (Password mode only; null otherwise) and the TokenKeySource
    // (whenever enrollment is enabled) constructed for it in startHttpServer() -- their background
    // watcher threads' lifetimes are tied to the authenticator's.
    remoted::enrollment::EnrollmentMetrics m_enrollmentMetrics {
        remoted::enrollment::makeEnrollmentMetrics(*m_metricsManager)};                      ///< /enroll counters.
    std::unique_ptr<remoted::enrollment::EnrollmentAuthenticator> m_enrollmentAuthenticator; ///< /enroll auth.
    /// shared_ptr, not unique_ptr, for the same reason as m_httpServer: the queue pulls hold a
    /// weak_ptr to it, so a dump that races the shutdown reset() sees a dead target and
    /// quiesces to 0 instead of touching freed state.
    std::shared_ptr<remoted::enrollment::AuthdClient> m_authdClient; ///< Bridge to authd.

    // Downstream failure taxonomy (remoted.forwarder.error.* / downstream_5xx / route_mismatch):
    // copied into the DeferredForwarder at construction (cold), so a fresh forwarder after a
    // restart retry keeps counting on the same registry totals.
    remoted::downstream::ForwarderMetrics m_forwarderMetrics {
        remoted::downstream::makeForwarderMetrics(*m_metricsManager)};

    // /download admission outcomes + started-transfer bytes (remoted.download.*): copied into
    // the handler at route registration, same restart-retry rationale.
    remoted::endpoints::download::DownloadMetrics m_downloadMetrics {
        remoted::endpoints::download::makeDownloadMetrics(*m_metricsManager)};

    // GET /cacerts outcomes (remoted.cacerts.*, the WHY): copied into the handler at route
    // registration, same rationale as m_downloadMetrics.
    remoted::endpoints::cacerts::CacertsMetrics m_cacertsMetrics {
        remoted::endpoints::cacerts::makeCacertsMetrics(*m_metricsManager)};

    // GET /crl outcomes (remoted.crl.*, the WHY): copied into the handler at route registration.
    remoted::endpoints::crl::CrlMetrics m_crlMetrics {remoted::endpoints::crl::makeCrlMetrics(*m_metricsManager)};

    // Per-endpoint HTTP outcome sets (remoted.http.<endpoint>.*). Value members for the same
    // reason as m_controlMetrics: the endpoints' handlers and forwarded targets hold RAW
    // POINTERS to these (see DownstreamTarget::httpMetrics), so their addresses must stay
    // stable across HTTP-server restart retries. Latency histograms only where they answer a
    // tuning question: /stateless (the hot path; ioThreads/worker/budget sizing) and /stateful
    // (sessions index in-request; downstream_stateful_response_timeout sizing). /stats and
    // /config share the stateful downstream and add no new answer -- counters only.
    remoted::metrics::EndpointHttpMetrics m_statelessHttpMetrics {
        remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "stateless", /*withLatency=*/true)};
    remoted::metrics::EndpointHttpMetrics m_statefulHttpMetrics {
        remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "stateful", /*withLatency=*/true)};
    remoted::metrics::EndpointHttpMetrics m_statsHttpMetrics {
        remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "stats", /*withLatency=*/false)};
    remoted::metrics::EndpointHttpMetrics m_configHttpMetrics {
        remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "config", /*withLatency=*/false)};
    // /enroll DOES get a latency histogram: it is the only endpoint whose downstream is authd
    // (not the DeferredForwarder pair), and it is the sole evidence for sizing
    // 'remoted.authd_connect_timeout' / 'remoted.authd_response_timeout'. Unlike the four above,
    // the value is COPIED into the handler (see enrollment::makeHandler) rather than referenced,
    // so this member's address does not have to outlive a restart retry -- but it lives here for
    // the same reason as the rest: one resolution against the never-reset manager.
    remoted::metrics::EndpointHttpMetrics m_enrollHttpMetrics {
        remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "enroll", /*withLatency=*/true)};
    // GET /cacerts (the WHAT: remoted.http.cacerts.responses.*): the one GET route, hence the
    // explicit method label. Counted through a MeteredResponder like /enroll; referenced by
    // pointer from the handler, so it is a value member like the four forwarded endpoints'. No
    // latency: a file read has no tuning knob to size.
    remoted::metrics::EndpointHttpMetrics m_cacertsHttpMetrics {
        remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "cacerts", /*withLatency=*/false, "GET")};
    // GET /crl (the WHAT: remoted.http.crl.responses.*): same shape and reasons as /cacerts above.
    remoted::metrics::EndpointHttpMetrics m_crlHttpMetrics {
        remoted::metrics::makeEndpointHttpMetrics(*m_metricsManager, "crl", /*withLatency=*/false, "GET")};
};

#endif // _REMOTED_MODULE_FACADE_HPP
