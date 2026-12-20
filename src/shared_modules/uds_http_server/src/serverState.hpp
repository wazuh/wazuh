/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _WAZUH_UDS_HTTP_SERVER_STATE_HPP
#define _WAZUH_UDS_HTTP_SERVER_STATE_HPP

#include "loggerHelper.h"
#include <uds_http_server/IUdsHttpServer.hpp>
#include <uds_http_server/inFlightBudget.hpp>
#include <uds_http_server/logThrottle.hpp>

#include <asio.hpp>

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace wazuh::uds_http::detail
{
    /// Fallback identity until start() installs the consumer's own (UdsHttpServerConfig::logTag).
    inline constexpr auto DEFAULT_SERVER_LOGTAG {"wazuh-manager:uds-http-server"};

    /**
     * @brief The I/O runtime, co-owned by the server, every Session AND every responder.
     *
     * This shared ownership is the mechanism behind the post-stop guarantee (S3): when the
     * server is gone but a responder is still held by some handler, the io_context object stays
     * ALLOCATED -- by then holding zero I/O objects and zero pending handlers -- so a late
     * send() finds a dead weak_ptr and returns having touched only live memory.
     */
    struct Runtime
    {
        asio::io_context ioc;
    };

    struct Route
    {
        Method method;
        std::string path;
        RouteHandler handler;
        RouteOptions options;
        /// Per-route occupancy, allocated only when options.maxSessions > 0. A shared_ptr so
        /// Route stays copyable and a Session can keep the counter alive to decrement it.
        std::shared_ptr<std::atomic<std::size_t>> occupancy;
    };

    struct ServerState;

    class Session;

    /**
     * @brief State shared between the server and its Sessions.
     *
     * Held by shared_ptr rather than reached through a back-pointer to the server so that no
     * Session can ever observe a half-destroyed server, whatever the teardown order turns out
     * to be.
     */
    struct ServerState
    {
        UdsHttpServerConfig config;
        /// Per-server log identity, installed from config.logTag by start(); every diagnostic
        /// goes through it so each consumer's lines carry its own component tag. (LogFn is
        /// default-visibility by design -- see loggerHelper.h -- so holding it here is safe.)
        LogFn log {DEFAULT_SERVER_LOGTAG};
        std::vector<Route> routes;
        std::unique_ptr<InFlightBudget> budget;

        std::mutex registryMutex;
        std::map<std::uint64_t, std::shared_ptr<Session>> sessions;
        std::uint64_t nextSessionId {1};

        /// Counters that make the shutdown guarantees checkable rather than hoped for.
        std::atomic<std::size_t> liveSessions {0};
        std::atomic<std::size_t> undispatched {0};
        std::atomic<std::size_t> dispatchesRunning {0};

        std::mutex progressMutex;
        std::condition_variable progressCv;

        /// Classified sessions per class; +1 at admission, -1 when the session unregisters.
        /// What backs both the class caps and TransportDiagnostics::sessionsByClass.
        std::atomic<std::size_t> classSessions[ROUTE_CLASS_COUNT] {};

        /// Separate per condition: a storm of one kind must not suppress another kind's first line.
        LogThrottle budgetThrottle;
        LogThrottle connectionCapThrottle;
        LogThrottle malformedThrottle;
        LogThrottle abandonedThrottle;
        LogThrottle responseTimeoutThrottle;
        LogThrottle acceptErrorThrottle;
        LogThrottle handlerThrewThrottle;
        LogThrottle sessionBringupThrottle;
        LogThrottle limitRejectThrottle;
        LogThrottle noRouteThrottle;
        LogThrottle writeErrorThrottle;
        LogThrottle phaseTimeoutThrottle;
        LogThrottle peerGoneThrottle;
        LogThrottle classBodyCapThrottle;
        LogThrottle classSessionCapThrottle;
        LogThrottle bodyTimeoutThrottle;
        LogThrottle requestErrorThrottle;

        /// Connections answered 503 because stopAccepting() found them pre-handler; reported in
        /// the shutdown INFO so the third source of 503 (besides budget and cap) is accounted for.
        std::atomic<std::size_t> shutdownRejected {0};

        /// The other transport-level 503s, counted for the reason TransportDiagnostics gives.
        std::atomic<std::size_t> budgetRejected {0};
        std::atomic<std::size_t> sessionCapRejected {0};
        std::atomic<std::size_t> connectionCapRejected {0};
        std::atomic<std::size_t> noResponseRejected {0};
        /// 413s, whichever cap decided them (route/class cap or the parser's own).
        std::atomic<std::size_t> tooLargeRejected {0};

        std::atomic_bool accepting {false};

        /// Resolved once in start() from the configured limits; see perRequestOverhead().
        std::size_t perRequestOverhead {0};

        void noteProgress()
        {
            {
                std::lock_guard<std::mutex> lock {progressMutex};
            }
            progressCv.notify_all();
        }
    };
} // namespace wazuh::uds_http::detail

#endif // _WAZUH_UDS_HTTP_SERVER_STATE_HPP
