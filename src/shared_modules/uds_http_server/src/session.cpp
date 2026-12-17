/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "session.hpp"

#include "httpWire.hpp"
#include "inFlightBudget.hpp"
#include "loggerHelper.h"
#include "requestParser.hpp"
#include <uds_http_server/IUdsHttpServer.hpp>

#include <asio.hpp>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace wazuh::uds_http::detail
{
    /**
     * @brief Test seam for the interim "100 Continue" write.
     *
     * @param startWrite Starts the write; it posts onto the session strand, so it may be called from any
     *                   thread.
     * @return true when the seam took @p startWrite and will call it later, false to write at once.
     *
     * This weak definition is the production one and always writes at once. The unit tests link a strong
     * definition (test/unit/testHooks.cpp) that can hold the write in flight, which is the only way to
     * drive a final response into the parked path; nothing else defines it.
     */
    __attribute__((weak)) bool interceptInterimWrite(const std::function<void()>& startWrite)
    {
        (void)startWrite;
        return false;
    }
} // namespace wazuh::uds_http::detail

namespace wazuh::uds_http::detail
{
    namespace
    {
        const char* methodToString(wazuh::uds_http::Method method)
        {
            switch (method)
            {
                case wazuh::uds_http::Method::Get: return "GET";
                case wazuh::uds_http::Method::Post: return "POST";
                case wazuh::uds_http::Method::Put: return "PUT";
                case wazuh::uds_http::Method::Delete: return "DELETE";
                case wazuh::uds_http::Method::Patch: return "PATCH";
            }
            return "POST";
        }

        /// RouteClass as a per-class array index.
        constexpr std::size_t classIndex(RouteClass cls) noexcept
        {
            return static_cast<std::size_t>(cls);
        }

        const char* className(RouteClass cls) noexcept
        {
            switch (cls)
            {
                case RouteClass::Data: return "data";
                case RouteClass::Control: return "control";
                case RouteClass::Liveness: return "liveness";
            }
            return "data"; // LCOV_EXCL_LINE -- unreachable, the enum is exhaustive
        }

        const ClassPolicy& policyFor(const UdsHttpServerConfig& config, RouteClass cls) noexcept
        {
            switch (cls)
            {
                case RouteClass::Data: return config.dataPolicy;
                case RouteClass::Control: return config.controlPolicy;
                case RouteClass::Liveness: return config.livenessPolicy;
            }
            return config.dataPolicy; // LCOV_EXCL_LINE -- unreachable, the enum is exhaustive
        }

        /**
         * @brief Payload plus its byte reservation, owned together.
         *
         * The handler receives a shared_ptr<const HttpRequest> ALIASED into this object, so dropping
         * the request releases the payload and its reservation in one step -- typically minutes
         * before the reply is sent, since the responder deliberately does not co-own it.
         */
        struct RequestContext
        {
            /*
             * Co-owns the ServerState, and MUST stay the first member so it is destroyed LAST.
             *
             * `reservation` holds a raw InFlightBudget* into ServerState::budget, and the contract
             * explicitly lets a handler keep the request "so it can travel across deferred queues" --
             * outliving the responder, and therefore able to outlive the server itself. Without this
             * reference ~Reservation would call release() on a destroyed budget. It bites even when the
             * budget is disabled: tryReserve() still hands back a Reservation whose owner is non-null.
             */
            std::shared_ptr<ServerState> state;
            HttpRequest request;
            InFlightBudget::Reservation reservation;
        };
    } // namespace

    Session::Session(std::shared_ptr<Runtime> runtime,
                     std::shared_ptr<ServerState> state,
                     stream_protocol::socket socket)
        // m_runtime is declared FIRST in the member list below, so it is destroyed LAST:
        // ~socket and ~steady_timer always run while the io_context is still alive (I1).
        : m_runtime {std::move(runtime)}
        , m_state {std::move(state)}
        , m_strand {asio::make_strand(m_runtime->ioc)}
        , m_socket {std::move(socket)}
        , m_timer {m_strand}
        , m_parser {parserLimits(m_state->config)}
        , m_readBuffer(m_state->config.bufferSize, '\0')
    {
    }

    asio::strand<asio::io_context::executor_type>& Session::strand() noexcept
    {
        return m_strand;
    }

    void Session::setId(std::uint64_t id) noexcept
    {
        m_id = id;
    }

    void Session::start()
    {
        armTimer(Phase::Header, std::chrono::seconds {m_state->config.headerTimeoutSec});
        doRead();
    }

    void Session::rejectForShutdown()
    {
        if (m_finished || m_dispatched)
        {
            return;
        }
        m_state->shutdownRejected.fetch_add(1, std::memory_order_relaxed);
        deliver(errorResponse(503, "Server is shutting down"));
    }

    void Session::forceClose()
    {
        if (m_finished)
        {
            return;
        }
        m_finished = true;
        // Cancelling the timer is REQUIRED, not tidiness: a pending async_wait holds a
        // shared_ptr to this Session, and the Session holds the Runtime that owns the
        // io_context the wait is queued on -- a reference cycle neither side can break.
        // Cancelling runs the handler now (operation_aborted) and releases its reference.
        m_timer.cancel();
        closeSocket();
        unregisterSelf();
    }

    bool Session::dispatched() const noexcept
    {
        return m_dispatched;
    }

    void Session::submitResponse(HttpResponse response)
    {
        auto self = shared_from_this();
        try
        {
            asio::post(m_strand,
                       [self, response = std::move(response)]() mutable { self->deliver(std::move(response)); });
        }
        // LCOV_EXCL_START -- only a failed handler allocation inside asio::post throws here
        catch (...)
        {
        }
        // LCOV_EXCL_STOP
    }

    void Session::submitAbandoned()
    {
        auto self = shared_from_this();
        try
        {
            asio::post(m_strand,
                       [self]()
                       {
                           if (self->m_finished)
                           {
                               return;
                           }
                           self->m_state->noResponseRejected.fetch_add(1, std::memory_order_relaxed);
                           if (const auto decision = self->m_state->abandonedThrottle.record())
                           {
                               LOGFN_WARN(self->m_state->log,
                                          "%llu request(s) %s were dropped by their handler "
                                          "without a response and were answered 503. This is a handler bug.",
                                          static_cast<unsigned long long>(decision.total),
                                          decision.period().c_str());
                           }
                           self->deliver(errorResponse(503, "Handler produced no response"));
                       });
        }
        // LCOV_EXCL_START -- only a failed handler allocation inside asio::post throws here
        catch (...)
        {
        }
        // LCOV_EXCL_STOP
    }

    RequestParser::Limits Session::parserLimits(const UdsHttpServerConfig& config)
    {
        RequestParser::Limits limits;
        limits.maxBodySize = config.maxBodySize;
        limits.maxUrlSize = config.maxUrlSize;
        limits.maxHeaderNameSize = config.maxHeaderNameSize;
        limits.maxHeaderValueSize = config.maxHeaderValueSize;
        limits.maxHeaderCount = config.maxHeaderCount;
        return limits;
    }

    void Session::armTimer(Phase phase, std::chrono::seconds timeout)
    {
        m_phase = phase;
        auto self = shared_from_this();
        m_timer.expires_after(timeout);
        m_timer.async_wait(
            [self](const std::error_code& ec)
            {
                if (ec)
                {
                    return; // cancelled
                }
                self->onTimeout();
            });
    }

    void Session::onTimeout()
    {
        if (m_finished)
        {
            return;
        }

        if (m_phase == Phase::Response)
        {
            // The handler already answered and only the interim write is outstanding. Not a
            // session without a deadline: parking the answer re-armed this timer as Phase::Write.
            if (m_parkedResponse)
            {
                return;
            }
            // Synthesize a status rather than just dropping the connection: the peer gets a
            // 504 it can classify instead of a bare reset. This is the leak backstop for a
            // handler that kept a responder and never used it.
            if (const auto decision = m_state->responseTimeoutThrottle.record())
            {
                // The route in hand, not the server-wide value: with per-route overrides
                // those differ, and naming the wrong one sends an operator to the wrong knob.
                LOGFN_WARN(m_state->log,
                           "%llu request(s) %s were not answered within their response "
                           "backstop and were closed with 504 (last: %s, %zu s). Their handler is stuck or "
                           "lost the responder.",
                           static_cast<unsigned long long>(decision.total),
                           decision.period().c_str(),
                           m_route ? m_route->path.c_str() : "unknown route",
                           m_route && m_route->options.responseTimeoutSec != 0 ? m_route->options.responseTimeoutSec
                                                                               : m_state->config.responseTimeoutSec);
            }
            deliver(errorResponse(504, "Handler did not respond in time"));
            return;
        }

        // Opt-in: a consumer whose peers expect a status for a body that never arrived. The
        // head is in, so the peer is still reading what we send; the other phases keep the
        // silent close below.
        if (m_phase == Phase::Body && m_state->config.answerBodyTimeout)
        {
            if (const auto decision = m_state->bodyTimeoutThrottle.record())
            {
                LOGFN_WARN(m_state->log,
                           "Answered %llu request(s) with 400 %s: the body did not arrive "
                           "within %zu s (last on '%.128s').",
                           static_cast<unsigned long long>(decision.total),
                           decision.period().c_str(),
                           m_state->config.bodyTimeoutSec,
                           requestPath().c_str());
            }
            deliver(errorResponse(400, "Request body not received in time"));
            return;
        }

        // Header/Body/Write: the peer is slow or gone. Nothing useful to say to it, but the
        // operator needs the trace -- these closes consume the connections that
        // max_parallel_connections bounds, and without a line a slow-loris or a degraded
        // network is invisible.
        if (const auto decision = m_state->phaseTimeoutThrottle.record())
        {
            LOGFN_WARN(m_state->log,
                       "Closed %llu connection(s) %s that timed out before a response was "
                       "due (last phase: %s).",
                       static_cast<unsigned long long>(decision.total),
                       decision.period().c_str(),
                       phaseName(m_phase));
        }
        m_finished = true;
        closeSocket();
        unregisterSelf();
    }

    const char* Session::phaseName(Phase phase)
    {
        switch (phase)
        {
            case Phase::Header: return "reading the request head";
            case Phase::Body: return "reading the request body";
            case Phase::Response: return "awaiting the handler's response";
            case Phase::Write: return "writing the response";
        }
        return "unknown";
    }

    void Session::doRead()
    {
        auto self = shared_from_this();
        // bind_executor, not a bare lambda: see the class comment. The socket carries the
        // acceptor's shared strand, so an unbound handler would run there instead of here.
        m_socket.async_read_some(
            asio::buffer(m_readBuffer.data(), m_readBuffer.size()),
            asio::bind_executor(m_strand, [self](const std::error_code& ec, std::size_t n) { self->onRead(ec, n); }));
    }

    void Session::onRead(const std::error_code& ec, std::size_t bytes)
    {
        if (m_finished)
        {
            return;
        }

        if (ec)
        {
            // EOF while awaiting a deferred response means the peer gave up first; there is
            // no one left to answer.
            m_finished = true;
            m_timer.cancel();
            closeSocket();
            unregisterSelf();
            return;
        }

        // Exception barrier for parsing and admission (dispatch() has its own). Without it an
        // allocation failure here escapes to the I/O thread's run() loop, and the session is
        // left with no read pending and nobody to answer it until a phase timer reaps it.
        try
        {
            processRead(bytes);
        }
        catch (const std::exception& e)
        {
            failRequest(e.what());
        }
        // LCOV_EXCL_START -- nothing on this path throws a non-std exception
        catch (...)
        {
            failRequest("non-standard exception");
        }
        // LCOV_EXCL_STOP
    }

    void Session::failRequest(const char* reason)
    {
        if (m_finished)
        {
            return;
        }
        if (const auto decision = m_state->requestErrorThrottle.record())
        {
            LOGFN_ERROR(m_state->log,
                        "Answered %llu request(s) with 500 %s: the request could not be "
                        "read or admitted (last: %s).",
                        static_cast<unsigned long long>(decision.total),
                        decision.period().c_str(),
                        reason);
        }
        deliver(errorResponse(500, rejectMessage(500)));
    }

    void Session::processRead(std::size_t bytes)
    {
        auto verdict = m_parser.feed(m_readBuffer.data(), bytes);

        if (verdict == RequestParser::Feed::HeadersReady)
        {
            verdict = admitAndResume();
        }

        switch (verdict)
        {
            case RequestParser::Feed::Incomplete: doRead(); return;
            case RequestParser::Feed::Complete: dispatch(); return;
            case RequestParser::Feed::Reject:
                if (m_parser.rejectStatus() == 500)
                {
                    // Not a limit: the parser could not allocate what the request needed.
                    failRequest("out of memory while buffering the request");
                    return;
                }
                // These four statuses are decided by limits an operator can tune, and the
                // peer's write-then-read pattern often means it never reads the status either
                // (see the interop note below deliver()) -- so this line is the only record
                // that a 413/414/431 happened at all.
                if (const auto decision = m_state->limitRejectThrottle.record())
                {
                    LOGFN_WARN(m_state->log,
                               "Rejected %llu request(s) %s for exceeding a configured limit "
                               "(last: %d on '%.128s').",
                               static_cast<unsigned long long>(decision.total),
                               decision.period().c_str(),
                               m_parser.rejectStatus(),
                               requestPath().c_str());
                }
                if (m_parser.rejectStatus() == 413)
                {
                    m_state->tooLargeRejected.fetch_add(1, std::memory_order_relaxed);
                }
                deliver(errorResponse(m_parser.rejectStatus(), rejectMessage(m_parser.rejectStatus())));
                return;
            case RequestParser::Feed::ProtocolError:
                if (const auto decision = m_state->malformedThrottle.record())
                {
                    LOGFN_DEBUG1(m_state->log,
                                 "Rejected %llu malformed HTTP request(s) %s with 400.",
                                 static_cast<unsigned long long>(decision.total),
                                 decision.period().c_str());
                }
                deliver(errorResponse(400, "Malformed HTTP request"));
                return;
            case RequestParser::Feed::HeadersReady:
                // admitAndResume() never returns this.
                return;
        }
    }

    const char* Session::rejectMessage(int status)
    {
        switch (status)
        {
            case 411: return "Content-Length is required; chunked transfer encoding is not supported";
            case 413: return "Request body is too large";
            case 414: return "Request target is too long";
            case 431: return "Request headers are too large";
            case 500: return "Internal error";
            default: return "Request rejected";
        }
    }

    wazuh::uds_http::HttpResponse Session::classBodyCapResponse(RouteClass cls) const
    {
        switch (cls)
        {
            case RouteClass::Data: return errorResponse(413, "Request body exceeds the data-class limit");
            case RouteClass::Control: return errorResponse(413, "Request body exceeds the control-class limit");
            case RouteClass::Liveness: return errorResponse(413, "Request body exceeds the liveness-class limit");
        }
        return errorResponse(413, "Request body exceeds the class limit"); // LCOV_EXCL_LINE
    }

    wazuh::uds_http::HttpResponse Session::bodyCapResponse(const Route& route) const
    {
        if (route.options.payloadTooLargeBody.empty())
        {
            return classBodyCapResponse(route.options.cls);
        }
        wazuh::uds_http::HttpResponse response;
        response.status = 413;
        response.body = route.options.payloadTooLargeBody;
        response.headers.emplace_back("Content-Type", route.options.payloadTooLargeContentType);
        return response;
    }

    wazuh::uds_http::HttpResponse Session::classSessionCapResponse(RouteClass cls) const
    {
        switch (cls)
        {
            case RouteClass::Data: return errorResponse(503, "Data session limit reached");
            case RouteClass::Control: return errorResponse(503, "Control session limit reached");
            case RouteClass::Liveness: return errorResponse(503, "Liveness session limit reached");
        }
        return errorResponse(503, "Session limit reached"); // LCOV_EXCL_LINE
    }

    void Session::reportClassSessionCap(RouteClass cls, std::size_t cap)
    {
        m_state->sessionCapRejected.fetch_add(1, std::memory_order_relaxed);
        if (const auto decision = m_state->classSessionCapThrottle.record())
        {
            LOGFN_WARN(m_state->log,
                       "Rejected %llu request(s) with 503 %s: the %s-class session "
                       "limit (%zu) is reached. The class caps confine each class to its own "
                       "headroom; a persistent hit on a control class means a client is leaking "
                       "connections or polling too hard.",
                       static_cast<unsigned long long>(decision.total),
                       decision.period().c_str(),
                       className(cls),
                       cap);
        }
    }

    RequestParser::Feed Session::admitAndResume()
    {
        const auto* route = matchRoute();
        if (route == nullptr)
        {
            respondNoRoute();
            return RequestParser::Feed::Incomplete; // deliver() already ran; nothing more to parse
        }

        const auto cls = route->options.cls;
        const auto& policy = policyFor(m_state->config, cls);
        const auto declared = static_cast<std::size_t>(m_parser.declaredContentLength());

        // Class body cap FIRST, from the declared length: over it is a 413 -- the peer is
        // wrong and must not retry -- and no body byte is read, no counter is charged.
        const auto bodyCap = route->options.maxBodyBytes != 0 ? route->options.maxBodyBytes : policy.maxBodyBytes;
        if (bodyCap != UdsHttpServerConfig::UNLIMITED_BODY_SIZE && declared > bodyCap)
        {
            if (const auto decision = m_state->classBodyCapThrottle.record())
            {
                LOGFN_WARN(m_state->log,
                           "Rejected %llu request(s) with 413 %s: the declared body "
                           "exceeds the %s-class cap (last: %zu > %zu byte(s) on '%s').",
                           static_cast<unsigned long long>(decision.total),
                           decision.period().c_str(),
                           className(cls),
                           declared,
                           bodyCap,
                           route->path.c_str());
            }
            m_state->tooLargeRejected.fetch_add(1, std::memory_order_relaxed);
            deliver(bodyCapResponse(*route));
            return RequestParser::Feed::Incomplete;
        }

        // Class session cap: increment-then-check, the same pattern as the accept-time
        // global cap. The counter is owned by m_class from here on -- a rejection still
        // closes through the normal path, whose unregister() decrements it.
        const auto occupied = m_state->classSessions[classIndex(cls)].fetch_add(1, std::memory_order_relaxed) + 1;
        m_class = cls;
        if (policy.maxSessions != 0 && occupied > policy.maxSessions)
        {
            reportClassSessionCap(cls, policy.maxSessions);
            deliver(classSessionCapResponse(cls));
            return RequestParser::Feed::Incomplete;
        }

        // Per-route override, on the route's own counter, IN ADDITION to the class cap.
        if (route->occupancy)
        {
            const auto routeOccupied = route->occupancy->fetch_add(1, std::memory_order_relaxed) + 1;
            m_routeOccupancy = route->occupancy;
            if (routeOccupied > route->options.maxSessions)
            {
                reportClassSessionCap(cls, route->options.maxSessions);
                deliver(classSessionCapResponse(cls));
                return RequestParser::Feed::Incomplete;
            }
        }

        if (policy.chargeByteBudget && m_state->budget)
        {
            auto reserved = m_state->budget->tryReserve(declared + m_state->perRequestOverhead);
            if (!reserved)
            {
                m_state->budgetRejected.fetch_add(1, std::memory_order_relaxed);
                if (const auto decision = m_state->budgetThrottle.record())
                {
                    const auto& hint = m_state->config.budgetOptionHint;
                    LOGFN_WARN(m_state->log,
                               "Rejected %llu request(s) with 503 %s: the in-flight payload "
                               "budget is exhausted (%zu request(s) resident, %zu byte(s) free).%s%s%s",
                               static_cast<unsigned long long>(decision.total),
                               decision.period().c_str(),
                               m_state->budget->inFlightCount(),
                               m_state->budget->availableBytes(),
                               hint.empty() ? "" : " Consider raising '",
                               hint.c_str(),
                               hint.empty() ? "" : "'.");
                }
                deliver(errorResponse(503, "Server is out of capacity"));
                return RequestParser::Feed::Incomplete;
            }
            m_reservation = std::move(*reserved);
        }

        m_route = route;
        armTimer(Phase::Body, std::chrono::seconds {m_state->config.bodyTimeoutSec});
        const auto verdict = m_parser.resume();

        // Admitted, and the body is still outstanding: a peer waiting on its expectation would
        // otherwise sit out its own timeout before sending the body (libcurl's is 1 s).
        if (verdict == RequestParser::Feed::Incomplete && m_state->config.expectContinue && expectsContinue())
        {
            writeInterimContinue();
        }
        return verdict;
    }

    bool Session::expectsContinue()
    {
        const auto& headers = m_parser.request().headers;
        const auto it = headers.find("expect");
        if (it == headers.end())
        {
            return false;
        }
        std::string value = it->second;
        std::transform(value.begin(),
                       value.end(),
                       value.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return value == "100-continue";
    }

    void Session::writeInterimContinue()
    {
        static constexpr std::string_view INTERIM {"HTTP/1.1 100 Continue\r\n\r\n"};
        m_interimWriting = true;
        auto self = shared_from_this();
        auto startWrite = [self]()
        {
            asio::async_write(self->m_socket,
                              asio::buffer(INTERIM.data(), INTERIM.size()),
                              asio::bind_executor(self->m_strand,
                                                  [self](const std::error_code& ec, std::size_t)
                                                  {
                                                      self->m_interimWriting = false;
                                                      if (ec)
                                                      {
                                                          // The peer is gone; nothing can be answered.
                                                          self->m_parkedResponse.reset();
                                                          self->m_finished = true;
                                                          self->m_timer.cancel();
                                                          self->closeSocket();
                                                          self->unregisterSelf();
                                                          return;
                                                      }
                                                      if (self->m_parkedResponse)
                                                      {
                                                          auto parked = std::move(*self->m_parkedResponse);
                                                          self->m_parkedResponse.reset();
                                                          self->deliver(std::move(parked));
                                                      }
                                                  }));
        };
        if (wazuh::uds_http::detail::interceptInterimWrite([self, startWrite]()
                                                           { asio::post(self->m_strand, startWrite); }))
        {
            return;
        }
        startWrite();
    }

    const Route* Session::matchRoute()
    {
        const auto target = requestPath();
        const Route* pathMatch {nullptr};

        for (const auto& route : m_state->routes)
        {
            if (route.path != target)
            {
                continue;
            }
            pathMatch = &route;
            // A verb with no Method value (HEAD, OPTIONS, TRACE...) reads as Get in the request:
            // it must not run the GET handler of this path.
            if (m_parser.methodSupported() && route.method == m_parser.request().method)
            {
                return &route;
            }
        }
        // A path match with the wrong verb is remembered so respondNoRoute() can answer 405
        // with an Allow header instead of a misleading 404.
        m_pathMatchedOtherMethod = pathMatch != nullptr;
        return nullptr;
    }

    std::string Session::requestPath()
    {
        const auto& target = m_parser.request().target;
        const auto query = target.find('?');
        return query == std::string::npos ? target : target.substr(0, query);
    }

    void Session::respondNoRoute()
    {
        // The peer maps 404/405 to a retryable 503 towards the agent and its forwarder logs
        // them selectively, so a route mismatch between remoted and this module -- the
        // expected integration failure while the sync path is provisional -- would otherwise
        // leave no trace in either daemon.
        if (const auto decision = m_state->noRouteThrottle.record())
        {
            LOGFN_WARN(m_state->log,
                       "Answered %llu request(s) %s with %d: no route for %s '%.128s'.",
                       static_cast<unsigned long long>(decision.total),
                       decision.period().c_str(),
                       m_pathMatchedOtherMethod ? 405 : 404,
                       methodToString(m_parser.request().method),
                       requestPath().c_str());
        }

        if (!m_pathMatchedOtherMethod)
        {
            deliver(errorResponse(404, "Unknown endpoint"));
            return;
        }

        const auto path = requestPath();
        std::string allow;
        for (const auto& route : m_state->routes)
        {
            if (route.path != path)
            {
                continue;
            }
            if (!allow.empty())
            {
                allow += ", ";
            }
            allow += methodToString(route.method);
        }

        auto response = errorResponse(405, "Method not allowed for this endpoint");
        response.headers.emplace_back("Allow", allow);
        deliver(std::move(response));
    }

    void Session::dispatch()
    {
        // A final answer chosen before the body completed (the body-timeout 400, a shutdown 503)
        // only waits for the interim write: the request it answered never reaches a handler.
        if (m_parkedResponse)
        {
            return;
        }
        m_dispatched = true;
        m_state->undispatched.fetch_sub(1, std::memory_order_relaxed);
        m_state->dispatchesRunning.fetch_add(1, std::memory_order_relaxed);

        // RAII rather than a trailing decrement: a throw below would otherwise leak the
        // count, and a leaked count makes EVERY later shutdown wait out its full
        // dispatch-drain window inside modulesd's signal handler.
        struct RunningGuard
        {
            ServerState& state;
            ~RunningGuard()
            {
                state.dispatchesRunning.fetch_sub(1, std::memory_order_relaxed);
                state.noteProgress();
            }
        } runningGuard {*m_state};

        std::shared_ptr<SessionResponder> responder;

        // Exception barrier for the WHOLE dispatch, allocations included, not just the
        // handler call: a throw anywhere here must produce a 500 rather than take the I/O
        // thread -- and therefore the whole daemon -- down with it.
        try
        {
            // The payload and its reservation move into a jointly-owned context; the handler
            // gets a view aliased into it, so dropping that view frees both at once.
            auto context = std::make_shared<RequestContext>();
            context->state = m_state; // keeps the budget alive if the handler outlives us
            context->request = std::move(m_parser.request());
            context->reservation = std::move(m_reservation);
            std::shared_ptr<const HttpRequest> request {context, &context->request};

            // The read buffer is dead weight from here on, and it would otherwise stay resident
            // for the whole deferral: 8 KiB x hundreds of pending replies.
            m_readBuffer.clear();
            m_readBuffer.shrink_to_fit();

            // Per-route override, same 0-defers-to-policy rule as the body and session caps.
            // Routes whose peer waits longer than the server-wide backstop raise their own;
            // see RouteOptions::responseTimeoutSec for why not the global one.
            armTimer(Phase::Response,
                     std::chrono::seconds {m_route->options.responseTimeoutSec != 0
                                               ? m_route->options.responseTimeoutSec
                                               : m_state->config.responseTimeoutSec});
            watchPeerDuringDeferral();

            responder = std::make_shared<SessionResponder>(m_runtime, weak_from_this(), m_state);
            m_route->handler(std::move(request), responder);
        }
        catch (const std::exception& e)
        {
            answerFailedDispatch(responder, e.what());
        }
        // LCOV_EXCL_START -- nothing reachable from here throws a non-std type
        catch (...)
        {
            answerFailedDispatch(responder, "non-standard exception");
        }
        // LCOV_EXCL_STOP
    }

    void Session::answerFailedDispatch(const std::shared_ptr<SessionResponder>& responder, const char* reason)
    {
        if (const auto decision = m_state->handlerThrewThrottle.record())
        {
            LOGFN_ERROR(m_state->log,
                        "%llu request(s) failed while being dispatched %s and were answered "
                        "500 (last: %s).",
                        static_cast<unsigned long long>(decision.total),
                        decision.period().c_str(),
                        reason);
        }
        if (responder)
        {
            responder->send(errorResponse(500, "Internal error"));
        }
        // LCOV_EXCL_START -- responder is null only when an allocation before the handler
        // call failed, which a test cannot stage without breaking the allocator
        else
        {
            deliver(errorResponse(500, "Internal error"));
        }
        // LCOV_EXCL_STOP
    }

    void Session::watchPeerDuringDeferral()
    {
        auto self = shared_from_this();
        m_socket.async_read_some(
            asio::buffer(&m_peerProbe, 1),
            asio::bind_executor(m_strand,
                                [self](const std::error_code& ec, std::size_t)
                                {
                                    if (self->m_finished || ec == asio::error::operation_aborted)
                                    {
                                        return; // already answered, or torn down
                                    }
                                    if (const auto decision = self->m_state->peerGoneThrottle.record())
                                    {
                                        LOGFN_DEBUG1(self->m_state->log,
                                                     "Closed %llu connection(s) %s whose "
                                                     "peer went away while the response was still "
                                                     "pending.",
                                                     static_cast<unsigned long long>(decision.total),
                                                     decision.period().c_str());
                                    }
                                    self->m_finished = true;
                                    self->m_timer.cancel();
                                    self->closeSocket();
                                    self->unregisterSelf();
                                }));
    }

    void Session::deliver(HttpResponse response)
    {
        if (m_finished)
        {
            return;
        }
        if (m_interimWriting)
        {
            // Never two writes in flight: the interim completion delivers the first final answer.
            // From here only that write stands between the answer and the wire, so it gets the
            // bound of any write; a later answer neither replaces the first nor extends it.
            if (!m_parkedResponse)
            {
                m_parkedResponse = std::move(response);
                armTimer(Phase::Write, std::chrono::seconds {m_state->config.writeTimeoutSec});
            }
            return;
        }
        m_finished = true;
        m_timer.cancel();

        // Past this point m_finished is set, so no other path will ever close this session:
        // a throw below (serializeHead and the async initiations allocate) must still
        // release the fd and the registry entry, or they leak until stop().
        try
        {
            m_writeHead = serializeHead(response, m_state->config.serverHeader);
            m_writeBody = std::move(response.body);
            m_writeBuffers = {asio::buffer(m_writeHead), asio::buffer(m_writeBody)};

            armWriteTimer();

            auto self = shared_from_this();
            asio::async_write(
                m_socket,
                m_writeBuffers,
                asio::bind_executor(m_strand,
                                    [self](const std::error_code& ec, std::size_t)
                                    {
                                        // A response that could not be written must be
                                        // distinguishable from a delivered one.
                                        if (ec && ec != asio::error::operation_aborted)
                                        {
                                            if (const auto decision = self->m_state->writeErrorThrottle.record())
                                            {
                                                LOGFN_DEBUG1(self->m_state->log,
                                                             "Failed to write %llu response(s) "
                                                             "%s (last: %s).",
                                                             static_cast<unsigned long long>(decision.total),
                                                             decision.period().c_str(),
                                                             ec.message().c_str());
                                            }
                                        }
                                        self->m_timer.cancel();
                                        self->closeSocket();
                                        self->unregisterSelf();
                                    }));
        }
        // LCOV_EXCL_START -- only serializeHead/async-initiation allocation failures land here
        catch (...)
        {
            m_timer.cancel();
            closeSocket();
            unregisterSelf();
        }
        // LCOV_EXCL_STOP
    }

    void Session::armWriteTimer()
    {
        m_phase = Phase::Write;
        auto self = shared_from_this();
        m_timer.expires_after(std::chrono::seconds {m_state->config.writeTimeoutSec});
        m_timer.async_wait(
            [self](const std::error_code& ec)
            {
                if (ec)
                {
                    return;
                }
                self->closeSocket();
                self->unregisterSelf();
            });
    }

    void Session::closeSocket()
    {
        std::error_code ignore;
        m_socket.shutdown(stream_protocol::socket::shutdown_both, ignore);
        m_socket.close(ignore);
    }

    void Session::unregisterSelf()
    {
        if (m_unregistered)
        {
            return;
        }
        m_unregistered = true;

        if (!m_dispatched)
        {
            m_state->undispatched.fetch_sub(1, std::memory_order_relaxed);
        }
        if (m_class)
        {
            m_state->classSessions[classIndex(*m_class)].fetch_sub(1, std::memory_order_relaxed);
        }
        if (m_routeOccupancy)
        {
            m_routeOccupancy->fetch_sub(1, std::memory_order_relaxed);
        }
        m_state->liveSessions.fetch_sub(1, std::memory_order_relaxed);

        {
            std::lock_guard<std::mutex> lock {m_state->registryMutex};
            m_state->sessions.erase(m_id);
        }
        m_state->noteProgress();
    }

    Session::SessionResponder::SessionResponder(std::shared_ptr<Runtime> runtime,
                                                std::weak_ptr<Session> session,
                                                std::shared_ptr<ServerState> state)
        : m_runtime {std::move(runtime)}
        , m_session {std::move(session)}
        , m_state {std::move(state)}
    {
    }

    Session::SessionResponder::~SessionResponder()
    {
        if (m_answered.load(std::memory_order_acquire))
        {
            return;
        }
        if (auto session = m_session.lock())
        {
            session->submitAbandoned();
        }
    }

    void Session::SessionResponder::send(HttpResponse response)
    {
        // Exactly once, whichever thread gets here first.
        if (m_answered.exchange(true, std::memory_order_acq_rel))
        {
            return;
        }
        if (auto session = m_session.lock())
        {
            session->submitResponse(std::move(response));
        }
        // Otherwise the session is already gone (timed out, peer closed, or the server
        // was stopped). A no-op, by contract -- never undefined behaviour.
    }
} // namespace wazuh::uds_http::detail
