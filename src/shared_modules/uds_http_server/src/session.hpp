/*
 * Wazuh shared UDS HTTP server library
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _WAZUH_UDS_HTTP_SESSION_HPP
#define _WAZUH_UDS_HTTP_SESSION_HPP

#include "connectionStream.hpp"
#include "requestParser.hpp"
#include "serverState.hpp"
#include <uds_http_server/IUdsHttpServer.hpp>
#include <uds_http_server/inFlightBudget.hpp>

#include <asio.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

namespace wazuh::uds_http::detail
{
    /**
     * @brief One accepted connection. Kept alive by the shared_ptr captured in every async
     *        handler plus the registry entry.
     *
     * Every handler runs on m_strand, so the members need no locking -- but that is only true
     * because every IConnectionStream invokes its callbacks on the session strand it was created
     * with, never on the executor of the socket underneath. An accepted socket inherits the
     * executor of the acceptor that produced it, and this server's acceptor lives on ONE shared
     * strand, so a stream completing on its socket's executor would run the I/O handlers of every
     * connection serialized on that shared strand while the timer ran on m_strand: two executors
     * touching the same members (a real race on m_finished, which is the only guard against
     * answering twice), and io_threads > 1 buying no parallelism at all because all request
     * handling is invoked from the read handler.
     *
     * The handler a stream hands to asio is of a concrete type -- the callback bound to that strand
     * -- not a type-erased one, which would cost an extra allocation on every operation. Every
     * initiation passes the session as owner and a capture-less function as callback.
     */
    class Session final : public std::enable_shared_from_this<Session>
    {
    public:
        Session(std::shared_ptr<Runtime> runtime,
                std::shared_ptr<ServerState> state,
                SessionStrand strand,
                std::unique_ptr<IConnectionStream> stream);

        SessionStrand& strand() noexcept;

        void setId(std::uint64_t id) noexcept;

        void start();

        /// Answer 503 and close, for a connection that never reached a handler. Used by
        /// stopAccepting()'s phase 1.
        void rejectForShutdown();

        /// Force this session closed without answering. Used by stop()'s phase 2 so the peer sees
        /// EOF promptly instead of waiting out its own response deadline.
        void forceClose();

        bool dispatched() const noexcept;

        /// Called by the responder. Always marshals onto the strand, so Session members stay
        /// single-threaded no matter which thread produced the response. May run on any caller
        /// thread, so a failed post must not throw out of it: the session is then reaped by the
        /// response timer or the peer watch.
        void submitResponse(HttpResponse response);

        /// Called when a responder is destroyed without ever having sent: a handler bug, answered
        /// 503 so the peer is never left hanging. Runs from a destructor, so it must not throw.
        void submitAbandoned();

    private:
        class SessionResponder;

        enum class Phase
        {
            Header,
            Body,
            Response,
            Write
        };

        static RequestParser::Limits parserLimits(const UdsHttpServerConfig& config);

        void armTimer(Phase phase, std::chrono::seconds timeout);

        void onTimeout();

        static const char* phaseName(Phase phase);

        void doRead();

        void onRead(const std::error_code& ec, std::size_t bytes);

        /// Answer 500 and close through the normal path, which releases the session's counters
        /// and, with the session, its byte reservation.
        void failRequest(const char* reason);

        void processRead(std::size_t bytes);

        static const char* rejectMessage(int status);

        wazuh::uds_http::HttpResponse classBodyCapResponse(RouteClass cls) const;

        /// The 413 for a declared length over the route's body cap: the route's own body when it
        /// set one, else the class-keyed JSON.
        wazuh::uds_http::HttpResponse bodyCapResponse(const Route& route) const;

        wazuh::uds_http::HttpResponse classSessionCapResponse(RouteClass cls) const;

        void reportClassSessionCap(RouteClass cls, std::size_t cap);

        /**
         * @brief Admission control, run while parsing is paused at the end of the head.
         *
         * Ordering matters and is stricter than the peer's, which reserves only once the whole
         * body is already in memory: routing is resolved and the declared length is checked
         * BEFORE a body we would discard is read at all.
         */
        RequestParser::Feed admitAndResume();

        bool expectsContinue();

        /**
         * @brief Writes the interim "100 Continue" while the read for the body proceeds.
         *
         * One read and one write may be outstanding on a socket at the same time, two writes may
         * not: a final response that becomes ready while this write is in flight (the peer sent the
         * body without waiting and the handler answered inline) is parked by deliver() and written
         * from this completion.
         */
        void writeInterimContinue();

        void onInterimWritten(const std::error_code& ec);

        const Route* matchRoute();

        /// The routable part of the target: everything before the query string. The target itself
        /// is kept raw (query included) because that is what the peer signs and logs.
        std::string requestPath();

        void respondNoRoute();

        void dispatch();

        /// Answers 500 for a throw while dispatching -- from the handler or from the allocations
        /// leading up to it. Throttled: a deterministic handler bug fires once per request on the
        /// ingest path.
        void answerFailedDispatch(const std::shared_ptr<SessionResponder>& responder, const char* reason);

        /**
         * @brief Notices a peer that gives up while its response is deferred.
         *
         * After dispatch() there is no read pending, so without this an EOF sits unseen and the
         * fd, the registry entry and the connection slot are held until the response timeout --
         * hundreds of seconds after the peer's own deadline expired. The protocol is one request
         * per connection with no pipelining, so any byte arriving during a deferral is a peer
         * violating the contract, and EOF is the peer giving up; either way the session is done.
         *
         * A one-byte async_read_some, deliberately NOT async_wait(wait_read): asio may complete
         * a readiness wait from the reactor's cached (speculative, edge-triggered) state left
         * behind by the request's own reads -- readable-per-cache while a recv() would say
         * EAGAIN -- which falsely condemned ~1% of group-committed responses whose request
         * arrived in more than one segment. A real read only completes on actual data or EOF.
         *
         * Transport-level only: the byte reservation lives in the RequestContext with the
         * payload, so a peer that gives up mid-flush frees its fd, registry entry and
         * connection slot here while its bytes stay charged until the handler drops the request.
         */
        void watchPeerDuringDeferral();

        void onPeerProbe(const std::error_code& ec);

        /// Exactly-once. Every path that ends a request funnels through here.
        void deliver(HttpResponse response);

        void onResponseWritten(const std::error_code& ec);

        /*
         * INTEROP NOTE, for the rejections decided at headers-complete (404, 405, 411, 413, 503).
         *
         * The peer writes an entire request before reading any of the response, so rejecting at
         * the head and closing makes a peer mid-way through a large body see a transport error
         * instead of the status. Accepted deliberately: draining the refused body would hand the
         * client control over how long we spend on it, and remoted caps the body on its own
         * inbound side first. A small rejected body fits in the socket buffer and the peer reads
         * the status normally -- which is why the server-side throttled logs above are the only
         * reliable record of a large-body rejection.
         */

        /// The write deadline is armed after m_finished is already set, so it must close the
        /// socket directly rather than route through deliver().
        void armWriteTimer();

        void closeSocket();

        void unregisterSelf();

        /**
         * @brief The responder handed to a handler.
         *
         * Holds the Runtime strongly (so a late send() is safe even after the server is gone) but
         * the Session only WEAKLY -- a responder a handler forgets about must not keep a file
         * descriptor open. There is deliberately no reference in the other direction, which is
         * what lets the destructor detect the never-sent case at all.
         */
        class SessionResponder final : public IHttpResponder
        {
        public:
            SessionResponder(std::shared_ptr<Runtime> runtime,
                             std::weak_ptr<Session> session,
                             std::shared_ptr<ServerState> state);

            ~SessionResponder() override;

            void send(HttpResponse response) override;

        private:
            std::shared_ptr<Runtime> m_runtime; ///< Declared first => destroyed last.
            std::weak_ptr<Session> m_session;
            std::shared_ptr<ServerState> m_state;
            std::atomic<bool> m_answered {false};
        };

        std::shared_ptr<Runtime> m_runtime; ///< MUST stay the first member (see the constructor).
        std::shared_ptr<ServerState> m_state;
        SessionStrand m_strand;
        std::unique_ptr<IConnectionStream> m_stream;
        asio::steady_timer m_timer;
        RequestParser m_parser;
        std::vector<char> m_readBuffer;
        char m_peerProbe {0}; ///< 1-byte sink for watchPeerDuringDeferral()'s EOF-detecting read.

        InFlightBudget::Reservation m_reservation;
        const Route* m_route {nullptr};
        /// Set the moment the session is classified (class counter already incremented), so
        /// unregister() can decrement exactly once -- including for admission rejections that
        /// still travel the normal deliver-and-close path.
        std::optional<RouteClass> m_class;
        /// Non-null iff this session incremented a per-route occupancy counter.
        std::shared_ptr<std::atomic<std::size_t>> m_routeOccupancy;
        bool m_pathMatchedOtherMethod {false};

        std::uint64_t m_id {0};
        Phase m_phase {Phase::Header};
        bool m_finished {false};
        bool m_dispatched {false};
        /// An interim "100 Continue" write is in flight; deliver() parks the final response.
        bool m_interimWriting {false};
        std::optional<HttpResponse> m_parkedResponse;
        bool m_unregistered {false};

        std::string m_writeHead;
        std::string m_writeBody;
        std::array<asio::const_buffer, 2> m_writeBuffers {};
    };
} // namespace wazuh::uds_http::detail

#endif // _WAZUH_UDS_HTTP_SESSION_HPP
