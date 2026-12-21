/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "RestinioHttpServer.hpp"
#include "caCertificateSource.hpp"
#include "caPublicationRecord.hpp"
#include "caRecordEvents.hpp"
#include "common/logThrottle.hpp"
#include "compressingResponder.hpp"
#include "connectionIdSource.hpp"
#include "guardedTlsSocket.hpp"
#include "handshakeLedger.hpp"
#include "headerUtils.hpp"
#include "httpServerConfig.hpp"
#include "httpServerFactory.hpp"
#include "inFlightBudget.hpp"
#include "tlsCertificateStatus.hpp"

#include "loggerHelper.h"

#include <algorithm>
#include <cctype>
#include <restinio/core.hpp>
#include <restinio/http_server_run.hpp>
#include <restinio/router/express.hpp>
#include <restinio/tls.hpp>

#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <atomic>
#include <chrono>
#include <fstream>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace
{
    constexpr auto HTTP_SERVER_LOGTAG {"wazuh-manager-remoted:http-server"};

    // File-local accessors rather than a member/captured pointer. Two reasons: LogFn holds a
    // std::string, so a temporary per log call would heap-allocate; and LogFn has hidden ELF
    // visibility (loggerHelper.h wraps everything in a visibility pragma), so storing one as a
    // member of -- or capturing one into -- a default-visibility class/lambda trips -Wattributes.
    const LogFn& logFn()
    {
        static const LogFn instance {HTTP_SERVER_LOGTAG};
        return instance;
    }

    // RESTinio's own diagnostics get a distinguishable sub-tag.
    const LogFn& restinioLogFn()
    {
        static const LogFn instance {LogFn {HTTP_SERVER_LOGTAG}.compose("restinio")};
        return instance;
    }

    // How the transport says one CA publication event: its own tag, the mailbox's ordering. Handed
    // to CaRecordEventMailbox::deliver() -- which drains and emits under one lock of its own -- so
    // the transport's four delivery points (start, the daily tick, the recheck, closing) and the endpoint's
    // cannot publish a generation out of order (issue #39319, C26).
    void emitCaRecordLine(remoted::http::RecordEventLevel level, const std::string& line)
    {
        if (level == remoted::http::RecordEventLevel::warn)
        {
            LOGFN_WARN(logFn(), "%s", line.c_str());
        }
        else
        {
            LOGFN_INFO(logFn(), "%s", line.c_str());
        }
    }

    // Fixed per-request memory charged on top of the body so that a flood of tiny-body
    // requests still consumes the in-flight budget (headers map, neutral request struct,
    // RESTinio handle bookkeeping). A coarse estimate on purpose.
    constexpr std::size_t PER_REQUEST_OVERHEAD {4U * 1024U};

    namespace asio = restinio::asio_ns;
    namespace router = restinio::router;

    using Router = router::express_router_t<>;

    /**
     * @brief Routes RESTinio's internal diagnostics into remoted's wazuh-manager.log , at debug level.
     *
     * This replaces restinio::null_logger_t, whose methods are `constexpr void {}` -- meaning every
     * RESTinio diagnostic was previously discarded AT COMPILE TIME. That hid TLS handshake errors
     * (bad client cert, protocol/cipher mismatch, plaintext sent to the TLS port), malformed HTTP,
     * `EADDRINUSE` on bind, and every breach of http_max_body_size / http_max_url_size /
     * http_max_header_{name,value}_size / http_max_header_count.
     *
     * Level mapping: error -> DEBUG1 (throttled), warn -> DEBUG1 (throttled). Nothing from RESTinio
     * itself appears in wazuh-manager.log  by default; see `remoted.debug` to enable it. trace and info are
     * not forwarded at all -- see note 2.
     *
     * Why DEBUG1 and not WARN/ERROR: reading `external/restinio/dev/restinio/impl/connection.hpp`
     * (trigger_error_and_close(), the sole path into logger().error()) shows every one of RESTinio's
     * own "error" calls is a PER-CONNECTION protocol/socket event -- a truncated read, a malformed
     * HTTP parse, a header/URL over its configured limit -- overwhelmingly driven by client behavior
     * (a portscanner, a buggy client, or deliberately-malformed negative-test traffic, e.g.
     * tools/send_stateless.py --all). None of that is "the manager is broken" in the sense this
     * module reserves ERROR for (the auth pipeline itself failing, the worker thread failing to launch); it is
     * the same "client fault" bucket as an auth rejection, just one layer lower in the stack. The one
     * event here that IS a genuine, rare, operator-facing problem -- the acceptor failing to bind
     * (port in use, TLS context rejected) -- is already surfaced distinctly and more clearly by our
     * own checkTlsFileReadable() pre-check and RemotedModuleFacade::reportFailedStart(), so demoting
     * RESTinio's own duplicate report of it costs nothing.
     *
     * Four things here are load-bearing:
     *
     * 1. The message is always passed as an ARGUMENT to "%s", never as the format string. LogFn
     *    forwards its format straight to _log()'s vfprintf/vsnprintf (shared/src/debug_op.c, which
     *    is even declared __attribute__((format(printf,...)))), and RESTinio's builders embed
     *    client-controlled data -- request target, header values, exception text. Passing that as a
     *    format would be a remote format-string vulnerability.
     *
     * 2. trace() and info() are `constexpr {}`, exactly like null_logger_t, so the compiler strips
     *    them and the ~30 trace call sites in RESTinio's connection handling cost nothing. This was
     *    measured, not assumed: forwarding them cost ~10% throughput on a keep-alive `GET /` (min
     *    89 ms -> 97 ms for 2000 requests, one I/O thread). The reason is structural rather than the
     *    body -- with a real logger type, RESTinio selects the generic log_trace_noexcept overload,
     *    which materializes a closure and a try/catch frame per site, instead of the empty
     *    null_logger_t overload. A runtime `if` inside the body cannot recover that.
     *
     * 3. Both warn() and error() are throttled -- and this matters even though the result is DEBUG1,
     *    not just "so wazuh-manager.log  doesn't flood under remoted.debug". Log::isDebugEnabled() filters
     *    NOTHING today: Log::GLOBAL_LOG_LEVEL is 0 and Log::setLogLevel() is never called anywhere in
     *    the tree, so LOGFN_DEBUG1's guard always passes and builder() (RESTinio's fmt::format call)
     *    ALWAYS runs -- the real filter against dbg_flag lives further downstream, inside
     *    mtLoggingFunctionsWrapper (shared/src/debug_op.c), AFTER that allocation already happened.
     *    Without the throttle, a burst of malformed connections would heap-allocate a string per
     *    event on a RESTinio I/O thread regardless of whether remoted.debug is even enabled. Two
     *    separate throttle instances (not one shared) so a storm of one kind (e.g. parser errors)
     *    can't suppress the other (e.g. write-to-closed-socket warnings) from ever getting its own
     *    "first occurrence" report.
     *
     * One accepted limitation: LOGFN_* captures __FILE__/__LINE__ at the call site, so every
     * RESTinio line is attributed to this adapter rather than to RESTinio's own source location.
     * RESTinio exposes no source location, and the message text is self-identifying.
     */
    class WazuhRestinioLogger final
    {
    public:
        // Stripped at compile time (see note 2 above). Signature matches null_logger_t's.
        template<typename Message_Builder>
        constexpr void trace(Message_Builder&&) const noexcept
        {
        }

        template<typename Message_Builder>
        constexpr void info(Message_Builder&&) const noexcept
        {
        }

        // Non-const to match ostream_logger_t (RESTinio invokes these on a non-const reference), so
        // the throttles need no `mutable`.
        template<typename Message_Builder>
        void warn(Message_Builder&& builder)
        {
            logThrottled(m_warnThrottle, std::forward<Message_Builder>(builder));
        }

        template<typename Message_Builder>
        void error(Message_Builder&& builder)
        {
            logThrottled(m_errorThrottle, std::forward<Message_Builder>(builder));
        }

    private:
        template<typename Message_Builder>
        void logThrottled(remoted::common::LogThrottle& throttle, Message_Builder&& builder)
        {
            if (const auto decision = throttle.record())
            {
                const auto message = builder();
                LOGFN_DEBUG1(restinioLogFn(),
                             "%s (%llu occurrence(s) %s)",
                             message.c_str(),
                             static_cast<unsigned long long>(decision.total),
                             decision.period().c_str());
            }
        }

        remoted::common::LogThrottle m_warnThrottle;
        remoted::common::LogThrottle m_errorThrottle;
    };

    /**
     * @brief The two handshake-guard events worth a line (see guardedTlsSocket.hpp), as
     *        HandshakeGuardPolicy hooks.
     *
     * WARN, unlike RESTinio's own per-connection diagnostics above: a handshake that never completes
     * within the read timeout, or one address holding many at once, is what the slot-exhaustion
     * attack of issue #6883 looks like -- an honest agent finishes its handshake in milliseconds, and
     * a load balancer's TCP health check closes rather than stalls. Throttled like every per-connection
     * line, one per window carrying the count, so an attack costs one line, not one per socket.
     * Function-local throttles: the hooks are plain function pointers, shared by every server run.
     */
    void logHandshakeRefused(const std::string& peer)
    {
        static remoted::common::LogThrottle throttle;
        if (const auto refused = throttle.record())
        {
            LOGFN_WARN(logFn(),
                       "Refused %llu connection(s) %s: too many TLS handshakes in progress from one "
                       "address (last one: %s). See 'remoted.max_handshakes_per_source'.",
                       static_cast<unsigned long long>(refused.total),
                       refused.period().c_str(),
                       peer.c_str());
        }
    }

    void logConnectionEvicted(const std::string& peer)
    {
        static remoted::common::LogThrottle throttle;
        if (const auto evicted = throttle.record())
        {
            LOGFN_WARN(logFn(),
                       "Closed %llu connection(s) %s that had not authenticated for over a second, to make "
                       "room for new ones (last one: %s). See 'remoted.max_parallel_connections' and "
                       "'remoted.max_handshakes_per_source'.",
                       static_cast<unsigned long long>(evicted.total),
                       evicted.period().c_str(),
                       peer.empty() ? "unknown" : peer.c_str());
        }
    }

    void logHandshakeTimedOut(const std::string& peer)
    {
        static remoted::common::LogThrottle throttle;
        if (const auto expired = throttle.record())
        {
            LOGFN_WARN(logFn(),
                       "Closed %llu connection(s) %s that did not complete the TLS handshake in time "
                       "(last one: %s). See 'remoted.http_read_timeout'.",
                       static_cast<unsigned long long>(expired.total),
                       expired.period().c_str(),
                       peer.empty() ? "unknown" : peer.c_str());
        }
    }

    // Enable RESTinio's connection-count limiter so max_parallel_connections() is honored
    // (the default noop limiter turns that setter into a compile-time error).
    /**
     * @brief The set of connections rejected by ClientVerificationMode::Full.
     *
     * WHY THIS EXISTS INSTEAD OF A TLS VERIFY CALLBACK. The address to compare against the
     * certificate is a property of the SOCKET, and inside OpenSSL's verify callback the socket is
     * not reachable: asio wires the SSL object onto a BIO pair and never calls SSL_set_fd, so
     * SSL_get_fd() returns -1 and getpeername() can never be reached. An earlier implementation
     * did exactly that and therefore rejected every certificate, in every topology -- the option
     * was unusable. Nothing about that is fixable from within the callback.
     *
     * What IS reachable is RESTinio's connection-state listener, which fires once per accepted
     * connection carrying BOTH the peer endpoint (from asio, the same source HttpRequest::remoteIp
     * uses) and the connection's SSL object (via tls_accessor_t). The comparison is done there and
     * the verdict recorded here, keyed by connection id; the request path then refuses every
     * request arriving on a rejected connection.
     *
     * Only FAILURES are stored, so in a healthy deployment this stays empty: entries appear only
     * for connections that are about to be refused anyway, and are erased when they close.
     *
     * NO RACE WITH THE FIRST REQUEST, and this is load-bearing: RESTinio notifies the listener and
     * only then calls wait_for_http_message() -- both in the same handshake-success callback (see
     * connection_t::init() in restinio/impl/connection.hpp). The verdict is therefore recorded
     * before any byte of a request can be read from that connection.
     *
     * Keys are RESTinio connection ids, distinct for every connection of a server run because the
     * connection factory below takes them from an atomic source (RESTinio's own could give two
     * connections the same one): a stale entry can never refuse a different connection.
     */
    class RejectedConnections
    {
    public:
        void reject(restinio::connection_id_t id)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_ids.insert(id);
        }

        void forget(restinio::connection_id_t id)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_ids.erase(id);
        }

        bool contains(restinio::connection_id_t id) const
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            return m_ids.count(id) != 0;
        }

    private:
        mutable std::mutex m_mutex;
        std::unordered_set<restinio::connection_id_t> m_ids;
    };

    /**
     * @brief Applies ClientVerificationMode::Full's address check once per accepted connection.
     *
     * The chain of trust has already been validated by OpenSSL at this point (verify_peer plus
     * verify_fail_if_no_peer_cert), so a connection that gets here presented a certificate signed
     * by the configured CA. What this adds is the extra requirement of the Full mode: the address
     * the peer actually connected from must appear among the certificate's subjectAltName entries.
     *
     * NOTE ON WHAT THIS AUTHENTICATES: the peer is whoever OPENED the connection. On a direct
     * agent-to-manager connection that is the agent. Behind a TLS-terminating reverse proxy or
     * load balancer it is the proxy, because the agent's TLS session ends there -- so in that
     * topology this check validates the proxy's address, not any agent's.
     */
    class FullModeListener
    {
    public:
        /**
         * @param rejected Where failing connections are recorded. A NULL pointer disables the
         *                 whole check, which is how the other two verification modes behave:
         *                 RESTinio needs an instance whenever the traits name a listener type
         *                 (it throws otherwise), so the listener is always installed and this is
         *                 what makes it inert.
         * @param ledger   Where every connection of the listener is counted (handshakeLedger.hpp), in
         *                 EVERY verification mode -- unlike the peer-address check, which only runs
         *                 in Full. Shared with the server so diagnostics() can read it.
         */
        explicit FullModeListener(std::shared_ptr<RejectedConnections> rejected = nullptr,
                                  std::shared_ptr<remoted::http::HandshakeLedger> ledger = nullptr)
            : m_rejected {std::move(rejected)}
            , m_ledger {std::move(ledger)}
        {
        }

        void state_changed(const restinio::connection_state::notice_t& notice) noexcept
        {
            // Only the CLOSE is counted here, before the Full-mode gate below: a connection rejected
            // by that check still holds one of max_parallel_connections' slots until it closes. The
            // OPEN is counted by the handshake guard, when the handshake starts: RESTinio's accepted
            // notice arrives only after a successful handshake, while its closed notice also follows
            // a failed one -- counting the pair against each other underflowed on every failed
            // handshake and never saw a stalled one (issue #6883).
            if (m_ledger && std::holds_alternative<restinio::connection_state::closed_t>(notice.cause()))
            {
                m_ledger->closed(notice.connection_id());
            }

            if (!m_rejected)
            {
                return;
            }

            try
            {
                std::visit(Visitor {*this, notice}, notice.cause());
            }
            catch (...)
            {
                // state_changed is noexcept by contract. A check that did not complete is not a
                // check that passed: the connection is refused like one whose certificate does not
                // match. Nothing to do for a close -- ids are never reused, so an entry left behind
                // refuses no one.
                if (std::holds_alternative<restinio::connection_state::accepted_t>(notice.cause()))
                {
                    rejectUnchecked(notice.connection_id());
                }
            }
        }

    private:
        struct Visitor
        {
            FullModeListener& listener;
            const restinio::connection_state::notice_t& notice;

            void operator()(const restinio::connection_state::accepted_t& cause) const
            {
                cause.try_inspect_tls([this](const restinio::connection_state::tls_accessor_t& tls)
                                      { listener.checkPeerAddress(notice, tls); });
            }

            void operator()(const restinio::connection_state::closed_t&) const
            {
                listener.m_rejected->forget(notice.connection_id());
            }

            void operator()(const restinio::connection_state::upgraded_to_websocket_t&) const {}
        };

        void rejectUnchecked(restinio::connection_id_t id) noexcept
        {
            try
            {
                m_rejected->reject(id);
                if (const auto failed = checkFailureThrottle().record())
                {
                    LOGFN_WARN(logFn(),
                               "verification_mode=full rejected %llu connection(s) %s: the client "
                               "certificate could not be checked against the peer address.",
                               static_cast<unsigned long long>(failed.total),
                               failed.period().c_str());
                }
            }
            catch (...) // NOLINT(bugprone-empty-catch) -- nothing left to try, and noexcept by contract
            {
            }
        }

        static remoted::common::LogThrottle& checkFailureThrottle()
        {
            static remoted::common::LogThrottle instance;
            return instance;
        }

        void checkPeerAddress(const restinio::connection_state::notice_t& notice,
                              const restinio::connection_state::tls_accessor_t& tls)
        {
            const auto peerIp = notice.remote_endpoint().address().to_string();

            // Owning handle: SSL_get1_peer_certificate() bumps the reference count.
            std::unique_ptr<X509, decltype(&X509_free)> peerCertificate {SSL_get1_peer_certificate(tls.native_handle()),
                                                                         &X509_free};

            if (remoted::http::certificateMatchesPeerIp(peerCertificate.get(), peerIp))
            {
                return;
            }

            m_rejected->reject(notice.connection_id());

            // Throttled: a misconfigured fleet would otherwise log once per connection attempt.
            if (const auto rejected = rejectThrottle().record())
            {
                LOGFN_WARN(logFn(),
                           "verification_mode=full rejected %llu connection(s) %s: the client "
                           "certificate does not list the address the peer connected from (last one: %s). "
                           "Behind a TLS-terminating proxy the peer is the proxy, not the agent.",
                           static_cast<unsigned long long>(rejected.total),
                           rejected.period().c_str(),
                           peerIp.c_str());
            }
        }

        // Function-local rather than a member: RESTinio copies the listener around, and the point
        // of throttling is one line per window for the whole server, not per copy.
        static remoted::common::LogThrottle& rejectThrottle()
        {
            static remoted::common::LogThrottle instance;
            return instance;
        }

        std::shared_ptr<RejectedConnections> m_rejected;
        std::shared_ptr<remoted::http::HandshakeLedger> m_ledger;
    };

    // restinio::tls_traits_t with GuardedTlsSocket in place of tls_socket_t (same strand): RESTinio
    // runs the TLS handshake with no timer, and that socket is what adds one (guardedTlsSocket.hpp).
    struct ServerTraits
        : public restinio::traits_t<restinio::asio_timer_manager_t,
                                    WazuhRestinioLogger,
                                    Router,
                                    restinio::asio_ns::strand<restinio::default_asio_executor>,
                                    remoted::http::GuardedTlsSocket>
    {
        static constexpr bool use_connection_count_limiter = true;

        // Fires once per accepted connection with the peer endpoint AND the connection's SSL
        // object, which is the only place both are available together -- see FullModeListener.
        // Declared unconditionally (the type is part of the traits, so it cannot depend on
        // runtime configuration); the listener itself is only installed when the configured mode
        // is Full, and RESTinio skips the notification entirely when none is set.
        using connection_state_listener_t = FullModeListener;
    };
} // namespace

namespace restinio::impl
{
    /**
     * @brief RESTinio's connection factory for ServerTraits, with ids that are distinct per server run.
     *
     * RESTinio's own factory (restinio/impl/connection.hpp) numbers connections with a plain
     * post-increment, called on the acceptor's executor -- the io_context, not a strand. With more than
     * one I/O thread two connections created at the same moment can get the same id, and everything
     * keyed by it (the handshake ledger, the connection level, the verification_mode=full verdicts)
     * goes wrong: the ledger leaked a handshake slot of the address for good. This is RESTinio
     * 0.7.10's factory with the ids taken from an atomic source instead, so the accepts stay concurrent.
     *
     * It must be declared before anything instantiates http_server_t<ServerTraits> (start() asserts it
     * is the one in use). Re-check it, with guardedTlsSocket.hpp's customization points, when RESTinio
     * is upgraded: a change to the primary template's constructor or create_new_connection() breaks
     * the build here.
     */
    template<>
    class connection_factory_t<ServerTraits>
    {
    public:
        using logger_t = ServerTraits::logger_t;
        using stream_socket_t = ServerTraits::stream_socket_t;
        using lifetime_monitor_t = connection_count_limit_types<ServerTraits>::lifetime_monitor_t;

        /// Checked by start(): the build fails if RESTinio's primary template is used instead.
        static constexpr bool uniqueConnectionIds = true;

        connection_factory_t(connection_settings_handle_t<ServerTraits> connectionSettings,
                             std::unique_ptr<socket_options_setter_t> socketOptionsSetter)
            : m_connectionSettings {std::move(connectionSettings)}
            , m_socketOptionsSetter {std::move(socketOptionsSetter)}
        {
        }

        auto
        create_new_connection(stream_socket_t socket, endpoint_t remoteEndpoint, lifetime_monitor_t lifetimeMonitor)
        {
            {
                socket_options_t options {socket.lowest_layer()};
                (*m_socketOptionsSetter)(options);
            }

            return std::make_shared<connection_t<ServerTraits>>(m_ids.next(),
                                                                std::move(socket),
                                                                m_connectionSettings,
                                                                std::move(remoteEndpoint),
                                                                std::move(lifetimeMonitor));
        }

    private:
        remoted::http::ConnectionIdSource m_ids;
        connection_settings_handle_t<ServerTraits> m_connectionSettings;
        std::unique_ptr<socket_options_setter_t> m_socketOptionsSetter;
    };
} // namespace restinio::impl

namespace
{
    using ServerHandle = restinio::running_server_handle_t<ServerTraits>;

    // Map the neutral verb to a RESTinio method matcher.
    restinio::http_method_id_t toRestinioMethod(remoted::http::Method method)
    {
        switch (method)
        {
            case remoted::http::Method::Get: return restinio::http_method_get();
            case remoted::http::Method::Post: return restinio::http_method_post();
            case remoted::http::Method::Put: return restinio::http_method_put();
            case remoted::http::Method::Delete: return restinio::http_method_delete();
            case remoted::http::Method::Patch: return restinio::http_method_patch();
        }

        return restinio::http_method_get();
    }

    // Minimal reason-phrase table; unknown codes get a generic phrase.
    const char* reasonPhrase(int status)
    {
        switch (status)
        {
            case 200: return "OK";
            case 201: return "Created";
            case 202: return "Accepted";
            case 204: return "No Content";
            case 400: return "Bad Request";
            case 401: return "Unauthorized";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 413: return "Payload Too Large";
            case 429: return "Too Many Requests";
            case 500: return "Internal Server Error";
            case 503: return "Service Unavailable";
            default: return "Status";
        }
    }

    // The single 404 every unrouted target gets: no route matched, or the target is a variant
    // spelling (percent-encoded) of one that would have.
    template<typename Request>
    restinio::request_handling_status_t notFound(const Request& request)
    {
        return request->create_response(restinio::status_not_found())
            .append_header(restinio::http_field::content_type, "application/json")
            .set_body(R"({"error":"not_found"})")
            .connection_close()
            .done();
    }

    // TODO: Do we need to perform this transformation here? Or will the data already be in client.keys?
    std::string normalizeRemoteAddress(asio::ip::address address)
    {
        if (address.is_v6() && address.to_v6().is_v4_mapped())
        {
            address = asio::ip::make_address_v4(asio::ip::v4_mapped, address.to_v6());
        }

        return address.to_string();
    }

    // Bracket an IPv6 literal for URL-style display (RFC 3986); IPv4 and hostnames
    // pass through unchanged.
    std::string formatHostForDisplay(const std::string& address)
    {
        if (address.find(':') != std::string::npos)
        {
            return "[" + address + "]";
        }

        return address;
    }

    // Whether a bind address string is IPv6 -- parsed the same way RESTinio itself
    bool isIpv6Address(const std::string& address)
    {
        asio::error_code ec;
        const auto parsed = asio::ip::make_address(address, ec);
        return !ec && parsed.is_v6();
    }

    // Case-insensitive name match for the two headers the auth layer keys on.
    bool isAuthHeader(std::string_view name)
    {
        constexpr std::string_view kGuarded[] = {"authorization", "protocol-version"};
        for (const auto guarded : kGuarded)
        {
            if (name.size() != guarded.size())
            {
                continue;
            }
            bool equal = true;
            for (std::size_t i = 0; i < name.size() && equal; ++i)
            {
                equal = static_cast<char>(std::tolower(static_cast<unsigned char>(name[i]))) == guarded[i];
            }
            if (equal)
            {
                return true;
            }
        }
        return false;
    }

    // Build the neutral request view from a RESTinio request handle.
    remoted::http::HttpRequest makeHttpRequest(remoted::http::Method method, const restinio::request_handle_t& req)
    {
        remoted::http::HttpRequest request;
        request.method = method;
        // Raw request target (path + query, exactly as received): it is what the router matches
        // (global endpoint prefix included) and what AuthenticatedRequest carries, so it must not
        // be path-only or normalized.
        request.target = req->header().request_target();
        request.body = req->body();
        request.remoteIp = normalizeRemoteAddress(req->remote_endpoint().address());

        // HttpRequest::headers is a map, so a header sent twice would silently collapse to whichever
        // occurrence was seen first -- and for the two headers the auth layer keys on, "first wins"
        // is exactly the ambiguity a request-smuggling client aims for (RFC 9110 §5.3: a recipient
        // MUST NOT rely on the order of duplicated fields). Those two are therefore collected
        // case-insensitively and, when duplicated (identical or case-variant names), stored as an
        // EMPTY value under the first spelling seen: the auth layer already treats empty as "absent
        // or duplicated" and rejects. Accept-Encoding lines are joined into one list (RFC 9110 §5.3),
        // so a `zstd;q=0` on any of them withdraws the offer. Every other header keeps today's
        // first-wins behaviour.
        struct Guarded
        {
            std::string name;
            std::string value;
            int count {0};
        };
        std::vector<Guarded> guarded;
        std::optional<std::pair<std::string, std::string>> acceptEncoding; // first spelling, joined value
        req->header().for_each_field(
            [&request, &guarded, &acceptEncoding](const restinio::http_header_field_t& field)
            {
                if (remoted::http::detail::equalsIgnoreCase(field.name(), "accept-encoding"))
                {
                    if (acceptEncoding)
                    {
                        acceptEncoding->second += ", ";
                        acceptEncoding->second += field.value();
                    }
                    else
                    {
                        acceptEncoding.emplace(std::string {field.name()}, std::string {field.value()});
                    }
                    return;
                }
                if (!isAuthHeader(field.name()))
                {
                    request.headers.emplace(std::string {field.name()}, std::string {field.value()});
                    return;
                }
                for (auto& g : guarded)
                {
                    if (g.name.size() == field.name().size() &&
                        std::equal(g.name.begin(),
                                   g.name.end(),
                                   field.name().begin(),
                                   [](char a, char b)
                                   {
                                       return std::tolower(static_cast<unsigned char>(a)) ==
                                              std::tolower(static_cast<unsigned char>(b));
                                   }))
                    {
                        ++g.count;
                        return;
                    }
                }
                guarded.push_back(Guarded {std::string {field.name()}, std::string {field.value()}, 1});
            });
        for (auto& g : guarded)
        {
            request.headers.emplace(std::move(g.name), g.count == 1 ? std::move(g.value) : std::string {});
        }
        if (acceptEncoding)
        {
            request.headers.emplace(std::move(acceptEncoding->first), std::move(acceptEncoding->second));
        }

        return request;
    }

    // Pre-check cert/key readability so the failure names the offending FILE. Asio's own exception
    // for a missing PEM is an opaque OpenSSL error string ("no start line", "system library"), which
    // gave the operator no way to tell "cert missing" from "key missing" from "port in use" -- they
    // all surfaced as the same generic retry warning.
    void checkTlsFileReadable(const std::string& path, const char* what)
    {
        std::ifstream file {path};
        if (!file.is_open())
        {
            throw std::runtime_error("The configured TLS " + std::string {what} + " '" + path +
                                     "' is missing or unreadable");
        }
    }

    /// Below this many days to expiry the start-time/daily evaluation logs a WARN.
    static constexpr int EXPIRY_WARNING_DAYS {30};

    // Log (never fatal) what an evaluation of the served certificate found: OpenSSL serves an
    // expired leaf silently, and hands out whatever CA file is configured on GET /cacerts, so
    // without these lines only verifying agents would notice either problem. Same texts as the
    // historical start-time warning, plus the two CA-coherence outcomes. Called at start (before
    // listening) and on every TlsCertificateMonitor tick.
    //
    // What the bundle's PUBLICATION changed is deliberately NOT said here: it is not derivable
    // from `status` (an evaluation repeated every 24 h would repeat its own conclusion daily, which
    // is exactly what publishing through a drained mailbox fixed -- issue #39319, C21b, D20), and
    // it has to stay ordered against what the other consumers of that mailbox say. Every caller of
    // this function therefore pairs it with deliverAndPersistRecordEvents() (C26).
    void logCertificateStatus(const remoted::http::TlsCertificateSnapshot& status,
                              const std::string& leafPath,
                              const std::string& caPath)
    {
        if (status.expiryDays.has_value())
        {
            if (*status.expiryDays < 0)
            {
                LOGFN_ERROR(logFn(),
                            "The TLS certificate '%s' has expired; agents that verify the manager certificate will "
                            "reject the connection until it is renewed.",
                            leafPath.c_str());
            }
            else if (*status.expiryDays < EXPIRY_WARNING_DAYS)
            {
                LOGFN_WARN(logFn(),
                           "The TLS certificate '%s' expires in %d day(s); renew it to avoid an outage for agents "
                           "that verify the manager certificate.",
                           leafPath.c_str(),
                           *status.expiryDays);
            }
        }

        if (status.caReadFailure.has_value())
        {
            // A failed read is a window, not a decision (issue #39318): what the source served last is
            // what it keeps serving, and the operator hears the exact cause rather than "unreadable".
            const auto cause = remoted::http::describeReadFailure(*status.caReadFailure,
                                                                  remoted::http::CaCertificateSource::kMaxBytes);
            if (status.caMatchesLeaf.has_value())
            {
                LOGFN_WARN(logFn(),
                           "CA certificate '%s' %s (%llu consecutive failed read(s)); GET /cacerts keeps serving the "
                           "last bundle read from it until the file is readable again.",
                           caPath.c_str(),
                           cause.c_str(),
                           static_cast<unsigned long long>(status.caReadFailure->consecutive));
            }
            else
            {
                LOGFN_WARN(logFn(),
                           "CA certificate '%s' %s; GET /cacerts will answer 404 until it is restored.",
                           caPath.c_str(),
                           cause.c_str());
            }
        }
        else if (!status.caMatchesLeaf.has_value())
        {
            LOGFN_WARN(logFn(),
                       "CA certificate '%s' carries no certificate; GET /cacerts will answer 404 until it is restored.",
                       caPath.c_str());
        }

        if (status.caMatchesLeaf.has_value() && !*status.caMatchesLeaf)
        {
            LOGFN_ERROR(logFn(),
                        "The served certificate '%s' does not chain to the configured CA '%s' (subjects: CA '%s', "
                        "certificate '%s'); GET /cacerts will answer 503 and agents cannot bootstrap trust from "
                        "this manager until the CA and the certificate match. A CA that merely signs the "
                        "certificate is not enough: it must be the self-signed anchor the certificate's own chain "
                        "ends at, still within its validity window and marked CA:TRUE.",
                        leafPath.c_str(),
                        caPath.c_str(),
                        status.caSubjects.c_str(),
                        status.leafSubject.c_str());
        }

        // Both verdicts are chain validations since C33, and neither subsumes the other: this one
        // (chainValidates(), X509_V_FLAG_PARTIAL_CHAIN) adds the server purpose, while the one behind
        // caMatchesLeaf (ca_bundle, OpenSSL's default flags) demands a self-signed anchor. So they can
        // still disagree in both directions, and each disagreement is worth its own line --
        // information, never the decision.
        if (status.caMatchesLeaf == true && status.chainValid == false)
        {
            LOGFN_WARN(logFn(),
                       "The served certificate '%s' chains to the configured CA '%s', but validating it as a SERVER "
                       "certificate fails (%s); a verifying agent that pins this CA will reject the handshake -- "
                       "check the certificate's extended key usage, its validity dates and the CA constraints of the "
                       "certificates involved.",
                       leafPath.c_str(),
                       caPath.c_str(),
                       status.chainError.c_str());
        }
        else if (status.caMatchesLeaf == false && status.chainValid == true)
        {
            LOGFN_INFO(logFn(),
                       "The served certificate '%s' validates through the configured CA '%s' only because a "
                       "certificate of it is treated as a trust anchor without being self-signed; GET /cacerts "
                       "refuses it all the same, because an agent's own OpenSSL will not do that -- the bundle must "
                       "carry the self-signed root the certificate chains to.",
                       leafPath.c_str(),
                       caPath.c_str());
        }
    }

    // What building the TLS context yields besides the context itself: the leaf the context will
    // serve (retained with its own reference, so the certificate monitor can re-evaluate it for
    // the listener's lifetime) and the start-time evaluation, already logged.
    struct TlsSetup
    {
        asio::ssl::context context;
        remoted::http::X509Ptr leaf;
        remoted::http::TlsCertificateSnapshot initialStatus;
        std::shared_ptr<remoted::http::CaCertificateSource> caSource; ///< The one reader of the CA file, from here on.
        /// The bundle's publication record, read once here and written by whoever drains the
        /// mailbox. Null when no record path is configured (the record is optional by design: it
        /// decides what is LOGGED, never what is served).
        std::shared_ptr<remoted::http::CaPublicationRecord> record;
        /// The mailbox created WITH that source, so a stop()/start() gets a new one and nothing a
        /// previous listener already said can suppress a new source's events (C21b).
        std::shared_ptr<remoted::http::CaRecordEventMailbox> mailbox;
    };

    // The certificate the context serves, with a reference of our own (SSL_CTX_get0_certificate
    // is borrowed). Null when the context has none, which use_certificate_chain_file() rules out.
    remoted::http::X509Ptr retainServedCertificate(asio::ssl::context& context)
    {
        X509* certificate = SSL_CTX_get0_certificate(context.native_handle());
        if (certificate != nullptr && X509_up_ref(certificate) != 1)
        {
            return nullptr;
        }
        return remoted::http::X509Ptr {certificate};
    }

    // The listener's context up to its certificate and private key: everything both the start
    // (createTlsContext()) and the configuration test (validateTlsMaterial()) load, through one code
    // path so that `-t` refuses exactly the files the start would.
    asio::ssl::context makeServerTlsContext(const remoted::http::HttpServerConfig& config)
    {
        checkTlsFileReadable(config.certificatePath, "certificate");
        checkTlsFileReadable(config.privateKeyPath, "private key");

        asio::ssl::context context {asio::ssl::context::tls_server};

        context.set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 |
                            asio::ssl::context::no_sslv3);

        // Require TLS 1.3 as the minimum protocol version.
        if (SSL_CTX_set_min_proto_version(context.native_handle(), TLS1_3_VERSION) != 1)
        {
            throw std::runtime_error("Unable to configure TLS 1.3 as the minimum protocol version");
        }

        if (!config.ciphers.empty() && SSL_CTX_set_ciphersuites(context.native_handle(), config.ciphers.c_str()) != 1)
        {
            throw std::runtime_error("Unable to configure the requested TLS 1.3 ciphersuite list");
        }

        // The schema admits only names OpenSSL 3.5 and later knows; this also refuses one the library in use
        // does not support, at -t as at the start, instead of a listener that never negotiates it.
        if (!config.groups.empty() && SSL_CTX_set1_groups_list(context.native_handle(), config.groups.c_str()) != 1)
        {
            throw std::runtime_error("Unable to configure the requested TLS key exchange groups '" + config.groups +
                                     "'");
        }

        // Each failure names its file, as loadClientCaFile() does: asio's own message names only the
        // OpenSSL call ("use_certificate_chain_file: no start line").
        try
        {
            context.use_certificate_chain_file(config.certificatePath);
        }
        catch (const std::system_error& e)
        {
            throw std::runtime_error("The configured TLS certificate '" + config.certificatePath +
                                     "' cannot be loaded (" + e.what() + ")");
        }
        try
        {
            context.use_private_key_file(config.privateKeyPath, asio::ssl::context::pem);
        }
        catch (const std::system_error& e)
        {
            throw std::runtime_error("The configured TLS private key '" + config.privateKeyPath +
                                     "' cannot be loaded (" + e.what() + ")");
        }

        return context;
    }

    // The CA that verifies agent client certificates, loaded only in the modes that use it. A file
    // holding no certificate (a private key, a text file) is refused here with its path named.
    void loadClientCaFile(asio::ssl::context& context, const remoted::http::HttpServerConfig& config)
    {
        try
        {
            context.load_verify_file(config.caPath);
        }
        catch (const std::system_error& e)
        {
            throw std::runtime_error("The configured TLS CA '" + config.caPath +
                                     "' holds no certificate the listener can load (" + e.what() + ")");
        }
    }

    TlsSetup createTlsContext(const remoted::http::HttpServerConfig& config)
    {
        auto context = makeServerTlsContext(config);

        // Start-time evaluation of the leaf just loaded, against the CA file as it is on disk right
        // now: expiry (the historical warning) and whether that CA signs it (GET /cacerts must not
        // hand out a CA agents cannot chain this listener to). Logged here, BEFORE the listener
        // accepts anything, so the status the routes read is never "not evaluated yet".
        // The same CaCertificateSource GET /cacerts will answer from, built here so that the start-time
        // verdict and every later one come out of one reader (bounded, failure-aware) rather than two
        // code paths that could drift apart (issue #39318). The leaf pointer it keeps stays valid when
        // the X509Ptr is moved into the server below.
        auto leaf = retainServedCertificate(context);

        // The publication record is read HERE, once, before the source exists: it is the only file
        // I/O the record path ever costs a caller, and doing it here is what keeps it out of the
        // mutex every request takes (C22). An empty path disables the record altogether.
        std::shared_ptr<remoted::http::CaPublicationRecord> record;
        remoted::http::LoadOutcome recordOutcome;
        if (!config.caPublicationRecordPath.empty())
        {
            // The record's own directory, mode 0750, created by the daemon at start: it lives under
            // var/run/ (which the service owns), so no packaging change is needed, and a directory
            // exclusive to the record is what lets a write failure be exercised without touching
            // the pidfiles of every other daemon (C25). Best-effort: if it cannot be created, the
            // first write fails with the real cause and says so.
            (void)remoted::http::ensureRecordDirectory(config.caPublicationRecordPath);
            record = std::make_shared<remoted::http::CaPublicationRecord>(config.caPublicationRecordPath);
            recordOutcome = record->load(config.caCertificatePath);

            switch (recordOutcome.status)
            {
                case remoted::http::LoadOutcome::Status::unreadable:
                case remoted::http::LoadOutcome::Status::malformed:
                    // Said exactly once, here: from this point the record is treated as absent, and
                    // the first read of the bundle deliberately stays silent about "never
                    // published" and "changed outside the tool" -- neither can be concluded from a
                    // record we could not read (C23).
                    LOGFN_WARN(logFn(),
                               "The CA bundle publication record '%s' is %s; it is treated as absent, so this start "
                               "will not say whether the bundle '%s' was published before, and the record is rewritten "
                               "from what the file says now.",
                               config.caPublicationRecordPath.c_str(),
                               recordOutcome.status == remoted::http::LoadOutcome::Status::unreadable ? "unreadable"
                                                                                                      : "malformed",
                               config.caCertificatePath.c_str());
                    break;

                case remoted::http::LoadOutcome::Status::foreign_path:
                    if (recordOutcome.error != 0)
                    {
                        // Fail-closed: the record's path resolves to the bundle itself. Nothing is
                        // written, ever, on this configuration -- the one file this feature must
                        // never modify is that one (RF-8, CA-19, C23).
                        LOGFN_ERROR(logFn(),
                                    "The configured CA bundle publication record '%s' IS the CA bundle '%s' (or an "
                                    "alias of it); the record is disabled rather than written over the bundle -- "
                                    "point 'remoted' at a path of its own under var/run/.",
                                    config.caPublicationRecordPath.c_str(),
                                    config.caCertificatePath.c_str());

                        // Dropped, not merely refused per call: with no record the source keeps
                        // announcing what the bundle says (the events still come out) and nothing
                        // ever attempts a write on this path (RF-8, CA-19).
                        record.reset();
                    }
                    else
                    {
                        LOGFN_WARN(logFn(),
                                   "The CA bundle publication record '%s' describes another bundle; it is treated as "
                                   "absent, so no publication is attributed to '%s' that it does not carry.",
                                   config.caPublicationRecordPath.c_str(),
                                   config.caCertificatePath.c_str());
                    }
                    break;

                case remoted::http::LoadOutcome::Status::ok:
                case remoted::http::LoadOutcome::Status::absent: break;
            }
        }

        auto mailbox = std::make_shared<remoted::http::CaRecordEventMailbox>();
        auto caSource = std::make_shared<remoted::http::CaCertificateSource>(config.caCertificatePath,
                                                                             leaf.get(),
                                                                             remoted::http::readFileBounded,
                                                                             std::chrono::steady_clock::now,
                                                                             std::move(recordOutcome),
                                                                             record,
                                                                             mailbox);
        const auto initialStatus = remoted::http::statusFrom(leaf.get(), caSource->snapshot());
        logCertificateStatus(initialStatus, config.certificatePath, config.caCertificatePath);
        // Then the publication events, in the mailbox's own order, with the flush between the two
        // deliveries: the write is outside every lock, this start-time flush is what makes a fresh
        // node's "unpublished" line the only one it ever gets (CA-14), and a record this very flush
        // could not write is said now rather than a day from now (C26).
        remoted::http::deliverAndPersistRecordEvents(*caSource, *mailbox, &emitCaRecordLine);

        // Deliberately NOT part of logCertificateStatus(), which also runs on every monitor tick.
        // The CA is re-read each tick because it can be rotated under a running listener; the leaf
        // is the one loaded into this SSL_CTX and cannot change until the next start(), so its SANs
        // are evaluated exactly once here. Putting this in the shared function would repeat an
        // identical line daily for a condition that cannot have changed.
        if (!remoted::http::leafHasUsableSan(leaf.get()))
        {
            LOGFN_WARN(logFn(),
                       "The TLS certificate '%s' carries no subjectAltName entry an agent could dial (no DNS or IP "
                       "name beyond loopback and this host's own name); no agent can verify this manager with "
                       "<verification_mode>full</verification_mode>, whatever address it connects to. Reissue it with "
                       "every address agents actually use -- including the cluster VIP, each node's address and any "
                       "NAT address -- among its SANs.",
                       config.certificatePath.c_str());
        }

        if (SSL_CTX_check_private_key(context.native_handle()) != 1)
        {
            throw std::runtime_error("The configured TLS private key does not match the certificate");
        }

        // Client-certificate verification (mTLS): the presented client certificate is
        // validated against the configured CA. Note this authenticates whoever OPENS the
        // connection -- which behind a terminating proxy is the proxy, not the agent.
        // Both Certificate and Full validate the presented client certificate against the CA.
        // Full adds the peer-address check, which cannot live in a verify callback (the socket is
        // not reachable from there) and is applied per connection by FullModeListener instead.
        //
        // NOTE ON WHAT THIS AUTHENTICATES: whoever OPENS the connection. Behind a TLS-terminating
        // proxy that is the proxy, never the agent, whichever of the two modes is configured.
        if (config.verificationMode != remoted::http::ClientVerificationMode::None)
        {
            loadClientCaFile(context, config);
            context.set_verify_mode(asio::ssl::verify_peer | asio::ssl::verify_fail_if_no_peer_cert);

            // Mandatory once client certificates are requested. OpenSSL refuses to resume a
            // session whose peer presented a certificate unless the server has declared a session
            // id context, and it refuses it FATALLY: the resumed handshake is aborted with an
            // 'internal error' alert instead of falling back to a full handshake.
            //
            // That is not an edge case behind a load balancer -- proxies resume by default
            // (NGINX's proxy_ssl_session_reuse, HAProxy unless told otherwise), so without this
            // every connection the proxy opens after the first one fails, and the agents behind
            // it see intermittent 502s that come and go with the proxy's connection pool.
            //
            // The value only has to be stable and unique to this listener; it is never sent on
            // the wire, it is compared against the one stored with the cached session.
            static constexpr std::string_view SESSION_ID_CONTEXT {"wazuh-remoted-https"};
            if (SSL_CTX_set_session_id_context(context.native_handle(),
                                               reinterpret_cast<const unsigned char*>(SESSION_ID_CONTEXT.data()),
                                               static_cast<unsigned int>(SESSION_ID_CONTEXT.size())) != 1)
            {
                throw std::runtime_error("Unable to configure the TLS session id context");
            }
        }

        return TlsSetup {std::move(context),
                         std::move(leaf),
                         initialStatus,
                         std::move(caSource),
                         std::move(record),
                         std::move(mailbox)};
    }

    /**
     * @brief The single owner of a request's payload buffer + its byte reservation.
     *
     * Holds the one physical copy of the request (body/target/headers, owned) plus
     * the in-flight byte reservation. Handed to handlers via a shared_ptr; the
     * neutral HttpRequest and the authenticated Payload are views/aliases onto it.
     * The instant the last owner drops it, the buffer is freed and the byte budget
     * is restored -- which is how a handler releases the payload early (drop the
     * request shared_ptr, or call Payload::release()) while the responder lives on.
     * The responder does NOT co-own it, so it is freed independently of the reply.
     */
    struct RequestContext
    {
        remoted::http::HttpRequest request;
        remoted::http::InFlightBudget::Reservation reservation;
    };

    using ResponseBuilder = restinio::response_builder_t<restinio::restinio_controlled_output_t>;

    /**
     * @brief Deferred responder that owns a pre-created RESTinio response builder.
     *
     * The builder is created up-front from the request: create_response() moves the
     * connection out of the request, so the RESTinio request handle -- and its body
     * buffer -- can be dropped immediately (before any handler runs), leaving no
     * second copy of the payload alive. The builder references nothing in the
     * request, so send() can complete the response later from any thread (RESTinio
     * marshals the write onto the connection's strand). send() is thread-safe and
     * only the first call takes effect.
     */
    class RestinioResponder final : public remoted::http::IHttpResponder
    {
    public:
        explicit RestinioResponder(const restinio::request_handle_t& request)
            : m_builder {request->create_response(restinio::status_ok())}
        {
        }

        void send(remoted::http::HttpResponse response) override
        {
            if (m_answered.test_and_set())
            {
                return; // Response already delivered; ignore extra calls.
            }

            m_builder.header().status_line(restinio::http_status_line_t {
                restinio::http_status_code_t {static_cast<std::uint16_t>(response.status)},
                reasonPhrase(response.status)});

            m_builder.append_header(restinio::http_field::server, "wazuh-manager-remoted");
            m_builder.append_header_date_field();

            for (const auto& [name, value] : response.headers)
            {
                m_builder.append_header(name, value);
            }

            m_builder.set_body(std::move(response.body));
            m_builder.done();
        }

    private:
        ResponseBuilder m_builder;
        std::atomic_flag m_answered = ATOMIC_FLAG_INIT;
    };

    /**
     * @brief Responder for a HEAD request: the status line and headers of the answer, never its body.
     *
     * A response to HEAD carries no content, and its Content-Length states what the same request
     * would have been answered with as a GET. RESTinio's default builder derives that header from
     * the body it writes, so this one uses the builder that leaves the length to the caller.
     */
    class RestinioHeadResponder final : public remoted::http::IHttpResponder
    {
    public:
        explicit RestinioHeadResponder(const restinio::request_handle_t& request)
            : m_builder {request->create_response<restinio::user_controlled_output_t>(restinio::status_ok())}
        {
        }

        void send(remoted::http::HttpResponse response) override
        {
            if (m_answered.test_and_set())
            {
                return; // Response already delivered; ignore extra calls.
            }

            m_builder.header().status_line(restinio::http_status_line_t {
                restinio::http_status_code_t {static_cast<std::uint16_t>(response.status)},
                reasonPhrase(response.status)});

            m_builder.append_header(restinio::http_field::server, "wazuh-manager-remoted");
            m_builder.append_header_date_field();

            for (const auto& [name, value] : response.headers)
            {
                m_builder.append_header(name, value);
            }

            m_builder.set_content_length(response.body.size());
            m_builder.done();
        }

    private:
        restinio::response_builder_t<restinio::user_controlled_output_t> m_builder;
        std::atomic_flag m_answered = ATOMIC_FLAG_INIT;
    };

    struct Route
    {
        remoted::http::Method method;
        std::string path;
        remoted::http::RouteHandler handler;
        bool countAgainstBudget {true}; ///< When false, exempt from the in-flight byte budget (never 503'd).
        remoted::http::ResponseMode mode {remoted::http::ResponseMode::Buffered};
    };

    using ChunkedBuilder = restinio::response_builder_t<restinio::chunked_output_t>;

    /**
     * @brief Reports an aborted streamed transfer, throttled, at WARN.
     *
     * WARN rather than ERROR: an aborted transfer is a peer going away or a transient I/O problem,
     * not the manager being broken (this module reserves ERROR for that). Throttled for the same
     * reason as the byte-budget rejection above: the volume is client-driven, so one line per
     * aborted transfer would let a peer failing in a loop flood wazuh-manager.log.
     *
     * @param reason Exception text; passed as an ARGUMENT, never as the format string.
     */
    void warnStreamAborted(const char* reason)
    {
        static remoted::common::LogThrottle throttle;

        if (const auto aborted = throttle.record())
        {
            LOGFN_WARN(logFn(),
                       "Aborted %llu streamed response(s) %s. No terminating chunk is sent, so the "
                       "peer sees a truncated body and retries. Last reason: %s",
                       static_cast<unsigned long long>(aborted.total),
                       aborted.period().c_str(),
                       reason);
        }
    }

    /**
     * @brief Drives a chunked transfer: read a chunk on a worker, write it, repeat.
     *
     * The alternation is the whole point. read() blocks on disk, so it must not run on an I/O
     * thread; the write completion fires ON the connection's strand, so it must not read. Bouncing
     * between the two keeps exactly one chunk resident and holds a worker slot only for the
     * duration of a single read, rather than for the whole transfer.
     *
     * Lifetime: each step keeps the pump alive by capturing a shared_ptr into the callback it
     * hands off, so the object lives exactly as long as the transfer. RESTinio guarantees the
     * write callback always fires -- with an error if the connection died before the write could
     * run (see response_coordinator's cleanup and write_response_parts_impl) -- so the chain
     * always terminates and the source's descriptor is always released.
     *
     * The one exception is a server stop: a flush queued on the connection after its io_context
     * stopped is never called, and the connection owns that callback while the builder here owns
     * the connection -- a cycle nothing breaks. StreamRegistry::abortAll() breaks it by dropping
     * the builder once no thread can run the pump any more.
     */
    class StreamPump final : public std::enable_shared_from_this<StreamPump>
    {
    public:
        StreamPump(ChunkedBuilder builder,
                   std::shared_ptr<remoted::http::IByteSource> source,
                   std::size_t chunkSize,
                   asio::thread_pool& pool)
            : m_builder {std::move(builder)}
            , m_source {std::move(source)}
            , m_chunkSize {chunkSize}
            , m_pool {&pool}
        {
        }

        /// Kick the transfer off on a worker thread.
        void start()
        {
            schedule();
        }

        /// Release the connection and the source of a transfer the server stopped under. Only
        /// called once the io_context threads and the worker pool are drained, so nothing else can
        /// be touching this pump.
        void abort()
        {
            m_builder.reset();
            m_source.reset();
        }

    private:
        void schedule()
        {
            asio::post(*m_pool, [self = shared_from_this()]() { self->pumpOnce(); });
        }

        void pumpOnce()
        {
            if (!m_builder || !m_source)
            {
                return; // aborted by a server stop
            }

            std::string chunk;

            try
            {
                chunk.resize(m_chunkSize);
                const auto bytesRead = m_source->read(chunk.data(), m_chunkSize);

                if (bytesRead == 0)
                {
                    // End of stream: done() emits the terminating zero-length chunk, which is what
                    // tells the peer the body is COMPLETE. Reaching it is the only way a transfer
                    // is allowed to look successful.
                    m_builder->done();
                    return;
                }

                chunk.resize(bytesRead);
            }
            catch (const std::exception& e)
            {
                // Deliberately no done(): dropping the builder leaves the chunked body without its
                // terminator, so the peer sees a truncated transfer and retries. Emitting the
                // terminator here would hand it a short file that looks complete.
                warnStreamAborted(e.what());
                return;
            }
            catch (...)
            {
                warnStreamAborted("non-standard exception while reading the resource");
                return;
            }

            try
            {
                m_builder->append_chunk(std::move(chunk))
                    .flush(
                        [self = shared_from_this()](const asio::error_code& ec)
                        {
                            if (ec)
                            {
                                // The peer went away or the connection was torn down. Nothing to
                                // clean up beyond letting this pump die: `self` is the last owner
                                // once this callback returns, so the source (and its descriptor)
                                // is released here.
                                LOGFN_DEBUG2(logFn(), "A streamed response ended early: %s", ec.message().c_str());
                                return;
                            }
                            self->schedule();
                        });
            }
            catch (const std::exception& e)
            {
                warnStreamAborted(e.what());
            }
            catch (...)
            {
                warnStreamAborted("non-standard exception while writing to the connection");
            }
        }

        std::optional<ChunkedBuilder> m_builder;
        std::shared_ptr<remoted::http::IByteSource> m_source;
        std::size_t m_chunkSize;
        asio::thread_pool* m_pool;
    };

    /**
     * @brief The worker pool as a streamable responder reaches it: open while the listener accepts,
     *        closed by stopAccepting() before it joins and frees the pool.
     *
     * A responder may answer from any thread and at any time -- the /download fallback answers from
     * a wazuh-db client worker once a lookup completes -- so a transfer can be asked for after the
     * pool is gone. Every responder of one start() shares this gate: a transfer is started (pump
     * created and posted) under its lock, and the gate is closed under the same lock, so a transfer
     * started before the close is drained by the pool's join, and one asked for after it never
     * reaches the pool at all.
     */
    class StreamPoolGate
    {
    public:
        explicit StreamPoolGate(asio::thread_pool& pool)
            : m_pool {&pool}
        {
        }

        /// The lock under which a transfer is started, and the pool to start it on -- null once
        /// closed. The pointer is only valid while the returned lock is held.
        std::pair<std::unique_lock<std::mutex>, asio::thread_pool*> acquire()
        {
            std::unique_lock<std::mutex> lock {m_mutex};
            auto* pool = m_pool;
            return {std::move(lock), pool};
        }

        void close()
        {
            const std::lock_guard<std::mutex> lock {m_mutex};
            m_pool = nullptr;
        }

    private:
        std::mutex m_mutex;
        asio::thread_pool* m_pool;
    };

    /**
     * @brief The streamed transfers a listener has started, so its stop can end the ones a stopped
     * io_context will never finish (see StreamPump). Weak references only: a transfer that ends
     * normally frees its pump as before.
     */
    class StreamRegistry final
    {
    public:
        void add(const std::shared_ptr<StreamPump>& pump)
        {
            std::lock_guard<std::mutex> lock {m_mutex};
            m_pumps.erase(std::remove_if(m_pumps.begin(),
                                         m_pumps.end(),
                                         [](const std::weak_ptr<StreamPump>& entry) { return entry.expired(); }),
                          m_pumps.end());
            m_pumps.push_back(pump);
        }

        /// Call only after the io_context threads and the worker pool are drained.
        void abortAll()
        {
            std::vector<std::weak_ptr<StreamPump>> pumps;
            {
                std::lock_guard<std::mutex> lock {m_mutex};
                pumps.swap(m_pumps);
            }
            for (const auto& entry : pumps)
            {
                if (auto pump = entry.lock())
                {
                    pump->abort();
                }
            }
        }

    private:
        std::mutex m_mutex;
        std::vector<std::weak_ptr<StreamPump>> m_pumps;
    };

    /**
     * @brief Responder for a route registered ResponseMode::Streamable.
     *
     * Unlike RestinioResponder, this one holds the request handle and creates the response builder
     * only once the handler has decided how to answer -- because the builder's output mode is fixed
     * at creation and the two modes are different types. The cost is that the received request
     * survives into the worker queue instead of being released on the I/O thread; that is why
     * streaming is opt-in per route rather than available everywhere.
     */
    class RestinioStreamableResponder final : public remoted::http::IHttpResponder
    {
    public:
        RestinioStreamableResponder(restinio::request_handle_t request,
                                    std::shared_ptr<StreamPoolGate> poolGate,
                                    std::size_t defaultChunkSize,
                                    std::shared_ptr<StreamRegistry> streams)
            : m_request {std::move(request)}
            , m_poolGate {std::move(poolGate)}
            , m_defaultChunkSize {defaultChunkSize}
            , m_streams {std::move(streams)}
        {
        }

        void send(remoted::http::HttpResponse response) override
        {
            if (m_answered.test_and_set())
            {
                return;
            }

            auto builder = m_request->create_response(restinio::http_status_line_t {
                restinio::http_status_code_t {static_cast<std::uint16_t>(response.status)},
                reasonPhrase(response.status)});
            m_request.reset();

            builder.append_header(restinio::http_field::server, "wazuh-manager-remoted");
            builder.append_header_date_field();

            for (const auto& [name, value] : response.headers)
            {
                builder.append_header(name, value);
            }

            builder.set_body(std::move(response.body));
            builder.done();
        }

        void stream(remoted::http::StreamResponse response) override
        {
            if (!response.source)
            {
                // A streamed response with nothing to stream is a programming error, not something
                // the peer can provoke. Answer 500 rather than emitting an empty 200 that would
                // look to an agent like a legitimately empty resource.
                LOGFN_ERROR(logFn(), "A streamed response was requested without a byte source.");
                send(remoted::http::HttpResponse::json(500, R"({"error":"Internal server error","code":500})"));
                return;
            }

            // Held until the pump is posted: stopAccepting() cannot close the gate -- and then join
            // and free the pool -- between this check and the post.
            auto [gateLock, pool] = m_poolGate->acquire();
            if (pool == nullptr)
            {
                // The listener stopped accepting and its pool is gone (or about to be): a late
                // answer, typically a wazuh-db lookup that completed during shutdown. There is
                // nothing left to run a transfer on, so it is a 503 the agent retries elsewhere --
                // send() stays safe until stop() (IHttpServer::stopAccepting()).
                gateLock.unlock();
                LOGFN_DEBUG2(logFn(), "A streamed response was requested after the listener stopped accepting.");
                send(remoted::http::HttpResponse::json(503, R"({"error":"Service unavailable","code":503})"));
                return;
            }

            if (m_answered.test_and_set())
            {
                return;
            }

            auto builder = m_request->create_response<restinio::chunked_output_t>(restinio::http_status_line_t {
                restinio::http_status_code_t {static_cast<std::uint16_t>(response.status)},
                reasonPhrase(response.status)});
            m_request.reset();

            builder.append_header(restinio::http_field::server, "wazuh-manager-remoted");
            builder.append_header_date_field();

            for (const auto& [name, value] : response.headers)
            {
                // Transfer-Encoding is RESTinio's to emit for a chunked builder; a caller-supplied
                // one would be a duplicate header.
                builder.append_header(name, value);
            }

            // A response that names no size gets the server's configured one
            // (remoted.http_stream_chunk_size); an endpoint may still pin its own.
            const auto chunkSize = response.chunkSize != 0 ? response.chunkSize : m_defaultChunkSize;

            auto pump = std::make_shared<StreamPump>(std::move(builder), std::move(response.source), chunkSize, *pool);
            m_streams->add(pump);
            pump->start();
        }

    private:
        restinio::request_handle_t m_request;
        std::shared_ptr<StreamPoolGate> m_poolGate;
        std::size_t m_defaultChunkSize;
        std::shared_ptr<StreamRegistry> m_streams;
        std::atomic_flag m_answered = ATOMIC_FLAG_INIT;
    };

    // Last-resort 500 for the transport-level exception barriers below. Never throws: it is called
    // from catch handlers that may be dealing with bad_alloc, where a second throw would escape
    // onto a RESTinio I/O thread or the worker pool and terminate the process.
    void sendInternalErrorNoThrow(const std::shared_ptr<remoted::http::IHttpResponder>& responder) noexcept
    {
        if (!responder)
        {
            return;
        }
        try
        {
            // send-once: a no-op if the handler already answered before throwing.
            responder->send(remoted::http::HttpResponse::json(500, R"({"error":"Internal server error","code":500})"));
        }
        catch (...) // NOLINT(bugprone-empty-catch) -- nothing left to try; dropping the response
        {           // beats terminating the daemon. The connection closes on its own timeout.
        }
    }
} // namespace

namespace remoted::http
{
    void validateTlsMaterial(const HttpServerConfig& config)
    {
        auto context = makeServerTlsContext(config);

        if (SSL_CTX_check_private_key(context.native_handle()) != 1)
        {
            throw std::runtime_error("The configured TLS private key does not match the certificate");
        }

        if (config.verificationMode != ClientVerificationMode::None)
        {
            loadClientCaFile(context, config);
        }
    }

    bool certificateMatchesPeerIp(X509* certificate, const std::string& peerIp)
    {
        // X509_check_ip_asc() parses the textual address itself and compares it against the
        // certificate's iPAddress SAN entries, so IPv4 and IPv6 (including an IPv4-mapped IPv6
        // peer written in its normalised form) are handled without any parsing here.
        return certificate != nullptr && X509_check_ip_asc(certificate, peerIp.c_str(), 0) == 1;
    }

    struct RestinioHttpServer::Impl
    {
        std::mutex m_mutex;
        std::vector<Route> m_routes;
        HttpServerConfig m_config;
        ServerHandle m_server;
        std::unique_ptr<asio::thread_pool> m_workerPool;
        /// How this start()'s streamable responders reach m_workerPool; closed by stopAccepting()
        /// before the pool is joined, and shared with every responder so a late stream() finds it.
        std::shared_ptr<StreamPoolGate> m_streamGate;
        std::unique_ptr<InFlightBudget> m_budget;
        bool m_acceptingStopped {false}; ///< Guards stopAccepting()'s one-shot server->stop()/wait().

        /// Throttles the byte-budget rejection warning: it fires once per shed request, which under
        /// a real burst means thousands per second. One line per window, carrying the count.
        remoted::common::LogThrottle m_budgetRejectThrottle;

        /// Connections whose client certificate does not list the address they came from, as judged
        /// once per connection by FullModeListener. Only allocated for ClientVerificationMode::Full;
        /// null in the other modes, which is what keeps the listener inert.
        std::shared_ptr<RejectedConnections> m_rejectedConnections;

        /// Every connection of the listener, from the start of its TLS handshake to its close, and the
        /// per-source cap on handshakes in progress (issue #6883): fed by the handshake guard and by
        /// FullModeListener, in EVERY verification mode. Allocated once and never replaced: the
        /// listener RESTinio holds outlives a stop(), so handing it a pointer that start() replaces
        /// would leave the old listener updating a ledger nobody reads. start() reset()s it instead.
        std::shared_ptr<HandshakeLedger> m_handshakeLedger {std::make_shared<HandshakeLedger>()};

        /// Streamed transfers in flight, ended by stopAccepting() once nothing can run them (see
        /// StreamPump). Allocated once and never replaced, like the ledger above.
        std::shared_ptr<StreamRegistry> m_streams {std::make_shared<StreamRegistry>()};

        /// The ceiling the ledger's open connections are counted against (config.maxParallelConnections),
        /// captured at start() so diagnostics() can report the level AND its limit together.
        std::size_t m_maxConnections {0};

        /// The certificate the SSL_CTX serves (our own reference), constant until the next start():
        /// the leaf side of every certificate evaluation. The CA side is re-read from
        /// m_config.caCertificatePath at each one, so a rotated CA file is noticed at the next tick.
        X509Ptr m_leaf;
        /// The same leaf as GET /tls describes it, with the instant start() loaded it: computed once
        /// per start() (the leaf cannot change in between), served on every tlsInventory() call.
        std::optional<TlsListener> m_listener;
        /// The CA file as one coherent thing: what /cacerts publishes and the verdict that goes
        /// with it, from the same read (issue #39078). Created in start(), when the leaf exists.
        std::shared_ptr<CaCertificateSource> m_caSource;
        /// The mailbox created with that source, kept so the CLOSE path can say what the last read
        /// noticed: after stopAccepting() neither the daily tick nor a GET /cacerts will ever drain
        /// it again, and an event nobody says is an event lost (issue #39319, C26, objection 2).
        std::shared_ptr<CaRecordEventMailbox> m_caMailbox;
        /// Start-time evaluation recorded before listening; re-evaluated on its own thread every
        /// HttpServerConfig::certificateStatusInterval while accepting (D45: thread + cv, since
        /// RESTinio's run_async() keeps its io_context private). Stopped in stopAccepting().
        TlsCertificateMonitor m_certMonitor;

        std::unique_ptr<Router> buildRouter()
        {
            auto requestRouter = std::make_unique<Router>();

            // Already normalized by start() (empty == no prefix, else "/seg[/seg]" with no
            // trailing '/'), so plain concatenation below can never produce "//".
            const std::string& prefix = m_config.globalPrefix;

            for (const auto& route : m_routes)
            {
                auto* pool = m_workerPool.get();
                auto streamGate = m_streamGate;
                auto* budget = m_budget.get();
                auto rejectedConnections = m_rejectedConnections;
                auto handshakeLedger = m_handshakeLedger;
                auto* budgetThrottle = &m_budgetRejectThrottle;
                auto handler = route.handler;
                const auto method = route.method;
                const auto countAgainstBudget = route.countAgainstBudget;
                const auto responseMode = route.mode;
                const auto streamChunkSize = m_config.streamChunkSize;
                auto streams = m_streams;
                const auto responseContentEncodingEnabled = m_config.responseContentEncodingEnabled;
                // A compressor never takes the room admitting and decoding requests rely on: one
                // agent's byte share (half the budget by default, or the configured share when it is
                // larger), and at least what one maximum request needs to be admitted (the minimum
                // start() enforces).
                const auto compressionFloor = std::max<std::size_t>(
                    {m_config.maxBodySize + PER_REQUEST_OVERHEAD, budget->maxBytes() / 2, m_config.agentByteShare});
                CompressingResponder::ReserveFn compressionReserve = [budget, compressionFloor](std::size_t bytes)
                {
                    return budget->tryReserveUncountedKeeping(bytes, compressionFloor);
                };

                // The pattern actually handed to the router is the route's logical path served
                // under the global prefix. The "/" route (the health probe) is registered as the
                // BARE prefix on purpose: path2regex's trailing-slash tolerance is
                // one-directional -- a pattern ending in '/' does NOT match the bare spelling,
                // while a bare pattern matches both -- so "/wazuh-manager" answers
                // GET /wazuh-manager and GET /wazuh-manager/ alike (LB health checks use
                // either), where "/wazuh-manager/" would 404 the former. Pinned by
                // routerSemanticsSpike_test.cpp (S2/S9).
                const std::string routePath = prefix.empty()      ? route.path
                                              : route.path == "/" ? prefix
                                                                  : prefix + route.path;

                // Exact matching, as documented (case and percent-encoding variants used to
                // route): path2regex compares case-sensitively here, and the handler below refuses
                // any target whose path is percent-encoded, which RESTinio's express router would
                // otherwise decode ("%63" == 'c') before matching. Route paths and the global
                // prefix never contain '%' (normalizeGlobalPrefix() rejects it), so no encoded
                // spelling can be the exact target of a route. The only tolerance kept is
                // path2regex's single trailing '/', which the health probe relies on (S9).
                //
                // The health probe also answers HEAD, which is what many load balancers send by
                // default: the same handler runs and the answer goes out without its body. No
                // other route does -- any other method on a known path stays a 404.
                const bool answersHead = method == remoted::http::Method::Get && route.path == "/" &&
                                         responseMode == remoted::http::ResponseMode::Buffered;
                restinio::router::dynamic_any_of_methods_matcher_t methods;
                methods.add(toRestinioMethod(method));
                if (answersHead)
                {
                    methods.add(restinio::http_method_head());
                }

                requestRouter->add_handler(
                    std::move(methods),
                    routePath,
                    restinio::path2regex::options_t {}.sensitive(true),
                    [pool,
                     handshakeLedger,
                     streamGate,
                     budget,
                     budgetThrottle,
                     handler,
                     method,
                     countAgainstBudget,
                     responseMode,
                     streamChunkSize,
                     streams,
                     responseContentEncodingEnabled,
                     compressionReserve,
                     rejectedConnections](auto request, auto) -> restinio::request_handling_status_t
                    {
                        // Transport-level exception barrier, covering every registered route at
                        // once (including the liveness probe, whose handler is a bare lambda).
                        // It MUST be catch (...): RESTinio's own after_read() already catches
                        // std::exception and closes the connection, so the only exposure left is a
                        // non-std::exception, which would reach a noexcept frame and terminate the
                        // whole daemon. Everything here runs on a RESTinio I/O thread.
                        std::shared_ptr<remoted::http::IHttpResponder> responder;
                        try
                        {
                            if (request->header().path().find('%') != restinio::string_view_t::npos)
                            {
                                return notFound(request);
                            }

                            // ClientVerificationMode::Full: the connection's client certificate did
                            // not list the address it came from, so nothing on it may be served.
                            // Checked here rather than per route so it also covers the
                            // unauthenticated liveness probe -- there must be no route through
                            // which a rejected connection is answered. The verdict was computed
                            // once, when the connection was accepted; this is only the lookup.
                            if (rejectedConnections && rejectedConnections->contains(request->connection_id()))
                            {
                                return request->create_response(restinio::status_forbidden())
                                    .append_header(restinio::http_field::content_type, "application/json")
                                    .set_body(
                                        R"({"error":"Client certificate does not match the peer address","code":403})")
                                    .connection_close()
                                    .done();
                            }

                            // Reserve the request's payload against the global in-flight budget
                            // before doing anything else. If it's exhausted, shed load with a plain
                            // 503 (the agent runs its own retry/backoff) instead of letting the
                            // worker-pool queue grow without bound. Routes flagged exempt (e.g. the
                            // liveness probe) skip it.
                            InFlightBudget::Reservation reservation;
                            if (countAgainstBudget)
                            {
                                auto reserved = budget->tryReserve(request->body().size() + PER_REQUEST_OVERHEAD);
                                if (!reserved)
                                {
                                    // Throttled: this fires once per shed request, so a real burst
                                    // would otherwise flood wazuh-manager.log  with thousands of identical
                                    // lines. The count tells the operator the scale of the shedding.
                                    if (const auto shed = budgetThrottle->record())
                                    {
                                        LOGFN_WARN(logFn(),
                                                   "In-flight request memory budget exhausted: shed %llu request(s) "
                                                   "with 503 %s (%zu request(s) currently resident, "
                                                   "%zu byte(s) still available). Consider increasing the value of "
                                                   "'max_inflight_bytes'.",
                                                   static_cast<unsigned long long>(shed.total),
                                                   shed.period().c_str(),
                                                   budget->inFlightCount(),
                                                   budget->availableBytes());
                                    }
                                    return request->create_response(restinio::status_service_unavailable())
                                        .append_header(restinio::http_field::content_type, "application/json")
                                        .set_body(R"({"error":"Service unavailable","code":503})")
                                        .connection_close()
                                        .done();
                                }
                                reservation = std::move(*reserved);
                            }

                            // Copy the payload ONCE into our own buffer (owned by the context) and attach
                            // the reservation (empty/no-op for exempt routes). This is the single resident copy.
                            auto context = std::make_shared<RequestContext>(
                                RequestContext {makeHttpRequest(method, request), std::move(reservation)});
                            // How the auth layer tells the ledger that this connection is an agent's,
                            // which keeps it from being closed to make room for new ones.
                            context->request.onAuthenticated =
                                [ledger = handshakeLedger, connectionId = request->connection_id()]()
                            {
                                ledger->markAuthenticated(connectionId);
                            };

                            if (responseMode == remoted::http::ResponseMode::Streamable)
                            {
                                // A streamable route cannot have its builder created here: the
                                // output mode (buffered vs chunked) is fixed at creation and only
                                // the handler knows which it needs -- an error is buffered, a
                                // transfer is chunked. So the responder keeps the request handle
                                // and creates the builder when it answers, which means RESTinio's
                                // body buffer survives into the worker queue. Bounded by design:
                                // only routes whose requests are tiny should ever stream.
                                responder = std::make_shared<RestinioStreamableResponder>(
                                    request, streamGate, streamChunkSize, streams);
                                if (responseContentEncodingEnabled &&
                                    acceptsZstd(headerValue(context->request.headers, "accept-encoding")))
                                {
                                    // Wraps a copy: if this throws, the barrier below still holds
                                    // the transport responder to answer 500.
                                    responder = std::make_shared<CompressingResponder>(
                                        responder,
                                        compressionReserve,
                                        CompressingResponder::SourceFactory {},
                                        [](const char* reason)
                                        { LOGFN_DEBUG1(logFn(), "Serving a response uncompressed: %s.", reason); });
                                }
                            }
                            else if (request->header().method() == restinio::http_method_head())
                            {
                                // Only the health probe is routed for HEAD (see answersHead).
                                responder = std::make_shared<RestinioHeadResponder>(request);
                            }
                            else
                            {
                                // Create the response builder up-front (moves the connection out of
                                // the request), then drop the RESTinio handle right here -- freeing
                                // its body buffer on the I/O thread, before the request ever waits
                                // in the worker queue. Only our single copy remains.
                                responder = std::make_shared<RestinioResponder>(request);
                            }
                            request.reset();

                            // Hand off to a worker thread (deferred response) and cede SOLE
                            // ownership of the context to the handler, so a handler that drops the
                            // request (or releases its payload) frees the buffer + budget at once,
                            // while the responder lives on to reply.
                            //
                            // `responder` is captured by COPY, not moved: the barrier below needs it
                            // to still be valid to answer 500 when the handler throws. That costs one
                            // atomic refcount bump per request, and buys the alternative not being
                            // "agent's connection hangs until http_request_timeout".
                            asio::post(*pool,
                                       [handler, context = std::move(context), responder]() mutable
                                       {
                                           try
                                           {
                                               auto neutralRequest =
                                                   std::shared_ptr<const HttpRequest>(context, &context->request);
                                               context.reset(); // neutralRequest is now the sole context owner
                                               handler(std::move(neutralRequest), responder);
                                           }
                                           catch (const std::exception& e)
                                           {
                                               // asio::thread_pool terminates the process on any
                                               // exception escaping a posted handler.
                                               LOGFN_ERROR(logFn(), "Route handler threw, answering 500: %s", e.what());
                                               sendInternalErrorNoThrow(responder);
                                           }
                                           catch (...)
                                           {
                                               LOGFN_ERROR(logFn(),
                                                           "Route handler threw a non-standard exception, "
                                                           "answering 500.");
                                               sendInternalErrorNoThrow(responder);
                                           }
                                       });

                            return restinio::request_accepted();
                        }
                        catch (const std::exception& e)
                        {
                            LOGFN_ERROR(logFn(), "Could not dispatch the request: %s", e.what());
                        }
                        catch (...)
                        {
                            LOGFN_ERROR(logFn(), "Could not dispatch the request: non-standard exception.");
                        }

                        // Once the responder exists the connection has been moved into it, so that
                        // is the only way left to answer. If we threw before that, the request
                        // handle is still intact but we deliberately do not touch it here: RESTinio
                        // closes the connection on a rejected request, which is the safe outcome
                        // under the memory pressure that most plausibly got us here.
                        sendInternalErrorNoThrow(responder);
                        return restinio::request_rejected();
                    });
            }

            requestRouter->non_matched_request_handler([](auto request) { return notFound(request); });

            return requestRouter;
        }
    };

    RestinioHttpServer::RestinioHttpServer()
        : m_impl {std::make_unique<Impl>()}
    {
    }

    RestinioHttpServer::~RestinioHttpServer()
    {
        stop();
    }

    void RestinioHttpServer::addRoute(
        Method method, const std::string& path, RouteHandler handler, bool countAgainstBudget, ResponseMode mode)
    {
        std::lock_guard<std::mutex> lock {m_impl->m_mutex};

        if (m_impl->m_server)
        {
            throw std::logic_error("Cannot register a route while the HTTP server is running");
        }

        m_impl->m_routes.push_back(Route {method, path, std::move(handler), countAgainstBudget, mode});
    }

    std::optional<InFlightBudget::Reservation> RestinioHttpServer::tryReserveInFlightBytes(std::size_t bytes)
    {
        // No mutex: by the time any route handler could call this, start() has already returned
        // successfully (requests can't arrive before the listener is up) and m_budget is never
        // reset again until this object is destroyed -- the same lifetime guarantee buildRouter()'s
        // own captured `budget` raw pointer already relies on.
        auto* budget = m_impl->m_budget.get();
        if (budget == nullptr)
        {
            return std::nullopt;
        }
        // Uncounted: this reserves auxiliary memory for an already-admitted request, so it must
        // not inflate the in-flight request count nor register its failures as admission sheds.
        return budget->tryReserveUncounted(bytes);
    }

    TransportDiagnostics RestinioHttpServer::diagnostics() const
    {
        // Dump-cadence only, so the lock is fine: it serializes against start() assigning
        // m_budget (a dump can race a facade restart retry). The budget itself survives a normal
        // stop() -- it is only reset by a failed start -- so post-stop dumps still see the totals.
        std::lock_guard<std::mutex> lock {m_impl->m_mutex};
        const auto* budget = m_impl->m_budget.get();
        if (budget == nullptr)
        {
            return {};
        }
        TransportDiagnostics d;
        d.budgetAvailableBytes = budget->availableBytes();
        d.budgetInFlightBytes = budget->maxBytes() - budget->availableBytes();
        d.budgetInFlightCount = budget->inFlightCount();
        d.budgetRejectedTotal = budget->rejectedTotal();
        const auto handshakes = m_impl->m_handshakeLedger->snapshot();
        d.connectionsOpen = handshakes.open;
        d.connectionsMax = m_impl->m_maxConnections;
        d.connectionsHandshaking = handshakes.handshaking;
        d.handshakeTimeoutsTotal = handshakes.timeoutsTotal;
        d.handshakeRejectedPerSourceTotal = handshakes.rejectedPerSourceTotal;
        d.connectionsUnauthenticated = handshakes.unauthenticated;
        d.handshakeEvictedPerSourceTotal = handshakes.evictedPerSourceTotal;
        d.connectionsEvictedUnauthenticatedTotal = handshakes.evictedUnauthenticatedTotal;
        return d;
    }

    CaCertificateSnapshot RestinioHttpServer::caCertificateSnapshot() const
    {
        // Same reasoning as certificateStatus(): the source has its own lock, and taking m_mutex
        // here would make a /cacerts request wait out a concurrent start().
        std::shared_ptr<CaCertificateSource> source;
        {
            std::lock_guard<std::mutex> lock {m_impl->m_mutex};
            source = m_impl->m_caSource;
        }
        return source ? source->snapshot() : CaCertificateSnapshot {};
    }

    CaCertificateSource::CaDescriptor RestinioHttpServer::caDescriptor() const
    {
        // Same shape as caCertificateSnapshot() above -- the shared_ptr is taken under m_mutex and
        // the source is asked outside it -- because this one is on the notify hot path: holding
        // m_mutex here would make every notify wait out a concurrent start(). The read itself is
        // the source's to bound: descriptor() revalidates at most once a second (C8/C18), so a
        // notify storm costs one read per second, not one per request.
        //
        // Conditioned on a listener that exists, which stop() alone does not make true of the
        // source: stop() releases m_server and leaves m_caSource in place, and a bind that fails
        // AFTER createTlsContext() leaves it in place having never had a listener at all. Both
        // would otherwise answer with a generation for a manager that is serving nothing (C26,
        // objection 7). A graceful drain keeps answering: m_server is still there while in-flight
        // requests finish, and those requests deserve the real generation rather than `null`.
        std::shared_ptr<CaCertificateSource> source;
        {
            std::lock_guard<std::mutex> lock {m_impl->m_mutex};
            if (m_impl->m_server)
            {
                source = m_impl->m_caSource;
            }
        }
        return source ? source->descriptor() : CaCertificateSource::CaDescriptor {};
    }

    int RestinioHttpServer::caLeafSignerPem(char* buffer, std::size_t capacity) const
    {
        // Same shape, and the same listener condition as caDescriptor() for the same reason: with
        // no listener (before start(), after stop(), after a bind that failed past the TLS setup)
        // the answer is 0 -- "no certificate to deliver" -- which is what keeps the legacy poller
        // from shipping an anchor for a manager this process is not serving.
        std::shared_ptr<CaCertificateSource> source;
        {
            std::lock_guard<std::mutex> lock {m_impl->m_mutex};
            if (m_impl->m_server)
            {
                source = m_impl->m_caSource;
            }
        }
        return source ? source->leafSignerPem(buffer, capacity) : 0;
    }

    TlsInventory RestinioHttpServer::tlsInventory() const
    {
        TlsInventory inventory;
        std::shared_ptr<CaCertificateSource> source;
        {
            // Same brief take of m_mutex as caCertificateSnapshot(): copy what start() recorded, then
            // read the CA outside it -- the source has its own lock, and the read must not make a
            // /tls request wait out a concurrent start().
            std::lock_guard<std::mutex> lock {m_impl->m_mutex};
            if (!m_impl->m_server || m_impl->m_acceptingStopped || !m_impl->m_listener.has_value())
            {
                // Not accepting: nothing is being served, so there is nothing to describe. The
                // route turns this into its 503.
                return {};
            }
            inventory.listener = m_impl->m_listener;
            inventory.caCertificatePath = m_impl->m_config.caCertificatePath;
            source = m_impl->m_caSource;
        }
        if (source)
        {
            inventory.ca = source->snapshot();
        }
        return inventory;
    }

    TlsCertificateSnapshot RestinioHttpServer::certificateStatus() const
    {
        // The monitor has its own lock; m_mutex is not needed (and must not be taken: a metrics
        // dump racing start() would otherwise wait out the whole TLS setup).
        auto status = m_impl->m_certMonitor.snapshot();

        // Expiry is the monitor's (it only changes with the clock), but the CA half is read from
        // the same source /cacerts answers from: otherwise remoted.server.tls.ca_matches_leaf
        // could report a match while the endpoint is already refusing that very CA, until the
        // next daily tick (issue #39078, H06).
        std::shared_ptr<CaCertificateSource> source;
        {
            std::lock_guard<std::mutex> lock {m_impl->m_mutex};
            source = m_impl->m_caSource;
        }

        if (source)
        {
            const auto ca = source->snapshot();
            status.caMatchesLeaf = ca.matchesLeaf;
            status.caSubjects = ca.subjects;
            status.chainValid = ca.chainValid;
            status.chainError = ca.chainError;
            status.caReadFailure = ca.lastReadFailure;
        }

        return status;
    }

    void RestinioHttpServer::start(const HttpServerConfig& config)
    {
        std::lock_guard<std::mutex> lock {m_impl->m_mutex};

        if (m_impl->m_server)
        {
            LOGFN_WARN(logFn(), "HTTP server is already running.");
            return;
        }

        m_impl->m_config = config;

        // Canonicalize the global endpoint prefix ("" == "/" == no prefix; else leading '/',
        // no trailing '/'). May throw std::invalid_argument -- like the TLS throws below, this
        // fires before any worker thread or budget is allocated, so no cleanup is needed. The
        // stored (normalized) value is what buildRouter() and the log line below consume.
        m_impl->m_config.globalPrefix = normalizeGlobalPrefix(config.globalPrefix);

        // Build the TLS context first: it validates cert/key and may throw before we
        // allocate any worker threads. It also evaluates (and logs) the served certificate's
        // status, so certificateStatus() is meaningful from here on -- before anything is accepted.
        auto tls = createTlsContext(config);
        m_impl->m_leaf = std::move(tls.leaf);
        m_impl->m_caSource = std::move(tls.caSource);
        m_impl->m_caMailbox = std::move(tls.mailbox);
        m_impl->m_certMonitor.record(tls.initialStatus);
        m_impl->m_listener.reset();
        if (auto described = remoted::http::describeCertificate(m_impl->m_leaf.get()))
        {
            m_impl->m_listener =
                TlsListener {std::move(*described), std::chrono::system_clock::now(), config.certificatePath};
        }

        // Hand the CA source and its mailbox to whoever configured this server (the facade wires
        // them into the GET /cacerts handler, so a publication change is logged and persisted in
        // the request that noticed it). Fired HERE, before a single worker thread or the listener
        // exists, so no handler can run with a half-wired collaborator -- and fired AGAIN on a
        // later start() with the NEW source and the NEW mailbox, which is what keeps a restart from
        // inheriting a mailbox the previous listener already drained (C21b).
        if (config.onCaRecordReady)
        {
            config.onCaRecordReady(m_impl->m_caSource, m_impl->m_caMailbox);
        }

        m_impl->m_workerPool = std::make_unique<asio::thread_pool>(config.workerThreads);
        // A fresh gate per start(): responders of an earlier listener keep the one stopAccepting()
        // closed, so they can never reach this new pool.
        m_impl->m_streamGate = std::make_shared<StreamPoolGate>(*m_impl->m_workerPool);

        // Only Full needs somewhere to record rejected connections. Left null otherwise, which is
        // what makes the connection-state listener a no-op in the other two modes.
        m_impl->m_rejectedConnections =
            config.verificationMode == ClientVerificationMode::Full ? std::make_shared<RejectedConnections>() : nullptr;

        // In-flight byte budget. Clamp it to at least one max-size request (+overhead) so a
        // misconfigured tiny value can't reject every request; 0 leaves the limit disabled.
        std::size_t maxInFlight = config.maxInFlightBytes;
        if (maxInFlight != 0 && maxInFlight < config.maxBodySize + PER_REQUEST_OVERHEAD)
        {
            LOGFN_WARN(logFn(),
                       "Configured in-flight budget (%zu bytes) is below one max-size request; raising it to %zu.",
                       maxInFlight,
                       config.maxBodySize + PER_REQUEST_OVERHEAD);
            maxInFlight = config.maxBodySize + PER_REQUEST_OVERHEAD;
        }
        m_impl->m_budget = std::make_unique<InFlightBudget>(maxInFlight);
        // Captured here, next to the budget, so diagnostics() reports the level against the ceiling
        // actually in force for this run rather than a compile-time default.
        m_impl->m_maxConnections = config.maxParallelConnections;

        auto requestRouter = m_impl->buildRouter();

        const bool bindsIpv6 = isIpv6Address(config.bindAddress);

        if (config.dualStackMode != DualStackMode::Unset && !bindsIpv6)
        {
            LOGFN_WARN(logFn(),
                       "dual_stack is only meaningful for an IPv6 bind address; ignoring it for '%s'.",
                       config.bindAddress.c_str());
        }

        restinio::server_settings_t<ServerTraits> settings;

        // Always provided, even when it has nothing to do: RESTinio throws
        // ("connection state listener is not specified") if the traits name a listener type and no
        // instance is set. A null registry inside makes it inert for None/Certificate.
        settings.connection_state_listener(
            std::make_shared<FullModeListener>(m_impl->m_rejectedConnections, m_impl->m_handshakeLedger));

        // The previous run's connections are gone (stop() joined its I/O threads), and the ids of
        // this run start over, so nothing it counted may survive into this one.
        m_impl->m_handshakeLedger->reset();
        m_impl->m_handshakeLedger->setMaxPerSource(config.maxHandshakesPerSource);
        m_impl->m_handshakeLedger->setMaxConnections(config.maxParallelConnections);

        // RESTinio arms no timer before the TLS handshake has succeeded: without this deadline a
        // peer that connects and sends nothing holds its max_parallel_connections slot until it
        // leaves (issue #6883). The read timeout is reused: it is the window an honest peer
        // already gets to send its request, and a handshake takes milliseconds.
        auto handshakeGuard = std::make_shared<HandshakeGuardPolicy>();
        handshakeGuard->timeout = std::chrono::seconds {config.readTimeoutSec};
        handshakeGuard->ledger = m_impl->m_handshakeLedger;
        handshakeGuard->onRefused = &logHandshakeRefused;
        handshakeGuard->onTimedOut = &logHandshakeTimedOut;
        handshakeGuard->onEvicted = &logConnectionEvicted;
        settings.handshake_guard(std::move(handshakeGuard));

        settings.address(config.bindAddress)
            .port(config.port)
            // No .protocol() call: RESTinio derives the actual socket family from the
            // address itself (asio::ip::make_address() autodetects IPv4 vs IPv6), so
            // config.bindAddress works for either -- a literal .protocol(tcp::v4())
            // here would only matter if no address were ever set, which never happens.
            .acceptor_options_setter(
                [dualStackMode = config.dualStackMode, bindsIpv6](auto& options)
                {
                    // Set SO_REUSEADDR on the listening socket so a restart can rebind the
                    // port immediately instead of failing with EADDRINUSE while a previous
                    // socket lingers in TIME_WAIT. (RESTinio enables this by default; kept
                    // explicit for intent.)
                    options.set_option(asio::ip::tcp::acceptor::reuse_address(true));

                    // IPV6_V6ONLY only applies to an IPv6 socket; a no-op (and possibly an
                    // error) on IPv4, so only touch it when the bind address is IPv6.
                    // Unset (never configured) is treated the same as an explicit "no": only
                    // an explicit "yes" opts into dual-stack. Unset stays a distinct value up
                    // to this point (rather than defaulting to Disabled in
                    // resolveDualStackMode) specifically so the "only meaningful for an IPv6
                    // bind_addr" warning above doesn't fire for the common case of an IPv4
                    // bind_addr with dual_stack never configured.
                    if (bindsIpv6)
                    {
                        options.set_option(asio::ip::v6_only(dualStackMode != DualStackMode::Enabled));
                    }
                })
            .request_handler(std::move(requestRouter))
            .tls_context(std::move(tls.context))
            .buffer_size(config.bufferSize)
            // Armed only once the TLS handshake has succeeded, so it does NOT bound the handshake
            // itself: the handshake guard above does, with the same value.
            .read_next_http_message_timelimit(std::chrono::seconds {config.readTimeoutSec})
            .write_http_response_timelimit(std::chrono::seconds {config.writeTimeoutSec})
            .handle_request_timeout(std::chrono::seconds {config.requestTimeoutSec})
            .max_pipelined_requests(config.maxPipelinedRequests)
            .concurrent_accepts_count(config.concurrentAccepts)
            // Bound simultaneous connections so the read-phase peak (bodies still being
            // received, before they reach the in-flight budget) can't grow unbounded. Reaching it
            // does NOT reject anything: RESTinio postpones the accept and the connection waits in
            // the kernel backlog, so the level is published as remoted.server.connections.* --
            // saturation here is latency, and nothing else would make it visible. A slot is taken
            // at accept, before the TLS handshake: the handshake guard is what bounds how long a
            // peer that never completes one can keep it.
            .max_parallel_connections(config.maxParallelConnections)
            .separate_accept_and_create_connect(true)
            .incoming_http_msg_limits(restinio::incoming_http_msg_limits_t {}
                                          .max_url_size(config.maxUrlSize)
                                          .max_field_name_size(config.maxHeaderNameSize)
                                          // RESTinio refuses a value that reaches its limit, while a URL or
                                          // a header name may equal theirs: one more makes this one inclusive.
                                          .max_field_value_size(config.maxHeaderValueSize + 1)
                                          .max_field_count(config.maxHeaderCount)
                                          .max_body_size(config.maxBodySize));

        // RESTinio's own factory would hand two connections created at the same moment the same id.
        static_assert(restinio::impl::connection_factory_t<ServerTraits>::uniqueConnectionIds,
                      "the server must use the connection factory with unique ids defined after ServerTraits");

        try
        {
            // run_async returns once the listener is up, or throws on bind/TLS failure.
            m_impl->m_server =
                restinio::run_async<ServerTraits>(restinio::own_io_context(), std::move(settings), config.ioThreads);
        }
        catch (...)
        {
            // Tear down the worker pool and budget so a failed start leaves nothing running.
            m_impl->m_streamGate->close();
            m_impl->m_streamGate.reset();
            m_impl->m_workerPool->stop();
            m_impl->m_workerPool->join();
            m_impl->m_workerPool.reset();
            m_impl->m_budget.reset();
            throw;
        }
        // A fresh listener re-arms stopAccepting()'s one-shot guard, so tlsInventory() reads "accepting"
        // again on a server object that was stopped and started.
        m_impl->m_acceptingStopped = false;

        const auto displayAddress = formatHostForDisplay(config.bindAddress);
        LOGFN_INFO(logFn(),
                   "HTTP server listening on https://%s:%u (%zu I/O thread(s), %zu worker thread(s), max body %zu "
                   "bytes, in-flight budget %zu bytes%s, max %zu connection(s)).",
                   displayAddress.c_str(),
                   static_cast<unsigned int>(config.port),
                   config.ioThreads,
                   config.workerThreads,
                   config.maxBodySize,
                   maxInFlight,
                   maxInFlight == 0 ? " (disabled)" : "",
                   config.maxParallelConnections);

        // Only when a prefix is in effect, so the identity configuration keeps today's log
        // output byte for byte. Reads the NORMALIZED value (m_impl->m_config), not the caller's.
        const std::string& effectivePrefix = m_impl->m_config.globalPrefix;
        if (!effectivePrefix.empty())
        {
            LOGFN_INFO(logFn(),
                       "All HTTP endpoints are served under the global prefix '%s' (e.g. "
                       "https://%s:%u%s/stateless); unprefixed paths answer 404; agents must send the full "
                       "prefixed target.",
                       effectivePrefix.c_str(),
                       displayAddress.c_str(),
                       static_cast<unsigned int>(config.port),
                       effectivePrefix.c_str());
        }

        // Periodic re-evaluation of the served certificate (expiry + CA coherence), re-logged on
        // every tick exactly like the start-time one. The raw leaf pointer is safe to capture:
        // m_leaf is only replaced by a later start(), and stopAccepting() joins this thread first.
        m_impl->m_certMonitor.start(
            config.certificateStatusInterval,
            [leaf = m_impl->m_leaf.get(),
             leafPath = config.certificatePath,
             caPath = config.caCertificatePath,
             source = m_impl->m_caSource,
             mailbox = m_impl->m_caMailbox]
            {
                // Expiry is the leaf's business; the CA half comes from the same source the
                // endpoint answers from, so this tick can never overwrite a fresher CA verdict
                // with a re-read of its own (issue #39078, H06) -- and it is built by the
                // same statusFrom() the start-time evaluation used.
                const auto status = remoted::http::statusFrom(leaf, source->snapshot());
                // Exactly the start-time sequence: the certificate lines, then the
                // publication events through the mailbox (deliver, persist, deliver).
                // Whatever the GET /cacerts handler already said is not here, and whatever
                // this says the handler will not repeat (C21b, C26).
                logCertificateStatus(status, leafPath, caPath);
                remoted::http::deliverAndPersistRecordEvents(*source, *mailbox, &emitCaRecordLine);
                return status;
            },
            // Between two evaluations: only the bundle's verdict and its events,
            // so a validity window closing is said within the interval even with
            // no request left to notice it (issue #39519).
            config.caBundleRecheckInterval,
            [source = m_impl->m_caSource, mailbox = m_impl->m_caMailbox]
            {
                (void)source->snapshot();
                remoted::http::deliverAndPersistRecordEvents(*source, *mailbox, &emitCaRecordLine);
            });
    }

    void RestinioHttpServer::stopAccepting() noexcept
    {
        // IMPORTANT: swallowing an exception here voids the shutdown-ordering guarantee documented
        // on IHttpServer::stopAccepting() -- if server->wait() or workerPool->join() failed, a
        // RouteHandler may still be running when the caller proceeds to tear down the downstream
        // client, which is the exact use-after-free that shutdownRace_test.cpp exists to catch.
        // It is still the right call inside a noexcept teardown: the alternative is terminating
        // the daemon during a normal stop, and there is no recovery available here. Do not read
        // this catch as "the ordering guarantee is unconditional" -- it is best-effort.
        try
        {
            // Raw, non-owning: deliberately does NOT move m_server out, so the io_context it owns
            // stays alive. That's what lets a response racing this shutdown (already handed off to a
            // downstream forwarder before this call) still safely reach the connection's strand --
            // only stop() below actually tears the io_context down.
            decltype(m_impl->m_server.get()) server = nullptr;
            std::unique_ptr<asio::thread_pool> workerPool;
            std::shared_ptr<StreamPoolGate> streamGate;
            std::string bindAddress;
            std::uint16_t port {0};
            // The CA collaborators, taken under the same lock as everything else here: the close
            // path is the LAST chance to say what the last read noticed (C26, objection 2).
            std::shared_ptr<CaCertificateSource> caSource;
            std::shared_ptr<CaRecordEventMailbox> caMailbox;

            {
                std::lock_guard<std::mutex> lock {m_impl->m_mutex};

                if (!m_impl->m_server || m_impl->m_acceptingStopped)
                {
                    return;
                }
                m_impl->m_acceptingStopped = true;

                bindAddress = m_impl->m_config.bindAddress;
                port = m_impl->m_config.port;
                server = m_impl->m_server.get();
                workerPool = std::move(m_impl->m_workerPool);
                streamGate = std::move(m_impl->m_streamGate);
                caSource = m_impl->m_caSource;
                caMailbox = m_impl->m_caMailbox;
            }

            // Stop accepting/serving first, then drain in-flight handler work (context B). Once this
            // returns, no RouteHandler -- and therefore no downstream forward() -- will ever run again.
            server->stop();
            server->wait();

            // The certificate monitor goes before the pool join: it is the one other thread the
            // listener owns, and nothing that runs after this point should still be logging a
            // certificate status for a listener that is gone. Its last snapshot stays readable.
            m_impl->m_certMonitor.stop();

            // Closed BEFORE the join, never after: a responder can answer from a thread this
            // listener does not own (a wazuh-db lookup worker), so a transfer can be asked for at
            // any time. One started before the close is outstanding work the join waits for; one
            // asked for after it is answered 503 without touching the pool, which is freed below.
            if (streamGate)
            {
                streamGate->close();
            }

            if (workerPool)
            {
                workerPool->join();
            }

            // With the io_context threads stopped and the pool joined, nothing can run a pump any
            // more: release the transfers whose last flush the stopped io_context will never call
            // back, so they do not keep their connection and byte source alive forever.
            m_impl->m_streams->abortAll();

            // LAST, with the monitor stopped and the worker pool joined, so no tick and no
            // GET /cacerts handler can still be delivering: from here on nobody would ever drain
            // this mailbox again, and an event nobody says is an event lost (issue #39319, C26,
            // objection 2). What is still pending is persisted too -- so the next start does not
            // re-announce a publication as new -- with a second delivery behind it for whatever
            // that write itself reveals.
            if (caSource && caMailbox)
            {
                remoted::http::deliverAndPersistRecordEvents(*caSource, *caMailbox, &emitCaRecordLine);
            }

            LOGFN_INFO(logFn(),
                       "HTTP server no longer accepting on %s:%u.",
                       bindAddress.c_str(),
                       static_cast<unsigned int>(port));
        }
        catch (const std::exception& e)
        {
            LOGFN_ERROR(logFn(),
                        "Failure while stopping the HTTP server's acceptor: %s. In-flight requests may not have "
                        "been fully drained.",
                        e.what());
        }
        catch (...)
        {
            LOGFN_ERROR(logFn(),
                        "Non-standard exception while stopping the HTTP server's acceptor. In-flight requests may "
                        "not have been fully drained.");
        }
    }

    void RestinioHttpServer::stop() noexcept
    {
        stopAccepting(); // no-op if already done

        // noexcept: the lock, the ServerHandle destructor (which tears down the io_context) and the
        // logging call below can all throw.
        try
        {
            ServerHandle server;
            {
                std::lock_guard<std::mutex> lock {m_impl->m_mutex};
                if (!m_impl->m_server)
                {
                    return;
                }
                server = std::move(m_impl->m_server);
            }
            // server destructs here, releasing the io_context and any connections it still owns.
            // Safe now: stopAccepting() already guaranteed nothing will touch it again.
            LOGFN_INFO(logFn(), "HTTP server fully stopped.");
        }
        catch (const std::exception& e)
        {
            LOGFN_ERROR(logFn(), "Failure while tearing down the HTTP server: %s.", e.what());
        }
        catch (...)
        {
            LOGFN_ERROR(logFn(), "Non-standard exception while tearing down the HTTP server.");
        }
    }

    std::unique_ptr<IHttpServer> makeHttpServer()
    {
        return std::make_unique<RestinioHttpServer>();
    }

} // namespace remoted::http
