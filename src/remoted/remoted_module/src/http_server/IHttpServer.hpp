/*
 * Wazuh remoted module (C++ worker bridge)
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef _REMOTED_HTTP_SERVER_INTERFACE_HPP
#define _REMOTED_HTTP_SERVER_INTERFACE_HPP

#include "caCertificateSource.hpp"
#include "caRecordEvents.hpp"
#include "crlSource.hpp"
#include "inFlightBudget.hpp"
#include "tlsCertificateStatus.hpp"
#include "tlsInventory.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace remoted::http
{

    /**
     * @brief HTTP verbs supported by the server abstraction.
     *
     * Library-neutral on purpose: it must never expose a RESTinio (or Boost.Beast)
     * type so the transport implementation can be swapped without touching handlers.
     */
    enum class Method
    {
        Get,
        Post,
        Put,
        Delete,
        Patch
    };

    /**
     * @brief Neutral view of an incoming HTTP request handed to a handler.
     */
    struct HttpRequest
    {
        Method method {Method::Get};
        /// Raw request target (path + query, exactly as received on the wire), global endpoint
        /// prefix included when one is configured (HttpServerConfig::globalPrefix). Never normalized
        /// or rewritten: it is what the router matched and what AuthenticatedRequest carries.
        std::string target;
        std::string body; ///< Raw request body.
        /// Header name -> value, EXACTLY as the transport reports it (a well-known field name like
        /// "Authorization" or "Content-Type" is NOT necessarily lowercased -- see
        /// RestinioHttpServer.cpp's makeHttpRequest()). Always look these up via
        /// http_server/headerUtils.hpp's headerValue() (case-insensitive), never an exact-match
        /// find(): an exact match only happens to work against a handcrafted request that inserted
        /// an already-lowercase key directly, never having gone through the real transport.
        /// `authorization` and `protocol-version` are special: when a request carries either of them
        /// more than once (any case), the transport stores an EMPTY value, which the auth layer
        /// rejects as absent -- a duplicated credential header is never "first wins".
        std::unordered_map<std::string, std::string> headers;
        std::string remoteIp; ///< Client's connection IP (textual form; IPv4-mapped-IPv6 addresses
                              ///< are unmapped to plain IPv4 first). The auth gateway hands it to
                              ///< AuthMiddleware, which matches it against the agent's authorized
                              ///< address (client.keys' third column) before verifying the token.
        /// Set by the transport; called by the auth layer when this request carried a valid bearer, so
        /// the transport knows the connection it came on belongs to an agent. Thread-safe, cheap, and
        /// may be empty (a request that did not come from the transport).
        std::function<void()> onAuthenticated;
    };

    /**
     * @brief Neutral HTTP response produced by a handler.
     */
    struct HttpResponse
    {
        int status {200};                                         ///< HTTP status code.
        std::string body;                                         ///< Response body.
        std::vector<std::pair<std::string, std::string>> headers; ///< Extra headers (verbatim order).

        /**
         * @brief Build a JSON response (sets Content-Type: application/json).
         */
        static HttpResponse json(int status, std::string body)
        {
            HttpResponse response;
            response.status = status;
            response.body = std::move(body);
            response.headers.emplace_back("Content-Type", "application/json");
            return response;
        }
    };

    /**
     * @brief Pull-based byte source for a streamed (chunked) response body.
     *
     * The transport drives this, not the endpoint: it owns both the connection's I/O strand and
     * the handler worker pool, so it is the only layer that can read on a worker, write on the
     * strand, and wait for each write to complete before pulling again. That is what keeps a
     * transfer's memory flat (one chunk resident) and its worker-pool cost to a single slot held
     * only for the duration of one read -- neither of which an endpoint driving a push-style
     * writeChunk()/finish() API could achieve without blocking a worker for the whole transfer.
     *
     * It also keeps the source itself free of any HTTP concept, which is what makes a concrete
     * source (see FileByteSource) directly unit-testable.
     */
    class IByteSource
    {
    public:
        virtual ~IByteSource() = default;

        /**
         * @brief Produce the next slice of the body.
         *
         * Called on the server's worker pool -- never on an I/O thread, and never concurrently
         * with itself -- so a blocking read is expected and safe here.
         *
         * @param buffer   Destination.
         * @param capacity Maximum number of bytes to write into @p buffer.
         * @return Bytes written; 0 means end-of-stream. Throwing aborts the transfer: no
         *         terminating chunk is emitted, so the peer sees a truncated body and retries.
         */
        virtual std::size_t read(char* buffer, std::size_t capacity) = 0;
    };

    /**
     * @brief A response whose body is streamed with chunked transfer encoding.
     *
     * The transport emits `Transfer-Encoding: chunked` itself; do not put it in @ref headers.
     */
    struct StreamResponse
    {
        int status {200};                                         ///< HTTP status code.
        std::vector<std::pair<std::string, std::string>> headers; ///< Extra headers (verbatim order).
        std::shared_ptr<IByteSource> source;                      ///< Body producer; must not be null.
        /// Bytes pulled per chunk. 0 (the default) means "use the server's configured
        /// streamChunkSize", so an endpoint does not have to know about the tunable at all.
        std::size_t chunkSize {0};
        /// Whether the body benefits from compression; false for already-compressed content.
        bool compressible {true};
        /// Exact total body size in bytes, when known.
        std::optional<std::uint64_t> sizeHint {};
        /// Told whether the body goes out compressed, only when the client offered a coding the
        /// server applies and the body is compressible.
        std::function<void(bool compressed)> onCompression {};
    };

    /**
     * @brief Whether a route may answer with a streamed body.
     *
     * Not a per-response choice: the transport creates the underlying response builder when the
     * request is dispatched (which is what lets it release the received body before the request
     * is queued), and that builder's output mode is fixed at creation. So the mode has to be
     * declared at registration time. `Streamable` routes pay a slightly later release of the
     * received request in exchange -- negligible for a route whose requests are small, which is
     * the only kind that should be streaming a response anyway.
     */
    enum class ResponseMode
    {
        Buffered,  ///< Single in-memory body via IHttpResponder::send(). The default.
        Streamable ///< May additionally answer via IHttpResponder::stream().
    };

    /**
     * @brief Sink used by a handler to deliver its response, possibly later.
     *
     * The server hands one responder per request. A handler may either respond
     * inline or capture the shared_ptr, kick off blocking/async work (disk, another
     * API) off the I/O threads, and call send() once that work finishes -- from any
     * thread. This is what lets the I/O threads keep serving other requests while a
     * slow handler is in flight.
     *
     * Contract: send() is thread-safe and MUST be called exactly once per request.
     * Extra calls are ignored.
     */
    class IHttpResponder
    {
    public:
        virtual ~IHttpResponder() = default;

        /**
         * @brief Deliver the response for the associated request.
         *
         * @param response The response to send.
         */
        virtual void send(HttpResponse response) = 0;

        /**
         * @brief Deliver the response as a chunked stream, pulling from @p response.source.
         *
         * Shares send()'s exactly-once guarantee: send() and stream() together may be called once
         * per request, from any thread. Returns immediately -- the transfer proceeds asynchronously
         * and the source is drained on the worker pool. Once the server has stopped accepting
         * (IHttpServer::stopAccepting()) there is no pool left: the transfer never starts, the
         * source is released, and the request is answered 503 instead.
         *
         * Only meaningful on a route registered with ResponseMode::Streamable. The default below
         * exists so that responders which never stream (and every test double) need no override;
         * it fails loudly rather than silently buffering the whole body, because a route that
         * reaches it is misregistered, and quietly materializing a multi-megabyte payload in
         * memory is the exact failure streaming exists to prevent.
         */
        virtual void stream(StreamResponse /*response*/)
        {
            send(HttpResponse::json(500, R"({"error":"Internal server error","code":500})"));
        }
    };

    /**
     * @brief Handler invoked for a matched route.
     *
     * Asynchronous by contract: the handler receives the request plus a responder
     * and is not required to have produced the response by the time it returns.
     *
     * The request is a shared_ptr<const> so a handler may retain it and let it
     * travel across deferred queues/pipelines; keeping it alive also keeps the
     * transport's in-flight byte reservation alive (released once the last owner --
     * handler and responder -- drops it).
     */
    using RouteHandler = std::function<void(std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder>)>;

    /**
     * @brief Client-certificate verification strictness for the HTTPS listener.
     *
     * Mirrors REMOTED_MODULE_HTTPS_VERIFY_* in remoted_module.h (the C-ABI) and
     * REMOTED_HTTPS_VERIFY_* in the config parser (src/config/include/remote-config.h).
     */
    enum class ClientVerificationMode
    {
        None,        ///< No client certificate is requested/verified.
        Certificate, ///< Client certificate chain is verified against the configured CA.
        Full         ///< Certificate chain verified, plus the peer's address must appear in its SAN.
    };

    /**
     * @brief Whether an IPv6 listener also accepts IPv4 clients on the same socket.
     *
     * Only meaningful when the listener binds to an IPv6 address; a no-op otherwise.
     * Mirrors REMOTED_MODULE_HTTPS_DUAL_STACK_* in remoted_module.h (the C-ABI) and
     * REMOTED_HTTPS_DUAL_STACK_* in the config parser (src/config/include/remote-config.h).
     */
    enum class DualStackMode
    {
        Unset,   ///< Not configured anywhere (XML/env). Kept distinct from Disabled so the
                 ///< "dual_stack only applies to IPv6" warning doesn't fire for an IPv4
                 ///< bind_addr; RestinioHttpServer.cpp treats it the same as Disabled
                 ///< (IPv6-only) when actually setting the socket option.
        Enabled, ///< Force dual-stack on (IPV6_V6ONLY=0): also accept IPv4.
        Disabled ///< Force IPv6-only (IPV6_V6ONLY=1): reject IPv4 on this socket.
    };

    /**
     * @brief Configuration for the HTTP(S) server, decoupled from the C ABI struct.
     */
    struct HttpServerConfig
    {
        std::string bindAddress {"127.0.0.1"}; ///< Listen address.
        std::uint16_t port {1517};             ///< Listen port.
        /// Global endpoint prefix every registered route is served under (e.g.
        /// "/wazuh-manager"). Stored raw; RestinioHttpServer::start() canonicalizes it via
        /// normalizeGlobalPrefix() (leading '/', no trailing '/'; "" == "/" == no prefix) and
        /// throws std::invalid_argument for an invalid value. With a prefix set, unprefixed
        /// paths answer 404. The request target is NOT rewritten: handlers and the auth layer
        /// keep seeing the full path exactly as received, and agents sign that full (prefixed)
        /// target -- so a proxy must forward the path untouched, and a prefix mismatch between
        /// agent and manager surfaces as 404. Public HTTPS listener only (the local admin UDS
        /// server is never prefixed). Note: the prefix consumes part of maxUrlSize.
        std::string globalPrefix {};
        std::string certificatePath;   ///< TLS certificate chain (PEM) path.
        std::string privateKeyPath;    ///< TLS private key (PEM) path.
        std::string caPath;            ///< CA bundle (PEM) used to verify client certificates.
        std::string caCertificatePath; ///< CA that signs the listener certificate (PEM); served on GET /cacerts
                                       ///< (remote.https.ca_certificate). Not the client-verification caPath.
        /// Where the node remembers the publication of the bundle it last served, so an ordinary CA
        /// file can be told from a published one that was rewritten by hand (issue #39319). Its own
        /// directory under var/run/, created by the daemon at start (C25); an EMPTY value disables
        /// the record, which only changes what is logged -- never what is served or vouched for.
        /// Not a configuration option: buildHttpServerConfig() leaves this default, tests point it
        /// at a temporary directory of their own.
        std::string caPublicationRecordPath {"var/run/remoted-ca-bundle/record.json"};
        std::string ciphers; ///< TLS 1.3 ciphersuite override
        std::string groups;  ///< TLS key exchange groups; empty -> library default, or what OPENSSL_CONF sets
        ClientVerificationMode verificationMode {ClientVerificationMode::None}; ///< Client-certificate strictness.
        DualStackMode dualStackMode {DualStackMode::Unset}; ///< IPV6_V6ONLY override (IPv6 bind only).
        std::size_t ioThreads {2};                          ///< RESTinio/asio I/O threads (accept + read/write).
        std::size_t workerThreads {4};                      ///< Handler worker-pool size (blocking work offload).
        std::size_t maxBodySize {10U * 1024U * 1024U}; ///< Transport hard cap (backstop above the auth body limit).
        std::size_t readTimeoutSec {10};               ///< Time to receive a full request on a connection, and,
                                                       ///< separately, to complete the TLS handshake before it.
        std::size_t writeTimeoutSec {10};              ///< Time allowed to write a response.
        std::size_t requestTimeoutSec {30};            ///< Time allowed to handle a request end-to-end.
        std::size_t maxUrlSize {2048};                 ///< Max URL size, bytes.
        std::size_t maxHeaderNameSize {256};           ///< Max HTTP header name size, bytes.
        std::size_t maxHeaderValueSize {8192};         ///< Max HTTP header value size, bytes.
        std::size_t maxHeaderCount {64};               ///< Max number of HTTP headers per request.
        std::size_t maxPipelinedRequests {4};          ///< Max in-flight unanswered requests per connection.
        std::size_t concurrentAccepts {2};             ///< Max concurrent in-progress TCP accepts.
        std::size_t bufferSize {8192};                 ///< Socket read buffer size, bytes.
        /// Bytes per chunk for a streamed response body. Per in-flight transfer, so the worst-case
        /// cost is this times the number of simultaneous streams. See remoted.http_stream_chunk_size.
        std::size_t streamChunkSize {64U * 1024U};
        /// Max in-flight (unprocessed) request payload bytes before new requests get 503. 0 disables the limit.
        std::size_t maxInFlightBytes {256U * 1024U * 1024U};
        /// Whether a streamed response may be zstd-compressed for a client that offers it
        /// (remoted.http_response_content_encoding_enabled).
        bool responseContentEncodingEnabled {true};
        /// The decoded bytes one agent may hold at once (remoted.max_inflight_bytes_per_agent as the
        /// module resolves it). Response compressors leave at least this much of the budget free.
        std::size_t agentByteShare {0};
        /// Max simultaneous TCP connections (bounds the read-phase peak: maxParallelConnections * maxBodySize).
        std::size_t maxParallelConnections {256};
        /// Max connections from one address still in the TLS handshake; one more is closed at once
        /// (remoted.max_handshakes_per_source). 0 disables the cap. Established connections are never
        /// counted, so a fleet behind one NAT or load-balancer address is not limited by it.
        std::size_t maxHandshakesPerSource {32};
        /// How often the served certificate is re-evaluated (expiry, and whether caCertificatePath
        /// signs it) after the start-time evaluation -- see IHttpServer::certificateStatus(). Not a
        /// configuration option: buildHttpServerConfig() leaves the default, tests inject a short one.
        std::chrono::seconds certificateStatusInterval {std::chrono::hours {24}};
        /// How often, between two of those evaluations, the CA bundle alone is judged again and its
        /// publication events delivered: a CA that expires in place silences the agents that verify
        /// this manager, so no request would ever notice it (issue #39519). No log line repeats: an
        /// event is posted once per change. Not a configuration option; 0 disables it.
        std::chrono::seconds caBundleRecheckInterval {std::chrono::seconds {60}};
        /// Called by start() with the CA source and the publication-event mailbox it just built,
        /// before the listener accepts anything -- and again on every later start(), with the new
        /// pair. It is how the owner of a logger that is NOT the transport (the GET /cacerts
        /// handler, wired in the facade) gets to drain the mailbox and persist the record in the
        /// request that noticed a change, without this interface growing a method for it (C21b).
        /// Not a configuration option; empty by default, and an empty one is a no-op.
        std::function<void(std::shared_ptr<CaCertificateSource>, std::shared_ptr<CaRecordEventMailbox>)>
            onCaRecordReady {};
    };

    /**
     * @brief Point-in-time snapshot of the public transport's backpressure state.
     *
     * The remoted::http sibling of wazuh::uds_http::TransportDiagnostics (the admin plane
     * publishes that one): the facade adapts this into `remoted.server.budget.*` pull metrics,
     * read only at dump cadence. All zeros is the documented quiescent value -- a server that
     * was never started (or a default IHttpServer implementation) reports it.
     *
     * Accounting boundary: a request shed by the byte budget is refused on the transport's I/O
     * thread BEFORE any route handler runs, so budgetRejectedTotal is the ONLY place those 503s
     * are counted -- they never reach the per-endpoint `remoted.http.*.responses.*` cells.
     */
    struct TransportDiagnostics
    {
        std::size_t budgetAvailableBytes {0};  ///< Bytes the in-flight budget can still admit.
        std::size_t budgetInFlightBytes {0};   ///< Bytes currently reserved by admitted requests.
        std::size_t budgetInFlightCount {0};   ///< Requests currently holding a reservation.
        std::uint64_t budgetRejectedTotal {0}; ///< Requests the budget has shed (cumulative).
        /// Connections currently open on the listener, and the ceiling they are counted against
        /// (`remoted.max_parallel_connections`). Distinct from budgetInFlightCount, which counts
        /// REQUESTS holding a byte reservation: a connection is open from the accept until it
        /// closes, which on a streamed response (POST /download) is the whole transfer.
        ///
        /// This is the only visibility into that ceiling. Reaching it does NOT produce an error:
        /// the transport postpones the accept and the connection waits in the kernel's backlog,
        /// so saturation shows up as latency, never as a counted rejection -- which is exactly
        /// why the level has to be observable.
        ///
        /// Counted from the start of the TLS handshake, when the connection already holds its slot.
        std::size_t connectionsOpen {0};
        std::size_t connectionsMax {0};
        /// Of connectionsOpen, those still in the TLS handshake. An honest one leaves it in
        /// milliseconds, so a level that stays up is peers holding slots without ever speaking TLS.
        std::size_t connectionsHandshaking {0};
        /// Handshakes the deadline (readTimeoutSec) closed, cumulative.
        std::uint64_t handshakeTimeoutsTotal {0};
        /// Connections closed at once because their address already had maxHandshakesPerSource
        /// handshakes in progress, cumulative.
        std::uint64_t handshakeRejectedPerSourceTotal {0};
        /// Of connectionsOpen, those on which no request has carried a valid bearer yet (the ones
        /// still in the handshake included). They may hold half of connectionsMax.
        std::size_t connectionsUnauthenticated {0};
        /// Handshakes closed, after a second or more, to admit another from the same address, cumulative.
        std::uint64_t handshakeEvictedPerSourceTotal {0};
        /// Connections that had not authenticated for a second or more, closed to make room under
        /// connectionsMax, cumulative.
        std::uint64_t connectionsEvictedUnauthenticatedTotal {0};
    };

    /**
     * @brief Transport-agnostic HTTP(S) server interface.
     *
     * Concrete implementations (today RESTinio, tomorrow Boost.Beast + Boost.Asio)
     * live behind this interface so callers -- and every registered endpoint -- stay
     * independent of the underlying library. Routes are registered before start().
     */
    class IHttpServer
    {
    public:
        virtual ~IHttpServer() = default;

        /**
         * @brief Register a route. Must be called before start().
         *
         * @param method            HTTP verb to match.
         * @param path              Path to match (implementation routing syntax). Must start with
         *                          '/'; it is the route's LOGICAL path -- the transport serves it
         *                          under HttpServerConfig::globalPrefix automatically, so callers
         *                          never prefix it themselves.
         * @param handler           Handler invoked on a match.
         * @param countAgainstBudget When false, the route is exempt from the in-flight byte budget
         *                           (no reservation, never shed with 503). Use for tiny liveness
         *                           probes so they stay available under memory pressure.
         * @param mode               Whether the route's handler may answer with a streamed body.
         *                           See ResponseMode: this cannot be decided per response, so a
         *                           route that ever streams must say so here.
         */
        virtual void addRoute(Method method,
                              const std::string& path,
                              RouteHandler handler,
                              bool countAgainstBudget = true,
                              ResponseMode mode = ResponseMode::Buffered) = 0;

        /**
         * @brief Try to reserve @p bytes against the in-flight byte budget, independent of any
         * request's own wire-body reservation.
         *
         * Lets a route handler charge memory it allocates itself (e.g. a decompressed request body)
         * against the same pool that bounds unprocessed request payloads, so concurrent handlers
         * genuinely contend for it instead of each independently reading a "free" figure and all
         * proceeding at once. For a size that isn't known upfront, reserve 0 bytes to obtain a
         * handle and grow it via InFlightBudget::Reservation::grow() as bytes materialize.
         *
         * The bytes stay charged for as long as the returned reservation is kept alive, so tie its
         * lifetime to whatever the reserved bytes actually back -- bundle it into that data's own
         * keep-alive to hold it, or let it fall out of scope to release it.
         *
         * This is an auxiliary (bytes-only) reservation for a request that was already admitted:
         * it neither counts toward the budget's in-flight request count nor, on failure, toward
         * its shed total -- the caller answers its own request (e.g. 413), it does not turn a new
         * one away. If the reservation later becomes the request's resident body (the wire buffer
         * is dropped in its favor), call InFlightBudget::Reservation::promoteToRequest() on it so
         * the request keeps counting as exactly one.
         *
         * @param bytes Bytes to reserve up front (0 is always granted).
         * @return An engaged reservation on success, `std::nullopt` if the budget doesn't have
         *         that much room right now, or if there is no live budget to reserve against (the
         *         server hasn't been started yet).
         */
        virtual std::optional<InFlightBudget::Reservation> tryReserveInFlightBytes(std::size_t bytes) = 0;

        /**
         * @brief Snapshot the transport's backpressure state, for the metrics dump.
         *
         * Callable from any thread at any point in the server's life; before start() (and on
         * implementations that track no budget, like the test fakes) it reports all zeros.
         * Dump-cadence only -- implementations may take a lock.
         */
        virtual TransportDiagnostics diagnostics() const
        {
            return {};
        }

        /**
         * @brief Latest evaluation of the served TLS certificate: days to expiry and whether it
         *        CHAINS to HttpServerConfig::caCertificatePath (the CA `GET /cacerts` hands out).
         *
         * Expiry is evaluated once before the listener starts accepting and again every
         * HttpServerConfig::certificateStatusInterval (that is what `evaluations` counts). The CA
         * half is taken from the same CaCertificateSource `/cacerts` answers from, on every call,
         * so it can never disagree with the endpoint: `caMatchesLeaf`, `caSubjects`, the chain
         * fields and `caReadFailure` describe the file as of the last read -- or, while the file
         * cannot be read, the last good read of it. `caMatchesLeaf` is a real chain validation
         * (ca_bundle::leafChainsToAnyCa(), C33), so a CA that only signs the leaf reads false. The
         * facade publishes it as the `remoted.server.tls.*` pulls and `/cacerts` refuses (503) to
         * serve a bundle that reads `caMatchesLeaf == false`. Callable from any thread; a default-constructed snapshot
         * (nothing known, 0 evaluations) before start() and on implementations that never
         * evaluate, like the test fakes.
         */
        virtual TlsCertificateSnapshot certificateStatus() const
        {
            return {};
        }

        /**
         * @brief Current state of the CA file: the certificates to publish and whether the served
         *        leaf chains to them, taken from one read (see CaCertificateSource).
         *
         * What `GET /cacerts` answers with. Re-read on each call and re-validated whenever the
         * file's content changes, so the PEM handed out and the verdict about it always describe
         * the same bytes. A read that fails keeps the last good snapshot (with `lastReadFailure`
         * set); a readable file with no certificate in it clears it. Callable from any thread; an
         * empty snapshot before start() and on implementations that hold no certificate, like the
         * test fakes.
         */
        virtual CaCertificateSnapshot caCertificateSnapshot() const
        {
            return {};
        }

        /**
         * @brief The generation the served CA bundle may be announced under, from the cache the
         *        source revalidates at most once a second (CaCertificateSource::descriptor()).
         *
         * What the control notify path tells an agent (`ca_generation`): the publication a
         * vouched-for bundle carries, 0 when there is a servable bundle no guard vouched for, and
         * `nullopt` when there is no servable bundle at all. One call per notify on purpose -- it
         * costs at most one read of the file per second per node, however many agents ask (C18) --
         * and no hash of anything ever comes out of here. Callable from any thread; an empty
         * descriptor (`nullopt`) before start() and on implementations that hold no CA, like the
         * test fakes, which is what makes the field absent on a manager without the feature. Also
         * `nullopt` once the listener is gone -- after stop(), or after a bind that fails past TLS
         * setup -- even while the source underneath still holds a perfectly good bundle: this is a
         * generation for a manager this process is serving, and past that point it is not serving
         * anything (issue #39319, C26).
         */
        virtual CaCertificateSource::CaDescriptor caDescriptor() const
        {
            return {};
        }

        /**
         * @brief Current state of the `crl.pem` next to the CA bundle: the CRLs some bundle
         *        certificate signed and their digest, from one reread (CrlSource::snapshot()).
         *
         * What `GET /crl` answers with, and its ONLY production caller: this call CONSUMES
         * `droppedPending` (each drop reaches exactly one snapshot). Rereads on every call. Not
         * conditioned on the listener, like caCertificateSnapshot(): the implementation copies its
         * source pointer under its own mutex and asks the source outside it. Callable from any
         * thread; an empty snapshot before start() and on implementations that hold no CRL source,
         * like the test fakes.
         */
        virtual CrlSnapshot crlSnapshot() const
        {
            return {};
        }

        /**
         * @brief The digest of the served CRL set, from the cache the source rereads at most once
         *        a second (CrlSource::descriptor()).
         *
         * What the control notify announces as `crl_generation`, through
         * makeCrlGenerationProvider(): nullopt means no CRL is served (`null` on the wire). Only
         * while the listener exists, like caDescriptor(): `{}` before start(), after stop() and on
         * implementations that hold no CRL source, like the test fakes -- even while the source
         * underneath still serves a valid set. Never consumes pending drops. Callable from any
         * thread.
         */
        virtual CrlSource::CrlDescriptor crlDescriptor() const
        {
            return {};
        }

        /**
         * @brief The one certificate of the served CA bundle the listener's leaf chains to,
         *        re-serialised (CaCertificateSource::leafSignerPem()).
         *
         * What the legacy WPK delivery pushes to a pre-v5.0.0 agent mid-upgrade: a SINGLE
         * certificate, never the bundle and never its `##` block, because the agent-side installer
         * refuses a drop-in carrying more than one (C7). Bytes written on success; 0 when the leaf
         * chains to nothing in the bundle, there is no servable bundle or there is no leaf, **or the
         * certificate it chains to is not an anchor the agent-side installer would
         * keep** -- not a CA (no `basicConstraints CA:TRUE`), or outside its validity window at the
         * moment of the read (issue #39319, C26 and C33: a valid signature is not enough, since a
         * rotation's overlap is exactly where an expired re-issue of the same key signs the same
         * leaf as the current certificate, and a certificate holding that key under another subject
         * signs it without being its issuer at all); -1 when `capacity` is too small. Callable from any
         * thread; 0 before start(), on implementations that hold no CA like the test fakes, and
         * once the listener is gone -- after stop(), or after a bind that fails past TLS setup --
         * even while the source underneath still holds a servable bundle, which is what keeps this
         * from shipping an anchor for a manager this process is not serving.
         */
        virtual int caLeafSignerPem(char* /*buffer*/, std::size_t /*capacity*/) const
        {
            return 0;
        }

        /**
         * @brief What `GET /tls` publishes: the served leaf as loaded by start() (descriptor, when it
         *        was loaded, its configured path) and the CA file from one caCertificateSnapshot()
         *        read, with its configured path (see TlsInventory).
         *
         * `listener` is engaged only while the server is accepting -- between start() and
         * stopAccepting() -- so the route can answer 503 instead of describing a certificate nothing
         * is serving. The CA half is read on every call, like caCertificateSnapshot(); the leaf half
         * is computed once per start(). Callable from any thread; an empty inventory before start(),
         * after stopAccepting(), and on implementations that hold no certificate, like the test fakes.
         */
        virtual TlsInventory tlsInventory() const
        {
            return {};
        }

        /**
         * @brief Start listening. Throws on bind/TLS/configuration failure.
         *
         * @param config Server configuration.
         */
        virtual void start(const HttpServerConfig& config) = 0;

        /**
         * @brief Stop ACCEPTING new connections/requests and drain the handler worker pool.
         *
         * Guarantees, once this returns: (1) no RouteHandler will ever be invoked again --
         * every handler dispatch that was already queued has completed; (2) the underlying
         * I/O runtime is deliberately left ALIVE, so a response to a request that was already
         * handed off before this call (e.g. to a downstream forwarder) can still be delivered
         * safely via IHttpResponder::send() from any thread, at any point afterward; (3) the
         * worker pool is gone, so IHttpResponder::stream() called afterward starts no transfer:
         * it answers 503 through send() instead. A caller that may still stream from its own
         * threads (the /download fallback's lookup workers) should drain them BEFORE this call,
         * so their transfers run on a live pool.
         *
         * Call this BEFORE tearing down anything an in-flight handler might still call into
         * (a downstream client/forwarder) -- that is what makes finishing that in-flight work
         * afterward, and only then calling stop(), safe. Idempotent; safe if never started.
         */
        virtual void stopAccepting() noexcept = 0;

        /**
         * @brief Fully stop: stopAccepting() (if not already done) plus release the I/O
         * runtime itself.
         *
         * @warning Once this returns (or once the IHttpServer is destroyed), any previously
         * handed-out IHttpResponder MUST NOT call send() again -- doing so is undefined
         * behavior (the connection's I/O runtime is gone). Callers that hand responders to
         * asynchronous work (e.g. a downstream forwarder) must ensure that work has already
         * completed -- via stopAccepting() plus draining that work -- before calling this.
         * Idempotent; safe if never started.
         */
        virtual void stop() noexcept = 0;
    };

} // namespace remoted::http

#endif // _REMOTED_HTTP_SERVER_INTERFACE_HPP
