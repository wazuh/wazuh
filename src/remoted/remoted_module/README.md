# remoted module (C++ worker bridge)

A self-contained C++17 module that `remoted` launches in its own thread, receiving a
configuration struct to initialize itself. It mirrors the pattern `modulesd` uses for
`inventory_sync_server` / `vulnerability_scanner`, but integrates via **direct link**
instead of `dlopen`, and passes configuration as a **typed C struct** instead of
a serialized `cJSON`.

This is the isolation boundary between remoted's C code and C++: everything under this
directory is C++, and the only file remoted's C sources include is
[`include/remoted_module.h`](include/remoted_module.h).

## Layout

```
remoted_module/
├── include/                        # public surface (the only C↔C++ contact)
│   ├── remoted_module.h            # C-ABI: config struct + start/stop + TLS helpers (see Contract)
│   └── remotedModule.hpp           # public C++ Singleton facade
├── src/
│   ├── remotedModule.cpp           # extern "C" shims + facade delegation + log sink definition
│   ├── remotedModuleFacade.hpp     # worker thread + lifecycle; owns the HTTP server + auth + endpoints
│   ├── auth/                       # ns remoted::auth — framework-agnostic JWT bearer auth (see below)
│   │   ├── authTypes.hpp/.cpp          # shared contract: AuthenticatedRequest/Payload/AuthError/AuthConfig
│   │   ├── authMiddleware.hpp/.cpp     # AuthMiddleware::authenticate() + publicErrorFor() (the 401 classes)
│   │   ├── credentialRejection.hpp     # isCredentialRejection(): which AuthErrors the throttled
│   │   │                               #   credential-rejection WARN counts (see Diagnostics)
│   │   ├── iAgentKeystore.hpp          # key-lookup interface
│   │   ├── keystore.hpp/.cpp           # client.keys reader + hot-reload watcher
│   │   ├── addressRule.hpp/.cpp        # the client.keys ip column as an address rule
│   │   ├── passwordKeySource.hpp/.cpp  # /etc/wazuh-manager/authd.pass -> HKDF key of the shared-key wazuh-enroll+jwt, see Agent enrollment below
│   │   └── tokenKeySource.hpp/.cpp     # /etc/wazuh-manager/enrollment_tokens.json -> per-token HKDF keys (read-only replica of authd's store)
│   ├── common/                     # ns remoted::common — leaf utilities with no layer of their own:
│   │                               #   logThrottle.hpp (rate-limited logging), zstdDecoder.hpp/.cpp,
│   │                               #   zstdEncoder.hpp/.cpp (streaming zstd-3 encoder, the counterpart of zstdDecode),
│   │                               #   vdClient.hpp/.cpp (cached VD feed-offset UDS client, see below),
│   │                               #   requestOutcomeMetrics.hpp (per-endpoint responses.* + latency),
│   │                               #   installPaths.hpp (socket and data paths, relative to the home;
│   │                               #   the shared group directory, absolute under /etc/wazuh-manager)
│   ├── decoding/                   # ns remoted::decoding — request-body Content-Encoding policy (see below)
│   ├── http_server/                # ns remoted::http — transport-agnostic HTTP(S) sub-layer (see below);
│   │                               #   tlsCertificateStatus.hpp/.cpp = served-certificate expiry + CA
│   │                               #   coherence evaluation and its daily monitor thread (the bundle
│   │                               #   itself is shared_modules/ca_bundle's; re-exported from here);
│   │                               #   caCertificateSource.hpp/.cpp = the CA file as ONE read:
│   │                               #   certificates re-serialised (parse cached by content hash) + the
│   │                               #   verdicts, judged against the clock on every call;
│   │                               #   fileRead.hpp/.cpp = bounded, injectable POSIX read + failure cause;
│   │                               #   endpointRateLimiter.hpp/.cpp = token bucket per endpoint;
│   │                               #   the full file list is in the sub-layer's own tree below
│   ├── endpoints/                  # ns remoted::endpoints — endpoint contract + auth gateway + one file
│   │                               #   pair per route (full tree under "Endpoints" below); endpoint.hpp
│   │                               #   also carries the remoted.auth.reject.* catalog
│   ├── control/                    # ns remoted::control — 5.x agent control messages (/control);
│   │                               #   metrics.hpp = remoted.control.* catalog
│   ├── scanvd/                     # ns remoted::scanvd — on-demand VD re-scan passthrough (/scan/vd,
│   │                               #   see below); scanVdMetrics.hpp = remoted.scanvd.* catalog
│   ├── enrollment/                 # ns remoted::enrollment — POST /enroll, bridges to authd (see below)
│   └── downstream/                 # ns remoted::downstream — async UDS forwarding + limiter (see below);
│                                   #   forwarderMetrics.hpp = remoted.forwarder.* failure catalog
├── test/unit/                      # GoogleTest tests (C-ABI black-box + HTTP server + auth + gateway)
└── tools/                          # CLIs for an installed manager; dependencies in requirements.txt
    ├── wire_jwt.py                 # the shared bearer minter every sender imports; --self-test
    │                               #   reproduces the frozen vectors the C++ side is pinned to
    ├── send_stateless.py           # CLI to sign + POST /stateless for manual/E2E testing (see below)
    ├── send_agent_json.py          # CLI to sign + POST /stats and /config, and check the answer
    │                               #   (the deletion has no remoted route: see
    │                               #    inventory_sync_server/tools/send_delete_agent.py)
    ├── send_control.py             # CLI to sign + POST /control (startup/notify/shutdown scenarios)
    ├── send_scan_vd.py             # CLI to sign + POST /scan/vd, incl. offset match/mismatch (see below)
    ├── send_download.py            # CLI to sign + POST /download: config/WPK, the 403 authorization
    │                               #   case, and a concurrency+RSS check (see below)
    ├── send_enroll.py              # CLI for POST /enroll in all three modes (open / password / mTLS)
    ├── auth_class_matrix.py        # runs on a real manager: every 401 authentication class
    │                               #   asserted by status, error code and WWW-Authenticate challenge
    ├── monitor.py                  # samples remoted from /proc while a load test runs (connections,
    │                               #   threads, fds, RSS, CPU as a counter delta) -- pairs with
    │                               #   send_download.py; NOT the metrics scraper
    ├── requirements.txt            # requests (HTTP/TLS) and zstandard (compressed payloads)
    └── load_balancer/              # reproducible proxy lab: NGINX/HAProxy configs (working AND
                                    #   deliberately broken ones), a second manager node, cert
                                    #   generation and a PASS/FAIL runner -- its own README.
                                    #   Operator-facing counterpart: docs/ref/modules/remoted/load-balancers/
```

Each internal concern is a folder under `src/` (namespaced, PRIVATE, reachable by prefix —
`"auth/...`", `"common/...`", `"decoding/...`", `"http_server/...`", `"endpoints/...`",
`"control/...`", `"scanvd/...`", `"downstream/...`", and `"enrollment/...`" — since `src/` is on
the include path). Endpoints are flat files under `src/endpoints/`, except `POST /enroll`, whose
handler is `src/enrollment/enrollmentEndpoint.hpp/.cpp`.

## HTTP(S) server sub-layer (`src/http_server/`)

Transport only. The module exposes an HTTPS endpoint behind a **transport-agnostic interface** so
the underlying library (today RESTinio, likely `Boost.Beast + Boost.Asio` later) can be swapped
without touching any registered endpoint.

Metrics: the transport's backpressure state is published as the `remoted.server.budget.*` pulls
(via `IHttpServer::diagnostics()`), and the served certificate's health as the
`remoted.server.tls.*` pulls (via `IHttpServer::certificateStatus()`) — see the
[Metrics catalog](#metrics-catalog).

```
src/http_server/
├── IHttpServer.hpp          # neutral interface + types (Method/HttpRequest/HttpResponse/
│                            #   IHttpResponder/HttpServerConfig). No transport types leak here.
├── inFlightBudget.hpp       # global in-flight byte budget + RAII Reservation (backpressure/503)
├── tlsCertificateStatus.hpp/.cpp # served-leaf expiry + chain verdict + TlsCertificateMonitor (pure
│                            #   functions over X509); re-exports ca_bundle's X509Ptr,
│                            #   serializeCertificates() and leafChainsToAnyCa() into remoted::http
├── certificateDescriptor.hpp/.cpp # one certificate as GET /tls reports it (RFC 2253 names, SANs, epoch
│                            #   validity; identity and bundle hash come from ca_bundle)
├── tlsInventory.hpp/.cpp    # TlsInventory (served leaf + CA snapshot from ONE call) and the GET /tls document
├── caCertificateSource.hpp/.cpp # the CA file as ONE bounded read: parse cached by content hash, verdicts
│                            #   judged against the clock on every call (GET /cacerts, GET /tls, notify)
├── caPublicationRecord.hpp/.cpp # the private record of the bundle's last publication (var/run/remoted-ca-bundle/)
├── caRecordEvents.hpp/.cpp  # CaRecordEvent derivation + the bounded CaRecordEventMailbox
├── crlSource.hpp/.cpp       # `crl.pem` next to the CA bundle as ONE bounded read: the CRLs a certificate of
│                            #   the current bundle signed + their digest (GET /crl, notify `crl_generation`)
├── crlGenerationProvider.hpp # the notify's `crl_generation` provider over a weak IHttpServer
├── fileRead.hpp/.cpp        # bounded, injectable POSIX read + failure cause
├── endpointRateLimiter.hpp/.cpp # token bucket per endpoint (GET /cacerts, GET /crl, POST /enroll)
├── headerUtils.hpp          # case-insensitive header lookup + acceptsZstd() (Accept-Encoding offer, RFC 9110 q)
├── compressingResponder.hpp/.cpp # IHttpResponder decorator: zstd-compresses a streamed response
│                            #   (reservation, headers, plain fallback)
├── zstdCompressingByteSource.hpp/.cpp # IByteSource decorator: one zstd frame over the plain source;
│                            #   holds the compressor's budget reservation
├── httpServerConfig.hpp/.cpp# buildHttpServerConfig(): C-ABI struct -> HttpServerConfig (+ fallbacks)
├── httpServerFactory.hpp    # makeHttpServer() -> the single transport swap point
├── handshakeLedger.hpp/.cpp # connections holding a slot, which are mid-handshake and from where; the
│                            #   per-source handshake cap (RESTinio-free, unit-tested without a socket)
├── handshakeMetrics.hpp     # names of the handshake-guard pulls (remoted.server.connections.handshaking,
│                            #   remoted.server.handshake.*)
├── connectionIdSource.hpp   # atomic ids for the listener's connections (RESTinio-free); handed to RESTinio
│                            #   by the connection_factory_t specialization in RestinioHttpServer.cpp
├── guardedTlsSocket.hpp     # PRIVATE to the .cpp: RESTinio's TLS socket + a deadline on the handshake
│                            #   (traits customization point; see "TLS handshake guard" below)
└── RestinioHttpServer.hpp/.cpp # RESTinio + OpenSSL implementation (PImpl hides RESTinio in the .cpp)
```

- **TLS handshake guard (`guardedTlsSocket.hpp`, `handshakeLedger.hpp`):** RESTinio
  0.7.x takes one of `max_parallel_connections`' slots when it accepts a socket, but arms the
  connection's first timer only in the handshake's *success* callback
  (`connection_t::init()` → `prepare_connection_and_start_read()`). `read_next_http_message_timelimit`
  therefore never covered the handshake, contrary to what this module used to say, and a peer that
  connected and sent nothing held its slot until it chose to leave: 256 such sockets locked every
  agent out. Two guards close it, without patching RESTinio:
    1. **A deadline on the handshake**, equal to `remoted.http_read_timeout` (no new knob: it is the
       window an honest peer already gets to send its request, and a handshake takes milliseconds).
       `ServerTraits` uses `GuardedTlsSocket` (a `tls_socket_t`) as its stream socket, and its
       `prepare_connection_and_start_read()` overload — found by ADL, preferred as the exact match —
       runs RESTinio's handshake plus a `steady_timer`, both on one strand. On expiry the TCP socket
       is shut down in both directions, which fails the handshake whatever step it is in (a pending
       read gets EOF, a later one fails at once); RESTinio's own failure path then closes the
       connection and frees the slot. Two RESTinio specializations carry the policy in
       (`socket_type_dependent_settings_t::handshake_guard()`, `socket_supplier_t`). **Re-check these
       three customization points, and the connection factory below, when RESTinio is upgraded.**
    2. **A per-source cap on handshakes in progress** (`remoted.max_handshakes_per_source`, default
       32, 0 disables): one more connection from an address that already has that many mid-handshake
       is closed at once. The deadline alone only turns "hold forever" into "reconnect every few
       seconds", which one host does as cheaply. Only connections *in the handshake* count — an
       honest one leaves it in milliseconds — so a fleet behind one NAT or L4-balancer address, which
       shares all its *established* connections, is not limited by it. A cap on all connections per
       source was rejected for exactly that reason.

  The same ledger fixes `remoted.server.connections.open`, which was counted from RESTinio's
  `accepted` notice (sent only after a successful handshake) against its `closed` notice (sent after
  a failed one too): it underflowed on every port scan, plain-HTTP probe or rejected client
  certificate, and never saw a stalled socket. A connection is now counted from the start of its
  handshake — when it already holds its slot — to its close notice, keyed by connection id so a
  repeated or unmatched notice is a no-op. The handshake itself is NOT released through the id:
  `beginHandshake()` returns a `HandshakeLedger::Share`, owned by the connection's `HandshakeState`,
  which gives that handshake's unit back exactly once (its handler releases it, its destructor is the
  backstop). Keyed by id, two handshakes under one repeated id counted twice and released once, and
  the extra unit kept one slot of the address until remoted restarted. Both guards are WARN-logged
  (throttled, with the count and the last peer) and counted: `remoted.server.connections.handshaking`,
  `remoted.server.handshake.{timeouts,rejected_per_source}.total`.

  **Making room: a limit that is reached closes the oldest connection that never authenticated
  (`handshakeLedger.hpp`).** A limit that only refuses, or only waits, belongs to whoever got there
  first. The ledger therefore also knows, for every connection, when it was accepted, whether a
  request on it ever carried a valid bearer (`AuthGateway` calls `HttpRequest::onAuthenticated`, which
  the transport binds to `HandshakeLedger::markAuthenticated()`), and how to close it (a handle the
  handshake guard registers with `admit()`). Two limits use it:

  - *The per-source cap.* When an address already has `remoted.max_handshakes_per_source` handshakes
    in progress, its oldest one is closed and the newcomer admitted, instead of the newcomer being
    refused.
  - *The connection ceiling.* Connections that have not authenticated — still in the handshake, or
    established and silent, or only used for `GET /`, `GET /cacerts` or `POST /enroll` — may hold half
    of `remoted.max_parallel_connections` (a constant, at least one slot). When they hold more, or
    every slot is taken, the oldest of them is closed. RESTinio stops accepting at the ceiling, so
    this is decided by the connection that takes a slot, and looked at again a moment later
    (`makeRoom()`, on a timer of the handshake guard) when nothing could be closed then: with every
    slot taken no further accept would come to ask. That includes the connection that took the last
    slot while every other one was an agent's: its own accept never closes it, so it is looked at
    once it is a second old.

  **Only a connection that has been open for a second (`EVICTION_MIN_AGE`) is ever closed this way.**
  An honest connection authenticates well inside that time, so many agents connecting at once (a
  manager restart, a fleet behind one address) never close each other: with nothing old enough the
  cap refuses the newcomer and the ceiling makes the accept wait, exactly as before. Always closing
  the oldest was rejected for that reason — under an honest burst it closes the connections closest
  to finishing. What this does not cover: a peer that renews all its connections within the second
  still holds the limit — for the per-source cap that needs no timing, because an address that keeps
  opening more connections than the cap displaces its own handshakes as they turn a second old, so
  the others behind that address are refused in the meantime and get in by retrying; other addresses
  are not affected. And an enrolling agent is always among the unauthenticated, so its request
  has to finish within a second while the ceiling is under pressure; when it does not, authd may
  still complete the registration the agent never got the answer to, and the agent's retry is then
  refused as a duplicate name until the entry is removed or old enough to be replaced
  (`auth.force.after_registration_time`). A connection is closed by
  shutting its socket down on the strand that owns it at that moment (the handshake's, then the
  connection's own), which fails RESTinio's pending operation; RESTinio then closes it and its
  `closed` notice uncounts it. An established connection is shut down without cancelling anything:
  RESTinio ignores a read that ends as aborted, and the connection would then be destroyed without
  that notice and stay counted. The handle holds only weak references: the ledger outlives the server
  run, and nothing of the io_context may outlive it. Each closed connection is counted for one cause
  (`handshake.timeouts`, `handshake.evicted_per_source` or `connections.evicted_unauthenticated`)
  and WARN-logged, throttled.

  **The per-source cap is recommended off (`0`) for a listener that only sees a balancer or NAT
  address.** The cap isolates addresses from one another and nothing finer: the transport has no
  other identity for a peer before its handshake ends. When one address is the whole fleet there is
  no other address to protect, and the cap only moves the point at which unfinished handshakes keep
  honest ones out from the limits of `max_parallel_connections` down to its own value.
  Two alternatives were weighed and not taken. Counting against the cap only the handshakes older
  than a grace period would admit any number of young ones from a single address, which is the cap
  turned off for exactly the peer it exists for, while an address at the cap with old handshakes
  already admits the newcomer by closing its oldest. Reading the client address from the PROXY
  protocol would give the cap the right key, but it is a listener-wide wire change (a listener that
  expects the preamble refuses every direct agent) and needs its own option and trust rule for who
  may send it. The operator documentation states the shared-address case and the setting.

  **Connection ids are unique per server run (`connectionIdSource.hpp`).** The ledger, the connection
  level and the `verification_mode=full` verdicts are all keyed by RESTinio's connection id. RESTinio
  0.7.x numbers connections with a plain post-increment in `connection_factory_t::create_new_connection()`,
  which runs on the acceptor's executor — the `io_context` itself, not a strand — so with more than one
  I/O thread two connections created at the same moment could get the same id. Each such pair leaked
  one handshake slot of its address for good, until a fleet behind one load-balancer address was
  refused. `RestinioHttpServer.cpp` specializes `restinio::impl::connection_factory_t<ServerTraits>`:
  RESTinio 0.7.10's factory with the ids taken from an atomic counter, and `start()` `static_assert`s
  that it is the one in use. Serializing the accepts (one at a time, connection created inline) would
  also keep the ids unique, but gives up the accept-burst headroom of `http_concurrent_accepts`.

- **Certificate status (`tlsCertificateStatus.hpp`, `IHttpServer::certificateStatus()`):** when
  `start()` builds the TLS context it evaluates the leaf it just loaded — days to `notAfter`
  (negative once expired) and whether it **chains** to `HttpServerConfig::caCertificatePath` (the CA
  `GET /cacerts` hands out; any `CERTIFICATE` block of the file is offered as a trust anchor, so a
  bundle works), which is [`ca_bundle`](../../shared_modules/ca_bundle/README.md)'s
  `leafChainsToAnyCa()` — a real `X509_verify_cert()` with OpenSSL's default flags ([`ca_bundle`'s D-8](../../shared_modules/ca_bundle/README.md#design-decisions)), so an
  expired CA, one without `CA:TRUE` and one that merely signs the leaf under another subject all
  read `false` — logs the
  result (ERROR expired / leaf does not chain to the CA, WARN < 30 days / CA unreadable, WARN/INFO
  for the chain verdict from `chainValidates()`, the bundle as sole trust store, INFO for the
  generation a stamped bundle is published under and WARN naming the guard that refused to vouch for
  one) and records it
  **before** `run_async`, so no request can ever read "not evaluated yet". A `TlsCertificateMonitor` (own
  thread parked on a `condition_variable::wait_for`, the module's canonical periodic-task shape —
  RESTinio's `run_async()` keeps its `io_context` private, so no timer there) re-evaluates and
  re-logs every `HttpServerConfig::certificateStatusInterval` (24 h; tests inject 1 s — it is not a
  configuration option) and is stopped in `stopAccepting()` before the worker-pool join. Between two
  evaluations the same thread runs a recheck every `HttpServerConfig::caBundleRecheckInterval` (60 s,
  not a configuration option either; 0 disables it): `CaCertificateSource::snapshot()` and a
  delivery of the record events, no status recorded and no evaluation line repeated. It exists
  because a CA that expires in place makes verifying agents fail their handshake, so no request is
  left to notice it. The leaf
  compared is the one in the `SSL_CTX` (constant until restart); the CA is re-read from disk at every
  tick. `certificateStatus()` is a default `{}` on the interface, so the test fakes need nothing.

- **Endpoint registration:** `addRoute(Method, path, handler)` before `start()`. Paths are
  **logical**: the transport serves every route under `HttpServerConfig::globalPrefix`
  (`<remote><https><global_prefix>`, schema default `/wazuh-manager/`; `/` means no prefix — the
  transport also treats `""` so, but the config reader rejects an empty value). With a prefix in effect the
  unprefixed paths answer `404`, and the health route `"/"` is registered as the bare prefix so
  `GET /<prefix>` and `GET /<prefix>/` both answer. `request.target` is **never rewritten** — the
  router matches the raw (prefixed) target, so agents send the full prefixed path and proxies must
  forward it untouched (the bearer token does not bind it: a mismatch is a `404`). Matching is
  exact: routes are registered case-sensitive (`path2regex::options_t::sensitive(true)`), and a
  path containing any percent-encoding answers `404` before the route runs (RESTinio's express
  router would otherwise decode `%63` to `c`), so the auth gateway, the rate-limit gates and the
  handlers only ever see the exact spelling; the one tolerance kept is a single trailing `/`.
  Canonicalization lives in one place
  (`normalizeGlobalPrefix()`, called by `RestinioHttpServer::start()`; invalid values throw like
  a missing certificate). Public HTTPS listener only — the local admin socket is not prefixed.
- **Two-phase shutdown:** `stopAccepting()` closes the acceptor and drains the handler worker pool
  while deliberately leaving the I/O runtime alive (so an in-flight deferred reply can still be
  delivered); `stop()` calls `stopAccepting()` first, then releases the I/O runtime. See *Deferred
  forwarding*'s Lifecycle note below for why the order matters. A streamed transfer runs on that
  worker pool, so `stream()` reaches it through a gate `stopAccepting()` closes before the join: a
  `stream()` asked for afterwards (a late answer from a thread the listener does not own) is answered
  `503` through `send()` and never touches the freed pool.
- **Async handlers (non-blocking I/O threads):** a raw handler is
  `void(std::shared_ptr<const HttpRequest>, std::shared_ptr<IHttpResponder>)`. Each request is
  dispatched to a bounded worker pool with a **deferred response**, so RESTinio's I/O threads never
  block on slow handler work (disk, calls to other APIs). A handler may respond inline or capture the
  request and responder, offload the blocking work, and call `responder->send(...)` later from any
  thread. The request is a `shared_ptr<const>` so it can travel across deferred pipeline stages;
  keeping it alive keeps its in-flight byte reservation charged (see below).
- **Memory management (layered):** the worker-pool queue is unbounded on its own, so five layers
  bound memory:
    1. **In-flight byte budget** — the transport reserves each request's payload (`body + a small
       per-request overhead`) against a global budget *before* handing it to the worker pool. When
       the budget is exhausted the request is shed with a plain **`503 Service Unavailable`**
       (server-capacity load-shedding, not rate-limiting; no `Retry-After` — the agent
       runs its own retry/backoff) instead of queueing, giving the backpressure the raw asio pool lacks. The reservation is an RAII token living in the request's
       shared context alongside the single payload copy; it is released the instant the context's
       last owner drops it. The **handler controls that**: dropping the request shared_ptr (or calling
       `AuthenticatedRequest::payload.release()`) frees the payload buffer AND the reservation together
       — even while a deferred reply is still outstanding, since the responder no longer co-owns the
       buffer (see *Single-copy payload*). Configured via remoted (`max_inflight_bytes`). Routes
       registered with `countAgainstBudget=false` (the liveness `GET /`) are **exempt**, so the probe
       stays `200` under memory pressure instead of being shed (which would make an LB pull the node).
       The same budget also backs **body decoding** (`decoding/bodyDecoder.hpp`): a
       `Content-Encoding: zstd` request additionally reserves the decoder's own buffers (briefly) and
       its decompressed output (for as long as the payload lives), via
       `IHttpServer::tryReserveInFlightBytes()` and `Reservation::grow()`. So a compressed request
       holds up to three concurrent reservations — wire body, decoder buffers, decoded output — which
       is correct: all three are genuinely in memory at that moment. Exhausting the budget there
       answers **`413`** (the request is too big for the capacity free *right now*), not `503`.
       Only the *admission* reservation carries the request-level accounting: decoder reservations
       are uncounted (`InFlightBudget::tryReserveUncounted()` — bytes only, and their refusal is
       not a shed), and when the wire buffer is dropped in favor of the decoded body, the output
       reservation is promoted (`Reservation::promoteToRequest()`) to inherit the request's
       identity. That keeps `budget.inflight.requests` at exactly one per admitted request and
       `budget.rejected.total` moving only on admission sheds — the decoder's `413` is counted in
       `remoted.auth.reject.body_too_large` instead.
       A zstd-compressed **response** (`/download`, see *Streamed responses*) draws on the same budget
       in the other direction: the compressor reserves its own memory before it is created, holds it for
       the whole transfer and frees it when the transfer finishes, fails or the client leaves (the
       reservation lives in the byte source and is released when the source is destroyed). The amount is
       `ZstdEncoder::estimateMemory(size)` plus one input and one output buffer, with the file size
       declared to zstd so a small file is not charged for a window it never uses. Measured with zstd
       1.5.7: 3 663 393 bytes with no size, 640 209 for 20 KiB, 2 614 817 for 1 MiB and 3 663 393
       again from 10 MiB up; the two buffers are 131 072 and 131 591 bytes, bounded to
       `max(size, 4096)` when the size is known. **A compressor never takes the budget below
       `max(maxBodySize + 4 KiB, maxBytes / 2, agentByteShare)` free**: the first term is the minimum
       `start()` enforces, enough to admit one maximum request; the other two are an agent's byte share
       (half the budget by default, `HttpServerConfig::agentByteShare` when the facade resolves a larger
       `remoted.max_inflight_bytes_per_agent`), what admitting and decoding one agent's requests need
       (`BodyDecoder` reserves its window and output from the same budget, and a refusal there is a
       `413` the agent reads as "too large"). `InFlightBudget::tryReserveUncountedKeeping(bytes, keep)`
       checks that floor and reserves in one atomic step, and a response that does not fit goes out
       plain. The floor exists because the reservation comes out of the budget that admits every request:
       without it, about 68 simultaneous downloads with no size hint (256 MiB / 3 926 056 bytes each)
       would exhaust the default 256 MiB and every other route would answer `503`; with it, compressed
       downloads hold at most half of it (less with a larger agent share), and a slow reader that keeps
       its transfer open cannot take more. The requests admitted meanwhile share what the downloads
       leave, not the whole budget. There is no option for it. Like the
       decoder's, the reservation is uncounted, so it does not move `budget.inflight.requests` or
       `budget.rejected.total`.
    2. **`maxBodySize`** — per-request read-phase cap (RESTinio rejects an oversized `Content-Length`
       early by closing the connection). *Note:* RESTinio 0.7.10 has no dynamic pre-body hook, so the
       budget is charged once the body is already buffered; `maxBodySize` is what bounds a single
       request's peak.
    3. **`maxParallelConnections`** — bounds simultaneous connections, so the read-phase peak (bodies
       still arriving, before they reach the budget) is bounded by `maxParallelConnections *
       maxBodySize`. A slot is taken at accept, *before* the TLS handshake; the *TLS handshake
       guard* above bounds how long a peer that never completes one can hold it, and how many one
       address can hold that way.
    4. **Deferred-work limiter** (`max_deferred_requests`) — a **count**-based sibling of the byte
       budget (`downstream/deferredWorkLimiter.hpp`) that bounds how many requests are **parked
       awaiting a downstream service**. A `Slot` is acquired before forwarding and held (RAII) until
       the reply is sent; when full, the forwarder sheds with the same plain **`503`**. This is the
       second phase of a two-phase backpressure: the byte budget covers *receive + send* (and is
       released once the payload has been sent), the deferred limiter covers *the wait*.
    5. **Per-agent share** (`max_requests_per_agent`, default 6; `max_inflight_bytes_per_agent`,
       default half of `max_inflight_bytes`) — layers 1–4 are global, so on their own one enrolled
       agent could fill every one of them. The agent holds its own key and can mint as many bearers
       as it likes, so a single agent could take the whole byte budget through zstd and all 128
       deferred slots. Every other agent then got a `503`, ingest on `/stateless` included.
       `AgentRequestLimiter` (`endpoints/agentRequestLimiter.hpp`) counts, per **verified** agent id,
       the requests open and the decoded-body bytes they hold. The `AuthGateway` acquires a `Slot`
       right after the token is verified and the wire-body cap passes, and before the body is
       decoded. It charges the body to that slot **while it decodes**: the decoder offers every growth
       of its output to the slot (`IBodyDecoder`'s `DecodeCharge`) before it reserves shared budget
       for it, refunds a charged growth the shared budget then refuses (the decoder retries it at
       exactly the bytes needed, which would otherwise be charged a second time), and an unencoded
       body is charged whole once `decode()` returns. A refused growth answers `503` only when it
       is what ended the decode: a refused doubling whose smaller retry fits decodes as usual.
       Charging only after
       decoding was not enough: each of one agent's parallel zstd frames held up to the route's cap
       of the *shared* budget for its whole decode — the agent's entire share on `/stateful` — before
       the share check ever ran, so a few frames that merely claimed a large size starved the fleet
       in a loop. Only then does the gateway wrap the responder in an `AdmittedResponder` that holds
       the slot until the reply leaves:
       - a buffered reply releases it when the reply is handed to the transport;
       - a streamed one moves it into the stream source (`AdmittedByteSource`), which the transport's
         pump drops when the transfer ends (finished, failed, peer gone, or teardown), so a slow
         `/download` counts for as long as it runs;
       - a responder dropped unanswered releases it in its destructor.

       `send()`/`stream()` may race (the forwarder's pool thread against the gateway's 500 after a
       handler throws). The transport's send-once keeps the reply safe; an atomic flag in
       `AdmittedResponder` makes only the first caller touch the slot, which is not thread-safe on
       its own — a double release would let the agent past its cap and wrap its byte total.

       Releasing on the reply, not when the request object dies, is deliberate. The deferred
       forwarder drops the request at *send* time to free the byte budget, long before the
       downstream answers, and `/download` releases its payload before it streams. A slot tied to the
       request would therefore stop counting exactly while the agent is waiting.

       Over the request cap, or over what the agent's other open requests leave of its byte share,
       the answer is a plain **`503`**, with no `Retry-After`, as for every other shed. It is counted
       as `remoted.auth.reject.agent_busy` and logged through a throttled WARN that names both
       options. A body larger than the whole share is a `413` from the decoder (below). The table
       holds only agents with a request open: an entry is erased when its count drops to 0, so the
       table never grows with the number of agents, only with the requests in flight, which
       `max_parallel_connections` already bounds.

       Six requests is above an honest agent's peak. The agent's HTTPS client runs four blocking
       threads (control, stateless, stateful, reporter), plus one WPK download thread during an
       upgrade, and drains every module's `/stateful` sessions through one queue. The byte share is
       what lets `/stateful` accept a body far larger than every other route's (see
       [Body decoding](#body-decoding-srcdecoding)) without letting that agent hold the budget:
       whatever its requests and routes, one agent holds at most half of it by default, and the rest
       of the fleet keeps the other half.

       What this layer does **not** bound is downstream work remoted has given up on. At
       `downstream_stateful_response_timeout` remoted answers the agent `503` and frees its slot, but
       inventory-sync keeps the admitted session queued. So inventory-sync keeps its own per-agent
       count of pending sessions ([its D28](../../wazuh_modules/inventory_sync_server/README.md#design-decisions-d1d40)) rather than relying on this one. That `503` carries
       `Retry-After` (`downstream_stateful_retry_after`, 20 s): the agent re-sends the same session
       on it, and without the delay the copy lands while the first one is still being applied, the
       two race on the same documents and the loser is answered `503 indexer contention`.

       Both options are internal options rather than XML, because they bound a misbehaving agent,
       which is not something an operator tunes per deployment.
- **Single-copy payload + early release:** the payload is copied exactly **once** — into the shared
  `RequestContext`. RESTinio's original buffer is freed on the I/O thread right after (the responder
  is a pre-created `response_builder` that no longer holds the request handle), the auth middleware
  authenticates from the headers alone (the body is not part of the token), and `AuthenticatedRequest::payload` is a
  zero-copy `string_view` into that single copy (kept alive by a keep-alive to the context). A
  handler can therefore **forward the payload, release it + its budget, and still reply later**:
  `payload.release()` (or dropping the request) drops the buffer + reservation while the responder
  survives to answer the agent when a downstream service responds. The small identity fields
  (`agentId`, `method`, `requestTarget`) are owned, so they outlive an early release.
  > Because the byte budget is released at forward, a request *parked waiting on a downstream service*
  > no longer counts against `max_inflight_bytes` — the **deferred-work limiter** (above) is what
  > bounds that phase.
- **Configuration** (via the C-ABI struct; no environment-variable fallback anywhere anymore).
  The fields fall in five groups. Most fall back to a built-in default when `<=0`/empty; the
  exceptions carry their own encoding, noted where they appear (`downstream_stateful_retry_after`,
  where `0` means "no header"; the rate limits and `max_handshakes_per_source`, where `0` is a real
  setting and a `_set` flag or the `-1` sentinel means "unset"; `verification_mode`, unset = `-1`;
  and the booleans `http_content_encoding_enabled` and `http_response_content_encoding_enabled`). The struct itself is
  [`include/remoted_module.h`](include/remoted_module.h).
    1. RESTinio tuning: `io_threads`, `http_worker_threads`, `http_read_timeout`,
       `http_write_timeout`, `http_request_timeout`, `http_max_url_size`,
       `http_max_header_name_size`, `http_max_header_value_size`, `http_max_header_count`,
       `http_max_pipelined_requests`, `http_concurrent_accepts`, `http_buffer_size`,
       `http_stream_chunk_size` (the `/download` chunk), `http_content_encoding_enabled`,
       `http_response_content_encoding_enabled` --
       `remoted` populates these from the `remoted.http_*` internal options in
       `remoted_module_https_config()` (`secure.c`; `io_threads` from `remoted.http_io_threads`),
       already range-validated there. `io_threads`/`http_worker_threads` are thread-count fields: a
       `<=0` value resolves via `cpp_get_nproc()` (`shared_modules/utils/proc.hpp`, cgroup-aware
       on Linux) in `httpServerConfig.cpp::resolveThreadCount()` -- see *Request lifecycle
       example* below for the exact multiplier per pool; `http_concurrent_accepts` resolves the
       same way, with a floor of 2 (`MIN_CONCURRENT_ACCEPTS`).
    2. `<remote><https>` settings, wired from the parsed config in `secure.c`'s
       `w_remoted_build_module_config()`: `port`, `bind_address`, `global_prefix`,
       `http_max_body_size`, `ca_path`, `ca_certificate_path` (the CA published on `/cacerts`),
       `ciphers`, `groups` (TLS key exchange groups; empty leaves OpenSSL's, or what `OPENSSL_CONF` sets,
       loaded before the privilege drop by `remoted_module_init_tls_library()`), `verification_mode`,
       `dual_stack`, and the two rate limits `enroll_rate_limit` /
       `cacerts_rate_limit` with their `rate_limit_set` flag (see `rateLimitGate` below;
       `cacerts_rate_limit` sizes two buckets, one for `GET /cacerts` and one of its own for `GET /crl`).
       `certificate_path`/`private_key_path` are file paths (not PEM content) opened by the
       module itself, after `remoted` has already dropped root privileges (`Privsep_SetUser()`)
       -- so both files (and `ca_path`, when configured) must be readable by the unprivileged
       user `remoted` runs as. `secure.c` probes the pair, `ca_path` when client-certificate
       verification is on, and `ca_certificate_path` with
       `access(R_OK)` (`w_remoted_check_tls_files()`) right after the privilege drop, before remoted writes its PID file, and
       exits with a deterministic ERROR when one is missing or unreadable, so this module's own
       load failure only fires for files that exist and are readable but unusable.
    3. Memory-management: `max_inflight_bytes` (bytes; default 256 MiB),
       `max_parallel_connections` (default 256), `max_handshakes_per_source` (default 32; 0 is a
       real setting, "no cap", so it travels with a `_set` flag like `jwt_clock_skew`),
       `max_deferred_requests` (default 128),
       `max_requests_per_agent` (default 6) and `max_inflight_bytes_per_agent` (default 0, meaning
       half of `max_inflight_bytes`; the facade raises any share below `auth_max_decoded_body_size`
       to it, with a WARN) -- populated from the `remoted.max_inflight_bytes`/
       `remoted.max_parallel_connections`/`remoted.max_handshakes_per_source`/`remoted.max_deferred_requests`/
       `remoted.max_requests_per_agent`/`remoted.max_inflight_bytes_per_agent` internal options in
       `secure.c` (same pattern as group 1).
       The transport still clamps the in-flight budget up to at least one max-size request at
       start(), so a too-small value can't reject everything.
    4. Downstream client + auth middleware tuning: `downstream_connect_timeout`,
       `downstream_write_timeout`, `downstream_response_timeout`,
       `downstream_stateful_response_timeout`, `downstream_stateful_retry_after`,
       `downstream_io_threads`, `downstream_post_process_threads`,
       `downstream_max_response_body_size`,
       `jwt_max_age`, `jwt_clock_skew`, `auth_max_body_size`, `auth_max_decoded_body_size` -- populated from the
       `remoted.downstream_*`/`remoted.jwt_*`/`remoted.auth_*` internal options in `secure.c` and translated by
       `remoted::downstream::buildDownstreamConfig()` (`downstream/downstreamConfig.cpp`) and
       `remoted::auth::buildAuthConfig()` (`auth/authTypes.cpp`) respectively; the facade calls
       both in `startHttpServer()` instead of default-constructing `DownstreamConfig{}`/
       `AuthConfig{}`. The timeouts are seconds in the C-ABI struct, converted to milliseconds
       internally. `downstream_io_threads`/`downstream_post_process_threads` are thread-count
       fields (`cpp_get_nproc()` on `<=0`, same as group 1). See *Deferred forwarding* and
       *Agent<->manager auth middleware* below.
    5. Everything else is consumed by one subsystem and documented with it: `worker_node`,
       `cluster_name` and `keystore_refresh_interval` (the `client.keys` watcher, see
       *Hot-reload*); the `/control` block (`manager_version`, `allow_higher_versions`,
       `limits_json` and the `control_*` tunables, see the /control *Configuration*);
       `vd_scan_read_timeout_sec`/`vd_scan_write_timeout_sec` (`/scan/vd`); and the enrollment
       block (`enrollment_enabled`, `enroll_*`, `authd_*`, see the /enroll *Configuration*).
  Every `remoted.*` option, with its default and range, is documented once in the operator
  reference: [Remoted configuration](../../../docs/ref/modules/remoted/configuration.md#https-agent-server-remoted_module).
- **Restart-friendly bind:** the RESTinio acceptor sets `SO_REUSEADDR`
  (`acceptor_options_setter`), so a manager restart rebinds the port immediately instead of
  failing with `EADDRINUSE` while the previous socket lingers in `TIME_WAIT`.
- **Swapping the library:** implement a new `IHttpServer` and return it from `makeHttpServer()`;
  nothing else changes.

## Endpoints (`src/endpoints/`)

Ties the transport and the auth layer together and defines the endpoint contract; each route's
policy is one flat file pair here (`/enroll`'s lives in `src/enrollment/`). Subsystems with state of
their own get a folder beside this one (`control/`, `scanvd/`, `enrollment/`).

```
src/endpoints/
├── endpoint.hpp/.cpp        # shared contract: type aliases (Method/HttpResponse/IHttpResponder/
│                            #   AuthenticatedRequest) + the async AuthenticatedHandler typedef,
│                            #   errorResponseFor(AuthError, agentContext) (the {"error","code"} shape;
│                            #   logs and counts every rejection) and the remoted.auth.reject.* catalog
│                            #   (AuthRejectMetrics, makeAuthRejectMetrics(), installAuthRejectMetrics())
├── authGateway.hpp/.cpp     # runs the auth middleware, then hands the verified request + responder
│                            #   to the endpoint handler. Authentication only — body decoding is an
│                            #   injected IBodyDecoder it knows nothing about
├── statelessEndpoint.hpp/.cpp # /stateless policy: H-line slice/cap + downstream target + post-processing
├── statefulEndpoint.hpp/.cpp # /stateful policy: opaque inventory-sync sessions, contract passthrough
├── statsEndpoint.hpp/.cpp    # /stats policy: forwards to modulesd's inventory sync server
├── configEndpoint.hpp/.cpp   # /config policy: near-duplicate of statsEndpoint, on purpose
├── controlEndpoint.hpp/.cpp  # /control JSON dispatch to control::ControlHandler (see below)
├── scanVdEndpoint.hpp/.cpp   # /scan/vd JSON dispatch to scanvd::ScanVdHandler (see below)
├── downloadEndpoint.hpp/.cpp # /download policy: request grammar, WPK resolution by resource_id (a config path is
│                             #   derived from the agent's groups), file streaming
├── downloadMetrics.hpp       # remoted.download.* name catalog
├── iAgentGroupSource.hpp     # interface: the selector an authenticated agent may download
├── iWpkAuthorizer.hpp        # interface: whether an agent may download a given WPK
├── taskManagerWpkAuthorizer.hpp/.cpp # IWpkAuthorizer asking the task manager (POST /v1/tasks/wpk-authorization)
├── cacertsEndpoint.hpp/.cpp  # GET /cacerts: the CA the listener cert chains to, certificates only (no auth)
├── cacertsMetrics.hpp        # remoted.cacerts.* + remoted.server.tls.* name catalog
├── crlEndpoint.hpp/.cpp      # GET /crl: the validated CRL set + Wazuh-CRL-Digest (no auth)
├── crlMetrics.hpp            # remoted.crl.* name catalog
├── rateLimitGate.hpp/.cpp    # per-endpoint rate limit of the three unauthenticated routes
└── agentRequestLimiter.hpp   # per-agent open-request cap + the AdmittedResponder that releases it
```

- **`rateLimitGate.hpp/.cpp` (ns `remoted::endpoints::ratelimit`):** `Gate` charges an
  `EndpointRateLimiter` (`http_server/endpointRateLimiter.hpp`) and, when the bucket is empty, sends
  `429` + `Retry-After` in the route's own envelope, counting it in both metric families. `wrap()`
  puts a `Gate` in front of a whole `RouteHandler`. These are **the three routes no credential can
  gate**: an enrolling agent has no `client.keys` entry, a trust-bootstrapping one has no anchor and
  the revocation list is published to whoever checks a certificate,
  so none of them can sit behind the bearer-token gateway that bounds every other route. `GET /cacerts`
  and `GET /crl` are wrapped at registration, each with its own limiter of the same settings. `POST /enroll` is not: its handler charges a `Gate` itself, only once
  the request passed its credential check, from one of two buckets of the same rate — verified password or enrollment token with uses
  left, or not (a re-enrollment bearer, which only the master can verify, Open mode, and a token the
  store shows as spent: only authd can refuse it, and a found single-use token must not drain the
  verified bucket). The unverified bucket is charged right
  away, before the body is decoded (decoding a compressed body reserves shared in-flight budget); the
  verified one after the body and version checks, right before the authd round trip. A caller without
  a credential therefore neither spends the allowance by failing the credential check nor reaches the
  bucket verified agents are served from (`enrollment::RateGates`).

  The bucket is per **endpoint**, not per caller: `allow()` takes no argument at all, so the
  configured rate is a ceiling on what the manager serves rather than an allowance each client gets.
  That is what keeps it free of per-client state — no table, no eviction, nothing that grows with
  the number of peers — and it is also its cost: one noisy client can spend the route's whole
  budget, and a fleet-wide burst is paced by the same number.
  `TheAllowanceIsTheEndpointsNotTheCallers` in the unit test pins that down so it cannot drift back
  to per-client by accident.

  A wrapper rather than a guard clause inside each handler, for the same reason `MeteredResponder`
  is a decorator: "nothing in this route runs until the limiter says so" becomes structural instead
  of one refactor away from being stepped over. The test asserts on the **inner handler**, not only
  on the status code — "it answered 429" would also be true of a gate that did the work first.

  The 429 **body** comes from the route (`cacerts::rateLimitedResponse()`,
  `crl::rateLimitedResponse()`, `enrollment::rateLimitedResponse()`), because they do not share one
  error envelope and the gate has no business choosing; the gate owns only `Retry-After`, which is the limiter's refill time.
  A disabled limiter (rate `0`) makes `wrap()` hand back the original handler, so "no limit" costs
  nothing per request — not even the wrapper's indirection.

  `buildEnrollSettings()`/`buildCacertsSettings()` resolve the C ABI's three-way encoding:
  `rate_limit_set == 0` (a zeroed struct, or `remoted_module_start(callback, NULL)`) means module defaults,
  `REMOTED_MODULE_RATE_LIMIT_UNSET` means the same for one field, and `0` means **no limit** — a
  real setting that a zeroed struct could not otherwise express, which is why the flag exists (the
  same problem `jwt_clock_skew_set` solves). `DEFAULT_ENROLL_RATE` and friends must stay equal to
  the schema's own defaults, or the same unconfigured manager would be limited differently
  depending on how its configuration was loaded.

  `EndpointRateLimiter::diagnostics()` reads the bucket **without charging it** — the facade
  publishes `available` as a pull metric, and a scrape must never cost an agent its enrollment.

- **`GET /cacerts` (`cacertsEndpoint.hpp/.cpp`, ns `remoted::endpoints::cacerts`):** with the health probe
  and `POST /enroll`, one of the routes (with `GET /crl`, four) registered as a *raw* `addRoute()` — no `AuthGateway` (the caller holds
  no credential yet: this is how it gets the CA to trust the manager with), `countAgainstBudget=false`
  (a trust bootstrap is never shed under memory pressure), `Buffered`, under the global prefix like
  every route. `makeHandler(std::function<CaCertificateSnapshot()> snapshotOf, CacertsMetrics,
  const EndpointHttpMetrics*, std::function<void()> deliverCaRecordEvents = {})` never touches the
  filesystem itself: it calls `snapshotOf()`, the
  lambda the facade passes that locks a `weak_ptr` to the server and calls `caCertificateSnapshot()`,
  which reads through `CaCertificateSource` (`http_server/caCertificateSource.{hpp,cpp}`) — one read
  and one hash per call, bounded by the injectable POSIX reader in `fileRead.hpp` (at most 1 MiB + 1
  byte, under the source's own mutex). The fourth parameter, `deliverCaRecordEvents`, drains and logs
  the CA record event mailbox once, right before the handler answers (empty is a no-op — see the
  mailbox discussion below); the parsed certificates and their reserialised PEM are
  cached by the SHA-256 of the bytes, so a same-size, same-mtime replacement is still reparsed. The
  leaf-match verdict, the chain verdict and the publication verdict are NOT cached: they have a date
  term, so `snapshot()` judges them against the clock on every call from the parsed certificates, and a
  CA that expires (or becomes valid) with the file untouched flips them on the next call, with one
  `chain_lost_on_clock` / `chain_regained_on_clock` line through the mailbox. The chain
  is verified once per call: `ca_bundle::vouchGivenChain()` takes that answer instead of verifying
  again.
  `certificates == 0 || pem.empty()` ⇒
  `404 {"error":"not_found"}`; a read
  failure (missing, unreadable, a read error, or over the cap) leaves the last good snapshot being
  served and records the cause instead of clearing it — only a readable file with nothing in it
  clears the snapshot; `matchesLeaf == false` (the served leaf does not CHAIN to any certificate of the CA file — `ca_bundle::leafChainsToAnyCa()`, a real validation ([`ca_bundle`'s D-8](../../shared_modules/ca_bundle/README.md#design-decisions)), so a CA that merely signs it, an expired one and one without `CA:TRUE` all read false) ⇒
  `503 {"error":"ca_mismatch"}` — refused, because handing it out would make every verifying agent
  fail against this very listener; `true` **or `nullopt`** (no leaf to check against: a server
  that has not started) ⇒ `200 Content-Type: application/x-pem-file`, the snapshot's PEM (certificates this
  process reserialised, never the file's own bytes). Body and headers (an `Authorization`, say) are
  ignored. Three `LogThrottle`s, one per cause: 404 (names the read-failure cause when there is one,
  otherwise "carries no usable certificate"), 503 (unchanged, `ERROR`), and a `WARN` that fires while
  a request is answered from the last good snapshot because the file itself cannot be read right
  now. The WHAT is counted through a `MeteredResponder` on `remoted.http.cacerts.responses.*`
  (method label `GET`), the WHY on `remoted.cacerts.*`. The snapshot also carries
  `chainValid`/`chainError` from `chainValidates()` (the same validation with `PARTIAL_CHAIN` and the
  SSL-server purpose added, so it can differ from `matchesLeaf` in both directions), which play no
  part in this response and which the transport logs (`WARN`/`INFO`) in `logCertificateStatus()`.
  Neither does the publication verdict the same read produces:
  [`ca_bundle`](../../shared_modules/ca_bundle/README.md)'s `vouchGivenChain()` is called on every
  judgement, with the chain verdict just computed, and `publication`/`vouchFailure`/`block`/`serializedBytes`/`fileSha256` travel
  with the snapshot — an unvouched bundle is served exactly as a vouched one, and the difference is
  the generation agents are told about (0 when no guard vouched for it) plus the log line that names
  the guard. `CaCertificateSource::descriptor()` is the read-mostly view of that generation for
  callers on the hot path: it revalidates through the same mutex at most once every
  `kDescriptorRefresh` (1 s), and answers `nullopt` while there is no servable bundle at all. A
  **failed** read inside `descriptor()` still consumes that window (`caCertificateSource.cpp`, `descriptor()`):
  it updates `m_lastDescriptorRead` whether or not the revalidation actually read anything new, so a
  permission fixed a moment after a failed revalidation can take up to a second to show up in
  `ca_generation` — deliberate: the alternative is a read on every single notify the moment
  anything looks wrong, which is exactly the storm `kDescriptorRefresh` exists to prevent.
  Every `200` this endpoint answers also carries the `Wazuh-CA-Generation` header
  (shared constant `CA_GENERATION_HEADER`, `endpoints/cacertsEndpoint.hpp`): the same generation the
  snapshot's `publication` field carries, `0` alike whether the bundle was never stamped or a guard
  refused it, and **never** a hash of anything — the header exists to let an agent that already
  trusts the CA confirm a `GET /cacerts` refresh landed the generation `/control`'s `notify`
  announced, not to prove the bundle's content. `404` and `503` carry no such header: there is no
  bundle being handed out to attach a generation to.
  What the file cannot say about itself is whether it was EVER published, so a private record —
  `CaPublicationRecord` (`http_server/caPublicationRecord.{hpp,cpp}`) — remembers the bundle's
  bytes and its publication in a directory of its own, `var/run/remoted-ca-bundle/record.json`
  (mode 0750/0640, created by remoted at start via `ensureRecordDirectory()`; an empty path
  disables it), read once before the source exists and written by
  `CaCertificateSource::flushPendingRecord()` **outside** the hot-path mutex, one writer at a time,
  retried on every call while an entry is pending even if the bundle's hash never changes again.
  The publication it keeps is the one the FILE carries, never one the clock decided. The cache-hit
  path, the only place where the clock alone moves a verdict, never writes it. A rebuild that finds
  a stamped bundle only a date keeps from being vouched for (`no_ca_signs_leaf`, while the leaf
  chains with dates left out: `ca_bundle::leafChainsToAnyCaIgnoringDates()`) records the block's
  generation, while agents are told `0`. So the window opening later, or a restart after it did,
  announces nothing a second time.
  Comparing a changed hash against that record derives a `CaRecordEvent`
  (`http_server/caRecordEvents.hpp`): `first_time_unpublished` (INFO, a fresh node) ·
  `published_changed` (INFO, "N (was M)") · `changed_outside_tool` (WARN, the block was lost or the
  bytes changed by hand) · `guard_failed` (WARN, naming the guard and what it measured, and for a
  clock-held `no_ca_signs_leaf` the certificates whose window is in the way) ·
  `record_unwritable` (WARN, once per failure streak, independent of and never in place of the
  bundle's own event) · `chain_lost_on_clock` / `chain_regained_on_clock` (WARN / INFO: the leaf
  stopped or started chaining to an UNCHANGED bundle because a validity window closed or opened.
  The WARN names, from their dates, the certificates on the leaf's path that are out of their
  window) — posted to a
  bounded `CaRecordEventMailbox` the source only fills. Neither
  `CaPublicationRecord` nor `caRecordEvents.hpp` logs anything (`describeRecordEvent()` is pure, so
  it links into the test binary without pulling the module's logger along); every consumer goes
  through `CaRecordEventMailbox::deliver()` instead of draining and logging as two separate steps,
  which serialises the drain and the emission under its own mutex so two
  consumers can never publish an older generation after a newer one. **Five** callers own one: the
  transport at start, its 24 h monitor tick and the 60 s recheck between ticks, this handler right
  before it answers, and the `/control` notify path's `ca_generation` provider — which, alone among
  the five, only
  **drains and logs**: it never calls `CaCertificateSource::flushPendingRecord()`, so the keepalive
  path that answers every agent's notify never waits on a disk write. A **sixth** delivery point
  runs once, at `stopAccepting()`, after the monitor thread has stopped and the worker pool has been
  joined — the last chance to say what the last read noticed, so an event nobody has drained yet is
  not lost when the listener closes. Every delivery point except the notify path persists — start,
  the tick, the recheck, `GET /cacerts` and the close-time delivery (so the next start does not
  re-announce a publication as new) —
  and each pairs its `flushPendingRecord()` with a **second** delivery right after it
  (`deliverAndPersistRecordEvents()`), so a `record_unwritable` that flush itself produces comes out
  in that same call instead of waiting for the next drain. Every event is still said exactly once,
  by whichever consumer notices it first, and a guard that fails between two ticks is reported by
  the very next request instead of a day later.

- **`GET /crl` (`crlEndpoint.hpp/.cpp`, ns `remoted::endpoints::crl`):** the same route class as `GET /cacerts` — a raw
  `addRoute()` with no `AuthGateway`, `countAgainstBudget=false`, wrapped by `ratelimit::wrap()` with a
  limiter of its own (`m_crlRateLimiter`, built from the same settings as the `/cacerts` one, so the two
  routes have independent buckets of one size and neither can starve the other; `0` disables both),
  under the global prefix. `makeHandler(std::function<CrlSnapshot()> snapshotOf, CrlMetrics,
  const EndpointHttpMetrics*)` never touches the filesystem: it calls `snapshotOf()`, the lambda the
  facade passes that locks a `weak_ptr` to the server and calls `crlSnapshot()`, which reads through
  `CrlSource` (`http_server/crlSource.{hpp,cpp}`); after `stop()` the snapshot is empty and answers `404`.
  A snapshot with a digest ⇒ `200 Content-Type: application/x-pem-file`, the PEM of the validated CRLs
  (re-serialised by this process) and `Wazuh-CRL-Digest: <digest>` (64 lowercase hexadecimal digits); no
  digest ⇒ `404 {"error":"not_found"}` without the header. There is no `401`, `413` or `503` on this route;
  the `429` is the limiter's, before the handler (`crl::rateLimitedResponse()`), and takes no snapshot.
  Body and headers are ignored. The WHAT is counted through a `MeteredResponder` on
  `remoted.http.crl.responses.*` (method label `GET`; no `latency`; the `404` lands in `other`), the WHY on
  `remoted.crl.*`.

  `CrlSource` reads `crl.pem` (`ca_bundle::crlPathFor(<remote.https.ca_certificate>)`, so next to the
  bundle) with `ca_bundle::kMaxCrlBytes` (64 KiB, 65536 bytes) and, when the file holds at least one CRL, the bundle
  too (at most 1 MiB), under one mutex. `snapshot()` always rereads, so every `GET /crl` costs one
  read of `crl.pem` and, with CRLs in it, one of the bundle; `descriptor()` rereads at most once per
  `kDescriptorRefresh` (1 s), so the notify can be up to 1 s behind the header. The served set is the CRLs
  `ca_bundle::crlSignedBy()` holds for some certificate of the current bundle; the digest is
  `ca_bundle::crlContentSha256()` of exactly that set, and never the digest of the empty set: no valid CRL
  means no digest, hence `null` in the notify and `404`. The set is re-evaluated only when the pair (hash of
  `crl.pem`, hash of the bundle) changes. Failure behaviour: `crl.pem` absent (ENOENT) or 0 bytes ⇒ empty **at
  once** (the next `GET /crl` answers `404`, the notify says `null` within a second; the CRLs are forgotten;
  no warning); `crl.pem` unreadable, over the cap or not a canonical CRL file, or the bundle unreadable or
  malformed ⇒ the **last good set** keeps being served and announced, even against a bundle whose CA is no
  longer in the current one, and the source warns at most once every 90 s per cause, with the prefix `CRL: keeping the
  last good CRL set: ` (or `CRL: no CRL is served: ` when there is none); CRLs not signed by any certificate of the
  bundle are dropped, and the warning `CRL: <n> CRL(s) of crl.pem are not being served: not signed by any
  certificate of the CA bundle` says so. That one is logged once per evaluation (when `crl.pem` or the bundle
  changed), not while the drop lasts. The warnings are the source's, never the handler's.

  The dropped count is `remoted.crl.invalid_dropped`: it is added at each evaluation but handed to the
  handler only with a snapshot, so it only moves with a `GET /crl` (the warning does not wait for one). The
  `CrlSource` is rebuilt at each `start()`. A CRL made outside the tool (for instance by
  `openssl ca -gencrl`) is served once `wazuh-manager-certs import-crl` has brought it into `crl.pem`. Limits: agents do not enforce the CRL yet: the manager publishes it, and revoking a leaf does not by itself stop an agent from trusting it.
  The operator side is in [`ca-rotation.md`](../../../docs/ref/modules/remoted/ca-rotation.md#revoking-a-leaf-certificate)
  and the wire contract in [`https-events-api.md`](../../../docs/ref/modules/remoted/https-events-api.md#crl-endpoint-get-crl).

- **Endpoint handler (async):**
  `using AuthenticatedHandler = std::function<void(std::shared_ptr<const remoted::auth::AuthenticatedRequest>, std::shared_ptr<IHttpResponder>)>;`
  It runs on the worker pool after auth succeeds and **owns delivering the response** — inline or
  later (async), by calling `responder->send(...)` exactly once. The verified request is a
  `shared_ptr<const>` so the handler can retain it across deferred stages; its body is a zero-copy
  `payload.bytes()` view, and `payload.release()` frees the body + byte budget early (keeping the
  responder) once it has been forwarded — see *Single-copy payload* above.
- **`AuthGateway`** owns one `AuthMiddleware` and exposes
  `addAuthenticatedRoute(IHttpServer&, Method, path, AuthenticatedHandler, ResponseMode mode = Buffered,
  std::shared_ptr<const IBodyDecoder> routeDecoder = nullptr)` (the last two: `/download`'s
  `Streamable` mode and `/stateful`'s own decoder). It registers a raw
  async route whose worker-thread body runs the full validation (`AuthMiddleware::authenticate()`,
  always synchronous — HMAC over CPU, off the I/O threads), maps any `AuthError` through
  `errorResponseFor()` (which wraps `publicErrorFor()`) to the client status/message on failure, and
  on success calls the handler with the verified `AuthenticatedRequest` and the responder. It is
  **authentication only**: body decoding is an `IBodyDecoder` handed to its constructor, so the gateway
  never learns which encodings exist, how one is decoded, or how the memory that costs is accounted
  for — only that the step can fail with an `AuthError`. The
  facade registers **`POST /stateless`** with `stateless::makeHandler(forwarder, socketPath, metrics, sources)`: once
  auth succeeds it checks the H-line prefix and size, then forwards the H/E batch to the engine
  over UDS (see *Deferred forwarding*) and replies from the downstream result
  (`202`/`400`/`413`/`503`); the gateway's own rejections (`400`/`401`/`413`/`415`, and `503` for
  an agent over its per-agent share) come straight from it.
- **Per-endpoint policy (`statelessEndpoint.hpp/.cpp`):** each endpoint owns *what* it forwards and
  *how* it maps the answer, kept out of the generic `downstream/` machinery. `stateless::target(socket,
  agentId)` builds the engine ingest `DownstreamTarget` (`POST /events/enriched`, `application/x-ndjson`,
  plus `X-Wazuh-Agent-Id: <agentId>`, the authenticated id, written by remoted and never by the agent) and
  `stateless::postProcess(err, resp)` is the `PostProcessor` (the mapping above). A new endpoint adds
  its own `target`/`postProcess`.
  `stateless::validatePayloadIdentity(req)` is a pure pre-forward slice check: the body must
  start with literal `H `, and the bytes after it before the first LF (or end of body) must not
  exceed 8 KiB (`kMaxHeaderLineJsonSize`, the shared `HTTPS_HEADER_LINE_JSON_MAX_BYTES` from
  `src/shared_modules/common/httpsHeaderLine.hpp`, which the agent also trims its H line to). A
  missing prefix or oversized slice returns `AuthError::PayloadAgentMismatch`.
  It does not parse JSON or read the claimed agent id. Empty or malformed JSON and header-only
  bodies that pass this check are left to the engine's batch parser.

  The engine requires a unique `/wazuh/agent/id` equal byte for byte to the trusted carrier.
  Validation runs on cache misses; hits reuse validation of the same id and exact header bytes.
  Repeated identity members cannot select a different id during the later merge. Off-path members
  remain literal keys because the engine escapes JSON Pointer tokens. The engine also refuses a
  dotted member name that the indexer would expand into `wazuh.*` — a root member whose first
  segment is `wazuh` (`"wazuh.agent.id"`, `"wazuh.cluster.name"`) or any dotted name inside the root
  `wazuh` object (`"agent.id"`): the manager keeps it as a literal sibling, but the indexer would store
  it as a second value of a `wazuh.*` field. Dotted names elsewhere and event (`E`) lines are left
  alone. Of an accepted header the engine merges only the objects `wazuh.agent` and `wazuh.cluster` into
  the events; any other member is dropped there, so remoted does not filter the header. The full contract is in
  [Event protocol](../../../docs/ref/modules/remoted/event-protocol.md#rules).

  `stateless::makeHandler(forwarder, socketPath, metrics, sources)` applies the slice check before
  `forwarder.forward(...)`: on local failure it answers via `errorResponseFor()` without forwarding.
  Otherwise it forwards the unchanged body with the authenticated carrier, and maps an engine 400
  to the same neutral `400 Invalid event batch`.

  **The name and the groups of the events are the manager's, not the H line's.** The H line is
  written by the agent and remoted does not parse it, so the handler sends the engine a second header it
  writes itself, `X-Wazuh-Agent-Metadata`: `stateless::registryMetadata(name, groups)`, a compact
  JSON object such as `{"groups":["default","dmz"],"name":"web-01"}`. The engine writes its members
  over `wazuh.agent.name` and `wazuh.agent.groups` of the header and removes the ones it lacks (the
  rule is the engine's: see its `agentcache` README). The values come from
  `stateless::RegistrySources`, wired by the facade:
  - `nameOf` reads the name column of `client.keys` (`Keystore::name()`), the entry the request was
    just authenticated against. It is not on `IAgentKeystore`: authentication does not need it.
  - `groups` is the same `IAgentGroupSource` instance `/download` authorizes against
    (`RegistryAgentGroupSource`), asked through `knownSelector()`, not through the
    `resolveSelector()` that `/download` authorizes with: the handler reads the `AgentRegistry` entry
    and forwards before it returns. It never waits for wazuh-db and never reads it; the cost per batch
    is one registry read. An established membership is used whatever its age (an invalidation zeroes
    its stamp, so it is the last one nobody contradicted); without one the batch is forwarded
    **without groups**. Events are never refused or held back for the agent database, and a
    membership the manager cannot state is never replaced by the one the request states.
    Keeping the entry current is `/control`'s work (every keepalive refreshes it within
    `remoted.control_groups_refresh_interval`). For an agent whose keepalives do not reach this node,
    `knownSelector()` starts a `RegistryLookup` nobody waits for: at most one per agent per second
    while no membership is established, and one per agent per 60 s to refresh one that is
    (`kKnownRetrySec`, `kKnownRefreshSec`). An agent served by `/control` here costs wazuh-db nothing
    on this path.

  The header is always sent, `{}` when no source is wired, so a handler built without sources
  drops both fields instead of passing the agent's through. The text is ASCII only (`ensure_ascii`,
  invalid UTF-8 replaced), so nothing `client.keys` or the agent database holds can end the header
  line; a value over `kMaxRegistryMetadataSize` (4 KiB) drops the groups, then the name.
  `wazuh.agent.version` and `wazuh.agent.host.*` are left as the agent sent them: the manager's only
  record of them is what the agent reported. The operator-facing table is in
  [Event protocol](../../../docs/ref/modules/remoted/event-protocol.md#which-fields-the-manager-vouches-for).
 Identity rejections count in the engine's
  `agent.cache.rejected.identity`; remoted's `payload_mismatch` counts only local slice failures.
  This is the single `AuthenticatedHandler` the facade registers for `/stateless`.
- **`POST /stats` and `POST /config` (`statsEndpoint`, `configEndpoint`).** Same authenticated
  pipeline as `/stateless`, but forwarded to **modulesd's inventory sync server**
  (`queue/sockets/inventory-sync-http.sock`) instead of the engine. Nothing on THIS side interprets either
  document — but the far side does, and no longer trivially: it validates a specific shape (both
  an object carrying a non-empty `modules` object keyed by module name, each module's value an
  object), rebuilds it
  into an indexable document, and writes one document per agent keyed by the agent id into
  `wazuh-agent-stats` / `wazuh-agent-config`
  (`wazuh_modules/inventory_sync_server/src/endpoints/{stats,config}Endpoint.hpp`). A malformed
  report is rejected whole, with a `400` this side maps to its own fixed message. Note the indexer
  write there is fire-and-forget, so a `200` from here means *accepted*, not *indexed*, and an
  indexer-side rejection is invisible from here. `wazuh-agent-stats` and `wazuh-agent-config` are
  `dynamic: strict_allow_templates`: an undeclared metric or key is mapped by a dynamic template from
  the type of its first value, and a type conflict rejects the whole document. Three things differ from
  `/stateless`:
  - **They forward the authenticated agent id as an `X-Wazuh-Agent-Id` header, and here it is the only
    id.** These documents do not carry the id, and modulesd is what writes it in, so it has to receive
    it. That is why `DownstreamTarget`/`DownstreamRequest` grew a `headers` field. `/stateless` now sends
    the same header next to an H line that also names the agent. The value comes from the Authorization
    header the gateway already verified, never from the body, so a document claiming a different agent
    cannot override it.
  - **They differ from each other only in how a success is built — not in what the agent gets.**
    `/config`'s `postProcess` passes the downstream body through (`200` + modulesd's body), unlike
    `/stateless` which discards it; `/stats` answers a fixed `{}`, since the agent has nothing to read
    back and a constant keeps an arbitrary downstream string off the wire. The sync server itself
    answers both with `200 {}` (`inventory_sync_server/src/endpoints/configEndpoint.cpp`), so on the
    wire both routes answer `200 {}`. Failure statuses are collapsed to fixed local messages
    on both, so an arbitrary downstream string is never reflected back to an agent either way.
  - **The only endpoint-level validation is "body is not empty" → `400`.** Parsing is modulesd's job;
    doing it on both sides would walk the payload twice on the hot path. Rejecting an empty body here
    still saves a deferred-work slot and a UDS round trip.

  They are **deliberate near-duplicates** rather than one shared unit registered on two paths. They
  are the same shape only because this side does the same thing for both -- authenticate, forward,
  map the answer. Their payloads, downstream validation and index mappings already differ (see the
  sync server's own endpoints), and the rest will diverge too; separating them keeps that divergence a
  change to one file. Keep them in sync until they must not be.
- **`POST /stateful` (`statefulEndpoint`) — inventory synchronization sessions.** Same authenticated
  pipeline, same downstream service as `/stats`/`/config`, but the body is the agent's FlatBuffer
  `Message{FullSession}` (`application/octet-stream`) and remoted treats it as **opaque** — no
  identity parsing here; the sync server cross-checks the FlatBuffer's `Start.agentid` against the
  forwarded `X-Wazuh-Agent-Id` (403 on mismatch). Two policy differences from every other endpoint:
  - **The downstream result IS the session result**, so `postProcess` passes the sync contract's
    statuses and bodies through verbatim (`200` ok/noop, `400`, `403`, `409` checksum mismatch,
    `413`, `500` scan failed, `503` + `Retry-After`). The bodies are produced by the manager's own
    sync server (never echoed agent input), which is what makes reflecting them safe; anything
    outside that set — plus every transport failure — still collapses to a neutral `503`. Of the
    downstream headers only a digits-only `Retry-After` of at most 6 characters on a `503` is
    relayed (the one header in the contract); this is why `DownstreamResponse` grew a `headers`
    field (names lower-cased, capped by `kMaxResponseHeaderBytes`). remoted also sends a
    `Retry-After` **of its own**: when its own response deadline expires
    (`DownstreamError::ResponseTimeout`), the neutral `503` carries
    `remoted.downstream_stateful_retry_after` (default 20 s, `0` sends none) — see the per-agent
    share discussion above for why (`statefulEndpoint.cpp`, `postProcess`).
  - **A dedicated, longer response deadline** (`remoted.downstream_stateful_response_timeout`,
    default 20 s) flows into the target's `responseTimeoutMs` override: sessions are validated,
    indexed and flushed *within* the request, unlike the enqueue-style endpoints on the global 5 s
    default. Its default budget (2+5+20 s) deliberately stays inside `http_request_timeout` (30 s);
    raising it past that requires raising the request cap too (the facade warns at startup).
- **Handler exceptions → 500:** if an endpoint handler throws, the gateway catches it, logs an
  ERROR and answers `500` (`{"error":"Internal server error","code":500}`), so an exception never
  escapes onto the worker-pool thread (which would `std::terminate`). The responder's send-once
  guarantee makes the 500 a no-op if the handler had already replied.

## Control endpoint (`POST /control`) — `src/control/`

The `/control` endpoint handles **5.x agent lifecycle and keepalive messages** (startup, notify,
shutdown) over the authenticated HTTPS channel, replacing the legacy TCP text-format control messages
that 4.x agents still use. It performs version validation, updates agent status in wazuh-db, and
fetches pending tasks from task-manager for the agent.

```
src/control/
├── controlTypes.hpp          # DTOs: AgentId, StartupData, NotifyData, ShutdownData, HostInfo, HttpResponse
├── controlConfig.hpp/.cpp    # control::Config + buildControlConfig() from C-ABI fields
├── metrics.hpp               # ControlMetrics (remoted.control.* registry handles + wdb latency histogram)
├── controlHandler.hpp/.cpp   # ControlHandler: core business logic for all three message types
├── agentRegistry.hpp/.cpp    # AgentRegistry: thread-safe sharded map (agent metadata cache + eviction)
├── groupConfigPath.hpp/.cpp  # shared path of an agent's groups: isValidGroupName() and
│                             #   resolveMergedConfigPath(), used by /control and by /download
├── groupSelector.hpp         # toGroupsCsv()/makeConfigToken(): the group selector (CSV of the agent's
│                             #   groups) that /control publishes as config_token and /download derives
├── registryAgentGroupSource.hpp/.cpp # RegistryAgentGroupSource: IAgentGroupSource over the registry
│                             #   (answers "which selector may this agent download?", nullopt = deny)
├── wazuhDBClient.hpp/.cpp    # WazuhDBClient: async client to wazuh-db over wdb.sock, length-prefixed
│                             #   text commands (agent groups, status/data updates)
├── taskClient.hpp/.cpp       # TaskClient: async HTTP-over-UDS client to task-manager (pending task fetch)
├── mergedMgWatcher.hpp/.cpp  # MergedMgWatcher: inotify watcher for <group>/merged.mg under /etc/wazuh-manager/shared and var/multigroups
└── hashCache.hpp/.cpp        # HashCache: settings hash (compute-once) + merged.mg config hash cache
```

### Architecture

The `/control` endpoint is **synchronous** from the HTTP handler's perspective (replies immediately),
but internally **async** for database and task-manager operations via dedicated UDS clients. Unlike
`/stateless`, which forwards the entire request body downstream and waits, `/control` parses the
agent's message, updates the agent registry, triggers async database writes, and replies with task
data — all while keeping the HTTP handler thread free.

```mermaid
sequenceDiagram
    autonumber
    participant Ag as 5.x Agent
    participant EP as POST /control<br/>(controlEndpoint)
    participant CH as ControlHandler
    participant AR as AgentRegistry
    participant WDB as WazuhDBClient<br/>(wazuh-db UDS)
    participant TC as TaskClient<br/>(task-manager UDS)
    participant DB as wazuh-db
    participant TM as task-manager

    Ag->>EP: POST /control {"type":"startup","version":"v5.0.0"}
    Note over EP: Auth via AuthGateway<br/>Parse JSON + validate agent ID
    EP->>CH: handleStartup(id, data, callback)
    Note over CH: Version check (reject if invalid)
    CH->>WDB: getAgentGroups(id)
    WDB-->>DB: async UDS query
    DB-->>WDB: ["default","web-servers"]
    WDB-->>CH: groups
    CH->>AR: update(id, metadata)
    Note over AR: Sharded map insert/update
    CH->>WDB: updateStatusCode(id, Ok, version, "pending")
    Note over WDB: Fire-and-forget async write (version + pending keepalive)
    CH->>EP: callback({"limits":{...},"cluster":{"name":...},"agent":{"groups":[...]}})
    EP-->>Ag: 200 OK + JSON response
    Note over CH,TM: Pending tasks are not fetched on startup: notify asks<br/>TaskClient → task-manager (POST /v1/tasks/pending)
```

### Message types

The wire contract of the three messages (request and response bodies, which response members are
always present, the version rules, every status and `error` code) is operator-facing and lives in
[HTTPS Agent API: Control endpoint](https://github.com/wazuh/wazuh/blob/5.0.1/docs/ref/modules/remoted/https-events-api.md#control-endpoint-post-control).
What the handler does for each, by code path:

1. **`startup`** (`ControlHandler::handleStartup()`): `isValidVersion()` and, with
   `allow_higher_versions=false`, `isAgentVersionTooNew()` decide a rejection; a rejected version is
   written with `updateStatusCode(InvalidVersion)`, as `UNKNOWN_VERSION_PLACEHOLDER` when malformed
   (the framework's version parser raises on anything else) and as `canonicalVersion()` otherwise.
   An accepted one is persisted through `canonicalVersion()` and the agent is left `pending`. The
   groups of the response come from the agent's registry entry when that membership is fresh
   (established within `remoted.control_groups_refresh_interval`, also while wazuh-db is down),
   otherwise from wazuh-db (`getAgentGroups()`); a row with no groups is `["default"]`. No row for
   the agent in the local wazuh-db (`ok []`), or a lookup that fails, is answered
   `503 dependency_unavailable` with nothing written, never `default`: the agent retries until its
   row reaches this node. Pending tasks are not fetched on startup.
2. **`notify`** (`handleNotify()`, the hot path): a version, when the request carries one, must pass
   `isValidVersion()` or the request is answered `400 invalid_version` with nothing written (whether
   it is too new is `startup`'s question alone); so is a version that is not a string. A notify
   without one writes none: `update-agent-data` leaves `version` out and wazuh-db keeps the stored one. The wazuh-db write is
   throttled per agent by `keepaliveThrottleSec`: `updateAgentData` when the request carries host
   metadata (the first host-carrying notify bypasses the throttle), `updateKeepalive` otherwise; a
   `startup` resets the window, so the first notify after it always writes and lifts the agent to
   `active`. The agent's groups are refreshed from wazuh-db once its membership is no longer fresh
   (`remoted.control_groups_refresh_interval`); a failed refresh, or no row for the agent, is
   `503 dependency_unavailable` and writes nothing: an expired membership is never served in place
   of an answer. `settings_hash` is `HashCache::getSettingsHash()` (`hashCache.cpp`), one cached value for
   the whole process over `limits` and `cluster.name` only, so it is agent-independent;
   `config_hash` is `getConfigHash()` of the selector's `merged.mg`, or `"0"`; `config_token` is
   `makeConfigToken()` over the same groups CSV, so the two cannot name different files; `/download`
   derives the same selector from the agent's groups and only compares the token with it (see
   [Streamed responses](#streamed-responses--post-download)).
   `vd_feed_offset` comes from `VdClient` (below) and is omitted while VD reports
   `"enabled": false`. `ca_generation` comes from `Config::caGenerationProvider`
   (`IHttpServer::caDescriptor()` → `CaCertificateSource::descriptor()`, revalidated at most once a
   second by `kDescriptorRefresh`); the member is absent only when the provider is unset (a handler
   built without one, as in the unit tests), which is not the confirmed-empty `null`. The facade
   always installs it. `crl_generation` comes from `Config::crlGenerationProvider`
   (`makeCrlGenerationProvider()` over `IHttpServer::crlDescriptor()` → `CrlSource::descriptor()`, also
   revalidated at most once a second): the 64-hex digest of the CRL set `GET /crl` serves, or `null` when
   nothing is served (no CRL, listener not started or stopped, server gone); the member is absent only when
   that provider is unset, which in production means a remoted that predates the function. It lands between
   `ca_generation` and `settings_hash`.
3. **`shutdown`** (`handleShutdown()`): updates the registry and sets the connection status to
   `disconnected` in global.db; the response is `{}`.

### Components

#### ControlHandler (`controlHandler.hpp/.cpp`)

Core business logic. Owns references to all clients (wazuh-db, task-manager) and the agent registry.
Implements `handleStartup()`, `handleNotify()`, `handleShutdown()` with the logic above.

Wazuh-db writes are throttled per agent via `lastKeepaliveUpdateSec` (in `AgentRegistry`) to avoid
flooding wazuh-db with writes every 10 seconds. Full updates (`updateAgentData`) are sent when the
agent includes host metadata in the notify request; lightweight keepalives (`updateKeepalive`) are
sent otherwise. Both respect the `keepaliveThrottleSec` window (default 60s), except the first
host-carrying notify (`hostPersisted` in `AgentEntry`), which always triggers a full update.

The `allow_higher_versions` check uses `isAgentVersionTooNew()` (`control/controlTypes.hpp`, shared
with `/enroll` -- see below): an agent is too new only on a higher **major or minor**, the rule of the
legacy `compare_wazuh_versions(manager, agent, false)` on ports 1514 and 1515, so a 5.0.1 agent is
accepted by a 5.0.0 manager. Parsing strips a leading `v`/`V` and ignores everything after `-` or `+`.
`compareVersions()` beside it is the generic ordering over all four parts, not the policy.

#### AgentRegistry (`agentRegistry.hpp/.cpp`)

Thread-safe **sharded hash map** (`std::unordered_map` per shard, each with its own `shared_mutex`)
that caches agent metadata to avoid repeated wazuh-db lookups on every keepalive. Each `AgentEntry`
stores:
- `groups` — agent's assigned groups (vector of strings, wazuh-db order)
- `groupsRefreshedAtSec` — when `groups` was last established from wazuh-db; `0` = not established
  (never read, minted by `/control/shutdown`, or invalidated by a push or a "no row" answer)
- `groupsSeq` — stamp of the last write to the two fields above, from a registry-wide counter
- `lastKeepaliveUpdateSec` — timestamp of last wazuh-db write (for throttling)
- `lastActivitySec` — timestamp of last control message (any type)
- `createdAtSec` — timestamp of first insertion into registry
- `hostPersisted` — whether a host-carrying notify has already been written (see the throttle above)

Supports:
- `update(id, updateFn)` — atomic read-modify-write via a lambda (returns the new entry)
- `get(id)` — read-only lookup (returns `shared_ptr<const AgentEntry>`)
- `evictExpiredEntries(ttlSec)` — periodic cleanup (two-phase: read-lock scan, then write-lock erase).
  An erased entry takes its groups stamp with it, so it leaves an eviction mark (the largest stamp
  erased) that the ordering rule below reads like a skipped push
- `invalidateGroups(id)` — the one write of a membership push: it makes an **existing** entry's
  membership not established (groups kept, `groupsRefreshedAtSec = 0`, a new stamp); an absent agent
  is `Skipped`, never created; nothing but the membership fields is touched. A push never
  establishes groups: it describes the database as it was when clusterd wrote it, and a read made
  since may already be newer — only a wazuh-db read establishes a membership, fresh from the
  query's issue time
- `groupsTicket()` / `mayStoreLookup(current, ticket)` / `nextGroupsSeq()` — the ordering rule below
- free `groupsFresh(entry, now, interval)` — established and younger than `interval`

**One ordering rule for every membership writer.** A caller takes `groupsTicket()` before it queries
wazuh-db. When the answer arrives it writes the groups only if no newer write stamped the entry after
the ticket. A newer **established** write — another read, stored first: a `/control` query and a
`/download` lookup for the same agent can be in flight together — wins, and the caller answers from the
entry (both reads follow every invalidation delivered before them). A newer write that established
nothing (an invalidation), or, while the entry holds no established membership, a push that skipped
some absent agent after the ticket or an eviction that erased an entry whose groups were written after
it (an agent that only downloads on a node ages out from its creation, so its invalidated entry can be
erased while a lookup for it is in flight), means the local database changed after the query was issued —
possibly for this agent — so the answer may predate the change: it is **discarded**, nothing is
written, and the request gets `503` (the agent's next request reads the database again). A push that
arrives late therefore costs one extra read and never overwrites or renews a newer one. `/control`
startup and the notify refresh follow the rule, and so does a "no row" answer (`AgentGroupsResult::noRow`): it **invalidates** the
membership an existing entry holds (groups and activity kept) unless a newer write stamped the entry after
the ticket — an established one then answers — and it never creates an entry. A row with no groups is
stored as `{"default"}` by every writer (`membershipGroups()`, `groupSelector.hpp`). `groupsFresh()` is the
freshness test of `/control` startup and notify and of `/download` (`remoted.control_groups_refresh_interval`).

**Availability tradeoff of the withdrawal marks.** `m_lastSkipSeq` and `m_lastEvictSeq` are
registry-wide, not per-agent. When agent A has no established membership (its entry is absent or
invalidated), a skipped push or stamped eviction for agent B after A's ticket also makes A's
in-flight lookup `Superseded`, even though B's change does not affect A. A's request gets `503` and
must retry with a new ticket. Repeated marks during a burst of group changes or an eviction sweep can
delay cold lookups on a restarting remoted or a worker catching up with the master. The marks favor
rejecting an uncertain read over establishing stale membership; per-agent withdrawal marks would
remove the unrelated-agent rejection but need a bounded lifetime covering both `/control` and
`/download` lookups in flight.

Sharding (8 shards) minimizes lock contention on high-frequency keepalives from many agents.

#### WazuhDBClient (`wazuhDBClient.hpp/.cpp`)

Async client to `queue/sockets/wdb.sock` — **not HTTP**: wazuh-db's length-prefixed protocol
(`Socket<OSPrimitives, SizeHeaderProtocol>`) carrying its text commands (`global select-agent-group
<id>`, …) — with a **pool of worker threads** (one persistent connection each; `wdbRequestConnections`,
from `remoted.control_wdb_request_connections`, default 4), a **bounded request queue** and a
**reaper** thread.
Exposes:
- `getAgentGroups(id, callback)` — async `global select-agent-group`, used by `/control` startup and
  by the notify refresh (a `notify` whose cached group membership is older than
  `groupsRefreshIntervalSec`). It answers an `AgentGroupsResult`: `noRow` when the local replica has no
  row for the agent (`ok []`), otherwise the groups in wazuh-db order (empty for a row with no
  groups). A reply that is not the documented array shape is `SocketError::ProtocolError`, never an
  empty membership. A row with no groups becomes `{"default"}` in every caller (`membershipGroups()`);
  no row is never a membership — `/control` and `/download` answer it `503`.
- `updateAgentData(...)` — fire-and-forget async write (full agent metadata)
- `updateKeepalive(...)` — fire-and-forget async write (lightweight)
- `updateStatusCode(...)` — fire-and-forget async write: the startup write (`Ok` + `pending`) and the
  invalid_version rejection
- `updateConnectionStatus(...)` — fire-and-forget async write (`disconnected` on shutdown)

Internally:
- Each worker thread keeps its own persistent connection (`SocketClient`), so there are
  `wdbRequestConnections` connections; a timeout or I/O error marks it for reconnection, and a
  failed connect is retried every second. `SocketClient` retries the connect on its own thread and
  swallows send failures, so while wazuh-db is down a worker still dequeues and waits on a dead
  connection.
- Request queue bounded by `maxQueueSize` (`remoted.control_wdb_max_queue_size`) — rejects requests
  with `SocketError::QueueFull` when full (synchronously, on the caller's thread)
- **Two deadlines.** `deadlineMs` (`remoted.control_wdb_roundtrip_deadline`) bounds one round trip
  once sent. The request deadline (`remoted.control_wdb_request_deadline`) bounds the whole request
  from the moment it is queued, and caps the first. The reaper fails every queued request that
  outlives it with `SocketError::Timeout`, and a worker never sends one that has already expired, so
  a burst queued while wazuh-db is down is answered within the deadline instead of one round trip at
  a time, and is not replayed once wazuh-db is back. The reaper runs whatever the connection state
  is, so the expiry holds also while every worker is in its reconnect backoff; a push wakes every
  worker (`notify_all`), so one in backoff cannot swallow the wake-up meant for a connected one.
  Every expiry has the same outcome (`wdb_error` counted, the same throttled WARN).
- **Exactly once.** Each request is owned by exactly one of the reaper, a worker or the destructor's
  drain (`SocketError::Stopping`), each of which takes it off the queue under the queue's mutex
  before calling back. A callback that throws on a worker has had its call: the worker logs it
  (throttled) and takes the next request.
- **No command wazuh-db would not read.** A command over 65536 bytes (wazuh-db's receive buffer) is
  refused in `query()` with `SocketError::ProtocolError`, counted in `wdb_error` and logged
  (throttled), instead of being sent: wazuh-db closes the connection on one without answering, which
  the caller would only see as a timeout at the deadline. A connection closed without an answer for
  any other reason still ends that way (`SocketError::Timeout`, then a reconnect).
- Uses `LogThrottle` to avoid flooding logs with repeated errors (connection failures, timeouts,
  expired requests, queue full)

#### RegistryLookup (`registryLookup.hpp/.cpp`)

The `/download` fallback (#39147): answers "what are agent N's groups?" asynchronously from the local
wazuh-db when its `AgentRegistry` entry is missing or expired. Built in `startHttpServer()`; the
`/download` route's `RegistryAgentGroupSource` holds it (until the route table goes, phase 4) and the
facade keeps a second reference only to `stop()` it in phase 0, **before** `stopAccepting()`: a granted
waiter starts its transfer from the lookup's worker, on the HTTP worker pool that phase 1 joins and
frees, so every in-flight lookup must complete while that pool is alive (`resetHttpServerStack()`
stops it first for the same reason). It owns its **own** `WazuhDBClient`
(`kLookupConnections` = 2, the `/control` round-trip and request deadlines), so a burst of downloads never
queues behind `/control`. Outcomes: `Groups` (wazuh-db order; a row with no groups is `{"default"}`),
`NoRow` (never a membership, never an entry; it invalidates an existing one), `Unavailable` (wazuh-db
failed or timed out, or the lookup was refused), `Superseded` (the membership changed while it was being
read; `/download` answers it `503`, counted as `remoted.download.unavailable`, logged at debug level).

- **Coalescing and bounds**: concurrent lookups for one agent share a single query; at most
  `kLookupMaxWaitersPerAgent` (32) requests wait on one agent and `kLookupMaxWaiters` (1024) on all of
  them — one over a bound is answered `Unavailable` at once. No new internal option.
- **Writes** follow the registry's ordering rule: the ticket is taken when the query is issued; a
  newer established write (another read, stored first) wins and is the answer; a read that may be older than a change that landed
  meanwhile (an invalidation, or, while the entry holds no established membership, a skipped push or
  an evicted entry written after the ticket) is
  `Superseded` — neither written nor answered, every waiter gets `503`; otherwise the groups are stored
  established at the request time
  (an absent agent gets an entry with no activity fields). `NoRow` follows the same rule: an existing
  entry is invalidated unless a newer write stamped it, in which case an established one answers.
- **Threads**: waiters run with no lock held — on a client worker, or inline when refused. A waiter
  may call `lookup()` again; never `stop()`.
- **Shutdown**: `stop()` refuses new lookups, then destroys the client: in-flight queries complete or
  time out, queued ones fail — every waiter is answered once. The object is destroyed only when no
  thread can still call `lookup()`. `stats()` exposes query / coalesced / rejected counts.

#### TaskClient (`taskClient.hpp/.cpp`)

Async HTTP client (`AsioUdsHttpClient`) to `queue/sockets/task-http.sock`, sending
`POST /v1/tasks/pending`, with its own pool of `tmConcurrency` workers (default 4), each opening a
connection per request (no persistent connection). Fetches pending
upgrade/command tasks for an agent via `getPendingTasks(id, callback)`, on `notify` only. Returns a vector of `Task`
objects (id, type, payload JSON). Uses the same bounded queue + deadline + error throttling pattern.

#### MergedMgWatcher (`mergedMgWatcher.hpp/.cpp`)

Watches `merged.mg` inside each group directory of `/etc/wazuh-manager/shared/` and `var/multigroups/<sha256(csv)[:32]>/` (the first 32 hex characters of the SHA-256 of the group CSV of the agent, in the manager's order) for changes to detect group shared file updates, using **inotify
exclusively**: it opens an `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` fd, watches the shared-groups
and multigroups roots for `IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_MOVED_FROM` (new/removed group
dirs) and each group dir for `IN_CLOSE_WRITE | IN_MOVED_TO` (a finished rewrite or an atomic
write-then-rename), and runs its own thread around a `select()` on that single fd. That `select()`
only bounds the wait with a 1-second timeout so the loop can observe the stop flag; it does not
provide a second, independent way of detecting changes. If `inotify_init1` fails at construction, the
watcher does not start — the process keeps running without change detection
(`mergedMgWatcher.cpp:39-54,105-119`). When a watched `.mg` file changes, it calls back to invalidate
that path's entry in `HashCache` (`invalidateConfigHash()`), which marks agents in that group for
config invalidation on their next lookup.

#### HashCache (`hashCache.hpp/.cpp`)

Two independent, unbounded caches, each guarded by its own `std::shared_mutex`
(`hashCache.cpp`, the member block at the end) — there is no shared lock and no size-based eviction between them:
- `m_settingsHash` — the SHA-256 of the manager's static settings (limits + cluster), a single value
  computed once on first request and cached for the life of the process, under `m_settingsMutex`.
- `m_configCache` — `std::unordered_map<std::string, std::string>` from a resolved `merged.mg`
  path (absolute under `/etc/wazuh-manager/shared/` for one group, relative to the installation
  directory under `var/multigroups/` for several) to its SHA-256, one entry per group set, under `m_configMutex`. Entries grow with the
  number of distinct group sets seen and are removed only by `MergedMgWatcher` calling
  `invalidateConfigHash()` when the underlying file changes — never by an entry count or age limit.

#### VdClient (`common/vdClient.hpp/.cpp`)

Cached UDS client for the Vulnerability Detection module's feed offset, shared verbatim between
`/control` (populates `vd_feed_offset`) and `/scan/vd` (validates the agent's requested offset —
see [Scan endpoint](#scan-endpoint-post-scanvd--srcscanvd) below for the full picture, including why
this client never blocks a concurrent caller behind a slow VD module).

#### controlEndpoint (`endpoints/controlEndpoint.hpp/.cpp`)

The HTTP endpoint registration. Parses the JSON body (validates it's an object with a `"type"` field),
extracts the agent ID from the authenticated request, and dispatches to the appropriate
`ControlHandler` method. Its statuses and `error` codes are listed in
[HTTPS Agent API: Control endpoint, Error handling](https://github.com/wazuh/wazuh/blob/5.0.1/docs/ref/modules/remoted/https-events-api.md#control-endpoint-post-control);
`invalid_host_info` is decided by the parser, which flags `NotifyData::hostMalformed`.

Every version written to wazuh-db goes through `canonicalVersion()` (`controlTypes.hpp`), so
`5.0.0`, `v5.0.0` and `V5.0.0` are all stored as `v5.0.0` — the framework compares stored versions
as strings, and two spellings of one version split its listings.

Uses `LogThrottle` for error conditions (invalid body/JSON/agent ID, unknown type) to avoid log
flooding from malformed agent requests.

### Configuration

Via `remoted::control::Config` (`controlConfig.hpp/.cpp`), populated by `buildControlConfig()`
from C-ABI struct fields in `remoted_module_config_t`; the tunable ones are fed by
`remoted.control_*` internal options (`secure.c`, `remoted_module_control_config()`). The defaults
below are the `Config` constants in `controlConfig.hpp`; each option's accepted range is in the
operator reference ([Remoted configuration](../../../docs/ref/modules/remoted/configuration.md#https-agent-server-remoted_module)):

| `Config` field | Default | Internal option (`wazuh-manager-internal-options.conf`) |
|---|---|---|
| `managerVersion` | `__wazuh_version` | — (manager's own version, for comparison) |
| `allowHigherVersions` | from XML | `<remote><agents><allow_higher_versions>` |
| `isWorkerNode` | from cluster config | — |
| `groupsRefreshIntervalSec` | 1 s | `remoted.control_groups_refresh_interval` |
| `wdbRequestConnections` | 4 | `remoted.control_wdb_request_connections` |
| `wdbRoundtripDeadlineMs` | 5000 ms | `remoted.control_wdb_roundtrip_deadline` |
| `wdbRequestDeadlineMs` | 5000 ms | `remoted.control_wdb_request_deadline` — end to end from enqueue |
| `wdbMaxQueueSize` | 10000 | `remoted.control_wdb_max_queue_size` |
| `tmConcurrency` | 4 | `remoted.control_tm_concurrency` |
| `tmDeadlineMs` | 2000 ms | `remoted.control_tm_deadline` |
| `tmMaxQueueSize` | 10000 | `remoted.control_tm_max_queue_size` |
| `wdbSocketPath` | `queue/sockets/wdb.sock` (`remoted::paths::kWdbSocket`, relative to the installation directory) | — (fixed) |
| `taskSocketPath` | `queue/sockets/task-http.sock` (`remoted::paths::kTaskSocket`, relative to the installation directory) | — (fixed) |
| `registryEvictionTtlSec` | 21600 s (6 h) | — **not configurable** (compile-time constant; never assigned from the C-ABI) |
| — eviction cadence | 300 s | — **not configurable** (`kRegistryEvictionIntervalSec`, used as a literal by the eviction thread) |
| `keepaliveThrottleSec` | 60 s | `remoted.control_keepalive_throttle` |

### Metrics

`ControlMetrics` (`metrics.hpp`) caches the `remoted.control.*` family, resolved from the
facade's shared `wazuh_metrics` registry (`shared_modules/metrics`) via `makeControlMetrics()`:
- `remoted.control.startup` — total `POST /control {"type":"startup"}` messages
- `remoted.control.notify` — total `POST /control {"type":"notify"}` messages
- `remoted.control.shutdown` — total `POST /control {"type":"shutdown"}` messages
- `remoted.control.wdb_error` — wazuh-db operation failures (round-trip timeout, I/O error, queue
  full, or a request that expired end to end before wazuh-db answered); a failed connect is logged
  (ERROR, throttled) but not counted
- `remoted.control.task_fetch` — successful task fetches from task-manager
- `remoted.control.task_fetch_error` — task-manager operation failures
- `remoted.control.rejected` — the endpoint's own 400s (invalid body/JSON/agent-id/type), one
  counter for all four paths: it answers "are agents sending malformed control traffic"
  (agent/manager version drift); the throttled logs keep the which-field detail
- `remoted.control.wdb.latency` — histogram (µs) of SUCCESSFUL wazuh-db round trips (timeouts
  are wdb_error's, so the histogram keeps meaning "how long a healthy round trip takes" — the
  number that sizes the internal options `remoted.control_wdb_roundtrip_deadline` /
  `remoted.control_wdb_request_connections`)
- `remoted.control.no_row` — startups/notifies answered `503` because the local wazuh-db has no
  row for the agent (`ok []`); disjoint from `wdb_error`, which counts lookups that failed
- `remoted.control.registry.agents` — pull metric over `AgentRegistry::size()` (registered by
  the facade; weak target, quiesces to 0 once the control plane is torn down)
- `remoted.control.registry.push.{invalidated,skipped}` — per-agent outcomes of the membership
  publications on the admin socket (a publication only invalidates, so there is no `updated`), and
  `…push.rejected` — publications refused whole
  (`PushMetrics`, see `POST /_internal/agents/groups` under **Local admin socket**)

Each `inc*` helper is a single relaxed atomic op (and a silent no-op on a default-constructed,
all-null struct — the null object the unit tests use). The registry is dumped as JSON to the debug
log when the module stops; it is NEVER exposed through the public HTTPS endpoint (agent-facing,
not an admin plane). The full per-family catalog, including the data-plane and backpressure
families, lives in **Metrics catalog** below.

### Error handling

The statuses and bodies are in the operator reference linked under *controlEndpoint* above. A full
wazuh-db or task-manager queue drops the operation, logs a throttled warning and continues. A read
of the agent's groups that fails (wazuh-db down, round-trip timeout, request expired, queue full)
while there is no fresh membership is answered `503`: an expired membership is never served
instead. No local row (`ok []`) is answered the same `503`, counted apart as
`remoted.control.no_row` with its own throttled WARN, and invalidates an existing membership.

All errors use `LogThrottle` (90-second windows) to avoid log flooding:
- ERROR-level: a wazuh-db failure that leaves the agent with no groups (startup, or a notify with
  nothing cached — answered `503 dependency_unavailable`) and a failed connect to `wdb.sock`
- WARN-level: version rejections, a wazuh-db failure on a notify that still has cached groups,
  wazuh-db timeouts, I/O errors and queue full
- DEBUG1-level: task-manager fetch failures
- DEBUG1-level per-request logs for startup and shutdown; DEBUG2 for notify (the hot path)

### Thread safety

- **AgentRegistry**: sharded with per-shard `shared_mutex` (concurrent reads, exclusive writes)
- **WazuhDBClient / TaskClient**: a pool of worker threads per client (`wdbRequestConnections` /
  `tmConcurrency`), requests queued via `std::queue` + mutex + CV; `WazuhDBClient` adds a reaper that
  fails expired queued requests
- **ControlHandler**: stateless (all state in registry + clients), thread-safe via client APIs
- **HashCache**: two independent `std::shared_mutex` (one for `m_settingsHash`, one for `m_configCache`)

The HTTP handler threads call `ControlHandler` concurrently; the handler coordinates via the registry
and clients, which are all thread-safe internally.

### Lifecycle

1. **Startup**: `RemotedModuleFacade::startHttpServer()` (called from `start()`) builds the `control::Config`,
   creates all clients (wazuh-db, task-manager), creates the registry, creates `ControlHandler`, and
   registers `POST /control` via `remoted::endpoints::control::makeHandler(*m_controlHandler, m_controlMetrics)`.
2. **Runtime**: HTTP worker threads process `/control` requests concurrently. The registry eviction
   thread runs periodically (every `kRegistryEvictionIntervalSec`, 300 s). The wazuh-db client keeps
   one persistent connection per worker (reconnect on error); the task-manager client connects per
   request.
3. **Shutdown**: `RemotedModuleFacade::stop()` stops the HTTP server (drains in-flight requests),
   then resets `ControlHandler` — whose destructor stops and joins the eviction thread first, so
   nothing can touch the registry afterwards, and then drops the wazuh-db and task-manager clients
   (draining their queues). The registry itself outlives that reset: `/download` shares it to
   authorize config requests, so it is released later, with the HTTP server's route table.

## Scan endpoint (`POST /scan/vd`) — `src/scanvd/`

`/scan/vd` is the on-demand Vulnerability Detection re-scan request: an agent that notices (via
`/control`'s `vd_feed_offset`, above) that this node's feed has moved past what it last synced
against asks this node to re-scan it. It replaces the pre-HTTPS mechanism, where each node held a
persistent connection to a fixed set of agents and, on every feed update, queried global.db for
"its" agents and rescanned all of them — a mechanism that assumed a stable agent-to-node mapping
that stateless HTTPS load balancing no longer provides.

```mermaid
sequenceDiagram
    participant Ag as Agent
    participant EP as POST /scan/vd<br/>(scanVdEndpoint)
    participant SH as ScanVdHandlerImpl
    participant VC as VdClient
    participant VD as vulnerability_scanner<br/>(UDS)

    Ag->>EP: POST /scan/vd {"type":"feed_update","feed_offset":100}
    EP->>SH: handleVdScan(agentId, 100, callback)
    SH->>VC: getOffset()
    VC-->>SH: 100 (matches)
    SH->>VD: POST /vulnerability-detector/scan {"agent_id":"..."}
    VD-->>SH: 200 {} (vd_scan manager task recorded or coalesced -- it WILL run)
    SH-->>EP: Accepted
    EP-->>Ag: 200 OK {}

    Note over VD: The task manager dispatches the vd_scan task later<br/>(inventory sync POST /_internal/vd/scan)
```

The whole exchange is synchronous: remoted holds no scan state and relays VD's **admission**
answer. A `200` therefore genuinely promises the scan will run (VD records it durably as a
`vd_scan` manager task, or coalesces it into one already pending for that agent); anything VD
refuses (task queue full, task creation failed, feed or scanner not ready, no indexer host
available) or a failed round trip
becomes an honest `503` the agent's next `/control` notify retries. The previous design — a
tracking table plus a worker pool retrying with backoff *behind an already-sent 200* — could
exhaust its retries and silently drop scans the agent believed were handled.

### Components

#### scanVdEndpoint (`endpoints/scanVdEndpoint.hpp/.cpp`)

The HTTP endpoint registration. Parses the JSON body (`type`, `feed_offset`), validates the agent
ID, and dispatches to `ScanVdHandler::handleVdScan()`. Maps each `ScanVdOutcome` to a status:
`Accepted` → `200 {}`, `VersionMismatch` → `409` with `current_version`, `VdRejected` → `503`
carrying VD's own `error` member verbatim whatever VD's status (or `vd_unreachable` / `vd_error`
when the relay leg itself failed), `InvalidAgent` → `400`. The codes an operator meets, request-shape
errors included, are in
[HTTPS Agent API: Scan endpoint, Error handling](https://github.com/wazuh/wazuh/blob/5.0.1/docs/ref/modules/remoted/https-events-api.md#scan-endpoint-post-scanvd).

Body cap is 4 KiB (`kMaxScanVdBodySize`), far tighter than `/control`'s 64 KiB — a scan request only
ever carries `type` and `feed_offset`.

#### ScanVdHandlerImpl (`scanvd/scanVdHandler.hpp/.cpp`)

A stateless, synchronous passthrough of VD's admission, run entirely on the HTTP handler thread
(the transport's request pool exists for handlers that do synchronous downstream round trips):

- Rejects `agentId == 0` outright; queries `VdClient::getOffset()` and rejects with
  `VersionMismatch` unless the request's `feed_offset` matches exactly.
- Makes **one** inline `POST /vulnerability-detector/scan` to the VD module (over the *same*
  `vd-http.sock` UDS socket `VdClient` uses for `/offset`, through the same client — see below and
  this endpoint's Lifecycle), with a fixed 1 s connect deadline, a read/write timeout each
  configurable via `remoted.vd_scan_read_timeout`/`remoted.vd_scan_write_timeout` (default
  5 s each), and the same 64 KiB cap on VD's answer as the offset query
  (`VdClient::MAX_RESPONSE_BODY_BYTES`; a larger answer is a relay failure,
  `vd_unreachable (response_too_large)`): VD answers at **admission** — a readiness preflight plus recording a `vd_scan` manager
  task (a pending one for the same agent is coalesced) — so the round trip is inline route work,
  never a scan.
- Relays the answer honestly: VD's `200` → `Accepted`; any other answer → `VdRejected` carrying
  VD's own error code, or `vd_unreachable` (no answer) / `vd_error` (no readable `error` member).
  `scan_queue_full` and `indexer_unavailable` are VD's own causes to log and keep their own
  counters; **every other** code — `feed_not_ready`, `task_create_failed`, a relay failure… — is
  counted as `vd_error` and logged here at WARN, throttled (one line per 90 s window with its count
  and the last code). A relay failure also names the client's error class there —
  `vd_unreachable (connect_failed)` when VD is not listening, `vd_unreachable (response_timeout)` when
  it did not answer in time — while the agent only ever sees `vd_unreachable`.
- **No retry, by design**: the agent's pending state survives a `503` and its next `/control`
  notify re-requests — retrying here would only duplicate that loop with a worse deadline.
  Dedup of repeated requests lives in the task manager (VD coalesces into the pending task); queued scans
  cannot go stale because a scan always runs against the feed that is current at execution
  time (the POST carries no offset).

#### VdClient (`common/vdClient.hpp/.cpp`)

Already introduced under [Control endpoint](#control-endpoint-post-control--srccontrol) above,
since it's the same client instance — this is the rest of its contract. `getOffset()`:

1. Returns the cached offset immediately if still within TTL (default 30s).
2. Otherwise, exactly one caller becomes the "refresher" and performs the actual UDS round trip to
   `GET /vulnerability-detector/offset`; every other concurrent caller gets the last-known-good
   cached value instead of blocking behind it. This matters because `/control` is a hot path (every
   connected agent's `notify`, every ~10s) — without single-flight, a slow or hung VD module could
   serialize the entire node's control-plane throughput down to roughly one request per query
   latency.
3. On a failed refresh, the last known-good value is returned (0 if none was ever obtained), and
   the next attempt is gated to a short, separate `failureRetryInterval` (default 5s) rather than
   the normal 30s TTL — recovers quickly once VD comes back, without hammering it (or serializing
   every caller) on every single call during an outage. An exception while querying (building the
   request, formatting a warning) is a failed refresh too, so the refresher always hands its turn
   back.
4. The round trip itself goes through the client shared with the scan request
   (`downstream::sendBlocking()` over an `AsioUdsHttpClient`): 1 s each to connect, send and receive
   the answer, a 64 KiB cap on VD's answer (`VdClient::MAX_RESPONSE_BODY_BYTES`), and a backstop 1 s
   past those deadlines in case the client never completes the call. A failed query is logged at
   WARN, throttled, with the error class (`Failed to query VD offset: connect_failed`), the HTTP
   status or the parse error.

### Metrics

`ScanVdMetrics` (`scanvd/scanVdMetrics.hpp`) caches the `remoted.scanvd.*` counter family —
admission decisions only, since that is all this handler does: `requests.total`,
`version_mismatch`, `queue_full` (VD answered `scan_queue_full`: the Task Manager's admission bound
for `vd_scan` tasks is reached), `invalid_agent`, `accepted` (VD recorded it), `indexer_unavailable` (VD reports no healthy indexer host — its own cause, kept off the
relay window below), `vd_error` (any other relayed 503: unreachable, not ready, stopping).
Resolved from the facade's shared `wazuh_metrics` registry via `makeScanVdMetrics()` and
incremented inline at each outcome — same shape (and same null-object contract) as
`ControlMetrics`. What became of an accepted scan is the VD module's to report (it logs each
outcome per agent).

### Lifecycle

`ScanVdHandlerImpl` shares its `VdClient` instance with `ControlHandler` (constructed once in
`RemotedModuleFacade::startHttpServer()` and passed to both), so the two endpoints never see different
offsets due to independent cache state. Neither owns a thread or a queue; what they share is the
facade's client for VD's socket (`m_vdHttpClient`: an `AsioUdsHttpClient` with one I/O thread, built
from `VdClient::httpClientConfig()` and handed to both). `RemotedModuleFacade::stop()` stops that client
in the same phase as `m_downstreamClient`, **after** both handlers are dropped: `ControlHandler`'s
`TaskClient` still asks `VdClient` for the feed state (`getFeedState()`) from its destructor. A call caught by the stop anyway returns
`transport_error` by its backstop instead of hanging the caller.

## Agent enrollment (`POST /enroll`) — `src/enrollment/`

Every other authenticated route on this server requires the caller to already be a known agent with
an entry in `/etc/wazuh-manager/client.keys` — there is no such entry for an agent that has never enrolled. Today
that agent falls back to a second protocol on a second port: legacy `wazuh-manager-authd` on 1515, speaking
the plaintext-inside-TLS `OSSEC A:'...'`/`OSSEC K:'...'` line format. `/enroll` lets it enroll over
the same HTTPS channel (1517) it uses for everything else afterward.

This is a **bridge, not a rewrite**: authd keeps owning every piece of enrollment business logic —
name/IP/group validation, key generation, agent-ID assignment, force-replace decisions, `client.keys`
and `wazuh-db` persistence, cluster forwarding. `enrollmentEndpoint` only authenticates the request,
validates the handful of things authd's *local* interface doesn't check for it (see below), and
relays the request to authd over its existing local Unix-domain socket — the same one the framework
already uses. Port 1515 is untouched and keeps working exactly as it does today, for
legacy 4.x agents that never speak HTTPS. **`/enroll` is the intended long-term enrollment path**;
1515 stays alive only for that backward-compatibility window, not as a permanent second design.

The same route also serves an agent that already has an identity and wants to keep it
(**re-enrollment**): the bearer then names the agent, and authd on the master rotates
that agent's key and re-enrollment secret in place — same id, no removal, no purge.

```mermaid
sequenceDiagram
    autonumber
    participant Ag as Agent (new, or re-enrolling)
    participant EP as POST /enroll<br/>(enrollmentEndpoint)
    participant EA as EnrollmentAuthenticator
    participant PK as PasswordKeySource<br/>(/etc/wazuh-manager/authd.pass)
    participant TK as TokenKeySource<br/>(/etc/wazuh-manager/enrollment_tokens.json)
    participant AC as AuthdClient
    participant AD as authd<br/>(queue/sockets/auth.sock UDS)

    Ag->>EP: POST /enroll {"name":...,"version":...,"groups":...}
    Note over EP: enrollment_enabled? -- 403 immediately if not, before auth/bridge
    Note over EP: If the listener requires a client cert, TLS already rejected the<br/>connection before this request could ever arrive here
    EP->>EA: authenticate(protocolVersion, authorization, bodySize, now)
    Note over EA: protocol-version first, then the body cap, then peekKid() on the bearer's header
    alt kid = enrollment token id (every mode)
        EA->>TK: lookup(kid) (+ ONE forced re-read if unknown)
        TK-->>EA: HKDF key + expires + revoked (or nullopt)
        Note over EA: verifyWithKid(), then expiry, then revocation
    else kid = agent id (re-enrollment, every mode)
        Note over EA: NOT verified here -- handed back as ReenrollmentRequested{kid, bearer}
    else no kid, requirePassword
        EA->>PK: currentKey()
        PK-->>EA: HKDF-derived HS256 key (or nullopt)
        Note over EA: verify the shared-key wazuh-enroll+jwt bearer (JwtEnrollTokenVerifier)
    else no kid, not requirePassword
        Note over EA: always-pass -- nothing left for THIS class to check
    end
    EA-->>EP: EnrollmentGranted{tokenId?} / ReenrollmentRequested / AuthError
    Note over EP: nothing verified (Open, re-enrollment, spent token)?<br/>charge the UNVERIFIED bucket now -- 429 if empty
    Note over EP: decode the body (zstd), parse JSON,<br/>validate name/groups/ip, then the version policy
    Note over EP: verified credential? charge the VERIFIED bucket now -- 429 if empty
    EP->>AC: addAgent({name, ip, groups, key_hash, token_id?, reenroll?, source})
    AC->>AD: {"function":"add","arguments":{...}} (SizeHeaderProtocol)
    AD-->>AC: {"error":0,"data":{id,name,ip,key,reenroll_secret}} or {"error":90xx,...}
    AC-->>EP: AuthdResult
    EP-->>Ag: 200 {id,name,ip,key,reenroll_secret} / mapped 401/403/4xx/5xx
```

### Two independent authentication gates

Unlike every other route, `/enroll` cannot be gated by `AuthGateway`'s `client.keys` lookup — the
caller has no key yet (or, when re-enrolling, must prove it holds something other than the key it is
about to replace). Two checks apply instead, decided once at facade startup from how the HTTPS
listener and authd are each configured — never per request — and, critically, **independently of
each other**: the TLS listener's client-certificate requirement, and the `wazuh-enroll+jwt` bearer.
The bearer itself comes in **three forms**, told apart by the JOSE header's `kid` alone
(`JwtEnrollTokenVerifier::peekKid()`, by shape, before any signature work):

| Header `kid` | Credential | Key (`shared_modules/utils/jwt/enrollKeyDerivation.hpp`) | Verified by | When |
|---|---|---|---|---|
| none | the shared enrollment password | HKDF of `/etc/wazuh-manager/authd.pass` (`PasswordKeySource`, `info` label `WAZUH-ENROLL-JWT-KEY`) | remoted | required when `requirePassword` (authd's `use_password`) is set; **ignored** otherwise |
| 22 canonical base64url chars = a 16-byte **enrollment token id** | an enrollment token minted by the operator (authd) | HKDF of that token's 16-byte secret (`TokenKeySource`'s replica of `/etc/wazuh-manager/enrollment_tokens.json`, label `WAZUH-ENROLL-TOKEN-KEY`) | remoted, **always, in every mode** — a presented credential is never ignored — in this order: lookup → signature → expiry → revocation; then `token_id` travels to authd, which consumes one use | whenever presented |
| the canonical **agent id** (`001`) | **re-enrollment**: the agent's own re-enrollment secret | HKDF of the 32-byte `reenroll_secret` (label `WAZUH-REENROLL-KEY`) — the secret lives in the master's `global.db` and nowhere else | **authd on the master** (`local_reenroll()`, `os_auth/src/local-server.c`): remoted does NOT verify it and forwards it verbatim as `arguments.reenroll = {kid, bearer}`; authd answers 9026/9027/9028 | whenever presented, in every mode |

The two `kid` shapes are disjoint (a 22-character base64url string is never a canonical digit
string), so classification is unambiguous. A bearer whose header names a `kid` of neither shape (or
any other member) is not classified as either form: `peekKid()` returns nothing and the request
takes the no-`kid` path like any other — granted when `requirePassword` is off, and refused by the
shared-key verifier (which accepts no `kid` at all) when it is on
(`enrollmentAuthenticator.cpp`, `authenticate()`).

- **Client certificate** — purely a property of the HTTPS listener's `ClientVerificationMode`
  (`Certificate` or `Full`). When set, the TLS handshake validates the agent's client certificate
  against `root-ca.pem` **before the request ever reaches a handler** — `EnrollmentAuthenticator`
  is never even consulted for this; it has no notion of a client certificate at all. Mirrors
  authd's own `agent_ca`/`ssl_verify_host` mode.
- **Bearer (`Authorization: Bearer <wazuh-enroll+jwt>`)** — a JWT of the closed enroll profile
  (`shared_modules/utils/jwt/jwtEnrollProfileV1.hpp`): header exactly `{alg: HS256, typ:
  wazuh-enroll+jwt}` plus the optional `kid` of the table above, claims exactly `{exp, iat, jti,
  nbf}` (no `iss`/`sub` in any form — the re-enrollment identity is the `kid`), `exp - iat = 60`,
  verified by the shared `JwtEnrollTokenVerifier` (`verify()` for the shared key, `verifyWithKid()`
  for the two `kid` forms — the header must name exactly the `kid` whose key is used) with the
  `TimePolicy` every route reads (`remoted.jwt_max_age` / `remoted.jwt_clock_skew`). The
  **Password** gate (`EnrollmentAuthConfig::requirePassword`) is set whenever authd's `use_password`
  flag is on, regardless of whether the listener also requires a client certificate, and decides only
  what happens to a request that presents **no** `kid` credential: with it set, the shared-key bearer
  is required; without it, a shared-key bearer (or none) passes.

  For an **enrollment token** bearer, `TokenKeySource::lookup(kid)` runs first; an unknown `kid`
  forces ONE re-read of the store (`reloadIfMissing()`, rate-limited to one per second) before the
  request is refused as `TokenUnknown` — a token minted on the master moments ago may not have
  reached this worker's copy yet. The signature is checked BEFORE the token's state, so an
  `expired`/`revoked` answer is only ever given to a caller that proved it holds the token's secret
  (ids are 128-bit random values, so an `unknown` answer for a guessed id leaks nothing either).
  Expiry uses the same rule authd applies when it consumes the use (`now >= expires` is expired),
  so the two never disagree on the boundary second. Uses/`max_uses` stay authd's decision: the
  verified `token_id` is forwarded and authd is the final word (9022/9023/9024, mapped to `403`).
  The replica only *reads* them: a token whose `uses` reached `max_uses` is still granted (the
  replica may be seeing a use authd is about to give back, and a local refusal would make the agent
  discard a live token), but as **unverified**, so a replayed spent token is paced by the
  unverified bucket instead of draining the verified one.

  For a **re-enrollment** bearer, remoted checks only what it checks for every request (the
  protocol version and the body cap) and hands `{kid, bearer}` to the endpoint unverified: the
  secret it is signed with is the master's alone. This holds in Password mode too, even when
  `/etc/wazuh-manager/authd.pass` is unavailable on this node — the password key is simply not involved.

  `EnrollmentAuthenticator::authenticate()` checks the `protocol-version` header first — before the
  body-size cap and before any credential, in **every** mode including the credential-less one — and
  rejects anything other than `remoted::auth::kSupportedProtocolVersion` with
  `MissingProtocolVersion` / `UnsupportedProtocolVersion` (both `400`), the same errors
  `AuthMiddleware::authenticate()` raises at its own step 1.

  Deliberately the same core as the agent<->manager `wazuh-agent+jwt` bearer used everywhere else
  in this module — same compact grammar, HS256, time rules and `AuthError` taxonomy (shared
  `jwtCompactGrammar.hpp`) — with a different `typ` and no identity claims, since an enrolling
  agent doesn't have one. A token of either profile presented to the other's verifier fails on its
  exact header set before the signature is even considered, so the two can never be confused.

  The signing key is never the secret itself: `PasswordKeySource` derives a 32-byte key from the
  password with the shared `enrollKeyDerivation.hpp` — **HKDF-SHA256**, salt 32 × 0x00,
  `info = "WAZUH-ENROLL-JWT-KEY\x01"` — the single construction the agent's `EnrollSigner` runs
  too, so the two cannot drift. The same construction with a different `info` label derives the
  other two keys (`deriveEnrollTokenKey()`: `"WAZUH-ENROLL-TOKEN-KEY\x01"` over the 16-byte token
  secret; `deriveReenrollKey()`: `"WAZUH-REENROLL-KEY\x01"` over the 32-byte re-enrollment secret) —
  one construction, three domain-separated keys, replicated in C on authd's side
  (`shared/src/enrollment_token.c`, `os_auth/src/reenroll_verify.cpp`). HKDF is deterministic and
  salt-free on purpose (any implementation reproduces it with a handful of standard-library calls);
  the version byte in `info` reserves room to change the construction later without ambiguity. A
  memory-hard KDF would add nothing here — the derived key is never persisted, so the
  offline-guessing surface already matches authd's own plaintext-password-over-TLS on 1515.

  **Frozen known-answer vector** (shared by every implementation — `test_vectors::enroll` in
  `shared_modules/utils/jwt/testVectors.hpp`, mirrored under `"enroll"` in
  `tools/manager_benchmark/tool_simulator/internal/wire/testdata/jwt_vectors.json`, computed with
  Python's standard library as an independent oracle):
  - Password: `MyEnrollmentSecret123`
  - HKDF-SHA256 derived key: `eeecc651648436211783381e38d0a661bfecc2888a4e23b28c94f415f98616b6`
  - Header / claims (`iat` 1700000000, `jti` from bytes `00..0f`):
    `{"alg":"HS256","typ":"wazuh-enroll+jwt"}` /
    `{"exp":1700000060,"iat":1700000000,"jti":"AAECAwQFBgcICQoLDA0ODw","nbf":1700000000}`
  - Token: `eyJhbGciOiJIUzI1NiIsInR5cCI6IndhenVoLWVucm9sbCtqd3QifQ.eyJleHAiOjE3MDAwMDAwNjAsImlhdCI6MTcwMDAwMDAwMCwianRpIjoiQUFFQ0F3UUZCZ2NJQ1FvTERBME9EdyIsIm5iZiI6MTcwMDAwMDAwMH0.Ll9rqCc4D0emY3xUV99-yD-ep0Xp7CI1qKG8Rzkvm8o`

  (Pinned on the C++ side by `enrollKeyDerivation_test.cpp` / `jwtEnrollSignVerify_test.cpp` /
  `passwordKeySource_test.cpp`, on the agent by `enrollSigner_test.cpp`, and in Python by
  `wire_jwt.py --self-test`. The token-`kid` and agent-`kid` forms have their own frozen vectors
  in the same `testVectors.hpp`, pinned by `enrollKeyDerivation_test.cpp`'s
  `TokenAndReenrollKeysMatchTheirVectors`, `jwtEnrollSignVerify_test.cpp`'s
  `ReproducesTheTokenKidVectorByteForByte`/`ReproducesTheAgentKidVectorAndRefusesOtherKids`,
  `tokenKeySource_test.cpp`'s `LoadsTheStoreAndDerivesTheVectorKey` and, on authd's side, by the
  cmocka `src/unit_tests/shared/test_enrollment_token.c` / `src/unit_tests/os_auth/test_reenroll_verify.c`.)

  The token does not cover the request body (TLS protects it), and there is no replay store: a
  captured token could be replayed inside its window (`jwt_max_age + jwt_clock_skew`, 90 s by
  default), bounded in practice by authd's own duplicate-name/IP rejection (unless force-replace is
  configured to permit it). Accepted for v1 — the same threat model the agent bearer carries, with
  TLS protecting the transport; `jti` lets a replay cache be added later without changing the wire.

When `requirePassword` is false — whether because the listener requires a client certificate
instead, or requires nothing at all — `EnrollmentAuthenticator` runs an always-pass check for a
request that presents no `kid` credential (no header, a non-bearer scheme, a shared-key bearer,
garbage — all alike). This is not a new exposure: it reproduces authd's own behavior today, where a
NULL password makes `w_auth_parse_data` skip the `PASS:` check entirely. An enrollment-token bearer
or a re-enrollment bearer still takes its own path in that mode: the operator who minted a token
with a credential expects it to be checked, and a re-enrollment must reach the master to rotate
anything.

**Both gates apply simultaneously when both are configured**, exactly as legacy authd already
behaves: authd's own `check_x509_cert()` (at the TLS handshake) and its `use_password` check (while
parsing the enrollment message, `main-server.c`) are two independent checks on the same
connection today, not a mutually-exclusive choice. `EnrollmentAuthConfig` models this the same way
— `requirePassword` says nothing about client certificates, and the listener's
`ClientVerificationMode` says nothing about passwords — so an operator who wants both enforced
together (defense in depth for the endpoint that mints new agent identities and keys) simply
configures both, and gets both. See `enrollmentMtlsE2E_test.cpp` for the combined case exercised
end-to-end over a real TLS listener.

A missing or unreadable `/etc/wazuh-manager/authd.pass` while `requirePassword` is true fails **closed** — every
enrollment attempt gets `401`, never silently falls back to skipping the password check. This
mirrors authd itself: `/etc/wazuh-manager/authd.pass` is one of the files the cluster's own integrity sync already
replicates from master to every worker (`framework/wazuh/core/cluster/cluster.json`, alongside
`client.keys`), and authd treats "password required but not yet synced" as a hard rejection, never
as a fallback to the NULL-password path (`main-server.c`, the `use_password && authpass == NULL`
branch) — conflating the two would let an
unsynced worker accept anyone. `PasswordKeySource` is **strictly read-only** on every node, master
or worker alike: only authd's master ever generates the password file (`w_authd_load_password`); a
worker only reads it, exactly as authd's own `run_authpass_watcher` does.

The token store follows the same discipline, with one deliberate difference in what "absent" means.
`/etc/wazuh-manager/enrollment_tokens.json` is written only by authd's master (`enrollment_token_store.c`,
atomically — temp file + rename) and replicated to every worker by the cluster's own file sync
(`framework/wazuh/core/cluster/cluster.json` lists it next to `client.keys` and `authd.pass`);
`TokenKeySource` never creates, writes or repairs it. An **absent** file is an **empty replica**, not
an error — no token has been minted yet, or a worker has not received the sync — and every
enrollment-token bearer is then `TokenUnknown` (fail closed, one cell). A **malformed** file keeps
the **previous** replica and counts a reload failure: a store authd wrote is always well-formed, so
this is corruption or an outside edit, and dropping every token because of it would let a bad edit
revoke a fleet's enrollment. A torn read is retried a few times like `PasswordKeySource` does. With
no `TokenKeySource` at all (the facade builds one only when enrollment is enabled), every token
bearer is `TokenUnknown` too.

### Components

#### `PasswordKeySource` (`auth/passwordKeySource.hpp/.cpp`)

Turns the authd password file into the `wazuh-enroll+jwt` HS256 key (shared HKDF), hot-reloaded without a restart. Mirrors
`Keystore`'s watcher exactly (inotify + a poll fallback + content-hash change detection, so a rewrite
landing mid-read can never be adopted torn) — the two files have the same operational shape, an
operator-managed secret a running process must notice without a bounce. Parsing must byte-match
authd's own `read_password_line()`: first line only, trailing `\r`/`\n` stripped, all-whitespace or
shorter than 16 bytes (`AUTHD_PASS_MIN_BYTES`) rejected, a 4096-byte cap — otherwise the manager's two
enrollment paths could disagree about which password is valid. Derivation runs once per file change and is cached — never per
request.

#### `TokenKeySource` (`auth/tokenKeySource.hpp/.cpp`)

Read-only, in-memory replica of authd's enrollment token store (`/etc/wazuh-manager/enrollment_tokens.json`,
`ENROLLMENT_TOKENS_FILE` in `shared/include/defs.h`), keyed by token id, with the `wazuh-enroll+jwt`
HS256 key of every **credential-bearing** token already derived (once per load, through the shared
`deriveEnrollTokenKey()`). Same operational shape and the same watcher as `PasswordKeySource`
(inotify + a periodic fallback poll + content-hash change detection, torn reads retried). Per token
it keeps the id (the `kid` the agent presents), the derived key, `expires` and `revoked`; the rest
of authd's record (`adr`, `pin`/`ca`, `created`, `description`) is deliberately not looked at, so a
field authd adds later never breaks this reader — except `uses`/`max_uses`, read only to mark a token
`exhausted` (see the bearer gate above: an exhausted token is granted as unverified). Tokens minted **without** a
credential (`secret: null` — a public token that only pins the manager's CA) carry nothing an agent
could authenticate with and are not replicated at all: a `kid` naming one is simply unknown here.
`reloadIfMissing()` is the cluster-sync mitigation (one forced re-read per unknown `kid`, at most
one per `kMissingKidReloadMinIntervalMs` = 1000 ms, so a peer probing random ids cannot turn the
store into a per-request file read); `diagnostics()` feeds the `remoted.enroll.token_store.*` pulls
and `GET /status`'s `enrollment_tokens`. authd rewrites the store on **every** consumed use (the
`uses` counter lives in the same file), so a reload that changes nothing this replica recognises
(ids, expiry, revocation, key) logs at DEBUG1 rather than INFO. Its fallback poll interval is the
same `remoted.enroll_password_refresh_interval` `PasswordKeySource` reads — both are authd-written,
cluster-synced secrets the same discipline applies to.

#### `EnrollmentAuthenticator` (`enrollment/enrollmentAuthenticator.hpp/.cpp`)

Implements the bearer gate above — the three `wazuh-enroll+jwt` forms — and nothing about client
certificates at all — that's the TLS listener's exclusive concern, checked before any handler runs,
which is exactly why this class has no "mode" spanning both: `requirePassword` decides the fate of
a request with no `kid` credential alone, and is independent of `timePolicy`/`maxBodySize` (the
accepted token age + skew and the body-size cap, sourced from the SAME
`jwt_max_age`/`jwt_clock_skew`/`auth_max_body_size` internal options the agent<->manager scheme
reads, so the two never silently disagree). `authenticate()` returns an `EnrollmentDecision`: an
`EnrollmentGranted` (with the verified `tokenId` when a token was used, `nullopt` for the password
and credential-less paths), a `ReenrollmentRequested{agentId, bearer}` for authd to judge, or the
`AuthError` that rejected the request. The protocol-version check runs first and the body-size check
next, both unconditionally — in Open mode too — so an unauthenticated peer can never make this
endpoint hold an arbitrarily large body before being rejected; the token itself is verified from the
header alone. Reuses the shared `JwtEnrollTokenVerifier`, `toAuthError()` and the `AuthError`
taxonomy from `auth/authTypes.hpp` (the token-specific causes `TokenUnknown`/`TokenExpired`/
`TokenRevoked` are members of it), so a bad signature, a stale token, a malformed token, an unknown
or lapsed token and an oversized body all go through the same `publicErrorFor()` → `401`/`413` path
every other route already uses — `401`s carry the class-naming `WWW-Authenticate` challenge here
too, and `/enroll`'s nested envelope puts the same class in `error.code` (see
[401 classes](#401-classes)). A null `TokenKeySource` (the facade passes one only when enrollment is
enabled) rejects every token bearer as `TokenUnknown`; a null `PasswordKeySource` with
`requirePassword` set rejects every shared-key bearer as `EnrollmentKeyUnavailable` — fail closed
on both. Because `AuthGateway` bakes the `client.keys`
`Keystore` into its middleware with no per-route key-source hook, `/enroll` does **not** go through
`AuthGateway` at all — it registers directly on `IHttpServer::addRoute` (the same pattern the
unauthenticated `GET /` liveness probe already uses) and drives this authenticator itself, with
`countAgainstBudget=true` since, unlike the liveness probe, an enrollment request carries a real
body and does real work.

**No credential re-validation happens on authd's side, by design.** authd's local socket has never
validated passwords or certificates for any caller, including the framework/API caller — it
has always been "trust the caller, validate only business rules." Credential checking lives
exclusively at each front door (1515's TLS+`PASS:` line, or here). authd structurally *can't*
re-check either credential even if it wanted to: the plaintext password never leaves remoted, and no
TLS session reaches the local socket. remoted and authd already run as the same OS service account
(`Privsep_SetUser()` against `USER`, which both CMake files define as `"wazuh-manager"`), so the bridge crosses no new
privilege boundary — it joins the same trust domain the framework's local-socket client already sits in.

#### `AuthdClient` (`enrollment/authdClient.hpp/.cpp`)

The bridge to authd's local socket `queue/sockets/auth.sock`, framed with `shared_modules/utils`'s
`Socket<OSPrimitives, SizeHeaderProtocol>` — a 4-byte length prefix in host byte order, which on
the little-endian hosts the manager runs on is the exact framing `OS_SendSecureTCP`/`OS_RecvSecureTCP`
use (they write it little-endian through `wnet_order()`). Unlike `control/taskClient.cpp`/`control/wazuhDBClient.cpp`,
it does **not** use `shared_modules/utils`'s `SocketClient` async wrapper, even though it drives the
same underlying `Socket` class: authd closes the connection after **every** reply, so `AuthdClient`
connects, sends one frame, awaits one frame, and closes — per request, on a worker
thread of its pool (`kDefaultWorkerThreads` = 8, fed by a queue of `kDefaultMaxQueueSize` = 256;
`remoted.authd_worker_threads` / `remoted.authd_max_queue_size`) — rather than keeping a persistent, multi-request connection the way `SocketClient` is built
for. `SocketClient::connect()` is asynchronous (it starts a background thread and returns before the
connection exists), which is fine for `TaskClient`/`WazuhDBClient` — they connect once and only send
much later, well after that thread has settled — but is exactly wrong for a connect-then-immediately-
send-every-time client: an earlier version of this class did use `SocketClient` and lost that race
far more often than not, so `authd` would receive and successfully process a request while the reply
arrived on a connection nothing was listening on anymore, and the caller saw a spurious timeout for an
enrollment that had actually already succeeded. `AuthdClient` instead connects directly: a
non-blocking `connect()` plus `poll()` bounded by `connectTimeoutMs` (`remoted.authd_connect_timeout`,
default 2 s), after which the socket goes back to blocking mode. It returns only once genuinely
connected, or fails on a real error or the connect deadline, with no race and no background thread — and, as a side effect, an absent authd is now
distinguishable from a slow one (a fast "could not connect" instead of waiting out the full response
timeout). The response wait itself is bounded the same way authd's own `OS_SetRecvTimeout` bounds its
side: `SO_RCVTIMEO`/`SO_SNDTIMEO` set directly on the connected socket.

Wire request: `{"function":"add","arguments":{"name":...,"ip":...,"groups":...,"key_hash":...,"source":...,"deadline_ms":...,"token_id":...,"reenroll":{"kid":...,"bearer":...}}}`.
`source` is the connection's peer address (`HttpRequest::remoteIp`), sent whatever `ip` resolved to:
authd only logs it (`Agent key generated for agent 'N' (requested by <source>)`), and a worker
forwards it to the master. The last two are optional and never sent together: `token_id` is the verified
enrollment token id, exactly as the bearer's `kid` spelled it, so authd consumes one use of that
token (`etoken_store_consume()`, answering 9022/9023/9024 when it disagrees with remoted's replica
about the token's state); `reenroll` is the re-enrollment bearer and the agent id it named, both
verbatim and **unverified**, for authd on the master to verify against that agent's `reenroll_secret`
(`local_reenroll()`) and, when it verifies, rotate the agent's key and secret in place (9026/9027/
9028 otherwise). Neither is present on the password and Open paths. authd's reply `data` carries `id`, `name`, `ip`, `key`
and — for every `add` — `reenroll_secret` (64 hex chars, generated next to the key and stored in
`global.db`); `AuthdResult::reenrollSecret` is empty when an older authd sent none.
**`deadline_ms` is the instant this module stops being able to deliver authd's answer**, absolute,
in milliseconds since the Unix epoch, so that authd can discard work nobody can receive instead of
applying it blind — the failure that leaves a re-enrolling agent locked out of its own id. It is
computed in `deadlineFor()` **once the worker is connected to authd**, not when the request arrived
nor when it was dequeued, because from then on the only wait left is the reply:
`min(connected + responseTimeoutMs, arrivalMs + httpRequestTimeoutMs)`. The connect budget is not in
it — it is spent or was never needed by then, and adding it would let authd apply a request for up to
`connectTimeoutMs` after this module gave up. `performRequest()` sets `SO_RCVTIMEO` to exactly
`deadline_ms - connected`, so the instant authd is told is the instant the wait ends. A request
whose `deadline_ms` is not after `connected` — its HTTP budget was spent in the queue or the connect —
is **not sent**: it is answered `-1` (`kAuthdRequestNotSentErrorCode`, `503`, counted in
`authd_unavailable`) with a throttled warning, because nobody is waiting for its answer and authd would
still pay for it (a re-enrollment reserves the agent and queries wazuh-db before its own deadline check).
The queue therefore carries the structured `AuthdAddRequest` (with its `arrivalMs`) rather than a
serialized payload: the bytes are built in the worker, after the connect. The field is omitted when the deadline
is `0`, and authd treats an absent, malformed or out-of-range value as "no deadline" — the fail-safe
direction is the behaviour that existed before it. A worker's authd adds
`remoted.enroll_deadline_tolerance` to it before forwarding to the master, and the master's refusal
is `9032` → `503`, counted in `remoted.enroll.discarded_late` when it arrives while this module is
still waiting.

**`force`, `id`, and `key` are never sent** — self-enrollment always gets an auto-assigned ID and an
authd-generated key, never a caller-supplied one; `force` stays a manager-config decision, exactly as
authd's local path already falls back to `config.force_options` from `wazuh-manager.conf` when it's absent.
This matches 1515's own agent-facing protocol exactly, not a new restriction: `w_auth_parse_data`
(`os_auth/src/auth.c`) recognizes only `PASS:`, `A:` (name), `V:` (version), `G:` (groups), `IP:`, and
`K:` — a **key hash**, feeding only the force/key-mismatch decision, never a raw key. There is no
`ID:` token and no raw-key token in that parser either, and no wire field for `force` at all. This
module's optional `key_hash` field is the direct equivalent of 1515's `K:` token.

**Response timeout is worker-aware.** authd's own worker→master forward can legitimately take several
seconds on a flaky cluster link: `w_request_agent_add_clustered` → `w_send_clustered_message` retries
up to `CLUSTER_SEND_MESSAGE_ATTEMPTS = 10` times with a 1 s sleep between failures
(`shared/src/agent_op.c`). If `AuthdClient`'s response timeout were shorter than that, a worker-node
enrollment authd is legitimately still retrying would be cut off early as a spurious `503`. It reads
the same `isWorkerNode` flag already plumbed into `ControlConfig` and uses a longer default (~15 s)
on workers versus a short default (~5 s, matching `WazuhDBClient`/`TaskClient`, since there's no
cluster hop on the master).

**That 15 s does not cover the worst case, and no response timeout could.** Each attempt of that
loop connects with `WAZUH_IPC_TIMEOUT` — **600 s** (`shared/os_net/os_net.h`) — as its socket
timeout (`external_socket_connect()`, `shared/src/agent_op.c`), so ten attempts plus their sleeps
bound the loop at roughly **6009 s**, not ~10 s: a cluster link that hangs rather than fails fast
keeps a worker's authd inside the forward long after this module answered the agent `503`. That is
why the `add` carries `deadline_ms` instead of relying on the two sides' timeouts agreeing — the
master discards what can no longer be delivered. The retry loop itself does not re-check the
deadline between attempts; doing so means changing `w_send_clustered_message`, which three other
callers share (tracked in issue #41445).

**Fixed: this retry no longer serializes behind authd's local-socket dispatch.** `run_local_server`
(`os_auth/src/local-server.c`) used to be a plain accept→recv→dispatch→send→close loop with no
per-connection thread, so while one worker-node `add` was inside
`w_request_agent_add_clustered`'s up-to-10-second retry budget, that ONE thread could not accept or
serve ANY other local-socket client -- another queued `/enroll` request or the
API -- for the same window. This was not a risk this bridge introduced on its own: port 1515's own
worker-node enrollment forwarding calls the exact same `w_request_agent_add_clustered` inline on its
own single event loop (`run_remote_server`'s epoll thread, `main-server.c`), blocking every other
concurrent 1515 connection the same way -- but the local socket previously had no such exposure at
all (every `add` on a worker failed instantly with `9015`, before cluster forwarding existed for
it), so the API and `/enroll` would have been newly subject to a latency class 1515 has
already lived with. `run_local_server` now hands each accepted connection to its own detached
thread (`handle_local_client`) instead of dispatching inline, so a single slow or stuck cluster
forward only holds up the ONE connection waiting on it. This is safe to parallelize without any
further locking changes: every `local_add()`/`local_remove()`/`local_get()` call already serializes
access to the shared `keys` keystore (and `write_pending`/`cond_pending`) through the existing
`mutex_keys`, which every one of those functions already takes. Port 1515's own equivalent blocking
window (its epoll loop, not this one) is unchanged -- fixing that would be a separate, larger change
to `run_remote_server`'s connection model and is out of scope here.

**Bounded, not unbounded.** The number of connections serviced concurrently via a detached thread
is capped at `MAX_LOCAL_CLIENT_THREADS` (128, matching `AUTH_LOCAL_SOCK`'s own listen backlog --
there is no benefit to servicing more concurrently than that many could ever be queued at once).
Without this cap, a burst of connections -- e.g. many cluster workers enrolling against one
master's `authd` at the same time (`N` workers × up to `authd_worker_threads` each), or any local
caller not otherwise rate-limited -- would spawn one thread per connection with no ceiling at all.
At the cap, `run_local_server` falls back to servicing the connection synchronously, inline on the
accept loop, exactly like every connection was handled before this change -- self-limiting by
construction, rather than either growing the thread count without bound or dropping the client.

#### `enrollmentEndpoint` (`enrollment/enrollmentEndpoint.hpp/.cpp`)

The HTTP registration and glue: checks `enrollment_enabled` first (see *Enrollment scoping* below),
runs the authenticator, parses the JSON body, validates fields authd's local interface does not (see
below), resolves the agent's IP, calls `AuthdClient::addAgent`, and maps the result to an HTTP
response.

**Request** — `POST /enroll`, `application/json`:

| field | required | notes |
|---|---|---|
| `name` | yes | 2-128 chars, no leading `.`, charset `[A-Za-z0-9._-]` only -- byte-for-byte `OS_IsValidName()` (`shared/src/agent_validate_op.c`), the same rule the legacy port-1515 path applies, so both enrollment paths accept exactly the same set of names. authd's local socket (`local-server.c`) separately enforces a deliberately looser *storage-safety* floor for all of its callers (`is_storable_agent_name()`: no whitespace or control bytes, no leading `#`/`!`, non-empty, <=128 chars) -- historically it trusted every caller to have validated the name, which was never true for /enroll, but it cannot adopt `OS_IsValidName()` itself without breaking API-created names that predate this endpoint (`%`, single-character, leading `.`). /enroll therefore holds the tighter line here rather than relying on that floor |
| `version` | yes | authd's local `add` path has no version check at all, so remoted enforces `allow_higher_versions` itself with `isAgentVersionTooNew()` (`control/controlTypes.hpp`), the major.minor rule shared with `/control` and port 1515; a rejection logs a throttled WARN |
| `groups` | no | comma-separated string, passed through unchanged — matches authd's own wire format and `w_auth_validate_groups` with zero transformation |
| `ip` | no | syntactic IPv4/IPv6/CIDR check, or one of two sentinels (`any`, `src`); see IP resolution below |
| `key_hash` | no | opaque passthrough that drives authd's own force/key-mismatch decision |

**IP resolution** mirrors authd's `use_source_ip` flag: if it's set (manager-side), the connection's
observed peer address wins over anything the body claims — read from `HttpRequest::remoteIp`
(`http_server/IHttpServer.hpp`), populated from RESTinio's `remote_endpoint().address()` through
`normalizeRemoteAddress()` (`RestinioHttpServer.cpp`). Otherwise, a body `ip` of
`"src"` (the agent-side sentinel — mirrors legacy port 1515's own `IP:'src'` wire convention,
handled in `os_auth/src/auth.c`, sent by an agent configured with its own client-side `<use_source_ip>`) ALSO
resolves to the observed peer address, and is never forwarded to authd as the literal string "src":
authd's local `add` path has no notion of that sentinel at all (only port 1515's TEXT-protocol
parser does) and would reject it as an invalid IP (9006). Otherwise the body's `ip` is used if
present; if none of the above applies, `"any"` is sent, matching authd's own literal handling of
that value.

**Success — `200`**: `{"id":"...","name":"...","ip":"...","key":"...","reenroll_secret":"..."}`,
verbatim from authd's `data` (`reenroll_secret` is omitted, not empty, when authd sent none). For a
re-enrollment the `id` is the one the bearer named and `key`/`reenroll_secret` are the rotated pair.
**Failure**: the nested `{"error":{"code":…,"message":…}}` envelope. The authd code → HTTP status
mapping is `httpStatusForAuthdError()`; 9026/9027/9028 (a re-enrollment bearer forwarded unverified)
are instead folded by `reenrollmentRejection()` into the uniform `401` of `authErrorResponse()`, never
authd's code or text. Every status and code an agent can receive, the non-authd ones (`-1`, `-2`,
`401`, `413`, `415`, `429`, `403`) included, is in
[HTTPS Agent API: Enrollment endpoint, Error handling](https://github.com/wazuh/wazuh/blob/5.0.1/docs/ref/modules/remoted/https-events-api.md#enrollment-endpoint-post-enroll).

`9013`/`9016` map to `503` rather than `429`: both are server-side conditions an operator resolves
(raise `max_agents`, fix the cluster link), not something the caller can fix by slowing down — `429`
would suggest the wrong remedy. `9016` exists because a failed clustered forward previously had no
dedicated code and fell through to generic `9001`/`500`, misrepresenting a transient cluster hiccup as
a server bug.

**`/enroll` is always registered — disabled enrollment answers `403`, never a missing route.**
Considered making registration itself conditional on `enrollment_enabled` (404 when off), rejected
because a 404 conflates two very different situations for both operators and an agent's own fallback
logic: "this manager is too old to have `/enroll`" versus "this manager has it but an admin turned it
off." `403` is also the more semantically precise status here: it signals a persistent policy decision
("understood, not authorized, won't change without a config edit"), unlike this design's own `503`
usage elsewhere (authd down, `max_agents`) which implies a transient condition that might resolve on
its own — disabling enrollment via config isn't that. It also matches this module's existing
philosophy of never letting a capability silently vanish, the same way `/scan/vd` always answers with
an explicit rejection reason rather than disappearing when VD isn't ready.

### authd-side change: cluster workers

authd's local socket rejects every JSON function on a worker node (`error 9015`) before it even parses
the request — only the 1515 network path knows how to forward enrollment to the master, via
`w_request_agent_add_clustered` (`shared/src/agent_op.c`, called from `os_auth/src/main-server.c`). The fix lives in authd itself:
`os_auth/src/local-server.c`'s worker gate moves to after the request is parsed, and on a worker,
`"add"` specifically takes the same `w_request_agent_add_clustered` path 1515 already uses, returning
the new `9016` when its transport leg fails; `"remove"`/`"get"` keep returning `9015` unchanged.
remoted stays completely unaware of cluster topology — it always just talks to the local socket.

**Cluster forwarding is gated on the request SHAPE, not just the function name.** `local_add_clustered()`
has no `id`/`key` parameters at all -- it only ever produces a self-enrollment-shaped result (an
auto-assigned ID, an authd-generated key), the same contract `/enroll` and port 1515 already have.
`framework/wazuh/core/agent.py`, on the other hand, can supply a caller-chosen `id`
and/or `key` on this same local socket (an admin/restore-style add, e.g. importing a specific agent
record) -- before this fix, EVERY `add` on a worker got a blanket `9015`, so that shape was rejected
too, just not distinguished from any other. Forwarding it through `local_add_clustered()` unchanged
would silently drop the caller's `id`/`key` and return `200` with a DIFFERENT identity than the one
requested, since nothing in that function's signature has anywhere to put them. So the gate now
checks: if the parsed request carries an `id` or a `key`, it still gets the original `9015` (an
honest "can't do this here" rather than a wrong answer); only the self-enrollment shape (`id`/`key`
absent) reaches `local_add_clustered()`.

This is a real, currently-hit gap for the self-enrollment shape specifically -- and a **net-new
capability that regresses nothing else**: the API's `POST /agents`/`POST /agents/insert` dispatch
through `DistributedAPI` with `request_type='local_master'`, which forwards the *entire HTTP request*
to the master node first whenever the local node isn't the master (`core/cluster/dapi/dapi.py`) for
that specific REST path -- but `core/agent.py`'s `add()` (the function that can attach `id`/`key`) is
also reachable through other, non-DAPI-gated callers on a worker (any
internal caller), which is exactly why the id/key-present shape keeps its own explicit `9015` above
rather than assuming DAPI already filtered every possible caller. Mirroring DAPI's approach in
remoted (detect worker, forward the whole HTTP request to the master's remoted) was considered and
rejected: it would mean remoted reimplementing cross-node request forwarding — with its own auth — in
C, for a problem the cluster's existing low-level socket protocol already solves more cheaply by
fixing authd once.

### Enrollment scoping — independent of legacy 1515

Three flags in the existing `<auth>` config block, in order of precedence:

| `disabled` | `remote_enrollment` | `legacy_enrollment` | Port 1515 | `/enroll` |
|---|---|---|---|---|
| yes | – | – | off | off |
| no | no | – | off | off |
| no | yes | yes, or unset with `<remote><legacy>` enabled | on | on |
| no | yes | no, or unset with `<remote><legacy>` absent/disabled | off | **on** |

`<remote_enrollment>` is broadened from its current, narrower meaning ("start authd's TCP 1515
listener") to a master switch for **all** remote self-enrollment, `/enroll` included — a deliberate,
release-noted behavior change for any deployment already running with `remote_enrollment=no`. The new
`<legacy_enrollment>` flag (no default of its own: unset, it follows `remote.legacy.enabled`) is what
lets an operator retire 1515 specifically while keeping HTTPS enrollment: `main-server.c`'s
`thread_remote_server` (the 1515 listener) becomes gated by `remote_enrollment && legacy_enrollment`;
`thread_local_server` (the UDS socket this bridge uses) stays gated only by `disabled`, unconditional
otherwise — the bridge always has something to talk to as long as authd is running at all.
`enrollment_enabled` on the remoted side is `!disabled && remote_enrollment`; `legacy_enrollment` has
no bearing on it whatsoever, and neither flag ever unregisters the route (see above) — only its `403`.

`authd_config_t.flags.disabled` is a 3-bit bitfield the reader only ever sets to `0` or `1`, defaulting to enabled (`0`) unless
`<disabled>yes</disabled>` is explicit. It used to look tri-state in its header
(`AD_CONF_UNPARSED`/`AD_CONF_UNDEFINED` sentinels) with a resolution switch in `os_auth/src/config.c`,
but nothing ever assigned those values, so both were removed. `secure.c` needs no special resolution logic: zero-initialize a local `authd_config_t` the
normal way, feed it the `auth` section of `wazuh-manager.conf` (`w_mconf_section("auth")` →
`Read_Authd_JSON()`), and read `flags.disabled` directly.

### Manager certificate unification

authd used to serve its own certificate pair (`etc/certs/authd.pem`/`authd-key.pem`), a separate
manager identity from the one this module's HTTPS server presents (`/etc/wazuh-manager/certs/remoted.pem`/
`remoted-key.pem`, CA `/etc/wazuh-manager/certs/root-ca.pem`). Since a client certificate on `/enroll` (when the
listener requires one) treats "this certificate validated" as an enrollment credential, both
listeners now present the *same* identity: the install-time generation step
(`GenerateAuthCert()` in `init/inst-functions.sh`, plus its RPM/DEB packaging equivalents) that used
to create `authd.pem`/`authd-key.pem` has been removed, and the generated `<auth>` config
(`auth.template`, and the `<disabled>yes</disabled>` fallback written by `DisableAuthd()`) now
points `<ssl_manager_cert>`/`<ssl_manager_key>` at `remoted.pem`/`remoted-key.pem` instead — the
listener pair. No installer step writes a certificate itself any more: the pair (and the manager CA)
is issued once, at installation, by the credential resolver
(`wazuh-manager-resolve-credentials --install`, [its README](../../init/credentials/README.md)) or
staged by the operator beforehand. `SetCertsOwnership()` in `init/inst-functions.sh` only creates
`/etc/wazuh-manager/certs` (`root:wazuh-manager 0750`) and normalizes every `.pem` in it to
`root:wazuh-manager 0640`, and the packaging `fix_certs` applies the same modes to the existing
directory — the daemons read the pair through the group, and no daemon writes the
directory — and the
manager fails closed without it — `wazuh-manager-conf validate` (run by `wazuh-manager-control
start`) rejects a missing file with `(1244) … file not found`, and remoted itself probes both paths
(plus the client CA in verification modes and the CA published on `/cacerts`) with `access(R_OK)` after dropping privileges (`w_remoted_check_tls_files()` in `secure.c`, right
after the privilege drop and before remoted writes its PID file) and exits with a deterministic message, so this module's own
exception on an unreadable pair is the last resort, not the first line (see
[Certificate provisioning and fail-closed start](../../../docs/ref/modules/remoted/https-events-api.md#certificate-provisioning-and-fail-closed-start)).
Explicit `<auth>` certificate overrides in `wazuh-manager.conf` keep working unchanged — only the generated
defaults change. Port 1515 keeps running with the unified certificate.

One compiled-in default exists alongside the generated config: `shared/include/ssl_op.h`'s
`CERTFILE`/`KEYFILE` macros (absolute, under `WAZUH_MANAGER_CONF_DIR`), read by `main-server.c`'s `-h`
help text, by `config/src/authd-config.c`'s `w_authd_json_defaults()` — the runtime default
`<ssl_manager_cert>`/`<ssl_manager_key>` fall back to when absent from `wazuh-manager.conf` — and by
`os_ssl_keys()`'s fallback. All are manager-only in practice: `os_auth/CMakeLists.txt` builds exactly one
executable (`wazuh-manager-authd`) from this module -- there is no separate agent-side `authd`
binary, despite the CMake project name still being spelled `wazuh-authd` as a historical label
(its `ARGV0` is `wazuh-manager-authd`), and every caller of `Read_Authd_JSON()` (`os_auth/src/config.c`,
`remoted/src/secure.c`) is itself a manager-only binary. So there was no agent-vs-manager
conflict to avoid here, and no reason to leave a stale default in place. In practice this fallback
is never reached on a fresh manager install anyway: `auth.template` always writes
`<ssl_manager_cert>`/`<ssl_manager_key>` explicitly.

### Configuration

Unlike every other subsystem's tunables in this module, enrollment's *behavioral* flags do not come
from a new `<https>` block or a new internal option: remoted's C side reads the `auth` section of
`wazuh-manager.conf` through the manager config module (`w_mconf_section("auth")` +
`Read_Authd_JSON()` in `secure.c` — the `config` library is already linked into `remoted_lib`) and
copies fields straight out of authd's own `<auth>` config (`use_password`, `use_source_ip`,
`allow_higher_versions`, `remote_enrollment`). This is deliberate: `/enroll` and 1515 must agree on
whether password auth is required and which versions are acceptable, and reading the *same* config
block is what guarantees that rather than two settings that can drift apart. Only operational knobs
(the secret files' poll interval, authd-socket connect/response timeouts, queue size, worker threads) are new C-ABI
fields with their own defaults, following this module's usual "`<=0` means default" convention.
`enrollment_enabled` gates only the response the endpoint gives, never whether the route exists (see
the `403` discussion under `enrollmentEndpoint` above).

The enrollment-token and re-enrollment paths add **no** option of their own: the store path is fixed
(`/etc/wazuh-manager/enrollment_tokens.json`, in the fixed configuration directory like `/etc/wazuh-manager/authd.pass`); the replica's
fallback poll reuses `remoted.enroll_password_refresh_interval`; and the accepted age / clock skew
of all three bearer forms is the one `remoted.jwt_max_age` / `remoted.jwt_clock_skew` pair — for the
re-enrollment bearer that policy is applied by authd on the master, which reads the **same** two
internal options (`os_auth/src/config.c`, `authd_config_t::jwt_max_age`/`jwt_clock_skew`), so
remoted and authd can never accept different windows.

### Metrics

Following `ControlMetrics`/`ScanVdMetrics`'s pattern (relaxed atomics on the shared `wazuh_metrics`
registry, a silent no-op on a null-object instance), the `remoted.enroll.*` catalog lives in
`enrollment/metrics.hpp` and is counted in `enrollmentEndpoint.cpp`:

- **Outcome of every request** — `remoted.enroll.accepted` (a `200`), `remoted.enroll.rejected_auth`
  (every rejection by the authenticator — the `401`s of the shared-key bearer and of an enrollment
  token remoted refused, plus its `400` protocol-version and `413` body-cap answers — and authd's
  9026/9027/9028 on a re-enrollment; a spike here means a password rollout out of sync between
  managers and agents, or tokens that lapsed), `remoted.enroll.rejected_validation` (local rejections:
  `Content-Encoding`, schema, version), `remoted.enroll.disabled` (`403`s — useful to notice an agent
  still trying an enrollment path an operator turned off), `remoted.enroll.authd_error` (any other
  90xx authd business rejection, the token `403`s of 9022/9023/9024 included; 9026/9027/9028 are
  `rejected_auth`'s),
  `remoted.enroll.authd_unavailable` (no clean answer from authd: queue full, unreachable, timeout,
  shutdown, or a request whose HTTP budget ran out before a worker could send it), `remoted.enroll.rate_limited` (`429`s of either enrollment bucket, counted by the
  rate-limit gate the handler charges after authentication, and in none of the other outcome counters),
  and `remoted.enroll.discarded_late` (the 9032s this node **received**: authd discarded the request
  past its `deadline_ms` while this node was still waiting, so it created and rotated nothing — both
  shapes land here, and the request is also in `authd_error`. A discard decided after this node
  stopped waiting is answered to nobody and is not counted; authd's own `INFO` line on the deciding
  node reports it. A sustained count on a worker means the master's clock runs ahead of it).
- **The enrollment-token subset** (issue #38993), by what happened to the TOKEN —
  `remoted.enroll.token.accepted` (a `200` obtained with a token), `.rejected_unknown`,
  `.rejected_expired`, `.rejected_revoked` (decided by remoted's replica, `countTokenRejection()`, and
  also bumped when authd's 9022/9023 disagreed with a replica that lagged, `countTokenOutcome()`),
  `.rejected_exhausted` (authd's 9024 alone: it owns the use counter).
- **The re-enrollment subset** (`kid` = agent id) — every cell is authd's verdict on the master:
  `remoted.enroll.reenroll.accepted` (a `200` that rotated the agent's credentials),
  `.rejected_unknown` (9026), `.rejected_signature` (9027), `.rejected_stale` (9028),
  `.rejected_in_progress` (9030, answered `409`). Each of the first three rejections
  also lands in the `remoted.auth.reject.*` cell of the `AuthError` it maps to (`unknown_agent` /
  `invalid_signature` / `clock_skew`).
- **The token store's health** (pulls, registered by the facade's
  `registerTokenKeySourceDiagnostics()` over `TokenKeySource::diagnostics()`) —
  `remoted.enroll.token_store.tokens` (credential-bearing tokens in the replica right now),
  `remoted.enroll.token_store.reloads.total` (successful loads, the initial one included),
  `remoted.enroll.token_store.reload_failures.total` (loads that kept the previous replica). Null
  target — enrollment disabled — reads 0.
- **The bridge queue** (pulls) — `remoted.enroll.authd.queue.{depth, capacity, rejected.total}`
  from `AuthdClient::queueDiagnostics()`.

The per-cause `remoted.auth.reject.*` cells (`token_unknown`, `token_expired`, `token_revoked`, and
the shared `invalid_signature`/`clock_skew`/…) are bumped by `errorResponseFor()`'s funnel like for
every other `AuthError`; the status/latency view is `remoted.http.enroll.*`. Operator-facing rows:
[Metrics](../../../docs/ref/modules/remoted/metrics.md#agent-enrollment--remotedenroll).

### Lifecycle

Constructed in `RemotedModuleFacade::startHttpServer()` alongside the other endpoint dependencies:
`PasswordKeySource` only when enrollment is enabled **and** `use_password` is set, `TokenKeySource` whenever enrollment is
administratively enabled at all (an enrollment-token bearer is honoured in every mode, Open
included), `AuthdClient` always (the route is always registered, so the client always exists even if
`enrollment_enabled` is currently false — it simply goes unused while the endpoint short-circuits to
`403`). Both key sources are owned by `m_enrollmentAuthenticator`, so their watcher threads live and
die with it; their diagnostics are reachable through weak targets repointed per start
(`registerPasswordKeySourceDiagnostics()`/`registerTokenKeySourceDiagnostics()`). Torn down in the same phase as
`m_downstreamClient` — `AuthdClient::stop()` before the HTTP transport's final `stop()` releases its
I/O runtime, matching the ordering documented in *Deferred forwarding* above.

## Streamed responses — `POST /download`

Most endpoints answer with one in-memory body. `/download` serves `merged.mg` and WPK packages,
which can be hundreds of megabytes, so it streams with **HTTP chunked transfer encoding** (64 KiB
chunks by default, `remoted.http_stream_chunk_size`) and memory that does not grow with file size.

Metrics: `remoted.download.*` (admission outcomes incl. `unavailable` and `no_row` for the fallback's 503s, the
fallback's wazuh-db queries as the `lookups` pull, started transfers/offered bytes, and the
`compressed`/`uncompressed` outcome of `config` transfers whose agent offered zstd, all counted
before the pump runs; the per-chunk loop is deliberately uninstrumented) — catalog in
`endpoints/downloadMetrics.hpp`, overview in the [Metrics catalog](#metrics-catalog).

- **Declared at registration, not per response.** The transport creates a request's response builder
  when the request is dispatched — that is what lets it release the received body before the request
  is queued — and a builder's output mode is fixed at creation. So a streaming route registers with
  `ResponseMode::Streamable`; its responder then keeps the request handle and builds *buffered* for
  an error (a 404 is a normal response, not a chunked one) or *chunked* for a transfer. The cost is
  that the received request survives into the worker queue, which is why it is opt-in per route.
  `IHttpResponder::stream()` has a fail-loud default (answer `500`) so a `Buffered` mis-registration
  is obvious instead of silently buffering a large body.
- **Pull, not push.** The handler hands the transport an `IByteSource`; the transport drives the
  loop, because only it owns both the connection's I/O strand and the worker pool. Read a chunk on a
  worker, write it, and read the next only once the write completes. One chunk is resident, and a
  worker slot is held only for the duration of a single read — never for the whole transfer.
  Measured on a live manager: 2 GiB streamed for a 0.6 MiB RSS delta.
- **Failure is truncation, not a short success.** A read error propagates out of `read()` and the
  builder is dropped *without* `done()`, so the terminating `0\r\n\r\n` is never sent and the agent
  sees an incomplete body it will retry. Returning 0 instead would emit the terminator and hand over
  a truncated file that looks complete. RESTinio always fires the write callback (with
  `write_was_not_executed` if the connection died first), so an aborted transfer always releases its
  descriptor — verified: 25 mid-transfer disconnects left the fd count unchanged.
- **A `config` download is resolved from the agent's groups, which the manager derives.** The agent
  sends the `config_token` `/control` handed it as `resource_id`, accepted only if it equals the
  derived selector, and anything else is **403**; the value is compared, never used to build a path.
  A request without `resource_id`, `{"resource_type":"config"}`, is served the derived selector. A `wpk` request is the only one
  resolved by `resource_id`: a filename that gets `var/upgrade/<filename>`, and a `wpk` without
  `resource_id` is a **400**. Request shapes, status codes and the error bodies are in the
  [HTTPS Agent API](../../../docs/ref/modules/remoted/https-events-api.md#download-endpoint-post-download); this section
  covers how the handler decides them.
  `parseRequest()` accepts one or two members (`resource_type`, plus `resource_id` when sent): a single
  member that is not `resource_type: config`, an empty object, a second member that is not `resource_id`, and three or more members
  answer `400` `Invalid request format`; an unknown type with a `resource_id` answers `400`
  `Invalid resource type`; a `resource_id` outside its grammar answers `400`
  `Invalid resource identifier`. For `config` that grammar is a group name or a comma-separated list
  of them, each `[A-Za-z0-9._-]`, 1 to 255 bytes, never `.` or `..` (`isValidGroupName()`, the
  grammar `/control` resolves `config_hash` with). The 4096-byte cap
  (`MAX_MULTIGROUP_SELECTOR_SIZE`) applies only to a `resource_id` sent in the request, whose whole
  body is capped at 4 KiB; the derived selector has no such cap.
  The selector comes from the registry `/control` maintains (`control/registryAgentGroupSource.hpp`,
  `makeConfigToken(toGroupsCsv(entry->groups))`, the string `/control` publishes as `config_token`):
  an entry established less than `remoted.control_groups_refresh_interval` ago answers without
  querying wazuh-db. Anything else —
  no entry (a node the agent never sent `/control` to, a restarted remoted), an expired one, or one
  whose membership is not established (`groupsRefreshedAtSec == 0`: what `/control/shutdown` leaves
  for an unknown agent, or what a push or a "no row" answer invalidated) — is looked up in the local
  wazuh-db **asynchronously** by `RegistryLookup`, without holding the HTTP worker: a row is the answer
  (and is cached; no groups is `default`), while no row — never "default" — and a lookup that fails or
  times out are both **503** `dependency_unavailable` (counted as `remoted.download.no_row` and
  `remoted.download.unavailable`). The body is released before that wait. **403** is a `Deny`
  verdict, an empty selector, or a `resource_id` that differs from the derived selector; it is
  decided before the path is resolved. The path is then
  `resolveMergedConfigPath()` over the derived groups, the function `/control` uses for
  `config_hash`: one group is `/etc/wazuh-manager/shared/<group>/merged.mg`, several are
  `var/multigroups/<sha256(csv)[:32]>/merged.mg` with the CSV in the manager's order, and none is
  `default`. No path, or no `merged.mg` on disk, is **404**. A `wpk` request is not authorized against
  groups: it is served only if the authenticated agent has an open `remote_upgrade` task (delivered
  within the last `task_ttl` seconds and not yet removed by the cleanup pass 24 h after delivery, or not
  delivered by this node and created within the last `2 * task_ttl + cleanup_interval` seconds) for that
  exact `wpk_file`, asked of the task manager with `POST /v1/tasks/wpk-authorization`. Without such a
  task the answer is the same 404 as a missing file; if the task manager fails, the answer is 503
  `{"error":"Service unavailable","code":503}` and nothing is opened, with a `Retry-After` drawn per
  response between `kWpkRetryAfterMinSeconds` and `kWpkRetryAfterMaxSeconds` (20 and 40 s). A 5.0.0
  agent waits that long before its next attempt, makes up to `agent.https_download_attempts` attempts in total (2 by default) and then
  abandons the upgrade; the task is already delivered, so the upgrade has to be launched again.

  Because both `/control` and `/download` resolve the same groups with the same function,
  `config_hash` and the file served are the same file for the same selector. A node whose groups lag
  the one that handed out the token answers its `403` until it converges, before any byte moves.
- **Containment.** For `config`, the path is built from the derived groups, which
  `resolveMergedConfigPath()` validates with `isValidGroupName()` (no `/`, not `.` or `..`); a
  `resource_id` the agent sends is only compared with the selector, so it cannot reach a path. A WPK
  filename is joined into `var/upgrade/`, so its grammar is the boundary there: no `/`, not `.` or
  `..`, no leading dot, and a `.wpk` suffix. With no separator admitted, the joined path has exactly
  one component below the base directory, and `openRegularFile()`'s `O_NOFOLLOW` stops that component
  being a symlink. It covers only the component it opens: for a group that is the manager-owned
  `merged.mg`, so a symlinked `<group>` directory would be followed. Planting one requires write
  access to `/etc/wazuh-manager/shared`, which already controls what is served (`downloadEndpoint.hpp`,
  `locateResource()`'s comment). Loosening either grammar would require a `realpath()` containment
  check instead.
- **Response compression (zstd), issue #38506.** A `config` answer can be sent as one zstd frame; the
  agent-facing contract is in
  [HTTPS Agent API](../../../docs/ref/modules/remoted/https-events-api.md#compressed-download-responses).
  - **Negotiation.** The request is compressed-eligible only if
    `remoted.http_response_content_encoding_enabled` is on and its `Accept-Encoding` offers `zstd`: `acceptsZstd()` (`http_server/headerUtils.hpp`)
    reads the comma-separated list, matches the token case-insensitively and applies `q` per
    RFC 9110 §12.4.2. `zstd;q=0`, a malformed weight, any parameter other than `q`, or an invalid `zstd`
    element next to a valid one means "not offered"; `gzip`, `identity` and `*` never offer it.
    Several `Accept-Encoding` lines are joined with `, ` by `makeHttpRequest()` and read as one list
    (RFC 9110 §5.3), so a `zstd;q=0` on any of them withdraws the offer.
  - **Installed per request, on `Streamable` routes only.** The lambda in
    `RestinioHttpServer::buildRouter()` wraps the route's `RestinioStreamableResponder` in a
    `CompressingResponder` when the offer is there. The decorator is stateless, so one per request is
    cheap, and the `Buffered` branch is untouched. `/download` is the only `Streamable` route.
  - **The handler says what is compressible.** `StreamResponse::compressible` (default `true`) and
    `sizeHint` are set in `serve()` (`endpoints/downloadEndpoint.cpp`): `config` is `compressible` with `sizeHint` = the
    file size; a WPK sets `compressible = false` (an already-compressed package gains nothing). Error
    bodies go through `send()` and are never compressed.
  - **Why the size is declared.** zstd sizes its window and buffers from the declared source size, so
    passing the file size cuts the reservation for small files (figures under *Memory management*).
    With no hint the reservation is the estimate for an unknown size.
  - **The response.** `Content-Encoding: zstd` and `Transfer-Encoding: chunked`, no `Content-Length`;
    a single zstd frame at level 3 (`common/ZstdEncoder`, the counterpart of `zstdDecode`) that
    decompresses to the exact `merged.mg`. `ZstdCompressingByteSource` is an `IByteSource` decorator
    that never returns 0 before the frame is finished, because 0 means end of stream to the pump.
    There is no size threshold and no cache of compressed blobs: each transfer compresses the file
    again. `config_hash` (reported by `/control`) is still computed over the plain file, so it does
    not change with compression. **No `Vary` header is sent**: a compressed response differs from a plain
    one only by `Content-Encoding: zstd` (both are chunked and neither carries `Content-Length`). A
    response that already carries a `Content-Encoding` of its own is forwarded unchanged.
  - **Plain fallback.** If the reservation is refused or would leave less than the floor, or anything
    fails while the compressor is prepared (including `bad_alloc`), the response is sent exactly as it
    would have been without the offer, and one debug line is logged: `Serving a response uncompressed:
    <reason>.` The same holds with the response flag off, for a WPK and for errors: byte-identical to an
    uncompressed response.
  - **One switch per direction.** `remoted.http_response_content_encoding_enabled` (default `1`)
    governs responses (plain with `0`) and reaches the transport as
    `HttpServerConfig::responseContentEncodingEnabled`; `remoted.http_content_encoding_enabled`
    governs request bodies only (`Content-Encoding: zstd` is `415` with `0`) and reaches `BodyDecoder`.
    They are separate because the agent always offers `zstd` and its compression gate
    (`src/client-agent/https_client/src/compressionGate.hpp`) is a one-way latch shared by the six send
    paths: the first `415` switches request compression off for the whole agent until it restarts.
    With one shared flag, stopping response compression would stop every agent's request compression.
  - **Abort.** If the file changes mid-transfer (`FileByteSource`), the pump does not emit the
    terminating chunk, so the agent gets a truncated frame; this is the same for a compressed and a
    plain transfer.

## Body decoding (`src/decoding/`)

```
src/decoding/
├── iBodyDecoder.hpp     # ContentEncoding enum + parseContentEncoding() + the IBodyDecoder interface
└── bodyDecoder.hpp/.cpp # BodyDecoder: the ONLY place in the module that decodes compressed request bodies
```

Split interface/implementation the same way `auth/` does (`IAgentKeystore` + `Keystore`), so the
gateway depends on the abstraction and the concrete decoder stays swappable and separately testable.
It is its own layer rather than part of `endpoints/` because it is not an endpoint: it is one
cross-cutting step every authenticated route runs.

The facade composes a `BodyDecoder` into the gateway's constructor as a **required** dependency, so
it is configured **once per gateway rather than per route**: every authenticated endpoint gets
decoding and none can accidentally opt out. `zstd` is the only accepted encoding (**gzip is not
supported** — see [Why zstd, and not gzip](#why-zstd-and-not-gzip) below);
anything else, including `zstd` when `remoted.http_content_encoding_enabled` is off, is `415`. A body
that isn't a valid/complete zstd frame is `400`. The operator-facing rules (caps, status codes) are
in [HTTPS Agent API](../../../docs/ref/modules/remoted/https-events-api.md#content-encoding-zstd).
- **Runs strictly AFTER the bearer is verified.** The token is checked from the headers alone (the
  body is not part of it — TLS protects the wire bytes), so an unauthenticated peer never reaches
  the decoder and cannot spend our CPU or memory on it.
- **The decoded body has its own cap: `auth_max_decoded_body_size`, 32 MiB by default, and on
  `/stateful` the agent's byte share.** The shared decoder of the authenticated routes used to be
  built uncapped, on the grounds that the credential gate already closes the amplification lever.
  That argument covered strangers, not enrolled agents. `auth_max_body_size` is checked once, on
  the wire bytes, so one agent's zstd frame of a few KB could declare, and reserve, nearly the whole
  256 MiB budget. Every other agent then got a `503` or `413` until it was dropped.
  - **How the cap is applied.** The decoder now refuses to grow past its cap. A frame that declares
    a larger content size is refused before anything is allocated, and a streamed frame is refused
    at the first block that would cross it. Both answers are `413`, counted as
    `remoted.auth.reject.body_too_large`.
  - **Why it is not `auth_max_body_size`.** The agent sizes its batches *before* compressing.
    `/stateless` cuts at `<batch><size>` raw bytes, so honest bodies already decode past 5 MiB.
    `secure.c` raises a decoded cap set below `auth_max_body_size` to it, with a WARN, so a frame
    that is legal on the wire is never refused once decoded.
  - **`/stateful` gets its own decoder.** It is registered with a second `BodyDecoder` capped at
    `max_inflight_bytes_per_agent` (`addAuthenticatedRoute()`'s `routeDecoder`). A
    vulnerability-detection first sync carries a host's whole inventory in **one** session, which
    the agent cannot split, so the 32 MiB that is generous everywhere else would leave a very large
    host unscanned for good. The per-agent byte share, not this cap, is what keeps that agent from
    holding the budget.
  - **`/enroll`** keeps its own 16 KiB-capped instance (`kMaxEnrollBodySize`), as before.
- **One frame per body, and no window past 8 MiB.** The window check (`kMaxDeclaredWindowSize`) and
  its reservation are read from the *first* frame's header. A body is therefore exactly one frame:
  data left after it ends (a second frame, a skippable frame) is a `400`. The decoder is also held
  to `ZSTD_d_windowLogMax = 23`, so no frame it starts can allocate a larger window. Without both, a
  tiny first frame followed by one declaring libzstd's default limit (windowLog 27) made it allocate
  about 128 MiB the budget never saw. The agent always sends a single frame.
- **Both of the decoder's memory costs are charged to the in-flight byte budget as real
  reservations, not merely capped** (see *Memory management* above). (1) The buffers zstd allocates
  before producing any output, reserved at exactly what *this* frame's header declares it needs
  (`ZSTD_getFrameHeader` + `ZSTD_decodingBufferSize_min`) and released as soon as decoding returns,
  since zstd frees them by then. (2) The output buffer, charged for the memory it really takes from
  the allocator and always reserved *before* it grows, then bundled into the new payload's
  keep-alive so it stays charged for exactly as long as the payload is held. Reserving rather than
  checking a figure is what stops N concurrent requests from each reading the same "free" number
  and together overshooting the budget; a frame that doesn't fit is `413` (retryable, unlike the
  `400`/`415` above).
- **Why the output is charged by capacity, not by bytes written.** `std::string` grows by doubling,
  so charging what was written let the buffer over-allocate uncharged — measured for an 11 MiB
  body at 11 MiB charged and 16 MiB actually held (**45% more** than charged), which pushed the effective memory
  ceiling that much above the configured one. Now: a frame's header normally declares its
  decompressed size, so that is charged once and the buffer sized to it exactly — one allocation,
  no over-allocation, nothing to copy as it fills. A frame that omits the size (streaming
  compression with no pledged size) grows in doubling blocks, each charged before being allocated,
  so the over-allocation is charged rather than hidden.

### Why zstd, and not gzip

Both codecs were measured on a real 48 MB FIM sync payload before choosing (a one-off measurement
recorded here, not a benchmark the repository reruns). At its default level zstd beats gzip's
default on all three axes at once, so there is no trade-off to weigh — and decompression speed is
the side that matters for request bodies, since the agent compresses them and the manager decodes them:

| Codec                  | Compressed  | Compress  | Decompress  |
| ---------------------- | ----------- | --------- | ----------- |
| `gzip-6` (default)     | 4.25 MB     | 224 ms    | 44.2 ms     |
| `gzip-9` (max)         | 4.10 MB     | 429 ms    | 43.1 ms     |
| **`zstd-3` (default)** | **3.66 MB** | **55 ms** | **24.0 ms** |
| `zstd-9`               | 3.44 MB     | 157 ms    | 24.3 ms     |

Supporting both was considered and dropped: two decoders, two dependency chains and two test
matrices for a codec that is dominated on this workload.

The direction is reversed for `POST /download` responses: the manager compresses (level 3, the
`zstd-3` row, in `common/ZstdEncoder`) and the agent decompresses. The measurement above is of a
sync payload, not of a `merged.mg`, so it is evidence for the codec choice, not for the compressed
size of a configuration file. The cost that matters on this side is the encoder's memory, which is
why it is reserved from the in-flight budget (see *Memory management*).

zstd's one cost over gzip is the reason the decoder reserves memory the way it does. gzip/DEFLATE
has a fixed 32 KiB window by specification; a zstd frame's ~50-byte header **declares** its own
window size, which drives the decoder's up-front allocation and is chosen by the sender. Hence the
order in `zstdDecode()` (`common/zstdDecoder.cpp`):

1. Read the frame header before creating any decoder state. A header that cannot be read (truncated,
   bad magic, not a data frame) is `Malformed` (`400`) without touching the budget.
2. Refuse a declared window over `kMaxDeclaredWindowSize` (8 MiB, windowLog 23 — what zstd itself
   uses at its highest normal levels, and zstd's recommended `ZSTD_d_windowLogMax` for untrusted
   input) as `TooLarge` (`413`). The check is on the header's own value, the attacker-controlled
   quantity; without it a tiny request could reserve zstd's default limit (windowLog 27, 128 MiB) of
   the budget every other route shares.
3. Reserve exactly `ZSTD_decodingBufferSize_min(windowSize, frameContentSize)` — what *this* frame
   makes the decoder allocate, not a blanket worst case — and refuse with `413` if it does not fit.
   These calls sit behind `ZSTD_STATIC_LINKING_ONLY` (zstd's experimental surface); the risk is
   contained because the vendored zstd is pinned and statically linked, so a signature change
   breaks the build on a version bump instead of failing at runtime.
4. Decode with the output growth charged as described above, so a highly compressed "decompression
   bomb" is refused the moment a reservation is, before the full payload is materialized.

## Deferred forwarding (async UDS) — `src/downstream/`

Endpoints process a request, forward it to another service over a Unix-domain HTTP socket, and reply
to the agent once that service answers. First target: the engine's event ingress —
`queue/sockets/engine-ingest-http.sock`, `POST /events/enriched` (HTTP over UDS; replies `200` accepted /
`400` bad batch / `500` orchestrator down) — and a `/stateless` body already **is** the H/E batch it
expects, so the forwarder is near pass-through with auth in front.

Metrics: the forwarder counts each delivered response into its endpoint's
`remoted.http.<endpoint>.responses.*` set (and observes `.latency` where wired), classifies
failures into `remoted.forwarder.error.*`/`downstream_5xx`/`route_mismatch`
(`forwarderMetrics.hpp`), and the limiter's occupancy/sheds are the
`remoted.forwarder.deferred.*` pulls — see the [Metrics catalog](#metrics-catalog).

```
src/downstream/
├── deferredWorkLimiter.hpp   # count-based RAII limiter (parked-request cap; see Memory management)
├── downstreamConfig.hpp/.cpp # events socket (fixed) + C-ABI-driven connect/write/response timeouts,
│                            #   io/post threads, max response body (buildDownstreamConfig())
├── IDownstreamClient.hpp     # async forward interface + DTOs (DownstreamRequest/Response/Error)
├── blockingCall.hpp/.cpp     # sendBlocking(): one call waited on, bounded by a backstop (VD offset + scan)
├── downstreamTypes.cpp       # the DownstreamError names used in logs
├── forwarderMetrics.hpp      # remoted.forwarder.* failure catalog
├── asioUdsHttpClient.hpp/.cpp# standalone-Asio impl (UDS connect-per-request) + llhttp response parse
└── deferredForwarder.hpp/.cpp# limiter + client + per-endpoint post-processing pool orchestration
```

- **`IDownstreamClient::sendAsync(request, bodyKeepAlive, onComplete)`** — the `AsioUdsHttpClient`
  holds `bodyKeepAlive` only until the **send** completes, then drops it → the payload + byte budget
  are freed at send time (not the round-trip). Async on standalone Asio (`asio::local::stream_protocol`,
  connect-per-request, `Connection: close`), request framed by hand, response parsed with the vendored
  **llhttp**; sends **zero-copy** from our single buffer and parks **no** thread per in-flight request
  (one small `io_context` serves many). Each phase has its own deadline **and its own error value** —
  `DownstreamError::{ConnectTimeout,WriteTimeout,ResponseTimeout}` — so a log line can name the
  tunable that governs whichever one elapsed. `DownstreamTarget::responseTimeoutMs` (`<=0` → the
  configured default) lets one endpoint wait minutes for a slow async handler without every other
  endpoint tolerating the same delay before a hung downstream is noticed; the facade warns at startup
  if an endpoint's connect+write+response budget exceeds `http_request_timeout`, which caps the whole
  request and would otherwise cut the wait short.
- **`DeferredForwarder::forward(req, responder, target, postProcess)`** — acquires a
  `DeferredWorkLimiter::Slot` (plain `503` when full; the agent retries), sends via the client, and on
  completion **offloads** the per-endpoint `PostProcessor` onto its own pool (so the client's I/O
  threads stay free), which builds and delivers the reply, then releases the slot. `DownstreamTarget`
  carries the `socketPath`, so one forwarder serves **many endpoints and many sockets**.
- **`PostProcessor`** is the *type*; concrete post-processors are **endpoint policy** and live in
  `endpoints/`, not here (e.g. `endpoints::stateless::postProcess`: send/connect/timeout → **503**;
  downstream `2xx` → **202 Accepted**; `400` → **400**; `413` → **413**; `5xx`/other → **503**). A
  `PostProcessor` may be non-trivial (inspect the downstream body, apply business logic).
- **Lifecycle**: the client owns its own `io_context` + thread(s) (RESTinio keeps its loop private);
  the forwarder owns the post-processing pool. The builder-only responder is thread-safe, so the reply
  is delivered from the post-processing thread. `IHttpServer::stopAccepting()` closes the acceptor and
  drains the handler worker pool **while deliberately leaving the HTTP transport's I/O runtime
  alive** -- only then does the facade stop the downstream client and drain the forwarder (so any
  reply already in flight can still be delivered safely), and only after *that* does it fully
  `stop()` the transport (releasing the I/O runtime). Getting this order backwards is a real
  use-after-free: a `RestinioResponder` handed to an in-flight forward keeps the agent's connection
  alive independently of the server object, but calling `send()` on it after the transport's I/O
  runtime is gone touches freed memory. See `RemotedModuleFacade::stop()` for the exact sequence —
  phases 1, 1b (the `/control` and `/scan/vd` teardown, before the downstream client stops), 2, 3
  and 4 — and `test/unit/shutdownRace_test.cpp` for the end-to-end regression test (run it under
  ASan for it to be a meaningful check: `FSANITIZE` only takes effect in a `DEBUG=yes` build, see
  `docs/dev/build-sources.md`).

## Request lifecycle example — a `POST /stateless`, end to end

How a payload flows, which threads/queues it crosses, and how `IDownstreamClient`, `AsioUdsHttpClient`
and `DeferredForwarder` interact. A `/stateless` request crosses **four execution contexts**; each hop
between them is an `asio::post(...)` — i.e. a queue.

| # | Context | Threads (config) | `<=0` default |
|---|---|---|---|
| **A** | RESTinio I/O threads | `io_threads` | `cpp_get_nproc()` |
| **B** | Transport worker pool (`asio::thread_pool`) | `http_worker_threads` | `2 * cpp_get_nproc()` (oversubscribed: work here can block) |
| **C** | Downstream client `io_context` (`AsioUdsHttpClient`) | `downstream_io_threads` | `cpp_get_nproc()` |
| **D** | Post-processing pool (`DeferredForwarder`) | `downstream_post_process_threads` | `cpp_get_nproc()` |

All four are thread-count fields: a caller value `<=0` resolves via `cpp_get_nproc()`
(`shared_modules/utils/proc.hpp`, cgroup-aware on Linux) instead of a fixed built-in constant, so
the pool sizes track the host/cgroup's available CPUs (`httpServerConfig.cpp::resolveThreadCount()`
for **A**/**B**, `downstreamConfig.cpp`'s local `resolveThreadCount()` for **C**/**D**). **B** uses
a `2x` multiplier because its own doc comment ("blocking work offload") means threads there can
block (token verification, `client.keys` file I/O), unlike the purely async I/O reactors **A**/**C**.

### End-to-end flow

```mermaid
sequenceDiagram
    autonumber
    participant Ag as Agent
    participant A as RESTinio IO threads A
    participant B as Worker pool B
    participant F as DeferredForwarder
    participant C as UDS client io_context C
    participant D as Post-proc pool D
    participant E as Engine

    Ag->>A: TLS + POST /stateless (H/E batch)
    Note over A: tryReserve(byte budget) — plain 503 if full<br/>makeHttpRequest() = SINGLE copy into RequestContext<br/>create_response() builder drop RESTinio's buffer
    A->>B: asio::post (worker queue)
    Note over A: return request_accepted() — I/O thread free
    Note over B: bearer verify (AuthMiddleware::authenticate)<br/>build AuthenticatedRequest (payload = view + keep-alive)
    B->>F: forward(authReq, responder, target, mapper)
    Note over F: limiter.tryAcquire() — plain 503 if full
    F->>C: client.sendAsync(req, keepAlive = authReq, onComplete)
    Note over B: forward() returns — worker thread free
    Note over C: async_connect → async_write(head + body view)
    Note over C: write done → drop keep-alive<br/>⇒ payload buffer + byte budget FREED (at send)
    C->>E: POST /events/enriched (zero-copy body)
    E-->>C: 200 / 400 / 500
    Note over C: async_read → llhttp parse → finish() (once)
    C->>D: asio::post (post-proc queue)
    Note over D: stateless::postProcess → 202 / 400 / 413 / 503<br/>responder->send() Slot released
    D->>A: builder.done() schedules the write on the connection strand
    A-->>Ag: HTTP response
```

### Step by step

1. **[A] Ingress.** RESTinio accepts the TLS connection and reads the full request into its own buffer
   (bounded by `http_max_body_size` and `max_parallel_connections`). The route handler runs on the I/O
   thread: it reserves the payload against the **byte budget** (plain `503` if exhausted), copies the
   body **once** into a shared `RequestContext` (with its `Reservation`), builds a `RestinioResponder`
   (`create_response()` moves the connection into a builder), and **drops the RESTinio handle** — freeing
   RESTinio's original buffer here. Then it `asio::post`s to the worker pool and returns immediately.
2. **[B] Auth + handler.** A worker thread runs the `AuthGateway` wrapper: full bearer-token verification
   (synchronous — CPU, off the I/O threads). On failure it replies `400`/`401`/`413`/`415`, or `503`
   for an agent over its per-agent share. On success it
   builds an `AuthenticatedRequest` whose `payload` is a **zero-copy view** into the single buffer plus
   a keep-alive to the context, and calls the `/stateless` handler (`stateless::makeHandler`'s
   closure), which first runs `validatePayloadIdentity()` (literal `H ` prefix and 8 KiB slice
   limit — local `400` on failure), then calls `DeferredForwarder::forward(...)` with the verified
   id as `X-Wazuh-Agent-Id` and the registry's name and groups as `X-Wazuh-Agent-Metadata` (when
   the agent's registry entry is not fresh, `forward()` runs from the group lookup's answer instead
   of this thread). The engine validates JSON and identity before enqueueing.
3. **[B] forward().** Acquires a `DeferredWorkLimiter` slot (plain `503` if full), then
   `client->sendAsync(dreq, keepAlive = std::move(authReq), completion)`. `forward()` returns and the
   **worker thread is free** — the request is now in flight holding only the byte reservation (via the
   keep-alive), the deferred slot, and the responder builder.
4. **[C] Async UDS.** `AsioUdsHttpClient` runs a per-request `Session` (its own strand) on the client
   `io_context`: connect → `async_write(head + body view)` (zero-copy). **On write-complete it drops
   the keep-alive** → the context (single body copy) and its `Reservation` are destroyed → the
   **byte budget is freed at send time**. Then it reads and parses the response with llhttp and calls
   the completion (once).
5. **[C]→[D] Completion.** The completion does **not** post-process on the I/O thread; it `asio::post`s
   to the **post-processing pool**, keeping the client's I/O threads free for other in-flight requests.
6. **[D] Reply.** A post-pool thread runs `stateless::postProcess` (maps the downstream result to
   `202`/`400`/`413`/`503`) and calls `responder->send(...)`; the builder's `done()` marshals the write
   back onto the RESTinio connection strand ([A]), which writes the reply to the agent. Destroying the
   task **releases the deferred slot**.

### Who does what

```mermaid
flowchart TD
    facade["RemotedModuleFacade<br/>(owns everything; lifecycle)"]
    gw["AuthGateway<br/>(JWT bearer)"]
    fwd["DeferredForwarder<br/>(owns post-proc pool)"]
    lim["DeferredWorkLimiter<br/>(slot cap → 503)"]
    cli["AsioUdsHttpClient : IDownstreamClient<br/>(owns io_context + threads)"]

    facade -->|owns| gw
    facade -->|owns| fwd
    facade -->|owns| lim
    facade -->|owns| cli
    gw -->|"/stateless handler calls"| fwd
    fwd -->|tryAcquire slot| lim
    fwd -->|sendAsync| cli
    cli -->|"onComplete → post-proc pool"| fwd
```

- **`IDownstreamClient`** — the interface / mock seam. Its contract: `sendAsync` drops `bodyKeepAlive`
  when the **send** completes and invokes `onComplete` **exactly once**. `DeferredForwarder` depends
  only on this interface.
- **`AsioUdsHttpClient`** — the async I/O engine (context C). Owns the `io_context` + thread(s); per
  request drives a `Session` state machine (connect → write → read → llhttp parse → timeouts) on its
  own strand, holding itself alive via a `shared_ptr` through the callback chain. It is the component
  that frees the payload at write-complete.
- **`DeferredForwarder`** — the orchestrator / glue between the endpoint handler and the client. Gates
  the limiter (503 when full), calls the client, and offloads the per-endpoint `PostProcessor` to its
  own pool (context D) to build the reply and release the slot. Owns the post-processing pool.

### What each resource costs and for how long

| Resource | Acquired at | Released at | Held during |
|---|---|---|---|
| **Single payload copy** (`RequestContext` body) | [A] `makeHttpRequest` | [C] **write-complete** | worker queue + auth + forward + connect + write |
| **Byte-budget reservation** | [A] `tryReserve` | with the buffer (same context) | same as above |
| **Deferred-work slot** | [B] `forward()` | [D] after the reply (post-task destroyed) | connect + write + **downstream wait** + post-process |
| **Responder** (builder) | [A] | after `send()` in [D] | the whole trip (thread-safe, send-once) |

Two complementary backpressure phases: the **byte budget** bounds *receive→send* (released at send),
the **deferred limiter** bounds *the wait for the downstream*.

### Notes

- **RESTinio's buffer is freed early** (step 1, on the I/O thread), before queueing to the worker pool
  — so while the request waits in the worker queue only **our** single copy exists.
- **`forward()` never blocks**: it returns as soon as it hands off to the client; no worker/`io_context`
  thread is parked waiting for the downstream (the client's `io_context` multiplexes many in-flight
  requests without a thread each).
- **The `AuthenticatedRequest` metadata (`agentId`, …) is freed at send too** (it *is* the keep-alive).
  `stateless::postProcess` doesn't need it; a future post-processor that does must copy it out **before**
  `forward()` (capture it in the `PostProcessor` closure).
- **`send()` is cross-thread safe**: it is called from a post-pool thread [D]; the builder marshals the
  actual socket write onto the RESTinio connection strand [A].

## Agent<->manager auth middleware (`src/auth/`)

Framework-agnostic implementation of the agent<->manager request authentication protocol: the
`wazuh-agent+jwt` bearer. The token itself — compact grammar, exact header/claim
sets, HS256, time rules, identity — is verified by the shared `JwtRequestTokenVerifier` in
`shared_modules/utils/jwt/` (header-only over jwt-cpp's base64url, rapidjson SAX for a strict
pre-parse and OpenSSL's `EVP_Q_mac`; the same library the agent signs with and the fake managers
of the agent's tests verify with). `AuthMiddleware::authenticate(protocolVersion, authorization,
peerAddress, now)` is a single call: `protocol-version` first, `Bearer` scheme (matched
case-insensitively, RFC 7235 §2.1), `peekKid()` to
resolve the CANDIDATE key from the keystore (and the registered-address verdict in the same pass),
then the verifier, then `AuthError`. Nothing from the token is trusted before its signature except
the bounded `kid` used for the lookup, and the algorithm is fixed to HS256 — never read from the
token. The JSON pre-parse (`StrictJsonObject`) is ASCII-only and length-bounded (rapidjson
`MemoryStream`, not a NUL-terminated `StringStream`): the profile text never needs anything else, and
it keeps rapidjson's UTF-8 validation — which consumes continuation bytes without checking for the end
of a C string — from ever running over a decoded segment (the ASAN CI finding on the fuzz test).
Metrics: every client-visible rejection is counted with its pre-collapse cause as
`remoted.auth.reject.*` (catalog in `endpoints/endpoint.hpp`, counted at `errorResponseFor()`),
and the keystore's health as the `remoted.auth.keystore.*` pulls — see the
[Metrics catalog](#metrics-catalog). `authTypes.hpp` holds the shared contract
(`AuthenticatedRequest`/`Payload`/`AuthError`/`toAuthError`/`publicErrorFor`/`AuthConfig`) and
`iAgentKeystore.hpp` the key-lookup interface; `authMiddleware`, `keystore`, `addressRule` are the
implementation. It knows nothing about RESTinio or sockets -- the `AuthGateway` (in `endpoints/`)
is the only adapter between it and our transport. The token does **not** cover the body: the
middleware authenticates from the headers alone, the gateway applies the wire-body cap and the
per-agent request cap directly (the decoded cap lives in the decoder), and the
body is exposed as a zero-copy `Payload` view that the `AuthGateway` attaches from the transport's
single request buffer. Every credential `401` carries a `WWW-Authenticate` challenge; it names the
class except for `invalid_request` (`error="invalid_request"` alone) and `enrollment_key_unavailable`
(a bare `Bearer`) — see the table below.

### 401 classes

A credential failure is still a `401` with the same generic message,
but the wire names its **class** — as the body's `code` (a string, where every other status
keeps the numeric status) and, for the classes that have one, as the RFC 6750 challenge's
`error_description`. `PublicError`
(`auth/authTypes.hpp`) carries both as static literals and `publicErrorFor()` (`auth/authMiddleware.cpp`)
is the one table; `errorResponseFor()` (flat envelope) and `/enroll`'s `authErrorResponse()` (nested
envelope) render them. The class is deliberately **coarser** than `AuthError`: it is the answer the
agent acts on, while the fine cause stays in the log and in `remoted.auth.reject.*`.

| Class (`code`) | `WWW-Authenticate` | `AuthError`s | The agent |
|---|---|---|---|
| `unknown_agent` | `Bearer error="invalid_token", error_description="unknown_agent"` | `UnknownAgent` | re-enrolls |
| `stale_token` | `… error_description="stale_token"` | `StaleToken` | fixes its clock (`Date` header) and retries |
| `invalid_signature` | `… error_description="invalid_signature"` | `InvalidSignature`, `InvalidToken`, `IdentityMismatch`, `AddressNotAllowed`, `MissingKey` | does **not** re-enroll: a new identity fixes none of these |
| `invalid_request` | `Bearer error="invalid_request"` | `MissingAuthorization`, `MalformedAuthorization` | sends a credential |
| `token_unknown` / `token_expired` / `token_revoked` | `… error_description="token_…"` | `TokenUnknown` / `TokenExpired` / `TokenRevoked` — the `/enroll` enrollment-token states | asks the operator for a token |
| `enrollment_key_unavailable` | `Bearer` (bare: the server could not judge the credential) | `EnrollmentKeyUnavailable` | retries later |

On `/enroll`, authd's verdicts on a re-enrollment bearer (9026 unknown agent or no secret on record,
9027 invalid credential, 9028 outside the accepted time window) are mapped back onto
`UnknownAgent`/`InvalidSignature`/`StaleToken` before rendering (`reenrollmentRejection()`,
`enrollment/enrollmentEndpoint.cpp`), so they take the same three classes and the same
`remoted.auth.reject.*` cells as a native rejection — the wire never carries authd's code or text
for them.

The 5.x agent corrects its clock from the `Date` header (`correctClockFromServerDate()`,
`client-agent/https_client/src/clockSkew.hpp`)
and acts on the class: `client-agent/https_client/src/authFailureClass.cpp` parses it,
only `unknown_agent` latches the agent into its credential-dead state or makes enrollment drop the
stored re-enrollment secret (`client-agent/src/enrollment.c`), and every other class keeps the
credential and retries.

`unknown_agent` is not always final on a cluster: a worker's keystore is its own `client.keys`, which
the cluster's integrity sync brings from the master about 10 seconds after an enrollment (sometimes a
few more), so a worker answers `unknown_agent` to an agent enrolled moments before until the file
arrives. The agent recovers on its own (by retrying, or by enrolling again where it took the answer for
the loss of its identity); the answer stays the honest one for that node's view, and nothing on the
manager side waits for the sync.

The same lag shows as `invalid_signature` after a **re-enrollment**: the worker still holds the id's
previous key until the file arrives, so the new key's token fails its MAC there (and the previous
key's would still pass), and a removed agent's token is accepted for as long. The class is kept as
it is. `invalid_signature` already is the answer that makes a 5.x agent keep its identity, keep the
batch and send it again (`retrySender.cpp`), which is what the interval needs; `unknown_agent`
there could cost the agent the identity it has just been given, and enrolling again would only
start the interval over. Telling the lag from a wrong key was considered (the token's `iat` against
the time of the keystore's last load) and rejected: `iat` is the sender's claim, read before any
key has verified it, so any peer could choose which class it is answered, and the agent would do
the same thing with either answer. What remains is one ERROR line on the agent per refused request,
which the operator documentation explains.

Because `unknown_agent` is answered before any signature check, it is an **accepted existence
oracle**: an unauthenticated peer can tell an enrolled id from a free one, both on the authenticated
routes and, through authd's 9026 vs 9027, on `/enroll`. That is inherent to the class: an agent whose
identity was deleted must learn it without being able to prove anything, so the same question is open
to anyone. Folding it into `invalid_signature` would leave a deleted agent retrying a dead credential
forever; folding the other way would make every signature failure cost a live agent its identity.
The disclosure is worth little: ids are sequential (see `AddressNotAllowed` in `auth/authTypes.hpp`),
and knowing one grants nothing without that agent's key or secret. Probing shows up as a rising
`remoted.auth.reject.unknown_agent`.

`AuthConfig`'s tunables (`timePolicy` -- accepted token age and clock skew --, `maxBodySize` and
`maxDecodedBodySize`, clamped to at least `maxBodySize`) are
populated from the matching C-ABI fields (`jwt_max_age`, `jwt_clock_skew`,
`auth_max_body_size`, `auth_max_decoded_body_size`, in turn read from the `remoted.jwt_*`/`remoted.auth_*` internal options in `secure.c`) via
`remoted::auth::buildAuthConfig()` (`auth/authTypes.cpp`), which the facade calls instead of
default-constructing `AuthConfig{}`. `supportedProtocolVersion` stays fixed (`"1"`) -- it's a
protocol constant, not an ops tuning knob. See the **Configuration** bullet of the
[HTTP(S) server sub-layer](#https-server-sub-layer-srchttp_server) (group 4).

Unit tests under `test/unit/` (`jwtVerify_test.cpp`, `jwtSigner_test.cpp`, `jwtEnrollSignVerify_test.cpp`,
`authMiddleware_test.cpp`, `keystore_test.cpp`, `addressRule_test.cpp`); `authMiddleware_test.cpp` exercises `AuthMiddleware`
against a scratch `client.keys` file it writes to `/tmp`, through `Keystore` -- there is no
in-memory stand-in.

**Agent key lookup:** `Keystore` reads `/etc/wazuh-manager/client.keys` directly and parses it
the same way the manager's own `OS_ReadKeys()` does (id/name/ip/key columns, `#`/`!`-marked removed
entries skipped), independent of remoted's C `keystore`. This was a deliberate choice over reaching
into remoted's live `keystore`: remoted loads it in `W_ENCRYPTION_KEY` mode (see `secure.c`), which
never keeps the raw pre-shared key in memory -- only a derived key for the legacy message cipher --
so the raw key needed for verification has to come from the file itself. The key column is treated as
lowercase hex and hex-decoded as-is (no further derivation) by the shared `JwtKeyDecoder`; it must be
exactly 64 lowercase hex characters (32 bytes) to work as the HS256 key — the form `authd` generates;
any other shape is reported as unusable (`MissingKey`) and the agent has to re-enroll. client.keys has no "disabled but present" state -- a removed entry is simply
absent -- so `AuthError` has no separate inactive-agent case; an unknown and a removed agent are
indistinguishable and both resolve to `AuthError::UnknownAgent`.

**Registered-address enforcement:** the `ip` column is parsed into an `AddressRule`
(`auth/addressRule.hpp`) and evaluated by `IAgentKeystore::lookup()`, which resolves the agent's key
and its address verdict in the same pass -- so the two answers always describe the same entry, even if
the file is reloaded mid-request. `AuthMiddleware` acts on the verdict before verifying the
token's signature. An
agent registered with a fixed address or a range authenticates only from it; `any` accepts every
peer. The accepted forms match the manager's own `OS_IsValidIP()`/`OS_IPFound()`
(`shared/src/validate_op.c`): `any`, an IPv4 address alone or with `/CIDR` (0-32) or a dotted
`/mask`, an IPv6 address alone or with `/prefix` (0-128), and the `::ffff:a.b.c.d` v4-mapped form,
unmapped before use. An IPv6 zone id (`fe80::1%eth0`) is dropped on both sides of the comparison, since
it names a local interface rather than part of the address -- the transport unmaps the peer address the same way in
`normalizeRemoteAddress()`, so both sides of the comparison agree on the representation. A dotted
mask is applied as written, with no contiguity check. A leading `!` is stripped and the remainder read
positively -- it is not a negation, matching the legacy keystore, where `OS_IsValidIP()` drops the `!`
before storing the text so `OS_IPFound()`'s negation branch can never fire; keeping it identical is what
lets a `client.keys` migrated from 4.x authorize the same agents it did there. A line whose `ip` column
does not parse is skipped with a warning, like any other malformed line, rather than being loaded
without a restriction. The peer address is **not** part of the token, so a NAT rewrite
between agent and manager does not invalidate it. A mismatch resolves to
`AuthError::AddressNotAllowed`, which `publicErrorFor()` reports as the `invalid_signature` class (the
agent must not re-enroll over it); `AuthMiddleware` reports it with a throttled INFO line (a property
of the agent's registration, not a manager fault) naming the agent id and the
peer address, and `endpoints/endpoint.cpp` keeps it at DEBUG2 in its own rejection funnel so the line
is not emitted twice.

**Hot-reload:** `Keystore` runs a background watcher thread (RAII -- started at the end of the
constructor, stopped and joined in the destructor) so an agent enrolled or removed after startup is
picked up without restarting `remoted`. Two triggers feed the same check: an `inotify` subscription
on the file (`IN_MODIFY`/`IN_CLOSE_WRITE`/`IN_MOVE_SELF`/`IN_DELETE_SELF`, re-armed on the same path
if an atomic rename-replace invalidates the watch descriptor) reacts immediately, and a periodic
fallback poll (`poll()`'s own timeout doubles as the interval) catches anything the subscription
ever missed -- both converge on the same `fileLooksChanged()` gate. Change detection compares the
file's **content hash** (`Utils::hashFile()`, `shared_modules/utils/hashHelper.h`), not mtime: mtime
is only second-granularity, so two rewrites landing in the same wall-clock second would otherwise
look identical. `reload()` itself is guarded against adopting a line caught mid-write: it hashes the
file before and after parsing and discards+retries (a few times, briefly) if they don't match, so a
concurrent rewrite can only ever flip the in-memory table between two complete, consistent states,
never a torn mix of both -- see `test/unit/keystore_test.cpp`'s `ReloadNeverAdoptsATornMixOfTwoValidContents`
for the regression test. The poll/fallback interval is `remoted_module_config_t::keystore_refresh_interval`,
which `secure.c` populates from the classic pipeline's own `remoted.keyupdate_interval` (its
`rem_keyupdate_main` thread, `secure.c`) rather than a second, redundant internal option.

**Agent ids are numeric (`AgentId = std::uint32_t`, `authTypes.hpp`):** an agent id is always numeric
by design, so `Keystore`'s id→key table is keyed by `AgentId`, not by string. A `client.keys` line
whose id column doesn't parse as a non-negative integer (fully consuming the field, via
`std::from_chars`) is skipped like any other malformed line -- it can never match a real lookup, and
the rest of the file still loads normally. The `Authorization` header's `<agent-id>` segment is
likewise restricted to the canonical zero-padded digits by `peekKid()` (`CanonicalAgentId::parseCanonical`);
anything else fails immediately as `AuthError::InvalidToken`, before it ever reaches the Keystore.
`AuthenticatedRequest::agentId` carries that canonical text -- only the Keystore's key type and the
lookup argument are numeric.

## Contract

```c
void remoted_module_start(full_log_fnc_t callbackLog, const remoted_module_config_t* configuration);
void remoted_module_stop(void);
int  remoted_module_init_tls_library(void);
int  remoted_module_validate_tls(const remoted_module_config_t* configuration, char* error, size_t capacity);
int  remoted_module_tls_ca_matches_leaf(void);
int  remoted_module_tls_leaf_signer_pem(char* buffer, size_t capacity);
```

- `start()` brings up the HTTPS listener and then the local admin socket on the calling thread,
  launches the worker thread and returns; the module owns the thread. A configuration of `NULL`
  means module defaults.
- `stop()` signals the worker (atomic flag + condition_variable) and joins it. Safe to call
  when never started.
- `remoted_module_stop()` catches everything at the `extern "C"` boundary — `std::exception`
  **and** `(...)`: a non-`std::exception` crossing into remoted's C code would hit no handler at all
  and `std::terminate` the daemon. `remoted_module_start()` deliberately does **not**:
  `RemotedModuleFacade::start()` logs and rethrows when the HTTPS listener cannot start, and remoted
  must not run without it (see *Diagnostics* below), so a start failure ends the daemon.
- Logging is routed back into remoted's `wazuh-manager.log` via the `full_log_fnc_t` callback
  (remoted passes `mtLoggingFunctionsWrapper`) and the `LOGFN_*` macros.
- `remoted_module_init_tls_library()` initialises the listener's OpenSSL, loading its
  configuration file (`OPENSSL_CONF` or the library default); `HandleRemote()` (`remoted.c`) calls it
  before `Privsep_SetUser()`, so that file only has to be readable by root.
- `remoted_module_validate_tls()` loads the certificate, the key (and that they match) and, when
  `verification_mode` loads it, the client CA, the way `start()` would, without starting anything.
  remoted's `-t` calls it through `w_remoted_validate_module_config()` (`secure.c`), so a file that
  exists but holds the wrong thing fails the configuration test instead of the next start.
- `remoted_module_tls_ca_matches_leaf()` (`1` / `0` / `-1` unknown, which means proceed) and
  `remoted_module_tls_leaf_signer_pem()` (the one CA certificate the served leaf chains to,
  reserialised) read the same snapshot `GET /cacerts` answers from. Their only caller is the legacy
  task poller (`src/remoted/src/legacy_task_delivery.c`), which hands that CA to a 4.x agent as
  `etc/certs/root-ca.pem` ahead of a WPK upgrade.

## Diagnostics — `src/common/logThrottle.hpp`

Every condition where an operator may need to change a setting is logged, and named with the setting
to change (`"…Consider increasing the value of 'max_deferred_requests'."`). The rules:

- **Operator-actionable → `LOGFN_WARN`, throttled.** Byte budget exhausted (`max_inflight_bytes`),
  deferred slots exhausted (`max_deferred_requests`), each downstream failure kind
  (`downstream_connect_timeout` / `_write_timeout` / `_response_timeout` /
  `_max_response_body_size`), clock skew (`jwt_max_age` / `jwt_clock_skew`), body cap
  (`auth_max_body_size`), an unusable `client.keys` key, an authenticated agent sending a batch
  without the H-line prefix or over its 8 KiB limit, an agent over its share
  (`max_requests_per_agent` / `max_inflight_bytes_per_agent`), and an enrollment password key that is
  unavailable.
- **Client-fault 4xx → `LOGFN_DEBUG2`, unthrottled.** Malformed/unauthenticated requests. An
  unauthenticated peer controls how many of these it triggers, so logging them at WARN would be a
  log-amplification vector against `wazuh-manager.log` — and a bad MAC from an internet scanner is noise.
  Visible with `remoted.debug=2` when someone is actually diagnosing a client.
- **Credential rejections → one throttled `LOGFN_WARN` summary.** On top of the DEBUG2 line, every
  rejection `isCredentialRejection()` (`auth/credentialRejection.hpp`) classifies as a failure of the
  presented credential is counted into a single `LogThrottle`, one for the bearer routes
  (`authGateway.cpp`) and another for `POST /enroll` (`enrollmentEndpoint.cpp`): `Rejected N agent
  request(s) with an invalid or missing bearer credential …` with the latest source address and
  class. A malformed request, a manager-side fault, a peer outside the agent's registered address
  and a rejection raised after the signature verified are not counted. The switch lists every
  `AuthError`, so a new value fails the build until it is classified.
- **`LogThrottle`** (`src/common/logThrottle.hpp`) enforces one line per 90 s per condition —
  matching remoted's own C throttles — and folds the suppressed count into the emitted line, so
  nothing is silently lost. One instance **per condition**, never shared: a permanently-failing
  condition must not mask a newly-appearing one. It deliberately does **not** log (it only decides),
  which is what keeps `loggerHelper.h` out of headers the test binary includes, and makes the
  decision unit-testable on its own.

`endpoints/endpoint.cpp`'s `errorResponseFor()` is the single funnel for all auth rejections: it logs
the fine reason, finer than the class `publicErrorFor()` puts on the wire (five distinct credential
failures share `invalid_signature`). Downstream failures are logged in `deferredForwarder.cpp`'s completion callback, where
the raw `DownstreamError` is still available — `stateless::postProcess` turns them all into one 503,
so by the time the agent is answered the cause is gone.

RESTinio's own diagnostics reach `wazuh-manager.log` too, via `WazuhRestinioLogger`
(`http_server/RestinioHttpServer.cpp`), which replaces `restinio::null_logger_t` — whose methods are
`constexpr void {}`, i.e. every transport diagnostic was previously discarded *at compile time*. This
covers TLS handshake failures, malformed HTTP, `EADDRINUSE`, and every `http_max_*` breach — but
**none of it appears by default**: both `warn()` and `error()` are logged at `LOGFN_DEBUG1`,
throttled (visible with `remoted.debug>=1`). RESTinio's own notion of "error" is a per-connection
protocol/socket event (a truncated read, a malformed parse, a header/URL over its limit) driven
overwhelmingly by client behavior — a portscanner, or deliberately-malformed negative-test traffic
like `tools/send_stateless.py --all` — not "the manager is broken" in the sense this module reserves
`LOGFN_ERROR` for. The one genuinely rare, operator-facing case (the acceptor failing to bind) is
already surfaced distinctly by our own cert/key pre-check and `RemotedModuleFacade::start()`, which
logs and rethrows on failure (there is no retry: remoted must not start without HTTPS up), so
demoting RESTinio's own duplicate report of it costs nothing. The throttle matters even at DEBUG1:
`Log::isDebugEnabled()` filters nothing today (`Log::GLOBAL_LOG_LEVEL` is `0` fixed), so the message
builder — an allocation — runs unconditionally per call unless bounded; the real `dbg_flag` filter
is further downstream. `trace`/`info` are left as `constexpr {}` no-ops for a different reason: with
a real logger type RESTinio selects a generic logging overload that materializes a closure and a
try/catch frame at ~30 per-request call sites, measurable even when the body does nothing.
**The message is always passed as an argument to `"%s"`, never as the format string** — `LogFn`
forwards its format to `_log()`'s `vfprintf`, and RESTinio's builders embed client-controlled data
(request target, header values), so using it as a format would be a remote format-string bug.

## Metrics catalog

Everything lives on the facade's single `wazuh_metrics` registry and is observable in three
places: `GET /metrics` on the local admin socket (below), the debug-log dump on `stop()`, and
`GET /cluster/{node_id}/daemons/stats?daemons_list=wazuh-manager-remoted`, whose
`metrics.http_server` object is a nested projection of this catalog built in
`framework/wazuh/core/stats.py`. That projection hardcodes metric names with no compile-time
link to this module, so **renaming or removing a metric below silently drops a field from the
API response** — the mapping tables there (`_REMOTED_METRIC_GROUPS` and its neighbours) must be
updated in the same change. `remoted.admin.server.*` is deliberately excluded from it.
Design rules shared by every family: names are the only dimension (closed sets pre-resolved
into structs, selected by `switch` — the hot path never formats a name); update cost is one
relaxed atomic op (histogram `observe()` ≈ 2×, and never on a transport I/O thread); a
default-constructed struct is a null object that counts nothing; pull metrics read weak
targets repointed per start and quiesce to 0 after teardown (`IManager` has no unregister).

The operator-facing reference — every metric with the configuration setting it helps size,
linked into the settings' own documentation — is the official docs page:
[Metrics](../../../docs/ref/modules/remoted/metrics.md). This table is the developer's map
(which component counts what, and where).

| Family | What it answers | Counted at |
|---|---|---|
| `remoted.control.*` (6 counters + `rejected` + `no_row` + `wdb.latency` histogram) | control-plane health, wazuh-db sizing | `controlHandler`/`controlEndpoint`/`wazuhDBClient`/`taskClient` (see the /control section) |
| `remoted.control.registry.push.{invalidated, skipped, rejected}` | do the membership publications (clusterd on a worker, the API on a master or standalone node) reach this node, and do they find the agents they name (a high `skipped` share is normal on a worker most agents never contact) | `admin/agentGroupsRoute.cpp` |
| `remoted.control.registry.agents` (pull) | how many agents this node currently tracks — diagnostic only: the registry TTL (6 h) and eviction cadence (5 min) are compile-time constants, not settings | `AgentRegistry::size()` |
| `remoted.scanvd.*` (7 counters) | VD scan admission split | `scanVdHandler` (see the /scan/vd section) |
| `remoted.auth.reject.{unknown_agent, invalid_signature, bad_token, identity_mismatch, clock_skew, unusable_key, address_not_allowed, enrollment_key_unavailable, payload_mismatch, body_too_large, bad_encoding, malformed, token_unknown, token_expired, token_revoked, agent_busy}` | WHY authentication failed, finer than the class the wire names (see [401 classes](#401-classes)); the three `token_*` cells are `/enroll`'s enrollment-token states; `agent_busy` is the per-agent request cap's `503`, an authenticated agent over its share | `errorResponseFor()` — the single funnel, shared with `/enroll`; installed process-wide via `installAuthRejectMetrics()`. `metrics_test.cpp` DISCOVERS the live `AuthError` values through `toString()` instead of listing them, so a value appended upstream without its own cell fails the test — a hand-written list missed `address_not_allowed` and then `enrollment_key_unavailable` |
| `remoted.auth.keystore.{agents, entries_skipped, reloads.total, reload_failures.total}` (pulls) | did the client.keys hot-reload pick up re-enrolls; is the file unreadable/unstable; how many lines the load could not use | atomics maintained by `Keystore::reload()`. `agents`/`entries_skipped` are LEVELS of the adopted load (a failed load leaves both untouched); neither counts comments, blanks or removed entries |
| `remoted.http.<stateless\|stateful\|stats\|config\|enroll\|cacerts\|crl>.responses.{2xx,400,403,409,413,429,500,503,other}` | WHAT each endpoint answered agents (some cells structurally zero per endpoint — kept so the vocabulary is uniform; `/cacerts`'s and `/crl`'s 404 land in `other`) | the single place each response is sent: the forwarder's delivery task, the limiter-shed 503 in `forward()`, or the handler's own pre-forward 400. `/enroll`, `/cacerts` and `/crl` are not forwarded, so they count through a `MeteredResponder` wrapper instead (`common/requestOutcomeMetrics.hpp`; the description carries the route's method, `GET` for `/cacerts` and `/crl`) — one wrap covers `/enroll`'s five inline answers AND the one authd's callback delivers on another thread |
| `remoted.http.<stateless\|stateful\|enroll>.latency` (histograms, µs) | end-to-end time; sizes `remoted.http_worker_threads` / `remoted.downstream_stateful_response_timeout` / the `authd_*` timeouts | stamped once in the auth gateway (`AuthenticatedRequest::receivedAt`), observed on the forwarder's post-processing pool. `/enroll` has no gateway, so `MeteredResponder` times it from handler entry. `/stats`/`/config` deliberately have none (same downstream as `/stateful`, no new answer) |
| `remoted.forwarder.error.{connect, connect_timeout, write_timeout, response_timeout, transport, protocol, response_too_large}` + `downstream_5xx` + `route_mismatch` | WHY the 503s: which timeout knob, transport vs protocol, a downstream 5xx, or a route contract mismatch. Aggregate across services — the per-endpoint 503 cells already say which path | the forwarder's classification branches, next to the throttles that log the same cause |
| `remoted.download.{rejected, denied, not_found, open_error, started, bytes.total, unavailable, no_row, compressed, uncompressed, wpk_denied, wpk_auth_unavailable}`, `remoted.download.lookups` (pull) | group/WPK drift (404 retry storms), offered transfer volume and how many offered `config` downloads were compressed or fell back to plain, plus `denied` — the 403 authorization signal (a `resource_id` that is not the requesting agent's own selector, a `Deny` verdict or an empty selector) — and `wpk_denied`, the 404 for a WPK the agent has no open upgrade task for. It is the ONLY operator-facing signal for a denial, since the event itself is logged at debug; distinct from `rejected` (malformed request), from `not_found` (an *entitled* request whose file is not on disk) and from the three 503s, `unavailable` (the fallback lookup failed), `no_row` (the local wazuh-db has no row for the agent yet) and `wpk_auth_unavailable` (the task manager could not authorize a WPK) | `downloadEndpoint` admission + stream start (the per-chunk pump is deliberately uninstrumented) |
| `remoted.cacerts.{served, not_found, ca_mismatch, rate_limited}` | WHY `GET /cacerts` answered what it did: CA handed out, no CA file to hand out, refused because the served leaf does not chain to any CA of the bundle (`ca_mismatch`: a signature alone is not enough), or refused by the route's rate limit before the CA was even read | `cacertsEndpoint` (`endpoints/cacertsMetrics.hpp`), one counter per branch; `rate_limited` is bumped by the gate (`endpoints/rateLimitGate.cpp`), which runs before the handler |
| `remoted.crl.{served, not_found, rate_limited, invalid_dropped}` | WHY `GET /crl` answered what it did: validated CRL set served, no CRL to serve, refused by the route's rate limit before any file was read, and `invalid_dropped`, the CRLs of `crl.pem` no certificate of the CA bundle signed (added per evaluation, delivered only with a snapshot, so only a `GET /crl` makes it move) | `crlEndpoint` (`endpoints/crlMetrics.hpp`) |
| `remoted.server.tls.{cert_expiry_days, ca_matches_leaf}` (pulls; `cert_expiry_days` is the catalog's one **Double**, via `registerPullMetricDouble()` — negative once expired) | is the listener certificate about to expire; does it CHAIN to `remote.https.ca_certificate` (0 when it does not — including a CA that signs it but is expired, not a CA, or under another subject — or when the last successful read yielded no certificate; a read that fails after a good one keeps that bundle's verdict) | `IHttpServer::certificateStatus()`: `cert_expiry_days` from the transport's `TlsCertificateMonitor` snapshot (evaluated at start and every 24 h); `ca_matches_leaf` re-read from the same `CaCertificateSource` `/cacerts` answers from, on every scrape; registered by `registerPublicTransportDiagnostics()` on the same weak target as the budget pulls, so both read 0 while the listener is down |
| `remoted.server.budget.{available.bytes, inflight.bytes, inflight.requests, rejected.total}` (pulls) | is `remoted.max_inflight_bytes` sized right; how much did the byte budget shed | `IHttpServer::diagnostics()` over the transport's `InFlightBudget` |
| `remoted.server.connections.{open, max}` (pulls) | how close the listener runs to `remoted.max_parallel_connections` — the only view of it, since reaching the cap postpones the accept instead of refusing | registered next to the budget pulls in `registerPublicTransportDiagnostics()`; `open` reads the transport's `HandshakeLedger` (counted from the start of the TLS handshake to the close) |
| `remoted.server.connections.handshaking`, `remoted.server.handshake.{timeouts, rejected_per_source}.total` (pulls) | are slots being held by peers that never complete a TLS handshake — invisible to every request-level metric; what the deadline (`remoted.http_read_timeout`) and the per-source cap (`remoted.max_handshakes_per_source`) closed | `IHttpServer::diagnostics()` over the `HandshakeLedger`; names in `http_server/handshakeMetrics.hpp` |
| `remoted.server.connections.unauthenticated`, `remoted.server.handshake.evicted_per_source.total`, `remoted.server.connections.evicted_unauthenticated.total` (pulls) | how many open connections no request has authenticated on (they may hold half the ceiling), and how many were closed, after a second or more, to make room for new ones | same source and header |
| `remoted.enroll.{accepted, rejected_auth, rejected_validation, disabled, authd_error, authd_unavailable, rate_limited}` | WHY each `/enroll` request ended that way (the status/latency view is the `enroll` families above). `rate_limited` is the odd one: the request passed its credential check (and, for a verified credential, its body and version checks) and was refused before the authd round trip, so it has no outcome among the others | `enrollment/metrics.hpp`, counted in `enrollmentEndpoint.cpp`; `rate_limited` by the gate (`endpoints/rateLimitGate.cpp`), which the handler charges |
| `remoted.<enroll\|enroll.unverified\|cacerts\|crl>.rate_limit.{limit, burst, available}` (pulls) | is the BUCKET's ceiling sized right: `available` pinned at 0 while `rate_limited` climbs is a rate below what the fleet needs, not necessarily an attack. Four buckets, three routes — `enroll` (verified credentials) and `enroll.unverified` (re-enrollment bearers, Open mode, spent tokens) govern `POST /enroll`, both sized from `enroll_rate_limit`; `cacerts` governs `GET /cacerts` and `crl` governs `GET /crl`, each sized from `cacerts_rate_limit` | `EndpointRateLimiter::diagnostics()` through `registerRateLimitDiagnostics()`; reads the bucket WITHOUT charging it, so scraping never costs an agent its enrollment |
| `remoted.enroll.token.{accepted, rejected_unknown, rejected_expired, rejected_revoked, rejected_exhausted}` | the enrollment-token subset of the above, by what happened to the TOKEN: unknown/expired/revoked decided by remoted's replica (and by authd's 9022/9023 when the replica lagged), exhausted by authd alone (9024) | `countTokenRejection()` (remoted's own verdict) + `countTokenOutcome()` (authd's) in `enrollmentEndpoint.cpp` |
| `remoted.enroll.reenroll.{accepted, rejected_unknown, rejected_signature, rejected_stale, rejected_in_progress}` | the re-enrollment subset (`kid` = agent id): authd's verdict on the master — 9026 / 9027 / 9028 / 9030 — since remoted forwards that bearer unverified; each rejection also lands in the `remoted.auth.reject.*` cell of the `AuthError` it maps to | `countReenrollOutcome()` in `enrollmentEndpoint.cpp` |
| `remoted.enroll.token_store.{tokens, reloads.total, reload_failures.total}` (pulls) | does this node recognise the tokens the operator minted (an empty replica on a worker = the sync has not landed); is `/etc/wazuh-manager/enrollment_tokens.json` being picked up, or is a corrupt/hand-edited store making the previous replica serve | `TokenKeySource::diagnostics()` through `registerTokenKeySourceDiagnostics()`; 0 while enrollment is disabled |
| `remoted.enroll.authd.queue.{depth, capacity, rejected.total}` (pulls) | is `remoted.authd_max_queue_size`/`authd_worker_threads` sized right, and how much of `authd_unavailable` was saturation rather than an unreachable authd | `AuthdClient::queueDiagnostics()` (same lock, dump cadence only); the counter is bumped ONLY on the queue-full branch, never on shutdown |
| `remoted.forwarder.deferred.{inflight, capacity, rejected.total}` (pulls) | is `remoted.max_deferred_requests` sized right; how much did the limiter shed | the `DeferredWorkLimiter`'s own atomics |
| `remoted.admin.server.*` (11 pulls) | the admin transport dogfooding itself: 7 levels plus the 4 `rejected.*` shed counters | `IUdsHttpServer::diagnostics()` |

**Accounting boundary** (what sums to what): a request shed by the byte budget is refused on
the transport I/O thread BEFORE any route runs — it appears ONLY in
`remoted.server.budget.rejected.total`, never in a `responses.*` cell. The converse holds too:
an *admitted* compressed request whose decode does not fit the budget is answered `413` and
counted only in `remoted.auth.reject.body_too_large` — never as a budget shed. A deferred-limiter shed
is the endpoint's answer, so it counts BOTH as that endpoint's `responses.503` and in
`remoted.forwarder.deferred.rejected.total`; a rate-limit refusal sits with that second group, not
the first — the route's work never ran (on `/cacerts` and `/crl` the gate sits in front of the handler; on
`/enroll` the handler charges it before decoding or before calling authd), yet it counts BOTH as `responses.429` and in
`remoted.<endpoint>.rate_limited`, and in none of that endpoint's outcome cells (nothing was
decoded, verified or forwarded for it to have an outcome about). Auth-gateway rejections happen before any handler
and appear only in `remoted.auth.reject.*`; a handler's own pre-forward rejection (empty body,
H-line prefix/size) counts in its `responses.*` (the "what") and, where it is an AuthError, in
`remoted.auth.reject.*` too (the "why"). EPS/rates are deliberately NOT computed in-process —
the benchmark collector (`tools/devContainer/scripts/bench_collect.py`, which
`tools/devContainer/scripts/monitor.py` runs — not this module's `tools/monitor.py`)
scrapes `GET /metrics`, `tools/devContainer/scripts/bench_samples.py` derives rates by diffing
counters per interval, and its
`REMOTED_MODULE_SCALARS`/`REMOTED_MODULE_HISTOGRAMS` tables derive its short-named CSV columns.

## Local admin socket — `queue/sockets/remote-admin-http.sock`

The module's management plane: a second, independent HTTP server (the shared
`shared_modules/uds_http_server` library — the public HTTPS server keeps its own RESTinio stack)
brought up by `startAdminServer()` right after the public server. It serves four read-only
routes, all **Liveness** class (answered inline from resident state — or, for `/tls`, one read of the
CA file, bounded at 1 MiB (`CaCertificateSource::kMaxBytes`) — exempt from the byte budget), and one
write route, **Control** class:

| Route | Answer |
|---|---|
| `GET /` | `{"status":"ok","module":"remoted_module"}` — liveness probe |
| `GET /metrics` | JSON dump of the module's whole `wazuh_metrics` registry (every family in **Metrics catalog** above), same envelope as inventory sync's `/metrics` |
| `GET /status` | Readiness, not bare liveness — see below |
| `GET /tls` | The served TLS certificate and the CA bundle `GET /cacerts` hands out: dates, identities, which CA signs the leaf — see below |
| `POST /_internal/agents/groups` | A membership publication from the local cluster daemon (worker) or the server API (master, standalone), applied to the `AgentRegistry` — see below |

### `POST /_internal/agents/groups`: membership publications (#39147)

On a worker, clusterd applies the master's agent-group memberships to the local wazuh-db in chunks;
after each chunk it names the chunk's agents here, so `/control` and `/download` stop trusting their
cached memberships at once and read them from the database on their next request, instead of when an
entry expires. On a master or a standalone node the server API publishes instead, after it writes a
membership (`Agent.set_agent_group_relationship()`, one publication per API call) and after it deletes
a group (`Agent.delete_single_group()` runs `global delete-group` itself first, so the publication
follows the database change rather than racing `wazuh-manager-modulesd`'s). `src/admin/agentGroupsRoute.{hpp,cpp}` (`makeAgentGroupsHandler()`), registered in
`startAdminServer()` with `RouteOptions {RouteClass::Control, kAgentGroupsMaxBodyBytes}` (256 KiB, over
the class's 64 KiB; an id list is a fraction of the chunk it comes from).

- **A publication only invalidates.** It never carries groups: it describes the database as it was when
  the publisher wrote it, and it can arrive after this node made a newer read — which it must not
  overwrite, or keep alive for another interval. Only a wazuh-db read establishes a membership. So a
  late publication costs one extra read, and a lost one leaves the entry bounded by
  `remoted.control_groups_refresh_interval` after the read that established it.
- **Body**: `{"invalidate":[1,5]}`. Ids are JSON unsigned integers `1..2^32-1`. Every other key is
  ignored — `set` included, so `{"set":[…]}` on its own is refused for the missing `invalidate`. The
  **whole** body is validated before anything is applied: any defect is
  `400 {"error":"<reason>","code":400}` with the registry untouched.
- **Apply**: every id, in order, through `AgentRegistry::invalidateGroups()`: an **existing** entry's
  membership becomes not established (groups kept), stamped under the registry's ordering rule, so a
  lookup in flight across it is superseded (`503`) instead of storing a read that may predate the
  change. An absent agent is skipped and never created (its first download looks it up). Activity
  fields are never touched.
- **Answer**: `200 {"invalidated":k,"skipped":m}`, counted per agent in
  `remoted.control.registry.push.{invalidated,skipped}`; a refused publication (400, or 503 once the
  registry is gone during shutdown) counts once in `…push.rejected`. The transport answers a larger
  body `413` before the handler runs.
- **Threading and lifetime**: inline on an admin I/O thread (validation + O(batch) registry updates,
  no I/O). The handler holds the registry by `weak_ptr` — the same target as the
  `remoted.control.registry.agents` pull — and locks it per request.
- **Trust**: the socket's `0660` permissions (`wazuh-manager:wazuh-manager`) — the principals that
  can reach it can already rewrite memberships through `wdb.sock`. No auth code.

### `GET /status`: readiness, not liveness

Unlike `/` and `/metrics`, this route answers a business-logic question: can this node
currently do Password-mode enrollment, did its `client.keys` mirror last reload successfully,
and how many enrollment tokens does it currently recognise. It reads three pieces of state the
module already owns in-process — no I/O, no KDF, nothing that can block the admin socket's fixed
2-reactor-thread "never block" contract:

- `Keystore::lastLoadOk()`/`agentsLoaded()`/`entriesSkipped()` (plain atomics, see the
  `remoted.auth.keystore.*` pulls above) through the same `m_keystoreDiagMutex`/
  `m_keystoreDiagTarget` weak_ptr pair `/metrics`'s pulls already use.
- `PasswordKeySource::currentKey().has_value()` (a mutex-guarded check of an already-derived,
  cached key — see `#### PasswordKeySource` above; `currentKey()` does make a transient,
  wiped-on-destroy copy internally, but that copy is never serialized into the response or
  logged) through a sibling `m_passwordKeySourceDiagMutex`/`m_passwordKeySourceDiagTarget`
  weak_ptr pair, populated right after `EnrollmentAuthenticator` construction and permanently
  expired when Password-mode enrollment is disabled.
- `TokenKeySource::diagnostics()` (a brief take of the replica lock — `tokens` and `lastLoadOk`)
  through the sibling `m_tokenKeySourceDiagMutex`/`m_tokenKeySourceDiagTarget` weak_ptr pair the
  `remoted.enroll.token_store.*` pulls also read, populated at the same point and permanently
  expired when enrollment is administratively disabled.

The response contract — the shape, which member gates `ready`, when each one is omitted — is the
operator's, in [Local admin socket](../../../docs/ref/modules/remoted/README.md#local-admin-socket).
What the handler itself decides:

- **`ready`** is the AND of the *gating* components, and `enrollment_password` is the only one:
  present only while the `PasswordKeySource` weak_ptr resolves (enrollment administratively enabled
  **and** Password mode on), raw current state, never grace-window masked.
- **`keystore`** is informational and reported as `readable`, not `ready`, so it does not read as a
  readiness claim: the module cannot tell an empty-but-fine `client.keys` from a stale one still
  serving the old table, and gating on either would flap a healthy node in and out of `ready`.
- **`enrollment_tokens`** is present while the `TokenKeySource` exists (enrollment administratively
  enabled, whatever the Password mode) and never gates `ready`: an empty replica is the normal state
  of a manager that minted no token, and of a worker still awaiting the master's sync. It is placed
  after `keystore` so the `{"ready":...,"keystore":...}` prefix existing consumers match on is kept.
- If the `Keystore` diag weak_ptr is expired (only reachable during facade teardown, since
  `Keystore` is otherwise unconditionally constructed), the handler answers `503`, mirroring
  `/metrics`'s `weakManager.lock()` fallback exactly.

The unreachable-admin-socket fallback (an `httpx.ConnectError` on the framework side falls
back to plain liveness with a surfaced reason, rather than reporting the node not ready) lives
entirely in `framework/wazuh/manager.py`'s `_remoted_status()`, not in this handler — from
this route's own perspective, the socket either answers or it doesn't come up at all (the
warn-and-continue policy below).

### `GET /tls`: the served certificate and the CA bundle

What an operator — or `GET /cluster/{node_id}/daemons/remoted/tls` — reads to see certificate
validity without shelling into the node: the leaf the HTTPS listener is serving and
every certificate of the CA bundle `GET /cacerts` hands out, with their dates, identities and which
CA signs the leaf. **No thresholds, no `warning`/`critical` verdicts**: the consumer decides what
"soon" means; the daily `TlsCertificateMonitor` keeps logging expiry as before, unchanged.

**One** `IHttpServer::tlsInventory()` call per request (`http_server/tlsInventory.hpp`): the leaf
half is the `CertificateDescriptor` `start()` computed from the certificate in the `SSL_CTX`, the CA
half is one `CaCertificateSource::snapshot()` — the same read `/cacerts` answers from, so the two
routes can never disagree about `signs_active_leaf`. `503 {"error":"Service unavailable","code":503}`
while the public listener is not accepting (before its start, after `stopAccepting()`, during
teardown), through the same `m_publicDiagMutex`/`m_publicDiagTarget` weak_ptr `tlsCaMatchesLeaf()`
uses. Still a **Liveness** route: the CA read is bounded (`CaCertificateSource::kMaxBytes`),
regular files only, under the source's own mutex — nothing that can block the admin reactor.

`http_server/tlsInventory.cpp` renders the document; its fields, the freshness rules and the three
verdicts are the operator's, in [Certificate validity](../../../docs/ref/modules/remoted/certificate-validity.md).
Where each part comes from:

- **Freshness is asymmetric by construction.** The CA half is one `CaCertificateSource::snapshot()`
  per request, so a bundle replaced on disk (atomically, as `caCertificateSource.hpp` explains)
  shows on the next request. The leaf half is the `CertificateDescriptor` computed at `start()` from
  the certificate in the `SSL_CTX`, constant until remoted restarts. There is deliberately no
  "force refresh" parameter — it could refresh only half the resource.
- **The three verdicts.** Per certificate, `signs_active_leaf` is `caSignsLeaf()` (`X509_verify`
  against that CA's key). Bundle-level `matches_active_leaf` is `CaCertificateSnapshot::matchesLeaf`
  (`ca_bundle::leafChainsToAnyCa()`), the same value `/cacerts` uses for its `503 ca_mismatch` and
  `remoted.server.tls.ca_matches_leaf` reports. Bundle-level `chain_valid`/`chain_error` is
  `chainValidates()`. All bundle-level verdicts, `publication`/`publication_vouched` included, are
  judged against the clock in `snapshot()` on every request, from the cached parse (also against the
  last good bundle while the file is unreadable); only the parse is cached, never a verdict.
- **`last_read_failure`** comes from the source's recorded read failure (`describeReadFailure()`
  fragment, `errno`, consecutive failures); the CA fields then describe the last good read.
- **Identities and limits.** `fingerprint` is `certificateDescriptor.hpp`'s `x509-sha256:` + SHA-256
  of the DER; `content_sha256` is `ca_bundle::contentSha256()`, the same function the `##` block's
  `Content-SHA256` is checked with; `certificates_limit`/`serialized_bytes_limit` are
  `ca_bundle::kMaxCertificates`/`ca_bundle::kMaxSerializedBytes` (the agent's `HC_MAX_CACERTS_BODY`
  less its terminator), reported, not enforced here.

Contract points:

- **Fixed path, no knob**: the constant `queue/sockets/remote-admin-http.sock` is **relative** on
  purpose — remoted's working directory is the installation directory, so the socket lands at
  `$WAZUH_HOME/queue/sockets/remote-admin-http.sock` (mode 0660). Internal options only carry ints,
  so a path knob has nowhere to live — the same criterion that fixed inventory sync's path.
- **Warn-on-failure**: a failed bind/start is a `WARN` and the module continues without the
  admin plane — metrics are optional, and remoted must never die for them. Membership publications
  are then dropped too (clusterd warns and carries on): the registry follows wazuh-db only as entries
  expire. (The public HTTPS server keeps the opposite policy: its failure is fatal.)
- **Local-only by construction**: agents can never reach it — no route on the public HTTPS
  endpoint exposes it (that endpoint is agent-facing, not an admin plane), and the C-side stats
  served by remcom's legacy `getstats` are untouched.
- **Dogfooding**: the admin server's own `TransportDiagnostics` are published on the same
  registry as `remoted.admin.server.*` pull metrics (weak_ptr target behind its own mutex,
  registered once per process — pulls cannot be unregistered), so `GET /metrics` also reports
  the transport serving it.
- **Shutdown**: `stopAccepting()` in `stop()`'s phase 1 alongside the HTTPS server's, full
  `stop()` + reset in the teardown phase — the metrics manager its handlers read outlives it, and
  every other target they read (the registry, the keystore, the public server) is weak.

```bash
curl --unix-socket /var/wazuh-manager/queue/sockets/remote-admin-http.sock http://localhost/metrics
curl --unix-socket /var/wazuh-manager/queue/sockets/remote-admin-http.sock http://localhost/status
curl --unix-socket /var/wazuh-manager/queue/sockets/remote-admin-http.sock http://localhost/tls | jq
```

## Integration in remoted

- Build wiring: `add_subdirectory(remoted_module)` + `remoted_module` added to
  `target_link_libraries(remoted_lib ...)` in `src/remoted/CMakeLists.txt`.
- Lifecycle: `HandleRemote()` (`src/remoted/src/remoted.c`) builds the base
  `remoted_module_config_t` early, through `w_remoted_preflight_tls_files()` (`secure.c`; so the
  TLS files are probed right after the privilege drop);
  `HandleSecure()` (in `src/remoted/src/secure.c`) copies it, adds the `/control` block and the
  cluster name, calls `remoted_module_start(mtLoggingFunctionsWrapper, &rm_config)`, and registers
  `remoted_module_stop` with `atexit`.

## Tests

Unit tests (built when `UNIT_TEST` is enabled) live in `test/unit/`: `remotedModule_test.cpp`
(C-ABI black-box), `httpServer_test.cpp` (transport config incl. in-flight-budget/max-connections
resolution + responder contract incl. a shared request surviving a deferred handler, plus the
certificate status: `TlsCertificateStatusTest` drives `daysUntilExpiry()`/`statusFrom()` and
`ca_bundle`'s `leafChainsToAnyCa()` from certificates built in memory — chaining to the CA, a foreign
CA, CA unreadable, a bundle with the right CA not first, and the cases where a signature is NOT a
chain (expired CA, no `CA:TRUE`, intermediate-only) next to `chainValidates()`' own verdict on each —
and `HttpServerTest` pins that the status is
already evaluated when `start()` returns, re-evaluated on a 1 s `certificateStatusInterval`, that the
`caBundleRecheckInterval` recheck delivers an in-place CA expiry with no request and no evaluation
(against a control listener with it disabled), and that `stopAccepting()` joins the monitor), `cacertsEndpoint_test.cpp` (the `GET /cacerts` decision table
against a faked snapshot: the snapshot's PEM served as `application/x-pem-file`, missing/garbage file
404, `caMatchesLeaf == false` 503, `nullopt` serves, body/`Authorization` ignored, both metric
families counted, null metrics count nothing), `crlSource_test.cpp` (the reread table of `CrlSource`: absent or empty file empty at once, last good set kept on an unreadable, oversized or malformed `crl.pem` or bundle, the evaluation key, the dropped count reaching one snapshot, the 1 s descriptor window and the throttled warnings), `crlEndpoint_test.cpp` (the `GET /crl` decision table against a faked snapshot: `200` with `Wazuh-CRL-Digest`, `404` without it, `429`, the dropped counter added once per evaluation, null metrics and a gone server are safe), `crlE2E_test.cpp` (a REAL listener serving `GET /crl` and announcing the same digest through the notify provider, which answers nullopt once the listener or the server is gone), `cacertsE2E_test.cpp` (a REAL TLS server with a leaf
signed by a throwaway CA — `testTlsServer.hpp`'s `generateCaSignedCertificate()`: the PEM `/cacerts`
serves lets a client with `verify_peer` and **only that PEM** complete the handshake against the same
listener, while a foreign CA does not; prefixed vs bare target; a foreign CA configured as
`caCertificatePath` is caught by the real start-time evaluation and answered 503; the CA moved away
is a 404 without a restart; the fixture's CA file is a stamped bundle, so what the route answers is
the certificate this process reserialised and never the file's `##` lines),
`inFlightBudget_test.cpp` (reserve/release accounting, exhaustion, RAII move-once, disabled mode,
concurrency), `handshakeLedger_test.cpp` (a connection counted from handshake to close, a close
while handshaking leaving both levels at zero, repeated or unknown notices as no-ops, the per-source
cap refusing only the excess, freeing one share on a partial release while the others still count,
0 disabling it, reset()
keeping the totals and a pre-reset share releasing nothing, two handshakes on one id counting twice and
every order of their ends leaving nothing counted, a dropped share releasing, a share released once
wherever it is moved, concurrency; with a hand-moved clock: an old handshake giving way at the
per-source cap and a young one keeping the refusal, the unauthenticated share and a full ceiling
closing the oldest old-enough connection, an authenticated one never chosen, a full ceiling looked at
again later, a connection closed and counted once) with `httpServer_test.cpp`'s `HandshakeGuardTest` over a real
listener (every slot held by a stalled handshake, then an honest request served once the deadline
closes them; the per-source cap closing the excess at once; failed handshakes not underflowing
`connectionsOpen`; a 32 000-connection storm on 4 I/O threads leaving nothing handshaking, never
`handshaking > open`, and the address's whole per-source share free; an old handshake giving way
to a new client at the cap; a ceiling filled in one burst by silent connections making room by
itself; an authenticated keep-alive connection outliving the silent ones), `connectionIdSource_test.cpp`
(ids from 1, distinct across 8 threads), `deferredWorkLimiter_test.cpp` (count-based limiter: acquire-to-capacity, RAII/move
release, disabled mode, concurrency), `agentRequestLimiter_test.cpp` (the per-agent cap: one agent
at its cap never touches another, an idle agent's entry is erased, release-once across moves, a slot
co-owning its limiter, concurrency, the byte share across an agent's requests, and the
`AdmittedResponder` releasing on send, when a stream's source is dropped, and when dropped
unanswered), `endpointRateLimiter_test.cpp` (the fourth limiter, a token
bucket per endpoint: burst spent before the rate paces it, refill over time, saturation at the
burst, one bucket shared by every caller, **the bucket starting full** — an empty one would refuse
the first requests after every restart — a `diagnostics()` read that never charges it, and
`Retry-After` rounded up and never 0), `rateLimitGate_test.cpp` (a `Gate` admitting and then refusing
on the responder it is handed, and the wrapper around a route:
an admitted request reaching the inner handler untouched and a refused one **never reaching it at
all** — asserted on the handler, not on the status code, which a gate doing the work first would
satisfy too —, each route's own 429 envelope plus the gate's `Retry-After`, a refusal counted in
both metric families but **never timed** into the endpoint's latency histogram, a disabled or null
limiter handed back as a plain pass-through, and the three-way C-ABI resolution: a zeroed struct
and the `UNSET` sentinel both mean module defaults while a configured `0` means no limit),
`deferredForwarder_test.cpp` (mock client: slot-full→503,
target/body forwarded, post-processor result delivered + slot released, keep-alive release),
`statelessEndpoint_test.cpp` (endpoint policy: `target()` + `postProcess()` mapping 202/400/413/503;
`validatePayloadIdentity()` literal-prefix and exact 8 KiB boundaries, opaque-header forwarding;
`makeHandler()` short-circuits on local slice failures, relays engine 400 with the neutral body,
and distinguishes local/relayed rejection metrics; `registryMetadata()` shape, header-safe bytes and
size cap; the handler sends the registered name and groups, forwards without groups for every
verdict that is not an established membership, sends `{}` without sources, forwards once a deferred
group answer arrives, and asks nothing of the registry for a refused batch), `statsEndpoint_test.cpp` and `configEndpoint_test.cpp` (the two
forwarding endpoints, one file each mirroring their near-duplicate implementations: the target's
socket/path/content-type, the `X-Wazuh-Agent-Id` header, the `serviceName` used in failure logs, the
full `postProcess` mapping table, **that no downstream body is ever reflected to an agent** — `/stats`
answers a fixed `{}`, `/config` passes the sync server's own body through — and that an empty body
answers 400 without ever reaching `forward()`),
`asioUdsHttpClient_test.cpp` (in-process UDS stub: response parse, connect/timeout errors, keep-alive,
a per-request write deadline overriding the configured one,
**and that caller-supplied headers are actually serialized onto the wire without displacing
Content-Type/Content-Length** — the assertion that the agent id really reaches modulesd),
`blockingCall_test.cpp` (`sendBlocking()`: the response or the client's error passed through, and a
dropped callback, a callback that never comes, a failure to send and a stopped client — the last
two only once the backstop elapses — all returning `transport_error` instead of hanging), `payload_test.cpp` (zero-copy `Payload`: view validity,
keep-alive pinning, explicit `release()` + RAII), `authGateway_test.cpp` (gateway: 400/401 paths, valid-auth success + payload
view, payload outliving dispatch + release keeping metadata, handler-exception → 500, a zstd body
decoding past the decoded cap → 413 with the handler untouched, an agent over its request cap → 503
before the decoder, a body over the agent's remaining byte share → 503, a per-route decoder used for
that route only, and every early answer giving the agent's slot back), plus the auth
core `jwtVerify_test.cpp`/`jwtEnrollSignVerify_test.cpp`, `authMiddleware_test.cpp` (incl. a non-canonical
`kid` → `InvalidToken`), `credentialRejection_test.cpp` (`isCredentialRejection()` over every
`AuthError` value), `keystore_test.cpp` (incl. a non-numeric `client.keys` id line being
skipped without blocking the rest of the file), and the three primitives underneath them:
`jwtHmacSha256_test.cpp` (RFC 4231 case 2 plus the frozen profile signature, and the recorded
*negative* token produced when the ASCII hex text is used as the key instead of the decoded bytes),
`jwtKeyDecoder_test.cpp` (exactly 64 lowercase hex characters → 32 bytes; every other length is
rejected, 16-byte legacy MD5 shapes included) and `jwtProfileTypes_test.cpp` (the frozen profile
constants, `TimePolicy`'s accepted ranges, `CanonicalAgentId` zero-padding and overflow, `SecureBytes`
being move-only with empty states after move/clear, and base64url having to be canonical).

Transport, framing and shared plumbing: `authConfig_test.cpp` (C-ABI → `AuthConfig`: a zeroed
struct yields the profile defaults, and `jwt_clock_skew_set` is what tells "zero tolerance" apart
from "unset" — an explicitly set negative skew throws, as does an over-maximum value), `downstreamConfig_test.cpp` (default
socket paths — the inventory-sync literal is pinned against modulesd's own copy — seconds→ms
conversion, `/stateful`'s dedicated 20 s deadline, and the module's own 10 MiB response-cap
fallback — the same value as `remoted.downstream_max_response_body_size`'s default, which
`secure.c` always supplies, so the fallback and the deployed cap cannot disagree),
`headerUtils_test.cpp` (case-insensitive header lookup: the RFC-canonical `Authorization` the
transport actually delivers is exactly what a naive exact `find()` misses; `acceptsZstd`: token case,
lists, `q` weights, `zstd;q=0`, malformed weights and other parameters, `gzip`/`identity`/`*` not
offering it), `authHeadersE2E_test.cpp`
(over real TLS: a **duplicated** `Authorization` or `protocol-version` is refused rather than
first-wins, even when both copies are valid), `globalPrefixE2E_test.cpp` (prefixed targets
authenticate — query string included, since the bearer binds identity, not target — while
unprefixed ones `404` *before* auth runs), `handlerBarrier_test.cpp` (a handler throwing a
non-`std::exception` answers `500` instead of terminating the daemon; a throw *after* responding
keeps the original answer), `logThrottle_test.cpp` (first occurrence emits, the rest of the window
is counted not printed, and 8 threads × 10 000 records neither lose nor double-count),
`strictJsonObject_test.cpp` (exact-allowlist parsing: missing/extra/duplicate/mistyped members,
non-ASCII bytes and BOMs rejected, and a truncated multi-byte tail never read past the view — the
ASAN heap-overflow regression), `caCertificateSource_test.cpp` (the publication verdict of a stamped
bundle and every guard that refuses one -- no block, a hash that describes other certificates, no CA
signing the served leaf, no leaf at all, a seventh certificate, a document over the byte cap -- and
`descriptor()`'s refresh window driven by an injected clock and a call-counting reader: 100 calls,
one read; certificates only, never the key from a combined PEM; a file with one undecodable block is
refused whole; re-parsed on content change despite identical size and mtime; a read failure --
missing, a directory, a read error, or over the 1 MiB cap with both a fake and a real file -- keeps
the previous snapshot and records the cause, while an emptied but readable file clears it; 8 threads
racing 20 atomic file rotations never publish a torn mix of two CAs' bytes and subjects, and a fake
reader counting its in-flight calls proves the read itself runs under the mutex; and `fileRead`'s
`readFileBounded()` gets its own `Ok`/`TooLarge`/`CannotOpen`/`ReadError` cases with the matching
errno, including a FIFO refused as not a regular file). That file also holds the
`CaCertificateSourceRecord` suite wiring the publication record described above into the source end
to end: a fresh unpublished bundle, a republish lower than what was recorded (never `max(record,
block)`), a bundle that stops being servable (no event, the record untouched), an initial record
that could not be read (silent on that first pass only), three independent nodes starting from zero
each with their own record, and a `store()` stuck on a slow injected writer never blocking a
concurrent `descriptor()`/`snapshot()` call on another thread. Two files pin the record itself:
`caPublicationRecord_test.cpp` (round-trips through `load()`'s five statuses, the atomic-replace
write under a restrictive and a permissive umask, a write that fails mid-way leaving the previous
record intact, a directory `fsync` refused with the rename already landed, an orphaned temporary
left by another pid never blocking the next write, and two `store()` calls racing on the same
object never sharing a temporary name) and `caRecordEvents_test.cpp` (`describeRecordEvent()`'s
wording for the five non-clock `RecordEvent` kinds (the two clock-driven ones, `chain_lost_on_clock` and `chain_regained_on_clock`, have no case there) — INFO for a first publication and for a changed
generation, WARN for a lost stamp, a refused guard naming it and the value it measured, and a
record that could not be persisted naming its OWN path, never the bundle's — plus the bounded
mailbox: events drained once, in order, and the oldest dropped past 32 with the drop counted).
`cacertsEndpoint_test.cpp` and `httpServer_test.cpp` each cover
`deliverCaRecordEvents()`/`onCaRecordReady()`: the collaborator runs before all three of
`GET /cacerts`'s answers, an event drained by the handler is never seen again by a simulated tick
(and vice versa), and a `stop()`/`start()` cycle hands out a genuinely new, empty mailbox. What the
previous mailbox still held pending is neither replayed into the new one nor left sitting there:
`stop()`'s own close-time delivery drains and says it before the mailbox is
replaced, so draining the OLD mailbox directly afterwards finds it empty too.

Also in that group: `installPaths_test.cpp` (every socket and data path is relative to the
installation directory except the shared-groups directory, which lives in the configuration
directory, and each consumer's default reaches them), `addressRule_test.cpp` (the `client.keys`
`ip` forms of *Registered-address enforcement*) and `shutdownRace_test.cpp` (the `stop()` ordering
of *Deferred forwarding*'s lifecycle note, meaningful under ASan).

Body decoding: `bodyDecoder_test.cpp` (only an exact, case-insensitive `zstd` decodes — `gzip`,
`"zstd, gzip"` and prefixes are refused — the decoded bytes stay charged to the in-flight budget
until the payload dies, and a `413` there is never counted as a budget shed) and
`zstdDecoder_test.cpp` (the frame header drives one up-front window reservation; a declared window size above
the 8 MiB ceiling is refused without consulting the budget at all; an empty first frame followed by
a 128 MiB-window frame, two valid frames back to back, and a skippable frame before or after the real
one are all refused, with only the first frame's window ever reserved).

Response compression: `zstdEncoder_test.cpp` (round trips against `zstdDecode`, the estimate covers
what zstd allocates, sizes follow the hint), `zstdCompressingByteSource_test.cpp` (never returns 0
before the frame ends, inner failures propagate, the reservation lives as long as the source),
`compressingResponder_test.cpp` (the compressed replacement and its label, the plain fallback on a
refused reservation or a throwing factory, `compressible = false` or an existing `Content-Encoding`
forwarded untouched, the reservation is the encoder estimate plus buffers), `compressedDownloadE2E_test.cpp` (over real TLS:
the decoded body hashes to the file, no offer or a WPK is plain, error bodies are identical with and
without the offer, the response flag off serves plain and still accepts `zstd` requests, the compressor's memory
is charged while streaming and released after, an empty config is a valid empty frame, compressed
downloads never take more than half of the budget while others are active, an aborted transfer
leaves a truncated frame), and in the existing files: `inFlightBudget_test.cpp` (`tryReserveUncountedKeeping` and
its floor), `httpServer_test.cpp` (`HttpServerConfigTest.ResponseContentEncoding*` and `CompressionWiringTest`, including the budget at its minimum, just above the floor, the half-budget limit, an agent share above half and repeated `Accept-Encoding` lines;
`testTlsServer.hpp` takes an `extraHeaders` parameter to send `Accept-Encoding`).

Control-plane coverage: `controlEndpoint_test.cpp` (empty/oversized bodies, non-JSON, non-object
roots and non-numeric/negative/trailing-garbage agent ids each get their own `400` code, all
aggregated into `remoted.control.rejected`), `controlHandler_test.cpp` (a malformed version answers
`400` *and* writes `status_code` with the version sentinelized; `config_token` is the wdb-ordered
multigroup CSV naming the same `merged.mg` that `config_hash` was computed over; a wazuh-db failure
answers `503 dependency_unavailable` naming `wazuh-db` rather than silently falling back to
"default"; every membership `/control` stores is stamped, so a `/download` lookup issued before a
startup or notify read and answered after it answers with that read instead of overwriting it),
`controlConfig_test.cpp` (non-positive
values fall back instead of casting a negative into a huge unsigned; a malformed `limits_json`
collapses to `{}`), `controlTypes_test.cpp` (the version grammar, the `compareVersions` ordering and
the major.minor `isAgentVersionTooNew` policy shared with `/enroll`), `agentRegistry_test.cpp` (an updater returning null is a no-op that never
erases; eviction keys off `max(lastActivity, createdAt)`; concurrent refresh is tolerated; an evicted
entry's groups stamp still refuses a lookup ticketed before it, so invalidate → evict → answer never
caches the answer),
`wazuhDBClient_test.cpp` (`"ok"`/`"ok "` accepted but `"okabc"` rejected; `os_major`/`os_minor`
derived from real os-release strings like `15-SP7`, `12 (bookworm)`, `2023` and `9.4 (Plow)`; latency observed only on successful round trips),
`taskClient_test.cpp` (the request body is the zero-padded agent id with no `action` member; a
stall maps to `Timeout`, not `Io`; the destructor drains), `hashCache_test.cpp` (the multigroup
`sha256[:32]` directory rule through `getMergedMgPath()`, and **an empty hash is never cached** — the fresh-install poisoning
bug), `mergedMgWatcher_test.cpp` (fires for `merged.mg` only — never `agent.conf`/`shared.conf` —
including arrival by rename, and auto-watches group directories created after startup),
`groupSelector_test.cpp` (the CSV is joined verbatim in wdb order, duplicates and empties included,
because that exact string is what `/download` compares and derives), `groupConfigPath_test.cpp`
(`GroupConfigPathTest`: the shared path of an agent's groups, the strict group grammar, and the
multigroup `sha256[:32]` directory rule, which this file pins) and
`registryAgentGroupSource_test.cpp` (fails closed for malformed ids, unknown agents and a null
registry, and refuses an entry with no `groupsRefreshedAtSec` — so a `/control/shutdown`-minted
entry can never claim `default`) and
`taskManagerWpkAuthorizer_test.cpp` (the request it sends, how it maps the task manager's answer
to granted, denied or unavailable, and a stop with a request in flight).

`/download` and `/stateful`: `downloadEndpoint_test.cpp` (the group and WPK grammars reject
traversal; `DownloadParseRequestTest` accepts a `config` request without `resource_id` and rejects a
`wpk` one, a `config` one with another second member, and an empty or out-of-grammar `resource_id`
with distinct codes; `DownloadHandlerTest` serves the derived selector, single and multigroup, without
a `resource_id`, answers `404` when it has no path, denies an empty or `Deny` verdict, and answers the
same `403` and `503` as the form that sends one; `FileByteSource` aborts when the file is truncated, grows, or is rewritten at the same
length; a denied group returns an **identical** `403` whether or not it exists, so there is no
enumeration oracle; a WPK is authorized by the agent's open upgrade task, a denial is the same 404 as a missing file, and a task manager failure is a 503 that opens nothing; `compressible` and `sizeHint` per
resource type) and `statefulEndpoint_test.cpp` (the
sync socket, the `X-Wazuh-Agent-Id` taken from the verified token, the dedicated deadline, contract
statuses and bodies passed through untouched, everything off-contract collapsed to a neutral `503`,
and `Retry-After` relayed only on a `503` and only when digits-only).

Enrollment coverage: `enrollmentConfig_test.cpp` (the C-ABI → `enrollment::Config` resolution:
sentinels, seconds→milliseconds, the shared time policy and its profile ceiling, the body cap),
`enrollmentAuthenticator_test.cpp` (the three bearer forms against real `PasswordKeySource`/
`TokenKeySource` files: the shared-key bearer in Password mode incl. the frozen vector, wrong password →
`InvalidSignature`, agent-profile token rejected, stale/future tokens, password rotation invalidating
old tokens, Password mode failing closed without a key file or key source; the enrollment-token bearer
accepted in Open AND Password mode, unknown id → `TokenUnknown` with exactly one rate-limited forced
re-read, wrong secret → `InvalidSignature`, expired → `TokenExpired`, revoked → `TokenRevoked`, no
`TokenKeySource` → `TokenUnknown`; the agent-`kid` bearer handed back as `ReenrollmentRequested` in every
mode, unverified, even without a token source or a password key; protocol-version before the body cap
before the credential, in every mode), `enrollmentEndpoint_test.cpp` (the handler against a fake
authd client: `403` when disabled without touching auth or authd, every `400` of the body schema and
version policy, `Content-Encoding` handled through the decoder, IP resolution incl. the `src`
sentinel, `force`/`id`/`key` never sent, the `200` carrying `reenroll_secret` when authd sends it,
`token_id` forwarded and counted as `token.accepted`, authd's 9024 → `403` + `rejected_exhausted`, a
revoked/unknown token → `401` with its class counted without reaching authd, the re-enrollment bearer
forwarded unverified and counted, re-enrollment in Password mode reaching authd without the password
key, and authd's 9026/9027/9028 mapped to the 401 classes while its other codes keep their mapping;
plus the `MeteredResponder` status/latency accounting), `authdClient_test.cpp` (a fake authd over a
real UDS socket: success data incl. `reenroll_secret`, `arguments.reenroll` on the wire, business
codes preserved, transport failures, the saturated backlog as a fast connect failure, timeouts, queue
capacity and the worker pool), `passwordKeySource_test.cpp` (parsing byte-matching authd's
`read_password_line()`, the HKDF vector, hot reload incl. atomic replace and late-appearing files,
worker grace-window logging), `tokenKeySource_test.cpp` (a missing store is an empty replica and not an
error, the frozen token vector's key derived from the store, `revoked` replicated, credential-less
tokens NOT replicated, a malformed file keeping the previous replica, unknown fields ignored,
`reloadIfMissing()` re-reading once and being rate-limited, hot reload across an atomic replace, a
file appearing after startup, a removed file emptying the replica), `enrollKeyDerivation_test.cpp`
(the three HKDF labels against their frozen vectors, determinism, empty/wrong-sized inputs yielding no
key), `jwtEnrollSignVerify_test.cpp` (the shared `EnrollSigner`/`JwtEnrollTokenVerifier`: the frozen
vectors of all three forms byte for byte, exact header/claim sets, ASCII-only segments, structural time
rules, the time policy, compact grammar before decoding, profiles never crossing over, `peekKid()`
telling token/agent/none apart, `verifyWithKid()` accepting only its own `kid` and key, the shared-key
`verify()` still rejecting any `kid`), and two end-to-end files over a **real** TLS listener with a
fake authd: `enrollmentE2E_test.cpp` (Password mode success and wrong signature, Open mode, authd
down → `503`, a replayed signed request inside the window NOT stopped by remoted itself, a token
bearer enrolling and forwarding its `token_id`, a revoked token → `401`, a re-enrollment bearer
reaching authd and the rotated credentials coming back, a missing password file →
`enrollment_key_unavailable` with a bare `Bearer` challenge) and `enrollmentMtlsE2E_test.cpp` (a
client certificate as the credential, its absence rejected by the listener before the handler runs,
and the combined certificate + password case both ways). `metrics_test.cpp` pins that
`makeEnrollmentMetrics()` registers the whole `remoted.enroll.*` family at zero and that each
token/re-enrollment helper touches exactly its own cell. authd's side of the same contract is cmocka:
`src/unit_tests/os_auth/test_enrollment_token_store.c`, `src/unit_tests/os_auth/test_reenroll_verify.c`
and `src/unit_tests/shared/test_enrollment_token.c`.

VD re-scan coverage: `vdClient_test.cpp` (a fake VD backend served through the shared UDS HTTP server — cache hit
within TTL, single-flight refresh under a concurrent caller with the lock released during the UDS
round trip, stale-value fallback and bounded retry gating on a failed query, recovery clearing the
failure state, a null client refused, an oversized answer and a missing socket as failed queries), `scanVdEndpoint_test.cpp` (JSON dispatch in isolation against a fake
`ScanVdHandler`: every rejection code, the `ScanVdOutcome` → response mapping), `scanVdHandler_test.cpp`
(the synchronous admission passthrough against a real `VdClient` + fake VD backend: version
mismatch and invalid-agent gates, VD's 200 relayed as exactly one POST with no retry, VD's
capacity/readiness rejections passed through with their error codes, an unreachable VD answered
as an honest `vd_unreachable` 503, VD's `indexer_unavailable` cause kept off the `vd_error`
counter, the wire shape of the scan POST and its configured deadlines on the shared client, a
missing socket and a full accept backlog both answered `vd_unreachable` at once rather than after the
connect deadline, a null client refused, and the startup budget counting both connect deadlines), and
`controlScanVdE2E_test.cpp` (the one test that goes over a **real** TLS
`RestinioHttpServer` + real `AuthGateway` + real `ControlHandler`/`ScanVdHandlerImpl`, with only
wazuh-db/task-manager/VD faked — confirms `vd_feed_offset` and the `/scan/vd` 200/409/503
responses survive actual HTTP/TLS/JSON serialization, not just the handler logic the other files
exercise directly).

Admin socket coverage: `adminServer_test.cpp` (C-ABI black-box + remoted's own UDS client over
the socket: the fixed path and 0660 mode, `GET /` liveness, `GET /metrics` carrying every
metric family in the catalog (one representative name per family, plus live — not quiesced —
values for the public-transport pulls), `GET /status` reporting `enrollment_password` as the
sole gate on top-level `ready` (present only when Password-mode enrollment is enabled) and
`keystore.readable` as purely informational — including the case where `client.keys` fails to
load but Password-mode is disabled, asserting `ready:true` alongside `keystore:{readable:false,...}`
to prove a keystore failure alone never drags `ready` down, and `enrollment_tokens:{loaded:0,
last_reload_ok:true}` reported whenever enrollment is enabled without ever gating `ready`, 404/405 exact-match routing,
`POST /_internal/agents/groups` over the socket (skipped agents counted, a malformed body 400, a
declared body over the route's 256 KiB cap 413 at headers-complete while a 100 KiB one passes), the
warn-and-continue policy when the bind fails with the public listener unaffected, and `stop()`
unlinking the socket with a restart cycle bringing the plane back; `GET /tls` describing the
listener the facade started and the bundle `/cacerts` serves, following a bundle rewritten on disk
between two requests with the leaf and `loaded_at` unchanged, keeping the last good read plus a
counted `last_read_failure` while the bundle is away, and a never-readable bundle still yielding the
listener). The `GET /tls` document itself is `tlsInventory_test.cpp` (rendered at a fixed clock:
every key, both timestamp spellings, failure-only fields, no verdicts); the per-certificate
descriptor and the identities are `certificateDescriptor_test.cpp`; the per-entry
`signsLeaf`/sizes/`contentSha256` of the snapshot and the transport's `tlsInventory()` (empty unless
accepting; CA file followed, leaf file not) are in `caCertificateSource_test.cpp` and
`httpServer_test.cpp`. The publication route's own contract (invalidations only, a fresh read
withdrawn and never renewed, `set` ignored like any unknown key, existing entries only, whole-body
validation, 503 without a registry, per-agent counters) is `agentGroupsRoute_test.cpp`, driving the
handler directly.

**Two files in `test/unit/` are spikes, not contracts.** They characterize a third-party library
fetched by `make deps`; their purpose is to pin observed dependency behaviour, and
their assertions are *recorded observations*: a dependency bump may change those observations and requires review of any failures.

| File | What it records | What actually guards the feature |
|---|---|---|
| `jwtCppSpike_test.cpp` | vendored jwt-cpp 0.7.2 on duplicate JSON members, base64url padding and alphabet, `NumericDate` types, leeway, NUL-containing keys — i.e. which checks the library does **not** do, so the profile verifier owns them | `jwtVerify_test.cpp`, `jwtProfileTypes_test.cpp` |
| `routerSemanticsSpike_test.cpp` | RESTinio `express_router` matching: `"/p/"` does not match `"/p"` while bare `"/q"` matches `"/q/"`, case-sensitive matching and every percent-encoded path a `404` (exact matching), handlers seeing the raw target | `globalPrefixE2E_test.cpp`, `httpServer_test.cpp`'s `GlobalPrefixTransportTest` |

Both carry comments marking a hypothesis as confirmed or refuted by the run that produced them.
Separately, `DISABLED_`-prefixed cases (`jwtCppSpike_test.cpp`'s traits benchmark,
`handlerBarrier_test.cpp`'s throughput probe) are opt-in measurements, skipped by the normal test
run. They need `--gtest_also_run_disabled_tests`; use an optimized build for meaningful timing.

```bash
# From the repository root, after configuring src/build with -DUNIT_TEST=ON and building the target:
ctest --test-dir src/build -L remoted_module_utest -V
```

The one `remoted_module_utest` binary is registered as two ctest entries, `remoted_module_wire_utest`
(the wire characterization matrix below, with `WIRE_MATRIX_GATE=1`) and `remoted_module_utest` (every
other case, the negation of the matrix's filter); both carry the label `remoted_module_utest`, so
`-L` runs them together.

### Wire characterization matrix

The agent listener, wired by a copy of what `RemotedModuleFacade` builds (see `agentWireFacade_test.cpp`
below for what holds the copy to the facade), is driven over real TLS connections by a wire client that
reports how each connection ended. Every sub-row (T1-T18 transport,
G1-G11 bearer gateway, E1-E9 `POST /enroll`, C1-C4 `GET /cacerts`, O1-O4 outcomes under load and
downstream failures) is one request script plus a **frozen row**: the status line, header fields in
order and spelling, framing, body, persistence and end of the transport the server produces today. The
suites are parametrized by backend profile (`Backend/<Suite>.<Case>/<Profile>`).

| File | What it pins |
|---|---|
| `wireRow.hpp` | The row format: an observation is a whole `Response`, a `TransportEnd` (ended before any HTTP byte, with its cause) or `Silence` (no event during a window); anything else is a harness failure, never an outcome. The `Frozen` expectation, the comparison between the two, `BackendProfile` and the record of which sub-rows were asserted |
| `wireTlsClient.hpp` | The TLS client of the matrix: why a connection ended seen from both sides (bytes moved, first error and the operation it surfaced in, TLS alert), a per-operation deadline that leaves the socket open so a silence window can be followed by more reads, and responses delimited by their own framing so back-to-back responses are never merged |
| `wireTlsClient_test.cpp` | The client's own contract against a scripted asio + OpenSSL server: close_notify, truncation, reset, timeout with the connection open, the selected ALPN, a handshake alert, an alert after the handshake, a close while the client is still writing, two contiguous responses split, a read continued after a silence, a body without a length complete only after close_notify, a clean close towards a peer that reset failing without SIGPIPE |
| `fakeAuthdServer.hpp` | authd's local socket as `AuthdClient` sees it: size-header framing, one request per connection, closed after each reply; scripted per agent name (a grant, an error code or no answer), records each request with its `deadline_ms`, can hold the requests of a name, and answers an error to any `function` other than `add` |
| `facadeWireFixture.hpp` | The real facade started through `remoted_module_start` in a temporary working directory of its own (it refuses to start if authd's socket already exists there), optionally with a scripted authd bound at `queue/sockets/auth.sock`; plus the hand-written list of facade routes |
| `agentListenerHarness.hpp` | The agent listener on any `IHttpServer` a profile's factory returns: `wire()` copies the facade's `startHttpServer()` route by route, with the deviations marked in comments; scripted fake services behind it, test-only `/test/...` routes (holds, a throwing handler, a worker blocker, a budget holder) and read-only synchronisation signals |
| `agentListenerHarness_test.cpp` | The harness and its fakes: the scripted authd, the scripted service's header fields, the thread pools the base configuration fixes instead of sizing them by the host, and each synchronisation signal changing in the state it names. Not what the listener answers |
| `wireCases.hpp` | The single table of sub-rows (ID, bytes or generator, harness options, precondition, milestones), the reference `Restinio` profile, `backendProfiles()`, the reader that runs a sub-row and `runAndAssertCase()`. No response literal lives here (the profile's transport ends and the comparison against a frozen row do); this file holds the T and G sub-rows |
| `wireCasesEnroll.hpp` | The E and C sub-rows with their scripts and generators: enrollment credentials, zstd frames above the enrollment cap, `/cacerts` CA bundles; what authd received goes in the observation's `forwarded` |
| `wireCasesOutcomes.hpp` | The O sub-rows: the in-flight budget against every admission failure, downstream failures as the agent sees them, a client that leaves while its request waits on a service or for a worker; plus the `/enroll` sub-row in open mode the facade checks need |
| `wireFrozenRows.hpp` | Hands out the frozen rows by sub-row ID (T, G, E or C) and under a profile (its exception, otherwise the common row), so a check that runs a sub-row elsewhere is held to the same literal |
| `wireManifest.hpp` | The hand-written list of sub-row IDs and test cases the matrix must have, not generated from the table; the parametrized names are each case crossed with each profile name |
| `wireCases_test.cpp` | The matrix checking itself: table against manifest, expected cases registered, the zstd frames' window and size, the `Date` parser rejecting what does not round-trip; at the end of an unfiltered or gated run, every (profile, sub-row) pair asserted exactly once and every expected case run and passed, written to the XML report |
| `agentWireTransport_test.cpp` | T1-T18: transport behaviour (framing, persistence, end cause, ALPN, alerts), asserted against the frozen rows |
| `agentWireGateway_test.cpp` | G1-G11: the bearer gateway's rejections and successes, what each service behind the listener received, and the plain text a compressed request delivers |
| `agentWireEnroll_test.cpp` | E1-E9: `POST /enroll` answers plus what the fake authd received (nothing, or one `add` with the row's exact fields and a deadline, bounded by the script's wall-clock marks for the deadline rows) |
| `agentWireCacerts_test.cpp` | C1-C4: `GET /cacerts` answers; a PEM body is compared with this run's fixture bytes, its `Content-Length` with their number and `Wazuh-CA-Generation` with the row's literal |
| `agentWireOutcomes_test.cpp` | O1-O4: the in-flight budget's refusal, downstream failures, a client leaving mid-request, and whether the slot and deferred counters return to zero within their deadline |
| `agentWireFacade_test.cpp` | The harness against the real facade: both register the same routes (a missing route is the transport's 404 signature), and the sub-rows the facade can answer without fake services are held to the same frozen rows. For the routes behind the bearer gateway the cross-check ends at the gateway's `401` (the facade reads the host's `client.keys`): the handler, downstream socket, response mode and decoder of those routes match the facade because the harness copies them, not because a test compares them |
| `agentSlotRelease_test.cpp` | The order the wire cannot show: `AdmittedResponder` hands the reply to the inner responder first and releases the agent's slot only after that call returns |
| `fakeUdsServer.hpp` | Gained `setReplyOrSilence()` (a responder that may leave a request unanswered while the connection keeps reading) and `setOnReplyClosed()` (a hook run right after a reply was written and the connection closed by `setCloseAfterReply(true)`) |

`WIRE_MATRIX_GATE` (set to anything but empty or `0`; ctest sets it on `remoted_module_wire_utest`)
makes the matrix check its own selection when a run starts: the gtest filter must select every case the
manifest names and nothing else, and at least one case, otherwise `wireCases_test.cpp` fails. With it
the end-of-run check also runs under a filter. A sharded run (`GTEST_TOTAL_SHARDS` above 1) only checks
that it selects nothing foreign. Without the gate, the end-of-run check acts only on the default `*`
filter.

A new server backend joins the matrix by adding a `BackendProfile` to `backendProfiles()` in
`wireCases.hpp`: its `factory` returning the `IHttpServer`, how the transport ends after a response
that does not persist and when it closes without answering, the effective pipeline depth, where a
request's slot is counted and a rejection made, whether `Upgrade` reaches the route and the worker
queue bound. Every suite is instantiated from that list and the manifest's names are generated from it,
so no case name is repeated. A sub-row whose answer differs under the backend gets its own frozen row in
the profile's `exceptions` map, with the documented reason for the difference; the common literals stay.

### Manual / end-to-end (`tools/send_stateless.py`)

> **Port:** every sender defaults to `https://127.0.0.1:1517`, the product's own port; pass `--url`
> for another listener.

Mints the `wazuh-agent+jwt` bearer and sends `POST /stateless` requests exactly as `AuthMiddleware`
expects (shared `tools/wire_jwt.py`, pure standard library; agent key read straight from
`client.keys`; `python3 tools/wire_jwt.py --self-test` reproduces the frozen vectors).
Run the sender examples below from `src/remoted/remoted_module/`, with
`python3 -m pip install -r tools/requirements.txt` installed in your Python environment.
Use an account that can read the manager's files. `--agent-id` must name an existing entry in
`client.keys`: most senders default to `1001`, while `send_download.py` defaults to `001`.

Every sender resolves `--global-prefix` the way `run_benchmark.sh` resolves `--cluster`: when the
flag is absent it reads `<remote><https><global_prefix>` from the local manager's configuration, so
a default installation needs no flag. The prefix is a routing matter only (the bearer does not bind
the target; a mismatch is a `404`); pass `/` to force the unprefixed paths.

```bash
python3 tools/send_stateless.py            # one valid signed request -> 202
python3 tools/send_stateless.py --tamper   # corrupted token signature -> 401 (invalid_signature)
python3 tools/send_stateless.py --all      # every success/failure scenario with expected codes,
                                            # incl. payload_agent_mismatch -> 400 (engine identity check, relayed)
                                            # and a zstd body that decompresses to ~6 MiB -> 202
                                            # (past the 5 MiB wire cap, under the decoded cap)
# options: --url (default https://127.0.0.1:1517), --agent-id, --body, --client-keys, --tamper,
#          --all, --global-prefix
```

### Manual / end-to-end (`tools/send_agent_json.py`)

Same bearer, for `POST /stats` and `POST /config`. This one is the end-to-end check of the *whole*
forwarding path.

**It verifies the body, not just the status code.** Both endpoints now behave the same way: they
validate the agent's `modules`-keyed report, index one document per agent (`wazuh-agent-stats` /
`wazuh-agent-config`) and answer the protocol's empty acknowledgment — so a `200` carrying anything
but `{}` is a FAIL. Neither echoes the enriched document any more.

That is all the tool can assert. Confirming the document actually landed means reading it yourself
with `GET wazuh-agent-stats/_doc/<agent_id>` or `GET wazuh-agent-config/_doc/<agent_id>` on the
indexer — which is also the only way to see a write the indexer rejected, since both writes are
fire-and-forget and the agent gets its `200` either way. The write is asynchronous, so the document
appears shortly *after* the `200`, not with it.

Requires `wazuh-manager-modulesd` running with the `inventory_sync_server` module; without it every
forwarded request answers `503` and the tool says so explicitly (distinct from remoted itself being
unreachable, which it also reports separately).

```bash
python3 tools/send_agent_json.py                          # one signed /stats -> 200 + {}
python3 tools/send_agent_json.py --endpoint config        # same, against /config -> 200 + {}
python3 tools/send_agent_json.py --body '{"cpu":42}'      # no `modules` object -> 400, both endpoints
python3 tools/send_agent_json.py --tamper                 # corrupted token signature -> 401 (invalid_signature)
python3 tools/send_agent_json.py --all                    # every scenario against BOTH endpoints
# options: --url, --agent-id, --body, --client-keys, --endpoint {stats,config}, --tamper, --all,
#          --global-prefix
```

`--all` runs every scenario against **both** endpoints on purpose: they are deliberate near-duplicates
in the C++, so covering both is what proves the duplication is actually wired up on each path. It
covers the endpoint-specific rejections (empty body → 400 short-circuited by remoted before any UDS
round trip; non-object and malformed JSON → 400 from modulesd) plus every auth-layer failure. It does
**not** repeat the transport-level limits (oversized URL/header/count → dropped connection) — those are
endpoint-independent and already covered by `send_stateless.py --all`.

> The bearer comes from one shared module, `tools/wire_jwt.py` (copy it next to the script you take
> onto a manager). It is pinned to the frozen vectors the C++ side is pinned to, so a profile change
> on either side fails `--self-test` loudly rather than silently mis-signing.

### Manual / end-to-end (`tools/send_control.py`, `tools/send_scan_vd.py`)

Same bearer, for the VD re-scan pair: `send_control.py` covers `/control`
(startup/notify/shutdown, including the auth-layer scenarios), and `send_scan_vd.py` covers
`/scan/vd` specifically.

```bash
python3 tools/send_control.py --url https://127.0.0.1:1517 --type notify                # prints the vd_feed_offset it got back
python3 tools/send_control.py --url https://127.0.0.1:1517 --all                         # every /control success/failure scenario

python3 tools/send_scan_vd.py --url https://127.0.0.1:1517 --auto-offset                 # looks up the current offset via
                                                              # /control first, then a matching request -> 200
python3 tools/send_scan_vd.py --url https://127.0.0.1:1517 --feed-offset 1                # 409 if the manager's offset differs from 1,
                                                              # prints the manager's real current_version
python3 tools/send_scan_vd.py --url https://127.0.0.1:1517 --all                          # every /scan/vd success/failure scenario
# options (both): --url (default https://127.0.0.1:1517), --agent-id, --client-keys, --all,
#          --global-prefix
#   send_control.py: --type {startup,notify,shutdown} (required unless --all), --version,
#          --with-host, --tamper
#   send_scan_vd.py: --feed-offset, --auto-offset
```

`send_scan_vd.py --auto-offset` is the tool doing what a real agent does before ever calling
`/scan/vd`: read the current offset off a live `/control` notify response rather than requiring you
to already know it.

### Manual / end-to-end (`tools/send_download.py`, `tools/monitor.py`)

Same bearer, for `POST /download`. A single configuration download checks that the response is
chunked and compares the received SHA-256 with the local file when readable. It prints
`Content-Length` but does not assert its absence. A single WPK request checks the status;
`--all` also requires chunked transfer on successful responses, but does not compare file hashes.
Simulation checks chunking and compares configuration hashes when local files are readable.
By default the request sends `Accept-Encoding: identity`. With `--zstd` it offers `zstd`, reads the
raw bytes, decompresses once (the `zstandard` package, already in `tools/requirements.txt`) and
computes the SHA-256 of the decompressed bytes. A `config` 200 must then arrive compressed and a
WPK must not; an unexpected `Content-Encoding` or a truncated frame is an error. Under `--simulate`
a plain `config` response is accepted and counted separately, because the manager serves plain when
the in-flight budget cannot fit the compressor. The tool prints `content-encoding` and the wire and
decompressed byte counts.
A `config` request carries `{"resource_type":"config"}`, the body for a notify without
`config_token`; `--send-resource-id` adds `resource_id`, the form agents send while the manager
publishes the token, to the single download and to `--simulate`. A `wpk` request always carries `resource_id`. `--resource-id` (for `config`, `default`
unless given) and `--selectors` (for `--simulate`) are the selector the manager must derive for that
agent, that is, the groups it belongs to: they only compute the expected path and hash, the tool still
does not read the manager's database, and with `--send-resource-id` that same value is what is sent.
The simulated agent must be in `client.keys` and have a `/control` registry entry or a wazuh-db row,
because the manager derives the selector from its own data; `--all` also needs a staged `.wpk`.

```bash
python3 tools/send_download.py --url https://127.0.0.1:1517                         # config for an agent whose selector is default
python3 tools/send_download.py --url https://127.0.0.1:1517 --resource-id web-servers --send-resource-id   # the form agents send, with resource_id
python3 tools/send_download.py --url https://127.0.0.1:1517 --zstd                  # the same, offering zstd compression
python3 tools/send_download.py --url https://127.0.0.1:1517 --resource-type wpk --resource-id wazuh_agent_v5.0.0_linux_x86_64.wpk   # replace with a staged filename
python3 tools/send_download.py --url https://127.0.0.1:1517 --all                   # every scenario, with and without resource_id
python3 tools/send_download.py --url https://127.0.0.1:1517 --simulate 8 --repeat 20 --watch-rss   # concurrency + memory check
# options: --url (default https://127.0.0.1:1517), --agent-id (default 001), --manager-home,
#          --resource-type {config,wpk}, --resource-id, --send-resource-id, --all, --wpk, --simulate N, --repeat N,
#          --selectors, --watch-rss, --unknown-group, --other-group (default databases; must name
#          an existing group the agent is not in), --global-prefix, --zstd
```

`--all` runs 26 scenarios (25 when the group of `--other-group` does not exist on the manager).
`valid_config` sends `resource_id` (the form agents send, 200) and `valid_config_without_resource_id` sends
`{"resource_type":"config"}` (200); `wpk_without_resource_id`, `config_with_unknown_second_member` and
`invalid_id_outside_group_grammar` are the three `400` cases of the request grammar.

`--wpk` selects the successful WPK case in `--all` only; a single WPK request requires
`--resource-id`. `--all` also requires a staged WPK and the requested configuration file, and skips
the other-existing-group scenario if that group has no local `merged.mg`. `--simulate N` uses up
to N agents already in `client.keys`; it does not enroll agents or assign their groups.

`--watch-rss` samples RSS and file descriptors during the transfer; throughput (MiB/s, CPU-s/GiB)
is reported only for a single request, since the `--simulate` path passes no byte count. Compare
runs with different file sizes to assess memory growth; sampling can miss short-lived RSS peaks.
CPU time is measured as a `/proc` counter delta over the observation interval.

`tools/monitor.py` is the same observation decoupled from the sender, for a load run driven by
anything (and it is **not** the metrics scraper — it reads `/proc`, not `GET /metrics`):

```bash
sudo python3 tools/monitor.py --duration 30 &
sudo python3 tools/send_download.py --url https://127.0.0.1:1517 --simulate 8 --repeat 20
# options: --pid, --port (default 1517), --interval, --duration, --quiet
```

### Manual / end-to-end (`tools/send_enroll.py`)

The one sender with no agent key to borrow: `POST /enroll` is what creates the identity. It drives
the three modes the manager can be configured for — Open (no credential), Password (mints the
`wazuh-enroll+jwt` bearer from the manager's actual enrollment password) and mTLS (the client
certificate is presented during the handshake; without a password option, no `Authorization`
header is sent). Client certificates and password options can be combined when the listener and
`use_password` require both.

```bash
python3 tools/send_enroll.py --name test-agent                 # Open mode -> 200 + id/key/reenroll_secret
python3 tools/send_enroll.py --password-file /etc/wazuh-manager/authd.pass   # Password mode
python3 tools/send_enroll.py --password-file /etc/wazuh-manager/authd.pass --tamper  # corrupted bearer -> 401
python3 tools/send_enroll.py --client-cert agent.pem --client-key agent-key.pem  # mTLS mode
python3 tools/send_enroll.py --all                             # every scenario it can drive without
                                                                #   knowing the configured mode in advance
# options: --url (default https://127.0.0.1:1517), --name, --version, --groups, --ip, --key-hash,
#          --password / --password-file, --client-cert, --client-key, --tamper, --all,
#          --timeout (seconds, default 20), --global-prefix
```

`--all` always runs the body-validation scenarios; the bearer and timing scenarios additionally
require a password to be supplied, since only then can the tool mint a credential the manager will
judge.

### Manual / end-to-end (`tools/auth_class_matrix.py`)

Every class of the [401 classes](#401-classes) table against a real manager, asserting for each the
status, `/enroll`'s nested `error.code` and the `WWW-Authenticate` challenge. Run it on the manager,
as root: it reads `/etc/wazuh-manager/authd.pass`, mints enrollment tokens through authd's
`queue/sockets/auth.sock`, and token creation refuses an address outside the listener certificate's
SAN (`--mint-address`, default `127.0.0.1`). Unlike the senders it is self-contained (standard
library + `requests`, its own minter rather than `wire_jwt.py`), and its `--global-prefix` defaults
to `/wazuh-manager` instead of being read from the configuration.

Two cases change manager state and put it back: the expired and revoked tokens it mints stay in the
store (clear them with authd's `token_purge`), and `enrollment_key_unavailable` moves the password
file aside for one request, restores it and re-runs a password enrollment to prove the recovery.

```bash
sudo python3 tools/auth_class_matrix.py
# options: --url (default https://127.0.0.1:1517), --global-prefix (default /wazuh-manager),
#          --auth-sock, --password-file, --mint-address
```

### Load balancer / reverse proxy lab (`tools/load_balancer/`)

The senders above exercise routes against one manager. This lab puts a real cluster behind real
proxies: one master and two workers (running `wazuh-manager-clusterd`) behind HAProxy **and** NGINX,
each serving TLS passthrough and TLS termination, with real 4.x and 5.x agents and a single-node
indexer, balanced round robin so one agent's requests are spread across nodes. It runs in Docker
Compose from the `.deb` packages it is given, and `generate_certs.sh` issues one leaf per node plus
deliberately broken ones.

```bash
cd tools/load_balancer
./setup_lab.sh --packages /path/to/debs   # stage wazuh-manager/agent/indexer .debs, build images, start
./run_issue_checks.sh                     # every assertion, PASS/FAIL
```

It has its own [`README.md`](tools/load_balancer/README.md). Its operator-facing counterpart is
[docs/ref/modules/remoted/load-balancers/](../../../docs/ref/modules/remoted/load-balancers/README.md),
which documents the proxy behaviour exercised by the lab.

### `agent-api-reference.html` (docs/ref) needs no regeneration

`docs/ref/modules/remoted/agent-api-reference.html` is a 638-byte ReDoc shell that loads
`agent-api.yaml` **in the browser** (CDN bundle `redoc@2.5.2`): editing the yaml is the whole change,
there is no generated artifact to rebuild and no tool to install (`redocly` is not part of the
environment). From the repository root, validate the yaml (with PyYAML available:
`python3 -c "import yaml; yaml.safe_load(open('docs/ref/modules/remoted/agent-api.yaml'))"`)
and run the docs build from `docs/` (`cd docs && sh build.sh`); that is all.
