# uds_http_server — shared HTTP/1.1-over-UDS server

The manager's shared HTTP-over-Unix-domain-socket **server** transport: asynchronous end to
end, with deferred responses, an in-flight byte budget with real load shedding, and a
two-phase shutdown with named guarantees. Extracted verbatim from
`wazuh_modules/inventory_sync_server` (where it was designed and hardened); that module is its
first consumer. Consumers — manager daemons serving local peers over `queue/sockets/*`, each
linking the archive into its own binary:

| Consumer | Socket | Server set up in |
|---|---|---|
| inventory_sync_server (modulesd) | `inventory-sync-http.sock` | `wazuh_modules/inventory_sync_server/src/inventorySyncServerFacade.hpp` |
| task_manager (modulesd) | `task-http.sock` | `wazuh_modules/task_manager/src/http/httpServer.cpp` |
| vulnerability_scanner (modulesd) | `vd-http.sock` | `wazuh_modules/vulnerability_scanner/src/vulnerabilityScanner.cpp` |
| wazuh-manager-db | `wdb-http.sock` | `wazuh_db/src/http/wdb_http.cpp` |
| remoted_module (remoted's local admin socket) | `remote-admin-http.sock` | `remoted/remoted_module/src/remotedModuleFacade.hpp` |
| engine event ingest (wazuh-manager-analysisd) | `engine-ingest-http.sock` | `engine/source/api/event/src/ingestServer.cpp` (through the engine's `httpsrv::Server`) |
| engine API (wazuh-manager-analysisd) | `engine-api-http.sock` | `engine/source/httpsrv/src/apiServer.cpp` (`makeApiServer()`, through the engine's `httpsrv::Server`) |

What it deliberately is NOT: remoted's agent-facing TCP/TLS server (a protocol PEER of this
library, not a layer of it), and not a general web framework — one request per connection,
exact-match routing, no TLS, no keep-alive, no chunked encoding. `Expect: 100-continue` is
answered only by a server that opts in (`expectContinue`).

Operator/integrator docs: `docs/ref/modules/utils/uds-http-server/` (library defaults, status
semantics, log lines, architecture, integration guide). This library has no configuration of its own. Each consumer
fills `UdsHttpServerConfig` in code. Only inventory sync (`wazuh_modules.inventory_sync_server_*`),
task_manager (`wazuh_modules.manager_task_io_threads`, plus the `task-manager`
`max_payload_bytes` option sizing one route's body cap) and the engine
(`analysisd.server_enriched_events_max_*` for its event ingest, `analysisd.server_api_payload_max_bytes` for its
API) expose any of the knobs, and those are documented on the consumer's own pages.

## Requirements

### Functional

| # | Requirement |
|---|---|
| RF-1 | Serve HTTP/1.1 over a Unix domain socket; routes are `method + exact path` (no wildcards, patterns or params — consumers that need variable segments restructure the route, the way inventory sync carries the agent id in a header) |
| RF-2 | **Deferred responses**: a handler may return without answering, retain its `IHttpResponder`, and call `send()` minutes later from any thread. `send()` is exactly-once; after `stop()` — or destruction — it is a defined no-op. A dropped responder is detected and answered 503 |
| RF-3 | **In-flight byte budget**: reserve `Content-Length + derived per-request overhead` at headers-complete; exhausted ⇒ 503; a request declaring more than could ever be admitted ⇒ 413 at headers. Per-route exemption for liveness probes |
| RF-4 | Connection cap with an explicit 503-and-close at accept |
| RF-5 | Two-phase shutdown with guarantees S1/S2/S3 (below), budgeted to fit a daemon's 30 s stop window |
| RF-6 | **Injected identity**: `logTag`, `serverName` (rendered as "`<name>` server / connection(s) / request(s)" in every diagnostic), `serverHeader` (the `Server:` response header), and optional internal-option hints for the two capacity diagnostics — so each consumer's lines read in its own vocabulary, and the extraction changed no log line of its first consumer |
| RF-7 | **Diagnostics snapshot** (`diagnostics()`): budget available/in-flight bytes, in-flight request count, live sessions, classified sessions per `RouteClass`, and cumulative transport-level 503s by cause (`rejectedBudgetExhausted`, `rejectedSessionCap`, `rejectedConnectionCap` — the server-wide limit, refused at accept before any request is read — `rejectedShutdown`, `rejectedNoResponse`) and 413s (`rejectedTooLarge`, whichever cap decided them) — all answered before any handler, so invisible to endpoint metrics — relaxed atomic loads, callable at any point between construction and destruction. Consumers publish these as `wazuh_metrics` pull metrics; the library itself does not depend on wazuh_metrics |
| RF-8 | Fixed status semantics: 400/404/405+`Allow`/411/413/414/431/500/503/504, with throttled per-condition diagnostics (one storm cannot suppress another kind's first line) |
| RF-9 | Safe socket ownership: pre-flight check (`socketPathIsUsable`), refusal to unlink a non-socket, explicit chmod (0660 default), no parent-directory creation, inode-guarded unlink at teardown |
| RF-10 | **Repeated header names reported**: `HttpRequest::duplicateHeaders` holds the lower-cased names that appeared more than once; `headers` keeps the last value |
| RF-11 | **Opt-in `100 Continue`**: with `UdsHttpServerConfig::expectContinue`, `Expect: 100-continue` (any case) is answered with an interim `HTTP/1.1 100 Continue` once the request is admitted and while its body is outstanding; other expectations are ignored; off by default |
| RF-12 | **Per-route `413` body**: `RouteOptions::payloadTooLargeBody` (with `payloadTooLargeContentType`, default `text/plain`) replaces the class-keyed JSON when that route's body cap — the class cap or its `maxBodyBytes` — refuses the declared length, for a consumer whose peers parse a documented text; still counted in `rejectedTooLarge`. The parser's server-wide cap is decided before routing and keeps the generic body. Empty by default: unchanged bytes |
| RF-13 | **Body memory**, three separate bounds: the per-body maximum (`maxBodySize`, or a class or route cap: a declared length over it is `413` at headers-complete), the aggregate in-flight byte budget (`maxInFlightBytes`: the declared lengths of the admitted Data requests together), and the initial reserve (what the parser allocates when it accepts a head). With a finite server-wide limit (`maxBodySize`, or the one derived from the budget) the parser reserves the declared length whole; with none it reserves at most 1 MiB and grows the buffer with the bytes received, never past the declared length, so a declared length alone never allocates memory and the initial reserve is not a size limit. A declared length no buffer can hold is `413` at headers-complete even with no limit; an allocation that fails while reading or admitting a request is answered `500` and closes the session, releasing its counters and byte reservation |
| RF-14 | **Opt-in body-timeout answer**: with `UdsHttpServerConfig::answerBodyTimeout`, a request whose body did not arrive within `bodyTimeoutSec` is answered `400` before the close; off by default (silent close, as in the other phases) |

### Non-functional

| # | Requirement |
|---|---|
| RNF-1 | **C++17 floor**: consumers include a strict-C++17 module (remoted_module). `target_compile_features(PUBLIC cxx_std_17)` is the consumer-facing floor; the archive's own TUs and the whole test target are PINNED to 17 so the floor is enforced by every build |
| RNF-2 | **STATIC + PIC, never SHARED**: `Log::GLOBAL_LOG_FUNCTION` is per-DSO (hidden visibility); archived into each consumer `.so`, every copy logs through its own module's sink with no injection mechanism |
| RNF-3 | Transport deps (standalone asio 1.38.x, llhttp) stay PRIVATE behind the PImpl; no public header names them. `makeUdsHttpServer()` is the single transport swap point |
| RNF-4 | Manager-only (its `ext_asio`/`ext_llhttp` deps are gated `IS_LINUX AND NOT IS_AGENT` in `src/external/CMakeLists.txt`). The matching gate around `add_subdirectory(shared_modules/uds_http_server)` in `src/CMakeLists.txt` never fires, because `IS_LINUX` is undefined there: the library is registered `EXCLUDE_FROM_ALL` by whichever of the six consumers' `if(NOT TARGET wazuh_uds_http_server)` guards runs first (inventory_sync_server, task_manager, vulnerability_scanner, the engine's httpsrv, remoted_module, wazuh_db — in configure order, so inventory_sync_server today; each carries the guard so none depends on that order). The library is therefore built only as a dependency of what links it, while `uds_http_server_utest` sets `EXCLUDE_FROM_ALL FALSE` on itself, so a `UNIT_TEST=ON` build of `all` builds it |
| RNF-5 | Handlers run inline on I/O threads and MUST NOT BLOCK; blocking work goes to a consumer-owned executor and answers through the responder |
| RNF-6 | One-shot lifecycle: `start()` once per instance; a consumer that cycles builds a new instance per cycle |

## Design decisions

| Decision | Rationale |
|---|---|
| Exact-match routing only | Variable segments invite application logic into the router; the in-tree precedent (agent id in `X-Wazuh-Agent-Id`) predates the library and works |
| One request per connection, `Connection: close` always | Simplifies the deferral machinery and the peer-gone watch; every in-tree client (libcurl `uhttp_*`, cpp-httplib, httpx, the asio downstream client) reconnects transparently |
| Chunked ⇒ 411 | Delimitation is `Content-Length`-only: the budget must know the size at headers-complete |
| `100 Continue` opt-in (`expectContinue`, off by default), written only after admission | The default keeps every existing consumer's wire byte-identical; a peer that sends `Expect: 100-continue` (libcurl does above 1 MiB) otherwise waits out its own timeout before the body. Written after the route, body caps, session caps and budget passed, so a refused request gets its final status before the body; never written once the body is complete. A final response that becomes ready while the interim write is in flight is parked and written from its completion: never two writes on one socket |
| Repeated header names reported, not rejected (`HttpRequest::duplicateHeaders`) | The map stays last-wins for every consumer; one that needs exactly one occurrence of a header (an identity header) checks the set. Rejecting repeats in the transport would refuse legitimate ones |
| Budget charges a DERIVED overhead | `maxHeaderCount × (nameSize + valueSize) + bufferSize + fixed` — a constant would drift the moment an operator raised a limit |
| No dynamic route registration | Routes are immutable after `start()`, which is what makes the hot-path table scan lock-free. The one seemingly-dynamic consumer (content updates on demand) is dynamic at the handler level, not the route level |
| Identity via config, not template/macros | The extraction requirement was byte-identical logs for the first consumer; a handful of `%s` templates plus injected strings achieves it with zero per-consumer builds |
| `diagnostics()` instead of built-in metrics | Keeps the library free of the metrics dependency; each consumer publishes through its own `wazuh::metrics::IManager` as pull metrics |
| A pipelined second request is ignored, never parsed | Parsing stops at the end of the first message (`on_message_complete` pauses llhttp): the first request is dispatched and answered, the response closes the connection, and the bytes after it are dropped. Letting llhttp run on merged the second request into the first and paused at its head after the first was complete, a state the session never answered, so the connection hung until a phase timeout. A request arriving in a later read, while the first is deferred, still ends the session through the peer-gone watch |
| Instrumented archives for the engine's sanitizer builds: `wazuh_uds_http_server_tsan` (`ENGINE_ENABLE_TSAN`) and `wazuh_uds_http_server_asan` (`ENGINE_ENABLE_ASAN`, always defined but built only when linked, because the engine forces that option under `UNIT_TEST` after this directory is configured) | TSAN only sees the synchronization of instrumented code: the plain archive linked into the instrumented engine makes it report races in asio's strand and scheduler that do not exist. ASAN inserts its checks at compile time, so with the plain archive nothing inside the transport is checked. The engine (`httpsrv`) links the instrumented copy; every other consumer keeps the plain archive, since it is not built with the sanitizer and could not link an instrumented one. Both come from one CMake function, so their settings cannot drift |

A final response ready during the interim `100 Continue` write is parked until that write
completes. The first final response wins: neither a response timeout nor a late handler answer
replaces it. A parked handler answer does not trigger an unanswered-handler timeout warning.
Parking arms `writeTimeoutSec`, which a later answer does not extend: an interim write still
outstanding at that deadline closes the session like any stalled write. A final answer parked before
the body completed (the body-timeout `400`, a shutdown `503`) is final for the request too: a body that
arrives afterwards never reaches the handler.

## Architecture

Request pipeline — one connection, from accept to reply (deferred path included):

```mermaid
sequenceDiagram
    participant P as Peer (UDS client)
    participant A as Acceptor (own strand)
    participant S as Session (own strand)
    participant H as RouteHandler (inline, non-blocking)
    participant W as Consumer executor
    P->>A: connect
    A->>S: accept (liveSessions++, over maxConnections ⇒ 503+close)
    S->>S: header timer armed, doRead
    P->>S: request head
    Note over S: parser PAUSES at headers-complete<br/>(411 chunked, 413 server-wide cap, 414, 431 decided here)
    S->>S: match route (404/405) → class/route body cap (413)<br/>→ class/route session cap (503) → reserve budget, Data only (503)
    S->>S: resume, read body (chunks of bufferSize)
    S->>H: dispatch(request, responder)
    H->>W: enqueue work, return immediately
    Note over S: read buffer shrunk. response timer armed (504 backstop).<br/>1-byte peer-gone watch armed
    W-->>S: responder->send(response)  [any thread, any time]
    S->>P: response head+body, then close
    Note over S: dropping the REQUEST releases payload+reservation.<br/>a responder dropped unanswered ⇒ 503
```

Two-phase shutdown — the S1/S2/S3 guarantees:

```mermaid
sequenceDiagram
    participant C as Consumer stop()
    participant Srv as Server
    participant IO as I/O runtime (co-owned by responders)
    C->>Srv: stopAccepting()
    Srv->>Srv: close acceptor (bounded wait), 503 every pre-handler session
    Srv->>Srv: wait for running dispatches to RETURN
    Note over Srv: S1 no handler will ever run again<br/>S2 the runtime still RUNS — deferred replies still deliverable
    C->>C: finish in-flight work, tear down pipelines the handlers used
    C->>Srv: stop()
    Srv->>Srv: drain deferred replies (drainTimeoutSec), then force-close (peer sees EOF)
    Srv->>IO: release work guard, join threads
    Note over IO: S3 send() on ANY responder is a no-op forever after —<br/>responders co-own the runtime, nothing dangles
```

Route classes (QoS) — how one server hosts a sheddable data plane without starving anyone:

```mermaid
flowchart LR
    A[accept] -->|liveSessions <= maxConnections,<br/>else 503+close| H[read head]
    H --> M{match route}
    M -->|none| R404[404 / 405+Allow]
    M --> B{declared length <=<br/>class body cap?}
    B -->|no| R413[413 — the peer is wrong]
    B --> C{class session cap<br/>Data: maxConnections − reserved<br/>Control: 256 · Liveness: 64}
    C -->|over| R503c[503 — class confined]
    C --> G{charge byte budget?<br/>only Data}
    G -->|exhausted| R503b[503 — shed]
    G --> D[read body → dispatch]
```

The narrative behind these diagrams — admission order, the peer-gone watch, per-connection
strands and the self-re-arming accept loop, the bounded shutdown waits, the reserved
headroom and its residual, and the per-route `RouteOptions` overrides — is published in
[architecture.md](../../../docs/ref/modules/utils/uds-http-server/architecture.md); it is
not repeated here. The two load-bearing implementation comments behind it are `Session`'s
(every stream completes on the session's strand, never on its socket's executor, in `src/session.hpp`) and `doAccept()`'s
(every accept chain must re-arm itself, in `src/asioUdsHttpServer.cpp`).

## Layout

| File | Responsibility |
|---|---|
| `include/uds_http_server/IUdsHttpServer.hpp` | The server's public contract: types, config, responder + shutdown guarantees, `TransportDiagnostics`. Read this first |
| `include/uds_http_server/udsHttpServerFactory.hpp` | `makeUdsHttpServer()` — the transport swap point |
| `include/uds_http_server/logThrottle.hpp` | Lock-free per-window log throttle (returns a decision; never logs itself) |
| `include/uds_http_server/inFlightBudget.hpp` | `wazuh::uds_http::InFlightBudget`: lock-free byte budget with RAII reservations (admission, auxiliary/uncounted, floor-keeping, grow, promote). The Unix transport uses it (observed through `diagnostics()`); remoted's agent listener shares the same class |
| `include/uds_http_server/socketPathCheck.hpp` | Bind-feasibility pre-flight for fail-fast startups |
| `include/uds_http_server/jsonNestingDepth.hpp` | `exceedsNestingDepth()` / `MAX_JSON_NESTING_DEPTH` (256): the raw-bytes nesting check a JSON-parsing route runs before building a DOM (inventory sync, task_manager); not used by the server itself |
| `src/asioUdsHttpServer.{hpp,cpp}` | The facade: acceptor, lifecycle (start/stop), route registry, diagnostics, behind the PImpl |
| `src/session.{hpp,cpp}` | `Session` (one connection: read, admission, dispatch, write, deadlines) and its `SessionResponder`, plus the weak `interceptInterimWrite` seam. All its I/O (request read, `100 Continue`, peer probe, response, close) goes through an `IConnectionStream`; it never names the socket |
| `src/connectionStream.hpp` | `IConnectionStream` (the byte stream of one accepted connection: `asyncReadSome()`, `asyncWrite()`, `close()`) and the `SessionStrand` alias. Private |
| `src/unixStream.{hpp,cpp}` | `makeUnixStream()` and `UnixStream`, its only implementation (in an anonymous namespace), wrapping the accepted Unix-domain socket. Private |
| `src/serverState.hpp` | `Runtime`, `Route` and `ServerState`, shared between the facade and the sessions |
| `src/httpWire.{hpp,cpp}` | Response-head serialization and the canonical error responses (`serializeHead`, `errorResponse`; status phrases and `Date`) |
| `src/requestParser.{hpp,cpp}` | llhttp wrapper + limits; asio-free and logger-free so tests drive it with byte strings |

The strand and the stream are created when the connection is accepted (`onAccepted()` in `src/asioUdsHttpServer.cpp`) and handed to the `Session` constructor. The stream contract is a design property, not an accident of the Unix implementation, and any implementation must keep it: (1) each operation's callback runs on the session strand the stream was created with, never on the executor of the underlying socket (an accepted socket carries the acceptor's shared strand), and the handler given to asio has a concrete type, with no type erasure (`std::function`, `asio::any_completion_handler`); (2) `ec` and the byte count are forwarded exactly as the transport reported them, untranslated; (3) the stream keeps the owner (a `std::shared_ptr<void>`, the `Session`) alive from the initiation until the callback returns or the handler is destroyed unrun; (4) `asyncWrite()` writes up to two contiguous buffers completely and in order; (5) `close()` is synchronous and idempotent (`shutdown`, then `close`, errors ignored); (6) neither asynchronous operation invokes its callback inside the initiating call, even when it could complete at once (data already buffered, a socket that takes the write immediately): `Session` initiates on its strand and relies on the initiation returning before the completion runs. Re-binding to the strand is therefore each stream's obligation, not something `Session` does handler by handler.

## Consumer contract

The contract a consuming module must obey — linking (and the `Log::assignLogFunction()` call
the per-DSO log sink needs), identity, socket path, non-blocking handlers, route classes and
the `RouteOptions` overrides, shutdown order, diagnostics as pull metrics, restarting — is
published as the
[integration guide](../../../docs/ref/modules/utils/uds-http-server/integration-guide.md).
It is the single copy; the requirements above say why each rule exists.

## Test suite map

`test/` builds `uds_http_server_utest` — pinned to C++17 (the floor's enforcement point) —
with its own `main()` (`testMain.cpp`) that owns the binary's log sink; no module bootstrap.

| File | Pins |
|---|---|
| `udsHttpServer_test.cpp` | Routing, 404/405+`Allow`, query handling, socket modes under a hostile umask, stale-socket unlink + non-socket refusal, 411/413/414/431, slowloris, deferrals from other threads, 300 concurrent deferrals on 2 I/O threads, budget release on request drop, connection-cap 503, handler throw ⇒ 500, dropped responder ⇒ 503, never-answered ⇒ 504, a route raising its own response backstop while its neighbour keeps the server-wide one, no head-of-line blocking, requests outliving the server, inode-guarded unlink, pipelined requests (first answered, connection closed), repeated header names reaching the handler, `expectContinue` (off ⇒ no interim; on ⇒ `100` then final; `413`/`503` without `100`, a route's own `413` body included; body already sent ⇒ no `100`; no overlapping writes over 200 rounds; other expectations ignored) |
| `udsShutdown_test.cpp` | S1/S2/S3 verbatim: replies between the two phases, `send()` after stop AND after destruction, drain window, force-close as EOF, concurrent stop races |
| `requestParser_test.cpp` | The parser alone, byte-by-byte split boundaries, every limit, chunked ⇒ 411, pipelined second requests ignored, repeated header names recorded (and a name split across reads is not a repeat); a declared length no buffer can hold ⇒ 413 at the head with or without a limit and nothing reserved; without a limit, at most the initial reserve for a declared terabyte and a larger body grown to exactly its declared length; with one, the declared length reserved whole; a reserve that cannot be satisfied ⇒ 500 Reject |
| `bodyMemory_test.cpp` | Through the socket: a declared length no buffer can hold ⇒ immediate `413` (without a limit and with the default budget); without a limit, a body larger than the initial reserve served whole; a stalled body under a declared terabyte ended by the body timeout, silently or with `400` (`answerBodyTimeout`); a reserve that cannot be satisfied ⇒ prompt `500`. Each case then serves the next request with no session or byte reservation left. The two cases that need a failed allocation skip themselves under AddressSanitizer (`sanitizers.hpp`), whose `operator new` aborts instead of throwing `std::bad_alloc` |
| `inFlightBudget_test.cpp` | Reservation RAII, move semantics, concurrent exactness |
| `inFlightBudgetOperations_test.cpp` | The operations remoted's listener relies on: uncounted, keeping a floor, grow, promote, rejected total, concurrency |
| `inFlightBudgetUnified_test.cpp` | The request count travels with the move assignment |
| `routeClasses_test.cpp` | The QoS model end to end: data saturation not shedding Control/Liveness, class body caps (413 at headers), class session caps releasing on close, the reserved headroom under a flood (and its documented residual), the bool-shim mapping, per-route overrides, a route's own `413` body (class and route caps, the default bytes when unset, a content type without a body ignored, the server-wide cap keeping the generic body), per-class diagnostics |
| `expectContinueOverlap_test.cpp` | A final answer ready while the interim `100 Continue` write is in flight — held open through the test seam (`testHooks.{hpp,cpp}`: a strong definition of `detail::interceptInterimWrite()` that overrides, in this binary only, the library's weak default that always writes at once) — is parked and written after it: an inline answer, a deferred answer from another thread, a `stopAccepting()` `503` (and `stopAccepting()` returning once it is out), a peer leaving (parked answer dropped, session freed), an interim write that never completes (session closed at `writeTimeoutSec`, no unanswered-handler warning), and a body arriving after a parked body-timeout `400` (never dispatched). The first final answer wins in both handler-before-timeout and timeout-before-handler order, without a false timeout warning for a parked handler answer. Each stream: the interim first, exactly one final, body exactly its `Content-Length` |
| `transportDiagnostics_test.cpp` | `diagnostics()` before/during/after; each rejection counted under its own cause (body caps, the server-wide connection limit at accept); identity injection rendering the consumer vocabulary byte-for-byte; the capacity-hint sentence appearing only when configured |
| `serverDiagnostics_test.cpp` | Operator-visible (throttled) lines per rejection class |
| `unixStream_test.cpp` | The stream contract pinned on the Unix implementation, with an "acceptor" strand for the socket and a distinct session strand for the stream: completions (data already there or arriving later) run on the session strand; the owner lives exactly as long as a pending read or a held write; both write buffers reach the wire in order with the byte count forwarded; `close()` aborts a pending read; EOF and a write error forwarded untranslated; a stopped `io_context` keeps a pending operation and destroying it drops it |
| `sessionStream_test.cpp` | How a real `Session` uses its stream (over `probeStream.hpp`, a probe wrapping the Unix stream): every operation hands the session as owner and starts on the session strand; a throwing write initiation is cleaned up in the same turn; a forced close with a read pending releases the session |
| `streamPath_test.cpp` (`UdsStreamPathTest`) | The Unix stream through a real server: a response far larger than the socket buffers reaches a slow reader intact; a peer leaving mid-response frees its session and the server keeps serving; a handler answering after its peer left does nothing |
| `unixCharacterization_test.cpp` | The Unix-socket path as it behaves today, every read ending in EOF (never a deadline): the response head byte-exact; handler headers out verbatim, in order, not deduplicated; listed status codes with their phrase and unlisted ones sent as `OK`; an HTTP/1.0 or HTTP/2.0 request line answered as HTTP/1.1; `Upgrade` served as an ordinary request; `keep-alive` and `Accept-Encoding` ignored; a repeated `Accept-Encoding` keeping only the last value and an unknown `Content-Encoding` reaching the handler untouched; the library's error bodies, including the timeout and shutdown ones, byte-exact; the configuration defaults; the handler running on the I/O thread |
| `logThrottle_test.cpp`, `socketPathCheck_test.cpp` | The helpers |

Two support headers gained what that file needs. `udsTestClient.hpp` has `UnixClient`, a raw Unix stream client that keeps connect, write and read apart (a test can connect and read without writing) and whose `readUntilEof()` reports how the read ended (`ReadEnd::Eof`, `Timeout` or `Error`) instead of folding a timeout into an EOF. `testLogRecorder.hpp` records the emitting thread of each log line (`threadOfFirstMessageContaining()`).

Plain `add_test` on purpose: the suite has process-wide state (single log sink, static
throttle windows); one process per case would change the behaviour under test.

From `src/`, in a tree configured with `UNIT_TEST=ON` (`all` builds the target, see RNF-4; building
it by name, as below, also works):

```bash
cmake --build build -j --target uds_http_server_utest
build/shared_modules/uds_http_server/test/uds_http_server_utest
ctest --test-dir build -L uds_http_server_utest
```

CI: `.github/workflows/5_testunit_uds_http_server.yml` runs it with coverage and under ASAN
(Valgrind off: the timing-sensitive shutdown cases miss their deadlines under it).
