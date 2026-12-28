# Integration guide

How a manager module consumes `uds_http_server` — the library's consumer contract. The
design behind each rule (requirements RF/RNF, decisions, test map) is in the developer
README, `src/shared_modules/uds_http_server/README.md`. Reference consumer:
`src/wazuh_modules/inventory_sync_server/`.

## Link

`target_link_libraries(<your_module> PRIVATE wazuh_uds_http_server)`. The library is
STATIC + PIC, never SHARED, and is archived into each consumer `.so` with its symbols
hidden. Your module must define its own `Log::GLOBAL_LOG_FUNCTION` (a missing definition
is a link error) **and** install it with `Log::assignLogFunction()` — without the call the
module still compiles and links, and the server logs nothing at all. Every copy logs
through its own module's sink. Transport dependencies (standalone asio, llhttp) stay
private behind the PImpl — no public header names them; `makeUdsHttpServer()` is the
single transport swap point.

## Identity

Fill `logTag`, `serverName` (rendered as "`<name>` server / connection(s) /
request(s)" in every diagnostic) and `serverHeader` (the `Server:` response header) —
and, if your capacity knobs are internal options, the two hint fields
(`budgetOptionHint`, `connectionCapOptionHint`) — so diagnostics name **your** module and
**your** options.

## Socket path

No default; an empty path makes `start()` throw. Use a path relative to the installation
directory, which is the working directory of every consumer daemon (every consumer's socket
is `queue/sockets/<name>.sock`; the engine takes an absolute path from its settings). A path that does not fit `sun_path` (107 characters) makes
`start()` throw naming both. Pre-flight bind feasibility with `socketPathIsUsable()`
(`socketPathCheck.hpp`) for fail-fast startups. The library never creates the parent
directory, refuses to unlink a path that exists and is not a socket, replaces a stale
socket (logged at INFO), `chmod`s the socket to `socketMode` (default `0660`) after
`bind()`, and unlinks at teardown only the inode it bound.

## Handlers never block (RNF-5)

Handlers run inline on I/O threads: enqueue the real work to your own executor and
reply through the responder (from any thread, any time — `send()` is exactly-once).
The request `shared_ptr` carries the byte reservation: keep it alive exactly as long as
you need the payload, drop it before replying if you are done with the bytes. A handler
that throws is answered `500`; a responder dropped without `send()` is answered `503`
and logged as a handler bug.

A route that parses a JSON body and may copy, compare or serialize the result must first
call `wazuh::uds_http::exceedsNestingDepth()` (`jsonNestingDepth.hpp`, cap
`MAX_JSON_NESTING_DEPTH` = 256) on the raw bytes and refuse the body when it returns
`true`. A body far below any byte cap can nest deeply enough to overflow the stack in
nlohmann's recursive `dump()`, copy and comparison. Inventory Sync, Task Manager and Wazuh DB
(`POST /v1/agents/sync`) do this.

## Headers that must appear once

`HttpRequest::headers` keeps the last value of a repeated name. If your contract needs
exactly one occurrence of a header (an identity header, for example), check
`HttpRequest::duplicateHeaders`, which lists the lower-cased names that appeared more than
once, and refuse the request yourself.

## `Expect: 100-continue`

Off by default. Turn on `UdsHttpServerConfig::expectContinue` when your peers send the
expectation — libcurl does for bodies above 1 MiB unless the client suppresses it with an
empty `Expect:` header — or each such request waits out the client's own timeout (1 s in
libcurl) before sending its body. The interim answer is written only after the request is
admitted, so a request your caps or budget would refuse gets its final `413`/`503` before
the body is sent.

## Body timeout answer

Off by default: a request whose body does not arrive within `bodyTimeoutSec` is closed
without a response. Turn on `UdsHttpServerConfig::answerBodyTimeout` when your peers
expect a status for it; they then get `400` before the close.

## Body limits and memory

Leaving both `maxBodySize` and `maxInFlightBytes` at no limit gives bodies no size limit.
The server then reserves at most 1 MiB when it accepts a head and grows the buffer with the
bytes received, so a declared length alone allocates nothing; with either limit in place it
reserves the declared length at once. Set a class or route cap for the routes whose bodies
you can bound.

## Route classes

Declare each route's class with `RouteOptions`: **Data** (budget-charged, sheddable),
**Control** (budget-exempt, own body and session caps, reserved headroom), **Liveness**
(probes, `/metrics` — budget-exempt, answered from resident state, 4 KiB body and 64
sessions). Always pass `RouteOptions`: the older `addRoute(method, path, handler, bool)`
spelling maps `true` — also the 3-argument default — to Data and `false` to Liveness,
never to Control, so a probe registered without it is shed under load and an admin POST
registered with `false` hits the Liveness caps. `RouteOptions` also carries per-route
overrides — `maxBodyBytes`, `maxSessions` (enforced in addition to the class cap) and
`responseTimeoutSec` — each `0` meaning "the class or server default"; set
`responseTimeoutSec` on a route whose peer waits longer than the server-wide backstop.
`payloadTooLargeBody` (with `payloadTooLargeContentType`, default `text/plain`) gives the
route its own `413` body when its body cap refuses the declared length — for peers that
parse a documented text; empty keeps the JSON body. It cannot apply to the server-wide cap
(`maxBodySize`, or the limit derived from the byte budget): that `413` is decided before the
route is known and always carries the generic body. A
Control route that does real work still sheds its own capacity module-side (bounded
queue → 503). Routes are exact `method + path` matches (the path before `?`; carry
identity in a header, not in the path) and must be registered before `start()`;
`addRoute()` afterwards throws `std::logic_error`.

## Shutdown order

`stopAccepting()` **first**, then tear down whatever your handlers reach, then
`stop()`. That ordering is what the S1/S2 guarantees exist for (see
[Architecture](architecture.md#two-phase-shutdown-s1s2s3)). Both are idempotent and safe
on a server that never started; the destructor calls `stop()`.

## Diagnostics as metrics

The library does not depend on `wazuh_metrics`; it exposes a `diagnostics()` snapshot
(budget available/in-flight bytes, in-flight requests, live sessions, sessions per route
class, cumulative transport-level 503s by cause: budget exhausted, session cap,
connection cap (the server-wide limit, refused at accept), shutdown, no response, and cumulative 413s: `rejectedTooLarge`). These are relaxed atomic
loads, callable at any point between construction and destruction. The 503 and 413 counters
matter because those requests never reach a handler, so your endpoint metrics cannot see them. Publish those
fields as pull metrics through your own `wazuh::metrics::IManager`. Mind the pull
lifetime rule (pulls cannot be unregistered): capture a `weak_ptr` resolved under your
own lock, register once, and let an expired target read as zeros — reference wiring:
`registerTransportDiagnostics()` in inventory sync's facade. See the
[Metrics Library](../metrics/integration-guide.md).

## Restarting

One-shot lifecycle: `start()` throws if reused — build a fresh instance per start cycle.

## Test support

The library's own suite is `uds_http_server_utest` (ctest label `uds_http_server_utest`,
pinned to C++17 — the floor's enforcement point). Consumer tests typically drive their endpoints against a real
instance on a temp socket path; see `src/wazuh_modules/inventory_sync_server/test/unit/` for patterns.
