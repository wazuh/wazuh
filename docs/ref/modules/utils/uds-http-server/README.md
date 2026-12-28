# UDS HTTP Server

The manager's shared HTTP/1.1-over-Unix-domain-socket **server transport**
(`src/shared_modules/uds_http_server/`): asynchronous end to end, with deferred
responses, an in-flight byte budget with real load shedding, and a two-phase shutdown
with named guarantees. Manager daemons use it to serve local peers over
`queue/sockets/*`.

What it deliberately is **not**: remoted's agent-facing TCP/TLS server (a protocol peer
of this library, not a layer of it), and not a general web framework — one request per
connection, exact-match routing, no TLS, no keep-alive, no chunked encoding.

## Consumers

Seven servers, each on its own socket under `/var/wazuh-manager/queue/sockets/`:

| Consumer | Daemon | Socket | Routes | Transport settings |
|---|---|---|---|---|
| Inventory Sync Server | `wazuh-manager-modulesd` | `inventory-sync-http.sock` | [API reference](../../inventory-sync-server/api-reference.md) | `wazuh_modules.inventory_sync_server_*` internal options — [configuration](../../inventory-sync-server/configuration.md) |
| Task Manager | `wazuh-manager-modulesd` | `task-http.sock` | [API reference](../../task_manager/api-reference.md) | I/O threads: `wazuh_modules.manager_task_io_threads`, 2 when unset ([threading](../../task_manager/manager-tasks.md#threading)); body cap of `POST /v1/manager-tasks`: [`max_payload_bytes`](../../task_manager/configuration.md#max_payload_bytes) + 64 KiB; the rest fixed in code (server-wide body cap 8 MiB, or the `POST /v1/manager-tasks` cap when that is larger) |
| Vulnerability Scanner | `wazuh-manager-modulesd` | `vd-http.sock` | [Local HTTP API](../../vulnerability-scanner/api-reference.md#local-http-api-vd-httpsock) | Fixed in code: 2 I/O threads, 3600 s response backstop |
| Wazuh DB | `wazuh-manager-db` | `wdb-http.sock` | [API reference](../../wazuh_db/api-reference.md) | Fixed in code: the library defaults |
| Remoted admin socket | `wazuh-manager-remoted` | `remote-admin-http.sock` | `GET /`, `GET /metrics`, `GET /status`, `GET /tls` — [Local admin socket](../../remoted/README.md#local-admin-socket) | Fixed in code: 2 I/O threads, 64 connections, 16 reserved for control |
| Engine event ingest | `wazuh-manager-analysisd` | `engine-ingest-http.sock` | `POST /events/enriched` — [events API reference](../../engine/api-events-reference.md) | Body cap, connections and in-flight byte budget: `analysisd.server_enriched_events_max_*` internal options — [configuration](../../engine/configuration.md#engine-api-server); `100 Continue` on; the rest fixed in code |
| Engine API | `wazuh-manager-analysisd` | `engine-api-http.sock` | [Public](../../engine/public-api-reference.md) and [private](../../engine/private-api-reference.md) API references | Body cap: `analysisd.server_api_payload_max_bytes` (`0`, the default, is unlimited; `GET /status` and `POST /metrics/*` are capped at 4 KiB) — [configuration](../../engine/configuration.md#engine-api-server); no in-flight byte budget, one handler thread per CPU but one (between 4 and 16) with a 64-request queue, `100 Continue` on, a body not received within 10 s answered `400`; the rest fixed in code |

This library has **no configuration of its own**. Each consumer sets the transport knobs
(I/O threads, in-flight byte budget, connection caps, timeouts, reserved control
connections) in code. Inventory Sync exposes most of them as internal options; Task
Manager exposes its I/O thread count and sizes one route's body cap from
`max_payload_bytes`; the engine's event ingest exposes its body cap, connection cap and byte
budget, and the engine API its body cap. The other three consumers expose none.

The library defaults, which apply wherever a consumer does not override them:

| Setting | Default |
|---|---|
| I/O threads | one per available CPU |
| Concurrent accepts | 2 |
| Connections | 1024, of which 64 reserved for Control and Liveness routes (at most a quarter of the cap) |
| In-flight byte budget | 256 MiB (Data routes only) |
| Body cap | none of its own: a request declaring more than the budget can ever admit is `413` |
| Control / Liveness body cap | 64 KiB / 4 KiB |
| Control / Liveness concurrent sessions | 256 / 64 |
| URL, header name, header value, header count | 2048 bytes, 256 bytes, 8192 bytes, 32 |
| Timeouts | head 10 s, body 30 s, response backstop 300 s, write 10 s, drain on stop 2 s |
| Body not received in time | the connection is closed without a response (`answerBodyTimeout` off); a consumer may answer `400` instead |
| Socket mode | `0660`, set explicitly after `bind()` |
| `Expect: 100-continue` | not answered (`expectContinue` off); a consumer may turn it on |

Three settings bound the memory of a request body, and they are distinct. The **per-body maximum**
(the server-wide cap, or a class or route cap) refuses a declared length over it with `413` before the
body is read. The **in-flight byte budget** bounds the declared lengths of all admitted Data requests
together. The **initial reserve** is what the server allocates when it accepts a request head: with a
per-body maximum or a budget in place it is the declared length; with neither, at most 1 MiB, and the
buffer then grows as the body arrives, never past the declared length. The initial reserve is not a size
limit, and a declared length alone never allocates memory. A declared length that no buffer can hold is
`413` in every configuration.

Every server logs the effective values once at start, at INFO, under its consumer's tag:
`<name> server bound to '<socket>' (mode 0660, <n> I/O thread(s), …; timeouts s: header=… body=…
response=… write=… drain=…).`

## What an operator sees

Fixed status semantics, with throttled per-condition diagnostics (one storm cannot
suppress another kind's first line):

| Status | Meaning | Typical cause |
|---|---|---|
| `100` (interim) | `Expect: 100-continue` on a server with `expectContinue` on | Sent once the request is admitted and before the body arrives; a refused request gets its final status instead |
| `400` | Malformed request, or, on a server that answers body timeouts, a body that did not arrive in time | Broken or stalled client; also a request carrying both `Transfer-Encoding` and `Content-Length` (the parser refuses the pair while reading the headers, before the `411` check), or a `Transfer-Encoding` other than `chunked` |
| `404` | No route for that path | Routes are `method + exact path` — no patterns |
| `405` + `Allow` | Path exists, wrong method | The `Allow` header lists what the route accepts. Routes exist for `GET`, `POST`, `PUT`, `DELETE` and `PATCH` only: any other verb (`HEAD`, `OPTIONS`, `TRACE`, …) answers `405` on a path that exists and `404` otherwise, and never runs a handler |
| `411` | `Transfer-Encoding: chunked` without `Content-Length` | Chunked bodies are refused by design, before routing. The byte budget must know the size at headers-complete, so send `Content-Length` only |
| `413` | Declared body over a cap, or a declared length no buffer can hold | The server-wide cap (by default, what the byte budget could ever admit), the route class's cap, or a per-route override. The peer is wrong; raising limits is a consumer setting. A route may answer its own cap's `413` with its own body (`payloadTooLargeBody`); the server-wide cap always answers the JSON body |
| `414` / `431` | URI / headers too large | Parser limits |
| `500` | The consumer's handler threw, or the server could not allocate what the request needed | Check the consumer's log (lines carry the consumer's own name) |
| `503` | Load shed | Byte budget exhausted, connection cap, per-class or per-route session cap, a dropped responder, or shutdown in progress |
| `504` | Handler never answered | The response-timer backstop fired |

Only Data routes are charged the byte budget. Control and Liveness routes (health
probes, `/metrics`, status queries) are exempt, and connection headroom is reserved for
them. They keep answering while the data plane sheds 503s. Every response closes its
connection: one request per connection. A client that pipelines a second request on the
same connection gets the first one answered and the connection closed; the second one is
never run, so send it on a new connection.

## Log lines

Each condition has its own throttle: at most one line per 90 s, reporting how many
occurrences it stands for and the real period they cover — `so far` on the first line, then
`in the last <s> s`, with `<s>` the time since that condition's previous line (longer than 90 s
after a quiet stretch). `<period>` below is that text. Every line carries the consumer's log tag;
`<name>` below is the consumer's service name (for example `inventory sync`):

| Level | Line | Meaning |
|---|---|---|
| WARN | `Refused <n> connection(s) with 503 <period>: the <cap>-connection limit is reached. …` | The accept-time connection cap; some consumers append the option that raises it |
| WARN | `Rejected <n> request(s) with 503 <period>: the in-flight payload budget is exhausted (…).` | Byte budget; some consumers append the option that raises it |
| WARN | `Rejected <n> request(s) with 503 <period>: the <class>-class session limit (<cap>) is reached. …` | A class or per-route session cap |
| WARN | `Rejected <n> request(s) with 413 <period>: the declared body exceeds the <class>-class cap (…).` | Class or per-route body cap |
| WARN | `Rejected <n> request(s) <period> for exceeding a configured limit (last: <status> on '<path>').` | Parser limits: `411`, the server-wide `413`, `414`, `431`. For a `414` the path reads `<too long>`: the target is not kept past the limit |
| WARN | `Answered <n> request(s) <period> with 404: no route for <METHOD> '<path>'.` | A route mismatch between peer and server: no route has that path |
| WARN | `Answered <n> request(s) <period> with 405: method <METHOD> is not allowed on '<path>'.` | The path is served, under another method (`<unsupported>` for a verb the transport does not route, such as `HEAD`) |
| WARN | `<n> request(s) <period> were not answered within their response backstop and were closed with 504 (…).` | A stuck handler or a lost responder |
| WARN | `<n> request(s) <period> were dropped by their handler without a response and were answered 503. This is a handler bug.` | Handler bug |
| WARN | `Closed <n> connection(s) <period> that timed out before a response was due (last phase: …).` | Slow or vanished peer while reading the request or writing the reply |
| WARN | `Answered <n> request(s) with 400 <period>: the body did not arrive within <t> s (last on '<path>').` | A stalled body, on a server that answers body timeouts (the line above otherwise) |
| ERROR | `Answered <n> request(s) with 500 <period>: the request could not be read or admitted (last: …).` | An allocation failed while the server buffered or admitted a request |
| WARN | `Failed to accept <n> <name> connection(s) <period>: <reason>. The listener is still accepting; peers will retry.` | Transient `accept()` failure, usually descriptor exhaustion |
| ERROR | `<n> request(s) failed while being dispatched <period> and were answered 500 (last: …).` | The handler threw |
| ERROR | `Could not bring up <n> accepted <name> connection(s) <period> (last: …).` (without `(last: …)` when it fails while starting the connection's timer and first read) | An accepted connection could not be set up (allocation failure); it was closed |
| ERROR | `The <name> server's I/O threads caught <n> exception(s) <period> and resumed (last: …).` | An I/O thread hit an exception outside any handler and re-entered its loop |
| INFO | `Removing the existing socket at '<path>' (a leftover from an unclean shutdown) before binding.` | A stale socket file was replaced at start |
| WARN | `Could not set mode <mode> on '<path>': <reason>. The peer may not be able to connect.` | The post-`bind()` `chmod` failed; the socket keeps the umask's mode |
| WARN | `reserved control connections (<n>) exceed a quarter of the <cap>-connection cap; clamping to <n>.` | A consumer configured more reserved headroom than the clamp allows |
| WARN | `The in-flight byte budget (<n>) is below one maximum-size request (<n>); raising it, …` / `… cannot fit one request's fixed overhead (<n>) plus a minimal body; raising it, …` | A too-small budget was raised at start so that not every request is rejected |
| ERROR | `The <name> server's acceptor did not close within 2 s; a request handler is not returning. Continuing to shut down.` | `stopAccepting()` overran its first bounded wait |
| WARN | `<n> <name> request(s) had not been answered after <drain> s; closing their connections. The peer will see them fail rather than time out.` | `stop()` force-closed deferred replies still outstanding after the drain window |
| ERROR | `The <name> server's I/O threads did not drain within 2 s; forcing the I/O context to stop.` | `stop()` overran its last bounded wait |
| WARN | `Not unlinking '<path>': another process has re-bound it since this server started.` / `Not unlinking '<path>': something removed it since this server started.` | Two servers fought over one socket path (double start), or the file was deleted underneath |

A malformed request (`400`), a peer that leaves while its reply is pending and a response
that could not be written are logged only at debug level. The shutdown INFO lines are in
[Architecture](architecture.md#two-phase-shutdown-s1s2s3).

## Related

- [Architecture](architecture.md) — request pipeline, threading and the accept loop,
  two-phase shutdown, route-class QoS.
- [Integration Guide](integration-guide.md) — for module developers consuming the library.
- [Metrics Library](../metrics/README.md) — Inventory Sync, Task Manager and the remoted
  admin socket publish this transport's `diagnostics()` as pull metrics; Vulnerability
  Scanner and Wazuh DB do not. The engine publishes its ingest server's through its own
  metrics library, as `server.ingest.*` ([engine metrics](../../engine/README.md#metrics)).

## Development

Developer documentation (requirements, design decisions, test map):
`src/shared_modules/uds_http_server/README.md` in the repository.
