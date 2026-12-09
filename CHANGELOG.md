## [v5.0.1]

### Manager

#### Added

| Issue | Comment |
|-------|---------|
| [#38506](https://github.com/wazuh/wazuh/issues/38506) | Added zstd compression of the centralized configuration (`merged.mg`) served by `POST /download`, negotiated with `Accept-Encoding: zstd` and gated by the new internal option `remoted.http_response_content_encoding_enabled`, separate from the request-side `remoted.http_content_encoding_enabled`. New metrics `remoted.download.compressed` and `remoted.download.uncompressed` count the offered downloads that were compressed or served plain. |
| [#38944](https://github.com/wazuh/wazuh/issues/38944) | Built the Linux curl dependency with Brotli support and made the HTTP client's `Accept-Encoding` configurable per request (`ConfigurationParameters::acceptEncoding`; default: every encoding the linked curl decodes). |
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Added entry and byte limits to the engine's agent metadata cache: `analysisd.agent_metadata_cache_max_entries` (default 50000) and `analysisd.agent_metadata_cache_max_bytes` (default 128 MiB of accounted bytes; `0` disables either). A header that does not fit is still parsed and used, but not retained; the cache never evicts another agent to make room. New metrics `agent.cache.bytes`, `agent.cache.max_entries`, `agent.cache.max_bytes`, `agent.cache.bypass.max_entries`, `agent.cache.bypass.max_bytes` and `agent.cache.rejected.identity`, and a throttled warning while the cache is full. |
| [#40657](https://github.com/wazuh/wazuh/issues/40657) | Added three internal options that size the engine's event ingest server: `analysisd.server_enriched_events_max_body_bytes` (default 64 MiB), `analysisd.server_enriched_events_max_connections` (default 1024) and `analysisd.server_enriched_events_max_inflight_bytes` (default 256 MiB), validated at start-up. New `server.ingest.*` metrics report its in-flight bytes and requests, open connections, handler queue and the `413`/`503` answers by cause. |
| [#40657](https://github.com/wazuh/wazuh/issues/40657) | Added `server.api.*` metrics for the engine API server (`engine-api-http.sock`): open connections, handler queue and running requests, and its `413`/`503` answers by cause. |
| [#41339](https://github.com/wazuh/wazuh/issues/41339) | Added an enrollment deadline to the `add` request remoted sends `authd`: `deadline_ms`, the absolute instant after which remoted can no longer deliver the answer, computed once an `authd` worker thread is connected to `authd` as `min(connected + remoted.authd_response_timeout, arrival + remoted.http_request_timeout)` — 5 s on the master and 15 s on a worker at defaults — which is also when remoted's own wait for the answer ends; a request whose `remoted.http_request_timeout` ran out before an `authd` worker reached it is not sent at all (`503`, counted in `remoted.enroll.authd_unavailable`). `authd` answers a request that arrives past it with the new error `9032` *Enrollment deadline expired* (`503` at `POST /enroll`, like a timeout) and reports the discard at `INFO` on the node that decided it (`Enrollment of 'NAME' discarded: …` / `Re-enrollment of agent 'ID' discarded: …`, throttled per message); a request without a deadline, or with a malformed or out-of-range one, is applied exactly as before. New internal option `remoted.enroll_deadline_tolerance` (default 0 s, range 0–3600), which a worker adds to the deadline before forwarding, for a master whose clock runs ahead of the worker's; any value above 0 is an interval in which the master can still apply a request the worker already answered `503`, and new counter `remoted.enroll.discarded_late` for the `9032` answers remoted receives while it is still waiting (a discard decided after remoted stopped waiting is reported only by `authd`'s `INFO` line). In a cluster the check compares the worker's clock with the master's, so the nodes need synchronized clocks: a master ahead of a worker by more than the budget discards every enrollment that worker forwards. |

#### Changed

| Issue | Comment |
|-------|---------|
| [#41067](https://github.com/wazuh/wazuh/issues/41067) | Changed the indexer connector's health probe from `GET /_cat/health` to `GET /_cluster/health/wazuh-*,.wazuh-*`, so a host's availability follows the health of the indices the manager reads and writes instead of the whole cluster. An unassigned primary in an index the manager does not use — an alerting or ISM index, a user's own — no longer marks every indexer host unavailable and stops events, findings, inventory, content sync and vulnerability feed queries. A manager index losing its primary still marks the host unavailable, as before. The probe reports a reason of its own when the answer is not a JSON object carrying a `status` string, instead of surfacing a JSON parser message. |
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Changed the engine's enriched-event ingest (`POST /events/enriched` on `engine-ingest-http.sock`) to require exactly one canonical `X-Wazuh-Agent-Id` header and an H line whose `wazuh.agent.id` matches it; other batches are answered `400`. remoted (`/stateless` and the legacy channel) and the vulnerability scanner send it; local tools posting to that socket must add it. remoted no longer parses the H line itself, and caches agent metadata by that trusted id. |
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Changed the engine's handling of unsigned internal options: a negative value in `wazuh-manager-internal-options.conf` now stops start-up, and a negative environment value is ignored with a warning, instead of wrapping to a huge number or silently falling back to the default. |
| [#40657](https://github.com/wazuh/wazuh/issues/40657) | Changed the engine's event ingest server (`POST /events/enriched` on `engine-ingest-http.sock`) to the manager's shared HTTP-over-UDS server. Its listen backlog is now the system maximum instead of 5, so producers no longer get refused connections under load; a request over the body cap gets `413`, overload gets a counted `503`, the server answers one request per connection and `Expect: 100-continue`, and refuses chunked bodies with `411`. On stop it gives admitted requests up to 10 s. |
| [#40657](https://github.com/wazuh/wazuh/issues/40657) | Changed the engine API server (`engine-api-http.sock`) to the manager's shared HTTP-over-UDS server, replacing cpp-httplib in the engine. API requests run on one handler thread per CPU but one (between 4 and 16, the sizing of the cpp-httplib pool with a floor of 4) with a 64-request queue, and a full queue is answered `503 Server busy`; `GET /status` is answered without waiting for them. `analysisd.server_api_payload_max_bytes` is still the body limit (`413` with the same text), and `GET /status` and `POST /metrics/*` are limited to 4 KiB. Unknown paths and wrong methods get JSON `404`/`405`, and the server answers one request per connection. |
| [#41051](https://github.com/wazuh/wazuh/issues/41051) | Changed remoted's two calls to the vulnerability scanner (`GET /vulnerability-detector/offset` and `POST /vulnerability-detector/scan` on `vd-http.sock`) from cpp-httplib to remoted's own UDS HTTP client: each call has a fixed 1-second connect deadline and a 64 KiB cap on the answer, and its warning names the failure (`Failed to query VD offset: connect_failed`, `vd_unreachable (connect_failed)`). The `/scan/vd` budget checked against `remoted.http_request_timeout` at start-up now counts both connect deadlines (14 seconds with the defaults). The manager no longer ships cpp-httplib, and `THIRD-PARTY-NOTICES` no longer lists it. |
| [#41052](https://github.com/wazuh/wazuh/issues/41052) | Changed remoted's unit tests to run without cpp-httplib: the fake vulnerability scanner and task manager now serve through the manager's shared HTTP-over-UDS server, the same server the real services use, and the admin-socket tests talk to the socket with remoted's own UDS client. No shipped behaviour changes. |
| [#41175](https://github.com/wazuh/wazuh/issues/41175) | Changed the engine's IoC KVDB stores to write their RocksDB tables with a whole-key bloom filter (10 bits per key), so an enrichment lookup that misses no longer reads a data block from every table. Lookup results do not change. Each table holds about 1.25 bytes of filter per key in memory. Stores written by an earlier version are migrated at start-up: a store with tables lacking the filter has them rewritten once, before it serves lookups, and a rewrite that fails is retried on the next start. |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#41831](https://github.com/wazuh/wazuh/issues/41831) | Fixed the packages, operating system and hotfixes inventory staying out of the indexer while vulnerability detection could not scan an agent (CVE feed still loading, scan failure). The manager now indexes a vulnerability-detection session before scanning it, and the scan still decides the answer: while the feed is not ready the session is stored and answered `503` with `Retry-After`, and the agent sends it again until it is scanned. While the feed is not ready, a re-send identical to what the indexer stores is skipped instead of stored as a new document version. Every other inventory write stores its documents as before. |
| [#41883](https://github.com/wazuh/wazuh/issues/41883) | Fixed the content updater repeating the `Consumer '<id>' in '<index>' reports a failed status` warning every minute while the CTI consumer stays `failed`: the warning is now logged once per failure episode, and when the consumer becomes ready after it, the start of the download is logged at info level as a recovery (`recovered from a failed status`). Fixed the engine's GeoIP sync logging every failed intermediate download attempt as a warning and reporting a download cut by the shutdown as a failure (`Cannot download manifest … The document is empty`): intermediate attempts are logged at debug level, only the final failure is a warning, and a manifest or database download interrupted by the shutdown is discarded without a warning, keeping the database's previous status. |
| [#41339](https://github.com/wazuh/wazuh/issues/41339) | Fixed `authd` rotating the credentials of a re-enrollment whose answer can no longer be delivered, which left the agent holding a secret the manager had already replaced and every later re-enrollment refused as `invalid_signature` until the agent was deleted and enrolled again. The master now checks the caller's deadline with the keystore lock held, immediately before the credential is recorded, and refuses without rotating anything, journalling anything or touching the keystore; a worker refuses a late enrollment of either shape before spending a cluster round trip on it, and logs the discard itself. A first enrollment is covered by the same check — applying one late registered an agent its caller never learned about, whose retry was then refused as a duplicate and whose single-use token had been spent; that refusal now returns the token use. |
| [#41873](https://github.com/wazuh/wazuh/issues/41873) | Fixed the engine's recursive `Json::eraseIfKey` skipping later occurrences of a repeated object-member name, so matching members inside them were not erased. Each kept object is now descended into on its own, and below a URI-fragment path (`#/...`) member names are no longer percent-decoded or rejected as fragment text. The engine's `delete_custom_fields` helper is not recursive and is unaffected. |
| [#40657](https://github.com/wazuh/wazuh/issues/40657) | Documented the event ingest transport's `503` error bodies and `504` response backstop, including the shared JSON error schema and the risk of duplicate events when retrying after work may have started. |
| [#40657](https://github.com/wazuh/wazuh/issues/40657) | Preserved the first final HTTP response while `100 Continue` is being written, preventing a response timeout or late handler answer from replacing it. A handler whose answer is already pending no longer produces a response-timeout warning. |
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Aligned enriched-event examples, response documentation and developer comments with engine-side identity validation, and grouped cache operation metrics in the engine dashboard's Cache section. |
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Updated the standalone enriched-event senders to derive raw identity headers from each H line, preserve complete batches from raw files, and support an explicit expected agent ID. |
| [#39590](https://github.com/wazuh/wazuh/issues/39590) | Rejected dotted aliases of the agent identity in enriched-event metadata before enqueueing, including escaped member names. |
| [#38916](https://github.com/wazuh/wazuh/issues/38916) | The initial vulnerability-feed download resumes from the last durable cursor after a failed request or a manager restart instead of starting again from the first document, and logs the reason of every failed attempt. |
| [#40192](https://github.com/wazuh/wazuh/issues/40192) | Fixed the UndefinedBehaviorSanitizer `vptr` reports of the engine. The binary linked two fmt versions (`external/fmt` 8.1.1 and the 10.2.1 bundled in spdlog) that share include guards, so the first one included silently voided the other; since `namespace spdlog` is unversioned and the engine uses spdlog header-only, the same spdlog classes were defined over different fmt types under identical mangled names. `SPDLOG_FMT_EXTERNAL` is now defined on the imported spdlog target so every engine translation unit uses the same fmt. `bk::taskf::Controller` and `bk::rx::Controller` no longer downcast the tracer to `TracerImpl`, an empty subclass that was never instantiated. |
| [#38483](https://github.com/wazuh/wazuh/issues/38483) | Restricted WPK downloads over `POST /download` to the agent that has an open upgrade task for that file: any other request gets the same 404 as a missing file, and a task manager that cannot answer gets 503 without the file being opened. |

### Agent

#### Added

| Issue | Comment |
|-------|---------|
| [#38514](https://github.com/wazuh/wazuh/issues/38514) | Added zstd decoding of `POST /download` configuration responses: the agent offers `Accept-Encoding: zstd` and libcurl decodes the reply. |

#### Changed

| Issue | Comment |
|-------|---------|
| [#41739](https://github.com/wazuh/wazuh/issues/41739) | Changed logcollector so that `syslog`, `json`, `multi-line` and `snort-full` files wait for room when the `agent` queue is full, instead of dropping their lines. |
| [#41739](https://github.com/wazuh/wazuh/issues/41739) | Changed logcollector to warn when a file whose reading was delayed by a full queue is rotated, truncated, removed or closed with lines still unread, since those lines are not collected. |
| [#41831](https://github.com/wazuh/wazuh/issues/41831) | Changed the message the agent logs when the manager answers that its vulnerability feed is not ready: it no longer says that the packages and OS inventory will be synchronized later, and only states that the synchronization will complete on a later cycle, so the message stays accurate whichever manager version answers. |

#### Removed

| Issue | Comment |
|-------|---------|

#### Fixed

| Issue | Comment |
|-------|---------|
| [#41420](https://github.com/wazuh/wazuh/issues/41420) | Fixed a restart sent by the manager leaving the agent stopped when its configuration is broken: the agent now tests the configuration first and keeps running if the test fails. |
| [#42028](https://github.com/wazuh/wazuh/issues/42028) | Fixed the macOS launchd job staying up with every agent daemon stopped after a start, reload or restart that left a daemon down. It now exits, `/Library/Ossec/Wazuh-launcher.log` names the daemon, and `wazuh-control start` brings the job back. |
| [#38514](https://github.com/wazuh/wazuh/issues/38514) | Fixed the Windows agent leaving a temporary file behind after a failed `/stateful` body compression, and a failed `fclose()` passing a truncated compressed body as complete. |
| [#42314](https://github.com/wazuh/wazuh/issues/42314) | Fixed the agent's ready-to-review CI checks skipping the syscheck test tool results and most module tests under valgrind without failing. |

## Prior versions

- [v5.0.0](https://github.com/wazuh/wazuh/blob/v5.0.0/CHANGELOG.md)
