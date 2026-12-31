# Connection Timing Tuning

How to reason about the agent↔manager timing contract — timeouts, retries, throttles and queues —
instead of cargo-culting values. It is the cross-cutting page: every option named here has its own
entry in [remoted configuration](configuration.md#https-agent-server-remoted_module) (manager side)
or [client configuration](../client/configuration.md#https-connection-timing) (agent side), or, for
the `wazuh_modules.*` and `logcollector.*` options, on its own module's configuration page; what
this page adds is how they interact, which pairs must move together, and what measurably breaks
when they do not.

Defaults and ranges are the ones the product ships; every *measured* figure quoted here comes from
a measurement campaign on a 4-core/8 GB reference pair (c5ad.xlarge, Amazon Linux 2023),
cross-checked on a second architecture.

**Where the options live.** Manager: `/etc/wazuh-manager/wazuh-manager-internal-options.conf`
(`remoted.*`, `wazuh_modules.*`) and `wazuh-manager.conf` (the `<remote>`/`<global>` XML settings).
Agent: `etc/local_internal_options.conf` (`agent.*`, `logcollector.*`) and the agent's own XML
(`<agent>`). Both internal-options files are **per node/host and never synchronized**: nothing in
a cluster propagates them, so a value set on one manager only makes an agent's behavior depend on
which node it lands on.

## 1. The clocks on one request

```mermaid
flowchart LR
    A["agent stream<br/>per-request budget<br/>+ retry ladder"] --> P["proxy / LB<br/>(optional)<br/>idle + response timeouts"]
    P --> T["remoted transport<br/>read → handle → write"]
    T --> D["downstream<br/>connect → write → response"]
```

Each hop has its own clock, and they are not nested inside one another:

| Phase | Bounded by | Default | How it ends |
|---|---|---|---|
| TLS handshake | [`remoted.http_read_timeout`](configuration.md#remotedhttp_read_timeout) (same value, its own clock) | 10 s | connection closed, no HTTP status |
| Reading the whole request, once the handshake succeeded | [`remoted.http_read_timeout`](configuration.md#remotedhttp_read_timeout) | 10 s | connection closed, no HTTP status |
| Handling, once the request is fully read | [`remoted.http_request_timeout`](configuration.md#remotedhttp_request_timeout) | 30 s | request torn down |
| Downstream connect | [`remoted.downstream_connect_timeout`](configuration.md#remoteddownstream_connect_timeout) | 2 s | `503` |
| Downstream body write | [`remoted.downstream_write_timeout`](configuration.md#remoteddownstream_write_timeout) | 5 s | `503` |
| Downstream answer | [`remoted.downstream_response_timeout`](configuration.md#remoteddownstream_response_timeout) / [`..._stateful_...`](configuration.md#remoteddownstream_stateful_response_timeout) | 5 s / 20 s | `503` (`/stateful`: with `Retry-After` [`..._stateful_retry_after`](configuration.md#remoteddownstream_stateful_retry_after), 20 s) |
| Writing the response | [`remoted.http_write_timeout`](configuration.md#remotedhttp_write_timeout) | 10 s | connection closed. Rearmed per chunk on a streamed `POST /download`, which does **not** make a slow transfer safe: below ~1 Mbit/s it is what aborts WPK downloads (§5) |
| The whole request, from the agent's side | `agent.https_request_timeout` / `agent.https_stateful_timeout` | 10 s / 90 s | attempt consumed, retry after backoff |
| The `authd` round trip of `POST /enroll` | [`remoted.authd_connect_timeout`](configuration.md#remotedauthd_connect_timeout) + [`remoted.authd_response_timeout`](configuration.md#remotedauthd_response_timeout), from the dequeue | 2 + 5 s (master) / 2 + 15 s (worker) | `503`. The reply wait alone, from the instant remoted connected, is the `deadline_ms` past which `authd` discards the enrollment (`9032`) instead of applying it; a request whose `remoted.http_request_timeout` already ran out by then is not sent at all |
| The whole `/enroll` request, from the agent's side | `agent.https_enroll_timeout` | 35 s | attempt consumed, retry after the enrollment ramp |

Two properties of that table are where most tuning mistakes start:

- **`http_read_timeout` is a total deadline, not an idle timer.** It is armed once, when the
  connection starts waiting for a request, and is never rearmed as bytes arrive. A body that needs
  longer than 10 s to reach the manager is cut at 10 s even though it never stalled. It is
  therefore the *upload* budget — see invariant 3.
- **The manager's phases do not stop when the agent leaves.** A request whose body was already
  forwarded downstream is completed by the manager regardless of whether anyone is still waiting
  for the answer. Whoever gives up first decides who does duplicate work.

## 2. Three laws

1. **Attempt budgets multiply.** Attempt counts (`agent.https_*_attempts`) are **total tries, not
   retries**: `1` means "send once, never retry". The worst case of one step is
   `attempts × timeout + Σ backoff`. Only retryable failures and back-pressure (`503`) consume an
   attempt; authentication failures, permanent errors and version rejections stop immediately.
2. **Backoff is full jitter, per stream.** The delay before try *n* is uniform in
   `[0, min(cap, base · 2ⁿ)]` starting at `base`, reset on success, with an independent ladder for
   each of the agent's HTTPS streams (control, events, one per sync module). Mean delay is half the
   ceiling, so a saturated ladder produces one attempt every `cap/2` per stream — the measured
   **6.5 SYN/min per agent** against a dead manager is that rate times the streams a default agent
   keeps open. A `Retry-After` on a `503` only ever lengthens the wait: the agent takes
   `max(Retry-After, backoff)`.
3. **Timeouts are only meaningful in pairs.** A value is not "safe" or "unsafe" on its own; it is
   safe relative to the deadline facing it on the other side of the hop. Every invariant below is
   a pair.

## 3. Invariants

Check these before changing anything. Each one has a measured failure mode.

| # | Rule | What breaks when violated |
|---|---|---|
| 1 | [`remoted.control_keepalive_throttle`](configuration.md#remotedcontrol_keepalive_throttle) < ½ · [`<global><agents_disconnection_time>`](../task_manager/configuration.md#agents_disconnection_time) | live, answering agents flap to `disconnected` for part of every cycle (measured: ~30 s of every 120 s at 2× the threshold). The staleness the disconnection sweep sees is the throttle **plus** the agent's `<agent><notify_time>`, which the manager cannot know; remoted warns at startup from half upward |
| 2 | `agent.https_request_timeout` > the downstream answer the manager is waiting for | the agent abandons a request the engine already ingested and retries it → duplicate events (measured ×6 against a slow engine). `/stateless` carries no batch identity, so the engine cannot recognize a repeat, and the amplification is **not** bounded by the attempt budget: once those are spent the batch is kept and re-sent on the next flush tick, so it repeats until the downstream answers inside the deadline. At defaults the comparison is 10 s against a 5 s response deadline, with 12 s of worst-case downstream chain behind it: raise `downstream_response_timeout` and you cross into the duplicating regime without touching the agent |
| 2b | `agent.https_enroll_timeout` > [`remoted.http_request_timeout`](configuration.md#remotedhttp_request_timeout), which already bounds `connect + response` of [`remoted.authd_connect_timeout`](configuration.md#remotedauthd_connect_timeout) and [`remoted.authd_response_timeout`](configuration.md#remotedauthd_response_timeout), so no `authd_*` setting needs its own comparison | the agent abandons an enrollment `authd` goes on to apply. On a re-enrollment the master rotates the agent's key and re-enrollment secret, the agent never receives them and keeps the previous secret, and every later re-enrollment is refused as `invalid_signature`; on a first enrollment the retry is refused as a duplicate. At defaults the comparison is 35 s against 30 s. **The deadline closes most of this window, so the rule is now about the residue**: remoted stamps `deadline_ms` on every `add` it sends — `min(connected + authd_response_timeout, arrival + http_request_timeout)`, 5 s on the master and 15 s on a worker at defaults, the instant remoted's own reply wait ends, plus [`remoted.enroll_deadline_tolerance`](configuration.md#remotedenroll_deadline_tolerance) (0 s by default) on the cluster hop — and `authd` discards a request that arrives past it with `9032`, logged at `INFO` on the node that decided (and counted as [`remoted.enroll.discarded_late`](metrics.md#agent-enrollment--remotedenroll) only if the answer reaches a remoted still waiting). What still gets through is a request that crosses the deadline **while `authd` is applying it**, any `add` that carries no deadline (the server API's), and a forwarded request the master applies within a non-zero `remoted.enroll_deadline_tolerance` of its deadline. Those are recovered as described in [Recovering an agent whose enrollment answer was lost](../authd/enrollment-lifecycle.md#recovering-an-agent-whose-enrollment-answer-was-lost) |
| 3 | `remoted.http_read_timeout` ≥ (largest body) / (slowest sustained uplink) | the manager closes the connection mid-upload, the agent sees a transport failure and burns an attempt, forever. Cuts track the knob to a tenth of a second (measured: 10.16 s at the shipped 10 s, 3.13 s at 3 s, none at 60 s) and raising `remoted.http_request_timeout` to 180 s does not move them, so raising `agent.https_stateful_timeout` for a slow link **buys nothing on its own** |
| 4 | `agent.https_stateful_attempts × agent.https_stateful_timeout` + backoffs < 15 min | that ceiling is the agent's fixed session safety net (§4); past it, sessions overlap, duplicate and head-of-line block. Defaults sit at ≈8 min (5 × 90 s + ≤15 s of ladder) — do not raise both together |
| 5 | proxy response timeout ≥ [`remoted.http_request_timeout`](configuration.md#remotedhttp_request_timeout) (30 s), proxy body limit ≥ `<remote><https><max_body_size>` (10 MiB) | the proxy cuts requests the manager would have completed, and — if it retries them on another manager — the same session is processed twice. See [load balancers §4.5](load-balancers/README.md#45-align-the-timeouts) |
| 6 | `connect + write + response` ≤ [`remoted.http_request_timeout`](configuration.md#remotedhttp_request_timeout) | the HTTP server tears the request down before the downstream deadline can fire, so the log names the wrong culprit. remoted warns at startup when the sum cannot be honored |
| 7 | [`remoted.jwt_clock_skew`](configuration.md#remotedjwt_clock_skew) ≥ real agent/manager clock drift | every request fails `401` of class `stale_token` (the agent corrects its clock from the `Date` header and retries). Fix NTP rather than widening the window: widening it widens the replay window of a captured token |
| 8 | `wazuh_modules.inventory_sync_server_session_query_batch_size` ≤ the indexer's `max_result_window` (10000) | integrity checks fail permanently with `500`. The option refuses values outside `0 \| 100–10000` at startup |
| 9 | `remoted.control_keepalive_throttle` > the fleet's `<agent><notify_time>` | a throttle at or below the notify interval suppresses nothing: it can only drop a notify that arrives inside an already-open window |

## 4. Fixed values you cannot tune

These have no option. They are the ceilings the tunable values have to fit under.

| Value | What it is | Consequence |
|---|---|---|
| 60 s | Agent bearer token lifetime (`exp - iat`) of the `wazuh-agent+jwt` profile | the tolerated clock error is [`jwt_max_age`](configuration.md#remotedjwt_max_age) + [`jwt_clock_skew`](configuration.md#remotedjwt_clock_skew), nothing else |
| 15 min | Agent-side ceiling on waiting for one `/stateful` session's verdict (`SESSION_RESPONSE_TIMEOUT`) | invariant 4 |
| 60 s | I/O deadline on the agent's local `queue-sync` hand-off between a sync module and the HTTPS client | the intake answers only once it has spooled the whole body, so on a slow link — where the previous upload is still in flight — this fires **before** the 90 s HTTPS budget ever binds: the module reports the local transport as unavailable, defers, and the next cycle restarts the session from zero |
| 3 | Consecutive deferrals tolerated before a sync failure is logged at WARNING instead of INFO | `<Module> synchronization deferred: ... Will retry next cycle.` (`FIM`, `Syscollector`, `SCA`) at INFO is normal right after a restart; the same cause four cycles running escalates to `<Module> synchronization failed <n> times in a row: ...` |
| 5 × 10 s | Integrity-check retries on a `409` before the agent trusts a checksum mismatch | a full resync is not triggered by one disagreeing check |
| 6 h / 5 min | remoted's control-registry entry TTL and eviction sweep | throttle state for an agent that stops talking is reclaimed on that cadence |
| `agents_disconnection_time` | the disconnection sweep's window; it is polled on a quarter of that, bounded to [60 s, 300 s] | detection lands within the threshold plus one poll — 15 m to 18 m 45 s at the default; notify cadence does not speed it up |

## 5. Per-goal recipes

**Slow or satellite links.** Work the upload budget first (invariant 3): the ceiling is
`http_read_timeout × link rate`, and inventory bodies compress ~16:1 on the wire, so the effective
payload allowance is much larger than the raw figure suggests. The two casualties, in order, are
(a) WPK downloads, which are binary and which the manager never compresses, and where the manager gives up before the
agent does: below roughly 0.8–1.1 Mbit/s it tears the stream down (isolated to
[`remoted.http_write_timeout`](configuration.md#remotedhttp_write_timeout): 5/10 aborts at the
shipped 10 s, 0/5 at 120 s on the same shaper), so a real 11,977,198 B WPK needs ~1.06 Mbit/s to
land inside the agent's 90 s and the pass/fail band is [0.90, 1.10) Mbit/s — non-deterministic
near it, so one passing run does not clear a link class; and (b) large first-time inventory
sessions, where the fix is reducing what one session carries rather than raising a timeout.
Raise `remoted.http_read_timeout` and `agent.https_stateful_timeout` **together** — either alone
is inert.

**Large fleets (10k+).** The keepalive throttle is the wazuh-db shield, and its suppression factor
is simply `control_keepalive_throttle / notify_time` once the throttle is the larger of the two:
at the shipped defaults (60 s throttle, 10 s notify) that is 6×; the campaign measured **30×**
(300→10 writes for 10 agents in 60 s) at a 2 s notify cadence. Compute it for *your* cadence
rather than quoting either number. Detection latency is governed by `agents_disconnection_time`
alone (§4). Budget outage recovery at ~6.5 TLS handshakes/min per disconnected agent, and check
that against [`remoted.max_parallel_connections`](configuration.md#remotedmax_parallel_connections)
(256) before a fleet-wide restart.

**Manager outages and event loss.** Short outages are transparent (measured: a 25 s outage
delivered every buffered event exactly once). On longer ones the loss point is **not** the HTTPS
producer pause — `agent.https_producer_pause_threshold` does stop the agent's send path, which is
exactly why the backlog lands one layer up — but `logcollector.queue_size` (1024 lines), which
drops new lines on a full queue and warns at most once a minute per target with the count lost since
the previous warning (`Target '<target>' message queue is full (<size>). <n> log line(s) lost since
the last warning.`). Once the queue accepts lines again, the lines lost since the last warning are
reported the same way (`Target '<target>' message queue accepting lines again. <n> log line(s) lost
since the last warning.`), under the same once-a-minute limit. Size it as
`peak EPS × required outage window`: the default tolerates ≈100 s at 20 eps (measured: 33% of a
3-minute outage's events lost).

Files read as `syslog`, `json`, `multi-line` or `snort-full` do not lose lines to a full queue: they
wait in the file until the queue has room (see
[`logcollector.queue_size`](../logcollector/configuration.md#logcollectorqueue_size)), so the
sizing above applies to the inputs that cannot wait (commands, `journald`, macOS unified logging,
the other file formats and `<socket>` targets).

The same queue also overflowed on a read burst, with no outage at all, before files waited. Each
input thread reads everything new in its files once per `logcollector.loop_timeout` (2 s) and
queues it at once, so an input that cannot wait still needs `peak lines/s for the target ×
loop_timeout` of queue. Measured on a macOS agent at about 1,000 lines/s for 7 minutes (about
420,000 lines) on 5.0.0, where every file input dropped on a full queue: the default queue lost
1,511 to 23,621 lines in 7 of 7 runs, `logcollector.queue_size=32768` lost 0 in 3 of 3 runs, and
`logcollector.loop_timeout=1` lost 0 in 2 of 2 runs.

**Overloaded `/stateful`.** A session that outlives `downstream_stateful_response_timeout` is
still applied by the sync server after remoted answered `503`; that `503` carries
`Retry-After` (`downstream_stateful_retry_after`, 20 s) so the agent's re-send lands after it
instead of running the same session twice on the manager. Under sustained overload, shedding is
capacity-driven and roughly
independent of `downstream_stateful_response_timeout`; what the knob bounds is the **latency
tail** (saturated p99 ≈ 0.94 × knob, measured across six values). Keep the default 20 s — it sat
at 3.4× the measured flush p99 under 3× overload — and never set it below 2× your deployment's
flush p99: shedding grows fast below that (17% at 10 s, 50% at 2 s in overload). Raising it past
23 s also breaks invariant 6. When the sync server is what is saturated, add workers
([`wazuh_modules.inventory_sync_server_sync_workers`](../inventory-sync-server/configuration.md#wazuh_modulesinventory_sync_server_sync_workers),
half the cores by default) before you add queue
([`wazuh_modules.inventory_sync_server_sync_queue_bytes`](../inventory-sync-server/configuration.md#wazuh_modulesinventory_sync_server_sync_queue_bytes)):
at 80-agent overload with 4 sync workers, the shipped 64 MiB queue shed 26,946 of 30,527
sessions, while a 256 MiB queue shed nothing and moved p50 from 53 ms to 721 ms — a bigger queue
converts shedding into latency, it does not add capacity.

**Mass upgrades.** Every agent fetching a WPK at once is bounded only by
`remoted.max_parallel_connections`; there is no per-transfer limiter, and a chunked transfer
rearms its write deadline per chunk, so slow readers hold slots for as long as they need. Stage
the rollout instead of raising timeouts.

## 6. Environment decisions

Answer these once per deployment; they decide which of the knobs above you will ever touch.

- **Clock discipline.** Without NTP on both sides, no timeout tuning matters: authentication fails
  first (invariant 7). `remoted.auth.reject.clock_skew` is the metric that says so.
- **Is there a proxy in the path?** If yes, its idle, response and body limits become part of the
  contract (invariant 5), and its retry policy must stay on "never delivered" only — retrying on a
  response is what turns one session into two managers' work.
- **Compression.** The agent compresses request bodies with zstd by default
  (`agent.https_compression_enabled`). If a manager or proxy in the path refuses it, the agent
  takes a `415`, retries the request uncompressed once and disables compression for **all of its
  send paths until it restarts** (the gate is shared and one-way) — self-healing, at the cost of one
  wasted attempt and of the 16:1 wire saving that the slow-link budget above assumes. Decide it once,
  on both sides
  ([`remoted.http_content_encoding_enabled`](configuration.md#remotedhttp_content_encoding_enabled)).
  Responses have their own switch
  ([`remoted.http_response_content_encoding_enabled`](configuration.md#remotedhttp_response_content_encoding_enabled)):
  a `config` download is compressed when the agent offers `zstd`, and each compressed download holds the compressor's memory (up to about 3.7 MiB) from
  `remoted.max_inflight_bytes` for the whole transfer, so a mass configuration refresh spends budget
  as well as bandwidth. A compressor is used only while an agent's byte share stays free (half of the
  budget by default), and the download is served uncompressed otherwise. Requests admitted while
  compressed downloads run share what those downloads leave, so size `remoted.max_inflight_bytes` for
  both. Turning the option off to stop response compression also triggers the agent's `415` latch on
  its next compressed request.
- **Cluster shape.** Internal options are per node. An agent that alternates between nodes is
  throttled independently on each, so its worst-case wazuh-db write rate is one write per window
  **per node**. Set timing options identically on every node, or accept node-dependent behavior.
- **4.x agents in the fleet.** The keepalive throttle governs 5.x agents only; 4.x keepalives are
  written ungated by the legacy path, so a sizing table has to count 5.x agents alone.
- **Capacity vs. timing.** A `503` from the byte budget or the deferred limiter is a capacity
  answer, not a timing one, and raising timeouts makes it worse by holding slots longer. Establish
  which one is binding from the metrics (§8) before touching either.

## 7. Symptom → knob

| Observable | Likely cause | Where to look |
|---|---|---|
| Live agents flap `disconnected` | throttle ≥ ½ disconnection time (invariant 1) | startup warning; `last_keepalive` age vs threshold |
| Duplicate events after engine slowness | invariant 2: a timeout layer aborting after the body was consumed | same-body deliveries at the engine ingress; `/stateless` has no dedup |
| Uploads fail on one link class only, always at the same size | invariant 3: the read deadline, not the agent budget | connection closed with no HTTP status; the agent counts a transport failure |
| A first sync never converges | session too large for the budgets, or the local hand-off failing (§4) | `<Module> synchronization deferred: ...` / `<Module> synchronization failed <n> times in a row` on the agent |
| Integrity check returns `500` forever | the session query page is larger than the indexer accepts | the indexer's `index.max_result_window` against the configured batch size (values above 10000 are already refused at startup, so this means the indexer's window was lowered) |
| `503` with `Retry-After` on `/stateful` | VD feed not ready (CVE content not loaded), indexer contention on the same documents, or remoted stopped waiting for the session (`downstream_stateful_response_timeout`) | content-updater log; the response body; `remoted.forwarder.error.response_timeout` |
| `503` without `Retry-After` | a downstream connect, write or (on any route but `/stateful`) response failure, **or** an in-flight budget shed — indistinguishable to the agent | `remoted.server.budget.*` vs `remoted.forwarder.*`; budget sheds are not in endpoint metrics |
| Every request `401` of class `stale_token` | clock drift past the token window (invariant 7) | `remoted.auth.reject.clock_skew` |
| Agent reports synced but the indexer is missing data | immediate sessions report success while the indexer is unreachable; the queue is not persistent | `Indexer node ... is no longer available` in the manager log |

## 8. Verifying a change

Timing changes are only observable in the [metrics](metrics.md); make the change, then read the
number that has to move.

| Change | Metric that must move | Metric that must **not** |
|---|---|---|
| Any downstream deadline | [`remoted.forwarder.error.response_timeout`](metrics.md#downstream-failures--remotedforwarder) falls | `remoted.forwarder.deferred.rejected.total` must not rise (slots held longer) |
| `http_request_timeout` / thread counts | [`remoted.http.<endpoint>.latency`](metrics.md#request-latency--remotedhttpendpointlatency) p99 vs the cap | `responses.503` |
| Keepalive throttle | the ratio of the [`remoted.control.notify`](metrics.md#control-plane--remotedcontrol) rate to the `remoted.control.wdb.latency` observation rate ≈ the suppression factor | `remoted.control.wdb_error` |
| Capacity limits | `remoted.server.budget.rejected.total` / `remoted.forwarder.deferred.rejected.total` stop moving | endpoint latency p99 |
| Clock window | `remoted.auth.reject.clock_skew` falls to zero | — |

## See Also

- [Configuration](configuration.md#https-agent-server-remoted_module) — every `remoted.*` option,
  with ranges and per-option notes
- [Client configuration](../client/configuration.md#https-connection-timing) — the agent half
- [Metrics](metrics.md) — what to watch after a change
- [HTTPS Agent API](https-events-api.md) — the protocol the timings bound
- [Load balancers](load-balancers/README.md#45-align-the-timeouts) — the proxy's own clocks
