# Metrics

The inventory sync server keeps its runtime statistics (D18) in a `wazuh_metrics` registry
(the shared library at `src/shared_modules/metrics/` — the same one remoted's HTTPS agent
server uses) and serves a JSON dump of the whole registry on **`GET /metrics` over its local
socket**, `queue/sockets/inventory-sync-http.sock`. The route is UDS-local (agents can never reach
it — remoted exposes nothing that forwards to it) and **budget-exempt**: reading metrics never
consumes the `server.budget.*` it reports, so it keeps answering exactly when the byte budget
is under pressure. Do not confuse it with `POST /stats`, which is the *ingest* of agent
statistics reports.

Every metric answers a concrete tuning or triage question. This page is the full catalog:
what each metric means, and — where one exists — the internal option to act on. The
**Tuning** column links into the [configuration reference](configuration.md); *diagnostic*
means there is deliberately no setting behind the number (the fix is elsewhere: the indexer,
the vulnerability-detection module, agent-driven volume, or nothing at all).

## Querying

```bash
curl -s --unix-socket /var/wazuh-manager/queue/sockets/inventory-sync-http.sock http://localhost/metrics
```

The dump is one JSON document: an envelope with the daemon name and a UTC timestamp, plus one
entry per metric, sorted by name (compact on the wire; pretty-printed here):

```json
{
  "name": "inventory_sync_server",
  "timestamp": "2026-08-19T14:41:07Z",
  "metrics": [
    {"name": "sync.bulk.flushes", "type": "counter", "enabled": true, "value": 41,
     "description": "Successful pipeline group-commit flushes", "unit": "count"},
    {"name": "sync.session.duration.bulk", "type": "histogram", "enabled": true, "value": 41,
     "description": "Enqueue-to-response time of bulk sessions", "unit": "microseconds",
     "summary": {"count": 41, "sum": 5150000, "min": 900, "max": 410000,
                 "p50": 98304, "p90": 229376, "p99": 393216}}
  ]
}
```

Reading notes:

- Four `type` strings appear in a real dump: `counter` (cumulative), `gauge_int` (a level the
  workers set — the shard and lane depths), `pull` (a level read at dump time from a live
  component — the `server.*` block), and `histogram` (its `value` is the observation count,
  its `summary` carries bucket-resolution percentiles with ~12.5% relative error, in
  microseconds, clamped into the exact `[min, max]` of the same snapshot).
- **Counters accumulate for the life of the process** and survive the module's internal
  restart retries (the registry is created once and never reset). There is no reset endpoint,
  and no rates in the dump: derive events-per-second by diffing counters between polls (the
  in-repo scraper `tools/devContainer/scripts/monitor.py` does exactly this).
- **The catalog is dynamic**: the `sync.shard.<i>.*` gauges exist once the pipeline is built
  (one pair per worker), and the eleven `server.*` pulls appear only after the transport's
  first successful start. A manager still waiting on its startup gate answers `200` with a
  partial catalog — that is not an error.
- `GET /metrics` itself would answer `503` only if the registry no longer existed, which cannot
  happen while the process runs (the registry is created once and never reset).

## Catalog

### Request outcomes — `sync.requests.total.<code>`

What the `/stateful`, agent-deletion and on-demand scan (`/_internal/vd/scan`) handlers answered,
one counter per contract status: `200`, `400`, `403`, `409`, `500`, `503`, plus an `other`
catch-all. Every handler-sent response is counted exactly once, at the site that sends it (the
endpoint's inline rejection, the pipeline worker, or the VD scan lane). All counters, unit `count`.

**There is no `413` cell**: the contract's `413` (declared bytes over the budget) — like every
transport-level answer (`504`, `400` malformed HTTP, `431`, `503` from the connection cap or
byte budget) — is sent by the shared transport before any handler runs and is **not counted
in this family** (see [Accounting boundaries](#accounting-boundaries)).

| Cell | Meaning | Tuning |
|---|---|---|
| `200` | Session applied (or deletion flushed) | — |
| `400` | Malformed session / bad agent-id header, or an `_internal` body without a usable `agent_id` | diagnostic — producer-side content |
| `403` | Identity rejection: the session's agent id does not match the authenticated one, or its cluster name is not this manager's (the sessions an agent queued before a cluster rename). The manager's WARNING says which | diagnostic |
| `409` | Checksum or feed-offset mismatch (the agent retries with a fresh session), or an on-demand scan refused as `scan_in_progress` | diagnostic |
| `500` | Scan or apply failed server-side (an exhausted version-conflict allowance is not one of these: it answers `503`, see `sync.indexer.conflict.exhausted`; nor is a checksum read the indexer answered `5xx`, see the `503` row) | diagnostic — check the indexer and the logs |
| `503` | Shed, unavailable, or indexer contention: any of the admission gates, a by-query that ran out of its version-conflict allowance, or a checksum (`ModuleCheck`) read the indexer answered `5xx` (no extra counter: it is not a shed, a conflict or a flush failure) | the gate counters below say which: [`…sync_queue_bytes`](configuration.md#wazuh_modulesinventory_sync_server_sync_queue_bytes), [`…vd_scan_queue_slots`](configuration.md#wazuh_modulesinventory_sync_server_vd_scan_queue_slots), [`…max_sessions_per_agent`](configuration.md#wazuh_modulesinventory_sync_server_max_sessions_per_agent); the transport's own gates are counted in [`server.rejected.*`](#transport--server), except the accept-time connection cap, which shows only in the `server.sessions.*` levels |
| `other` | Any status outside the set: the on-demand scan's `404 agent_not_found`, and the `413` of a session over the [metadata budget](configuration.md#wazuh_modulesinventory_sync_server_session_metadata_budget_mb) | diagnostic — anything else here is a bug signal |

### Sync pipeline — `sync.pipeline.*`, `sync.shard.<i>.*`, `sync.session.duration.*`

The sharded ingestion pipeline behind `POST /stateful`: sessions land on
`hash(agentId) % workers`, so per-shard depth/bytes show load skew directly.

| Metric | Type | Unit | Meaning | Tuning |
|---|---|---|---|---|
| `sync.pipeline.shed.total` | counter | count | Enqueue refusals: the pipeline queue **byte** cap was reached (the endpoint answers the 503) | [`…sync_queue_bytes`](configuration.md#wazuh_modulesinventory_sync_server_sync_queue_bytes); drain rate: [`…sync_workers`](configuration.md#wazuh_modulesinventory_sync_server_sync_workers) |
| `sync.agent_busy.total` | counter | count | Sessions refused because their agent already had that many sessions admitted and not yet answered, on the pipeline or the scan lane (the endpoint answers the 503). Rises when agents re-send faster than their sessions are applied | [`…max_sessions_per_agent`](configuration.md#wazuh_modulesinventory_sync_server_max_sessions_per_agent) — but check the indexer and scanner first |
| `sync.shard.<i>.depth` (one per worker) | gauge_int | items | Items queued on shard `i` (sessions **and** deletions ride the same queue) | [`…sync_workers`](configuration.md#wazuh_modulesinventory_sync_server_sync_workers) sets the shard count |
| `sync.shard.<i>.bytes` | gauge_int | bytes | Request payload bytes queued on shard `i` — the sum across shards is the quantity `sync_queue_bytes` caps | [`…sync_queue_bytes`](configuration.md#wazuh_modulesinventory_sync_server_sync_queue_bytes) |
| `sync.session.duration.bulk` | histogram | microseconds | Enqueue-to-response time of bulk sessions, all outcomes (failures included) | [`…sync_workers`](configuration.md#wazuh_modulesinventory_sync_server_sync_workers), [`…indexer_sync_max_bulk_size`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_bulk_size) (batch hold time); bounded by [`…response_timeout`](configuration.md#wazuh_modulesinventory_sync_server_response_timeout) (the transport's 504) |
| `sync.session.duration.immediate` | histogram | microseconds | Same, for immediate (non-batched) sessions — deletions and pre-enqueue rejections are never sampled | [`…sync_workers`](configuration.md#wazuh_modulesinventory_sync_server_sync_workers); for checksum sessions, [`…session_query_batch_size`](configuration.md#wazuh_modulesinventory_sync_server_session_query_batch_size) (fewer, larger search pages mean fewer round trips per verification) |

VD data sessions are routed to the scan lane and land in `vd.lane.time`, never in these two
histograms.

### Group commit — `sync.bulk.*`

A worker flushes its open batch when the accumulated **request payload bytes** reach the
group-commit threshold, or when its queue drains. The threshold
([`…indexer_sync_max_bulk_size`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_bulk_size))
and the connector's own serialized-bulk request cap
([`…indexer_sync_connector_max_bulk_size`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_connector_max_bulk_size))
are separate options against **different** byte measures, so one group commit can produce several
real `_bulk` requests (auto-flushes while staging, `413` splits, retries). `sync.bulk.*` counts the
group commits; `sync.indexer.bulk.*` counts the real requests those commits produced.

| Metric | Type | Unit | Meaning | Tuning |
|---|---|---|---|---|
| `sync.bulk.flushes` | counter | count | **Successful** pipeline group-commit flushes (immediate-session and lane flushes are not counted here) | [`…indexer_sync_max_bulk_size`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_bulk_size) |
| `sync.bulk.bytes.total` | counter | bytes | Request payload bytes (wire FlatBuffer size) of the sessions flushed by group commits — NOT the serialized indexer bytes (that is `sync.bytes.ingested`) | as above |
| `sync.bulk.sessions.total` | counter | count | Sessions answered by group-commit flushes | as above |
| `sync.indexer.bulk.requests` | counter | count | `_bulk` HTTP requests the `inventory` bucket sent (pull, read from the bucket; returns to 0 if the indexer client is rebuilt) | [`…indexer_sync_connector_max_bulk_size`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_connector_max_bulk_size) |
| `sync.indexer.bulk.bytes.total` | counter | bytes | Serialized NDJSON payload bytes those `_bulk` requests carried (pull from the bucket; returns to 0 if the client is rebuilt) | as above |
| `sync.indexer.conflict.retries` | counter | count | By-query version conflicts waited out and retried (delete-by-query and update-by-query alike); a process-wide counter, not tied to the bucket. A conflict that clears on retry no longer fails the flush, so it never reaches `sync.bulk.flush.failures.documents`: this is the only manager-side measure of how often the indexer's refresh boundary is hit by a by-query. The `retry_on_conflict` retries of a bulk `update` item happen inside the indexer and are not counted here; a `409` that survives them is requeued by the client (at most three times) and counted in `indexer_client.bucket.inventory_sync_server.inventory.retries.version_conflict` | [`…indexer_sync_max_retry_duration_seconds`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_duration_seconds) |
| `sync.indexer.conflict.exhausted` | counter | count | By-query operations whose version-conflict allowance ran out, answered `503` with `Retry-After` instead of `500`: a competing writer of the same agent's documents kept conflicting through every re-run. One per failed operation (an immediate session, or a group commit whose deletion by-query failed, which also counts in `sync.bulk.flush.failures.documents`). The usual writer is a duplicate of the same session, re-sent by the agent after remoted stopped waiting for the first copy, so read it next to `remoted.forwarder.error.response_timeout` on the manager | [`…indexer_sync_max_retry_duration_seconds`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_duration_seconds), [`remoted.downstream_stateful_response_timeout`](../remoted/configuration.md#remoteddownstream_stateful_response_timeout) |
| `sync.bulk.flush.failures.documents` | counter | count | **Failed sessions** (counted per failed session, not per flush) whose failure was that the indexer rejected documents or a by-query's conflict allowance ran out; the answer is `500`, or `503` for the conflict (see [failure causes](architecture.md#failure-causes-and-http-answers)) | — |
| `sync.bulk.flush.failures.exhausted` | counter | count | Failed sessions (per session) whose retry budget ran out (`RetryExhausted`), including an upsert whose `409` survived its three client requeues (see `…inventory.retries.version_conflict`); answered `503` | [`…indexer_sync_max_retry_attempts`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_attempts), [`…indexer_sync_max_retry_duration_seconds`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_duration_seconds) |
| `sync.bulk.flush.failures.unavailable` | counter | count | Failed sessions (per session) in the transient `503` class other than an exhausted retry budget: indexer unavailable, throttled, queue full, cancelled, shutdown, deadline expired | [`…indexer_sync_max_retry_duration_seconds`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_duration_seconds) |
| `sync.bulk.flush.failures.other` | counter | count | Failed sessions (per session) for any other reason; answered `500` | — |
| `sync.bulk.sessions.failed` | counter | count | Sessions answered `500`/`503` because their own operations failed. A failure no longer fails the whole batch: healthy sessions of the same group commit are answered `200`. Compare against `sync.bulk.sessions.total` | — |

### Indexer client buckets — `indexer_client.bucket.inventory_sync_server.<bucket>.*`

The module publishes, by pull, the 53 metrics of each of its two buckets next to its own, under the
bucket name sanitized for a metric name (`-` becomes `_`, `src/shared_modules/indexer_client/src/metrics.cpp`):

| Prefix | Bucket | What travels in it |
|---|---|---|
| `indexer_client.bucket.inventory_sync_server.inventory.*` | `inventory` | `/stateful` ingestion, the VD scan lane and the queries |
| `indexer_client.bucket.inventory_sync_server.agent_state.*` | `agent-state` | `POST /stats`, `POST /config` and the by-id deletes of an agent deletion |

Both carry the same families (names, types and meaning are the library's catalog:
`src/shared_modules/indexer_client/README.md` section "Metrics"); they are not copied here, and they
return to 0 if the `Client` is rebuilt. On `agent_state`, look at `rejected.<cause>` and `quota_bytes`
when `/stats` or `/config` answer `503`: the bucket refuses new work when its quota is full
(see [`…indexer_async_max_queue_bytes`](configuration.md#wazuh_modulesinventory_sync_server_indexer_async_max_queue_bytes)).

`…inventory.preserving_fallbacks` counts the upserts the bucket admitted as a plain `index` because their scripted
form did not fit `indexer_sync_connector_max_bulk_size` (tuning:
[`…indexer_sync_connector_max_bulk_size`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_connector_max_bulk_size)).
The counter moves once per admission, even if the write is later cancelled or fails; a rate-limited `WARN` reports the
admissions since the previous one. Once applied, that write removes the stored `wazuh.case`: the document sent
never carries one. A versioned
upsert never falls back: when it does not fit it is refused. `…agent_state.preserving_fallbacks` is published too and stays 0
because `agent-state` writes are plain.

### Indexer client runtime — `indexer_client.{runtime,node,query,pit}.*`

The process's indexer client runtime is shared by every consumer in `wazuh-manager-modulesd`
(this module, the vulnerability scanner and its feed), so its metrics are published **once per
process, here only** — the vulnerability scanner's `/metrics` publishes its own bucket and nothing
of these. They are read by pull from the runtime's snapshot, not from this module's `Client`: they
are there, with real values, whether or not the module's `Client` is alive, and they do not return
to 0 when the `Client` is rebuilt (the query and PIT counters are process-wide and never reset).

| Prefix | What it counts |
|---|---|
| `indexer_client.runtime.*` | Threads, clients, the global queue charge against `global_quota_bytes`, usage errors |
| `indexer_client.node.<i>.*` | One family per configured indexer host, `<i>` = its position in `<indexer><hosts>` (state, window, throttling, failures, latency) |
| `indexer_client.query.*` | Every query of the process (searches, by-query calls, PIT pages): attempts, failovers, throttles, `conflict_retries`, response bytes in flight |
| `indexer_client.pit.*` | Point-in-time contexts: open, reserved, created, deletes pending/confirmed/expired |

The names, types and meaning are the library's catalog (`src/shared_modules/indexer_client/README.md`
section "Metrics"). The node families are registered once, from the hosts the runtime started with.
The vulnerability scanner's reads — its own scans' searches and the content feed's — have no bucket
of their own: they show up here, in `indexer_client.query.*` and `indexer_client.pit.*`. Tuning:
the [`wazuh_modules.indexer_client_*`](configuration.md#the-wazuh_modulesindexer_client_-family)
family; otherwise diagnostic. `sync.indexer.conflict.retries` is `indexer_client.query.conflict_retries`
under this module's own name.

### Post-deletion sweep — `sync.agent_delete.sweep.*`

After an agent deletion succeeds, the module notes the agent and, once the sweep window has passed,
removes from `wazuh-agent-config` and `wazuh-agent-stats` what a late write may have left behind
(see [the sweep](architecture.md#the-post-deletion-sweep)). All counters, cumulative for the process.
`residual` counts documents; the others count passes, chunks or agents.

| Metric | Type | Unit | Meaning | Tuning |
|---|---|---|---|---|
| `sync.agent_delete.sweep.runs` | counter | count | Sweep passes that had at least one agent due | the window is `indexer_client_request_timeout_ms + 5 s`: [`…request_timeout_ms`](configuration.md#the-wazuh_modulesindexer_client_-family) |
| `sync.agent_delete.sweep.failures` | counter | count | Delete-by-query chunks of a pass that failed (the agents of a failed chunk are retried once on the next pass) | diagnostic — check the indexer and the logs |
| `sync.agent_delete.sweep.residual` | counter | documents | Documents the sweeps found and deleted: the late write the deletion could not order behind. Non-zero is the sweep doing its job | diagnostic |
| `sync.agent_delete.sweep.dropped` | counter | count | Agents abandoned without being swept: pending when the module stopped, or in a chunk that failed twice | diagnostic — the sweep is best effort and does not guarantee zero residue |
| `sync.agent_delete.sweep.forgotten` | counter | count | Agents withdrawn from the sweep because the module accepted a `/stats` or `/config` write for their id while the sweep was pending: the id was enrolled again, and the sweep would have deleted the new agent's documents | diagnostic — non-zero means agent ids are reused shortly after their deletion |

### Documents — `sync.docs.*`, `sync.bytes.ingested`

Volume actually staged toward the indexer. **Purely diagnostic** (agent-driven volume plus a
fixed allowlist policy — no knob).

| Metric | Type | Unit | Meaning |
|---|---|---|---|
| `sync.docs.indexed` | counter | count | Documents staged into bulk operations — upserts **and** deletes; the by-query paths (cleans, whole-agent deletion, metadata/group updates) count no documents |
| `sync.docs.skipped` | counter | count | Documents dropped by the per-document policy (bulk path only). The log carries one WARN for the first document of each kind in a session, with any index name escaped (`\xNN` for bytes outside printable ASCII) and cut at 64 bytes, then one `Skipped <n> more bulk entries of agent <id> in this session, for the reasons logged above.` line; this counter holds the exact number. The kinds: an index outside the `wazuh-states-*` allowlist, a write to `wazuh-states-vulnerabilities`, a missing `id` or upsert `data`, an `_id` over 512 bytes, or upsert `data` that is not a JSON object, nests deeper than 256 levels, has a dotted member name that would expand into `wazuh.*` or cannot be serialized |
| `sync.bytes.ingested` | counter | bytes | Serialized document bytes staged for indexing (upserts only; counted at staging, so a later flush failure does not roll it back) |

### Annotations kept across a clean — `sync.case_stash.*`

Before a clean deletes an index, the manager reads the `wazuh.case` annotation of the agent's documents in it into
an in-memory stash, bounded in bytes and time. The counters say how many of those reads did not keep every
annotation; the gauges are the stash's own levels, set after every clean, every agent deletion and every staged
session that evicted expired annotations. The three
`restores.*` counters follow what happens to a kept annotation when the agent resends its document. Only these results
settle an entry (count it and drop the kept copy): created ⇒ applied; updated or noop ⇒ settled; a refusal for size,
or a `400` in which the indexer names a field of the annotation as the one it refuses ⇒ skipped. Any other failed
result, and an unread one, counts nothing and leaves the entry kept until a later result or its expiry. The gauges are
samples, so annotations consumed by restores still show in them until the next of those refreshes.

| Metric | Type | Unit | Meaning | Tuning |
|---|---|---|---|---|
| `sync.case_stash.captures.failed` | counter | count | Reads that failed: the indexer denied or could not serve them, or the read failed locally (an exception while reading or keeping a value). The clean fails before deleting that index and the agent sends it again | diagnostic — check the indexer and the logs |
| `sync.case_stash.captures.incomplete.time` | counter | count | Reads cut by their deadline (half of the clean's budget); the index's delete is then attempted (it may still fail), and the later indices of that clean are not read | [`…indexer_sync_max_retry_duration_seconds`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_duration_seconds) (sets the clean's budget) |
| `sync.case_stash.captures.incomplete.cursor` | counter | count | Reads that met a document they could not use, or a page that cannot prove it was the last one; the index's delete is then attempted | diagnostic |
| `sync.case_stash.captures.incomplete.cap` | counter | count | Reads stopped because the stash was full; the index's delete is then attempted, and the later indices of that clean are not read | diagnostic — the stash's byte cap is not configurable |
| `sync.case_stash.captures.incomplete.size` | counter | count | Reads with a page over the indexer client's response cap; the index's delete is then attempted | [`indexer_client` `max_response_bytes`](../indexer_client/configuration.md) |
| `sync.case_stash.captures.incomplete.rejected` | counter | count | Reads the indexer refused as malformed (`400`, `405`); the index's delete is then attempted | diagnostic — a bug signal |
| `sync.case_stash.captures.skipped` | counter | count | Indices whose read a clean skipped: after a read cut by time or a full stash, or once the read deadline had passed. Their delete is still attempted, and may fail | [`…indexer_sync_max_retry_duration_seconds`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_duration_seconds) |
| `sync.case_stash.entries.oversize` | counter | count | Annotations over the per-entry cap (64 KiB), not kept | diagnostic |
| `sync.case_stash.capture.duration` | histogram | microseconds | Time one clean spent in read work, failed attempts included; one sample per clean that tried to read at least one index. The reads stop issuing requests at half of the clean's budget, but the sample can pass that cutoff by the processing of the reply already in hand | [`…indexer_sync_max_retry_duration_seconds`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_duration_seconds) (sets the clean's budget) |
| `sync.case_stash.entries` | gauge_int | entries | Annotations the stash holds, the expired ones included until a clean or a staged inventory session evicts them. A sample: published by a clean, an agent deletion or a session that evicted something, so an annotation a restore consumed shows at the next of those | diagnostic |
| `sync.case_stash.bytes` | gauge_int | bytes | Bytes charged to the stash, kept and still being read: for each annotation its value, its agent id, index name and `_id`, plus 256 bytes for the entry. A sample, published when `sync.case_stash.entries` is | diagnostic — the cap (64 MiB) is not configurable |
| `sync.case_stash.expired` | gauge_int | entries | Annotations evicted unused after their expiry, counted when they are evicted (at the next clean or staged session, which can be later than the expiry) since the stash was created; the module keeps one stash across its own stop and start. A sample, published when `sync.case_stash.entries` is | diagnostic |
| `sync.case_stash.restores.applied` | counter | count | Upserts carrying a kept annotation whose result was `created`: the document was created with it, and the kept copy is dropped | diagnostic |
| `sync.case_stash.restores.settled` | counter | count | Upserts carrying a kept annotation whose result was `updated` or `noop`: the document was present and keeps what it has, and the kept copy is dropped | diagnostic |
| `sync.case_stash.restores.skipped` | counter | count | Kept annotations given up, and dropped: the upsert did not fit the bulk limit with its annotation and was retried without it (that retry can still be refused), the indexer refused the upsert for size (`413`), or the indexer refused it with a `400` that names a field of `wazuh.case` as the one it cannot parse or does not define. A rate-limited WARN, at most one per minute per worker, gives the number since the previous line and the first index and `_id` | [`…indexer_sync_connector_max_bulk_size`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_connector_max_bulk_size) |

### Vulnerability-detection lane — `vd.*`

VD data sessions take a dedicated lane: their inventory is indexed first, then the feed and
`feed_offset` are checked and the scan runs; only a scan that returned (or a legitimate skip)
answers 200. On-demand scans (`POST /_internal/vd/scan`) ride the same lane, so they share its queue,
its capacity counter and the scan counters. The scan itself is the vulnerability-scanner
module's work — its duration and verdicts are diagnostic **from this module's side**.

| Metric | Type | Unit | Meaning | Tuning |
|---|---|---|---|---|
| `vd.lane.depth` | gauge_int | items | VD sessions and on-demand scan requests queued in the lane | [`…vd_workers`](configuration.md#wazuh_modulesinventory_sync_server_vd_workers) (drain), [`…vd_scan_queue_slots`](configuration.md#wazuh_modulesinventory_sync_server_vd_scan_queue_slots) (cap) |
| `vd.capacity.503.total` | counter | count | VD sessions and on-demand scans refused because the scan queue was full (the endpoint answers the 503). **Not** `remoted.scanvd.queue_full`, which remoted raises for the agent-initiated `POST /scan/vd` path on a different socket ([remoted metrics](../remoted/metrics.md#vd-scan-admission--remotedscanvd)) | [`…vd_scan_queue_slots`](configuration.md#wazuh_modulesinventory_sync_server_vd_scan_queue_slots) |
| `vd.lane.time` | histogram | microseconds | Enqueue-to-response time of VD data sessions, **all outcomes** (including the feed-not-ready 503 and offset-mismatch 409). On-demand scans are not sampled | [`…vd_workers`](configuration.md#wazuh_modulesinventory_sync_server_vd_workers); bounded by [`…response_timeout`](configuration.md#wazuh_modulesinventory_sync_server_response_timeout) |
| `vd.retry_after.total` | counter | count | 503s carrying a `Retry-After` header: the CVE feed was not ready, or the scanner is enabled here but still starting up (counted by the lane: a session's feed check after its inventory is indexed, an on-demand scan's feed check) | [`…vd_feed_retry_after_seconds`](configuration.md#wazuh_modulesinventory_sync_server_vd_feed_retry_after_seconds) sets the header **value** only — the *rate* is driven by the CVE-feed download state and the scanner's own startup time, which this module does not configure |
| `vd.offset_mismatch.total` | counter | count | VD data sessions rejected (409) for a stale or ahead-of-node feed offset | diagnostic — offsets realign as feeds settle |
| `vd.scan.duration` | histogram | microseconds | Time inside the vulnerability scanner, session and on-demand scans alike (success and failure both sampled) | diagnostic — owned by the vulnerability-scanner module |
| `vd.scans.ok` | counter | count | Scans completed | diagnostic |
| `vd.scans.failed` | counter | count | Failed session and on-demand scans; answered 500, or 503 when the indexer is unreachable. Inventory already stored is retained. | diagnostic |
| `vd.scans.skipped` | counter | count | Scans skipped because this node runs no scanner; a session's inventory is indexed anyway, an on-demand scan is answered 503 | diagnostic |

### Transport — `server.*`

The shared UDS transport's own backpressure state, published as pull metrics (read at dump time).
The `server.sessions.*` and `server.budget.*` families are levels; the `server.rejected.*` family
is cumulative since start, one counter per transport-side 503 gate. That family is the only
attributable record of a shed: the answer comes from the transport rather than from a handler, so
nothing shed here ever reaches `sync.requests.total.*`, and the throttled WARN in the log reports
only the occurrences of its own window. A throttled line is a floor, not a census: it reports only
what is pending when it is emitted, so a burst that starts and ends inside one window is reported
as `1` and the rest is never printed. Where a cumulative counter exists it is the figure to trust.
Three of the four are decided before any route runs;
`server.rejected.no_response` is the exception, counted after a handler returned without answering.

| Metric | Type | Unit | Meaning | Tuning |
|---|---|---|---|---|
| `server.budget.available.bytes` | pull | bytes | Bytes the in-flight payload budget can still admit (`0` also reads while the server is quiesced; an unlimited budget reads as a huge number, not "unlimited") | [`…max_inflight_bytes`](configuration.md#wazuh_modulesinventory_sync_server_max_inflight_bytes) |
| `server.budget.inflight.bytes` | pull | bytes | Bytes currently reserved by admitted requests | as above; per-request size: [`…max_body_size`](configuration.md#wazuh_modulesinventory_sync_server_max_body_size) |
| `server.budget.inflight.requests` | pull | requests | Requests currently holding a budget reservation | as above |
| `server.sessions.live` | pull | connections | Open transport connections, deferred replies included — a **superset**: the three per-class counts below exclude connections still reading their head, so they need not sum to this | [`…max_parallel_connections`](configuration.md#wazuh_modulesinventory_sync_server_max_parallel_connections) |
| `server.sessions.data` | pull | connections | Sessions on data-class routes (`/stateful`, `/stats`, `/config`) | effective cap = `max_parallel_connections` − [`…reserved_control_connections`](configuration.md#wazuh_modulesinventory_sync_server_reserved_control_connections) |
| `server.sessions.control` | pull | connections | Sessions on control-class routes (`/_internal/agents/delete`, `/_internal/vd/scan`) | [`…control_max_sessions`](configuration.md#wazuh_modulesinventory_sync_server_control_max_sessions) |
| `server.sessions.liveness` | pull | connections | Sessions on liveness-class routes (`GET /`, `GET /metrics`) | diagnostic — the liveness cap is fixed in the shared transport |
| `server.rejected.budget` | pull | requests | Requests answered `503` because the in-flight byte budget could not admit them | [`…max_inflight_bytes`](configuration.md#wazuh_modulesinventory_sync_server_max_inflight_bytes) |
| `server.rejected.session_cap` | pull | requests | Requests answered `503` because their class session cap was reached | the class caps above |
| `server.rejected.shutdown` | pull | requests | Requests answered `503` because the server was already stopping | expected during a stop, not a capacity signal |
| `server.rejected.no_response` | pull | requests | Requests answered `503` because their handler returned without answering | a handler bug; any non-zero value is worth a look |

## Accounting boundaries

These rules say what sums to what — read them before comparing families:

- **Handler-sent responses only.** `sync.requests.total.*` counts what the `/stateful`,
  deletion and on-demand scan handlers (endpoint, pipeline, scan lane) answered. Responses the shared transport
  sends on its own never reach it. Four of them are counted separately, as
  [`server.rejected.*`](#transport--server): the byte-budget shed, the class session cap, the
  shutdown answer and the handler that returned without answering. The rest appear in **no
  counter**: `413` declared-bytes-over-budget, the accept-time connection cap, `504` response
  timeout and malformed-HTTP `400`/`431`.
- **Shed counters are cause counters.** `sync.pipeline.shed.total`, `vd.capacity.503.total` and
  `sync.agent_busy.total` count the *refusal decision*; the corresponding `503` response is
  counted once by the endpoint. So `sync.requests.total.503 ≥ shed + capacity + agent_busy` (the
  remainder is availability-gate and shutdown 503s).
- **VD data sessions live in the lane's numbers**: their durations are `vd.lane.time`, never
  `sync.session.duration.*`; their documents still count in `sync.docs.*`.
- `/stats`, `/config`, `GET /` and `GET /metrics` have no counters of their own (only the
  `/stateful` + `_internal` plane is instrumented per-response).
- No rates in the dump: derive them externally by diffing counters per interval.

## See Also

- [Configuration](configuration.md#internal-options) — every
  `wazuh_modules.inventory_sync_server_*` option linked from the Tuning columns above
- [Architecture — Statistics](architecture.md#statistics-get-metrics) — where each metric sits
  in the pipeline narrative
- [API Reference — GET /metrics](api-reference.md#get-metrics) — the route contract
- [Remoted — Metrics](../remoted/metrics.md) — the other side of the same request:
  `remoted.http.stateful.responses.*` counts what the agent got, `sync.requests.total.*`
  counts what this module answered remoted
- Developer-level detail (where each metric is counted, the null-object pattern, invariants):
  `src/wazuh_modules/inventory_sync_server/README.md`, section *Statistics (D18)* (in-repo,
  outside this book)
