# Inventory Sync Server API Reference

All routes are served over a Unix domain socket at `queue/sockets/inventory-sync-http.sock`, relative to the
installation directory. There is no TCP listener.

Agent traffic (`/stateful`, `/stats`, `/config`) arrives through [Remoted](../remoted/README.md),
which authenticates the agent and forwards the request. The two `_internal` routes below are not agent
traffic: they are a manager-internal contract, called only by the Task Manager's dispatcher, and carry
no compatibility promise.
Requests are HTTP/1.1, `Content-Length` delimited, one request per connection (`Connection: close`);
chunked transfer encoding is rejected.

## Routes

| Method | Path | Success | Notes |
|---|---|---|---|
| `GET` | `/` | `200` | Liveness probe, answers `{"status":"ok","module":"inventory_sync_server"}`. Exempt from the in-flight byte budget, so it keeps answering under memory pressure. |
| `GET` | `/metrics` | `200` | The module's runtime statistics as JSON (see [`GET /metrics`](#get-metrics) below). Budget-exempt, like the probe. |
| `POST` | `/stateful` | `200` | One whole synchronization session (FlatBuffers `Message{FullSession}`). `200` `{"status":"ok"}` means applied AND flushed to the indexer (and scanned, for VD sessions); `{"status":"ok","noop":true}` means everything was filtered. Other statuses: `400` invalid session, `403` identity mismatch, `409` `{"status":"checksum_mismatch"}` for a `ModuleCheck` session (the agent repeats the check and full-resyncs once the mismatch is confirmed) OR `{"error":"version_mismatch","current_version":N}` for a VDFirst/VDSync session whose `feed_offset` doesn't match this node's current VD feed offset (the agent retries with `current_version`; see [vulnerability-scanner's architecture.md](../vulnerability-scanner/architecture.md#feed-update-rescan-scanvd--rescandisconnectedagents)), `413` the session declares more bytes than the total budget, `500` failed: the indexer rejected items of the batch (other items of it may be stored) or a vulnerability scan failed (the session's inventory is indexed), so the session is not confirmed and must be sent again, `503` not ready / no capacity / indexer contention — with a `Retry-After` header when the CVE feed is still downloading (a VD session's inventory is indexed first), when the scanner is enabled here but still starting up, or when a by-query ran out of its version-conflict allowance against a competing writer. A `ModuleCheck` session whose read the indexer answered `5xx` is also `503`, with the generic body and no `Retry-After` (never `409`). |
| `POST` | `/_internal/agents/delete` | `200` | Deletes every document of the agent named in the body (`{"agent_id":"7"}`), in two halves: `wazuh-states-*` by delete-by-query (this cluster's scope, deferred to the agent's worker shard so it orders after that agent's in-flight sessions), and the `wazuh-agent-config` / `wazuh-agent-stats` documents by document id on the ordered `agent-state` bucket that writes them, both on the agent's worker shard. `200` `{"status":"ok"}` means both halves have run and resolved. Two documented windows can still leave a document behind — see [Whole-agent deletion semantics](#whole-agent-deletion-semantics). Manager-internal and UDS-local: the only caller is the Task Manager's dispatcher. `400` malformed body or no usable `agent_id`, `503` indexer unavailable, the pipeline queue is full, or the module is stopping; `503` `{"error":"indexer contention","code":503,"reason":"version_conflicts"}` with `Retry-After` when the by-query half ran out of its version-conflict allowance against a competing writer (counted in `sync.indexer.conflict.exhausted`; the caller retries after the delay). |
| `POST` | `/_internal/vd/scan` | `200` | On-demand vulnerability rescan of the agent named in the body (`{"agent_id":"7"}`), executed on the VD scan lane. `200` `{"status":"ok"}` means the scan RAN. Manager-internal and UDS-local: the only caller is the Task Manager's dispatcher. `400` malformed body or no usable `agent_id`, `409` `scan_in_progress` when that agent already has a scan in flight, `404` `agent_not_found`, `500` the scan failed, `503` scan capacity exhausted, no healthy indexer host, the feed is still loading (with `Retry-After`), the scanner is not ready, this node runs no vulnerability scanner, or the module is stopping. See [On-demand vulnerability scans](#on-demand-vulnerability-scans). |
| `POST` | `/stats` | `200` | Indexes the agent's statistics report into `wazuh-agent-stats` (see [`POST /stats`](#post-stats) below). Answers `{}`, which means accepted for indexing, not stored: see [what a `200` promises](#what-a-stats-or-config-200-promises). |
| `POST` | `/config` | `200` | Indexes the agent's reported configuration into `wazuh-agent-config` (see [Indexing `/config`](#indexing-config) below). Answers `{}`, with the same acceptance semantics as `/stats`: see [what a `200` promises](#what-a-stats-or-config-200-promises). |

The stats and config endpoints take the agent's `modules`-keyed report, move it under their own
subtree, and index one document per agent.

### `POST /stats`

The agent reports every module it can collect statistics from in one push, keyed by module:

```json
{
  "modules": {
    "agent":        {"status": "connected", "last_keepalive": "2026-08-02T10:06:50Z",
                     "messages": {"count": 602},
                     "tasks": {"dispatched": {"total": 4}, "discarded_duplicate": {"total": 0},
                               "failed": {"total": 0}}},
    "logcollector": {"global": {"files": []}, "interval": {"files": []}}
  },
  "agent": {
    "groups": ["default", "linux"],
    "host": {"architecture": "x86_64", "hostname": "web-01",
             "os": {"name": "Ubuntu", "platform": "ubuntu", "type": "linux", "version": "24.04"}}
  }
}
```

The module moves `modules` under `wazuh.agent.statistics`, adds the envelope below, and indexes one
document into `wazuh-agent-stats` whose **document id is the agent id**, so every push replaces the
agent's previous report:

```json,fragment
{
  "state": {"modified_at": "2026-08-02T10:07:12.431Z", "document_version": 1},
  "wazuh": {
    "schema": {"version": "1.0"},
    "cluster": {"name": "wazuh"},
    "agent": {"id": "001", "groups": ["default", "linux"], "host": {…},
              "statistics": {"agent": {…}, "logcollector": {…}}}
  }
}
```

Two details worth knowing:

- The document is built from scratch, so an `agent_id` or `cluster` the agent writes at the root of its
  own report is dropped rather than indexed next to the authoritative `wazuh.agent.id`. Only the
  agent's groups and host are taken from the root `agent` object: see
  [Agent-supplied metadata](#agent-supplied-metadata-stats-and-config).
- The report is stored as it arrives. The module renames no metric and reshapes no module body, so the
  field names in the index are the ones the agent emits, and a metric the agent adds needs no change
  here, nor in the index template. This is by design, and it means the module does not restrict which
  module names or keys an agent reports, only their number, length and depth
  (see [Field bounds](#field-bounds-stats-and-config)): `wazuh-agent-stats` is mapped `dynamic: strict_allow_templates`, so a
  module or metric it does not declare under `statistics` is mapped by a dynamic template from the type
  of its first value. A metric whose type later changes makes the indexer reject the whole document,
  and the previous one stays; the write is fire-and-forget, so the agent is still answered `200`,
  and the indexer connector logs the rejection as one escaped, size-capped WARNING that names the
  document without quoting it
  (`Error indexing document (type mapper_parsing_exception - reason: '…') - index: 'wazuh-agent-stats', id: '…', document size: … bytes`).
  Every key mapped this way counts against the index's field limit, which all agents share: once it is
  reached, a document that brings one more new key is rejected the same way. The same holds for
  `/config` and `wazuh-agent-config`.

`400` when the body is not a JSON object, when `modules` is missing, is not an object, is empty, or
holds a module whose body is not an object. The empty case is a rejection on purpose: indexing a
report with no statistics would replace the agent's last good one.

Both `/stats` and `/config` also answer `400` to a body that nests objects and arrays more than **256**
levels deep, counting the root as level 1. This check runs on the raw bytes before parsing, so such a
body never reaches the indexer. It protects modulesd: the JSON serializer recurses once per level, and a
deep enough report would overflow the stack and crash the process. A report under the limit can still
fail the indexer's own `index.mapping.depth.limit`, which is much lower.

### Field bounds (`/stats` and `/config`)

The member names below `modules` become fields of an index that holds every agent's report under one
mapping, so both routes check them before accepting a report. A report outside these bounds is
answered `400` and nothing is written:

| Bound | Limit | `error` |
|---|---|---|
| Distinct fields below `modules`, objects included | 1000 | `Report names more fields than the allowed limit` |
| Levels of member names below `modules` (the module name is level 1) | 16 | `Report nests its fields deeper than the allowed limit` |
| Bytes in one member name, dots included | 255 | `Report holds a member name longer than the allowed limit` |
| Control characters in a member name (a byte below `0x20`, or `0x7F`) | none | `Report holds a member name with a control character` |
| Empty member name | none | `Report holds an empty member name` |
| Empty dotted segment in a member name (`a..b`, `.a`, `a.`) | none | `Report holds a member name with an empty dotted segment` |

A field is a path of member names, counted the way the indexer maps it: a name is split at each `.`
(`{"a.b": 1}` and `{"a": {"b": 1}}` are the same field, and both count `a` and `a.b`), an array adds no
level, and the elements of an array share the fields of the member that holds it, so a list of a
thousand entries with the same five members names five fields. The first two limits are the index's
own (`index.mapping.total_fields.limit` and `index.mapping.depth.limit` less the levels `modules` is
mounted at): a report beyond them could not be stored whole whatever the mapping already held. The limits are
fixed; the reports the agent's modules build stay well inside them.

The bounds are per report. They do not reserve room in the mapping: the fields the index template
declares and every field any agent has added count against the same limit, so a report inside the
bounds — one naming close to 1000 new fields always — can still be accepted with `200` and then refused
by the indexer, as described under [`POST /stats`](#post-stats).

Through remoted the agent does not see which bound a report broke: remoted answers every refusal of
this server with one fixed body (`Invalid stats document` / `Invalid config document`). The `error`
values above are this server's own answer on its socket.

## Request headers

| Header | Required | Meaning |
|---|---|---|
| `X-Wazuh-Agent-Id` | Yes for `/stateful`, `/stats` and `/config` | The agent identity remoted authenticated. Missing or empty is answered `400` on all three. It must be a canonical agent id — decimal digits that fit a 32-bit unsigned value, zero-padded to at least three characters (`001`, `1000`), the only form remoted forwards — or the answer is `400`. The value is compared as received: trailing whitespace is not trimmed, so `001 ` is `400` too. On `/stateful` the session's claimed `Start.agentid` must be that same string: another spelling of the same number (`1`, `0001`) is `400`, another agent's id is `403`. All three routes use it verbatim as `wazuh.agent.id`; `/stats` and `/config` also use it as the document `_id`, and `/stateful` as the middle segment of `{cluster}_{agent}_{id}`. **Ignored by both `_internal` routes**, which read their target from the body — their caller sends no headers of its own. |
| `Content-Type` | No | Recorded, not interpreted. |

## Enrichment (`/stats` and `/config`)

For `/stats` and `/config`, the module writes the identity and the time itself. Every one of these is
authoritative and replaces whatever the agent sent:

| JSON pointer | Source |
|---|---|
| `/wazuh/agent/id` | The authenticated `X-Wazuh-Agent-Id` header |
| `/wazuh/cluster/name` | `<cluster><name>` in the manager configuration |
| `/state/modified_at` | The manager's clock, ISO 8601 with milliseconds, UTC |
| `/state/document_version` | Constant (`1`). Versions the stored layout, not the report |
| `/wazuh/schema/version` | Constant, and a **string** (`"1.0"`, a keyword), the same value on both indices |

Both write `state.modified_at` rather than `@timestamp` because their indices follow the schema's
stateful convention: a stable document id, replaced in place, with no time series behind it.

## Agent-supplied metadata (`/stats` and `/config`)

The agent's groups and host come from the report's root `agent` object, the same block its
`/stateless` header carries, and are written with the same shape as in the `wazuh-states-*` indices.
Only these fields are copied; the agent's `id`, `name`, `version`, `host.ip` and anything else in the
block are not:

| JSON pointer | Source | Accepted when |
|---|---|---|
| `/wazuh/agent/groups` | `agent.groups` | An array of at most 128 strings of up to 255 bytes each |
| `/wazuh/agent/host/architecture` | `agent.host.architecture` | A string of up to 255 bytes |
| `/wazuh/agent/host/hostname` | `agent.host.hostname` | Same |
| `/wazuh/agent/host/os/name` | `agent.host.os.name` | Same |
| `/wazuh/agent/host/os/platform` | `agent.host.os.platform` | Same |
| `/wazuh/agent/host/os/type` | `agent.host.os.type` | Same |
| `/wazuh/agent/host/os/version` | `agent.host.os.version` | Same |

When `agent` is an object, all of them are written: a missing host string is stored as `""` and missing
groups as `[]`. A value that is not accepted is stored the same way, and a single bad group empties the
whole list rather than storing a partial membership. Bad metadata never turns the report into a `400`:
the agent resends the same values every cycle, so a rejection would stop its reports for as long as
they stay bad. Those cases are logged at debug level, throttled.

A report without an `agent` object (an agent that predates these fields) is indexed without
`groups` or `host`.

A cluster name containing bytes that are not valid UTF-8 is sanitized once at startup, with a warning,
rather than being allowed to break the serialization of every request.

## Indexing `/config`

Like `/stats`, the body is a `modules`-keyed object -- `{"modules": {"<module>": <config>, ...}}`,
one entry per agent module (e.g. `fim`, `logcollector`). A module is unique per report by construction
(object keys cannot repeat). Each module's `config` must be a JSON object (anything else is `400`), but
its fields are never validated against a schema here, only against the
[field bounds](#field-bounds-stats-and-config) -- it is copied through as is into
`configuration.content`; per-module field typing lives entirely in the `wazuh-agent-config` index
mapping. An empty `modules` object is rejected, for the same reason `/stats` rejects an empty report.

The result is indexed under the agent id as `_id`, via a plain upsert -- each report replaces the
previous one for that agent in full, there is no delete step:

```json,fragment
{
  "state": { "modified_at": "<manager clock, ISO 8601 UTC>", "document_version": 1 },
  "wazuh": {
    "schema": { "version": "1.0" },
    "agent": { "id": "<authenticated X-Wazuh-Agent-Id>",
               "groups": [...], "host": {...},
               "configuration": { "modules": ["fim", "logcollector", ...],
                                  "content": { "fim": {...}, "logcollector": {...}, ... } } },
    "cluster": { "name": "<cluster><name>" }
  }
}
```

`modules` is derived from `content`'s keys (never collected separately), so the two can never drift
apart. `wazuh.agent.id` and `wazuh.cluster.*` are authoritative and always overwrite anything the
agent's payload might claim; there is no per-request source for the cluster identity, it is this
manager's own configuration read once at registration time.

A `POST /config` that fails indexer-availability validation (see status codes below) never reaches the
write path; a request that passes validation but whose serialization later fails (a string inside
a module's configuration that is not valid UTF-8, which is only detected when the document is
serialized) is answered `400` rather than crashing the handler. `/stats` behaves the same way.

## What a `/stats` or `/config` `200` promises

Accepted for indexing, not stored. Both routes refuse the request when no indexer node is usable and
then `post` the document to the module's `agent-state` bucket of `indexer_client`, which queues it and
answers `{}` without waiting for the write. Consequences:

- **A refusal is a `503`.** When the bucket's quota is full (`max_queue_bytes`), or the module is
  closing, the write is refused and the agent gets `503`, logged once per window with the cause.
  Previously the asynchronous connector dropped such a report silently and still answered `200`.
- **The queue is in memory.** An accepted report that is still queued when the module stops is dropped
  (counted in the shutdown's DEBUG summary). The agent's next push replaces it.
- **The availability gate is a cached verdict.** It reads the client's last node health, refreshed by
  its probes, so a `200` can rest on a probe a few seconds old.

This is the opposite of the `/stateful` contract, whose `200` means applied AND flushed (see
[The `/stateful` session semantics](#the-stateful-session-semantics)). The asymmetry is deliberate:
`/stats` and `/config` carry a periodic report that the next push replaces, so buffering them keeps
the agent's request short, while a synchronization session has no next push to correct it.

## Whole-agent deletion semantics

`POST /_internal/agents/delete` removes every document of one agent across the deletion scope:
`wazuh-states-*`, `wazuh-agent-config` and `wazuh-agent-stats`.

Its caller is the Task Manager's dispatcher, executing a durable `agent_delete_indexer` task that
authd created after removing the agent from `client.keys`. The agent id travels in the **body**, not
in `X-Wazuh-Agent-Id`: the dispatcher POSTs a task row's payload verbatim and sets no headers of its
own, so the header is ignored even when present. Both `{"agent_id":"7"}` and `{"agent_id":7}` are
accepted, with or without leading zeros: the id is normalized to its canonical spelling (`007`), the
one every document carries. A value that is not digits or does not fit a 32-bit unsigned value is
`400`.

The deletion has **two halves, one per writer**, both run by the agent's own pipeline worker, so two
deletions of one agent never overlap and both order behind that agent's in-flight sessions:

| Half | Indices | Mechanism | Ordered against |
|---|---|---|---|
| By query | `wazuh-states-*` | one delete-by-query, cluster-scoped, through the worker's connector | that agent's in-flight `/stateful` sessions, by the shard FIFO |
| By document id | `wazuh-agent-config`, `wazuh-agent-stats` | the agent's pending reports are cancelled, then one group with both deletes is committed on the **ordered** `agent-state` bucket | a report already sent: the bucket never sends a delete before an earlier op of the same document resolves |

A by-id delete resolves against the live version map, so unlike a search-based one it is unaffected
by the index refresh interval. Those two indices are therefore not in the by-query scope at all.

**Answered at completion.** The dispatcher records its task row `completed` on the `200`, so a `200`
meaning "queued" would record a purge that has not happened. What it guarantees: the by-query half ran
and flushed with no per-shard failures or skipped documents, and both by-id deletes resolved. A missing
index counts as success on both halves, and deleting a document that is not there is a no-op, so
repeating a deletion is harmless — that is the caller's retry contract, and this task type has no
attempt budget, so it retries until it succeeds. Both halves share one deadline (the deletion budget).

Two windows can still leave a document behind, and neither turns the `200` into a failure:

- **The index refresh interval, for `wazuh-states-*`.** A delete-by-query is a SEARCH, so it only sees
  refreshed segments. State documents the agent's last session wrote inside that interval are
  invisible to the query, and with the agent gone nothing overwrites them. Refreshing each index first
  would close this, but `_refresh` requires the `indices:admin/refresh` privilege, which the manager's
  least-privilege indexer role does not grant — granting it and restoring the refresh is tracked as a
  follow-up. In practice authd's `authd.purge_delay` (default 120 s) means the refresh has long since
  happened by the time the query runs. The by-id half is not exposed to this window. Repeating the
  deletion clears it.
- **A late report, for `wazuh-agent-config` and `wazuh-agent-stats`.** Cancelling the agent's pending
  reports also releases a report that timed out on one indexer node, which may still apply it after the
  delete reached another. A sweep one window later (the indexer client's request timeout plus 5 s)
  deletes such documents by id, without a refresh, and counts them in `sync.agent_delete.sweep.residual`
  (see the module's [metrics](metrics.md)). It is best effort: a sweep that fails twice gives up and
  counts the ids in `sync.agent_delete.sweep.dropped`. A `/stats` or `/config` write accepted for the
  agent id before its sweep ran withdraws the id from it (`sync.agent_delete.sweep.forgotten`): the id was
  enrolled again, and the documents are the new agent's. Only a write accepted by the node that ran the
  deletion withdraws it: in a cluster, a re-enrolled agent that reports to another node can lose that document
  to the sweep until its next report (see [Architecture](architecture.md#the-post-deletion-sweep)).

## On-demand vulnerability scans

`POST /_internal/vd/scan` rescans one agent. It carries no session and no inventory: the scanner
reads the agent's already-stored packages and writes its findings with its own connector, so the
response is the scan's outcome and nothing more.

Its caller is the Task Manager's dispatcher, executing a durable `vd_scan` task that
`POST /vulnerability-detector/scan` created on the scanner's own socket when an agent noticed the
feed offset had moved. **That admission route is unchanged** — same validation, same readiness
preflight, same `503 scan_queue_full`; what changed is only what it does after admitting.

**Answered at completion.** The task row reads `completed` on the `200`, so a `200` meaning "queued"
would record a scan that has not happened.

**It runs on the same lane as vulnerability-detection sessions**, which is the point. That lane holds
the per-agent exclusion this module shares with its ingestion pipeline, so a scan can never run while
a session of the same agent is mid-apply. A scan started outside this module would be invisible to
that exclusion.

Three statuses are worth calling out:

| Status | Meaning | What the caller does |
|---|---|---|
| `409` `scan_in_progress` (body `{"error":"scan_in_progress","code":409,"retryable":true}`) | That agent already has a scan in flight | Defers without consuming a retry attempt |
| `404` `agent_not_found` | The agent has no record to scan, most likely deleted between the request and its execution | Stops; retrying cannot produce one |
| `503` `no vulnerability scanner on this node` | Vulnerability detection is disabled here, or its scanner failed to start | Retries, and dead-letters the task once `vd_scan`'s attempt budget runs out. Deliberately not a `200`: the task row would read `completed` for a scan that never ran |

The `409` exists because a client-side timeout does not cancel server-side work. The dispatcher gives
up at `manager_task_vd_scan_timeout` and re-posts while the first scan is very likely still running;
without the interlock that request would either wait out the transport's backstop or start a second
concurrent scan of the same agent.

## The `/stateful` session semantics

The body is a FlatBuffers `Message{FullSession}` (see [Schemas](flatbuffers.md)):
`Start` names the agent, the module, the target indices, the mode and the option;
`SessionPayload` carries exactly ONE of `SyncData`, `Cleans`, or `ChecksumModule`. The valid
`mode` × `payload` combinations — anything else is a `400`:

| `Start.mode` | Accepted payload | What it does |
|---|---|---|
| `ModuleDelta` | `SyncData` (values ≥ 1, contexts optional) | Upserts/deletes state documents. Each value maps to one document: `_id` = `{cluster}_{agent}_{id}`, the document is overlaid with authoritative `wazuh.*` fields (agent id/name/version, groups, cluster) so a payload can never impersonate another agent (a non-object value the payload put on one of those paths, such as `"wazuh":"x"`, is replaced), and a positive `version` becomes a versioned upsert (a `version` of 0 is an unversioned upsert). An upsert keeps the stored `wazuh.case` annotation of the document when it is written as a scripted update; an unversioned upsert too large for that form is written plain when its plain form fits, else refused (the indexer client's fallback, see indexer client's plain fallback (`src/shared_modules/indexer_client/README.md`, "Plain fallback at admission" under [Indexer Client](../indexer_client/README.md))) and replaces it, and a versioned upsert with an older version changes nothing at all. A `wazuh.case` the payload carries is removed before the write, whatever its JSON type: only the indexer side creates the annotation, so an agent cannot plant one that later upserts would keep. When the write creates the document and the manager still keeps an annotation for that agent, index and `_id` from a clean (see below), the kept value is stored with it. Documents targeting an index outside the allowlist (or writing to the clean-only `wazuh-states-vulnerabilities`), documents missing their `id` (or an upsert missing its `data`), documents whose `_id` would exceed the indexer's 512-byte limit or whose `id` is not valid UTF-8, and upserts whose `data` is not a JSON object, nests deeper than 256 levels or has a dotted member name that would expand into `wazuh.*` — a root name whose first segment is `wazuh` (`"wazuh.agent.id"`) or a dotted name inside `wazuh` (`"agent.id"`), which the indexer would store as a second value of the overlaid field, are skipped with a warning, never failing the request; if everything was skipped the answer is a no-op `200`. |
| `ModuleDelta` | `Cleans` (items ≥ 1) | Deletes this agent's documents from each named index (deduplicated, allowlisted). A full resync is composed by the agent as two requests: a `Cleans` of the module's indices, then a `ModuleDelta` with the complete dataset. Before deleting an index the clean reads the `wazuh.case` annotations of the agent's documents in it and keeps them in the manager's memory; an upsert of the same document sent through this manager that creates it again gives it back its annotation, within the limits listed below. |
| `ModuleCheck` | `ChecksumModule` | Integrity verification of one index: the server pages this agent's documents in deterministic order, aggregates their checksums (SHA-1), and compares with the declared value — `200` on match, `409` on mismatch, `503` when the indexer could not answer the read (it asks for `allow_partial_search_results=false`, so a read the indexer cannot answer over every shard is refused, or reported with failed shards and refused by the indexer client, instead of returned partial; generic body, no `Retry-After`, never `409`). No retry loop in the session (only the indexer client's own, which repeats a refused read within its retry budget before the `503`): the agent repeats a check answered `409` and full-resyncs once the mismatch is confirmed on every attempt; a `503` ends the check without a verdict, once the agent's sender has spent its attempt budget retrying the same request (one refused check is answered `503` more than once). |
| `MetadataDelta` / `GroupDelta` | *(none)* | Reconciles agent metadata (or group membership) across the agent's already-indexed documents with one update-by-query, guarded by `global_version` so a stale update can never overwrite a newer one. |
| `MetadataCheck` / `GroupCheck` | *(none)* | Same update, conditioned to touch only documents that differ — a cheap "repair if needed". |

Sessions whose `Start.option` is `VDFirst` or `VDSync` additionally run the vulnerability scanner
synchronously after their inventory is indexed, and the scan decides the answer (see
[Architecture](architecture.md)); only `SyncData` sessions scan — a VD-flagged
`Cleans`/`ChecksumModule` follows the normal path.

Five structural limits apply to every session, whatever its payload. Each is answered before any
document is touched, `400` for the first four and `413` for the last:

- **No shared objects.** The strings, byte vectors and tables a message reaches may not add up to
  more bytes than the message itself, counting each one at the smallest size it could be encoded in.
  FlatBuffers allows two vector entries to point at the same string or table. Encoding many entries
  that point at one large object would make the server repeat work the wire never paid for, so a
  `FullSession` must be built without deduplicating strings or tables (no `CreateSharedString`). A
  message built without sharing always passes.
- **`Start` lists.** `Start.groups` holds at most 128 names of at most 255 bytes each (the manager's
  multigroup limits), and `Start.index` at most 64 names of at most 255 bytes each.
- **`Start` strings.** `agentname`, `agentversion`, `architecture`, `hostname`, `osname`,
  `osplatform`, `ostype` and `osversion` hold at most 255 bytes each. The error names the field:
  `Start.<field> exceeds 255 bytes`.
- **UTF-8 `Start` strings.** The agent name and version, architecture, hostname, the four OS fields
  and every group name are copied into each indexed document, so each must be valid UTF-8.
- **Metadata budget.** Because those strings and groups are copied into every upserted document, the
  bytes they add up to, multiplied by the number of upserts in the session, may not pass
  [`inventory_sync_server_session_metadata_budget_mb`](configuration.md#wazuh_modulesinventory_sync_server_session_metadata_budget_mb)
  (1024 MiB by default). Deletes are not counted. A session over it is answered `413` and logged at
  warning level with the agent id; an agent with ordinary metadata does not come near it (500,000
  documents with 300 bytes of metadata use 143 MiB).

Re-POSTing any session is idempotent: same `_id`s, same overlay, upserts that replace the document (version-guarded when `version > 0`) and, as scripted updates, keep the stored `wazuh.case` (an over-size unversioned upsert written plain — only when its plain form fits, else refused — replaces it; a stale versioned one changes nothing). That is the
whole retry contract — there are no acknowledgments and no session state to resume.

**Where the `wazuh.case` annotation survives.** The manager keeps only what the indexer stored. The stock `wazuh-states-*`
mappings are `dynamic: strict` and define `wazuh.case` from Wazuh indexer 5.1.0; an earlier indexer refuses a user update that
adds the field unless its mapping was extended with it. An annotation is lost with its document (a per-item delete in `SyncData`, the deletion of the agent) and when another
writer replaces the document without keeping it, such as a manager without this scripted update that writes to the same
indexer: upgrade every manager writing to these indices before relying on it. A `Cleans` followed by the resend of the
same documents (a full resync) keeps it, within these limits:

- **What is kept and for how long.** `_id` → `wazuh.case`, in the memory of the manager node that ran the clean, for one
  hour, up to 64 MiB in total and 64 KiB per value. The total counts, for every kept annotation, its text (the value, and
  the agent id, index name and `_id` it is filed under) plus 256 bytes for the entry itself, so it bounds the memory the
  store takes and not only the text. An annotation that is an empty object is not kept. One that is not restored leaves
  the store at its expiry: the next clean, or the next inventory session this node stages, evicts it. What is restored is
  the JSON value that was read, serialized again by the manager: an equivalent value, not the same bytes (the order of
  the keys and the notation of a number can differ, and an integer beyond 64 bits loses precision).
- **Which write gets it back.** Only an upsert sent through this manager for the same agent, the same index and the same
  final `_id`, prepared while the kept copy is still live, and only if that write **creates** the document; a document
  that still exists keeps what it has. The upsert's result drops the kept copy (created, updated or noop, a refusal for
  size, or a refusal in which the indexer names a field of the annotation); any other failed result, or one never read,
  leaves it until a later result or its expiry.
- **One node, one process.** A resend that reaches another manager node is not restored, and a manager restart between
  the clean and the resend loses what was kept.
- **Indexer refresh.** An annotation written or edited less than one index refresh interval before the clean, or after the
  clean read it, is not the one restored; an item deleted less than a refresh interval before the clean may still be read
  and kept.
- **A removed annotation can come back** when the node still holds the value kept by an earlier clean while the document
  exists again: a clean failed and left the document in place, the result of a restore was never read, or the document
  was sent again through another node of the cluster. If the user then removes the annotation, the old value is restored
  when a later resend on the node that holds it creates the document within the hour of the clean that kept it. A later
  clean of that index gives the held value up only when its own read stops early or skips a value and the clean goes on
  to its delete; a read that completes, a read that fails, or an index that does not exist leaves the value held.
- **A late delete.** A clean's delete that the manager stopped waiting for can still be applied by the indexer and remove a
  document that was already sent again.
- **A late write.** A write that the manager stopped waiting for can still be applied after a later clean and create the
  document with an older annotation.
- **Incomplete reads.** A read stops early when it runs out of time, the 64 MiB store fills, a page of results is too
  large, a result cannot be used, or the indexer answers the request with a `400` or a `405` (as an OpenSearch older
  than 3.3 does for this search). The clean then attempts the delete of that index: the annotations kept up to there
  stay kept (from a page with a result that cannot be used, the usable ones), the ones not reached are not restored, and
  what an earlier clean of that index had kept is given up. A value over 64 KiB is skipped and the read goes on; what an
  earlier clean kept for that index is given up as well. After a read ran out of time or filled the store, the
  following indices of the same clean are not read: each gives up what an earlier clean kept for it and has its delete
  attempted, unless an earlier delete failed. An index that does not exist is read as empty, and its delete is attempted
  as before. A delete can still fail after any of these; the clean then fails as it always did.
- **Failed reads.** A read the indexer refuses or cannot serve (a denial, a point in time or an index that went away
  meanwhile, an indexer that cannot be reached) fails the clean with `503` before the delete of that index, whatever the
  cause: nothing of that index or of the following ones is deleted, and the agent retries the clean. The WARN of the
  failed clean carries the cause; one that repeats on every retry (a denial, a request the indexer keeps refusing) needs
  the operator, since the agent goes on retrying. A failure inside the manager itself during the read (an allocation,
  for one) answers `500`, as any other does.
- **A denial at the cutoff.** A `401` or `403` that arrives at the very moment the read's time runs out is not seen: the
  read counts as cut by time and the clean attempts the delete with what it had read.
- **Indexer version, mapping and permissions.** The read is a point-in-time search sorted by `_shard_doc`, which needs
  OpenSearch 3.3 or later (an older node answers `400` to it, which is handled as an incomplete read: the clean attempts
  the delete without keeping annotations). It selects documents with an `exists` query on `wazuh.case`, so the mapping
  must make that query match every shape of annotation in use (an object, a scalar, an array). A value the query does not
  match, such as an empty object, is not kept. Each state alias must have one backing index. The manager's indexer role must be
  allowed to open a point in time and to search with it on the state indices that can carry the annotation
  (`indices:data/read/point_in_time/create`, `indices:data/read/search`): the `read` action group that the stock
  `wazuh_manager` role has on `wazuh-states-*` matches both. With a role that does not allow them, a clean that reads
  one of those indices fails (`503`) before deleting it and the agent keeps retrying, so a deployment that gives the
  manager a role of its own must add them when it upgrades. Closing the point in time afterwards
  (`indices:data/read/point_in_time/delete`) is best effort: without that permission the clean still succeeds and the
  point in time ends at its keep-alive. `wazuh-states-vulnerabilities` is cleaned without a read.
- **Size.** A document that does not fit the bulk limit with its annotation is retried without it (counted in
  `sync.case_stash.restores.skipped` and warned): it stays a scripted update when it is versioned, and it can still be
  refused. A document the indexer itself refuses for size loses the annotation on the next resend, and so does one the
  indexer refuses with a `400` that names a field of `wazuh.case` as the one it cannot parse (`failed to parse field
  [wazuh.case…]`) or does not define (`dynamic introduction of […] within [wazuh.case…] is not allowed`): the kept copy
  is dropped, counted in the same metric, and the next resend creates the document without it. Only those two messages
  are recognised, the second one only in a reason shorter than the 512 bytes the manager keeps of it (a longer one is
  cut, and is not trusted). Any other refusal of the document keeps the copy until it expires, also when the annotation
  is its cause but the indexer says so in another wording.

An upsert without a version used to be a plain `index` and is now a scripted `update`, as the versioned one already was. The
indexer stores the script's result as it serializes it, not necessarily the bytes sent: outside `wazuh.case` and the `wazuh` object that
holds it, the fields have the values of the document sent, in the indexer's own serialization, and `wazuh.case` has what the
script leaves there, which is the stored annotation when there is one. An ingest pipeline set on the index (`index.default_pipeline`) runs
on the request's empty `upsert` and never sees the document. And every upsert sent as a scripted update, which is every one
except those the plain fallback writes, needs the indexer to allow inline Painless scripts, as its defaults do.

### Response contract

| Status | Body | The agent... |
|---|---|---|
| `200` | `{"status":"ok"}` | marks success. The data is FLUSHED to the indexer (and scanned, for VD sessions on a node that runs a vulnerability scanner), not merely queued. |
| `200` | `{"status":"ok","noop":true}` | ditto — every document was filtered (e.g. unknown indices). |
| `409` | `{"status":"checksum_mismatch"}` | records one mismatch observation and repeats the check (`ModuleCheck`); a mismatch confirmed on every attempt triggers a full resync of the module. |
| `409` | `{"error":"version_mismatch","current_version":N}` | a VDFirst/VDSync session whose `feed_offset` is stale; the agent rebuilds and retries with `current_version` (see [vulnerability-scanner's architecture.md](../vulnerability-scanner/architecture.md#feed-update-rescan-scanvd--rescandisconnectedagents)). |
| `400` | `{"error":"<reason>","code":400}` | has a protocol bug; retrying the same request cannot succeed. |
| `403` | `{"error":"identity mismatch","code":403}` | claimed an identity that does not match the authenticated one (or a foreign cluster). |
| `413` | `{"error":...,"code":413}` | declared more bytes than the server's TOTAL in-flight budget, or its metadata repeated in its documents passes the metadata budget. The agent reports it at warning level and sends the session again on its next cycle; it is refused again while it stays over the limit. |
| `500` | `{"error":"vulnerability scan failed","code":500}` or `{"error":"Internal error","code":500}` | retries next cycle; the session is not confirmed. After a failed scan the session's inventory is already stored, because a VD session is indexed before it is scanned. After a failed flush the indexer rejected items of this session and other items of it may be stored; a VD session is still scanned after such a flush, and the answer is still `500`. A session is not failed by a document another session sent: each session of a shared flush is answered for its own operations. |
| `503` | One deliberately GENERIC body for indexer-unavailable / admission-queue-full / too-many-pending-sessions-for-this-agent / shutting-down (which of them fired is an operator concern, not the agent's — the pipeline, per-agent and VD-capacity gates have their own counters in [`GET /metrics`](metrics.md), `sync.pipeline.shed.total`, `sync.agent_busy.total` and `vd.capacity.503.total`; the transport's byte-budget and connection-cap gates are visible only as the `server.*` levels there, plus the logs). Three cases are the exception, with reason-specific bodies: `"vulnerability feed not ready"` and `"indexer contention"` (`{"error":"indexer contention","code":503,"reason":"version_conflicts"}`: a metadata, groups or deletion by-query ran out of its version-conflict allowance against a competing writer of the same agent's documents — typically a duplicate of this very session, re-sent by the agent after remoted stopped waiting for the first copy, still being applied on this or another node; counted as `sync.indexer.conflict.exhausted`, and the documents already written are consistent) — the two `503`s that carry `Retry-After: <seconds>` — and `"scan capacity exhausted"`. The generic body is also what a `ModuleCheck` session gets when the indexer answered `5xx` to its read (no `Retry-After`; it increments `sync.requests.total.503` and no shed, conflict or flush-failure counter). | retries later; on `Retry-After` it re-sends the same session after the delay. Without it, the agent's HTTPS sender treats the `503` as backpressure and retries within its attempt budget with backoff; if the final `503` reaches the sync protocol it marks the manager as not ready and records a communication error. For a `ModuleCheck` the integrity check ends without a verdict: no resync (only a `409` spends the mismatch-confirmation budget), and the agent tries again at its next periodic check. |

## `GET /metrics`

The D18 statistics dump. UDS-local like every route here — remoted exposes nothing that reaches
it, so agents cannot read it; the consumers are operators and the benchmark harness:

```bash
curl -s --unix-socket /var/wazuh-manager/queue/sockets/inventory-sync-http.sock http://localhost/metrics
```

```json
{
  "name": "inventory_sync_server",
  "timestamp": "2026-08-06T14:41:07Z",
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

Entries are sorted by name and every one carries its `description` and `unit`. Four `type`
strings appear in a real dump: `counter`, `gauge_int` (the shard/lane depth levels), `pull`
(the `server.*` transport levels, read at dump time), and `histogram` — a histogram's `value`
is its observation count and its `summary` carries bucket-resolution percentiles (~12.5%
relative error, clamped into the exact `[min, max]` of the same snapshot). The full metric catalog — each metric with the setting it helps size — is in
[Metrics](metrics.md); where each sits in the pipeline is in the
[architecture page](architecture.md#statistics-get-metrics). Counters accumulate for the life
of the process (they survive the module's internal restart retries); there is no reset
endpoint. The handler answers `503 {"error":"Service unavailable","code":503}` only if the registry
no longer exists, which cannot happen while the process runs (it is created once and never reset);
that response would not be counted anywhere.

Note it is NOT `POST /stats`: that route is the *ingest* of agent statistics reports, unrelated
to this module's own runtime metrics.

## Status codes

These can be returned on any route, by the transport rather than by a handler:

| Status | Cause |
|---|---|
| `400` | Malformed HTTP, a missing/invalid agent id header, or a body that does not match the route's shape (for `/stats` and `/config`: a non-empty `modules`-keyed object whose every module value is an object — an empty `modules` is rejected on purpose, since indexing a report with nothing to store would replace the agent's last good document, and no nesting deeper than 256 levels; for the two `_internal` routes: an object carrying a usable `agent_id`). Of these, only malformed HTTP is answered by the transport; the shape checks are the handlers' |
| `404` | Unknown path |
| `405` | Known path, wrong verb. Carries an `Allow` header listing that path's verbs |
| `411` / `400` (chunked) | Chunked transfer encoding is not supported. `Transfer-Encoding: chunked` without `Content-Length` is answered `411`; sent together with `Content-Length` it is answered `400`, because the HTTP parser refuses that pair while reading the headers. See the [transport's status codes](../utils/uds-http-server/README.md) |
| `413` | A body declaring more bytes than the total in-flight budget (or over `max_body_size`, when one is explicitly configured), or, on the two `_internal` routes, more than `control_max_body_bytes`. `POST /stateful` adds its own `413`, from the handler: a session over the metadata budget |
| `414` | Request target over `max_url_size` |
| `431` | A header name or value over its cap, or more than 32 header lines |
| `500` | A route handler threw. The server keeps serving |
| `503` | The in-flight byte budget is exhausted, the connection cap or the route class's session cap is reached, or the module is shutting down. (The handlers add their own `503`s — no healthy indexer host, a full queue — listed per route above.) |
| `504` | A handler was dispatched but never answered within its response backstop — `response_timeout` server-wide, or the route's own override. The two `_internal` routes raise their own (900 s for the deletion, 450 s for the scan), because their peers wait 600 s and 300 s respectively and the backstop is only meaningful while the peer's deadline is the shorter one |

A `503` is retryable and a `400` is not: validation runs BEFORE the indexer availability check on
purpose, so a malformed document is never masked as a transient failure the agent would retry forever.

## Manual testing

`src/wazuh_modules/inventory_sync_server/tools/send_sync.py` (a source-tree tool: it is **not shipped** in the installed manager) drives any route over the socket at the
transport level (health check, oversized bodies, unknown routes and verbs) but does not build a
route-specific payload — see [Test Tools](test-tools.md). The liveness probe with curl:

```bash
curl --unix-socket /var/wazuh-manager/queue/sockets/inventory-sync-http.sock http://localhost/
```

A `/config` report, simulating what remoted forwards for an authenticated agent. The report replaces
that agent's `wazuh-agent-config` document, so use an id no real agent has (`900` here, as the test
tools do) and remove its documents afterwards with `send_delete_agent.py --agent-id 900`:

```bash
curl --unix-socket /var/wazuh-manager/queue/sockets/inventory-sync-http.sock http://localhost/config \
  -X POST -H "Content-Type: application/json" -H "x-wazuh-agent-id: 900" \
  -d '{"modules":{"fim":{"frequency":43200},"logcollector":{"localfile":[{"file":"/var/log/syslog","logformat":"syslog"}]}}}'
```
