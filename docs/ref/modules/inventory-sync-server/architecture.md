# Inventory Sync Server Architecture

## Overview

The module is a C++ shared library (`libinventory_sync_server.so`) loaded by
`wazuh-manager-modulesd` through a small C shim. It is the manager-side half of agent state
synchronization: a whole synchronization session travels as ONE FlatBuffers
`Message{FullSession}` request, and the HTTP response IS the session result — there are no acks,
no retransmission protocol, and no persistent session state.

```mermaid
flowchart TB
    subgraph Agent["Agent"]
        MOD[syscollector / FIM / SCA / agent-info] --> CLI[FullSession client]
    end
    CLI -->|"POST /stateful (HTTPS + per-agent JWT bearer)"| REME

    subgraph Manager
        subgraph remoted["wazuh-manager-remoted (HTTPS module)"]
            REME[statefulEndpoint\nauthenticates the agent]
        end
        subgraph ISS["inventory_sync_server (modulesd) — HTTP/1.1 over UDS"]
            SYNCR["POST /stateful"] -->|non-VD sessions| PIPE[SyncPipeline\nworkers sharded by agent id\none indexer adapter each\ngroup commit]
            SYNCR -->|"vulnerability-detection sessions\n(queue full ⇒ 503)"| LANE[[VD scan lane\nbounded queue + vd_workers\nindex → feed/offset → scan → respond]]
            DELR["POST /_internal/agents/delete\n(manager-internal, UDS-local)"] -->|"enqueue on the agent's shard\nanswers 200 when the whole deletion resolved"| PIPE
            SCANR["POST /_internal/vd/scan\n(manager-internal, UDS-local)"] -->|"enqueue on the lane\nanswers after the scan"| LANE
            PIPE <-.->|in-flight agent registry| LANE
        end
        REME -->|"POST /stateful over UDS\n+ X-Wazuh-Agent-Id"| SYNCR
        SYNCR -.->|HTTP response| REME
        TM[Task Manager dispatcher\nmodulesd] -->|"POST /_internal/agents/delete (UDS)"| DELR
        TM -->|"POST /_internal/vd/scan (UDS)"| SCANR
        subgraph VD["vulnerability_scanner (same process)"]
            ORCH[ScanOrchestrator]
        end
        LANE -->|neutral view interface| ORCH
    end

    REME -.->|the agent's own HTTP response| CLI
    PIPE -->|bulk / deleteByQuery / updateByQuery / search| IDX[(wazuh-indexer)]
    LANE -->|"inventory bulk (only if the scan succeeded)"| IDX
    STAT["POST /stats, POST /config\n(through remoted)"] -->|"post to the ordered\nagent-state bucket"| IDX
    PIPE -->|"by-id deletes of the two wazuh-agent-* documents\n(agent-state bucket, one Group)"| IDX
    ORCH -->|its own connector| IDX
```

Every hop is HTTP/1.1. Remoted relays only the agent-facing routes (`POST /stateful`, `POST /stats`,
`POST /config`); the two `_internal` routes are manager-internal and UDS-local — remoted has no
downstream route to them, by design. `/stats` and `/config` index one document per agent: the handler
`post`s it to the `agent-state` bucket of the module's `indexer_client` `Client`, an **ordered** bucket
(operations on the same document id are never in flight together, and the per-agent order is the order
of arrival). Neither this module nor the vulnerability scanner links the previous v1 connector library
(see the [Indexer Client](../indexer_client/README.md)); it holds one `Client` with two buckets, `inventory` for the
ingestion pipeline and the VD lane and `agent-state` for `/stats`, `/config` and the by-id deletes.

`/stats` and `/config` answer `200` when the bucket **accepted** the report (it is then buffered and
retried until it resolves; the bucket's quota bounds it) and `503` when it did not: no usable indexer
host, the `agent-state` quota full, or the module stopping. Before 5.x a report the queue could not
take was acknowledged with `200` and silently lost; the agent now sees the `503` and re-sends its next
report.

## The request pipeline

The handler runs only the CPU-bound part on the connection's I/O strand — FlatBuffers
verification, identity, shape — and defers everything that touches the indexer to a worker,
answering later through the retained responder. That is what keeps the transport responsive
while sessions of arbitrary size are being applied.

```mermaid
sequenceDiagram
    participant R as remoted (statefulEndpoint)
    participant S as Connection strand (I/O thread)
    participant Q as SyncPipeline (the agent's shard worker)
    participant IDX as Indexer (the worker's own connector)
    participant VQ as VD scan lane
    R->>S: POST /stateful (headers)
    Note over S: admission: in-flight byte budget / connection cap → 503<br/>a session declaring more than the TOTAL budget → 413
    R->>S: body (FlatBuffer)
    Note over S: Verifier + FullSession type + identity + mode×payload matrix<br/>+ Start list caps + reachable-bytes budget + UTF-8 Start strings<br/>(O(bytes), CPU only — no I/O on the strand)
    alt validation fails
        S-->>R: 400 / 403
    else the agent already has max_sessions_per_agent sessions pending
        S-->>R: 503 (nothing processed)
    else VD session and the scan lane queue is full
        S-->>R: 503 scan capacity exhausted (nothing processed)
    else non-VD session
        S->>Q: enqueue {request, responder, session} (hash(agentId) → shard)
        Note over S: strand freed, the byte reservation travels with the request
        Q->>Q: per-document policy (index allowlist, ids, overlay)
        Q->>IDX: stage: bulk (delta) / deleteByQuery (cleans)<br/>updateByQuery (metadata, groups) / search (checksum)
        Q->>IDX: flush() of the worker's OWN connector (group commit)
        IDX-->>Q: ok / error
        Q-->>R: 200 {"status":"ok"} · 409 {"status":"checksum_mismatch"} · 503/500
    else VD session
        S->>VQ: enqueue on the scan lane (deferred response)
        Note over VQ: lane worker: re-check indexer availability (503)
        VQ->>IDX: stage the inventory bulk + flush() (the lane's connector)
        alt indexing failed
            VQ-->>R: 500 / 503 — nothing scanned
        else CVE feed not ready (or the scanner still starting up)
            VQ-->>R: 503 + Retry-After — inventory indexed, scan deferred
        else feed_offset differs from the node's current VD feed offset
            VQ-->>R: 409 {"error":"version_mismatch","current_version":N} — inventory indexed
        else run the vulnerability scan SYNCHRONOUSLY
            alt scan succeeded (or was legitimately skipped)
                VQ-->>R: 200 — guarantees scan AND ingest
            else scan failed
                VQ-->>R: 500 (503 with the indexer unreachable) — inventory indexed
            end
        end
    end
```

What runs where, and what it can block:

| Stage | Thread | I/O | Bound |
|---|---|---|---|
| Admission + HTTP parse | connection strand | no | O(headers) |
| FlatBuffers verify + identity + shape | strand | no | O(body bytes), CPU only |
| Enqueue to a shard / the lane | strand | no | O(1); a full queue answers `503` immediately (explicit backpressure). The cap is `sync_queue_bytes` (64 MiB default), one GLOBAL byte counter across every shard — not per shard |
| Per-document policy + staging | shard worker | no | O(documents) |
| bulk/deleteByQuery/updateByQuery/search + flush | shard worker | yes | dominated by the indexer; only delays the agents of THAT shard |
| Scan + index + respond (VD sessions) | scan lane worker | yes | dominated by the scanner; only delays the lane, never the pipeline or the transport |

## The sync pipeline

`SyncPipeline` (`src/wazuh_modules/inventory_sync_server/src/sync/`) owns N workers, each with its own private indexer adapter over the `Client`. A
session lands on `hash(agentId) % N`, which makes **per-agent ordering a property of the
topology** instead of a lock: two requests of the same agent — a cleans and the delta that
re-populates it, a delta and its checksum — are applied in arrival order because they traverse
the same FIFO. The private connector removes any cross-worker synchronization from the hot path.

Sessions divide into two scheduling kinds:

- **Bulk sessions** (delta data) only STAGE documents into the worker's connector; their
  durability — and their response — arrives with the batch flush. Workers **group-commit**: the
  flush happens when the staged bytes reach the flush threshold or the shard's queue drains, and
  only then is the whole batch answered `200`. Under low load the queue is empty after every
  session (flush-per-request latency); under a burst of small sessions the bulks grow on their
  own and the indexer sees a few large requests instead of a thousand tiny ones.
- **Immediate sessions** (cleans, checksum verification, metadata and group reconciliation, and
  whole-agent deletions) execute their own I/O and respond by themselves. Before running one, the
  worker **cuts the open batch** — flushes and answers it — because an immediate session's
  effects (deletes, a checksum read) must not overtake bulk writes of an EARLIER session of the
  same agent. The checksum reads ask the indexer for `allow_partial_search_results=false`.
  A clean runs in three steps per agent: it first settles the worker's writes still on the wire (so
  the result of an earlier upsert is known before anything is read), then reads the `wazuh.case`
  annotations of the agent's documents in each index into the manager's in-memory stash (a point in
  time on that index), and then deletes the index's documents. While the stash keeps any annotation,
  every upsert is staged with the agent's id: when the stash has a live annotation for that agent,
  index and final `_id`, the write carries it as a value the indexer stores only if the write
  **creates** the document (a full resync's resend), and the item's result (created, updated, noop,
  or a refusal for size) drops the kept copy; a failed or unread result leaves it until a later
  result or its expiry. A document that does not fit the bulk limit with the annotation is retried
  without it (a versioned one stays a scripted update, and the retry can still be refused).
  `wazuh-states-vulnerabilities` is cleaned without a read. The limits are listed in the
  [API reference](api-reference.md).

The `200` contract is strict on purpose: it is only sent after the sessions' operations were
confirmed by the indexer, so "the agent saw 200" always means "the indexer accepted the data".
Each session of a group commit is answered for **its own** operations: a failure in one session
does not fail the healthy sessions batched with it. The status of a failed session is decided by
the cause of the failure alone (the indexer's availability is not queried again afterwards), see
[Failure causes and HTTP answers](#failure-causes-and-http-answers). A checksum read the indexer
could not answer over every shard (a `5xx`, or a `200` that reports failed shards) fails with a
transient cause once the indexer client's retries are spent, so the session is answered `503` with
the generic body and no `Retry-After`, never `409`: no mismatch was calculated. Re-applying a session is
idempotent (deterministic document ids, upserts that replace the document (version-guarded when `version > 0`) and, as scripted updates, keep the stored `wazuh.case`; an over-size unversioned upsert written plain — only when its plain form fits, else it is refused — replaces it, and a stale versioned one changes nothing), which is what makes "just re-POST it"
the whole recovery story.

### Failure causes and HTTP answers

| Cause (`indexer_client`) | Answer to the agent | Failure metric |
|---|---|---|
| `Unavailable`, `Throttled`, `QueueFull`, `SubmitTimeout`, `RetryExhausted`, `Transport*`, `Server5xx`, `Shutdown`, `ClientClosed`, `Cancelled`, `WaitTimeout` | `503` | `unavailable`; `exhausted` for `RetryExhausted` |
| `VersionConflict` of a by-query (allowance exhausted) | `503` + `{"reason":"version_conflicts"}` + `Retry-After`; also counts `sync.indexer.conflict.exhausted` | `documents` |
| `ItemPermanent`, `Client4xx`, `PayloadTooLarge`, `GroupTooLarge`, `Ambiguous` and any other cause | `500` | `documents` for the first four, `other` for the rest |

A session whose operations failed with several classes is answered with the transient one (`503`). A conflict on an upsert that survives its requeues is `RetryExhausted`.
The metric suffix is the `sync.bulk.flush.failures.<suffix>` counter ([catalog](metrics.md#group-commit--syncbulk)),
now counted per failed session.

Because each worker owns its connector outright, all cross-thread contention in the ingestion
path funnels into one mutex per connector with a single legitimate owner. Two ordering rules keep
it acyclic, and both are enforced by scoping rather than by convention: the shard lock is always
released before any flush (it lives in its own block inside the worker loop), and the connector's
retry mutex — which exists only so the backoff can sleep without self-deadlocking on the staging
mutex — is only ever taken from inside the staging one.

```mermaid
flowchart LR
    subgraph TH["Threads"]
        TR["connection strand"]
        PW["pipeline worker i"]
        LW["scan lane worker"]
        HM["indexer health monitor"]
    end
    subgraph MX["Mutexes"]
        SM["shard[i] mutex<br/>one FIFO deque"]
        RG["agent in-flight registry"]
        CM["connector[i] staging mutex<br/>held across the bulk request"]
        RT["connector[i] retry mutex<br/>backoff sleep only"]
    end
    LF["atomic host-up flags<br/>+ atomic round-robin cursor"]
    TR -->|enqueue| SM
    TR -.->|isAvailable| LF
    HM -.->|writes| LF
    PW -->|own shard only| SM
    SM -.->|released BEFORE any flush| CM
    PW ==>|stage / flush| CM
    LW --> RG
    LW ==>|stage / flush| CM
    CM ==>|inside the bulk request| RT
```

The availability verdict behind the `503` admission gate is read lock-free, so a worker blocked on
the indexer never delays the strand that is deciding whether to admit the next session.

## The vulnerability-detection scan lane

Sessions whose `Start.option` is `VDFirst` or `VDSync` carry data the vulnerability scanner must
evaluate. They run through a dedicated lane that indexes the session's inventory first and lets the
scan GATE the response: a `200` for a VD session guarantees the scan ran (unless this node runs no
scanner — see the table below) AND the inventory was flushed. Any other answer keeps the inventory
indexed and makes the agent re-send the session for the scan; a failed scan sends vulnerability
alerts only for the findings the indexer stored.

```mermaid
flowchart LR
    S[Strand: validation + admission gates] -->|non-VD| P[SyncPipeline\nper-agent shards, group commit]
    S -->|VD option| L[[Scan lane\nbounded queue, vd_workers\nown connector]]
    S -->|lane queue full| E503[503 scan capacity exhausted]
    L --> W["lane worker: index + flush →\nfeed and feed_offset checks →\nbuild scan views → run scan → 200"]
    W -->|CVE feed still downloading| RA[503 + Retry-After — inventory indexed]
    W -->|feed_offset mismatch| C409[409 version_mismatch — inventory indexed]
    W -->|scan throws| E500[500 — inventory indexed]
    P <-.->|in-flight agent registry\ncross-lane per-agent ordering| L
    W --> IDX[(indexer)]
    P --> IDX
```

The gates, in order:

| Situation | Answer | Why |
|---|---|---|
| Lane queue full | `503` `{"error":"scan capacity exhausted","code":503}` | The queue is deliberately short (`vd_scan_queue_slots`): scans are slow, and an early 503 beats a late timeout — a timed-out agent re-POSTs the whole session. |
| No healthy indexer host when a lane worker picks the session up | `503` (generic body) | Checked before anything else: the inventory could not land, and the scan could not store its findings. |
| A value's operation is outside the protocol (caught before anything is staged) | `400` | Final: nothing is indexed or scanned, and re-sending the same session gets the same answer. |
| Indexing the inventory fails | by cause: `503` or `500` ([failure table](#failure-causes-and-http-answers)) | The session ends there and nothing is scanned; what was staged is dropped and the agent re-sends it. The agent is answered at once but stays held until a `_bulk` the failure cancelled while it was already on the wire has resolved — at most the runtime's request timeout + 5 s, less if the module closes; a WARN says when it gives up. Released earlier, a delete-by-query of the same agent on the pipeline could reach the indexer first and the late write bring the deleted documents back. |
| The indexer rejects some of the inventory's documents (a mapping error, for example) | `500`, after the scan | The scan still runs and writes its findings: the same documents would be rejected on every re-send, so stopping at them would leave the agent without findings. The feed and offset checks apply as usual. |
| CVE feed still downloading, or the scanner is enabled here but still starting up | `503` + `Retry-After`, body `{"error":"vulnerability feed not ready","code":503}` | Checked after the inventory is indexed, so IT Hygiene shows the agent's system, packages and hotfixes while the feed loads. The agent re-sends the session on its next cycle, which finds the documents already stored (while the feed is not ready the lane asks the indexer to skip documents identical to the stored ones, so the re-send stores no new versions) and retries the scan. Nothing ever blocks waiting for the feed. The header value is `inventory_sync_server_vd_feed_retry_after_seconds`. |
| `Start.feed_offset` differs from this node's current feed offset (only while this node runs a scanner) | `409` `{"error":"version_mismatch","current_version":N}` | Counted as `vd.offset_mismatch.total`; the agent rebuilds the session against `current_version`. |
| Scan succeeded | `200` | The strong contract: 200 = scanned AND ingested. Only this answer (or a legitimate skip) ends the agent's first-scan session. |
| Scan threw | `500` `{"error":"vulnerability scan failed","code":500}` (`503` with the indexer unreachable) | The inventory stays indexed. Part of the scan's vulnerability findings may be stored: then the alerts of the stored ones are sent, and the rest are alerted by the retry that stores them; none when the indexer refused them all (see the [orchestration chains](../vulnerability-scanner/architecture.md#orchestration-chains)). The agent re-sends the session next cycle for the scan. |
| Scan legitimately skipped (scanner disabled, or enabled but failed to start) | `200` | Inventory must keep flowing even with the scanner off or broken. |
| VD session on a node running no scanner | no version check, then `200` | With no scanner there is no feed version to disagree about, and an agent still carrying an offset from before the module was disabled would otherwise be rejected on every cycle, forever. A scanner that is enabled here but still starting is answered `503` above instead. |
| Shutdown | `503` to everything queued, and to a session whose inventory is being flushed | The lane joins its workers; a scan in flight finishes (there is no cancellation point inside the scanner). A session still flushing its inventory finishes the flush and is answered without a scan; the agent sends it again. |

**Known limitation.** Because the inventory is indexed before the scan, packages in the indexer no
longer prove that the agent's first vulnerability scan happened. An agent whose inventory was indexed
without a successful scan (feed still loading, scanner starting, baseline pending, `feed_offset`
mismatch, scan failure) and that disconnects before its next session is picked up by the master's disconnected-agent sweep on the next
feed update that brings new data, and that sweep scans it **with** alerts: one per vulnerability the
agent already had. An on-demand scan of such an agent alerts as well. Agents that stay connected are
not affected: their re-sent session carries the first scan, which raises no alerts. The vulnerability
scanner's [architecture](../vulnerability-scanner/architecture.md) describes the same limitation from
the sweep's and the on-demand scan's side; there is no protection for it yet.

Two pieces coordinate the lane with the rest of the system:

- **The in-flight agent registry** (`src/wazuh_modules/inventory_sync_server/src/vd/agentInFlightRegistry.hpp`) is a per-agent,
  lane-aware exclusion map both dispatchers consult. The sync pipeline **parks** items of an
  agent whose scan is in flight (they stay queued, in order, without head-of-line blocking the
  shard's other agents), and the lane will not start a second scan for an agent that already has
  one running. Pipeline holds are reentrant (group commit holds several staged sessions of one
  agent at once); lane holds are not. Releases are lane-checked, so one lane can never free the
  other's hold. When a pipeline batch fails with a `_bulk` still on the wire, the pipeline answers
  at once but keeps the agent held (at most the runtime's request timeout + 5 s, a WARN if it gives
  up): its shard keeps serving every agent, and the scan lane parks that agent's VD sessions instead
  of writing its documents under the late write.
- **The scan coordinator** (`src/wazuh_modules/inventory_sync_server/src/vd/serverScanCoordinator.hpp`)
  registers with the scanner's coordination registry so a feed-update rescan (per-agent, on-demand
  via `/scan/vd`, or the master-only sweep over disconnected agents — see
  [vulnerability-scanner's architecture.md](../vulnerability-scanner/architecture.md#feed-update-rescan-scanvd--rescandisconnectedagents))
  and a session scan for the SAME agent never race: the scanner can pause new dispatches for an
  agent and wait (up to 30 s) for what is already running to drain before it rescans that agent.
  Only the disconnected-agent sweep can actually wait here, for a session of that agent the
  pipeline is applying. An on-demand rescan runs on the scan lane, which already holds the agent;
  that hold is the caller's own and is not waited for, so the scan starts at once. There is no
  fleet-wide coordination — each feed-update rescan fences only the one agent it is about to scan.

The scanner itself stays behind a **neutral view interface** — flat `string_view`/span structs —
so the boundary between the two modules carries no FlatBuffers types in either direction. The
production adapter is confined to a single translation unit
(`src/wazuh_modules/inventory_sync_server/src/vd/vdScannerAdapter.cpp`).

The same lane also runs **on-demand rescans** (`POST /_internal/vd/scan`): one agent, no session and
no inventory — the scanner reads the agent's stored packages and writes its findings itself, so the
answer is the scan's own outcome. Running it here is what puts it under the same per-agent exclusion
as the agent's sessions. A request for an agent that already has a scan in flight is refused at once
with `409 scan_in_progress` instead of waiting behind it. Once admitted, it waits only for a free
lane worker (and, rarely, for a session of the same agent that started in between); the scanner's
per-agent fence does not wait for the lane's own hold. Statuses are in the
[API reference](api-reference.md#on-demand-vulnerability-scans).

## Agent deletion

`POST /_internal/agents/delete` deletes every document of one agent across the whole deletion
scope — `wazuh-states-*`, `wazuh-agent-config` and `wazuh-agent-stats`. Its only caller is the Task
Manager's dispatcher, executing a durable `agent_delete_indexer` task that `wazuh-manager-authd`
created right after removing the agent from `client.keys` and Wazuh DB. The agent id travels in the
body (`{"agent_id":"7"}`), because the dispatcher forwards a task row's payload verbatim and sets no
headers of its own.

**It answers at COMPLETION**: the `200` means the whole deletion resolved — the by-query half ran and
flushed, **and the two by-id deletes were confirmed by the indexer** — which is what lets the task row
read `completed` and have that mean purged rather than "accepted". (Before 5.x the by-id half was only
queued, fire-and-forget, and the `200` promised nothing about it.)

**Two halves, one per bucket** (`AGENT_DELETION_SCOPE_BY_QUERY` / `AGENT_DELETION_SCOPE_BY_ID`), both run
**in the worker of the agent's shard**. The route only validates the body, checks that an indexer host is
usable and enqueues the deletion on the agent's shard; the worker then executes, in order, behind the
agent's in-flight sessions (a delete-then-reenroll can never resurrect state, and two overlapping
deletions of one agent run one after the other, never interleaved):

1. **`cancel(agent)`** on the `agent-state` bucket: drops the agent's `/stats` and `/config` writes that
   were still queued (they would be pointless and could land after the delete).
2. **One `Group` with the two by-id deletes**, `wazuh-agent-config` and `wazuh-agent-stats`, tagged with the
   agent and committed at once. Both are named exactly (not a `wazuh-agent-*` wildcard) so a future index
   sharing that prefix is not wiped by accident. A by-id delete resolves against the live version map, so
   the index refresh interval does not hide the document from it.
3. **The by-query** over `wazuh-states-*` (cluster-scoped `deleteByQuery`), on the `inventory` bucket's
   query path, with its own deadline.
4. **Wait for the Group's result**, in slices of at most 250 ms that watch the module's closing flag, until
   the one absolute deadline fixed when the deletion was dispatched (`min(3 * d + 25 s, 540 s)`, `d` =
   [`…indexer_sync_max_retry_duration_seconds`](configuration.md#wazuh_modulesinventory_sync_server_indexer_sync_max_retry_duration_seconds)).
   By-id and by-query share that one deadline.

An index that does not exist counts as success on **both** halves (a by-id delete answered `404
index_not_found_exception` is a success, like a missing index on the by-query), so repeating a deletion
is harmless. A refusal, a failure, the deadline or a stop answers `503` (the dispatcher retries it,
against a task type with no attempt budget, so it retries until it succeeds), after a `cancel(agent)`
that does not wait; the failure class decides the answer as in
[Failure causes](#failure-causes-and-http-answers). A per-shard failure or a skipped document of the
by-query (a version conflict, which `conflicts: "proceed"` counts separately) fails the deletion instead
of passing as success, because with the agent gone nothing would ever overwrite what was missed; a
version conflict is first retried inside an allowance bounded by the same clock.

Answering at completion is safe because nothing waits on `client.keys` any more: the caller is a
dispatcher lane built to wait, not authd's key-writing thread (why the earlier admission-answered
routes were removed is recorded in the developer README's *What replaced what*).

**Windows this does NOT cover on its own**, both leaving a document behind while still reporting success:

- The **index refresh interval**, for `wazuh-states-*`: a delete-by-query is a search, so documents
  the agent's last session wrote before the index refreshed are invisible to it. Refreshing each index
  first closed this, but `_refresh` needs the `indices:admin/refresh` privilege that the manager's
  least-privilege indexer role does not grant — every deletion failed with `403` — so it was removed
  pending that privilege. **This is why the deletion is delayed**: authd sets the task's first
  attempt `authd.purge_delay` seconds out, so the refresh (and, in a cluster, the worker nodes'
  `client.keys` reload) has already happened by the time the query runs. See
  [authd's architecture](../authd/architecture.md). The by-id half is not exposed to this window.
- **A late `/stats` or `/config` write.** `cancel(agent)` also lifts the bucket's *pin* (see below), so a
  report that timed out on one indexer node may still be applied by that node after the delete reached
  another one. The strict order is therefore not claimed for the by-id half; the sweep below covers that
  residue.

### The post-deletion sweep

Once a deletion's by-id deletes succeeded, the worker notes the agent in a small sweeper with its own
thread. The sweeper runs on a fixed tick, at most one pass per **window**, and takes the agents whose note
is at least one window old (so each agent waits between one and two windows). The window is
`indexer_client_request_timeout_ms + 5 s`, enough for a default `refresh_interval` of the indexer
(1 to 5 s) to make a late write visible. A pass runs **one delete-by-query per index**
(`wazuh-agent-config` and `wazuh-agent-stats` separately, so a missing index does not void the other) with
the due agent ids as a `terms` filter on `_id`, in chunks of at most 10 000 ids, **without a refresh** (for the same
privilege reason as above), each with the deletion deadline. The documents a pass deletes are the **residual** it
counts. Each request is sent once, without a retry of its own on a `5xx`, a `429` or a version conflict, and on a new
connection (one TCP/TLS handshake per request) without `Expect: 100-continue`, where libcurl never makes the resend it would make by itself when a
reused connection closes without an answer; a chunk that failed is retried once on the next pass, without the agents
withdrawn by then (below), and then dropped (counted); nothing is sent when no id is due. Pending ids are dropped
(counted) at stop. The sweep is best effort: it makes a leftover very unlikely, not impossible. Counters:
[`sync.agent_delete.sweep.*`](metrics.md#post-deletion-sweep--syncagent_deletesweep).

The sweep deletes by `_id` without looking at the document. Pass starts are always at least one window
apart (a pass that outlasts the window is followed by the next one as soon as it ends), and a pass cut by the module's stop counts its agents as dropped, not as
failures.

An agent id can be enrolled again (for example `POST /agents/insert` with an explicit `id`) as soon as its deletion
has answered, which is when its sweep is noted. When the module accepts a `/stats` or `/config` write for an id that
is still waiting for its sweep, it withdraws that id: the pending note is removed, and a pass already running leaves the
id out of the requests it has not sent yet and does not retry it. The old agent's key is revoked at that point, so the
write comes from the new agent, and it replaces any late document of the old one (the document id is the agent id).
Withdrawals are counted in `sync.agent_delete.sweep.forgotten`. Two narrow cases remain: a sweep request already in
flight with that id (it is never resent) can still delete the new agent's first document, and a late write of the old agent applied after
the new agent's first report stays until the new agent's next report replaces it.

The withdrawal is local to the manager node whose module ran the deletion: only a `/stats` or `/config` write that
this node accepts reaches its sweeper. In a cluster, when the agent enrolled again reports to another node before the
sweep ran, the id is not withdrawn and the sweep deletes the new agent's document; the agent's next `/stats` or
`/config` report writes it again. This is a known limitation and it is not handled.

### Effects to know

The two buckets are ordered/limited resources shared with other traffic, so a deletion has side effects
worth knowing when sizing and triaging:

- **A pin freezes the `agent-state` bucket.** After an ambiguous `5xx` (the request may have been
  applied) the bucket retries on the **same** node and sends only the pinned operations, for at most
  `indexer_client_ambiguous_retry_window_ms` (30 s by default). While pinned, `/stats` and `/config`
  reports and deletions wait behind it.
- **With a full quota, deletes compete with stats.** The two by-id deletes need room in the `agent-state`
  quota like any report: when `/stats` traffic has filled it, the deletion is refused and answers `503`
  (the dispatcher retries). The quota is a quarter of `indexer_client_global_quota_bytes` at most (see
  [`…indexer_async_max_queue_bytes`](configuration.md#wazuh_modulesinventory_sync_server_indexer_async_max_queue_bytes)).
- **An idle bucket waits for the bulk's maximum age.** A bucket sends a `_bulk` when it is full or after
  `bulk.maxAge` (5 s). The Group of the deletion is the exception: committing it makes it eligible at
  once, so a deletion does not pay those 5 s; a lone `/stats` report on an idle bucket does, and is
  buffered up to that long before it reaches the indexer.

## The transport

The transport is the shared [UDS HTTP server](../utils/uds-http-server/README.md) library
(`src/shared_modules/uds_http_server/`), a hand-written HTTP/1.1 server over `asio` and `llhttp`
behind its `IUdsHttpServer` interface; this module only builds its configuration
(`src/wazuh_modules/inventory_sync_server/src/http_server/udsHttpServerConfig.cpp`) and registers the
routes. The library's own internals — per-connection strands, the accept loop, route classes —
are documented on its page; what this module's requests meet is summarized here.

Admission control runs at headers-complete, before any body byte is read:

1. The route is resolved. No route means `404`, or `405` with an `Allow` header when the path
   exists under another verb.
2. The declared `Content-Length` plus a per-request overhead is reserved from the in-flight byte
   budget. Over the available budget means `503`; a request that declares more than the TOTAL
   budget could never be admitted and is answered `413`. This applies to the data-class routes
   (`/stateful`, `/stats`, `/config`); the two `_internal` routes (control class) are exempt from
   the budget and bounded instead by `control_max_body_bytes` (`413`) and `control_max_sessions`
   (`503`), and the liveness routes (`GET /`, `GET /metrics`) by the transport's fixed liveness caps.
3. Only then is the body read.

The per-request overhead is DERIVED from the configured header limits rather than being a
constant, so the budget cannot drift from the memory it is meant to bound. There is no separate
per-request body cap by default: the in-flight budget IS the session size limit, and it bounds
the sum of everything in flight rather than each request in isolation.

Responses are **deferred by contract**: a handler receives an `IHttpResponder` it may answer from
any thread, long after the handler returned. The byte reservation is released when the request is
answered, so backpressure covers the whole life of a session, not just its read phase.

## The startup gate

Before the socket opens, the facade builds, in order: the `indexer_client` `Client` (one consumer, two
buckets: `inventory` and `agent-state`), the post-deletion sweeper, the sync pipeline and the VD scan
lane. Each stage is built at
most once per start and memoised, so a retry never rebuilds what already works: for the indexer
objects, a successful construction is a "configuration is valid" signal that cannot change without a
restart.

The gate is "did construction throw", never "is the indexer reachable". The constructors validate
configuration synchronously and throw on failure, while a host that is merely unreachable does
not — so **the indexer is free to start after modulesd**. A failed attempt is retried on the
worker's heartbeat, with an escalating report: an ERROR naming the failing stage on the first
attempt, debug for the next hour, then one WARN per hour.

Conditions the heartbeat can never fix are the exception, reported as fatal: a socket path that
could never be bound, an exception before the worker thread was launched, and a
`libinventory_sync_server.so` that cannot be loaded or does not export its entry points. Nothing
an operator does at runtime fixes any of them, and running without ingress while looking healthy
is worse than not running.

The processing stages follow the indexer objects in dependency order: the in-flight agent registry
first (it must outlive both consumers), then the sync pipeline with one indexer adapter per worker (all over the
`inventory` bucket), then the scan lane with its own `vd_workers` connectors,
the scanner adapter and the coordinator registration. The HTTP routes are registered with **weak**
references to all of it,
which is what makes shutdown destructive-by-construction: once `stop()` resets a stage, a late
request finds an expired pointer and answers `503` instead of touching freed state.

## Shutdown

`stopAccepting()` establishes that no route handler will run again and no new connection is
accepted, while the I/O runtime stays alive so a response already handed to a handler can still
be delivered. Teardown then walks the stages in reverse dependency order: the scan coordinator
unregisters (feed scans stop consulting a dying module), the scan lane stops (queued sessions are
answered `503`, the in-flight scan finishes and is answered), the pipeline stops (an OPEN batch
is answered `503` WITHOUT flushing — shutdown must not wait on indexer I/O, and the agents simply
re-POST on their next cycle), the registry is dropped, then the post-deletion sweeper and the `indexer_client` `Client`, and
finally the transport is released: it drains what is outstanding for up to `drain_timeout`,
force-closes the remainder and joins the I/O threads.

Every wait in that path is bounded and named — sized to fit inside the 30 s modulesd gives all of
its modules to stop — with one exception: a vulnerability scan already running cannot be aborted, so
the lane waits for it to finish.

## Observability

Every per-request failure condition keeps one throttled log line (90 s window; the first
occurrence always emits, so transitions are visible immediately): handler throws (answered
`500`), limit rejections (`413`/`414`/`431`, and `411` for a chunked request without `Content-Length`), unknown routes (`404`/`405` — the trace that
catches a route mismatch with remoted), malformed HTTP, budget and connection-cap rejections,
identity mismatches (`403` on an authenticated channel is operator-relevant; an agent id mismatch
and a cluster name mismatch each have their own line and window), feed-not-ready and
scan-capacity rejections, accept and session-bring-up failures, response write failures, and
per-phase timeouts.

The worker's heartbeat additionally reads the `indexer_client` node health (`health().anyUsable()`) and logs availability
*transitions* (WARN when it goes away, INFO when it comes back), and a session whose peer closes
while its response is still deferred is detected and released immediately instead of waiting out
the response timeout.

### Statistics (`GET /metrics`)

The module keeps lock-free runtime statistics (the shared `wazuh_metrics` library,
`src/shared_modules/metrics/` — relaxed-atomic counters and gauges, log-linear histograms for
percentiles) and dumps them on `GET /metrics` over the same local socket — envelope and route
contract in the [API Reference](api-reference.md#get-metrics); the **full catalog, with each
metric linked to the setting it helps size, is in [Metrics](metrics.md)**. What is measured,
by stage:

| Stage | Metrics |
|---|---|
| Responses | `sync.requests.total.<code>` — one counter per handler-sent status of the `/stateful` and `_internal` routes (`200/400/403/409/500/503` + an `other` catch-all), counted exactly once at the send site (endpoint rejection, pipeline, or scan lane). Transport-level answers — the contract's `413`, `504`, malformed-HTTP rejections, and the byte-budget/connection-cap 503s — are sent before any handler runs and are **not** in this family |
| Pipeline | `sync.pipeline.shed.total` (byte-cap refusals), `sync.agent_busy.total` (per-agent cap refusals, pipeline and lane alike), `sync.shard.<i>.depth`/`.bytes` (live gauges per worker shard), `sync.session.duration.bulk`/`.immediate` (enqueue-to-response histograms, µs) |
| Group commit | `sync.bulk.flushes`, `sync.bulk.bytes.total`, `sync.bulk.sessions.total`, `sync.bulk.sessions.failed`, `sync.bulk.flush.failures.{documents,exhausted,other}` |
| Indexer requests | `sync.indexer.bulk.requests`, `sync.indexer.bulk.bytes.total`, `sync.indexer.conflict.retries`, `sync.indexer.conflict.exhausted` |
| Indexer client buckets | `indexer_client.bucket.inventory_sync_server.inventory.*` and `….agent_state.*` — the library's 53 metrics per bucket, by pull |
| Deletion sweep | `sync.agent_delete.sweep.{runs,failures,residual,dropped,forgotten}` — the [post-deletion sweep](#the-post-deletion-sweep) |
| Documents | `sync.docs.indexed`, `sync.docs.skipped`, `sync.bytes.ingested` |
| VD lane | `vd.lane.depth` (gauge), `vd.lane.time` (enqueue-to-response histogram, all outcomes), `vd.capacity.503.total`, `vd.retry_after.total`, `vd.offset_mismatch.total`, `vd.scan.duration` (histogram), `vd.scans.ok`/`.failed`/`.skipped` |
| Transport | `server.budget.{available.bytes, inflight.bytes, inflight.requests}`, `server.sessions.{live, data, control, liveness}` and `server.rejected.{budget, session_cap, shutdown, no_response}` — pull metrics over the shared transport's diagnostics, the only visibility into the transport-side 503 gates |

Counters survive the module's internal restart retries on purpose (the registry is created once
per process and never reset), so totals read across a retry are cumulative.

## Design decisions

The decisions that shape the module, and what each one buys. This is the narrative distillation;
the complete numbered catalog (D1–D40, plus the functional and non-functional requirements it
answers to) lives in the module's in-tree developer README,
`src/wazuh_modules/inventory_sync_server/README.md`:

| # | Decision | Rationale |
|---|---|---|
| 1 | **A whole session is ONE request** (`FullSession`). No chunking, no gap tracking, no retransmission protocol. | The transport (TCP + HTTP) already guarantees ordered, complete delivery; re-implementing it above would only add states that can desynchronize. |
| 2 | **The HTTP response IS the result.** No acknowledgment messages, no out-of-band response channel. | Native request/response correlation: the agent always knows which session an answer belongs to, and a lost answer is just a retriable request. |
| 3 | **Idempotency instead of deduplication.** No session ids; re-applying a session converges to the same state (deterministic `_id`s, upserts that replace the document, version-guarded when `version > 0`). | Retry logic on the agent stays trivially simple, and the server needs no dedup state. |
| 4 | **No local persistence.** Sessions are applied straight from the request body; the scan context for VD sessions is built from the body in RAM. | Nothing to recover, compact, or wipe; restart semantics are "the agent re-POSTs". |
| 5 | **The in-flight byte budget is the size limit** — no per-request body cap by default. A session declaring more than the total budget answers `413`. | One limit that actually bounds memory, instead of two that can contradict each other. |
| 6 | **Per-agent ordering by sharding**, not by locking: `hash(agentId) % workers`, one connector per worker, group commit. | Ordering becomes a topology property; the indexer sees few large bulks; no shared connector state on the hot path. |
| 7 | **A `200` means flushed.** Bulk responses wait for the group commit; immediate sessions flush inside their own execution. | "The agent saw success" and "the indexer has the data" can never diverge. |
| 8 | **Checksum verification has no retry loop of its own on the server** (only the indexer client's, which repeats a retryable read within its retry budget). Mismatch answers `409`; the agent repeats the check and, once the mismatch is confirmed on every attempt, full-resyncs (a cleans + a full delta). | Retrying a deterministic comparison inside the server only delays the answer; whether to check again is the agent's call. |
| 9 | **VD sessions index their inventory first and scan synchronously; the scan gates the answer** — index → scan → `200`; a failed scan answers `500` with the inventory kept. | A VD `200` certifies both halves, and IT Hygiene never waits for the vulnerability scanner. |
| 10 | **Feed not ready ⇒ `503` + `Retry-After`, after indexing.** Nobody blocks waiting for the CVE feed. | The agent's re-send retries the scan; staged while the feed is not ready, its identical documents are no-ops in the indexer; threads are never parked on a download that can take minutes. |
| 11 | **A short scan-lane queue** with immediate `503` on overflow, and per-agent cross-lane exclusion through a shared registry. | Early rejection beats late timeout; the pipeline and the lane can never interleave one agent's operations. |
| 12 | **The scanner boundary is a neutral view interface** — no FlatBuffers types cross between the modules, in either direction. | The schema can evolve without recompiling the scanner; the adapter is one translation unit. |
| 13 | **Agent deletion is an endpoint with a visible result**, executed whole by the agent's shard worker. | The caller can retry a failed deletion instead of losing it silently, the `200` covers both halves, and deletion orders correctly against the agent's in-flight sessions. |
| 14 | **Ingress via remoted's authenticated `POST /stateful`** (per-agent `wazuh-agent+jwt` bearer), with the authenticated id cross-checked against the session's claimed identity (`403` on mismatch). | Identity is enforced at the edge AND at the application layer; the body stays opaque to remoted. |
| 15 | **The credential keystore socket lives in its own module** (`keystore_server`). | The manager API's indexer credentials do not depend on the ingestion module's lifecycle. |

### The idempotency contract

Decision 3 is not a convenience — it is the load-bearing property the whole failure model stands
on, so it is stated here as a contract: **every operation the pipeline applies must be
idempotent.** The mechanisms that make it hold today: document ids are deterministic
(`<cluster>_<agentId>_<documentId>`), every upsert is a scripted `update` that keeps the stored `wazuh.case` annotation (except an unversioned upsert too large for that form whose plain form fits, which the indexer client writes plain, replacing it — if neither form fits the write is refused: see its plain fallback in `src/shared_modules/indexer_client/README.md`), and a positive
document version makes it version-guarded with `external_gte` semantics (a replay of the same
version is rewritten by the script and answered `200`; for vulnerability-detection sessions stored
while the CVE feed is not ready, a replay of identical content is a no-op instead and the indexer
stores no new version of the document, whose annotation stays as it is; a version of 0 is an unversioned scripted
update). A `409` on the update means a concurrent writer — a group or metadata by-query of the same
agent applied by another node, or a user editing the annotation — refused it (the manager retries only its own writes: a user update that the indexer refuses because a manager write got there first is the editing client's to retry, for example the dashboard's); the update carries
`retry_on_conflict` (5), and a `409` that survives it is requeued by the client up to three times,
also bounded by the attempts option, the retry duration (15 s by default and at most, lower when configured lower) and the batch deadline (18 s at most, lowered with it; at the defaults,
at most 4 sends for consecutive surviving `409`s). Once that budget is spent the sessions that staged
that value fail with `503` so the agent sends them again (`RetryExhausted`); the batch deadline can answer first, through the `Unavailable` path: the same `503` with the generic body and no `Retry-After`, counted under the `unavailable` failure suffix instead of `exhausted`,
deletes address those same ids, and the by-query
paths (cleans, whole-agent deletion, metadata/group updates) are re-runnable by construction.
That is what makes every recovery in this module safe: a `500`/`503` answered to a whole batch, a
partially auto-flushed session, a group commit that died halfway, the sessions of a refused group
commit staged a second time — in all cases the agent re-POSTs
and the replay converges to the same indexed state
(`test_re_post_is_idempotent` in the module's integration QA pins the replay half). The contract's flip
side binds future work: an operation that is NOT idempotent — an increment, an append, anything
whose replay double-applies — cannot ride this pipeline as it is; adding one requires partial
acknowledgments or session-id deduplication first, i.e. a design change, not just a new handler.
