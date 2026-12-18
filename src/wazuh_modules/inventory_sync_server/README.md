# inventory_sync_server

Manager-side synchronization service for agent state data. A whole synchronization session
travels as ONE FlatBuffers `Message{FullSession}` request — relayed by remoted's authenticated
`POST /stateful` route over this module's Unix-domain HTTP socket — and the HTTP response IS the
session result. There are no acknowledgment messages, no retransmission protocol, and no local
session store: re-applying a session is idempotent, so the whole retry story is "the agent
re-POSTs".

The module also hosts two manager-internal routes for the Task Manager's dispatcher — whole-agent
deletion (`POST /_internal/agents/delete`) and on-demand rescans (`POST /_internal/vd/scan`) — and
runs vulnerability-detection sessions through a scan lane where the scan **gates** the answer: their
inventory is indexed first (D33), and a `200` for a VD session guarantees the scan ran (unless the node
runs no scanner, D23) AND the inventory was flushed.

Three documentation layers cover this module, each with its own job:

- **This README** — the developer's map: how the pieces fit, which invariants are load-bearing,
  where to touch what, and WHY it is built this way ([requirements](#requirements),
  [design decisions](#design-decisions-d1d40), [developer FAQ](#developer-faq)).
- **[`docs/ref/modules/inventory-sync-server/`](../../../docs/ref/modules/inventory-sync-server/README.md)**
  — the operator- and integrator-facing reference:
  [architecture](../../../docs/ref/modules/inventory-sync-server/architecture.md),
  [API reference](../../../docs/ref/modules/inventory-sync-server/api-reference.md),
  [configuration](../../../docs/ref/modules/inventory-sync-server/configuration.md),
  [metrics](../../../docs/ref/modules/inventory-sync-server/metrics.md),
  [schemas](../../../docs/ref/modules/inventory-sync-server/flatbuffers.md),
  [test tools](../../../docs/ref/modules/inventory-sync-server/test-tools.md).
- **[`tools/manager_benchmark/`](../../../tools/manager_benchmark/README.md)** — the load and
  contract harness that measures this module end to end (see
  [Load & benchmarking](#load--benchmarking)).

Where a deletion comes from is [`os_auth`](../../os_auth/README.md)'s story: why authd records it as a
Task Manager row instead of calling this module, why it delays it, and what an id that still owes a
purge means for enrollment.

## Requirements

Distilled (and translated) from the migration's design corpus, where they were extracted from the
legacy module's observable behavior before this rewrite. They are inlined here because the corpus
is not part of the repository, and the D-numbers they cite are the [design decisions](#design-decisions-d1d40)
below. Status: **kept** = the module provides it; **superseded by D-n** = deliberately replaced.

### Functional (RF)

| # | Requirement | Status |
|---|---|---|
| RF-1 | Ingest synchronizations from the 5 agent producers (syscollector, syscollector-VD, FIM, SCA, agent-info) across every `Mode` | kept |
| RF-2 | Per-document Upsert/Delete with a mandatory `id` and optional external versioning (`version > 0` → versioned upsert, `version` 0 → unversioned upsert); a scripted upsert keeps the stored `wazuh.case`; an unversioned upsert too large for that form is written plain when its plain form fits (else refused) and replaces it, see [fallback](../../shared_modules/indexer_client/README.md#encoding-per-kind) | kept |
| RF-3 | `ModuleFull` = delete-and-reindex per declared index; `ModuleDelta` = apply the delta | **superseded by D19** — no `ModuleFull`; a full resync is `Cleans` + `ModuleDelta` |
| RF-4 | `DataClean`: per-index deletion on the agent's request — the ONLY cleanup path for `wazuh-states-vulnerabilities` | kept |
| RF-5 | `DataContext`: session data for VD that is NEVER indexed | kept |
| RF-6 | `ModuleCheck`: checksum-of-checksums (SHA-1 of the ordered concatenation of `checksum.hash.sha1`), answering ok/mismatch/error | kept (single attempt — D16) |
| RF-7 | Metadata/Group delta with the `state.document_version <= global_version` guard + check repair; mutual exclusion with same-agent data sessions | kept (exclusion is free: shard FIFO) |
| RF-8 | Answer with the `Status` semantics the agent implements, including `Processing` vs terminal | **superseded by D2** — the HTTP response IS the result; no ack messages |
| RF-9 | VD orchestration: trigger VDFirst/VDSync with their gates (feed ready, `feed_offset` validation, VDFirst dedup) and expose in-flight-session queries + per-agent lock to the scanner | kept (as the scan lane + `ServerScanCoordinator`; the scanner gets the per-agent fence and quiesce wait, not a query of in-flight sessions) |
| RF-10 | Whole-agent deletion sweeping the agent's indices, retriable | kept, and widened past the original `wazuh-states-*` to `AGENT_DELETION_SCOPE_BY_QUERY` + `AGENT_DELETION_SCOPE_BY_ID` (`POST /_internal/agents/delete`; the Task Manager's dispatcher is the only caller, authd the only producer — D21) |
| RF-11 | `_id = {cluster}_{agent}_{id}` and cluster scoping on every operation | kept |
| RF-12 | Admission limits: session cap and a global byte budget | kept (`max_inflight_bytes`, `max_parallel_connections`, `sync_queue_bytes`), plus a per-agent cap on pending sessions (D28) |
| RF-13 | Recovery on agent restart (new session replaces the old) and on modulesd restart (transient state is discardable) | kept (trivially: there is no session state — D1/D9) |

### Non-functional (RNF)

| # | Requirement | Where it lands |
|---|---|---|
| RNF-1 | Preserve the 9 security controls: anti-spoofing, index allowlists, authoritative `wazuh.*` overlay, strict JSON, `external_gte` guard, idempotency, admission quota, cluster isolation | [Validation](#validation-syncfullsessionvalidator), [the allowlist](#the-allowlist-syncstateindexallowlisthpp), the overlay in `sessionProcessor` |
| RNF-2 | No head-of-line blocking: no sleeps or unbounded waits on the completion path | sharding + the VD lane; a slow agent/scan delays only its shard/lane |
| RNF-3 | Explicit backpressure at admission and ingestion (no silent drops) | the five `503` gates (D28's per-agent cap included); every refusal is an HTTP answer |
| RNF-4 | Every abort observable by the agent | deferred responders always answer (weak captures → `503`; batch abandoned on stop → `503`) |
| RNF-5 | Deterministic teardown; no half-built startup states | [Lifecycle](#lifecycle-the-facade): phased build, reverse teardown, startup gate |
| RNF-6 | Unit-testability of the orchestration | seams: `IIndexerConnectorSync`, `IVdScanner`, test hooks ([Tests](#tests)) |
| RNF-7 | Observability: effective config and metrics exposed | debug dump of every tunable + `GET /metrics` ([Statistics](#statistics-d18)) |
| RNF-8 | An explicit interface toward VD instead of shared internals | `IVdScanner` + the scanner's neutral views (D20) |
| RNF-9 | The keystore socket's fate decided OUTSIDE this module | the `keystore_server` module (D11) |
| RNF-10 | Satisfy the indexer-connector synchronization contract (REQ-SYNC below) — preconditions, not nice-to-haves, once the endpoint is synchronous | the pipeline's connector-per-worker design |

### Indexer-connector synchronization (REQ-SYNC)

The connector-locking contract extracted from the legacy module's failure modes; the sharded
pipeline satisfies it structurally rather than by discipline:

| # | Requirement | How |
|---|---|---|
| REQ-SYNC-1 | Locking contract explicit and verifiable, not a caller convention | one PRIVATE adapter per worker over one shared `indexer_client` Client — no shared staging to lock |
| REQ-SYNC-2 | Never HTTP nor sleeps under the staging mutex | staging and I/O both live on the worker; nothing else contends |
| REQ-SYNC-3 | Completion notifies with per-session ownership, not a global vector + flag | `registerNotify` is NOT used at all; `flush()` returning is the signal |
| REQ-SYNC-4 | Ack only after the WHOLE session is durable | group commit answers after its flush; "200 means flushed" |
| REQ-SYNC-5 | The completion path must not hold the connector lock waiting on third parties | scans run on their own lane; immediates cut the batch and own their I/O |
| REQ-SYNC-6 | Bounded retries (no infinite 429 loop holding the agent's connection) | connector retry ceilings are configuration; a stuck shard delays only its agents |
| REQ-SYNC-7 | Preserve the wait-free availability monitor | one shared `IndexerSession`, one monitor per process |
| REQ-SYNC-8 | Redesign the notify/flag model BEFORE parallelizing completion | moot: there is no notify model to misuse |

### VD handoff (REQ-VDQ)

| # | Requirement | Status |
|---|---|---|
| REQ-VDQ-1 | Enqueue AFTER building the scan context, in RAM, byte-bounded | kept (the lane queues validated sessions; contexts are built in the worker from the request body) |
| REQ-VDQ-2 | Per-agent FIFO, one scan in flight per agent | kept (`AgentInFlightRegistry`) |
| REQ-VDQ-3 | Feed/dedup gating moved to admission/consumer — the producer never blocks waiting for the feed | kept (the feed check answers `503 + Retry-After` in the lane, after the inventory is indexed — D17, D33) |
| REQ-VDQ-4 | No silent drop; degrade with explicit coalescing | **superseded by D22** — the lane is short and synchronous; a full lane answers `503` and the agent re-POSTs (nothing to coalesce) |
| REQ-VDQ-5 | Redefine the ack contract for VD sessions (scan decoupled from ack) | **superseded by D22** — the OPPOSITE was chosen: the scan gates the response; `200` guarantees scan + ingest |
| REQ-VDQ-6 | Two-phase shutdown: stop admitting → drain/abort → reset the orchestrator | kept (lane stop before scanner reset; coordinator unregisters first) |
| REQ-VDQ-7 | REAL scan parallelism needs scanner work (shared_lock + per-worker chains), not just a queue | **kept** — `ScanOrchestrator` now takes a `shared_lock` and checks out a per-slot `Slot` (its own orchestration chains) for each scan; `vd_workers`/the scanner's `scanWorkers` both default to half the host's cores (minimum 1) and can be overridden with an explicit value |
| REQ-VDQ-8 | Feed-update coordination reformulated over queue state, not module internals | kept (`ServerScanCoordinator` answers from the shared `AgentInFlightRegistry` alone: pause + bounded quiesce wait) |
| REQ-VDQ-9 | No RocksDB in the VD path (or at all) | kept (D9 — the module has NO local store) |
| REQ-VDQ-10 | Queue observability: depth, ages, outcomes, durations | kept (`vd.lane.*`, `vd.scans.*` metrics — see [Statistics](#statistics-d18)) |

<a id="design-decisions-d1d31"></a>

## Design decisions (D1–D40)

The numbered decisions the requirements above refer to, in their original numbering. The
[official architecture page](../../../docs/ref/modules/inventory-sync-server/architecture.md)
carries the narrative version of the load-bearing ones; this is the complete catalog.

| # | Decision |
|---|---|
| D1 | The whole session in ONE request (`FullSession`) — no GapSet, no retransmission protocol |
| D2 | The result IS the HTTP response (status + JSON body); no FlatBuffers ack messages |
| D3 | No session/idempotency id: re-applying a session is idempotent; dedup would be manager-internal and is unnecessary |
| D4 | `seq` fields are unused — order is the vector's order |
| D5 | No body cap of its own: `max_body_size` defaults to unlimited; the effective session limit is `max_inflight_bytes` (declaring more than the TOTAL budget ⇒ `413`) |
| D6 | `mode=ModuleDelta` + `payload=Cleans` is accepted — the mode is non-significant for cleanups; routing is by payload |
| D7 | One checksum per request, enforced by the SCHEMA (`SessionPayload` references `ChecksumModule` directly, no vector wrapper) |
| D8 | A valid `SyncData` has `values` ≥ 1 (`contexts` optional); contexts-only or empty ⇒ `400` |
| D9 | No RocksDB anywhere in the module: scan context is built from the request body in RAM |
| D10 | Whole-agent deletion becomes its own endpoint (revised by D21) |
| D11 | The keystore socket moves to its own minimal module (`keystore_server`) |
| D12 | The new schema lands even if it breaks the agent's build (parallel teams; `TARGET=manager` unaffected) |
| D13 | Ingress via remoted's authenticated `POST /stateful` (`wazuh-agent+jwt` bearer per agent, opaque forward) |
| D14 | The server endpoint is `POST /stateful`, mirroring remoted's route name |
| D15 | The deletion endpoint is NOT exposed through remoted: UDS-local consumers only |
| D16 | Checksum verification is single-attempt — no retry loop (the legacy did 5×10 s) |
| D17 | CVE feed not ready (or the scanner enabled here but still starting up) ⇒ `503 + Retry-After` for VD sessions — nobody blocks waiting for the feed. Since D33 the check runs in the lane AFTER the session's inventory is indexed; admission no longer refuses VD sessions for the feed |
| D18 | Statistics deferred at first, shipped later against greppable placeholder markers (now [implemented](#statistics-d18)) |
| D19 | `Mode` has no `ModuleFull`: a full resync is composed as `Cleans` + `ModuleDelta` with the full dataset — no special case in the server. Acks/`End`/`seq`/batching were REMOVED from the schema, not merely unused |
| D20 | The server→VD boundary is FlatBuffers-free: the scanner's neutral C++ view structs — the scanner never includes this schema's header |
| D21 | Only authd deletes agents: the legacy `wm_database` delete path was removed, not migrated |
| D22 | VD scans are SYNCHRONOUS and decide the response: index → feed and `feed_offset` checks → scan → `200`; scan fails → `500` (`503` with the indexer unreachable) with the inventory kept; lane full → `503`; legitimate skip (scanner disabled) indexes and answers `200`. Stronger than the legacy, which answered success even when the scan failed. Until D33 this lane scanned first and indexed only after a successful scan |
| D23 | A VD session addressed to a node whose scanner is not running (vulnerability detection disabled, or failed to start) skips the `feed_offset` version check and takes D22's legitimate-skip path: the inventory is indexed, nothing is scanned, `200`. Gated on the scanner, NOT on the node's offset reading 0 — a running scanner reports 0 too while the content manager's offset store is not answering yet, and skipping the check there would answer `200` for packages that were never scanned on a node whose vulnerability detection IS enabled. A feed that is merely still loading never reaches the gate: D17 answers it `503 + Retry-After`, after the inventory is indexed (D33) |
| D24 | Agent JSON nested more than 256 levels (`common/jsonNestingDepth.hpp`, the engine's `Json::MAX_DEPTH`) never reaches nlohmann. `/stats` and `/config` answer it with `400`. On `/stateful`, an upsert's `data` string is skipped with a WARN, like any other bad document. The check is a scan of the raw bytes that runs before parsing, not a parser option. nlohmann parses iteratively, but its `dump()` and copy constructor recurse once per level: about 60k levels overflow an 8 MiB stack, and zstd lets that body cross remoted in a few dozen bytes, so no body or byte cap bounds the depth. Checking the bytes keeps any deep DOM from being built, whichever nlohmann version is vendored. The FlatBuffers envelope of `/stateful` needs no cap (the Verifier bounds it), but the JSON strings it carries do. The VD lane reads them with simdjson ondemand, which is iterative and capped at 1024 |
| D25 | A `/stateful` message may not reach more bytes than it carries. After the Verifier passes, validation charges every string, byte vector, vector slot and table that the message can reach the **minimum** each one takes when encoded on its own. It answers `400` when the total is larger than the decoded body. Strings are charged 4 + length + 1, byte vectors 4 + length, each vector slot 4, and each table 4 plus 4 for each offset field it carries. The walk covers the `Start` strings and its `index`/`groups`, `SyncData.values`/`contexts` and `Cleans.items`. This corrects D24's "the Verifier bounds it": the Verifier bounds depth and the table count (1,000,000), but it never checks that two offsets point at different bytes. N four-byte slots can therefore name one multi-MiB string or table, and every slot was copied (`Start`) or parsed, dumped and staged (`SyncData`) again. A sub-5 MiB body asked for terabytes, and that is a modulesd OOM. A buffer whose objects are not shared always passes, because each one really occupies at least what it is charged. The rule therefore becomes a wire contract: agents must not deduplicate strings or tables in a `FullSession` (`CreateSharedString` and the like), and none in this tree does. Runs before any copy or parse: O(elements), no allocation |
| D26 | `Start.groups` carries at most 128 entries of at most 255 bytes each, mirroring `MAX_GROUPS_PER_MULTIGROUP`/`MAX_GROUP_NAME` (`defs.h` is not included from C++, so the values are restated in `fullSessionValidator.hpp`). `Start.index` carries at most 64 entries of at most 255 bytes each (the indexer's limit on an index name). Anything over is `400`. D25 already stops aliasing; these caps bound what an honest-shaped message can make every document repeat, because `groups` is copied into each staged document |
| D27 | A document whose `_id` (`{cluster}_{agent}_{id}`) is longer than 512 bytes, the indexer's limit, is skipped with a WARN like any other bad document (D24's family), instead of being staged and rejected by the indexer. That rejection would fail the whole group commit and every co-batched session with it, on every retry. Documents the strict state mapping would reject are deliberately **not** pre-validated: mirroring the templates in the server would be a second copy of the mapping to keep in sync. Such a document still fails its batch through the [failure mapping](#the-pipeline-syncsyncpipeline-syncsessionprocessor). Attributing a rejection to the session that owns the item is a known follow-up, not done here |
| D28 | One agent may have only `inventory_sync_server_max_sessions_per_agent` sessions (default 2) admitted and not yet answered, across the pipeline and the scan lane, counted by the validated agent id. One more is answered `503` and counted as `sync.agent_busy.total`. remoted caps what an agent has open on its side, but it gives up at its downstream deadline (`remoted.downstream_stateful_response_timeout`, 20 s) and frees the agent's slot there, while nothing here cancels admitted work. Without a count of its own, one agent could re-send on every timeout and fill the global `sync_queue_bytes` and the scan lane for everyone. The count is taken right after validation (`AgentSessionLimiter`) and released when the session is answered: the endpoint wraps the responder in an `AdmittedSessionResponder`, and the worker, the lane or a shutdown always answers through it, whether or not anyone is still listening. Two is the session being applied plus one re-send after such a timeout. The re-sends after that are refused instead of queued as duplicates of work already in progress. Kept as a count, not deduplicated by session: the server has no session id (D3) |
| D29 | Nothing an agent sends can make `stageBulk()` throw. A throw there fails the worker's whole open batch, other agents' co-batched sessions included, because the pipeline cannot tell it from a connector failure (the buffer state is unknown after a failed `bulkIndex`). Two inputs did. A non-object value on the overlay's path (`"wazuh":"x"`, `"wazuh":{"agent":[1]}`, …) made `operator[]` throw, so the overlay is now built once per session and applied with `merge_patch()`, which replaces such a value; the agent's other `wazuh.*` fields survive, as before. `Start` strings that are not valid UTF-8 made every document's `dump()` throw (nlohmann checks UTF-8 when serializing, the Verifier never looks inside a string), so validation answers them `400` (step 9, after D25), with nlohmann's own `dump()` as the judge. As a backstop, any other `nlohmann::json::exception` while building a document skips that DOCUMENT with a WARN (D24's family). Only connector errors still leave `stageBulk()`, and those really do poison the batch |
| D30 | A by-query (metadata, groups, a Cleans deletion, the by-query half of a whole-agent deletion) whose version-conflict allowance runs out is answered `503` with `Retry-After` and the reason body `indexer contention`, counted as `sync.indexer.conflict.exhausted`, not `500`. The connector reports it as `ConflictsExhausted`, apart from a shard failure: nothing was corrupted, every document the query reached is at the version a writer left it, and what kept the conflicts alive through three attempts is a competing writer of the same agent's documents, almost always a duplicate of the same session re-sent by the agent after remoted stopped waiting (D28). A `500` is read as a server failure by the agent, by remoted's counters and by the QA gates; the contention is retryable, so it is told apart and the delay (the connector's own `max_retry_duration_seconds`: the first copy cannot keep conflicting longer than its allowance) keeps the re-send from racing the first copy again. The rewrite the groups query does on every document of the agent stays: the version stamp it sets is the fence the bulk path's `external_gte` deltas are ordered against, so an unstamped document would let a stale delta through |
| D31 | `ServerScanCoordinator`'s quiesce wait does not count the CALLER's own scan-lane hold. An on-demand rescan (`POST /_internal/vd/scan`) runs `triggerAgentScan()` synchronously on the lane worker that acquired the agent, and the scanner fences that agent from inside the scan; the wait counted the lane's own hold as in flight, so every on-demand scan waited the full 30 s bound for itself before scanning. The registry records the thread of each acquisition and `waitUntilIdle(…, ignoreCallersScanHold)` treats a scan-lane hold of the calling thread as idle. Nothing else is exempt: a pipeline session, or a scan another thread holds, is still waited for. The fence is not simply skipped for on-demand scans because the scanner, behind the neutral boundary, does not know who holds what; the registry does |
| D32 | The allowlist names the agents' state indices exactly (`AGENT_STATE_INDICES`), it does not match them by prefix. With a prefix, a session could name any `wazuh-states-inventory-<x>`, `wazuh-states-fim-<x>` or `wazuh-states-sca-<x>`: an index with no template, which the indexer creates on the first write with the mapping the agent's document implies (and one more index and its shards for each new name); an index that does not exist, in a delete; or a name the indexer refuses. The last two fail the bulk they travel in, and a bulk carries the co-batched sessions of other agents on the same worker. The price is a coupling: a new agent state index needs its name added here together with its index template, and an agent that names one this manager does not know has those documents skipped with the usual WARN |
| D33 | A VD data session's inventory is indexed BEFORE its scan. Admission no longer checks the CVE feed; the lane stages and flushes the inventory, then checks the feed (`503 + Retry-After`, the body the agent matches), the `feed_offset` (`409`) and runs the scan (`500`, or `503` with the indexer unreachable). The inventory belongs in the indexer whatever the scanner does: before, IT Hygiene's system, packages and hotfixes stayed empty for as long as the feed loaded, the baseline was pending or the scan failed. The answer still waits for the scan: a `200` to a VDFirst is what makes the agent persist `vd_first_sync_completed`, so it only leaves once the scan returned, and every other answer makes the agent re-send the same session. That re-send is the retry, also across a manager restart between indexing and scanning. A connector failure answers before any scan; documents the indexer rejected do not stop it (the scan runs and the session is then answered `500`, as when the inventory was indexed after the scan), and a session that indexed nothing still waits for the scan. Because every refused cycle now re-sends the agent's whole snapshot, the lane stages a session it will refuse for the feed with `UnchangedDocument::Skip`: a versioned upsert whose document equals the stored one is a no-op in the indexer (no new document version, no replica write). It reads the feed state before staging for that; every other session, and VD sessions with the feed ready, write identical documents again, so they never pay the comparison. Known limitation: packages in the indexer no longer imply a completed first scan. An agent whose inventory was indexed without a successful scan and that then disconnects is scanned by the master's disconnected-agent sweep, with alerts, on the next feed update that brings new data; an operator's on-demand scan of such an agent alerts too |
| D34 | A `/stateful` session may not make the server write more than `inventory_sync_server_session_metadata_budget_mb` (default 1024 MiB) of agent metadata. The `Start` strings and groups are copied into every upserted document, so what a session costs at the indexer is the bytes of that metadata times its upserts, whatever the body weighs: a few MiB of minimal documents under the largest groups list D26 allows (128 names of 255 bytes) become tens of GiB. Validation multiplies the two (step 10, after D29; deletes carry no document and are not charged) and answers `413` over the budget, the status the agent already reads as "too large" and reports at WARNING. Neither factor is capped further on its own: the groups are within the product's limits and a large inventory is legitimate. Only their product is refused. The budget does not depend on a per-string cap on `Start`, and holds with or without one. The refusal is logged at WARN, throttled, with the agent id, because the agent re-sends the same session every cycle and its inventory stops updating until an operator acts | `fullSessionValidator.cpp` (`stampedBytesPerDocument`, `stampedDocuments`), `syncEndpoint.cpp` |
| D35 | A group commit that fails because of what one session carried fails that session only. The adapter keeps, for each session of the open batch, the operations it staged, and `flushSessions()` answers every session from the per-item results of the `_bulk` that carried them: the session whose document the indexer refuses gets the failure by its cause, the others get `200`. Nothing is staged or sent a second time. A failure that says nothing about one session (an exhausted retry budget, an unavailable indexer, the batch deadline) reaches every session whose operations it left unresolved. This is the follow-up D27 names | `indexerClientSyncAdapter.cpp` (`flushSessions`), `syncPipeline.cpp` (`flushAndRespond`) |
| D36 | A document id that is not valid UTF-8 is skipped with a WARN, like any other bad document (D27's family). The id is written into the bulk action line escaped but not validated, and the indexer refuses a request whose JSON is not UTF-8: one such id failed the whole group commit. D35 confines a refused document to its session, but a request the indexer cannot parse is refused whole, so the owner's valid documents would be lost with it. The predicate is strict RFC 3629 (no overlong forms, no surrogates, nothing above U+10FFFF) and works on a length, because a FlatBuffers string may hold a NUL. Only the agent's part of the `_id` is asked: the cluster name and the agent id are the manager's | `common/utf8.hpp`, `sessionProcessor.cpp` |
| D37 | `/stats` and `/config` store the agent's `modules` as they arrive, by design: no allow-list of module names and no check of the keys inside a module. A module, metric or option the agent adds reaches the index with no change here and none in the index template, which is the property the two routes were built for. What judges the content is the template (`wazuh-agent-stats`, `wazuh-agent-config`, maintained in wazuh-indexer-plugins): `dynamic: strict_allow_templates`, a dynamic template under the module subtree only, and the index's field limit. The consequences are accepted and documented in the operator reference: the type of an undeclared key is set by its first writer, every new key counts against the field limit all agents share, and a document the indexer refuses is logged by the connector while the agent keeps its `200`. Mirroring the template here would be a second copy of the mapping to keep in step, the same reason D27 gives for the state indices | `configEndpoint.cpp`, `statsEndpoint.cpp` |
| D38 | An operation the library refuses while it is staged (over the payload limit, quota, a closing client) marks its session failed with that cause and stops staging the rest of it; it does not throw, so the open batch and its other sessions are not affected. The cause is the library's, translated once (`translateCause()`), so a spent retry budget or an unavailable indexer is answered `503` and a refused document `500` whether it was found while staging or at the flush | `indexerClientSyncAdapter.cpp` (`stage`, `translateCause`) |
| D39 | Each `Start` string copied into every document of the session (`agentname`, `agentversion`, `architecture`, `hostname`, `osname`, `osplatform`, `ostype`, `osversion`) carries at most 255 bytes (`MAX_START_STRING_BYTES`, the `MAX_AGENT_HOST_FIELD_BYTES` that `/stats` and `/config` already apply to the same fields). The agent keeps each host string in a 256-byte buffer, and names and versions are far shorter. Anything over is `400` with the reason `Start.<field> exceeds 255 bytes`, for every payload type, checked right before D26's list caps and so before any copy. This completes D26, which bounded the two lists only. The eight fields are listed once in the validator (`stampedStrings()`), and both this cap and D29's UTF-8 check walk that list |
| D40 | D37 stands (no allow-list, no copy of the template), with one addition: `/stats` and `/config` refuse a report whose fields the index could not hold, instead of accepting it for an asynchronous write the indexer then refuses unseen. `reportFieldsViolation()` walks `modules` once, iteratively, and answers `400` for more than 1000 distinct fields (`MAX_REPORT_FIELDS`, the index's `total_fields.limit`), more than 16 levels of member names (`MAX_REPORT_FIELD_DEPTH`, the index's `depth.limit` of 20 less the levels `modules` is mounted at), a member name over 255 bytes (`MAX_REPORT_FIELD_NAME_BYTES`, the value of the other agent-supplied strings), or a member name that is empty, holds a control character or has an empty dotted segment. Fields are counted as the indexer maps them: a name is split at its dots, an array adds no level and its elements share their fields, so the long lists a configuration carries cost what one entry does. The limits are compile-time constants restated from the index settings, not read from the indexer and not configurable: the reports the agent builds stay well inside them, and a limit an operator could raise past the index's own would bring the silent refusal back. The bounds are per report and do not partition the mapping between agents; that would need the template to stop mapping agent-named keys as fields, which is the template's to decide (D37) | `common/reportFieldBounds.hpp`, `configEndpoint.cpp`, `statsEndpoint.cpp` |

## Layout

```
inventory_sync_server/
├── include/
│   ├── inventory_sync_server.h        # C ABI: config struct + start/stop (the ONLY shared header)
│   ├── inventorySyncServer.hpp        # C++ convenience wrapper over the C ABI
│   └── inventorySyncServerTestHooks.hpp # factory-override hooks for tests (indexer fakes)
├── src/
│   ├── inventorySyncServer.cpp        # extern "C" entry points -> facade
│   ├── inventorySyncServerFacade.hpp  # lifecycle: worker thread, startup gate, build/teardown order
│   ├── inventorySyncServerTestHooks.cpp # the factory-override hooks declared in include/
│   ├── schema/syncSchema.hpp          # THE binding to the generated FlatBuffers code (alias fb::)
│   ├── common/                        # agentId (canonical id), clusterIdentity, metricNames (D18),
│   │                                  #   jsonNestingDepth (D24), agentMetadataLimits (D26, D39 + /stats, /config),
│   │                                  #   utf8 (D36), reportFieldBounds (D40)
│   ├── http_server/                   # udsHttpServerConfig: C-ABI config -> the shared transport's config
│   ├── endpoints/                     # route policies: syncEndpoint (POST /stateful),
│   │                                  #   deleteAgentEndpoint (POST /_internal/agents/delete),
│   │                                  #   vdScanEndpoint (POST /_internal/vd/scan), stats, config
│   │                                  #   (+ reportedAgentMetadata: the agent's groups/host they copy),
│   │                                  #   metricsEndpoint (GET /metrics)
│   ├── indexer/                       # seam over the shared indexer_client: interfaces, adapters, the deletion sweeper
│   ├── sync/                          # the ingestion pipeline:
│   │   ├── agentSessionLimiter.hpp    #   per-agent cap on pending sessions (D28)
│   │   ├── fullSessionValidator.*     #   request-level validation (verifier, identity, shape)
│   │   ├── sessionProcessor.*         #   per-session application (stage bulks, immediates, deletes)
│   │   ├── syncPipeline.*             #   sharded workers + group commit + batch cut
│   │   ├── stateIndexAllowlist.hpp    #   which indices an agent session may touch
│   │   └── syncQueryBuilder.hpp       #   the update/check queries (metadata, groups, cluster scope)
│   └── vd/                            # the vulnerability-detection lane:
│       ├── IVdScanner.hpp             #   what the lane needs from a scanner (feedReady, scan, scanAgent)
│       ├── vdScannerFactory.hpp       #   declares makeProductionVdScanner()
│       ├── vdScannerAdapter.hpp       #   BasicVdScannerAdapter<TFacade>: the adapter body, facade-agnostic (unit-tested over a fake)
│       ├── vdScannerAdapter.cpp       #   the ONE TU that includes the scanner's headers
│       ├── vdScanLane.*               #   bounded queue + workers: index -> feed/offset -> scan -> respond
│       ├── agentInFlightRegistry.hpp  #   per-agent cross-lane exclusion (pipeline <-> lane)
│       └── serverScanCoordinator.hpp  #   the per-agent fence feed-update scans put on sessions
├── test/unit/                         # one GTest binary: inventory_sync_server_utest
├── testtool/                          # inventory_sync_server_testtool (VD integration driver
│                                      #   + the QA suite's --serve/--no-vd server harness)
├── qa/                                # integration QA: pytest over the real socket + OpenSearch
└── tools/                             # stdlib-only UDS drivers
    ├── send_sync.py                   #   smoke sender: health probe, every transport rejection
    └── send_delete_agent.py           #   POST /_internal/agents/delete, with optional indexer before/after
```

Two style rules keep the layout navigable: every submodule is included by prefix
(`"sync/syncPipeline.hpp"`, `"vd/vdScanLane.hpp"` — `src/` is on the include path), and the
schema is only ever named through `invsync::schema::fb` (see [Schema](#schema)).

## C ABI

`include/inventory_sync_server.h` is the only header modulesd's C shim
(`wazuh_modules/src/wm_inventory_sync_server.c`) sees:

```c
int  inventory_sync_server_start(full_log_fnc_t callbackLog,
                                 const inventory_sync_server_config_t* configuration);
void inventory_sync_server_stop(void);
```

The config is a typed POD struct rather than a `cJSON*` blob: every field is a scalar or a path,
so a typo in a key name is a compile error rather than a silently-ignored option. The one
exception is `indexer` — the `<indexer>` block travels verbatim as nested `const cJSON*` because
its schema belongs to the shared indexer connector, and mirroring it field-by-field here would
mean chasing that schema forever. The extern "C" layer converts it once (print/parse) into the
`nlohmann::json` the connectors consume.

Sentinel convention: an int `<= 0` or an empty string means "the caller has no opinion, use the
module default" — so every default lives in exactly one place, this module. Ranges are enforced
by the shim at CONFIGURATION time (`getDefine_Int_default` aborts on out-of-range), which is what
makes `wazuh-manager-modulesd -t` catch bad values instead of the module dying later.

`start()` returning non-zero (or the .so failing to load) is treated by the shim as fatal to
modulesd: a manager that looks healthy while silently lacking inventory ingress is worse than one
that refuses to start.

## Lifecycle (the facade)

`InventorySyncServerFacade` (singleton, `src/inventorySyncServerFacade.hpp`) owns one worker
thread and the canonical cooperative-shutdown lifecycle (atomic flag + condition_variable +
join). Its start path is split in two phases on purpose:

- **Phase A — synchronous, fail-fast** (`start()`): validate the socket path (a path that can never
  bind is fatal, not retriable), copy the config, launch the worker thread. Errors here are
  returned to the shim, which refuses the module.
- **Phase B — asynchronous, retried**: build the indexer stack and the processing stages, then
  open the socket. This runs on the worker thread and is retried on every heartbeat
  (`INVENTORY_SYNC_SERVER_HEARTBEAT_SECS`, 60 s), because its usual failure mode — an indexer
  that has not started yet — heals on its own.

Phase B resolves every tunable, then builds in dependency order; each successfully built stage is
memoised so a retry never rebuilds what already works:

1. `AgentInFlightRegistry` — created FIRST (in the attempt's configuration snapshot) and reset
   LAST, because both the pipeline and the lane hold release listeners pointing into it.
2. The `indexer_client` runtime handle — owned by modulesd's main thread and validated against
   `<indexer>` before the fork; building the `Client` throws on nonsense but does NOT require the
   indexer to be reachable. That split is the startup gate's contract: **gate on "configuration is valid",
   never on "host is up"**, so the indexer is free to start after modulesd.
3. The `indexer_client` `Client` (one consumer, two buckets: `inventory` and `agent-state`, used by
   `/stats`, `/config` and the by-id deletes) and the `AgentDeleteSweeper` over its query handle.
4. `SyncPipeline` (with the registry): ONE sync connector PER WORKER, worker 0 reusing the sync
   connector above, which also serves as the admission-check slot the endpoint sees. Then the
   `VdScanLane` with its own `vd_workers` connectors and the production `IVdScanner` adapter, and
   the `ServerScanCoordinator` registration.
5. The HTTP server, with routes capturing every dependency **weakly**.

The weak captures are the shutdown design: `stop()` walks the stages in reverse (coordinator
unregister → lane stop → scanner reset → pipeline stop → registry reset → connectors → session),
and a request that races the teardown finds an expired `weak_ptr` and answers `503` instead of
touching freed state. Two details of that order are non-obvious and load-bearing:

- The pipeline abandons an OPEN batch on stop — everything staged-but-unflushed is answered `503`
  WITHOUT flushing, because shutdown must not wait on indexer I/O and the agents simply re-POST.
- The registry is reset only after both consumers are joined; resetting it earlier would leave
  release listeners with dangling `this` pointers across a stop/start cycle.

### The indexer adapter (`indexer_client`)

Sync I/O goes through `IndexerClientSyncAdapter` (`src/indexer/indexerClientSyncAdapter.*`), an
`IIndexerConnectorSync` over the shared `indexer_client` library. Neither this module nor the vulnerability scanner links the legacy connector library, directly or through content_manager.

- **One `Client`, two buckets.** The module registers the consumer `inventory_sync_server` with the
  buckets `inventory` and `agent-state` (the runtime rejects a second `Client` of one consumer, so both
  specs go in one `IndexerClientFactory(…, std::vector<BucketSpec>)` call); one adapter per
  pipeline or scan-lane worker shares `inventory`. Each adapter
  takes `writer("inventory")` and `query()` once at construction (they are null after
  `requestClose()`, in which case construction throws).
- **Bucket spec** (`inventoryBucketSpec`): `bulk.maxBytes` = `indexer_sync_connector_max_bulk_size`;
  `quotaBytes = clamp(max(64 MiB, bulk + 2048 + 1 MiB), <= global quota)`, with the bulk clipped
  and a WARN when it does not fit; retry attempts/duration/delay from the `indexer_sync_max_retry_*`
  options; overflow `Block` (2 s in production); 409 is success for deletes, but every upsert (plain `Index` and
  `IndexVersionedScript`) overrides it per operation with `Retry`: each upsert is a scripted `update` that keeps the
  stored `wazuh.case` (`PRESERVED_PATH`, `WriteMode::ReplacePreserving`), so a concurrent write of the same document
  (a group or metadata by-query of the same agent, or a user editing the annotation) can make it answer 409.
  `retry_on_conflict` = `UPDATE_RETRY_ON_CONFLICT` (5) retries inside the indexer; a 409 that survives it is requeued
  by the client at most `CONFLICT_REQUEUE_CAP` (3) times, also bounded by `indexer_sync_max_retry_attempts`, the
  bucket's retry duration (15 s by default and at most; a shorter configured duration lowers it) and the batch deadline (18 s at most; lowered with the retry duration: `clamp(d + 3 s, 5 s, 18 s)`), and then fails the session (`RetryExhausted`, `503`). Batch expiry is not `RetryExhausted`: it answers through the `Unavailable` path, the same `503` with the generic body and no `Retry-After`, counted under the `unavailable` failure suffix.
  At the defaults that is at most 4 sends for consecutive surviving 409s, and a requeued operation holds its
  worker's pending chunk for about 7 s of nominal backoff (varied by jitter and request time). Ambiguous 5xx is
  retried; not ordered. The `agent-state` bucket (`POST /stats`, `POST /config`) keeps plain writes.
  An unversioned upsert whose scripted form does not fit `indexer_sync_connector_max_bulk_size` while its plain form
  fits is admitted as a plain `index` by the library; once applied, that write removes the stored `wazuh.case` (the
  document sent never carries one). It is counted per admission
  in `indexer_client.bucket.inventory_sync_server.inventory.preserving_fallbacks` and reported by a rate-limited
  WARN. A versioned upsert never falls back: it is refused (`DocumentRejected`).
- **Restoring upserts** (`bulkIndexRestoring`). While the case stash keeps any entry (`CaseStash::empty()`, a
  lock-free count), the session processor stages every upsert through `bulkIndexRestoring(…, agentId)`; otherwise it
  calls `bulkIndex` as before. The adapter (`AdapterOptions::caseStash`, set by the facade for every adapter) looks
  the document up once, after the same-key wait; a found value goes into `WriteMode::createValues`, which the indexer
  stores only when the write creates the document. A restore record `{position, agent, index, _id, generation}` travels
  with the chunk (only for adds that carry a value) and is settled once, where the chunk's results are read
  (`harvest`, whatever the session generation, and a ready ticket at `discard()`): `created` drops the entry
  (`restores.applied`), `updated`/`noop` drop it (`restores.settled`), a failed item with HTTP 413 or
  `PayloadTooLarge` drops it (`restores.skipped`); anything else keeps it. Every drop is `dropIf(generation)`, so a late
  result never removes a newer capture. An op that does not fit with its value (`PayloadTooLarge`, or `GroupTooLarge`
  that persists in a fresh group) is retried without it through the plain add path (plain fallback included; a
  versioned op stays scripted, and the retry can itself be refused);
  the entry is dropped and counted skipped only once that add returned. A skip is warned at most once per adapter and
  `restoreWarnInterval` (60 s), with the count since the last line and the first index and `_id` escaped. Cost: while
  any agent has an entry, every upsert of every agent pays one stash lookup (one lock and one clock read) in its
  adapter.
- **Chunks.** A worker stages adds in an open `Group`; before the add that would pass the per-worker
  cap (`chunkCap` = 0.8 * quota / (2 * (pipeline + lane workers)), defined in `indexer_client/chunking.hpp` and shared with the
  vulnerability scanner) the chunk is committed. At most one
  committed-or-abandoned chunk is unresolved per worker besides the open one; its results are
  harvested (ticket and Group dropped) before the next commit. Two operations on the same
  `(index, _id)` are never unresolved at once.
- **Result per session.** `endSession()` and `flushSessions(n)` return a `SessionOutcome` for each
  session of the batch, built from the ranges of its own adds. Healthy sessions get `200` even when
  another session of the batch fails. An add refused by the library marks only its session
  failed, without throwing. `flushSessions` defaults to all-or-nothing over `flush()` for
  fakes that do not override it.
- **Deadlines.** A batch's deadline starts at its first add and is `statefulBudget =
  clamp(d + 3 s, 5 s, 18 s)`; each query of an immediate session gets the same budget; the
  whole-agent by-query (`deleteAgentByQuery`) gets `deleteBudget = min(3 * d + 25 s, 540 s)`.
  `d` is `indexer_sync_max_retry_duration_seconds`; the retry duration of writes and of immediate
  queries is `min(d, statefulBudget - 3 s)` (so at most 15 s; 15 s when `d` is `0`), and the
  deletion by-query's is `min(d, deleteBudget - 3 s)`, so a by-query's version conflict surfaces
  before the deadline. On expiry, only unresolved sessions fail
  (`503`); the open chunk is abandoned (`cancel(tag)` without waiting) and the next add opens a new
  deadline. The adapter's own later writes and by-queries still wait for it; a caller
  about to hand the agent to ANOTHER adapter calls `settleAbandoned()` first (the scan lane does).
  The pipeline never waits: before answering a failed session while `holdsAbandonedWrite()` is true it
  takes one more (reentrant) Pipeline count on the agent in the `AgentInFlightRegistry`, and drops it
  once the write resolves, `requestTimeout` + 5 s pass (`SyncPipelineConfig::abandonedWriteHold`), or
  the worker exits (WARN when it gives up). Its shard keeps serving every agent, the held one
  included; only the scan lane parks the agent meanwhile.
- **Stop.** The module sets a `closing` flag before `requestClose()`; every wait slices (250 ms) and
  returns when it flips. After the workers are joined the module calls `awaitClosed(now + 1 s)`;
  what remains belongs to sessions already answered `503`.
- **Failure mapping.** `translateCause` maps each library cause to one of the seam's classes, and
  `failureResponse`/`failureMetric` (`src/indexer/connectorFailure.hpp`) turn the class into the HTTP
  answer and the `sync.bulk.flush.failures.*` suffix. The table is in the operator reference:
  [Failure causes and HTTP answers](../../../docs/ref/modules/inventory-sync-server/architecture.md#failure-causes-and-http-answers).
- **The `agent-state` bucket** (`agentStateBucketSpec`). Carries `POST /stats`,
  `POST /config` (one `post` each, by the endpoints) and the two by-id deletes of an agent deletion.
  `ordered`, overflow `Reject` (a full quota is a `503`, not a wait), 409 success, ambiguous 5xx `Retry`, and retry
  with **no** attempt or duration limit (the v1 async queue buffered through outages too; the quota bounds it).
  `retry.cap` = `indexer_async_max_retry_delay_seconds` (<= 0 → 15 s); `bulk.maxBytes` =
  `indexer_async_bulk_max_bytes` (<= 0 → 4 MiB); `quotaBytes = min(max(requested, bulk + 6 KiB, 16 KiB), top)` with
  `requested` = `indexer_async_max_queue_bytes` (0 → global / 4) and `top = max(global / 4, min(16 KiB, global / 2))`.
  The 16 KiB floor lets the two deletes of a deletion share one `Group`; the top leaves `inventory` the rest. When the
  bulk does not fit it is clipped to `quota - 6 KiB` (or `quota / 2`); a clipped bulk or a capped request logs a WARN.
  `inventoryBucketSpec` then receives the **remainder** `global - agent-state quota` as its `quotaBudget`, so a
  full `agent-state` can never starve `/stateful`. `agent-state` is built first. The options that no longer have an
  effect (`indexer_async_flush_interval_seconds`, `_request_timeout_seconds`, `_logger_queue_size`, `_logger_threads`,
  `indexer_monitoring_interval_seconds`) log one WARN at startup when they are not at their default.
- **Health.** `IClient::health().anyUsable()` gates `/stateful`, `/stats`, `/config` and the deletion, and drives the
  heartbeat's availability transitions log. A `post` the bucket refuses (`QueueFull`, `Unavailable`, closing)
  answers `503` with a throttled log per cause; `/stats` and `/config` still have no `sync.requests.total.*`.
- **Metrics.** The 53 metrics of each bucket (`…inventory.*` and `…agent_state.*`; the name is sanitized, `-` → `_`)
  are published by pull in the module's `GET /metrics`;
  `sync.indexer.bulk.*` come from the bucket (0 again if the Client is rebuilt) and
  `sync.indexer.conflict.retries` from the process-wide query metrics.

### The connector flush-interval override (previous connector)

Before the indexer_client adapter the pipeline's and the lane's sync connectors were created with `flush_interval_seconds`
forced to `0` so that no timer flush could discard a buffer behind a worker's back. The indexer_client
adapter has no timer flush at all: every chunk is committed by the worker that staged it and its
results are harvested by that worker, so "200 means confirmed" holds by construction. The
`..._indexer_sync_flush_interval_seconds` internal option is accepted but ignored (a WARN says so).

Two config families feed the indexer side and must not be crossed: the `<indexer>` block (hosts and
TLS, read by the process's `indexer_client` runtime) and the module's `indexer_sync_*` / `indexer_async_*`
internal options. `indexer_sync_*` feed the `inventory` bucket (`inventoryBucketSpec()` and `budgets()` in
`src/indexer/indexerClientSyncAdapter.*`); `indexer_async_*` feed the `agent-state` bucket
(`agentStateBucketSpec()`, same files). The runtime itself is tuned by the `wazuh_modules.indexer_client_*`
family (19 keys, `kSchema` in `src/shared_modules/indexer_client/src/config/runtimeConfig.cpp`), validated by
modulesd's `wm_indexer_runtime_configure` before the fork, so `-t` fails on it too; a key under that prefix that
is not in the schema is an error. The operator tables are in
[configuration.md](../../../docs/ref/modules/inventory-sync-server/configuration.md).

`..._indexer_sync_request_timeout_seconds` and `..._indexer_async_request_timeout_seconds` no longer apply: the
per-request timeout is the runtime's `wazuh_modules.indexer_client_request_timeout_ms` (a WARN says so when the old
option is set). `..._indexer_monitoring_interval_seconds` no longer applies either: the runtime probes the hosts
(`indexer_client_probe_interval_ms`) and the module asks `health().anyUsable()`.

## The request path

```mermaid
sequenceDiagram
    participant R as remoted
    participant S as connection strand
    participant Q as shard worker (SyncPipeline)
    participant IDX as indexer (worker's adapter)
    participant VQ as VD scan lane
    R->>S: POST /stateful + X-Wazuh-Agent-Id
    Note over S: admission: in-flight byte budget (max_inflight_bytes) /<br/>connection cap → 503 declares > TOTAL budget → 413
    Note over S: validateFullSession(): verifier → FullSession →<br/>shape → identity (403) → mode×payload → per-payload
    alt invalid
        S-->>R: 400 / 403
    else agent already has max_sessions_per_agent pending (D28)
        S-->>R: 503 (sync.agent_busy.total)
    else VD data session
        alt lane queue full (vd_scan_queue_slots, D22)
            S-->>R: 503 scan capacity exhausted
        else
            S->>VQ: enqueue on the scan lane
            VQ->>IDX: stage inventory + flush (D33)
            VQ->>VQ: feed ready? feed_offset? then scan (synchronous, decides the answer)
            VQ-->>R: 200 · 503 + Retry-After (feed not ready, D17) · 409 version_mismatch · 500/503 (inventory kept)
        end
    else everything else
        alt pipeline admission queue over sync_queue_bytes (GLOBAL)
            S-->>R: 503 shed (sync.pipeline.shed.total)
        else
            S->>Q: enqueue on hash(agentId) % workers
            Q->>IDX: stage / execute + flush (group commit)
            Q-->>R: 200 / 200 noop / 409 / 503 / 500
        end
    end
```

### Validation (`sync/fullSessionValidator.*`)

Runs entirely on the connection strand — CPU-only, O(body bytes), no I/O — in a fixed order so
every rejection is deterministic: FlatBuffers verifier → root must be `FullSession` → shape
(start present, module non-empty) → identity (the claimed agent id byte-equal to the authenticated
header value — both must be canonical, `400` otherwise; cluster name byte-equal to the manager's →
`403`) → mode × payload matrix →
per-payload rules (`SyncData` needs ≥ 1 value, `Cleans` ≥ 1 item, `ChecksumModule` an allowlisted
index and a checksum) → `Start` string caps (D39) and list caps (D26) → reachable-bytes budget (D25: the whole message
may not reach more bytes than the body holds, which is how an aliased offset is caught) → the
`Start` strings stamped into every document must be valid UTF-8 (D29) → the metadata budget (D34:
that metadata times the upserts that will carry it, `413` over it). The D39, D26 and D25 `400`s come
before the first `str()` copy, so a rejected message has cost one pass over its
offsets and nothing else. The output is a `ValidatedSession`: small `Start` fields are OWNED copies,
while the payload stays a pointer into the request body — whoever carries it across threads must
keep the `HttpRequest` alive, which is exactly what a pipeline `Item` does (and holding the
request also holds its in-flight byte reservation).

An agent id is a **string**: `001` is agent 001, and `1`, `01` or `0001` are not other spellings of
it. `common/agentId.hpp` defines the one canonical spelling — digits that fit a 32-bit unsigned value,
zero-padded to at least three characters (`001`, `1000`) — by delegating to the shared
`src/shared_modules/utils/jwt/canonicalAgentId.hpp`, the rule remoted's token verifier enforces on
`kid`/`sub`. Every document `_id`,
`wazuh.agent.id` and query uses that form, and the session stores the AUTHENTICATED id, never the
claim. `isCanonicalAgentId()` gates every `X-Wazuh-Agent-Id` (`/stateful`, `/stats`, `/config`) and
the claim compared against it; `canonicalAgentId()` normalizes the `agent_id` of the two `_internal`
endpoints' BODY (`7`, `"7"`, `"0007"` → `007`) and rejects anything out of range. The two producers keep their side of
it: the agent serializes `Start.agentid` canonically whatever its `client.keys` spells
(`agent_sync_protocol.cpp`), and authd stores a `POST /agents/insert` id canonically
(`OS_CanonicalAgentInsertID()`), so a strict comparison never rejects a legitimately registered agent.

### The pipeline (`sync/syncPipeline.*`, `sync/sessionProcessor.*`)

One worker (and ONE private `IndexerClientSyncAdapter`, over the module's single Client) per shard; a session lands on
`hash(agentId) % workers`. Per-agent ordering is therefore a property of the topology, not of a
lock: two requests of the same agent traverse the same FIFO. Sessions classify into two kinds:

- **BulkData** (`ModuleDelta` × `SyncData`): `stageBulk()` walks the values — pre-scanning for
  invalid operations (a bad enum is a `400` BEFORE anything is staged), skipping per-document
  problems with a WARN (a bad document never fails the request), building
  `_id = {cluster}_{agent}_{id}` (skipped when that exceeds the indexer's 512-byte limit — D27 — or when the agent's part is not valid UTF-8 — D36), overlaying authoritative `wazuh.*` fields so a payload cannot
  impersonate another agent (a non-object value in the way is replaced, never thrown on — D29), and using the versioned-upsert form when `version > 0` (a `version` of 0 is an unversioned upsert, also a scripted update). An upsert keeps the stored `wazuh.case` when it is written as a scripted update; an unversioned upsert too large for that form is written plain, when its plain form fits (else refused), by the [indexer client fallback](../../shared_modules/indexer_client/README.md#encoding-per-kind) and replaces it, and a versioned upsert with an older version changes nothing at all. A `wazuh.case` the agent's document carries is removed with the same overlay (a `null` member of the merge patch), whatever its JSON type: only the indexer side creates the annotation, so an agent cannot plant a value that later upserts would keep like a user's. When the write creates the document and an annotation is still kept for that agent, index and `_id` from a clean, the kept value is stored with it. A full resync no longer loses the annotations within the limits of [Annotations across a full resync](#annotations-across-a-full-resync); a per-item delete and the deletion of the agent still do.
  An upsert whose `data` has a dotted member name that would expand into `wazuh.*` is skipped before
  the overlay (`common/jsonMemberNames.hpp`): the overlay rewrites the nested `wazuh.agent.id` only, a
  literal `"wazuh.agent.id"` (or `"agent.id"` inside `wazuh`) is a different key to nlohmann and survives
  it, and the indexer expands that name into a second value of the overlaid field. A dotted name only
  expands below the object holding it, so the check covers root names whose first segment is `wazuh`
  and the root `wazuh` object; dotted names elsewhere stay in their own subtree and are staged. Staged
  sessions join the worker's open batch; the **group commit** flushes when the batch bytes reach
  the threshold or the shard's queue drains, and only then answers every batched session `200`.
- **Immediate** (cleans, checksum, metadata/groups, deletions): executes its own I/O and responds
  alone. The worker **cuts the open batch first** — an immediate's effects (deletes, a checksum
  read) must not overtake bulk writes of an earlier session of the same agent.

A batch is cut by an EVENT, never by a clock — there is no linger timer anywhere in this path
(`shard.cv.wait` has no timeout). Five things close an open batch, and only the first four flush:

| Trigger | Why it cuts here |
|---|---|
| staged bytes reach `bulkFlushBytes` | bounds the request size and the memory held by unanswered sessions |
| the shard queue drains | nothing is coming, so waiting only delays sessions already staged: the low-load path, one session in, one flush out |
| the next item is an `Immediate` session | it runs its own I/O now, which must not overtake staged writes of an EARLIER session of the same agent |
| the next item is a `DeleteAgent` | same ordering rule; a delete that overtook the agent's staged writes would leave documents behind forever |
| shutdown | **not a flush**: the batch is abandoned and every session answered `503` |

```mermaid
sequenceDiagram
    participant A as agent A (SyncData)
    participant B as agent B (SyncData)
    participant C as agent A (Cleans)
    participant EP as syncEndpoint
    participant SH as shard[i] FIFO
    participant W as worker i
    participant IDX as connector i (private buffer)
    A->>EP: POST /stateful FullSession{SyncData}
    EP->>SH: enqueue on hash(agentId) % workers
    B->>EP: POST /stateful FullSession{SyncData}
    EP->>SH: enqueue
    W->>SH: popDispatchable
    W->>IDX: stageBulk -> bulkIndex xN
    Note over W,IDX: batch=[A], below bulkFlushBytes
    W->>SH: popDispatchable
    W->>IDX: stageBulk -> bulkIndex xN
    Note over W,IDX: batch=[A,B], still below the threshold
    W->>SH: popDispatchable -> empty
    Note over W,SH: CUT: queue drained
    W->>IDX: flush()
    IDX-->>W: ok
    W-->>A: 200
    W-->>B: 200
    C->>EP: POST /stateful FullSession{Cleans}
    EP->>SH: enqueue
    W->>SH: popDispatchable
    Note over W,IDX: CUT: Immediate — close the open batch BEFORE its own I/O
    W->>IDX: deleteByQuery(index, agentId) + flush()
    IDX-->>W: ok
    W-->>C: 200
```

Failure mapping is centralized in the worker and decided by the failure's cause alone, with no
second `isAvailable()` query: `503` for transient causes, `503` with `Retry-After` when a
by-query ran out of its version-conflict allowance (retryable contention, the agent re-sends
after the delay) and `500` otherwise (agent still retries; the log is operator-actionable). See
[the adapter section](#the-indexer-adapter-indexer_client) and the operator table. A staging failure poisons the
open batch — the connector buffer is drained and nothing of it is trusted —
because a half-staged session inside a shared buffer is unrecoverable state; idempotent re-POSTs
are what make that safe.

A failed flush fails only the sessions whose own operations failed: `flushSessions()` answers each
session of the batch from the results of its own items, and the others get their `200` (D35).

The checksum verification (`executeChecksum`) pages the agent's documents with `search_after`
(1000 per page by default — `inventory_sync_server_session_query_batch_size` —, deterministic
order), aggregates SHA-1, and answers `200`/`409 {"status":"checksum_mismatch"}`. No retry loop of its
own: only the indexer client's, which repeats a retryable read within the bucket's retry budget
before the failure reaches the worker. Its reads ask the indexer for
`allow_partial_search_results=false`: when the indexer cannot answer over every shard (a node
restarting, for instance) it answers `5xx` instead of a partial result, and the indexer client also
refuses a `200` that reports failed shards. Either way the read fails with a transient cause once the
retries are spent, and the session is answered `503`
with the generic body and no `Retry-After`, never `409`, because no mismatch was calculated. This is
the third result of the check. A read rejected for good (an indexer `4xx`) answers `500`, like any
other cause of the mapping above. The `503` increments `sync.requests.total.503` and no shed,
conflict or flush-failure counter.

### The allowlist (`sync/stateIndexAllowlist.hpp`)

The per-document authorization layer: agent sessions may only touch the state indices named in
`AGENT_STATE_INDICES` (the three `wazuh-states-fim-*`, the thirteen `wazuh-states-inventory-*` and
`wazuh-states-sca`, one per index template the indexer ships; exact names, see D32), and — clean-only —
`wazuh-states-vulnerabilities` (its documents are produced exclusively by the scanner). Documents
outside it are skipped with a WARN; a session whose every document was skipped answers a no-op
`200`. Whole-agent deletions use their own scope instead — `AGENT_DELETION_SCOPE_BY_QUERY`
(`wazuh-states-*`) plus `AGENT_DELETION_SCOPE_BY_ID` (`wazuh-agent-config` and
`wazuh-agent-stats`): they are manager-initiated (authd), not agent sessions, and must reach every
index holding the agent's documents, including ones no session writes to. The two endpoints that
WRITE those indices take their names from the same constants, so the deletion scope cannot drift
away from what is being written.

## The VD scan lane (`src/vd/`)

Sessions with `Start.option` ∈ {`VDFirst`, `VDSync`} and a `SyncData` payload ride a dedicated
lane so the scan can gate the response. VD-flagged `Cleans`/`ChecksumModule` have nothing to scan
and follow the normal pipeline.

```mermaid
flowchart LR
    S[strand: validated VD session] -->|queue full| C503[503 scan capacity exhausted]
    S --> L[[bounded queue\nvd_workers, own connectors]]
    L --> W[worker: acquire agent → stage inventory + flush →\ncheck feed → check feed_offset → scan → 200]
    W -->|indexing fails| EIDX[500 / 503 — nothing scanned]
    W -->|feed not ready| RA[503 + Retry-After — inventory indexed]
    W -->|feed_offset mismatch| C409[409 version_mismatch\n+ current_version — inventory indexed]
    W -->|scan throws| E500[500 — inventory indexed]
    P[SyncPipeline] <-.->|AgentInFlightRegistry| L
```

The lane worker's dispatch order is the D-contract in code: acquire the agent in the registry
(non-reentrant — a second session of the same agent waits) and re-check connector availability.
For a session, stage the inventory bulk and `flush()` next — one session per flush, no group
commit in this lane; a failure discards the staging, answers by its cause (`500`, or `503` for a
transient one) and scans nothing, except when the indexer rejected documents
(`ConnectorError::Cause::DocumentRejected`): then the feed check, the offset check and the scan still
run, and a scan that returned answers `500` instead of `200`. A `400` from the staging's operation pre-scan is
final (D33). Then re-check
`feedReady()` (a not-ready feed answers `503 + Retry-After` with the inventory already indexed,
D17), check `Start.feed_offset` against `IVdScanner::currentFeedOffset()` for VD-flagged sessions
(answering `409 {"error":"version_mismatch","current_version":N}` — the same body shape as
remoted's `/scan/vd` REST endpoint, so an agent handles either 409 the same way — if the session
was built against a feed offset this node doesn't currently have; a non-VD session has no
meaningful `feed_offset` and skips this check entirely, and so does every session when this node
runs no scanner at all — there is no version to disagree about, and the session goes on to the
legitimate-skip path that answers `200` without scanning, D23), run the scan inside a try/catch (a
throw answers `500`, or `503` with the indexer unreachable, with the inventory kept), and answer
the staging's `200` (`ok`, or `noop` when nothing was staged). The answer never leaves before the
scan returned: a staging that wrote nothing still goes through the feed check and the scan. An
on-demand scan has no inventory: after the connector check it re-checks the feed and runs `scanAgent()`. If the staging or the flush of a session fails for anything but rejected documents, the lane `discard()`s, answers by the cause, and only then calls `settleAbandoned()` before releasing the agent: a chunk the failure cancelled with its `_bulk` already on the wire is waited for (the runtime's `requestTimeout` + 5 s at most, read from `RuntimeRef::snapshot()`; cut by `closing` or the runtime's shutdown; a WARN when it gives up). The pipeline's by-query barrier only sees its own connector, so releasing the agent earlier would let a `Cleans` delete-by-query overtake that late write and its documents come back — the same reason as VD's `VdScanWriter::abandon()`.

**`IVdScanner`** is the lane's entire view of the scanner: `feedReady()`, `scannerRunning()`
(whether this node runs a scanner at all — what gates the `feed_offset` check, D23),
`currentFeedOffset()` (this node's current VD feed offset, backing that check),
`scan() -> Ok | Skipped` for a session, and `scanAgent()` for an on-demand scan
([below](#on-demand-scans-endpointsvdscanendpoint)). `feedReady()` is `feedGateOpen()`: a scanner that will never run here
(disabled — by this node's own config or by the running scanner's — or one that started and
failed) passes the gate and `scan()` reports `Skipped`, so inventory keeps flowing with VD off
(the only legitimate skip; it still indexes and answers `200`). A scanner that WILL run here but
hasn't finished starting keeps the gate closed until `isInitialized() && isFeedReady()`,
deferring the whole startup window with a retryable `503` instead. The production adapter lives in
exactly one translation unit,
`vdScannerAdapter.cpp`, because the scanner's headers pull include-dir baggage the rest of this
module must not inherit; the boundary itself is the scanner's neutral view interface
(`vulnerabilityScannerSync.hpp` — flat `string_view`/span structs, no FlatBuffers types in either
direction).

**`AgentInFlightRegistry`** is the cross-lane exclusion map. Pipeline acquisitions are
REENTRANT (group commit holds several staged sessions of one agent; each release drops one
count); lane acquisitions are not. Releases are lane-checked so a pipeline release can never free
a scan hold. The pipeline's `popDispatchable()` skips (parks, in order) items of an agent the
lane holds — per-agent FIFO without head-of-line blocking the shard's other agents — and the
registry's release listeners wake the parked shards. `couldAcquire()` is the const mirror the
worker's cv predicate uses; `pause/resume` + `waitUntilIdle` serve the coordinator below.

**`ServerScanCoordinator`** registers with the scanner's coordination registry so a
feed-update-triggered scan (per-agent, on-demand via `/scan/vd`, or the master-only sweep over
disconnected agents — see [vulnerability-scanner's
architecture.md](../../../docs/ref/modules/vulnerability-scanner/architecture.md#feed-update-rescan-scanvd--rescandisconnectedagents)
for both paths) and a session scan for the SAME agent never race: it can pause an agent (both
lanes then treat it as busy) and wait, bounded (30 s, configurable for tests), for what is running
to drain; on timeout it lifts the fence and reports failure. The caller's own scan-lane hold is not
waited for (D31): an on-demand rescan fences its agent from the very lane worker that holds it. There is no fleet-wide coordination here — each feed-update rescan fences
only the one agent it is about to scan, the same way a lane session does. On `stop()` it
unregisters FIRST, before the lane dies under the scanner's feet.

## On-demand scans (`endpoints/vdScanEndpoint.*`)

`POST /_internal/vd/scan` rescans ONE agent — no session, no inventory. VD reads the agent's stored
packages and writes its findings with its own connector, so the lane's answer is the scan's outcome
and nothing more. Its caller is the Task Manager's dispatcher, executing a durable `vd_scan` task
that the scanner's own admission route created, with its `503 scan_queue_full` vocabulary, which
remoted attributes in its metrics.

**Why it lives here and not in the vulnerability scanner**, which owns the scan itself:

- `AgentInFlightRegistry` is private to this module's `src/vd/`, and the seam the scanner exports
  offers pause/quiesce, not membership. A scan started outside this module would be invisible to the
  pipeline, so it could run while a session of that same agent is mid-apply — the delete-then-reindex
  ordering D22 exists to protect.
- `VdScanLane` already IS what an execution route would have to build: a bounded admission queue,
  per-agent exclusion, a responder held to completion, 503 on capacity, and a feed-readiness re-check
  at dispatch. A second copy would not be duplicated effort, it would be a race.

**It is pipeline surgery, not just a route.** `VdScanLane::Item` *is* `SyncPipeline::Item`, whose
worker path was scan → index the session's inventory → 200. An on-demand scan has neither, so it
needed a third `Kind`, a branch in `workerLoop`, an agentId-only `ValidatedSession` and a session-less
`scanAgent()` on `IVdScanner`. `DeleteAgent` precedents all four, which is what made it tractable.

**The in-flight interlock.** A client-side timeout does not cancel server-side work: the dispatcher
gives up at `manager_task_vd_scan_timeout` and re-posts while the first scan is very likely still
running. `tryEnqueue` therefore REFUSES a scan request for an agent already in flight —
`409 scan_in_progress`, which the dispatcher defers on without consuming an attempt — instead of
parking it as it parks a session. The two callers want opposite things: an agent re-POSTing is happy
to queue behind its own earlier session, while the dispatcher would hold a connection until the
transport's backstop fired. The check is a probe under the lane mutex, not a reservation; a worker
acquiring immediately after is benign, because it degrades to exactly the parked behaviour.

`scanAgent()` reports failure **by return value**, unlike `scan()`, which throws. There is no session
to poison, and every failure is something the caller has to tell apart to decide whether to come
back: `NotReady` → 503, `NotFound` → 404 (permanent), `Failed` → 500, `Skipped` → 503
`no vulnerability scanner on this node`. That last one is the interesting choice — a `200` would make
the dispatcher record `completed` for a scan that never ran, while a retryable `503` lets a scanner
that returns after a restart still do the work, and `vd_scan`'s attempt budget dead-letters the row if
it never does.

## Agent deletion (`endpoints/deleteAgentEndpoint.*`)

`POST /_internal/agents/delete`. UDS-local and manager-internal: the only caller is the Task
Manager's dispatcher, executing a durable `agent_delete_indexer` row that authd created after
removing the agent from `client.keys` and wazuh-db. remoted has no downstream route to it, and
`_internal` marks it as a contract between two daemons of the same version with no compatibility
promise. POST because the dispatcher's HTTP client (`UdsHttpClient` in
`src/wazuh_modules/task_manager/src/handlers/udsHttpClient.hpp`, a per-worker libcurl handle) only
speaks POST.

**The agent id travels in the BODY** — `{"agent_id": "7"}` — not in `X-Wazuh-Agent-Id`. The dispatcher
POSTs a task row's `PAYLOAD` verbatim and sets no headers of its own, so the body is the only channel
there is; the header is ignored even when present, because honouring it would hide a producer that
forgot to write the id into the payload. Both JSON spellings (`"7"` and `7`) are accepted, because
this task type's `4xx` comes back to the dispatcher as *retryable* — rejecting the number form would
re-queue the deletion forever rather than fail it.

The handler validates that body (→ `400`) and gates on indexer availability (→ `503`; the caller
retries rather than losing the deletion), then **enqueues** a `SyncPipeline::Item` with `Kind::DeleteAgent` on the
TARGET agent's shard. The whole deletion runs in that shard's **worker** (`SessionProcessor::executeDeleteAgent`),
as an immediate: the batch is cut and answered first, then `until = now + deleteBudget` is fixed
(`min(3 * d + 25 s, 540 s)`) and, with `AgentDeletionDeps::byId` set by the facade:

1. `cancel(agent)` on the `agent-state` bucket (drops the agent's queued `/stats` and `/config` writes);
2. **one `Group`** with the deletes of `AGENT_DELETION_SCOPE_BY_ID` (`wazuh-agent-config`, `wazuh-agent-stats`) tagged
   with the agent and committed at once — two loose `submit`s would each wait `bulk.maxAge` (5 s);
3. the by-query over `AGENT_DELETION_SCOPE_BY_QUERY` (`wazuh-states-*`) through `deleteAgentByQuery`, which fixes its
   own `now + deleteBudget`;
4. `Ticket::wait` on the Group until `until`, in slices of at most 250 ms that watch `closing` and `ready()`.

By-id and by-query share the one absolute `until`. A by-id result `Failed(ItemPermanent)` with 404
`index_not_found_exception` counts as success (parity with the by-query's missing-index rule,
`sessionProcessor.cpp`), without changing the library's classification. A refusal, a failure, the deadline or
`closing` calls `cancel(agent)` without waiting and throws `ConnectorError` with the failure class of its cause (→ `failureResponse`).
On success the agent is `note()`d to the `AgentDeleteSweeper`. A missing index counts as success on both halves, so
repeating a deletion is harmless and stays quiet — the callers' whole retry contract. Two overlapping deletions of
one agent run one after the other on the same shard; `Item::byIdDeletes` no longer exists.

**This route answers at COMPLETION: the `200` means the by-query ran and flushed AND the by-id deletes were
confirmed.** The dispatcher records its manager-task row `completed` on that 200, so a 200 meaning "queued" would
record a purge that has not happened — and a modulesd crash right after it would lose the queued deletion while the
row already read `completed`. The item carries its responder and the pipeline's own `respond()` answers.

**Its own response backstop, 900 s** (`RouteOptions::responseTimeoutSec`). The transport's server-wide
backstop is 300 s and is written around the peer's deadline being the shorter one; the Task Manager
gives this route 600 s, deliberately longer than the scan route's 300 s. With the server-wide value
that ordering inverts, and a purge running past five minutes gets a synthesized 504 while it is still
succeeding — retried forever, since this type has no attempt budget. Raising it per route rather than
globally keeps the leak backstop intact for everyone else. It must stay above
`manager_task_delete_timeout`.

**Capacity is the caller's.** `RouteClass::Control` requires a route doing real work to shed its own
capacity module-side; this one has no queue, so the bound is the Task Manager's concurrency cap of 4
for `agent_delete_indexer` — at most four deletions in flight.

### The post-deletion sweep (`indexer/agentDeleteSweeper.*`)

`cancel(agent)` lifts the ambiguous-retry **pin** of a report that timed out on a node (IC README § Ordered
buckets), so that node may still apply it after the delete reached another one: strict order is not claimed for the
by-id half, and the sweeper covers the residue. `AgentDeleteSweeper(IQuery, window, deadline, closing)` has its own
thread and condvar; the worker calls `note(agentId)` once the by-id deletes succeeded. A **fixed tick** runs at most
one pass per `window` (= `MetricsSnapshot::requestTimeout + 5 s`: margin for a 1–5 s `refresh_interval`), over
the ids whose note is at least one window old (each waits between W and 2W). A pass issues **one delete-by-query per
index** (a missing index does not void the other) with `terms` on `_id`, `proceedOnConflicts`, ids in chunks of at
most 10 000, **without `refresh`** (the role may lack `indices:admin/refresh`), each with `deadline` =
`deleteBudget`. `residual` = the documents deleted. Each DBQ is **sent once** (`retry.maxAttempts = 1`,
`retry.maxDuration = 1 ms` so a 429 is not waited out, `conflictAttempts = 1`; with the single attempt the indexer client
sends each DBQ on a new connection and without `Expect: 100-continue`, one TCP/TLS handshake each, so libcurl never resends it by itself after a reused
connection died without an answer): the query layer would resend the id list built before the request left, even after
`forget()` withdrew one of its ids. A failed chunk's ids return once to
the next pass, which rebuilds the list without the withdrawn ids, then are dropped (`dropped`); nothing is sent without due ids (at most `2 * ceil(n / 10 000)` DBQs per pass). `stop()` wakes,
joins and drops what is pending (counted). Counters: `sync.agent_delete.sweep.{runs,failures,residual,dropped,forgotten}`
(`common/metricNames.hpp`). Best effort: zero residue is not guaranteed.

**An id enrolled again.** authd lets an operator reuse an explicit agent id (`POST /agents/insert` with `id`) as soon
as the deletion task is terminal, which is the moment the worker `note()`s the id. Without more, a new agent with that
id that reports inside the window would lose its `wazuh-agent-config`/`wazuh-agent-stats` documents to the old agent's
sweep. So the `/config` and `/stats` handlers call `forget(agentId)` once `post()` admitted their write (they hold the
sweeper weakly, wired by the facade like the writer). `forget()` removes every pending note of the id and, if the pass
in progress holds it, marks it so the chunks not sent yet leave it out and it is never requeued (counted once in
`forgotten`). With nothing pending it is one atomic load, no lock: every report calls it. The hook is the write, not a
new sync session: the swept indices are exactly the documents those two routes write, a session writes neither, and an
agent may report `/stats` before any session. The old agent's key is revoked by then, so the write is the new agent's,
and its `index` replaces any late document of the old one (same `_id`). Two residues remain: a delete-by-query already
in flight with the id cannot be recalled (it is never resent, though), and a late write of the old agent landing after the new agent's first
report survives until the new agent's next report replaces it.

**Effects**: a pin freezes the `agent-state` bucket for at most
`ambiguous_retry_window_ms`; with a full quota the deletes compete with `/stats` and `/config` (a refused deletion
is a `503` the dispatcher retries); an idle bucket waits `bulk.maxAge` (5 s) to send, except the deletion's Group.

### What replaced what

`DELETE /agents` and its `POST /agents/delete` alias stood here until authd stopped relaying deletions
itself. Both are removed — neither path is registered any more, so the transport answers either with
`404` — and `POST /_internal/agents/delete` is their only successor. They answered at ADMISSION — `200 {"status":"queued"}` — because authd relayed from the single
thread that persists `client.keys`, and on populated `wazuh-states-*` one `delete_by_query`
legitimately outlives a 30 s budget: it timed out, retried into the very same running purge, and
blocked every key write in between, so no agent could enroll until the batch drained.

Answering at admission fixed that and left the obligation in memory: the durability chain ended in an
in-memory pipeline, and a `200` recorded nothing anyone could act on later. A dispatcher lane waits
now, which is what it is built to do, and the record is a row in `tasks.db`.

**One window where a document can outlive the deletion.** It is known, it is recorded by a skipped
test in `qa/test_delete_agent.py`, and repeating the deletion clears it (it is idempotent). It does
not make the deletion report failure — that is what makes it worth knowing:

- **The index refresh interval, and only for `wazuh-states-*`.** A `_delete_by_query` runs a SEARCH,
  so it only sees refreshed segments. Whatever the agent's last session wrote inside that interval is
  invisible to the query, and with the agent gone nothing ever overwrites it. Refreshing each index
  first closed this, and was implemented — but `_refresh` needs `indices:admin/refresh`, which is
  outside the `crud`/`write` action groups, so the manager's least-privilege indexer role denies it and
  EVERY deletion failed with `403`. The refresh was removed until the privilege is granted; restoring
  it is a follow-up. `authd.purge_delay` (default 120 s) is what makes it a non-event in practice.

**The window that used to sit next to it**, and how it is closed: a `POST /config` or `POST /stats` report still
queued when the deletion ran could land AFTER the delete-by-query and recreate that agent's document — permanently,
since nothing overwrites it and nothing re-runs a deletion. The by-query pass could neither drain that queue nor,
being a SEARCH, see a document that had not been refreshed yet. Those two indices are deleted **by id on the
`agent-state` bucket itself**: `cancel(agent)` drops what is queued, and the ordered bucket sends no delete before
the earlier operations of its key resolve. One residue remains — the pin lifted by `cancel` — and the sweep above
covers it, best effort.

Two properties the by-query pass had are deliberately given up for those two indices, both without loss: cluster
scoping (their `_id` carries no cluster prefix, so two clusters sharing one indexer already collide on WRITE) and
reaching a document whose `_id` is not the form this manager writes today (only ever produced by a caller that
bypasses remoted, which normalizes the agent id). What was NOT done, deliberately: moving the reports onto the
pipeline. They accumulate and push in batches by design.

## Transport (`src/http_server/`)

The HTTP/1.1-over-UDS server is the shared
[`uds_http_server`](../../shared_modules/uds_http_server/README.md) library (standalone asio +
llhttp behind `IUdsHttpServer`), extracted from this module and now also used by other manager
modules. Per-connection strands, admission at headers-complete (404/405, in-flight byte budget →
`503`, declaring more than the TOTAL budget → `413`), route classes, deferred responders, two-phase
shutdown and the 90-second throttled diagnostics are its contract and documented there.

What stays here is `http_server/udsHttpServerConfig.*`: `buildServerConfig()` turns the C-ABI
config into the library's `UdsHttpServerConfig` — the fixed socket path and mode, this module's
log tag and option-name hints, and every `<= 0` sentinel resolved to its default (an explicit
`max_inflight_bytes=0` becomes "effectively unlimited").

## Endpoints (`src/endpoints/`)

| Route | Handler | Notes |
|---|---|---|
| `POST /stateful` | `syncEndpoint` | The ingestion route. Strand-side: header + body checks, `validateFullSession`, VD routing (scanner/lane presence → lane), indexer admission gate, pipeline enqueue. Everything else is the workers'. |
| `POST /_internal/agents/delete` | `deleteAgentEndpoint` | Whole-agent deletion for the Task Manager's dispatcher, answered at COMPLETION: agent id in the body, its own 900 s response backstop. See above. |
| `POST /_internal/vd/scan` | `vdScanEndpoint` | On-demand rescan of one agent on the VD scan lane, for the same dispatcher and with the same contract: agent id in the body, answered at COMPLETION, its own 450 s response backstop. See [On-demand scans](#on-demand-scans-endpointsvdscanendpoint). |
| `POST /stats`, `POST /config` | `statsEndpoint` / `configEndpoint` | Validate the agent's `modules`-keyed report, overlay the authoritative identity (agent id from the header, cluster identity, timestamp — never from the body) and index ONE document per agent (`wazuh-agent-stats` / `wazuh-agent-config`, agent id as document id, replace-on-push). Full contract in [the API reference](../../../docs/ref/modules/inventory-sync-server/api-reference.md). |
| `GET /` | inline in the facade | Liveness probe, exempt from the byte budget so it answers under memory pressure. |
| `GET /metrics` | `metricsEndpoint` | The D18 statistics dump (`wazuh::metrics::dumpJson` of the module's registry). Budget-exempt like the probe: metrics matter most under pressure. NOT `/stats` — that is the agent-stats ingest route. |

Every route captures its dependencies weakly and answers `503` when they are gone — the
shutdown-safety story in one line. The identity header is `x-wazuh-agent-id`
(`syncEndpoint::agentIdHeader()`, lower-case because the transport normalizes header names); its
absence is a contract violation by the caller, not agent input, and answers `400`.

## Schema

`src/schema/syncSchema.hpp` is the single binding to the generated FlatBuffers code: it includes
`flatbuffers/include/inventorySync_generated.h` (generated from
`shared_modules/utils/flatbuffers/schemas/inventorySync.fbs` by the `compile_schemas_input`
target) and aliases `namespace fb = Wazuh::SyncSchema`. All module code says
`invsync::schema::fb::...` — if the schema's namespace or location ever moves again, this alias
is the one line that changes. The field-by-field contract (tables, pinned enum values) is
documented in [flatbuffers.md](../../../docs/ref/modules/inventory-sync-server/flatbuffers.md)
and pinned by `schemaRoundtrip_test.cpp`.

The shape, annotated — every absence is a design decision, not an omission:

```text
enum  Mode { ModuleDelta, ModuleCheck, MetadataDelta, MetadataCheck,
             GroupDelta, GroupCheck }                 // no ModuleFull (D19)
table DataValue      { operation, id, index, version, data }   // no seq, no session id (D3/D4)
table DataContext    { id, index, data }              // VD-only context, never indexed (RF-5)
table DataClean      { index }
table ChecksumModule { index, checksum }
table SyncData    { values: [DataValue]; contexts: [DataContext]; }
table Cleans      { items: [DataClean]; }
union SessionPayload { SyncData, Cleans, ChecksumModule }  // ChecksumModule DIRECT: "exactly one
                                                           // checksum" is enforced by the schema (D7)
table FullSession { start: Start; payload: SessionPayload; }   // no End table (D1/D2)
```

There are no ack tables, no `End`, no retransmission requests, no per-item sequence numbers and
no declared counts (`Start.size` was removed — the real counts are the vectors'): the legacy
protocol's fragmentation machinery was deleted from the wire, so no code path can quietly
resurrect it.

**Mode × payload matrix** (what `validateFullSession` accepts; anything else ⇒ `400`):

| `Start.mode` | Payload | Semantics |
|---|---|---|
| `ModuleDelta` | `SyncData` | apply the delta (upserts/deletes, optional versioning; a scripted upsert keeps the stored `wazuh.case`; see the [fallback](../../shared_modules/indexer_client/README.md#encoding-per-kind) for the over-size case) |
| `ModuleDelta` | `Cleans` | per-index cleanup — routed by PAYLOAD, the mode is non-significant here (D6); each index's `wazuh.case` annotations are read into the case stash before its delete |
| `ModuleCheck` | `ChecksumModule` | checksum-of-checksums verification, single attempt (D16) |
| `MetadataDelta` / `MetadataCheck` / `GroupDelta` / `GroupCheck` | absent (`NONE`) | agent-info metadata/groups update or check-repair across the agent's documents |

**Full resync without `ModuleFull` (D19)**: the agent composes it as two ordinary requests —
`FullSession{ModuleDelta, Cleans{module's indices}}` then `FullSession{ModuleDelta, SyncData{full
dataset}}`. The server has NO special case: both ride the normal pipeline, and the shard FIFO
guarantees their order. The window between them (empty index) is equivalent to the legacy's
internal delete-to-flush window — eventually consistent either way. The clean keeps the documents'
`wazuh.case` annotations and the resend gives them back (below).

### Annotations across a full resync

A clean first settles the worker's writes still on the wire, then reads the `wazuh.case` of the agent's documents in
each index (a point in time, `captureAnnotations`) into the process's `CaseStash`, then deletes the index. What is kept
is `_id → wazuh.case`, in memory, for one hour, 64 MiB in total and 64 KiB per value (an empty-object annotation is not
kept). The total is what `CaseStash` charges: for each entry the bytes of its value and of its three key strings plus
`ENTRY_OVERHEAD_BYTES` (256, the map node and the allocator's share), and a value that holds more than its text is
copied at its exact size before it is kept, so the cap bounds the memory of the store and not only its text. The value restored is the JSON that was read,
serialized again (`dump()`): equivalent, not byte for byte. The entries are kept in the order of their expiries, so
evicting the expired ones visits only those (one lookup each); a clean evicts them, and so does every session staged
while the stash holds something. It is restored only for an upsert sent through this manager for the same agent, index and final `_id`, while the
kept copy is still live when the adapter prepares the write, and only if that write **creates** the document (the write's
create value, see [Restoring upserts](#the-indexer-adapter-indexer_client)); its result then drops the entry (a result that can be
retried, or one never read, leaves it until a later result or its expiry; a refusal for size, or a 400 of the item in
which the indexer names a field of the annotation as the one it refuses, gives it up, and any other permanent failure
keeps it). Limits an operator must know:

- One manager node: a resend that reaches another node is not restored; a manager restart between the clean and the
  resend loses what was kept.
- An annotation written or edited less than one index refresh interval before the clean, or after the capture read it,
  is not the one restored; an item deleted less than a refresh interval before the clean may still be captured.
- An annotation the user removes can come back when the node still holds an entry for a document that exists again:
  a clean failed and left the document in place, the result of a restore was never read, or the resend reached another
  node. The old value is then restored when a later resend on the node that holds the entry creates the document before
  the entry expires. A later clean of that index drops the carried entry only when its own capture stops early or skips
  a value and the clean goes on to its delete; a complete capture, a failed one and a missing index keep it (a complete
  capture keeps the carried entries it did not read again, which is what lets a retried clean restore).
- A clean's delete that the manager stopped waiting for can still remove a document that was already sent again; a write
  that the manager stopped waiting for can still be applied after a later clean and create the document with an older
  annotation.
- An empty `wazuh.case` object is not captured. A capture that stops early (its time, the cap, an oversized page, a
  hit it cannot use, a request answered with 400 or 405) keeps what it kept up to there (the usable hits of a page with
  an unusable one included), gives up what was kept from an earlier attempt for that index, and leaves the rest
  unrestored; the delete of that index is then attempted. A value over 64 KiB is skipped, the walk goes on, and the
  entries carried for that index are given up too. After a time cut or a full stash the later indices of the clean are
  not captured: each gives up its carried entries and has its delete attempted unless an earlier delete failed. A missing
  index is an empty capture. Every open and page has one counted attempt: an answered refusal or failure fails the clean
  (400, 405 and the cutoff aside), always as unavailable (503), whatever the cause, since nothing was deleted (the WARN
  keeps the cause; an exception inside the manager during the capture is not a read failure and answers 500); an attempt that reached no node may fail over, and only a 429 is sent again, within
  the retry duration (half the time left at the capture's start) and the cutoff.
- A 401 or 403 that arrives at the very moment the capture's time runs out is not seen: the capture counts as cut by
  time and the delete is attempted with what was read.
- The indexer must accept a point-in-time search sorted by `_shard_doc` (OpenSearch 3.3 or later; the wazuh-indexer 5.x
  is built on such a version). A node that rejects the request (OpenSearch 2.19 answers 400; a 400 or a 405 is taken as
  a rejection) makes the clean delete with what was read before the rejection (nothing, when the first request is the one rejected) and count
  `sync.case_stash.captures.incomplete.rejected`.
- The capture selects documents with an `exists` query on `wazuh.case`: the mapping must make it match every shape of
  annotation in use (object, scalar, array); what it does not match is not captured. Each state alias must have one
  backing index; the manager's indexer role must be allowed to open a point in time and search with it on the annotable
  state indices (the `read` action group of the stock `wazuh_manager` role matches both), or a clean that reads one of
  them fails with 503 and the agent retries it; closing the point in time is best effort
  (`wazuh-states-vulnerabilities` is cleaned without a capture).
- A document that does not fit with its annotation is retried without it (counted and warned): it stays a scripted
  update when versioned and can still be refused. One the indexer itself refuses for size loses it on the next resend,
  and so does one the indexer refuses naming a field of the annotation (`rejectsTheAnnotation`: `ItemPermanent`, a 400,
  and a reason that is `failed to parse field [wazuh.case…]` at its start or `… within [wazuh.case…] is not allowed` at
  its end): the entry is dropped and counted in `restores.skipped`, so the next resend creates the document without it
  instead of failing until the entry expires. Only those two messages are read, and only at those positions, since the
  rest of a reason can quote the document's id and the rejected value; the second is read only in a reason shorter than
  `OpResult::MAX_REASON`, since a cut one could end like it by accident. Any other permanent failure keeps the entry (a
  missing index, a denial, another field, a reason in another wording).
- A stock indexer earlier than 5.1.0 rejects `wazuh.case`: its state mappings do not define the field.

Statistics: `sync.case_stash.restores.applied` / `.settled` / `.skipped` (registered by every adapter); the occupancy
gauges (`sync.case_stash.entries`, `.bytes`, `.expired`) are samples: published by cleans, by agent deletions and by a
staged session that evicted expired entries, so entries consumed by restores show in them at the next of those.

**What the server deliberately does NOT validate**: declared counts (none exist); duplicate or
out-of-order `id`s inside `values` (last-write-wins in vector order); a re-POST of the same
session (re-applied — idempotent by construction, D3). Per-document problems (unlisted index,
empty id, invalid JSON on upsert, JSON nested past D24's limit, a document that fails to serialize — D29) skip that DOCUMENT with a WARN and never fail the request — a
session whose every document was skipped answers a no-op `200`.

## Tests

One GTest binary, `inventory_sync_server_utest` (`test/CMakeLists.txt` globs `test/unit/*.cpp` —
**after adding a test file, re-run CMake configure and check the test COUNT went up**; a stale
glob silently runs the old suite and has bitten this module before). The suite is built on three
shared fixtures:

- **`testIndexerConnectorFakes.hpp`** — installable factory fakes for the session and both
  connectors, all recording into ONE `ConnectorEvents` timeline (`m_syncOps`: op/id/index/data
  per call, plus flush counters, canned search responses, failure injection via `m_syncThrowOn`,
  and open/close gates to hold a flush or a scan mid-flight). The fake VD scanner records `"scan"`
  into the SAME timeline, which is what lets tests assert the D-contract orderings literally:
  "scan appears before bulkIndex", "a failed scan produces zero ops".
- **`testSessionBuilder.hpp`** — FlatBuffers builders for every session shape (including a
  forgeable raw operation byte for the invalid-enum tests).
- **`testLogRecorder.hpp`** — a log-line recorder for asserting operator-visible behavior.

What lives where, roughly: request-level validation (`fullSessionValidator_test`), per-session
application (`sessionProcessor_test`), workers/ordering/group-commit/failure mapping
(`syncPipeline_test`), strand-side routing and gates (`syncEndpoint_test`), the lane's D-contract
and the cross-lane interlock (`vdScanLane_test`), deletion (`deleteAgentEndpoint_test`), the
startup gate and teardown order (`indexerGating_test`), schema pinning (`schemaRoundtrip_test`),
the transport configuration (`udsHttpServerConfig_test`; the transport itself is tested in
`src/shared_modules/uds_http_server/test/`), the remaining seams one file each
(`agentInFlightRegistry_test`, `agentSessionLimiter_test`, `serverScanCoordinator_test`,
`vdScanEndpoint_test`, `vdScannerAdapter_test`, `statsEndpoint_test`, `configEndpoint_test`,
`reportedAgentMetadata_test`, `metricsEndpoint_test`, `jsonNestingDepth_test`, `reportFieldBounds_test`, `clusterIdentity_test`,
`indexerConnectorConfig_test`, `indexerSyncSeam_test`, `inventorySyncServerModule_test`) — and
`statefulEndpointE2E_test`, which boots the REAL module through the C ABI and drives the full
contract matrix over a real socket with only the indexer faked.

```bash
cmake --build src/build -j --target inventory_sync_server_utest
ctest --test-dir src/build -L inventory_sync_server_utest -V     # or run the binary with --gtest_filter
```

## Tools

- `tools/send_sync.py` — stdlib-only smoke sender for a live socket (health probe, every
  transport rejection on demand). See
  [test-tools.md](../../../docs/ref/modules/inventory-sync-server/test-tools.md).
- `tools/send_delete_agent.py` — stdlib-only driver for `POST /_internal/agents/delete`, speaking the
  dispatcher's bytes.
  `--verify` counts the agent's documents across the whole deletion scope before and after, which
  is the only way to see what the `200` did; `--witness` proves the deletion is per agent. Refuses
  an agent enrolled in `client.keys` unless `--force`.
- `testtool/` — `inventory_sync_server_testtool`, the vulnerability-detection integration driver:
  boots the real scanner + this server in one process, converts JSON descriptions into
  `FullSession` buffers and POSTs them to the real socket. Used by
  `src/wazuh_modules/vulnerability_scanner/qa/test_efficacy_log.py`. Stamps each VDFirst/VDSync
  session's `Start.feed_offset` from the scanner's actual current offset unless the input JSON
  sets one explicitly — queried fresh on every `503`-retry attempt, not just once, so a session
  built before the feed finished loading never goes stale by the time it's resent.
  The indexer credentials come from the top-level `username`/`password` of the input config,
  handed to the runtime as `indexer_client::Credentials`; the tool seeds no keystore.

## Load & benchmarking

[`tools/manager_benchmark/`](../../../tools/manager_benchmark/README.md) is the load harness that
measures this module end to end — a Go sender reproducing the agent's wire (`wazuh-agent+jwt` bearer tokens,
`FullSession` buffers, zstd in agent mode) over two transports:

- `--mode uds` POSTs straight to `queue/sockets/inventory-sync-http.sock`: the ingestion pipeline
  alone (validation, sharded workers, group commit, the VD lane).
- `--mode agent` enrolls a synthetic fleet and goes through remoted's relay, like a real fleet.

What it pins about THIS module (scenario map in
[SCENARIOS.md](../../../tools/manager_benchmark/SCENARIOS.md)):

- The **response contracts under pressure**: `contract_invalid_bodies` (the `400` paths),
  `contract_oversized_413` (~13 MB sessions aimed at the `413`; a default manager accepts them,
  since `wazuh_modules.inventory_sync_server_max_body_size=0` leaves no cap below the 256 MiB
  in-flight budget, so the `413` appears only with a smaller configured cap), `contract_ramp_503`
  (the `sync_queue_bytes` shed, calibrated to trip on any hardware), `contract_feed_not_ready_retry` (the `503 + Retry-After`
  loop), `contract_vd_saturation` (the lane's capacity `503`), `contract_vd_version_mismatch` (the
  `feed_offset` gate's `409 version_mismatch`), `contract_delete_under_load`.
- **`feed_offset` for VDFirst/VDSync sessions**: `agent` mode learns it live from remoted's
  `/control` `vd_feed_offset` (the same signal a real agent uses); `uds` mode has no `/control` to
  learn it from, so pass `--vd-feed-offset` explicitly against a target whose feed offset is not 0
  — see [SCENARIOS.md](../../../tools/manager_benchmark/SCENARIOS.md) for which scenarios need it.
- **Real captured payloads** (`real_*` scenarios) for production-shaped sessions, including a full
  first connection at fidelity (the 27,726-document Windows FIM first sync in one session: 21,091
  registry values, 6,625 registry keys and 10 files).
- Every run scrapes [`GET /metrics`](#statistics-d18) alongside the client-side counters, so
  client-observed behavior correlates with shard depths, sheds and lane timings — when touching
  the pipeline or the lane, `run_matrix.sh` regenerates the module's load report on your machine.

## Statistics (D18)

The facade owns one `wazuh::metrics::Manager` (`src/shared_modules/metrics/`, linked as the
`wazuh_metrics` target) created ONCE and never reset in `stop()` — counters must survive the HTTP
server's restart retries. Everything downstream resolves its instruments from it at construction
(`src/common/metricNames.hpp` is the catalog): the pipeline (request counters by code, shed
total, bulk-flush counters, per-shard depth/bytes gauges, session-duration histograms), the
session processor (docs indexed/skipped, bytes ingested; the `sync.case_stash.*` capture counters
of a clean, its capture-duration histogram, and the stash's entries/bytes/expired gauges, set
under the stash's lock after every clean and agent deletion), every inventory adapter (the three
`sync.case_stash.restores.*` counters, through `AdapterOptions::metrics`), the VD lane (lane depth/time, scan
duration, scans ok/failed/skipped, capacity total, `vd.offset_mismatch.total` for the
`feed_offset` gate above), and the endpoints — the sync endpoint's and delete endpoint's inline
rejections count into the same request family, and `vd.retry_after.total` is incremented by the
lane alone (a session's feed check after indexing, an on-demand scan's feed check), resolved
through the single `makeVdRetryAfterCounter()` helper so its metadata has one source.
The facade additionally registers eleven `server.*` PULL metrics over
`IUdsHttpServer::diagnostics()`: the seven transport budget/session levels (U10) plus the four
cumulative `server.rejected.*` shed counters — registered once per process, behind a weak target
that quiesces to 0 after `stop()`. Constructors take the
manager as an optional trailing parameter; a null falls back to a private disconnected manager,
so instrumentation stays branch-free and tests need no change. The operator-facing catalog —
every metric with the internal option it helps size — is
[docs/ref/modules/inventory-sync-server/metrics.md](../../../docs/ref/modules/inventory-sync-server/metrics.md).

Three invariants worth keeping: every HANDLER-SENT response is counted exactly ONCE, at the site
that sends it (a refusal counted by `enqueue()`/`tryEnqueue()` is only the *cause* counter —
`shed`/`capacity` — never the request counter, which the sender of the response counts; answers
the shared transport produces on its own — 413/504/malformed, budget/cap 503s — are outside the
family by design); shard/lane depths are GAUGES the workers update, never pull metrics (a pull
would capture a `this` that dies in `stop()` while the manager persists — there is no
`remove()`; the facade-owned `server.*` pulls are the exception, safe behind their weak
target); and `Item::enqueuedAt` is stamped by the endpoint, so a default (epoch) timestamp means
"no duration sample", which keeps hand-built test items out of the histograms.

## Developer FAQ

- **Why no acks, no session id, no retransmission?** Because the transport already provides what
  the legacy protocol built by hand: the request is the session, the response is the result (D1/
  D2), and idempotent re-application (D3) makes "the agent re-POSTs" the entire recovery story.
  Every piece of state the old module kept existed to reassemble fragments — with no fragments,
  the state (and its failure modes: gap tracking, stuck sessions, ack races) has nothing to track.
- **Why is a VD session's inventory indexed before its scan, while the `200` still waits for it
  (D22, D33)?** The inventory belongs in the indexer whatever the scanner does: while the scan gated
  the indexing, IT Hygiene's system, packages and hotfixes stayed empty for as long as the CVE feed
  loaded or a scan failed. The `200` still means the scan ran AND the inventory is flushed, because
  it is what tells the agent its first-scan session is done (`vd_first_sync_completed`); every other
  answer makes the agent re-send the same session, and that re-send is the retry. While the feed is not
  ready, the lane stages the session asking the indexer to skip identical documents, which keeps the re-send
  from rewriting documents that did not change. The legacy
  indexed even when the scan failed AND answered success, leaving vulnerability state silently
  stale — the agent never resent.
- **Why no RocksDB (D9)?** The store existed to reassemble fragmented sessions and to queue scan
  contexts. Whole sessions killed the first use; building scan contexts from the request body in
  RAM killed the second. Pending scans never survived a restart anyway (the legacy wiped its
  store on start), so nothing was lost — and a whole class of leases/wipes/GC went with it.
- **Why is the byte-queue `503` body generic while the VD `503`s carry a reason?** Which
  admission gate fired (budget, queue, indexer, shutdown) is an operator concern — visible in
  logs and `GET /metrics` — and the agent's reaction is identical: retry later. The two VD gates
  differ because the AGENT reacts differently: the feed-not-ready body is an expected deferral it
  keeps out of its failure streak (between the attempts of one synchronization it waits the larger of
  `Retry-After` and its backoff, then re-sends on its next synchronization cycle), and "scan capacity
  exhausted" is a normal-cycle retry.
- **Why one adapter per worker + group commit?** A shared staging buffer is a lock, which is
  REQ-SYNC-2's root cause (HTTP under the staging mutex — the legacy's deadlock family). Each worker
  stages into its own adapter (its own open chunk and key barrier) over the one shared Client, so
  ordering stays topological, and the group commit amortizes `_bulk` overhead under load while
  degrading to flush-per-request when idle.
- **Why is `sync_queue_bytes` GLOBAL and not per shard?** It bounds total memory awaiting workers
  — the failure it prevents (a flood of accepted sessions exhausting RAM) is process-wide, and a
  per-shard split would let a skewed fleet blow the total while every individual shard looks fine.
  Fairness across shards is the topology's job, not the byte cap's.
- **Why is the store path hyphenated (`queue/inventory-sync-server`)?** The legacy module
  recursively removed `queue/inventory_sync` at startup, and an underscored sibling would match an
  `inventory_sync*` glob on upgraded installs. Reserved, currently unused.
- **Why does `200` mean FLUSHED and not queued on `/stateful`?** Because the agent deletes its
  outbox on `200`. The deletion route holds to it too, and that is what changed: its `200` means the
  delete-by-query flushed, so the Task Manager row behind it can read `completed` and mean purged.
  Anything weaker (accepted, staged, timer-flushed-later) makes data loss invisible to the only
  party that can retry — that is also why the adapter has no timer flush at all
  ([the flush-interval override](#the-connector-flush-interval-override-previous-connector)).

## Operational notes

- Log tags: the module logs under `wazuh-manager-modulesd:inventory-sync-server` with `:sync`,
  `:endpoints`, `:server`, `:vd` and per-indexer-object suffixes, so a misbehaving stage names
  itself. The startup line to look for:
  `inventory sync server listening on 'queue/sockets/inventory-sync-http.sock' (routes: ...)`.
- The socket is `queue/sockets/inventory-sync-http.sock`, mode 0660, fixed by design (internal options
  carry only ints, so there is no path mechanism to misconfigure; tests override it through the
  C-ABI field).
- The heartbeat logs indexer availability TRANSITIONS only (WARN gone / INFO back), and retries a
  failed phase-B start with an escalating report (ERROR once, debug for an hour, WARN hourly).
- On the remoted side, this module's `503`s surface as retriable answers to the agent and one
  throttled WARN naming the downstream service; a `404/405` there means the two sides run
  mismatched route tables and is logged as exactly that.
- Everything here is manager-only. The agent-side producer of `FullSession` buffers lives with
  the agent's sync protocol, against the same `.fbs` contract.
