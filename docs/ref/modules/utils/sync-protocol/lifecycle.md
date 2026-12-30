# Protocol Lifecycle

The Agent Sync Protocol sends a whole synchronization session as **one** FlatBuffer message (`FullSession`) and gets back **one** terminal answer — not as a FlatBuffer response message, but as the HTTP result of the `/stateful` request that carried the session, delivered to the module as an `HCRESULT:<session>:<code>:<body>` string. There is no `StartAck` round-trip, no per-item message exchange, and no retransmission-of-missing-ranges (`ReqRet`) — those existed only because the transport used to be a DGRAM socket bounded by `OS_MAXSTR` (65536 bytes), which forced a session to be split into many small messages. Over the agent's local `queue-sync` STREAM socket that bound is gone (the intake only caps a session body at 512 MiB, `SYNC_FRAME_MAX_BODY`), so the session crosses whole.

## Synchronization Phases

The protocol operates through two phases, tracked in `AgentSyncProtocol::SyncPhase`:

1. **Idle**: no active synchronization.
2. **WaitingResponse**: the `FullSession` message has been handed to the transport; the calling thread blocks on a condition variable until `parseResponseBuffer()` (or the HTTPS transport's own result-code callback) reports a terminal outcome, or `stop()` is called.

There is no intermediate "waiting for StartAck" phase and no "processing, wait again" state: the manager's answer is terminal the moment it arrives.

## The `FullSession` Message

```flatbuffers
table Start {
    module: string;
    mode: Mode;
    index: [string];
    option: Option;
    architecture: string;
    hostname: string;
    osname: string;
    osplatform: string;
    ostype: string;
    osversion: string;
    agentversion: string;
    agentname: string;
    agentid: string;
    groups: [string];
    global_version: ulong;
    cluster_name: string;
    feed_offset: ulong;
}

table DataValue {
    operation: Operation;
    id: string;
    index: string;
    version: ulong;
    data: [byte];
}

table DataContext {
    id: string;
    index: string;
    data: [byte];
}

table DataClean {
    index: string;
}

table ChecksumModule {
    index: string;
    checksum: string;
}

table SyncData {
    values: [DataValue];
    contexts: [DataContext];
}

table Cleans {
    items: [DataClean];
}

union SessionPayload {
    SyncData,
    Cleans,
    ChecksumModule
}

table FullSession {
    start: Start;
    payload: SessionPayload;
}
```

There is no `End` table and no `end` field: the session's boundary is the `FullSession` message itself, not a trailing sentinel. `feed_offset` is populated only for the uncapped VD sync options (`Option::VDFirst`/`Option::VDSync`); the flatbuffers scalar default of 0 would otherwise be indistinguishable from "absent" for other flows, which is why it is gated on `option` rather than on the value being non-zero.

None of these tables carry a `session` field. The session id is chosen by the **agent** (`AgentSyncProtocol::nextSessionId()`) and is not part of any FlatBuffer table at all — it travels as a parameter of the transport call (`ISyncSessionTransport::sendSession(uint64_t session, ...)`), in the local frame as `<module>-<session>`, and from there in the `X-Session-Id` header of every `/stateful` attempt for that session. The manager does not read that header: `inventory_sync_server` keeps no session id and re-applies a resent session instead (its README, D3), so the id only routes the HTTP result back to the module and lets the module discard a stale one.

`payload` carries exactly one of three shapes, depending on what the session is for:

- **`SyncData`** — a module/metadata sync. `values` (`DataValue`, from `persistDifference(..., isDataContext=false)`) and `contexts` (`DataContext`, from `persistDifference(..., isDataContext=true)`) can both be populated in the same session: they are pulled from the same producer queue and travel together. The manager answers `400` to a `SyncData` with no `values`, contexts included.
- **`Cleans`** — one `DataClean` per index, from `notifyDataClean()`. This is a real array: a session can clean several indices at once (e.g. FIM clearing files, registry keys, and registry values together).
- **`ChecksumModule`** — from `requiresFullSync()`. Referenced directly rather than wrapped in an array table, since an integrity check always covers exactly one index/module.
- **absent** — `synchronizeMetadataOrGroups()` sends only `Start`, with no payload set at all.

A session is always exactly one of these — never a combination — which is why they are a `union` rather than four independent optional fields.

## The Response: the `/stateful` HTTP Result

There is no FlatBuffer response message. The manager answers the `POST /stateful` request that carried the `FullSession` with a plain HTTP status code (and an optional JSON body), and that HTTP result *is* the session's outcome — there is no separate acknowledgement message to wait for on top of it.

That result crosses into the module through a string, not a FlatBuffer buffer. The HTTPS client fires its result callback for every outcome (success, HTTP error, timeout, transport abort) from within `wazuh-agentd`; the bridge (`https_client_bridge.c`) picks the module from the session id and sends the result to that module's own local socket (`wazuh-syscheckd`'s for `fim`, `wazuh-modulesd`'s for `syscollector`, `syscollector_vd`, `sca` and `agent-info`), prefixed with the module's sync header (`fim_sync `, `sca_sync `, ...). The module strips the header and passes the rest to this library:

```
HCRESULT:<session>:<http_code>:<body>
```

`AgentSyncProtocol::parseResponseBuffer(data, length)` is the entry point that receives this string. It verifies the `HCRESULT:` prefix, then splits on the first two colons to recover the session id, the HTTP status code, and the raw body (the body may itself contain colons, so only the first two are treated as delimiters). It then calls:

```cpp
bool applyHttpResult(int httpCode, std::string_view body, uint64_t expectedSession);
```

`applyHttpResult()` (see `agent_sync_protocol.cpp`) is where the outcome is decided from `httpCode`; `body` only refines two cases (which kind of `409` it is, and whether a `503` means the vulnerability feed is still loading) and is logged:

- **Wrong phase, or `expectedSession` doesn't match the in-flight session**: the result is stale (a previous, already-timed-out session, or nothing in flight) — discarded, logged at DEBUG, returns `true` without touching state. Session ids are never 0 (`nextSessionId()`), so a result for session 0 never matches and is discarded the same way.
- **Any `2xx`**: success (`SyncResult::SUCCESS`). `synchronizeModule()`/`notifyDataClean()` delete the synced items from the persistent queue; `requiresFullSync()` returns `VALID`. Any 2xx counts, not just 200, since the `/stateful` contract already reserves 202 for a future queued-processing response.
- **`409`**: `SyncResult::CHECKSUM_ERROR`. As the answer to a `ChecksumModule` session, `requiresFullSync()` retries it (attempts spaced 10 s apart) and returns `MISMATCH` (full sync needed) only if every attempt answers `409`. As the answer to any other session (for example a VD sync whose body says `version_mismatch`) it fails that session, the items return to `PENDING`, and the failure reason names a feed-version or checksum mismatch according to the body. For a `version_mismatch` it reports the feed offset the session carried; if the agent has received the manager's since, `feedOffsetCaughtUp` is set and Syscollector sends the session again at once.
- **`503`**: the manager cannot serve this agent right now (indexer down, at capacity, shutting down, or a VD feed still downloading) — `SyncResult::COMMUNICATION_ERROR`, `managerNotReady = true` on the result. When the body's error is `vulnerability feed not ready` the result is `SyncResult::FEED_NOT_READY` instead (`feedNotReady = true`, `managerNotReady` also set); that outcome does not grow `consecutiveFailures`. Covers both a brief post-restart window and a lasting outage; see `SyncModuleResult::managerNotReady` / `consecutiveFailures` in the [API Reference](api-reference.md#result-type) for how callers tell them apart.
- **`415`**: the manager rejected the compressed encoding — treated the same as `503` (`COMMUNICATION_ERROR`, `managerNotReady = true`), since the agent's own `RetrySender` already retries once uncompressed within the same send.
- **`0`** (no usable HTTP response — timeout, connect failure, TLS failure, abort, a transfer cut after the status line, or an answer too large for the agent to relay to the module): also treated as `COMMUNICATION_ERROR` / `managerNotReady = true`.
- **`413`**: session rejected as larger than the manager's in-flight budget (`SyncResult::PAYLOAD_TOO_LARGE`) — the cycle fails with a WARNING and, for a DELTA block, the items return to `PENDING`; nothing splits or shrinks the session, so the next cycle resends the same content and fails again for as long as it stays over the budget. The same applies to metadata, groups and DataClean sessions, which have no queued items.
- **everything else** (`400`, `403`, `500`, ...): generic protocol failure (`SyncResult::PROTOCOL_ERROR`). Items are reset to `PENDING` for the next cycle.

Because the whole exchange is one request/response instead of a message plus a separate ack, there is no intermediate "processing, keep waiting" state to model: the HTTP response is terminal the moment it arrives.

## State Machine

```mermaid
stateDiagram-v2
    [*] --> Idle

    Idle --> WaitingResponse: Send FullSession
    WaitingResponse --> Idle: HCRESULT result (applyHttpResult)
    WaitingResponse --> Idle: SESSION_RESPONSE_TIMEOUT safety net (15 min)
    WaitingResponse --> Idle: stop() requested
```

## Special Synchronization Flows

### Integrity Check (`requiresFullSync`)

```
Agent                                   Manager
  |                                        |
  |------------- FullSession ------------> |
  |   Start(mode=ModuleCheck)               |
  |   payload = ChecksumModule{index, sum}  |
  |                                        |
  |<--- HCRESULT:<session>:200|409:<body> - |
```

Returns `VALID` on any `2xx`, and `MISMATCH` (full sync required) when every attempt answers HTTP `409` (`SyncResult::CHECKSUM_ERROR`). Any other outcome (intake socket unreachable, `503`, no response, stop) returns `NOT_CHECKED` with the reason, never `VALID`.

### Metadata/Groups Sync (`synchronizeMetadataOrGroups`)

```
Agent                                   Manager
  |                                        |
  |------------- FullSession ------------> |
  |   Start(mode=MetadataDelta/            |
  |         MetadataCheck/GroupDelta/      |
  |         GroupCheck, global_version)    |
  |   (no payload)                         |
  |                                        |
  |<---- HCRESULT:<session>:200:<body> --- |
```

### Data Clean Notification (`notifyDataClean`)

```
Agent                                   Manager
  |                                        |
  |------------- FullSession ------------> |
  |   Start(mode=ModuleDelta, index=[...]) |
  |   payload = Cleans{                    |
  |     DataClean(index="<index 1>"),      |
  |     DataClean(index="<index 2>")}      |
  |                                        |
  |<---- HCRESULT:<session>:200:<body> --- |
  |                                        |
  | clearItemsByIndex() for each index     |
  | (local database cleanup)               |
```

### Full-Replace Recovery: DataClean Then DELTA

There is no `Mode::FULL`/in-memory recovery API anymore. `Mode::FULL` used to make the manager
`deleteByQuery` every index in `Start` unconditionally and then index whatever the agent sent in
that one session — safe only as long as the payload always went whole. Once DELTA sessions
started being byte-capped and split into blocks, stamping a byte-capped payload as `Mode::FULL`
would still trigger the unconditional delete, permanently losing whatever did not fit in that one
session.

A full-replace resync (recovery after a checksum mismatch, or a module's first sync) is instead
two ordinary operations already described above: a `Cleans` session to explicitly and scopedly
clear the target index, followed by a `Mode::DELTA` sync — itself already safely
block-splittable — of the freshly rebuilt snapshot, persisted through the normal
`persistDifference()`/persistent-queue path like any other delta.

```
Agent (recovery)                        Manager
  |                                        |
  |------------- FullSession ------------> |
  |   Start(mode=ModuleDelta, index=[idx]) |
  |   payload = Cleans{DataClean(index)}   |
  |                                        |
  |<---- HCRESULT:<session>:200:<body> --- |
  |                                        |
  | persistDifference() x N                |
  | (fresh snapshot, persistent queue)     |
  |                                        |
  |------------- FullSession ------------> |
  |   Start(mode=ModuleDelta)              |
  |   payload = SyncData{values: [...]}    |
  |                                        |
  |<---- HCRESULT:<session>:200:<body> --- |
```

### Delta Sync Split Into Multiple Sessions

`Mode::DELTA` reads from the persistent queue in blocks (`AgentSyncProtocol::synchronizeDeltaByBlocks()`), sending one `FullSession` per block until the queue is drained or the per-cycle block limit is reached (`FULLSESSION_MAX_BLOCKS_PER_SYNC`, 50, overridable through the `agent.sync_max_blocks_per_cycle` internal option; a cycle that stops at it reports `reachedBlockLimit`), each block capped at `<agent><batch><size>` (default `FULLSESSION_MAX_BYTES`, 1 MiB; the queue is read with a budget 64 KiB below it to leave room for the message framing, or with the cap itself when it is 64 KiB or less; `Option::VDFIRST`/`Option::VDSYNC` are exempt from the cap). Each block is its own independent `FullSession`/HTTP-result exchange with its own session id — a failure in one block does not roll back the others.

## Transport-Level Timeout and Retry

The sync protocol module does **not** impose an aggressive, normal-path response-wait timeout: once a session is successfully submitted to the HTTPS transport's intake socket, `runSession()` blocks on a condition variable that is meant to be woken by the manager's answer arriving as an `HCRESULT` (via `parseResponseBuffer()`/`applyHttpResult()`), not by a clock.

It does define an explicit upper bound as a safety net, though: `SESSION_RESPONSE_TIMEOUT` (15 minutes, `agent_sync_protocol.hpp`) unblocks that wait if no result ever arrives. The code's own comment is explicit that this is "a safety net, not a normal-path timeout": the HTTPS client fires its result callback for every outcome (200, error, timeout, abort) from within `wazuh-agentd`, but that result still has to cross the C bridge (`https_client_bridge.c`) and a module-local socket to reach this wait — a hop that can silently drop it (no route for the session, a full module socket, a `send()` failure). The 15-minute value is set well above `https_client`'s own worst case for one `/stateful` session sent at once, at the defaults, with no `Retry-After` (5 attempts × 90 s `agent.https_stateful_timeout` + 4 backoff gaps capped at 60 s by `agent.https_backoff_cap`, ~11.5 minutes). The wait can still exceed 15 minutes without a delivery failure: a `Retry-After` from the manager on `429`/`503` replaces a shorter backoff gap, the stream sends `/stateful` sessions one at a time, so a session can queue behind other modules' sessions, and queued sessions wait for a new key while the stream is paused on a rejected credential (`401`). The one-shot `401` and `415` retries add at most one attempt each per session, with no backoff before them, which brings the default worst case to ~14.5 minutes (7 × 90 s + 4 × 60 s): close to the ceiling, but under it. Nothing checks the ceiling against `agent.https_stateful_timeout`, `agent.https_stateful_attempts` or `agent.https_backoff_cap`, so raising them can cross it. When it does fire, `SyncResult::END_TIMEOUT_ERROR` is recorded and `lastSyncManagerNotReady` is set.

Below that safety net, the transport layer owns its own bounds:

- **Per-request timeout** — internal option `agent.https_stateful_timeout` (default 90000 ms per attempt, range 1000–3600000).
- **HTTP-level retries** — internal option `agent.https_stateful_attempts` (default 5 attempts, range 1–64), separated by full-jitter backoff (`agent.https_backoff_base`, capped at `agent.https_backoff_cap`).

The only retry that remains at the `sync_protocol` level is the fixed `SYNC_HANDOFF_RETRIES` constant (currently 3): how many times `runSession()` re-submits the same session to the local `queue-sync` intake socket if that socket is transiently unavailable (e.g. during an `agentd` restart between attempts). This is not caller-configurable and is a local hand-off concern, not an HTTP-level one.

When all transport attempts are exhausted, the callback fires with a non-OK result, the sync cycle fails, items are reset to `PENDING`, and the module's own periodic timer triggers the next attempt.

## Error Handling

### Protocol Errors

1. **Stale response**: `applyHttpResult()` discards any response that arrives while the protocol is not in `WaitingResponse` phase, or whose session id does not match the in-flight one (`expectedSession != currentSession`) — logged at DEBUG, returns `true` without affecting the current synchronization.
2. **Non-HCRESULT payload**: `parseResponseBuffer()` returns `false` and logs an error if the buffer does not start with the `HCRESULT:` prefix, or if the `<session>:<code>` fields cannot be located (fewer than two colons after the prefix).
3. **Malformed payload**: an exception while decoding the session id or HTTP code (e.g. a non-numeric field) is caught, logged as an error, and the response is ignored.
