# os_auth (authd)

The manager's enrollment service. It owns the agent keystore: it hands out ids and keys, persists
them to `client.keys`, mirrors every registration into wazuh-db, and — when an agent is removed —
makes sure that agent's documents leave the indexer too.

Three documentation layers cover authd, each with its own job:

- **This README** — the developer's map: the [requirements catalog](#requirements) and
  [design decisions](#design-decisions-d1d19), how the threads divide the work, which invariants are
  load-bearing, and *why* it is built this way ([threads](#threads),
  [agent removal](#agent-removal), [invariants](#invariants), [operational notes](#operational-notes)).
- **[`docs/ref/modules/authd/`](../../docs/ref/modules/authd/README.md)** — the operator-facing
  reference: [overview](../../docs/ref/modules/authd/README.md),
  [architecture](../../docs/ref/modules/authd/architecture.md) (the diagrams: the two stores, the
  enrollment sequence, the force-guard chain, cluster forwarding, the removal path) and
  [configuration](../../docs/ref/modules/authd/configuration.md), and the
  [enrollment lifecycle](../../docs/ref/modules/authd/enrollment-lifecycle.md) (one `POST /enroll`
  followed end to end).
- **[`inventory_sync_server`](../wazuh_modules/inventory_sync_server/README.md)** — the peer on the
  other side of the deletion route; its
  [agent deletion section](../wazuh_modules/inventory_sync_server/README.md#agent-deletion-endpointsdeleteagentendpoint)
  documents what a `200` promises.

## Requirements

What the module has to do, and where each requirement is answered. A row marked **superseded** is
kept on purpose: the original requirement is still the reason the current design exists, and deleting
it would erase why.

### Functional (RF)

| # | Requirement | Status |
|---|---|---|
| RF-1 | Serve enrollment on the TLS port (1515), over the local socket, and through remoted's authenticated `POST /enroll` — one implementation, three doors | kept ([enrollment](#enrollment)) |
| RF-2 | Assign each agent a unique id and generate its key; answer the caller with both | kept (`OS_AddNewAgent`, `w_auth_add_agent`) |
| RF-3 | Validate name, IP, groups and agent version before any keystore mutation | kept |
| RF-4 | Authenticate the enroller by shared password and/or TLS client certificate, each independently optional | kept (`use_password`, `ssl_agent_ca`/`ssl_verify_host`) |
| RF-5 | Refuse a duplicate name, IP or id unless the `<force>` guards all allow the takeover | kept ([force replacement](#force-replacement)) |
| RF-6 | Persist the keystore to `client.keys` and mirror every registration into wazuh-db | kept (the [writer](#threads)) |
| RF-7 | Remove an agent from the keystore, `client.keys`, wazuh-db, its rids counter and its timestamp | kept ([agent removal](#agent-removal)) |
| RF-8 | Delete a removed agent's documents from the indexer, retriably | kept — **recorded, not relayed** (D3): authd creates a durable Task Manager row and the dispatcher executes it against inventory-sync's `POST /_internal/agents/delete` |
| RF-9 | Forward enrollment to the master on a worker node; the master decides | kept (`local_add_clustered`, `w_request_agent_add_clustered`) |
| RF-10 | Accept an insertion that names an explicit id (`POST /agents/insert`) | kept, but **refuses rather than reassigns** when the id is taken (`9012`), owes a purge (`9018`), or is outside `[1, 9999999]` (`9020`) — D6, D9, D19 |
| RF-11 | Answer the indexer purge synchronously so the caller learns whether the documents are gone | **superseded by D3** — authd's ownership ends at the durable row; the purge's own outcome is the task's status, not this daemon's business |
| RF-12 | Survive a restart without losing work the system has no other record of | partially met — the deletion journal ([the journal](#the-journal), including `last_id`/`last_seq`) and identity journal (RNF-9) are replayed at startup; the identity recovery gaps are listed in [Enrollment](#enrollment) |
| RF-13 | Expose the enrollment password to workers as the cluster syncs it down | kept (the authpass watcher; fails closed until the file arrives) |
| RF-14 | Refuse to auto-assign an id past `INT_MAX`, the largest value `client.keys` and the database can store, reject a caller-supplied id above 9999999 (seven digits, so an insertion can never push the counter out of the eight digits agents accept), and store a caller-supplied one in its canonical spelling (`0042` → `042`) | kept (`OS_IsValidAgentInsertID`, `OS_CanonicalAgentInsertID`, `OS_ADDAGENT_ID_EXHAUSTED`) — D9 |
| RF-15 | Mint and revoke enrollment tokens on the master, mint only for an address the listener certificate names, and consume one use when an agent enrolls with one; list tokens on either node role | kept ([enrollment](#enrollment); `token_cli.c`, `enrollment_token_mint.c`, `enrollment_token_store.c`) — D11 |
| RF-16 | Return a re-enrollment secret with local-socket enrollments and let those agents rotate their keys under the same id without a deletion | kept (`local_reenroll`, `add_rotate`, `global set-agent-credentials`) — D12; port 1515 does not deliver this secret to the agent |

### Non-functional (RNF)

| # | Requirement | Where it is answered |
|---|---|---|
| RNF-1 | **An enrollment must never wait on the indexer.** remoted authenticates from `client.keys`, so anything slow in the writer's pass delays every agent, including unrelated ones | the deletion becomes a task row rather than a network call (D3); invariant 1 |
| RNF-2 | Keep slow I/O outside `mutex_keys` | partially met: every wazuh-db read of a request thread runs outside it (the purge and rotation preflights, and the row the force rules judge a duplicate by), but journal appends perform I/O while it is held; invariant 2 |
| RNF-3 | A recorded purge is never lost — not to a restart, not to a crash, not to an unreachable indexer | [the journal](#the-journal) plus [startup reconciliation](#startup-reconciliation); invariant 3 |
| RNF-4 | An id is never handed out twice, across restarts and across a rebuilt counter | `last_id` in the state file + in-memory reservation; invariant 4 |
| RNF-5 | Fail towards "cleaned up later", never towards "deleted something alive" | every ordering decision in the removal path; invariant 5 |
| RNF-6 | Deterministic shutdown: no thread can park the daemon on a network budget | there is no network call left in this daemon's deletion path; the writer's wazuh-db calls are bounded by `authd.wdb_timeout` |
| RNF-7 | Every refusal is observable and attributable to one guard | one message per guard in `w_auth_check_replace_agent()`; the `9001`–`9033` table |
| RNF-8 | Unit-testable orchestration without a live indexer or manager | seams + the suites in [Tests](#tests) |
| RNF-9 | Record local-socket credentials before returning them, and retry pending database persistence | the identity journal (`identity_journal.c`) records the transition before the answer and the writer replays it until `global commit`; a line that cannot be written refuses the operation (`9031`) — invariant 7, D13, `test_identity_journal.c`; recovery gaps are listed below |

### Contract with inventory_sync_server (REQ-PURGE)

The deletion is a contract between three modules now — authd records it, the Task Manager executes
it, inventory-sync applies it — and all three depend on these:

| # | Requirement |
|---|---|
| REQ-PURGE-1 | The purge is **idempotent** — a missing index or an already-purged agent counts as success, so repeating it is free |
| REQ-PURGE-2 | It is **at least once**, never at most once: the task row survives restarts and has no attempt budget to exhaust |
| REQ-PURGE-3 | The row reads `completed` only once the delete-by-query has run **and flushed**. This is what changed: the old route answered at admission, so `completed` would have meant "inventory-sync accepted it" |
| REQ-PURGE-4 | The purge is **delayed** by `authd.purge_delay` so it outlives the index refresh, the cluster sync and the keepalive tolerance — whatever it misses survives forever. The delay is now the row's initial `NEXT_ATTEMPT_AT` |
| REQ-PURGE-5 | Deletion orders FIFO against that agent's in-flight sessions; neither authd nor the dispatcher serializes it |

<a id="design-decisions-d1d12"></a>
<a id="design-decisions-d1d13"></a>

## Design decisions (D1–D19)

| # | Decision | Rationale |
|---|---|---|
| D1 | **One in-memory keystore behind one mutex** is the authority inside authd; `client.keys` is a projection of it, never a second source of truth | Duplicate checks, the agent limit and id assignment all need the same instantaneous view; two stores that can disagree would need reconciliation nobody would get right |
| D2 | **The writer is the only thread that persists `client.keys`**, and it rewrites the file whole through a temp + rename | One writer means no locking discipline to get wrong on the file, and an atomic rename means a reader never sees a torn keystore |
| D3 | **The indexer purge is a durable Task Manager row**, never a network call from this daemon | A delete-by-query on populated `wazuh-states-*` legitimately outlives any budget worth setting. A relay thread solved the blocking, but left the obligation in one process's memory: a modulesd or authd crash lost it silently, and nothing ever asked again |
| D4 | **The journal line is written before `client.keys`, the row is created after** | The line costs no external dependency, so it cannot block a key write; the row is what the system will act on, so it must not exist for an agent still on disk. A crash between them is resolved by [reconciliation](#startup-reconciliation), failing towards "purge twice" — which is free (REQ-PURGE-1) |
| D5 | **The row is created only if `OS_WriteKeys` succeeded** | The writer logs a failed key write and falls through to the removal loop, so without an explicit gate authd would record purges for agents that are still listed on disk |
| D6 | **An id whose purge is pending is refused, not reassigned** (`9018`) | The purge matches by agent id and nothing in a state document distinguishes one owner from the next; cancelling a recorded purge is never the answer |
| D7 | **A replacement is a deletion, and never reuses the id** | It goes through the same `add_remove()` + `OS_DeleteKey()` path, so it inherits every guarantee above instead of needing its own |
| D8 | **The `<force>` guards are all-or-nothing and each logs its own refusal** | An operator debugging a rejected enrollment needs to know *which* guard refused; a single generic "rejected" is unactionable |
| D9 | **An id, caller-supplied or auto-assigned, is range-checked before it can reach either store** — never after | Both `client.keys` and the database keep the id in a signed 32-bit int; an unchecked value above `INT32_MAX` wraps silently at write time, and the two stores wrapped independently, leaving one agent with two disjoint identities and no supported way to query or delete the result. A caller-supplied id is held to the narrower `[1, 9999999]` (`AGENT_INSERT_ID_MAX`): the counter follows the highest id and never goes back, and every id it hands out afterwards has to fit the eight digits agents accept (`OS_IsValidID()`) |
| D10 | **A deletion is refused at the REQUEST when the backlog is full** (`9021`), not discovered later | One line past that point the agent has left the keystore and the caller has been told it succeeded, so there is nothing left to refuse and nobody to tell. The old code found the overflow in the writer and could only choose between dropping the purge silently and orphaning the documents |
| D11 | **The token store has one writer — the master — and a use is reserved before the agent exists** | Workers receive `/etc/wazuh-manager/enrollment_tokens.json` from the cluster sync and only read it, so there is nothing to reconcile; consuming after `OS_AddNewAgent()` would leave an agent to roll back when the token turns out exhausted, while reserving first costs only an `etoken_store_release()` on refusal. The reservation is held for the whole add (the store mutex is not), and a `dead` purge skips a token that holds one: it may still get its use back, and an entry taken away in the meantime could not receive it. `--all` takes it anyway — emptying the store is an order, not a cleanup |
| D12 | **Re-enrollment rotates the entry in place; `global.db` holds the authoritative secret** | A delete + add under one lock keeps the id and its documents (no `add_remove()`, no purge). `client.keys` is copied to every worker and read by remoted; the secret is verified on the master and is also retained in its local identity journal while persistence is pending |
| D13 | **The identity journal is not `fsync`ed** (`identity_journal.c`) | What it recovers from is a crashed process and an unreachable wazuh-db, not a power cut with the page still in cache. An `fsync` per enrollment would be paid by every agent, on the request path, in front of the answer — for a failure mode the rest of the design does not claim to survive. The bound that does hold is admission: a transition that cannot be appended is refused (`9031`) rather than performed unrecorded |
| D14 | **A replacement is performed only once the whole request is admitted** (`w_auth_validate_data()`, `local_add()`) | The duplicate-IP and duplicate-name holders are judged by `w_auth_check_replace_agent()`, which removes nothing, and removed by `w_auth_remove_replaced_agent()` only after every refusal path has passed. Judging and removing the IP holder before the name check let a request carrying one agent's IP and another, non-replaceable agent's name delete the first and then be refused — an agent lost with nothing enrolled in its place, and invisible until the next keystore write. The remaining post-removal failures (`OS_AddNewAgent()` internal error, a journal append that fails on I/O) are not refusals of the request's content |
| D15 | **A port-1515 enrollment issues no re-enrollment secret, on whichever node it arrives** (`local_add_ex()`, the `legacy` argument set by `w_request_agent_add_clustered()`) | The legacy answer has no field for the secret, so a worker dropped the one its master issued: the master stored a secret nobody held and journaled a transition nobody could recover, while a direct port-1515 enrollment stored none. A worker forwarding a port-1515 request now marks it `legacy`, and the master skips the secret and the journal for it, as `w_auth_add_agent()` always has |
| D16 | **The local socket logs a refusal at the level of whose fault it is** (`local_log_refusal()`) | Every refusal went to `ERROR`, so a token exhausted or revoked, a duplicate or a write sent to a worker looked like a daemon fault. `ERROR` is kept for this daemon failing (`9001`, `9009`, `9016`, `9029`, `9031`), `WARNING` for capacity (`9013`, `9021`), debug level for the re-enrollment verdicts anyone reaching `/enroll` can fire (`9026`–`9028`, `9030`), `INFO` for the rest. `9032` is not one of the dispatcher's: `local_add_clustered()` on a worker and `local_reenroll()` and `local_add_ex()` on the master decide it and answer with their own response, so each logs its own throttled `INFO` line where the discard happens — otherwise a single-node master would refuse an enrollment and report it nowhere. The duplicate-IP and duplicate-name refusals, which a retrying agent repeats at its own rate, go through the client-rejection throttle on every door, and a worker relays a master's refusal from port 1515 in the local socket's shape (`Error <code>: <message>.`), throttled |
| D17 | **Networks are not indexed in the keystore's IP tree** (`keytree_ip_key()` in `shared/os_crypto/shared/keys.c`) | The tree answers "which agent holds this one address" — the duplicate-IP check and remoted's lookup of an ID-less legacy frame. A network was indexed by its base address with the prefix stripped, so a host equal to that base address was refused as its duplicate while every other host in the range was accepted, and two agents registered with one network shared, and on deletion removed, a single key. Only single addresses are indexed now (the registered form), and a key is removed only by the agent it maps to |
| D18 | **A re-enrollment keeps the groups of the existing record** (`local_reenroll()`, `add_rotate()`) | The groups an agent is in are the operator's to set, through the server API's group assignment; a re-enrollment only rotates the agent's credentials. The rotation node carries no group, so the writer updates the credentials and leaves the groups as they are. The request's `groups` are not checked either: they are not used, and refusing a rotation because of them would keep an agent on its old credentials for a value with no effect. Every door reaches this one place (remoted on the master, a worker forwarding through the cluster, the local socket), and a first enrollment applies its groups as before. The agent re-sends its configured groups, so nothing changes for it |
| D19 | **An agent id has at most eight digits, an inserted one at most seven** (`AGENT_ID_MAX`, `AGENT_INSERT_ID_MAX`, `OS_IsValidAgentInsertID()`, `OS_AddNewAgent()`) | `OS_IsValidID()` accepts at most eight characters, and the re-enrollment `kid`, the identity journal loader and the deletion journal loader all use it, as does the agent for the id it is given, so the automatic counter stops at `99999999` (`9033`). The counter follows an explicit id — automatic ids must never land on an id that is in use or whose purge is pending — and never goes back, so one insertion at `99999999` would leave no automatic id for good. An explicit id is therefore refused above `9999999` (`9020`), one digit below the counter's bound: an insertion alone always leaves 90,000,000 automatic ids. Narrows the range D9 checks |

## Layout

| Path | Contents |
|---|---|
| `src/main-server.c` | `main()`, the thread bodies (remote server, writer), the deletion's phase 3/4 and startup reconciliation |
| `src/local-server.c` | the local Unix-socket protocol: `add`, `remove`, `get`, the four `token_*` verbs, and their error table (`9001`–`9033`) |
| `src/authcom.c` | the plain-text side of the same socket: `getconfig auth`, answered outside the JSON protocol |
| `src/auth.c` | shared state (`keys`, `config`, the queues), the port-1515 request parser (`w_auth_parse_data()`), enrollment validation, force-replacement, the enrollment password (load, generate, read), the deletion journal and the reusable-id guard |
| `src/identity_journal.c` | `queue/authd/pending-identities`: the credential written down before it is handed out. Append on the request path, compaction during writer/startup/failed-rotation cleanup, and startup reconciliation that judges each line against `client.keys` (D13) |
| `src/config.c` | loads the `auth` section through `Read_Authd_JSON()` (`src/config/src/authd-config.c`, shared with remoted) and resolves `legacy_enrollment`; reads the `authd.*` and `auth.timeout_*` internal options, `wazuh_modules.manager_task_max_pending_deletes`, and the two `remoted.jwt_*` ones the re-enrollment window is read from; `getAuthdConfig()` answers `getconfig auth` |
| `src/token_cli.c` | the `--create/--list/--revoke-enrollment-token`, `--purge-enrollment-tokens` and `--show-token` utility mode: a client of the socket verbs, run by `main()` before the daemon starts (so before any configuration is read or privileges dropped). The minted token goes to stdout alone; everything describing it goes to stderr, so a script can capture one without parsing |
| `src/enrollment_token_mint.c` | whether a token can be minted: the listener certificate's SAN, loopback and CA-signature checks, and the `adr` the token will carry |
| `src/enrollment_token_store.c` | `/etc/wazuh-manager/enrollment_tokens.json` and its in-memory replica: load (refused above either limit), mtime-driven reload, atomic rewrite, consume/release, revoke with its pending-write retry |
| `src/reenroll_verify.cpp` | the one C++ file: an `extern "C"` bridge over the header-only verifier in `shared_modules/utils/jwt/` |
| `include/auth.h` | everything the two servers and the threads share, including the identity journal's entry type and its two ceilings |
| `include/enrollment_token_mint.h`, `include/enrollment_token_store.h`, `include/token_cli.h`, `include/reenroll_verify.h` | one header per unit above; `reenroll_verify.h` is the `extern "C"` surface the C callers see |

`main-server.c` is deliberately **excluded from `authd_lib`**, the static library the unit tests link
against (see [`CMakeLists.txt`](CMakeLists.txt)): it carries `main()`. Only one suite,
`test_main-server`, compiles it directly (with `main` renamed) to reach the port-1515 connection
helpers; the writer thread and startup have no unit coverage. Anything else that needs coverage
therefore belongs in `auth.c` or `local-server.c` — that is why the deletion journal lives in
`auth.c` even though only `main-server.c`'s writer thread drives it. Since `reenroll_verify.cpp` joined,
`authd_lib` is a `C CXX` project linked as CXX (`cxx_std_17`); it takes from `ext_jwt_cpp` only its
include directories and compile definitions, never the target itself, which would link a second, static
libcrypto next to the one `libwazuhext.so` already provides.

## Threads

| Thread | Role |
|---|---|
| Local server | serves `queue/sockets/auth.sock`: `add` / `remove` / `get`, for the server API and for remoted's `/enroll` route, and the `token_*` verbs for the token CLI and the API. Each accepted connection is served on its own detached thread, up to 128 at once (`MAX_LOCAL_CLIENT_THREADS`); past that the accept loop serves the connection inline before accepting the next |
| Remote server | TLS enrollment on port 1515, when `remote_enrollment` and `legacy_enrollment` are both on |
| Writer | master only: the only thread that persists `client.keys`; also writes and removes rows in wazuh-db, commits and forgets identity-journal entries, and records each deletion as a Task Manager row |
| authpass watcher | workers with `use_password` only: re-reads `/etc/wazuh-manager/authd.pass` as the cluster syncs it down; the worker rejects port-1515 enrollments until it arrives |

The writer runs on the master only — a worker node has no keystore to persist, and therefore no
deletions to record. **There is no longer a thread in this daemon that talks to the network.**

```mermaid
flowchart LR
    subgraph AUTHD["wazuh-manager-authd"]
        direction TB
        SRV["local / remote server\nvalidates, answers"] -->|"under mutex_keys"| KS[(keystore\nin memory)]
        SRV -->|"local socket: record\nbefore answering"| IJ[(identity journal\nin memory)]
        KS --> QR["queue_insert\nqueue_remove"]
        QR --> WR["Writer\nlocal I/O only"]
        WR -->|"1. journal the intent"| PJ[(deletion journal\nin memory)]
        WR -->|"forget, after global commit"| IJ
    end
    IJ <-->|"append; cleanup compacts"| IF[(queue/authd/pending-identities\ncredentials not yet committed)]
    PJ <-->|"every change, atomic rewrite"| PF[(queue/authd/pending-purges\nwhat a crash is reconciled against)]
    WR ==>|"2. the point of no return"| CK[(client.keys)]
    WR --> WDB[(wazuh-db)]
    WR -->|"3. create the row (its ok is durable)\n4. drop the journal line"| MT[(tasks.db\nMANAGER_TASKS)]
    MT --> DISP["Task Manager dispatcher\nclaims, retries, records the outcome"]
    DISP -->|"POST /_internal/agents/delete"| ISS["inventory_sync_server"]
    CK --> REM["remoted\nauthenticates agents"]
```

### The invariant that shapes the split

**The writer thread must never wait on anything it does not own.** It is the only thread that writes
`client.keys`, and remoted authenticates agents by reading that file — so anything slow in the
writer's pass delays *every* enrollment, including agents that have nothing to do with the work in
progress.

This is not hypothetical. The indexer purge used to be a synchronous call inside that pass, with a
30 s timeout and three attempts: on a fleet-wide removal against a loaded indexer the writer spent up
to 94 s per agent, `client.keys` was not rewritten while it waited, and remoted answered `401` to
every freshly enrolled agent until the whole batch drained. Recovery was a manager restart, which
silently dropped whatever was still queued.

A relay thread fixed the blocking and left the second half of the problem standing: the obligation
still lived only in one process's memory and one file that only that process replayed. The purge now
becomes a row in `tasks.db` instead, which is why the only external call left in the writer's pass is
one bounded wazuh-db round trip — the same socket it already used for `wdb_remove_agent`.

## Enrollment

Three doors converge quickly: the TLS port on 1515, remoted's authenticated `/enroll` route and the
server API — the last two both arriving over the local socket. On a worker node an enrollment is
forwarded to the master (`local_add_clustered`), so the checks below always run there. The serving
thread validates the request, and under `mutex_keys`:

1. checks for duplicate id, name and IP, applying the [force](#force-replacement) rules;
2. adds the entry to the in-memory keystore (`OS_AddNewAgent`), which assigns the id;
3. appends the new key to `queue_insert`, sets `write_pending` and signals `cond_pending`;
4. releases the mutex and answers the caller with the key.

Step 1 is the only one that needs wazuh-db, and only when the name or the IP already belongs to
another agent: the force rules judge that agent by its row. The row is **not** read under the mutex
— see [Where the holder's row is read](#where-the-holders-row-is-read). The thread releases the
mutex, reads the row and starts step 1 over; steps 1 to 3 still happen in a single hold of it.

Port 1515 differs in one step: `w_auth_add_agent()` only adds the entry, and `enqueue_pending_key()`
queues it after the `OSSEC K:` answer has been written — or deletes it from the keystore again when
that write fails.

The agent has a usable key at that point, but **remoted does not know about it yet**: the key reaches
`client.keys` on the writer's next pass, and remoted reloads the file on its own cadence. Enrollment
latency is therefore the writer's pass time plus remoted's reload — which is exactly why nothing slow
may live in that pass.

**One rotation at a time, per agent.** A re-enrollment reserves the agent **before** the request reads its `reenroll_secret` from wazuh-db, and
the reservation is released by the **writer**, once the new credentials are in the database. That placement is the whole fix: the row keeps naming the old secret
until the writer replaces it, so two requests carrying the same bearer used to verify and rotate one after the other, handing out two credentials for one agent and
invalidating the first. A caller that finds the reservation taken gets `9030` (*Re-enrollment already in progress*, remoted's **409**, counter
`remoted.enroll.reenroll.rejected_in_progress`) — a wait, not a credential problem: `9027` is what a stale bearer gets once the rotation has landed. A rejection
before anything is handed out releases the reservation at once; a **failed** database write does not, because the row still holds the old secret and letting it
authorise another rotation is the hole itself. Until that transition is resolved the agent cannot rotate on this manager, and the writer says so in the log.

**An enrollment the caller can no longer receive is discarded, not applied.** remoted stamps
`deadline_ms` on the `add` — an absolute instant in milliseconds since the epoch, after which it can
no longer deliver the answer — and authd refuses a request that arrives past it with `9032`
(*Enrollment deadline expired*, remoted's **503**; counted in `remoted.enroll.discarded_late` only
when it reaches a remoted still waiting, so the `INFO` line below is the complete record). Where it
is enforced matters more than the value:

- **On a worker**, `local_add_clustered()` cuts a request whose deadline has gone — a
  re-enrollment and a first enrollment alike — before spending a cluster round trip on it, checked
  against its own clock with no tolerance (its own remoted stamped the deadline), and adds
  `remoted.enroll_deadline_tolerance` only to the deadline of what it does forward, never to a
  request it already knows is late.
- **On the master**, `local_reenroll()` and `local_add_ex()` check it **with `mutex_keys` held, just
  before the identity journal append** — after the wazuh-db read and after the wait for that lock,
  which is longest exactly when this node is the busy one whose answers get lost. A refusal there
  mutates nothing: no rotation, no journal line, no keystore change, and the single-use token's
  reservation is given back because the answer carries an error.
- **The discard is reported where it is decided.** All three checks — the worker's and the
  master's two — log a throttled `INFO` line naming the agent through `log_discarded_late()`
  (`Re-enrollment of agent 'I' discarded: …` / `Enrollment of 'NAME' discarded: …`). They do not
  reach `local_log_refusal()`, which only covers the refusals the dispatcher itself decides; a worker
  that forwarded a request the master then discarded relays the master's `9032` through the same
  throttle at `INFO`, in a shape of its own (`… discarded by the master node: …`), not as a
  `WARNING` per request: with the master's clock ahead, every forwarded request gets one.
- **The check depends on two clocks in a cluster.** A forwarded deadline was stamped on the
  worker's clock and is compared on the master's (`w_get_epoch_ms()`), and nothing detects or
  corrects a difference: a master behind the worker applies requests for that much longer after the
  worker answered `503`; a master ahead by more than the remaining budget plus the tolerance discards
  every enrollment that worker forwards, first ones included. Cluster nodes need NTP; the operator's
  view of both cases is in `docs/ref/modules/authd/enrollment-lifecycle.md` (Clocks between cluster
  nodes).
- **No deadline means today's behaviour.** Absent, non-numeric, negative or out of range is read as
  `0` and the request is applied as before; the server API's `add` sends none. The tolerance is added
  only to a deadline that exists, never to `0`.

Why it is a deadline and not a shorter timeout: a worker's forward can stay inside
`w_send_clustered_message`'s retry loop for far longer than remoted's own wait (ten attempts, each
connecting with `WAZUH_IPC_TIMEOUT` = 600 s), so no pair of timeouts can be made to agree. See
`src/remoted/remoted_module/README.md` for the stamping side.

**The credential is on the record before it is handed out** (issue #39078, H03). `local_add()` and `local_reenroll()` append the agent, the key and the
re-enrollment secret to `queue/authd/pending-identities` (0640, one JSON line, appended without rewriting the file) **before** they answer, and the writer
settles live entries after `global commit`, not merely a successful statement. Startup and failed-rotation
cleanup can also discard entries that are no longer owed. The rules that follow from that:

- **An unrecordable transition is refused**, `9031` (remoted's **503**, the API's `1772`), and no credential is handed out: the new entry is undone in the keystore
  and a rotation never touches it. A previously force-deleted agent is not restored. The deletion journal is allowed to lose a line because its entries can be rebuilt from `client.keys`; a secret exists nowhere
  else, so the same rule here would mean an agent that can never re-enroll. The room is checked **before** the request mutates anything, because a duplicate name
  or IP resolved by `<force>` deletes the previous agent while the request is validated — the same reason the deletion path asks `purge_backlog_full()` at phase 0.
- **The writer retries on its own clock** while anything is owed — initially one second, doubling toward 60 seconds (currently 32 → 64 → 60) — instead of waiting for the next enrollment to wake it, and a
  retry cycle does not rewrite `client.keys`. It skips the pass when wazuh-db's socket is not even there and abandons it at the first entry that cannot reach the
  database: otherwise every entry would pay the client's five-attempt connect ladder, and one pass could hold the only keystore writer for hours. Each owed entry reads the row first: a matching `reenroll_secret` means no rewrite before commit, a row with another one (including the
  NULL secret `sync_keys_with_wdb()` leaves when it mirrors `client.keys`) means `set-agent-credentials`, no row means `insert-agent`.
- **At startup the judge is the journal's own order**, not `client.keys`: an id no longer listed there owes nothing (the agent was deleted, or its first key write
  never landed, and it will enroll again), a **later entry for the same agent** supersedes an earlier one, and anything else is still owed — even when
  `client.keys` names another key, which is precisely the crash this exists for. Writing it lets the agent re-enroll with the secret it already holds and heal
  itself. Every rotation kept this way takes its reservation back before the listeners start, so the previous secret cannot authorise a second one meanwhile.
  wazuh-db is not consulted there: its socket does not exist yet when authd starts.
- **The bound is the admission**: 5000 transitions in flight, past which new ones are refused rather than older ones dropped, and a file above 8 MiB is not loaded
  at all. There is no `fsync`: what this recovers is a crashed process and an unreachable database, not a power cut.

**Current recovery gaps (implementation, not guarantees):**

- `run_writer()` (`src/main-server.c`) records whether `OS_WriteKeys()` succeeded (`keys_written`),
  but the credential loop and `identity_commit_and_forget()` run even when it failed. Only
  deletion-task creation is gated. A credential can leave the journal without reaching `client.keys`.
- `wdb_global_set_agent_credentials()` (`src/wazuh_db/src/wdb_global.c`, from the repo root) does
  not check affected rows. The writer's first pass (`wdb_set_agent_credentials()` in `run_writer()`)
  can mark a zero-row UPDATE applied, so `identity_apply_pending()` skips the repair read
  (`identity_apply()`), and the entry is forgotten on commit.
- `local_add()` force-deletes colliding agents (`w_auth_remove_replaced_agent()`) before its
  `identity_journal_append()`. Append failure removes only the new entry. The capacity check
  (`identity_journal_full()`) is asked before the lock on every pass and once more under it, right
  before the removal, so a journal that fills up meanwhile refuses the request with the colliding
  agents intact; it still does not test filesystem writability.
- `identity_commit_and_forget()` doubles the retry delay from 32 to 64 seconds before applying the
  nominal 60-second cap (`IDENTITY_RETRY_MAX_SECONDS`) on the next failure.
- The journal entry has no group field (`src/identity_journal.c`), and `identity_apply()` retries
  credentials only. Failed requested group assignments are not recovered by it.

The operator-facing [identity-journal reference](../../docs/ref/modules/authd/architecture.md#the-identity-journal)
explains startup reconciliation, the legacy-worker exception and the difference between the
5000-entry admission limit and the 8 MiB load limit.

**What the store promises when it cannot write:**

- **A revoke is either written or reported as failed.** The flag goes on in memory at once — this authd stops honouring the token immediately — but the answer is
  `9029` («Enrollment token store write failed», the API's `1771`, HTTP 500), never the `9022` of an id that does not exist, and never a success. The id is kept in a
  pending list that survives a reload (the array is replaced by what the file says; the file is precisely what does not know), so the next verb retries the write and
  a successful retry persists the revocation. Restarting before that write can restore the old unrevoked record.
- **A consumed use is best effort, and that is a contract, not an oversight.** `etoken_store_consume()` counts the use in memory and lets the enrollment through even
  if the file could not be written: failing it over a disk hiccup would deny a legitimate agent. The price is explicit — a restart before the next successful write
  reloads the older counter, so a single-use token may admit another enrollment, and repeated failures may allow more than one. It does not even take a lost disk: a
  store already at its serialized ceiling fails to save on the growth of the counter itself. **Expiry and successfully written revocation survive restart**; revoking is the
  reliable way to stop a token.
- **A store above either limit is not loaded.** More than 5000 tokens, or a file over `W_ETOKEN_STORE_MAX_BYTES`, is refused with a warning and whatever was already
  loaded is kept: accepting it would leave authd holding a store it could never write back.

Two credentials `/enroll` can carry take their own route through `local_dispatch()`:

- **An enrollment token** (`token_id`): on the master `etoken_store_consume()` reserves the use —
  `9022` unknown or revoked, `9023` expired, `9024` exhausted — *before* `local_add()`, and the
  reservation is then closed exactly once: `etoken_store_commit()` when the agent was created,
  `etoken_store_release()` when it was not, the add that produced no response at all included (D11).
  Minting (`token_create`) is
  `etoken_mint_prepare()` — the checks against the listener certificate, `9025` with the reason — then
  `etoken_store_create()`.
- **A re-enrollment** (`reenroll = {kid, bearer}`, `local_reenroll()`): the row's `reenroll_secret` is
  fetched from wazuh-db *before* `mutex_keys` (invariant 2), `w_reenroll_verify()` judges the bearer
  (`9026`/`9027`/`9028`), and under the lock `OS_DeleteKey(purge = 1)` + `OS_AddNewAgent()` with the
  same id rotate the entry. A read that fails — `wdb_get_agent_info()` returning `NULL` because wazuh-db
  answered an error or could not be reached — is `9001`, never `9026`: the agent discards its secret only
  on `9026`, so that code is kept for a query that succeeded and found no row or no valid secret; `add_rotate()` queues it and the writer runs `wdb_set_agent_credentials()`
  — an UPDATE, not an insert. `add_remove()` never runs, so no purge is recorded (D12).

The secret is drawn in `local_add()` before the key (`OS_NewReenrollSecret`), so a CSPRNG failure
leaves nothing to undo; the 1515 path passes `NULL` — also when a worker forwards it, marked `legacy`
(D15) — and those agents cannot re-enroll this way.

## Agent removal

Removing an agent touches four places, and only the first three are immediate:

| # | What is removed | Who reads it afterwards | When |
|---|---|---|---|
| 1 | the entry in the in-memory keystore (`OS_DeleteKey`) | authd itself: duplicates, agent limit | on the request |
| 2 | the `client.keys` file (rewritten whole) | remoted | next writer pass |
| 3 | the row in wazuh-db, the rids counter, the timestamp | the server API | next writer pass |
| 4 | the agent's documents in the indexer | the dashboard | a Task Manager task, first eligible after `authd.purge_delay` |

### Two doors, one path

A removal is requested in two ways, and after `add_remove()` they are indistinguishable:

- **`DELETE /agents`** through the **server API**, which reaches `local_remove()`. One request per agent:
  the framework loops, so a bulk delete arrives as N sequential socket round trips.
- **An enrollment whose name or IP already exists**, which reaches `w_auth_check_replace_agent()` and,
  once the whole request is admitted, `w_auth_remove_replaced_agent()`. The latter calls
  `add_remove()` and `OS_DeleteKey()` — the same two calls the API path makes — after *"Removing old
  agent"* is logged.

The second one matters for scale: **a fleet that re-enrolls with names that already exist generates
one deletion per agent, without anyone calling the API.** Any reasoning about deletion load has to
account for it.

### The four phases

`add_remove()` only records the pending work: it appends a node holding copies of the id, the name and
the IP to `queue_remove`, and **reserves the id**. Everything else happens on the writer's next pass,
in an order that is entirely about which failures are survivable:

| # | Phase | Where | What a failure costs |
|---|---|---|---|
| 0 | **Admit or refuse** | the request thread, before `OS_DeleteKey()` | the deletion is refused (`9021`) and the agent is untouched |
| 1 | **Journal the intent** | writer, before `OS_WriteKeys()` | a warning; the entries are still in memory and the phases continue |
| 2 | **`OS_WriteKeys()`** | writer | logged, and **phase 3 is skipped** — see below |
| 3 | **Create the task row** | writer, over its own wazuh-db socket | the journal line stays; the next cycle retries it |
| 4 | **Drop the journal lines** | writer, on wazuh-db's acknowledgement | the lines stay; the next start re-creates the rows and the ids collide, which is success |

**Phase 0 has to be on the request thread.** One line past it, `add_remove()` and `OS_DeleteKey()`
have run: the agent is out of the in-memory keystore and the caller has already been told the
deletion succeeded. From there, there is nothing left to refuse and nobody to tell — which is why the
old code, discovering a full queue in the writer, could only choose between dropping the purge
silently and logging it while the documents were orphaned.

**Both paths that delete an agent take phase 0**: the local socket's `remove`, and a force
replacement. The second is the higher-volume one — a mass re-enrollment produces one deletion per
agent, where the API produces one per call — so leaving it ungated would be leaving the bound off the
path that reaches it first. A replacement refused this way is an enrollment refused: the existing
agent keeps its registration and nothing has been deleted that could not be recorded.

**Phase 1 is local on purpose.** Creating the row here instead would put a wazuh-db round trip in
front of every `client.keys` write, so a database outage would block enrollment: exactly the wedge
this design exists to remove.

**Phase 3 is gated on phase 2, and the gate is load-bearing.** The writer *logs* a failed
`OS_WriteKeys()` and falls through to the removal loop — it always has — so without an explicit check
authd would create purge rows for agents that are still listed on disk. The in-memory keystore cannot
serve as that check: `OS_DeleteKey()` already ran, so it says "deleted" while the file says "alive".

**Phase 3's `ok` is a durability acknowledgement**, not a buffered write: the Task Manager's create
command commits inside its own wazuh-db command. That is precisely what lets phase 4 drop the line.
Dropping it on a merely-buffered ok would leave a window in which wazuh-db's death loses the row *and*
the record that it was owed.

**Phase 4 drops the whole batch's lines at once**, and only the ones whose rows are durable, so a row
that failed cannot take a successful one down with it. The *persist* is what is batched: every drop
rewrites the journal file whole, so dropping per entry would make a 20 000-agent deletion 20 000
rewrites of a 20 000-line file. Batching it costs nothing in correctness — a crash in between leaves
the lines journaled, and reconciliation derives the same task ids and collides.

Every wazuh-db call the writer makes carries `authd.wdb_timeout`. With an unbounded client a wedged
database would **hang** the writer, and a stuck writer has no next cycle to self-heal from; bounded,
the same failure is just a phase that did not complete.

### What authd's ownership ends at

At the durable row, and nothing further. There is no completion signal back to this daemon by design
— waiting for one is what used to block the writer. The Task Manager's dispatcher owns every retry
from there, against a task type that has **no attempt budget**: once `client.keys` is written the
agent is gone and nobody will raise the obligation again, so the row must never be given up on.

**A recorded purge always runs.** It is never cancelled, and never dropped except by an operator
deleting the row.

### The delay

A purge waits at least `authd.purge_delay` seconds (default 120, see
[configuration](../../docs/ref/modules/authd/configuration.md#authdpurge_delay)) because it has to
outlast three intervals: the index refresh (~1 s), the cluster integrity sync (9 s) and the master's
keepalive tolerance (120 s). A `_delete_by_query` is a *search*, so it cannot match documents the
indexer has not made searchable yet, and a cluster worker that still holds the previous `client.keys`
keeps writing that agent's data. **Whatever the purge misses survives forever** — the agent is gone,
so nothing overwrites it.

It is expressed as the row's initial `NEXT_ATTEMPT_AT`, derived from the journalled `requested_at`.
It stays a *delay* rather than becoming a *condition* because none of the three intervals it covers is
something this daemon can observe.

The monotonic clock the relay needed is gone with it: nothing in authd waits for a purge to become
due any more, so there is no timed wait an NTP correction could move. What survives is the one rule
that was never about the relay — if the clock is **earlier** on startup than the journal's own
`last_update`, every stored timestamp is untrustworthy and they are all re-stamped, so each deletion
waits its full delay again rather than running on a delay that never elapsed.

### The journal

`queue/authd/pending-purges` is no longer a queue with its own scheduler. It is a **handoff journal**
holding only the ids currently between phase 1 and phase 4, and it is normally **empty**: it drains at
wazuh-db speed rather than at indexer speed. It is rewritten whole through a temporary and an atomic
rename — the same way `OS_WriteKeys` persists `client.keys`:

```
last_update 1787582136
last_id 161
last_seq 4
purge 003 1787582014 4
```

- `last_update` — when the file was last written; the clock-jump check above reads it.
- `last_id` — the highest agent id ever handed out. See below.
- `last_seq` — the highest journal sequence ever assigned.
- `purge <id> <epoch> <seq>` — one deletion in progress.

Unknown labels are ignored, so a later version can add lines without this parser rejecting a file it
merely does not fully understand. A `purge` line without its sequence is malformed and dropped with a
warning: the task id is derived from the sequence, so it could not be reconciled safely.

**The sequence is why the row's id is safe to derive twice.** A deletion's `TASK_ID` is
`SHA-256("mt:del:" <agent id> ":" <journal_seq>)`, so phase 3 and startup reconciliation derive the
same id and the second creation collides harmlessly — which is what makes recovery a no-op instead of
a duplicate. A wall-clock stamp could not do that job: two genuine deletions of one agent in the same
second would derive one id, and the second would be silently swallowed as "already recorded" — against
a `completed` row still inside the retention window just as easily as against a live one. Sequences
are never reused and never reset.

### Startup reconciliation

Every crash point in the phase sequence is resolved on the next start, by comparing each surviving
journal line against the `client.keys` that has just been read:

| Crashed | Line | `client.keys` | Resolves to |
|---|---|---|---|
| before phase 1 | no | agent present | nothing owed |
| between 1 and 2 | yes | agent **present** | drop the line; the agent is alive |
| `OS_WriteKeys` failed | yes | agent **present** | drop the line; phase 3 was correctly skipped |
| between 2 and 3 | yes | agent gone | **create the row** — the window this design closes |
| between 3 and 4 | yes | agent gone | create again; the id collides, which is the expected path |
| after phase 4 | no | agent gone | the row is already committed |

Rows two and three are indistinguishable from here and resolve identically, which is why the gate on
`OS_WriteKeys` needs no separate record: an agent still in `client.keys` was never deleted, whichever
of the two happened.

### The reservation, and the window it covers

The deletion is answered as soon as the key leaves memory, while the journal line only appears once
the writer has run. An insertion naming that id in between would find it free in both checks — gone
from the keystore, not yet journaled. So the id is **reserved in memory** by `add_remove()`, the
single point both the local socket and a force-replacement go through, and the reservation is released
at phase 1, when the journal takes over as the durable record. No instant is left uncovered.

The reservation is deliberately not persisted: if the process dies before the writer runs,
`client.keys` was never rewritten either, so the agent is still listed there and holds its id
legitimately.

```mermaid
stateDiagram-v2
    [*] --> Reserved: add_remove() reserves the id\n(before the deletion is answered)
    Reserved --> Journaled: phase 1, before client.keys is rewritten
    Reserved --> [*]: crash - nothing was persisted\nand client.keys still lists the agent
    Journaled --> [*]: reconciliation - the agent is still enrolled,\nso the deletion never became final
    Journaled --> Recorded: phase 3 - the row is committed in tasks.db
    Recorded --> [*]: phase 4 - the journal line is dropped
    Recorded --> Recorded: restart - reconciliation re-creates the row,\nthe id collides, which is success
```

### The reusable-id guard

`purge_is_pending()` answers in two steps, and which step answers depends on whether authd is still
holding the deletion itself:

| Source | Meaning | Cost |
|---|---|---|
| the reservation list | admitted, not yet journaled | memory |
| the journal | journaled, row not yet confirmed | memory |
| **the row** | handed off; only wazuh-db knows | **one** query |

- **In flight here → pending, from memory.** The journal and the reservations are authd's own records
  and need no confirmation: the row for them either does not exist yet or was created moments ago.
- **Otherwise → ask the row.** Once phase 4 has dropped the line, authd holds nothing, and the row is
  the only authority. `terminal` and *no row at all* both free the id — the second is reachable rather
  than hypothetical: a line is journaled at phase 1, `OS_WriteKeys` fails, phase 3 is correctly
  skipped, and reconciliation drops the line without ever creating a row.
- **Query failed → pending.** Refusing reuse is an error an operator can work around; allowing it
  risks an outstanding purge deleting a new agent's documents, which nothing repairs.

**There is deliberately no local mirror of the outstanding rows in front of that query.** A set that
authd adds to at phase 1 can only shrink when something happens to look up that exact id, so on a
manager that churns agents it grows for the process lifetime — and every phase 1 then scans it, under
`mutex_purge`, while the writer holds it. One round trip on the explicit-id insertion path is the
cheaper side of that trade, and it needs no startup seed to be trustworthy. Auto-assigned ids are
unaffected either way: `keys.id_counter` comes from the journal's `last_id` and needs no database.

The query can block for `authd.wdb_timeout`, so it runs **before** `mutex_keys` is taken — see
invariant 2. `local_add()` then re-checks the memory-only half under the lock, since a deletion of that
same id could have been admitted in between.

### Refusing a deletion

Phase 0 refuses with `9021` (`1766` through the server API) when either bound is reached:

| Term | What it bounds | Why both |
|---|---|---|
| journal length **+ reservations** | deletions in flight through the phases | phase 0 runs on request threads while phase 1 appends at writer time, so a burst would each see "not full", all pass, and overflow where refusal is no longer possible. The reservations *are* the admitted-but-not-yet-journaled set |
| `manager_task_max_pending_deletes` | deletion rows still waiting to reach the indexer | the journal bounds admission-in-flight, not row count; rows accumulate independently, and the retention ceiling only evicts *terminal* rows while these are pending |

The second term is refreshed once per writer cycle — one query per cycle, not per agent — and once at
startup, since the writer waits on `cond_pending` and on an idle manager its first cycle can be a long
way off. Priming it matters in one case: authd alone restarting while wazuh-db is up and holding
thousands of pending deletions, where a bound reading zero would admit deletions the queue has no room
for. It **fails open**: a failed measurement keeps the previous value, because a wazuh-db outage must
not block agent deletion. During such an outage the journal term is the only live bound, which is what
it is sized for. The same option is read by the Task Manager, which enforces it authoritatively at
creation; one key, so the two halves cannot drift.

### Why an id is never reused

`last_id` exists because the purge matches by **agent id**, and nothing in a state document
distinguishes one owner of an id from the next: the documents carry no timestamp, and two of the three
indices in the deletion scope carry no agent name either. So a purge that arrives while a new agent
holds the same id would delete that agent's documents.

An id is therefore refused from the instant the agent is deleted, not from the instant the row is
created — see [the reservation](#the-reservation-and-the-window-it-covers) above.

Within one run the counter only increments, so an id cannot be reused. Across a restart the counter is
rebuilt from `client.keys` — which no longer lists the agents that were just deleted — so it could
walk backwards over exactly the ids whose purges are still pending. On startup it is therefore raised
to `max(last_id, highest id in client.keys)`, and the change is logged at info level because it is
what explains a jump in the ids handed out.

Because ids are never reused, a manager that is long-lived or churns through enough agents can drive
the counter to `AGENT_ID_MAX` (`99999999`, D19) on its own — no out-of-range input anywhere.
`OS_AddNewAgent()` refuses to increment past that point and returns `OS_ADDAGENT_ID_EXHAUSTED`, apart
from the `OS_ADDAGENT_LIMIT_REACHED` of an ordinary `max_agents` refusal, so the log names the cause
(`No automatic agent ID is left (the last one is 99999999)`): the enrollment fails with
`9033 No agent ID left` (the local socket, `503` at `/enroll`, `1778` through the server API) or the
plain-text `ERROR: No agent ID left` (port 1515), and nothing is written to either store. Removing
agents does not clear it, since ids are not reused; an insertion with an explicit, unused id still
succeeds. Self-enrollment never sends an id, so no format check can rule this out up front the way an
out-of-range explicit id is rejected. An inserted id cannot get it there: insertion is capped one digit
lower, at `9999999` (below), so it can never raise the counter past that. A counter raised by an
insertion above `9999999` before 5.0.1, or by such an id in a copied `client.keys`, can already be there.

`queue/` survives an upgrade and a plain package removal. A full purge of the package, or an install
into a clean tree, takes the file with it: the counter starts over while the indexer still holds the
previous fleet's documents. **Deleting a manager should include deleting its indexer data.**

### Insertion with a chosen id

`POST /agents/insert` is the one path where the caller names the id, and it is refused rather than
served when the id is not valid, or not free to reuse:

| Situation | Error |
|---|---|
| the id is outside `[1, 9999999]` (`AGENT_INSERT_ID_MAX`), or `0` (reserved for the manager) | `9020 Invalid agent ID` — checked first, before any keystore lookup |
| the id still owes a purge | `9018 Agent ID has a pending deletion` (`1763` through the server API) |
| the id belongs to an existing agent | `9012 Duplicate ID` |
| the database cannot say whether the id owes one | `9018` as well — the guard fails closed |

`force` never replaces an agent when the id is given explicitly. Replacing by the same id would queue
a purge for an id that receives a new owner in the same operation, and cancelling that purge is not an
option — see [why an id is never reused](#why-an-id-is-never-reused).

## Force replacement

The `<force>` sub-block decides whether an enrollment may take over a name or IP that already exists.
All guards are evaluated together and every one has to allow it. With the defaults (`enabled` yes,
`key_mismatch` yes, `disconnected_time` 1 h, `after_registration_time` 1 h) the existing agent is
replaced when it has never connected or the disconnection guard allows it, was registered at least
an hour ago, and the enrolling agent presents no `key_hash` or a different one. For an agent that has
connected, the disconnection guard takes the **status** as the verdict and the timestamp only as its
measure (`w_auth_check_replace_agent()`): any status other than `disconnected` is refused as *not
disconnected* — an `active` agent with a stale nonzero `disconnection_time` included — and so is a
`disconnected` agent whose `disconnection_time` is `0` or younger than the threshold.

Two consequences worth knowing:

- **A replacement is a deletion**, with everything on this page applying to it.
- **A replacement never reuses the id.** The replacing agent is a new registration with a new id.

The guards also explain a rejection that looks like a bug and is not: right after a manager is
rebuilt, an agent re-enrolling against a registration created minutes ago is refused with *"doesn't
comply with the registration time to be removed"* until `after_registration_time` has passed.

### Where the holder's row is read

The guards need three things about the agent that already holds the name or the IP — its connection
status, its disconnection time and its registration date — and those live in wazuh-db, not in the
keystore. `mutex_keys` is the lock every enrollment and the writer take, and wazuh-db answers when
it can, so the row is read with the lock **released** (`w_auth_holders_read()`), on the local socket
(`local_add()`) and on port 1515 (`enroll_on_master()`):

1. Under the lock, `w_auth_judge_holders()` looks up the IP holder and the name holder. A holder
   whose row this request has not read yet ends the pass with nothing decided.
2. The lock is released and that one row is read.
3. The request starts over. The holders are looked up **again**, because the keystore may have
   changed while the lock was free, and a row only counts for the agent it was read for.
4. With every row in hand the guards decide; the replaced agents are removed and the new one is
   added in that same hold of the lock.

What "the agent it was read for" means: the id has to match, and no agent may have been added with
an id chosen by the caller since the row was asked for. An id authd assigns is never assigned again,
but a chosen one can come back once its previous owner has been deleted and purged, so an insertion
with a chosen id makes every request discard the rows it holds and read them again.

Things that follow from this, worth knowing when reading a log or a trace:

- **The IP holder is judged first, and the name holder's row is not read** while the IP holder is
  unresolved or refused. A request that collides with two different agents reads two rows, in two
  releases of the lock.
- **A request re-reads at most three times** (`AUTH_HOLDER_RETRIES`). The first read of each holder
  is not counted, so the ceiling is five reads. A request whose holder still cannot be confirmed is
  refused as the duplicate it is (`9007`/`9008`), logged as *"The agent holding it could not be
  confirmed while it was being checked"*, and removes nothing. The agent may retry the enrollment.
- **`local_add()` repeats what it checked before the lock** after every read: the pending purge of a
  caller-chosen id (one more wazuh-db round trip per pass, each bounded by `authd.wdb_timeout`) and
  the identity journal's room. The room is asked for once more under the lock, before any agent is
  removed.
- **The row can be older than the verdict.** remoted updates an agent's status in wazuh-db without
  this lock, so the status could always change between the read and the decision; the window is now
  as long as the read.
- **The read itself has no deadline.** A duplicate still waits for wazuh-db for as long as it takes
  — 15 seconds of connection retries when wazuh-db is down — and is then refused. What changed is
  who else waits: other requests on the local socket and the writer no longer do. Port 1515 is
  served by one thread, so a duplicate arriving there still delays the port-1515 requests behind it.

## Invariants

1. **Nothing unbounded runs in the writer's pass.** The one external call left is a wazuh-db round
   trip capped by `authd.wdb_timeout`; a failure there is a phase that did not complete, not a stall.
2. **No wazuh-db round trip under `mutex_keys` on a request thread.** The reusable-id preflight, the
   re-enrollment credential read and the row the force rules judge a duplicate by are all read with
   it released; `w_auth_check_replace_agent()` is handed the row and reads nothing. This is not a
   no-I/O guarantee: `local_add()` and `local_reenroll()` append the identity journal while holding
   it. Journal mutexes do not release the outer keystore lock.
3. **A recorded purge always runs.** Never cancelled, and its task type has no attempt budget;
   refused insertions and refused deletions are the price.
4. **An id is never handed out twice.**
5. **Fail towards "cleaned up later", never towards "deleted something alive".** Every ordering
   decision in the removal path follows from this.
6. **The indexer purge is at least once.** It is idempotent (a missing index counts as success), so
   repeating it is free and losing it is not.
7. **A local-socket credential is never handed out unrecorded.** The identity journal line precedes the answer,
   and a failure to write it refuses the operation (`9031`) instead of proceeding. This is the
   opposite trade-off from invariant 3's journal on purpose: a lost deletion line can be rebuilt
   from `client.keys`, a lost re-enrollment secret exists nowhere else. Held until `global commit`,
   not until wazuh-db's `ok`.

## Configuration

The `<auth>` block and the `authd.*` internal options are documented in
[`docs/ref/modules/authd/configuration.md`](../../docs/ref/modules/authd/configuration.md).
The ones that shape the behaviour described here:

| Option | Default | Effect |
|---|---|---|
| `authd.purge_delay` | `120` | seconds a deletion waits before its indexer purge may run; the task row's initial `NEXT_ATTEMPT_AT` |
| `authd.wdb_timeout` | `10` | seconds authd allows for one wazuh-db round trip. Bounded so a wedged database cannot hang the writer |
| `wazuh_modules.manager_task_max_pending_deletes` | `20000` | deletion rows outstanding before phase 0 refuses new deletions. The Task Manager's key, read by both halves so they cannot drift |
| `<force>` | enabled | when an enrollment may take over an existing name or IP |
| `<purge>` | `no` (the installer's generated configuration sets `yes`) | when `yes`, removed keys are dropped from `client.keys` instead of being kept as `!name` lines |
| `remoted.jwt_max_age` / `remoted.jwt_clock_skew` | `60` / `30` | the window `local_reenroll()` accepts a re-enrollment bearer in — remoted's own keys, read here so the two daemons judge one bearer alike |
| `remoted.enroll_deadline_tolerance` | `0` | seconds a worker adds to a forwarded enrollment's `deadline_ms`, for a master clock running ahead of the worker's; the hop itself needs none. Any value above 0 is an interval in which the master can still apply a request the worker already answered `503`. remoted's namespace for the same reason: the deadline is remoted's |

## Logs worth knowing

The log lines an operator meets — deletion recovery, the id mark, the identity journal, the token
store and re-enrollment — are catalogued, with their meaning, in the operator reference's
[Observability](../../docs/ref/modules/authd/architecture.md#observability) table.

## Tests

| Suite | Covers |
|---|---|
| `unit_tests/os_auth/test_purge_journal.c` | the deletion journal and its file: the phases' bookkeeping, sequences, reconciliation, phase 0's bounds and the reusable-id guard |
| `unit_tests/os_auth/test_identity_journal.c` | the identity journal on real temporary files: an appended transition survives a restart, the file is not world-readable, appending does not rewrite what is already there, a torn last line costs only itself (and a later append leaves both readable), a file past the byte ceiling is not loaded, an unwritable path **refuses** the transition, the backlog bound refuses the new one and keeps the old, dropping an entry shortens the file, snapshots respect the batch and the caller's mark, and reconciliation keeps the live generation and a rotation `client.keys` never received, keeps only an agent's newest entry, and discards a transition whose agent is gone |
| `unit_tests/os_auth/test_auth_validate.c` | force replacement and its guards; the sequence around the holder's row with `wdb_get_agent_info` wrapped: an unreadable row, a holder replaced once, every time or removed while its row is read, a reused id, the IP-before-name order (no name row read after an IP refusal), and the read ceiling under mixed churn |
| `unit_tests/os_auth/test_auth_add.c` | id and key assignment |
| `unit_tests/os_auth/test_auth.c` | password handling |
| `unit_tests/os_auth/test_auth_parse.c` | the enrollment message parser |
| `unit_tests/os_auth/test_main-server.c` | `main-server.c` compiled on its own: the port-1515 idle-connection sweep, request reads split across TLS records or overflowing the buffer, `enqueue_pending_key()`'s insert and rollback, and `process_message()` on a duplicate name (`wdb_get_agent_info` and `w_request_agent_add_clustered` wrapped): the holder's row read with `mutex_keys` free, an unreadable row, a holder replaced once or on every read, and the worker branch, which judges nothing; and what `-t` judges of the start: the TLS material, `authd.debug`, and `client.keys` opened as the start opens it (read/write or read-only, an absent file judged by its directory) |
| `unit_tests/os_auth/test_authd-config.c` | the `<auth>` block |
| `unit_tests/os_auth/test_local-server.c` | the local-socket `add`/`remove`/`get` protocol: malformed key/id rejection (`9019`/`9020`), clustered forwarding; the `deadline_ms` refusals (`9032`) on both shapes and both node roles, the tolerance only applying to a deadline that exists, and the fail-safe readings of an absent or absurd value; the `token_*` verbs and `add` with `token_id`/`reenroll`, including that a re-enrollment keeps the record's groups while a first enrollment queues the ones it names (`w_mconf_section`, `wdb_get_agent_info`, `w_reenroll_verify` and `opendir`/`closedir` wrapped; the store and the X509 checks run for real on temporary files) |
| `unit_tests/os_auth/test_enrollment_token_store.c` | the store on real temporary files: mode, atomicity, what the file never contains, consume/release/revoke, reload, the purge (what it removes, what it leaves and the file it does not rewrite when there is nothing to remove) and both limits: the cap of 5000 with its automatic purge, and the byte ceiling that undoes the entry instead of writing a store remoted would refuse |
| `unit_tests/os_auth/test_enrollment_token_concurrency.c` | the store under real threads: a token with `max_uses` N admits exactly N concurrent enrollments (links the real logger, since cmocka's log expectations are thread-local) |
| `unit_tests/os_auth/test_token_cli.c` | the utility mode with the three socket calls wrapped: the JSON each option sends and how the answer is read; `--show-token` on the real codec, and the confirmation `--all` asks for unless `--force` is given |
| `unit_tests/os_auth/test_reenroll_verify.c` | the C bridge against the frozen vector — real verifier, real HKDF, nothing wrapped |
| `unit_tests/os_auth/test_authd-getconfig.c` | `authd_read_config()`/`getAuthdConfig()` over the configuration document (`w_mconf_*` wrapped), including the `remoted.jwt_*` and `remoted.enroll_deadline_tolerance` reads |
| `tests/integration/test_authd/test_enrollment_token/` | the lifecycle on a running manager — master: mint over the socket and the CLI, the listing hides the secret, `--show-token`, consume then revoke, refusals, the IP warning; worker: `9015` on mint, `token_id` forwarded, the synced store readable |
| `tests/integration/test_authd/` (the other suites) | on a running manager: `test_api_registration`, `test_cluster`, `test_common`, `test_drop_privileges`, `test_force_options`, `test_remote_enrollment`, `test_ssl`, `test_use_password`, `test_use_source_ip` |
| `unit_tests/shared/test_agent_validate_op.c` | outside `os_auth`, but pins the id-assignment logic this module depends on: `OS_AddNewAgent()`'s key generation, its `AGENT_ID_MAX` counter guard and how far an explicit id raises the counter, `OS_IsValidAgentInsertID()`'s range check against the `9999999` cap |

Two things to know before writing a case here. The log functions are wrapped, so **every** line the
code under test emits has to be declared — and an undeclared one aborts cmocka from inside whatever
lock the code was holding, which hangs the run rather than failing it. And `main-server.c` is not in
`authd_lib` (`test_main-server` compiles it directly and reaches its connection helpers and
`process_message()`), so the phase ORDER itself —
which is the writer thread — is only exercised in a running manager; what is unit-testable is every decision the phases delegate to `auth.c`. The two wazuh-db
calls are `--wrap`ped, because what those cases are about is how the ANSWERS are read: a real socket
would make "the row is outstanding" and "the query failed" the same case.

## Operational notes

- **A deletion is confirmed to the caller long before it is complete.** `DELETE /agents` answers as
  soon as the key leaves memory; wazuh-db follows on the next writer pass and the indexer no earlier
  than `authd.purge_delay` after that. Tooling that deletes and immediately asserts on the indexer has
  to wait — but the deletion is now *recorded*, so waiting is all it has to do.
- **A deletion can be refused.** `9021` / `1766` means the backlog is too deep; the agent is untouched
  and the request can be retried once it drains. It is the price of never orphaning documents.
- **`queue/authd/pending-identities` holds credentials in the clear**, and is normally empty. A file
  that stays populated can indicate database-write or journal-compaction failures: the writer keeps
  retrying on its own clock, and enrollments start being refused with `9031` (a `503` at `/enroll`)
  once 5000 transitions are in flight. It is `0640` for that reason — treat it like `authd.pass` in
  backups and in anything that copies `queue/`, and never hand it to support unredacted.
- **`client.keys` is rewritten whole**, never edited in place, and the write is atomic. There is no
  supported way to remove one agent by editing the file: authd rewrites it from memory on the next
  pass and the edit is lost.
- **Deleting a manager should include deleting its indexer data**, or a rebuilt manager hands out ids
  whose documents are still in the indexer.
- **Revoking and purging are different operations.** A revoked token stays in the store, listed and
  auditable; `--purge-enrollment-tokens` removes entries. The default scope only takes what can no
  longer authorise an enrollment, `--all` empties the store, and neither is available on a worker.
- **The store is bounded** at 5000 tokens and 7 MiB, whichever binds first — the ceiling sits one MiB
  under what remoted's replica accepts, because a store above that leaves every node enrolling against
  the previous copy with nothing but a reload-failure counter to say so. A mint into a full store
  purges the dead entries by itself and only refuses (`9025`) when the tokens are genuinely in use.
- **Tokens are minted on the master, by a running daemon** — the CLI is a socket client (`9015` on a
  worker, a connection error when authd is down) — and the token text is shown once. Revoking is
  immediate on the master, since every `add` re-checks the store; a worker's remoted keeps its replica
  until the cluster syncs the file, but the master's answer wins.
- **A re-enrollment is not a deletion**: same id, no purge, documents kept. Agents enrolled over port
  1515, and rows the database module rebuilt from `client.keys`, have no secret and answer `9026`
  until they enroll anew. Rebuilding those rows is not a recovery of the secret and never can be:
  `client.keys` does not carry it.
- **Agent ids have at most eight digits.** `OS_IsValidID()` caps the re-enrollment `kid` and the agent
  applies the same rule to the answer, so authd never hands out a longer id: the automatic counter stops
  at `99999999` (`9033`). `POST /agents/insert` accepts one digit less, `[1, 9999999]` (`9020` above
  it), so an insertion alone always leaves 90,000,000 automatic ids — D19. An agent holding a longer id
  (inserted before 5.0.1, or carried in a migrated `client.keys`) still cannot re-enroll.
