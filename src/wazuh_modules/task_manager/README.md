# task_manager

The manager's task queue, hosted by `wazuh-manager-modulesd`. It owns two kinds of work and one
database:

- **Agent tasks** — work *stored* for an agent to pick up (`TASKS`). The module hands a task out once
  and never learns what came of it.
- **Manager tasks** — work the manager owes *itself* (`MANAGER_TASKS`). A row is claimed, executed by
  a handler, and retried until it reaches an outcome.

It also serves **remote agent upgrades** on the same socket (their output is an agent task) and runs
the manager's **recurring work**: the agent disconnection sweep, the retention deletion of old
agents, and the rotation of the manager log.

Three documentation layers cover this module, each with its own job:

- **This README** — the developer's map: how the pieces fit, which invariants are load-bearing and
  why ([requirements](#requirements), [design decisions](#design-decisions)).
- **[`docs/ref/modules/task_manager/`](../../../docs/ref/modules/task_manager/README.md)** — the
  operator and integrator reference:
  [API reference](../../../docs/ref/modules/task_manager/api-reference.md),
  [configuration](../../../docs/ref/modules/task_manager/configuration.md),
  [manager tasks](../../../docs/ref/modules/task_manager/manager-tasks.md),
  [recurring manager tasks](../../../docs/ref/modules/task_manager/schedules.md),
  [agent upgrades](../../../docs/ref/modules/task_manager/agent-upgrades.md),
  [metrics](../../../docs/ref/modules/task_manager/metrics.md). Routes, bodies, status codes,
  option names, defaults and ranges live there and are not repeated here.
- **[`qa/README.md`](qa/README.md)** — the integration suite that drives the real shared object.

What this module is **not**: it does not deliver agent tasks (remoted does, by polling
`POST /v1/tasks/pending`), it does not execute the two routed manager task types itself (the
[inventory sync server](../inventory_sync_server/README.md) does, behind two `_internal` routes), and
it is unrelated to the agent's `agent-upgrade` module, which is agent-only.

## The three pieces

| Piece | Where | Role |
|---|---|---|
| Shim | `src/wazuh_modules/src/wm_task_manager.c` (compiled into modulesd, whole file under `#ifndef CLIENT`) | `dlopen`s the library, fills `task_manager_config_t`, implements the host-operations table, calls `task_manager_start()` / `task_manager_stop()` |
| Implementation | this directory → `libtask_manager.so` | everything else |
| Configuration reader | `src/config/src/wmodules-task-manager.c` | the `task-manager` section, the `wazuh_modules.manager_task_*` and `wazuh_modules.upgrade_*` internal options, and what the module needs from `global` and `remote` |

How the module comes to exist is not the usual "section present → module":

- `wm_task_manager_read()` is the manager's only entry in `default_modules[]`
  (`src/wazuh_modules/src/wmodules.c`), so the module is **always instantiated**; there is no switch
  that removes it. `task-manager.upgrade_enabled` is a *feature* switch: the upgrade routes stay
  registered and refuse every agent (D16).
- `wm_task_manager_read()` runs before the effective document is loaded, so it only resolves the
  internal options. `wm_task_manager_read_json()` runs later, from the section dispatch, and reads the
  `task-manager` section plus `global.agents_disconnection_time` and remoted's `legacy` /
  `https.verification_mode`. A refused `global` or `remote` section, an out-of-range integer, or an
  invalid timeout pair returns 1: the module runs on defaults and `wazuh-manager-modulesd -t` fails.
- A missing `libtask_manager.so`, a missing entry point, or a non-zero `task_manager_start()` is fatal
  to modulesd (D21).

CMake: the directory is registered twice in the server branches of
`src/wazuh_modules/CMakeLists.txt` (`add_subdirectory` and the `wazuh_modulesd_lib` link list). The
library links `wazuh_metrics` `PUBLIC` and `wazuh_uds_http_server`, `urlrequest`, `wazuhext`
`PRIVATE`; it compiles `src/shared/src/os_cert_bundle.c` in rather than linking libwazuh (D1). The
install line is conditional on `build/lib/libtask_manager.so` existing (`src/init/inst-functions.sh`).

## Requirements

Derived from what the code and its tests implement. Where a test pins a row, it is named.

### Functional (RF)

| # | Requirement | Where / pinned by |
|---|---|---|
| RF-1 | Store agent tasks and hand each out once: `POST /v1/tasks/pending` marks what it returns `delivered` as part of the read | `http/apiHandlers.cpp`, `storage/sqliteTaskStore.cpp` |
| RF-2 | Agent-task ids are deterministic (`model/taskId.cpp`), so a repeated create is one row; an absent and an empty `source_id` produce the same id | `TaskId.AnAbsentAndAnEmptySourceIdAlias` |
| RF-3 | Agent tasks age out: pending rows expire after `task_ttl`, expired and delivered rows are removed after a fixed 24 h grace (`Scheduler::Options::agentTaskGrace`) | `schedule/scheduler.cpp` (`runRetention`) |
| RF-4 | Answer whether an agent holds an open `remote_upgrade` task naming a given WPK, read-only | `ApiHandlers::authorizeWpkDownload`, the `ApiTest.WpkAuthorization*` cases |
| RF-5 | Manager tasks are durable: created, claimed by a named worker, executed, and retired as `completed`, `failed`, `dead_letter` or `superseded`; every non-terminal outcome returns the row to `pending` on a retry or deferral ladder | `registry/retryPolicy.cpp`, `policies_test.cpp` |
| RF-6 | Policy is per task type and owned here: concurrency group and cap, attempt and deferral budgets, coalescing by agent, admission bound, whether a terminal failure is allowed | `registry/taskTypeDescriptor.hpp`, `ApiTest.TheDescriptorDecidesCoalescingNotTheRequest` |
| RF-7 | Execute the two routed types by POSTing the row's payload, verbatim, to the inventory sync server's socket | `handlers/httpHandler.cpp`, `registry/builtinTypes.cpp` |
| RF-8 | `agent_delete_indexer` never gives up: no attempt budget, no deferral budget, a `4xx` re-queues | `BuiltinRegistry.AgentDeletionNeverGivesUp`, `ApplyResult.ATypeThatMayNotFailTerminallyIsRequeuedInstead` |
| RF-9 | Recover rows nobody is running: a startup sweep over every claimed row, a periodic sweep over this process's own workers, and a watchdog that reports work past its budget | `execution/sweeper.cpp`, the `SweeperTest` and `Ownership` cases |
| RF-10 | Retire pending rows whose type this build does not register | `Sweeper::reapOrphanedTypes`, `StoreTest.OrphanedTypesAreDiscoverableAndRetirable` |
| RF-11 | Spawn three recurring schedules (disconnection sweep and retention deletion on the master only, daily log rotation on every node) and signal the size-triggered rotation | `registry/builtinTypes.cpp` (`buildBuiltinSchedules`), `schedule_test.cpp` |
| RF-12 | Bound the database: retention by age for terminal rows, a longer one for dead letters, a per-schedule history, a row ceiling, incremental compaction and WAL truncation | `Scheduler::runRetention`, `StoreTest.RetentionRemovesOnlyTerminalRows`, `WalStoreTest.AFreshDatabaseCompactsIncrementally` |
| RF-13 | Serve agent upgrades: resolve each agent, obtain and verify each distinct WPK once, and create one `remote_upgrade` agent task per accepted agent | `upgrade/upgradeOrchestrator.cpp`, `upgradeOrchestrator_test.cpp` |
| RF-14 | Refuse an upgrade that could not be delivered (legacy delivery disabled for a pre-5.0 agent) or that may leave the agent unable to reconnect (HTTPS verification mode), the latter unless forced | `upgrade/deliveryGate.cpp`, `upgradeDeliveryGate_test.cpp` |
| RF-15 | Expose manager tasks for inspection (by id, by agent, listing, count), a liveness probe and the metrics registry | `http/httpServer.cpp` |

### Non-functional (RNF)

| # | Requirement | Where it lands |
|---|---|---|
| RNF-1 | The shared object links no libwazuh | the host-operations table (D1) |
| RNF-2 | A create that returned success survives a crash | `synchronous=FULL`, inline commit for create and claim (D4) |
| RNF-3 | Every handler is idempotent: an outcome write can be lost after the work is done, and the row is then run again | `handlers/iHandler.hpp` |
| RNF-4 | A handler that does not delegate to a client with a deadline bounds itself and observes the stop token | `handlers/localHandlers.cpp` |
| RNF-5 | Nothing polls: producers signal on insert, and the scheduler sleeps until the earliest row becomes eligible | D6 |
| RNF-6 | Agent-task pressure cannot shed the routes other daemons depend on | `RouteClass::Data` for agent tasks, `RouteClass::Control` for manager tasks and upgrades (`http/httpServer.cpp`) |
| RNF-7 | Work that waits on I/O outside the process does not run on a transport I/O thread | upgrades run on `UpgradeService`'s pool; see [the exception](#threads-lifetime-and-blocking) |
| RNF-8 | No exception crosses the C ABI | `src/taskManager.cpp` catches everything in both entry points |
| RNF-9 | A bad option fails `-t` instead of a module thread | every option is read in the configuration reader (D24) |
| RNF-10 | Teardown answers every parked request and leaves nothing half-written | [Lifecycle](#lifecycle-the-facade) |
| RNF-11 | C++17, the transport's floor | pinned on the library, the unit-test binary and the testtool |
| RNF-12 | Queue depth, executor occupancy, outcomes and the transport's levels are readable from outside the process | `GET /v1/metrics`, `metrics/metricNames.hpp` |

## Design decisions

Numbered in this README's own series; append, never renumber. Each states the decision and the
reason the code gives for it.

| # | Decision |
|---|---|
| D1 | **No libwazuh in the `.so`; a host-operations table instead.** modulesd links the static libwazuh, so a shared object that also linked it would put a second copy of its globals in the process. The operations whose implementation lives there (cluster role, three wazuh-db agent queries, authd's remove-agent protocol, log rotation) arrive as function pointers in `task_manager_host_ops_t`, implemented by the shim. Every pointer is optional: a missing one disables the work that needs it and is logged once at start. `__wazuh_version` crosses the ABI as a config field for the same reason. The agent queries use the shim's bounded wazuh-db client rather than `SocketDBWrapper`, whose wait has no timeout |
| D2 | **The config and host-ops structs are append-only, with a sentinel rule.** Fields are appended, never inserted or reordered. An int `<= 0` or an empty string means "no opinion, use the module default", so defaults live in one place (this module) and a zero-initialised struct means every default. Options whose zero is a real setting (`[-1 disables]` in `include/task_manager.h`) carry three states: the reader maps a configured zero to `-1` (`wm_task_manager_zeroable`) and the module resolves them with `valueOrAllowingZero()`. `remoted_config_read` is an explicit validity flag because both meaningful values of the verification mode are `<= 0` |
| D3 | **This module is the sole owner of `tasks.db`, through one connection behind one mutex.** WAL allows one writer anyway, so serialising removes `SQLITE_BUSY` as a category. A read-only pool was considered and rejected (`storage/sqliteTaskStore.hpp`): the one high-frequency route is a write, the negative cache keeps idle polls out of SQLite, and one connection lets every read see the module's own uncommitted batch |
| D4 | **Group commit.** With `synchronous=FULL` every commit is an fsync. `createManagerTask()` and `claim()` commit inline because their callers treat the return as durable; everything else accumulates in one open transaction committed by the next inline write, the scheduler's tick, or a 20 ms window. A lost batch is safe because the affected rows stay claimed and are re-run (RNF-3). A statement that throws rolls back the whole open batch |
| D5 | **One executor pool, isolation by concurrency group.** A descriptor names a group and a cap; types sharing a group share the budget. `vd_scan` has a cap of one, `agent_delete_indexer` four, and the only shared group is `rotation` (the daily rotation and the size-triggered one rewrite the same files). Adding a type is a descriptor plus a handler, not a thread. There is no "routed" versus "local" kind anywhere: a routed type is a descriptor whose handler is an `HttpHandler` |
| D6 | **No poll loop.** The store reports the earliest `NEXT_ATTEMPT_AT`, the scheduler sleeps until that instant, and every create route wakes it. `wake_backstop` (the `manager_task_poll_interval` key) is a ceiling on that sleep. The executor's ready set carries a token per type so an empty claim cannot swallow a concurrent notification (`ExecutorTest.AnEmptyClaimDoesNotSwallowAConcurrentNotification`) |
| D7 | **Ownership is an identity, not a lease.** A claimed row records `<pid>:<process start time>:w<worker>`; the start time (field 22 of `/proc/<pid>/stat`) keeps a recycled pid from reading as alive. Reclaim rules (`execution/ownership.hpp`): a dead or unparseable owner immediately; a live foreign process never; this process only when the worker is not running that row *and* the claim is older than the grace, which covers the window between a claim committing and the worker publishing it. Reclaiming does not charge an attempt |
| D8 | **No unique index coalesces pending rows.** A new pending row is allowed while an earlier one for the same agent is claimed, and a unique index would make every path returning that row to pending fail with `SQLITE_CONSTRAINT`. Coalescing is done by the create operation, per type, and a displaced row becomes `superseded` — a status no handler may return |
| D9 | **A scheduled run's id is derived from its slot**, `SHA-256("mt:sched:<schedule_id>:<scheduled_run_at>")`. A crash between inserting the run and advancing `NEXT_RUN_AT` re-derives the same id, and the primary-key collision makes the double spawn a no-op, with no cross-table transaction |
| D10 | **Size-triggered log rotation is a periodic action, not a task row.** It is signalled every minute and is almost always a no-op; as a row it would cost about 1440 rows a day for work that is idempotent and harmless to miss. It still runs on the executor, in the `rotation` group, so it cannot overlap the daily rotation and does not occupy the scheduler thread while gzipping |
| D11 | **`agent_delete_indexer` may never be abandoned, and that is enforced twice.** Once `client.keys` is written nobody will ask again, so the row is the only record of the obligation. Its budgets are `UNBOUNDED` and `allowTerminalFailure` is false; the HTTP result mapper consults the flag when classifying a `4xx`, and `applyResult()` enforces it again for any terminal outcome. None of the three is an operator option |
| D12 | **A routed handler POSTs the payload verbatim and the consumer answers at completion.** Nothing here builds a request body; the producer authored it. A consumer route answering `200` for "queued" would record `completed` for work sitting in another process's memory |
| D13 | **Its own UDS client for consumer calls** (`handlers/udsHttpClient.hpp`), one curl handle per concurrent run. `uhttp_*` lives in libwazuh; `UNIXSocketRequest` collapses every transport failure into `-1` plus an English string and is a singleton. The mapper needs "could not connect" apart from "died mid-transfer" |
| D14 | **The transport result is mapped as a table** (`registry/httpResultMapper.hpp`): could-not-connect is `not_ready` (a boot race must not spend the retry budget), `409` is `busy` whatever the body says, `5xx`/`408`/`429` are retryable, other `4xx` terminal where the type allows it. The fallbacks for a truncated or unparseable body are deliberate: an unparseable `409` falling through to the `4xx` rule would retire a row that must never be abandoned |
| D15 | **The negative cache stores absence only.** `PendingCache` remembers which agents have nothing pending, so an idle poll is not a write transaction. Tasks are never cached, so none can be handed out twice from memory. Every path that creates an agent task must evict that agent's entry, the upgrade path included: there is no TTL, so a missed eviction makes the task invisible until restart |
| D16 | **The upgrade routes answer `200` for everything, shedding included.** The Server API reads a per-agent envelope and raises on any non-2xx, so a `400` or `503` would replace a per-agent message with a transport error. A full queue answers every agent with the "task manager communication" code, which the peer reacts to by halving the chunk and retrying. A disabled feature refuses every agent explicitly: the socket is shared, so there is nothing to leave unbound |
| D17 | **An upgrade batch runs in three phases on its own pool**: resolve per agent, materialise per *distinct* WPK, persist every accepted agent in one transaction. Concurrency is over batches, not agents, because per-agent work is one round trip on a mutex-guarded wazuh-db socket. The queue is bounded and downloads are capped globally (`upgrade/wpkCache.hpp`) |
| D18 | **Repository TLS verification is never relaxed.** The digest a WPK is checked against is fetched over the same channel, so an unverified channel lets one party serve a matching package and digest. `HttpWpkRepository` resolves the CA bundle once and refuses every request when none exists; the facade logs that once at start |
| D19 | **remoted's delivery settings are read once, before modulesd forks, and the gates fail open when the read fails.** A `remote` problem is remoted's to report. Consequence: after editing `remote.*`, the gates see the change only when modulesd restarts |
| D20 | **`POST /v1/manager-tasks` gets its body cap raised per route, with a session cap.** The Control class is exempt from the byte budget; raising the class cap to `max_payload_bytes` would apply to every Control route. `CREATE_MAX_SESSIONS` bounds what the one route can hold resident |
| D21 | **A failed start is fatal to modulesd.** A manager whose queue silently did not start loses agent deletions: authd records the intent and nothing executes it |
| D22 | **Teardown is not the reverse of construction** (`src/taskManagerFacade.hpp`): stop accepting, stop the upgrade pool (answering everything parked), stop the scheduler, stop the executor, flush the store, stop the HTTP runtime, close the store. Rows in flight stay `claimed` for the next start's sweep. The same routine runs when `start()` throws part-way, so a failed bind does not leak the threads already started |
| D23 | **A window is polled at a quarter of its width**, with a 60 s floor and a per-sweep ceiling (300 s for the disconnection sweep, 3600 s for retention deletion), never coarser than the window (`sweepPeriod()`). With period equal to window, the transition lands anywhere between one and two windows |
| D24 | **Options are read where `-t` can judge them.** `getDefine_Int_default()` exits on an out-of-range value, so the reader calls it inside `wm_config()`, before modulesd daemonizes; it never calls bare `getDefine_Int()`, because the manager ships no defaults file. The rule that the deletion deadline exceeds the scan deadline is checked in the reader and again when the registry is built (`BuiltinRegistry.TheDeleteDeadlineMustExceedTheScanDeadline`) |
| D25 | **A task type this build does not register is admitted, with a small bound.** `UNKNOWN_TYPE_MAX_PENDING` (100) applies unless the request names its own. Such a row is never claimed; the reaper retires it at the next start, after the startup sweep has released any claimed one |
| D26 | **Cancellation is cooperative** (`StopToken`). No handler can be interrupted: the watchdog observes, the sweep acts only on work that is demonstrably not running |
| D27 | **The unit tests link the module's `.so`** instead of recompiling its sources: `Log::GLOBAL_LOG_FUNCTION` has hidden visibility, so a copy compiled into the test binary would be a different object from the one the module logs through. The testtool is built unconditionally so the integration lane does not need a `UNIT_TEST` tree |

## Layout

```
task_manager/
├── include/task_manager.h        # C ABI: config struct, host-ops table, start/stop
├── src/
│   ├── taskManager.cpp           # extern "C" entry points -> facade
│   ├── taskManagerFacade.hpp     # build order, teardown order, default resolution
│   ├── taskManagerLog.hpp        # log tags
│   ├── model/                    # task rows, statuses, outcomes; id recipes
│   ├── storage/                  # ITaskStore, SqliteTaskStore, schema DDL, statements
│   ├── registry/                 # descriptors, built-in types and schedules, retry policy,
│   │                             #   HTTP result mapper
│   ├── execution/                # executor pool, owner identity, sweeper and watchdog
│   ├── schedule/                 # the timer thread, cadence arithmetic
│   ├── handlers/                 # IHandler, HttpHandler + UdsHttpClient, the three local handlers
│   ├── host/                     # IHostOps over the C function pointers
│   ├── http/                     # route table (httpServer.cpp), route logic (apiHandlers.cpp)
│   ├── cache/                    # PendingCache
│   ├── metrics/                  # metric catalog (metricNames.hpp) and TaskMetrics
│   └── upgrade/                  # the agent-upgrade subsystem
├── test/unit/                    # one GTest binary: task_manager_utest
├── test/mocks/                   # fakes for the store's collaborators and the upgrade seams
├── testtool/                     # task_manager_testtool: the real .so outside modulesd
└── qa/                           # pytest over the real socket and database
```

`src/` is on the include path, so subsystems are included by prefix (`"storage/..."`,
`"execution/..."`).

## The HTTP surface

The socket is `queue/sockets/task-http.sock` (`WM_TASK_MODULE_SOCK` in `src/shared/include/defs.h`,
`TASKS_SOCKET` in `framework/wazuh/core/common.py`, and re-spelled in
`src/remoted/remoted_module/src/common/installPaths.hpp`). It is served by the shared
[`uds_http_server`](../../shared_modules/uds_http_server/README.md) transport.

**The route table lives in one function**, `HttpServer::start()` in `src/http/httpServer.cpp`;
the two upgrade paths are constants in `src/upgrade/upgradeApi.hpp`. Routes are fixed once the
socket is bound. The contract of each route is the
[API reference](../../../docs/ref/modules/task_manager/api-reference.md). What a developer needs
beyond it:

- The JSON routes share one adapter (`route()`): a raw-bytes nesting check before any DOM exists,
  parse, dispatch to an `ApiHandlers` method, and a catch-all that keeps a handler bug from taking
  the I/O thread down. `ApiHandlers` has no transport dependency, so `api_test.cpp` tests every
  route's logic without a server.
- The upgrade routes bypass that adapter: they are the only deferred routes, and their envelope is
  not the module's normal error shape (D16).
- Agent-task routes are `RouteClass::Data`; manager-task and upgrade routes are `Control`;
  `GET /v1/health` is `Liveness`. `GET /v1/metrics` is registered only when a metrics manager was
  attached before `start()`.
- Metric names are constants in `src/metrics/metricNames.hpp`; the per-type families are
  pre-created from the registry's type names. The operator catalog is
  [metrics.md](../../../docs/ref/modules/task_manager/metrics.md).

Callers in the tree: authd and the vulnerability-detection shim through
`src/shared/src/manager_task_op.c`, remoted's legacy poller
(`src/remoted/src/legacy_task_delivery.c`) and `remoted_module`, and the framework.

## Persisted state

`queue/tasks/tasks.db` (SQLite, WAL), opened by this module only. The DDL is
`src/storage/schema.hpp`; it is applied with `IF NOT EXISTS` on every open, so it cannot change the
shape of an existing table, and `SCHEMA_VERSION` is written to `user_version`. A database whose
version is newer than the build is refused.

| Table | Holds |
|---|---|
| `TASKS` | agent tasks |
| `MANAGER_TASKS` | manager tasks, with owner, attempts, deferrals, next eligibility and outcome |
| `MANAGER_TASK_SCHEDULES` | the mutable state of the built-in schedules (`NEXT_RUN_AT`, `ENABLED`); type, interval and node scope are code constants |
| `metadata` | key/value bookkeeping; nothing reads it today |

**Strings that are persisted, and what a rename strands:**

| String | Defined in | A rename |
|---|---|---|
| `TYPE_*` (`agent_delete_indexer`, `vd_scan`, `agent_disconnect_sweep`, `agent_delete_old`, `log_rotate_daily`) | `src/registry/builtinTypes.hpp` | leaves every existing row of that type unclaimable until the reaper retires it at the next start (D25) |
| `SCHEDULE_*` | same header | orphans the schedule's row and its run history; scheduled-run ids are derived from the schedule id (D9) |
| `TaskStatus` names | `src/model/task.hpp` | must match the `CHECK` list on `MANAGER_TASKS.STATUS`; a value added on one side only writes rows the database rejects |
| `REMOTE_UPGRADE_TASK_TYPE` (`remote_upgrade`) | `src/model/task.hpp` | is read by both remoted delivery paths and by the WPK authorization lookup |
| the owner string format | `src/execution/ownership.cpp` | an owner this build cannot parse is reclaimed at once (D7) |

Two id recipes must stay byte-identical to their C counterparts in
`src/shared/src/manager_task_op.c` (`src/model/taskId.hpp`): the scheduled-run id and the agent-task
id. The agent-deletion id and the random scan id are producer-side and are only received here.

`auto_vacuum=INCREMENTAL` is set before the WAL pragma and takes effect on a fresh file only
(`WalStoreTest.AFreshDatabaseCompactsIncrementally`).

## Couplings with other modules

Nothing below fails at build time.

| Coupling | Detail |
|---|---|
| → inventory sync server | The shim hands the module `INV_SYNC_SOCK`. `ROUTE_AGENT_DELETE` and `ROUTE_VD_SCAN` in `src/registry/builtinTypes.hpp` re-spell the paths the consumer declares in its `deleteAgentEndpoint.hpp` and `vdScanEndpoint.hpp`; each side's tests pin its own literal. If the deletion route moves, deletion rows retry forever (D11) |
| ← vulnerability scanner | Its `/scan` route records a `vd_scan` task through a callback the shim supplies. The type name is spelled again as `VD_SCAN_TASK_TYPE` in `src/wazuh_modules/vulnerability_scanner/src/vulnerabilityScanner.cpp`; a one-sided rename is admitted as an unknown type (D25) and never executes |
| ← authd | Creates `agent_delete_indexer` rows with an id keyed on its own journal sequence (see [`os_auth`](../../os_auth/README.md)) |
| ← remoted | Polls `POST /v1/tasks/pending` per agent and asks `POST /v1/tasks/wpk-authorization` before serving a WPK |
| → wazuh-db, authd | Through the host-operations table only: one shared wazuh-db socket guarded by a mutex with 10 s send/receive timeouts, and one authd connection per removed agent |
| → `remote` and `global` configuration | Read once at modulesd start (D19); `global.agents_disconnection_time` is the same value remoted reads |
| consumer response backstops | The consumer's per-route response timeouts must stay above this module's `manager_task_delete_timeout` and `manager_task_vd_scan_timeout`; they are documented in the inventory sync server's README |

## Lifecycle (the facade)

`TaskManagerFacade` (`src/taskManagerFacade.hpp`) builds in dependency order: host ops → store →
registry → metrics → executor → sweeper → scheduler → negative cache → API handlers → upgrade
subsystem → HTTP server. **The socket is bound last**: the moment it exists a producer can create a
task, and everything that executes one must already exist.

`Scheduler::start()` runs a startup sequence whose order is load-bearing: sweep every claimed row,
reap pending rows of unknown types (second, because a claimed orphan only becomes pending once the
sweep released it), reconcile the schedules against configuration, seed the executor's ready set.

`task_manager_start()` returns as soon as the threads are launched; modulesd's module thread then
exits. Teardown is D22.

## Threads, lifetime and blocking

| Thread | Count | Runs |
|---|---|---|
| transport I/O | `manager_task_io_threads`, default 2 | every route handler, inline |
| executor workers | `manager_task_executor_threads`, default the core count clamped to 2–8 | task handlers and the periodic action |
| scheduler | 1 | scheduled spawns, the ownership sweep and watchdog, retention, compaction, the WAL checkpoint |
| upgrade workers | `upgrade_workers`, default half the cores clamped to 1–4 | upgrade batches |

Rules a change must keep:

- **A route handler must not block** — it runs on a transport I/O thread shared with every other
  connection. The upgrade routes obey this by parking the responder on `UpgradeService`.
- **The JSON routes are the in-tree exception.** Every `ApiHandlers` method calls the store
  synchronously on the I/O thread, behind the single store mutex (D3).
  `POST /v1/manager-tasks` additionally commits inline, which is an fsync (D4), and a request can
  wait behind whatever holds the mutex — a retention batch, for instance. What bounds it is the
  design around it: the negative cache answers idle polls without the store, retention runs in
  bounded batches that step off the store between calls (`Scheduler::inBatches`), and group commit
  keeps other writes off the fsync path. Do not add a route that does more than one bounded store
  call inline.
- **Host operations are never called from a route handler**; they run at schedule cadence, from a
  task handler, or from an upgrade worker.
- **A local handler bounds itself** and checks the stop token between units of work (D26). The
  routed handlers are bounded by libcurl's deadline.
- **Stop joins without its own timeout.** `Executor::stop()` waits for each worker to finish the
  task it is running, and `UpgradeService::stop()` for each batch to observe the stop token. modulesd
  runs every module's `stop()` in turn before its shared join deadline, so a handler or batch phase
  that ignores the token delays every later module. `HttpWpkRepository::requestStop()` is called
  first so that a download in flight is cut short.
- **Pull metrics capture `this`** on the facade and the HTTP server and are read from an I/O
  thread; each getter checks the member it reads. The metrics manager is created per start.

## Tests

| Suite | What it is | Lane |
|---|---|---|
| `task_manager_utest` (`test/unit/`, ctest label `task_manager_utest`) | one GTest binary linked against the `.so`: store (real in-memory SQLite, including the query plans), registry and policies, executor and sweeper, scheduler cadence, API handlers, local handlers, host ops, metrics, and the upgrade subsystem | `.github/workflows/5_testunit_taskmanager.yml` — a coverage build with a 65 % line floor and an ASAN build; skips are not allowed |
| `qa/` (pytest) | the real module through `task_manager_testtool`: the wire, concurrency across workers, recovery after the process is killed with rows claimed, the upgrade routes against a stub repository | `.github/workflows/5_testintegration_taskmanager.yml` — fails on any skipped test |

`test/CMakeLists.txt` globs `test/unit/*.cpp`: after adding a file, re-run the CMake configure.
Locally the qa suite **skips every test and exits 0** when the testtool binary is absent; see
[`qa/README.md`](qa/README.md) for the invocation.

```bash
cmake --build src/build -j --target task_manager_utest
ctest --test-dir src/build -L task_manager_utest -V
```

`testtool/main.cpp` loads the same shared object with scripted host operations (it reports a master
with no agents). The recurring handlers are therefore covered by the unit suite's fake `IHostOps`,
not by qa. Neither lane fires on a change to the shim or the configuration reader alone; those are
compiled by the manager build.

## Known limitations

- **Unknown task types are admitted** (D25). A producer that misspells a type gets a success, and
  the rows sit pending until the next start.
- **No schema migration exists.** `SCHEMA_VERSION` is 1 and `migrate()` only stamps it; a change to
  a table's shape needs a migration step, because the DDL cannot alter an existing table.
- **The agent-task id is truncated** to the first 16 bytes of the digest, and an absent and an
  empty `source_id` alias (RF-2).
- **A local type's watchdog budget is not enforced**; the watchdog reports, nothing interrupts
  (D26).
- **The `remote` settings are a start-time snapshot** (D19), and `reload` restarts modulesd but not
  remoted.
- **The transport response buffer for consumer calls is small and truncates** (`UdsHttpClient`); a
  truncated body is treated like an unparseable one (D14).
- **`cURLHandlerCache` is process-wide** and shared with the vulnerability scanner and the indexer
  connector (`upgrade/httpWpkRepository.hpp`); a large upgrade pool evicts their handlers.
- **An oversized WPK is removed after its transfer ends**, not refused during it; the transfer is
  bounded by the download timeout only.
- **`agent_delete_indexer` has no dead letter** (D11): a deletion the consumer keeps refusing is
  visible only as a pending row with a growing attempt count and its `LAST_ERROR`.
