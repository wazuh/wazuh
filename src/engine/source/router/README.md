# Router / Orchestrator Module

## Overview

The **Router** module is the event-processing core of the Wazuh Engine, responsible for ingesting security events into policy-based processing pipelines and providing a testing sandbox for policy validation. It is organized around the **Orchestrator** façade, which unifies two subsystems — production routing and testing — behind a single public API (`IOrchestratorAPI`).

**Production routing** dispatches incoming events through one or more priority-ordered policy environments using a multi-threaded worker pool, while **testing** processes events synchronously through a dedicated worker to return detailed trace/debug output.

## Architecture

```
                    ┌──────────────────────────────────────────────────────┐
                    │              IOrchestratorAPI                        │
                    │         (IRouterAPI + ITesterAPI)                    │
                    └─────────────────────┬────────────────────────────────┘
                                          │
                    ┌─────────────────────▼────────────────────────────────┐
                    │                Orchestrator                          │
                    │  - Lifecycle: start / stop / requestShutdown        │
                    │  - Config persistence (Store)                        │
                    │  - Event queue contention monitoring                 │
                    │  - Coordinates N RouterWorkers + 1 TesterWorker      │
                    └────────┬────────────────────────────┬────────────────┘
                             │                            │
              ┌──────────────▼──────────┐      ┌──────────▼──────────────┐
              │   RouterWorker (×N)     │      │    TesterWorker (×1)    │
              │   Thread + ProdQueue    │      │    Thread + TestQueue   │
              │   ┌───────────────────┐ │      │   ┌──────────────────┐  │
              │   │     Router        │ │      │   │     Tester       │  │
              │   │  Table<Entry>     │ │      │   │  map<name,Entry> │  │
              │   │  (priority-sorted)│ │      │   │                  │  │
              │   └───────┬───────────┘ │      │   └────────┬─────────┘  │
              └───────────┼─────────────┘      └────────────┼────────────┘
                          │                                 │
              ┌───────────▼─────────────────────────────────▼────────────┐
              │                    Environment                           │
              │          wraps bk::IController + hash                    │
              │         built by EnvironmentBuilder                      │
              └──────────────────────────────────────────────────────────┘
```

### Event Flow

1. **Production path**: An external caller invokes `postEvent()` on the Orchestrator, which pushes the `IngestEvent` (batch header + original string + reception stamp, see [Reception timestamp](#reception-timestamp)) into the shared `ProdQueue`. The event arrives **already stamped**: `receivedAtNs` was taken by the API parser when the batch was received. N `RouterWorker` threads compete to dequeue events. An item with no header or an empty event is a wake-up sentinel and is skipped without touching any router metric (an `E ` line with no body reaches the queue this way). Each worker formats that stamp as an ISO 8601 UTC string with nine fractional digits (`epochNanosToISO8601`) and generates an event id (UUIDv4; when the random source fails, the event is dropped before anything else is done with it, counted in `router.events.id_failed` and logged as an ERROR at most once per minute per worker, with the count dropped since the previous line; the next event tries the source again), indexes the raw event when the raw event indexer is enabled, parses it via `parseLegacyEvent` (a line it rejects — including one whose queue byte is above `0x7F`, which the indexer's signed-byte `wazuh.protocol.queue` would refuse — is dropped, counted in `router.events.malformed` and logged as a WARNING at most once per minute per worker, with the count dropped since the previous line — `LogThrottle` in `src/logThrottle.hpp`), sets `/@timestamp` and `/wazuh/event/id` (plus `/wazuh/cluster/name` and `/wazuh/cluster/node` when the manager configuration is loaded), and calls `Router::ingest()` which iterates the priority-sorted `Table` and feeds the event into every *enabled* `Environment`. Production environments are built without traceables: nothing subscribes to their traces, so their terms publish none.

2. **Testing path**: A caller invokes `ingestTest()`, which wraps the event + options + callback into a `TestingTuple` and pushes it into the `TestQueue`. A single `TesterWorker` dequeues the tuple, stamps the event with `@timestamp` (taken from the same shared reception clock and formatted with the same nine-digit formatter as production) and `wazuh/event/id` (UUIDv4), subscribes on the `bk::IController` to the traces of the assets named in the test options (the tester API fills them: the assets the request selects, every asset of the policy when it selects none, and none with trace level `NONE`), runs the event through the pipeline, collects trace output, and delivers the result via the callback/future. Test environments are built with every asset as traceable, which is what makes those subscriptions possible.

## Key Concepts

| Concept | Description |
|---|---|
| **Entry** | A named association between a policy namespace and a processing environment. Production entries have a *priority*; test entries have a *lifetime*. |
| **Environment** | A wrapper around `bk::IController` (the backend execution engine) plus a hash identifying the build. Created by `EnvironmentBuilder`. |
| **Table** | A priority-sorted collection (linked list + hash index) used by `Router` to guarantee event processing order. |
| **Worker** | A thread that drains a queue. `RouterWorker` drains production events; `TesterWorker` drains test events. Workers own their `Router`/`Tester` instance. |
| **Orchestrator** | Façade that replicates every route mutation across all N router workers and the single tester worker, persists state to the Store, and manages lifecycle. |
| **EntryConverter** | Serialization utility to convert entries to/from `json::Json` for Store persistence. |
| **EnvironmentBuilder** | Factory that uses `builder::IBuilder` + `bk::IControllerMaker` to compile a namespace's policy into a runnable `Environment`. |
| **Hot Swap** | Ability to atomically replace the namespace (policy) of a running route without downtime — the new environment is built lock-free, then swapped in under a write lock. |
| **Contention Monitoring** | The Orchestrator tracks production queue load (slots or bytes); when it stays at ≥ 90% for ≥ 10 minutes, it emits a warning with dropped-event counts, at most once every 10 minutes. |

## Directory Structure

```
router/
├── CMakeLists.txt
├── README.md
├── interface/router/           # Public interfaces (consumed by API layers)
│   ├── iapi.hpp                # IRouterAPI, ITesterAPI, IOrchestratorAPI
│   └── types.hpp               # prod::Entry/EntryPost, test::Entry/EntryPost/Options/Output, env::State/Sync
├── include/router/             # Public implementation header
│   └── orchestrator.hpp        # Orchestrator class + Options struct
├── src/                        # Internal implementation
│   ├── irouter.hpp             # IRouter internal interface
│   ├── itester.hpp             # ITester internal interface
│   ├── iworker.hpp             # IWorker<T> template interface
│   ├── router.hpp / .cpp       # Router — priority-based event dispatch
│   ├── tester.hpp / .cpp       # Tester — trace-enabled test execution
│   ├── worker.hpp / .cpp       # RouterWorker, TesterWorker
│   ├── table.hpp / .cpp        # Table<T> — priority-sorted container
│   ├── environment.hpp / .cpp  # Environment — bk::IController wrapper
│   ├── environmentBuilder.hpp  # EnvironmentBuilder — factory
│   ├── entryConverter.hpp/.cpp # EntryConverter — JSON serialization
│   ├── logThrottle.hpp         # LogThrottle — one log line per window, with the suppressed count
│   └── orchestrator.cpp        # Orchestrator implementation
└── test/
    ├── mocks/router/           # GMock mocks (mockRouter.hpp, mockTester.hpp)
    └── src/
        ├── unit/               # Unit tests for each class (+ mockRouter/mockTester/mockWorker)
        └── component/          # Integration tests (router_test, tester_test, fakeStore.hpp)
```

## Public Interface

### `IOrchestratorAPI` ([iapi.hpp](interface/router/iapi.hpp))

Combines `IRouterAPI` and `ITesterAPI` into a single interface consumed by API handlers.

```cpp
struct IngestEvent
{
    std::shared_ptr<const json::Json> header; ///< Batch header, shared by every event of the batch.
    std::string rawEvent;                     ///< One event of the batch, continuation lines unindented.
    int64_t receivedAtNs {0};                 ///< Reception stamp (ns since the Unix epoch) from receptionClock(); 0 = not stamped.
};

class IOrchestratorAPI : public IRouterAPI, public ITesterAPI {};
```

### `IRouterAPI` — Production Routes

| Method | Description |
|---|---|
| `postEntry(EntryPost)` | Create and enable a new production route |
| `deleteEntry(name)` | Remove a route from all workers |
| `getEntry(name)` / `getEntries()` | Query route metadata |
| `reloadEntry(name)` | Rebuild the environment from current policy |
| `changeEntryPriority(name, priority)` | Change processing order |
| `hotSwapNamespace(name, namespace)` | Atomically replace the policy namespace |
| `existsEntry(name)` | Check if a route exists |
| `postEvent(IngestEvent&&)` | Push an event into the production queue |

### `ITesterAPI` — Test Sessions

| Method | Description |
|---|---|
| `postTestEntry(EntryPost)` | Create and enable a test session |
| `deleteTestEntry(name)` | Remove a test session |
| `getTestEntry(name)` / `getTestEntries()` | Query test session metadata |
| `reloadTestEntry(name)` | Rebuild the test environment |
| `renameTestEntry(from, to)` | Rename a test session; `to` must be a valid entry name |
| `replaceTestEntry(from, to)` | Atomically replace session `to` with `from`; returns the replaced entry, if any. `to` must be a valid entry name |
| `extractTestEntry(name)` | Atomically remove a test session and return it, if it existed |
| `ingestTest(event, options)` | Process a test event (async via future) |
| `ingestTest(event, options, callback)` | Process a test event (callback-based) |
| `getAssets(name)` | List traceable assets in a test session |
| `getTestTimeout()` | Get the configured test timeout (milliseconds) |

### Types ([types.hpp](interface/router/types.hpp))

- **`env::State`**: `UNKNOWN`, `DISABLED`, `ENABLED`
- **`env::Sync`**: `UNKNOWN`, `UPDATED`, `OUTDATED`, `ERROR`
- **`prod::EntryPost`**: Creation parameters — name, namespace, priority (1–1000, `MAX_PRIORITY`), optional description
- **`prod::Entry`**: Runtime state — adds sync status, state, lastUpdate, hash
- **`test::EntryPost`**: Creation parameters — name, namespace, lifetime, optional description
- **`test::Entry`**: Runtime state — adds sync status, state, lastUse, hash
- **Entry names**: a route or a session is named with 1 to 255 letters, digits, `_` and `-` (`validateEntryName`, `MAX_ENTRY_NAME_LENGTH`). Both `EntryPost::validate()` apply the rule, so `postEntry` and `postTestEntry` refuse any other name, and `renameTestEntry` / `replaceTestEntry` apply it to the destination name. Entries restored from the store at start-up are not checked: one saved under another name keeps loading and is still found by its exact name.
- **`test::Options`**: Test configuration — environment name, trace level (`NONE`/`ASSET_ONLY`/`ALL`; assets cannot be set with `NONE`), asset filter set
- **`test::Output`**: Test result — processed event + per-asset trace data

## Implementation Details

### Orchestrator Initialization

The `Orchestrator` constructor:

1. Validates the `Options` struct (thread count 0–128, non-null store/builder/controller maker/queues, timeout > 0); a failure throws `std::runtime_error`. The raw indexer is optional.
2. Creates a shared `EnvironmentBuilder` from the builder and controller maker.
3. Registers the router metrics (`router.queue.*`, `router.eps.{1m,5m,30m}`, `router.events.dropped`; the workers add `router.events.processed`, `router.events.malformed` and `router.events.id_failed`), names in `fastmetrics/interface/fastmetrics/metric_names.hpp`.
4. Loads persisted router/tester configuration from the Store (`router/router/0`, `router/tester/0`).
5. Resolves the target pool size: `m_numThreads`, or the number of CPUs when it is `0` (`analysisd.orchestrator_threads`, default `0`).
6. Creates exactly **1** `RouterWorker` synchronously, initialized with the saved route table. Additional workers are deferred to `expandWorkerPool()` (see below).
7. Creates 1 `TesterWorker` initialized with saved test sessions.

### Deferred Worker Pool Expansion

`main.cpp` calls `expandWorkerPool()` from the content-synchronization scheduler task, right before each `cmsync` run, so the first synchronization mutates the complete pool; once the target size is reached the call is a no-op. It synchronously builds workers 2..N, each initialized from a snapshot of the first worker's route table.

The write lock (`m_syncMutex`) is held for the full snapshot → build → publish cycle of each worker. This serializes expansion against concurrent route mutations, which is the correct trade-off given that expansion happens once at startup. If a worker fails to initialize or start, the pool remains unchanged and the caller may invoke `expandWorkerPool()` again to retry.

### Multi-Worker Replication

Every route mutation (add, remove, rebuild, priority change, hot swap) is replicated across **all** N router workers via `forEachRouterWorker()`. This ensures every worker thread processes the same set of routes. After mutations, the configuration is persisted to the Store.

During a shutdown a production route mutation (`postEntry`, `deleteEntry`, `reloadEntry`, `changeEntryPriority`, `hotSwapNamespace`) either commits or is refused:

- `requestShutdown()` sets the shutdown flag, stops the workers and then, under the write lock (`m_syncMutex`), releases the workers and the Store.
- A mutation reads the flag once it holds the write lock. If it is set, it returns `Orchestrator has been shutdown` without touching a worker or the Store (`hotSwapNamespace` returns `Router is not available` when its entry lookup already sees the flag).
- A mutation admitted before the flag was set runs to the end and persists the configuration, also when the shutdown starts meanwhile: the workers and the Store are released only under the lock it holds. A success therefore means the mutation was applied to every worker and its Store write was issued: a shutdown never skips it. The result of that write is not checked, so a Store failure is not reported to the caller.
- A hot swap checks the flag again before each worker, because every swap builds an environment. When it stops there it returns `Hot swap aborted: orchestrator shutting down` and does not write the Store: the workers already swapped keep the new namespace in memory, the stored table keeps the old one.

Callers that commit their own state after a route mutation (for example `cmsync`, which deletes the previous namespace) can rely on the returned error to roll back when the router refuses or aborts a mutation; they are not told about a failed Store write.

### Event Queue Contention Monitoring

`postEvent()` monitors the production queue load ratio, by slot count and by bytes (`analysisd.event_queue_max_bytes`):
- Every failed push is counted in `router.events.dropped`, which never resets, whatever the load: the queue also refuses an event that does not fit in the bytes left while its usage is below the threshold.
- If either load is ≥ 90% (`CONTENTION_LOAD_PERCENT_THRESHOLD`), a contention window opens and the failed pushes of the window are counted for its warning.
- After 600 s (`CONTENTION_WARNING_INTERVAL_SEC`) of sustained contention, `Event queue has remained contended for at least 600 seconds…` is logged as a warning, repeated at most every 600 s.
- When load drops below 90%, the window counters reset.

### Hot Swap

`hotSwapNamespace()` enables zero-downtime policy updates:
1. Validates the entry exists in the first worker (shared lock on the Orchestrator).
2. Under the Orchestrator's unique lock, for each router worker: the `Router` builds a new `Environment` without holding its own table lock, then swaps it in and enables the entry under its unique lock. Workers keep routing events meanwhile.
3. Persists the updated configuration.

### Reception timestamp

`@timestamp` is fixed **when the batch is received**, not when a worker dequeues the event. The API parser (`api::event::protocol::parseNDJson`, `src/engine/source/api/event/include/api/event/ndJsonParser.hpp`) takes one stamp per event from `base::utils::time::receptionClock()` on the HTTP thread, right before building the `IngestEvent`, and stores it in `receivedAtNs` (nanoseconds since the Unix epoch). The clock is a single process-wide `StrictlyIncreasingClock` (`max(now, last + 1)` published with a CAS loop), so:

- two events never share a stamp, and stamps never go back, across every ingest thread of this process (after a backward wall-clock step the stamps advance one nanosecond per event until the wall clock catches up: ordering wins over wall-clock fidelity);
- the events of one batch keep their stamps in batch order, which is what the dashboard sorts by;
- the raw document (raw event indexer) and the processed event carry the **same** value, since both are formatted from `receivedAtNs` in `RouterWorker` ([worker.cpp](src/worker.cpp)) with `epochNanosToISO8601` (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`, UTC, always nine digits);
- an unstamped event (`receivedAtNs == 0`, a producer that bypasses the parser) falls back to `receptionClock().next()` at dequeue time, so `@timestamp` is never empty;
- decoders may still overwrite `@timestamp` later in the pipeline (for instance from a date inside the log); the stamp is the value they start from.

The tester path (`TesterWorker`) has no parser in front of it: it takes its stamp from the same clock at dequeue time and formats it with the same function, so test output shows the same format as production. Why: stamping at dequeue time in N parallel workers, with a coarser clock, produced equal and inverted `@timestamp` values inside one batch.

### Router Ingestion

`Router::ingest()` iterates the priority-sorted `Table` under a shared lock. Each enabled `Environment` receives a **copy** of the event; the copy budget is the table size, so when every entry is enabled the last one receives the moved original instead of a copy.

### Test Execution

`Tester::ingestTest()`:
1. Looks up the test environment by name.
2. Subscribes to requested assets on the `bk::IController` to capture traces.
3. Runs the event through the controller (`ingestGet`).
4. Collects trace output into `test::Output` and unsubscribes.

The `TesterWorker` thread picks `TestingTuple` items from the test queue, stamps the event with `@timestamp` (taken at dequeue time from the shared reception clock and formatted with `epochNanosToISO8601`, whereas the production worker formats the stamp the API parser already took — see [Reception timestamp](#reception-timestamp)) and `wazuh/event/id`, and invokes `Tester::ingestTest()`. The result is delivered to the caller via the callback. When the event id cannot be generated (the random source failed), the callback receives a `base::Error` ("Cannot generate the event id: …") instead, the event is not tested, and the worker goes on with the next test event. The `Orchestrator` exposes both a `std::future`-based and callback-based API for test ingestion.

### Table (Priority Container)

`internal::Table<T>` stores items in a `std::list` sorted by priority (ascending, so priority 1 runs first), with a `std::unordered_map` index for O(1) name lookup. It enforces uniqueness on both name and priority. Supports custom iterators for range-based iteration.

### EntryConverter (Persistence)

`EntryConverter` handles bidirectional conversion between `prod::Entry`/`test::Entry` and `json::Json`, enabling the Orchestrator to dump its state to the Store on every mutation and reload it on startup.

## CMake Targets

| Target | Type | Description |
|---|---|---|
| `router::irouter` | INTERFACE | Public interfaces and types (`iapi.hpp`, `types.hpp`) |
| `router::router` | STATIC | Full implementation (Orchestrator, Router, Tester, workers) |
| `router::mocks` | INTERFACE | GMock mocks for testing (test builds only) |
| `router_utest` | Executable | Unit tests (table, environment, environmentBuilder, router, tester, orchestrator, entryConverter, worker, logThrottle) |
| `router_ctest` | Executable | Component/integration tests (router, tester) |

**Key dependencies**: `base`, `builder::ibuilder`, `bk::ibk`, `store::istore`, `fastqueue::ifastqueue`, `rawevtindexer::irawindexer`, `fastmetrics::ifastmetrics`, `cmstore::icmstore` (through `router::irouter`)

## Testing

Unit tests cover each internal class independently using GMock:

- **`table_test`**: Insert, erase, priority operations, free-priority search, iteration
- **`environment_test`**: Controller wrapping, hash tracking, ingestion
- **`environmentBuilder_test`**: Policy build, controller creation, traceable set per mode (none in production, every asset in test mode), error handling
- **`router_test`**: Entry CRUD, priority changes, event ingestion, hot swap
- **`tester_test`**: Entry CRUD, rename, test ingestion with traces, asset listing
- **`worker_test`**: RouterWorker/TesterWorker lifecycle, event processing, sentinel skipping, `@timestamp`/`wazuh.event.id` stamping, reception-stamp formatting (raw and event share the parser stamp), unstamped-event fallback to the shared clock, tester stamp format, malformed lines counted in `router.events.malformed`, events dropped and counted in `router.events.id_failed` when the id cannot be generated (no raw copy, nothing processed) and recovery once the random source works again, tester error callback on the same failure
- **`logThrottle_test`**: `LogThrottle` logs the first occurrence, suppresses the rest of the window and reports the suppressed count
- **`orchestrator_test`**: Full lifecycle, multi-worker replication, store persistence, queue contention, worker pool expansion
- **`entryConverter_test`**: JSON ↔ Entry round-trip conversion

Component tests exercise the integrated subsystems with mock backends.

## Consumers

| Consumer | Usage |
|---|---|
| **`api/router`** | API handlers for production route management (CRUD + priority) |
| **`api/tester`** | API handlers for test session management and test execution |
| **`api/event`** | Event ingestion handler (`postEvent`) |
| **`api/cmcrud`** | Uses `ITesterAPI` to post a temporary test session that validates an imported policy with integrations |
| **`cmsync`** | Content synchronization — creates, hot-swaps and removes routes on policy changes |
| **`main.cpp`** | Engine entry point — creates `Orchestrator` with `Options`, calls `expandWorkerPool()` and manages lifecycle |
