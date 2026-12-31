# IOC Sync — Indicator of Compromise Synchronization

## Overview

`iocsync` is the synchronization module that keeps local IOC databases up to date with the remote Wazuh Indexer. It implements a **hash-based change detection** strategy: for each IOC type, it compares a local hash against the remote hash and, when a change is detected, downloads the full dataset into a temporary database and performs an **atomic hot-swap** via `iockvdb`.

The module runs as the `ioc-sync-task` scheduler task (created in `main.cpp` only when `analysisd.server_enable_event_processing` is true; scheduled every `analysisd.ioc_sync_interval` seconds, default 360, run immediately on start, disabled with `0`) and is designed so that readers of the IOC databases experience zero downtime during updates. It also publishes a per-type status snapshot read by the engine API's `GET /status`. The operator-facing settings are on the engine [configuration](../../../../docs/ref/modules/engine/configuration.md) page.

## Architecture

```
                ┌──────────────┐
                │   Scheduler  │  (periodic trigger)
                └──────┬───────┘
                       │ synchronize()
                       ▼
              ┌────────────────┐
              │    IocSync     │
              │                │
              │  For each IOC  │
              │  type:         │
              │  ┌───────────┐ │    ┌───────────────────────┐
              │  │ Compare   │─┼───►│  Wazuh Indexer         │
              │  │ hashes    │ │    │  (IWIndexerConnector)  │
              │  └─────┬─────┘ │    └───────────────────────┘
              │        │       │
              │   changed?     │
              │     no │ yes   │
              │     ▼  │       │
              │   skip ▼       │
              │  ┌───────────┐ │
              │  │ Download  │ │    streamIocsByType()
              │  │ IOCs into │ │    → temp DB
              │  │ temp DB   │ │
              │  └─────┬─────┘ │
              │        │       │
              │        ▼       │
              │  ┌───────────┐ │    ┌──────────────────┐
              │  │ Hot-swap  │─┼───►│  IKVDBManager    │
              │  │ temp→live │ │    │  (iockvdb)       │
              │  └─────┬─────┘ │    └──────────────────┘
              │        │       │
              │        ▼       │
              │  Update hash   │
              │  in state      │
              └────────────────┘
                       │
                       ▼
              ┌────────────────┐
              │  store::IStore │  (persist sync state)
              └────────────────┘
```

### Synchronization Flow

1. **Lock resources**: Acquire `IKVDBManager` from its weak pointer and take `m_mutex` exclusively
2. **Pre-flight consumer check**: `isConsumerReadyForSync(IOC_ENRICHMENT_CONSUMER_ID)` (with retry) — the `cti:catalog:consumer:iocs` document in `.wazuh-cti-consumers` must have `status` `"ready"` and a non-zero `local_offset`; otherwise the cycle is skipped
3. **Check remote index**: Verify the IOC data index (`wazuh-threatintel-enrichments`) exists in the Wazuh Indexer. A missing index (404) returns `false` and skips the cycle without retrying; any other error is retried and then fails the cycle
4. **Fetch remote hashes**: Get the per-type hash map (`__ioc_type_hashes__`) from the indexer; `std::nullopt` (consumer not ready) skips the cycle
5. **For each IOC type** (marked `UPDATING` in the status snapshot while it runs; afterwards `READY` when it was updated or already current, `FAILED` when its sync errored — even if the previous version stays available — and, when it was skipped, `FAILED` only if it holds no version yet):
   - Compare remote hash against locally stored hash
   - No remote hash for the type → skip with a warning (it counts as a failure of the type when it holds a version, see [Failure escalation](#failure-escalation))
   - If identical and DB exists → skip, unless the DB is empty (`IKVDBManager::isEmpty()`) and that hash was not promoted empty (see [Hash-Based Change Detection](#hash-based-change-detection))
   - If different, DB missing or DB unexpectedly empty → download and replace:
     1. Create a temporary database named `iocsync_<type>_<4 random hex chars>`
     2. Stream IOCs via `streamIocsByType()` in batches of `analysisd.ioc_indexer_connector_sync_batch_size` documents (default 1000)
     3. Store each IOC key-value pair (keys normalized to lowercase)
     4. Ensure the target database is registered (`isRegistered()`; a name registered without an instance is not added again, the swap fills it)
     5. `hotSwap(tempDB, targetDB)` — atomic, zero-downtime
     6. Update local hash and the type's last-successful-update timestamp, then record whether the promoted database is empty
6. **Persist state** if any type was updated

Every skipped or failed cycle (except one aborted by a shutdown) calls `reportSyncFailure()`: types with no usable version yet (empty hash) or interrupted mid-sync are marked `FAILED`; types that already hold data keep their status. Of those cycles, a missing IOC index and an error before the per-type loop (the readiness or hash read exhausting its retries) count as a failure of every type; a consumer that is not ready does not count (see [Failure escalation](#failure-escalation)).

## Key Concepts

### Consumer Validation for Consistency

To prevent data inconsistency when the wazuh-indexer is mid-update, `iocsync` implements **consumer validation via Point-In-Time (PIT)**:

0. **Pre-flight**: `synchronize()` first calls `isConsumerReadyForSync()` (see step 2 of the flow above).

1. **Hash check phase**: `getRemoteHashesFromRemote()` passes `IOC_ENRICHMENT_CONSUMER_ID` to the indexer connector.
   - The connector creates a multi-index PIT (`wazuh-threatintel-enrichments` + `.wazuh-cti-consumers`).
   - It validates the consumer is in the `ready` status within that PIT snapshot.
   - If ready: returns the hashes (and the check is consistent).
   - If not ready: returns `std::nullopt` → sync cycle is skipped.

2. **Download phase**: `downloadAndPopulateDB()` passes the same consumer ID to `streamIocsByType()`.
   - The connector again validates the consumer is ready within a NEW PIT snapshot.
   - If ready: streams IOCs within that PIT snapshot.
   - If not ready: returns `std::nullopt` → download is skipped, temp DB is rolled back.

This two-phase validation ensures the indexer is NOT actively updating the IOCs before or during the download.

### Hash-Based Change Detection

Each IOC type has a remote hash maintained by the Wazuh Indexer. `IocSync` stores the last known hash per type in `SyncedIOCDatabase::m_lastDataHash`. A target database that no longer exists forces a full resync even when the hashes match. So does one that exists but holds no key (`IKVDBManager::isEmpty()`, one iterator seek), e.g. when its data was lost while the state that names it survived: WARNING `[IOC::Sync] Database '<db>' for IOC type '<type>' exists but holds no IOCs; forcing a full resync`. A type that is legitimately empty in the indexer is not downloaded again every cycle: after every successful promotion `syncIOCType()` stores the hash it just saved and checks `isEmpty()` on the target, and keeps that hash in `SyncedIOCDatabase::m_knownEmptyHash` when the database is empty (it clears it otherwise, and also when the check throws, with WARNING `[IOC::Sync] Could not check whether IOC type '<type>' is empty: <error>`; the type is still updated). The same hash with an empty database and `m_knownEmptyHash` equal to it is `UNCHANGED`. The field lives in memory only, so after a restart a legitimately empty type logs that WARNING and is downloaded once more (at most one extra download per empty type and start). Otherwise a sync cycle only downloads data when the hashes differ, minimizing unnecessary network and disk I/O.

### Failure escalation

Each type counts, in memory (`SyncedIOCDatabase::m_consecutiveFailures`, not persisted; read with the public `IocSync::consecutiveFailures(type)`, outside `IIocSync` and the status snapshot), the consecutive cycles that left it without fresh data. `syncIOCType()` counts the causes of one type (`countTypeFailure()`, called by `logTypeFailure()` for its four error sites) and `synchronize()` those of the whole cycle (`countCycleFailure()`):

| Cause | Count |
|---|---|
| Download, target-creation or hot-swap error; any other error of the type (e.g. `isEmpty()` throwing) | +1, unless a shutdown is requested (then it is logged as an abort, see [Graceful Shutdown](#graceful-shutdown)) |
| No remote hash for a type that holds a version (non-empty stored hash) | +1 |
| Missing IOC index, or an error of the cycle before the per-type loop (`synchronize()`) | +1 to every type |
| Consumer not ready (pre-flight, hash read or download), shutdown, no remote hash for a type without a version | no change |
| `UPDATED`, `UNCHANGED` | reset to 0 |

The count that reaches `IOC_FAILURE_ESCALATION` (3) is logged once as an ERROR instead of the usual WARNING: `[IOC::Sync] IOC type '<type>' failed to synchronize 3 times in a row; IOC detection for it uses <the previous version | no data>: <error>` (`the previous version` when the type has a stored hash and its database exists and holds IOCs; `no data` otherwise, also when the emptiness check throws). Further failures of the streak log the usual WARNING again. A failure of the whole cycle keeps its WARNING and adds one ERROR naming every type that reaches 3: `[IOC::Sync] IOC types '<t1>', '<t2>' failed to synchronize 3 times in a row: <error>`. An error of one type after a shutdown request logs neither the WARNING nor the ERROR (see [Graceful Shutdown](#graceful-shutdown)).

### Weak Pointer Resource Model

All external dependencies (`IWIndexerConnector`, `IKVDBManager`, `store::IStore`) are held as `weak_ptr`. The sync module does not extend the lifetime of the resources it depends on; `base::utils::lockWeakPtr()` throws a clear error if one has already been destroyed.

### Retry Logic

Remote checks (`isConsumerReadyForSync`, `existIocDataInRemote`, `getRemoteHashesFromRemote`) use `base::utils::executeWithRetry` with `m_attempts` (`analysisd.ioc_indexer_connector_max_retries`, default 3) and `m_waitSeconds` (`analysisd.ioc_indexer_connector_retry_interval`, default 5) for resilience against transient network issues; a zero is raised to 1. The download stream is not retried as a whole: `WIndexerConnector::streamIocsByType()` retries a page the indexer throttled (`429`, `502`/`503`/`504`) or could not answer, on the same point in time and cursor with half the hits, up to 5 times within 240 s of the last good request (see the `wiconnector` README, *Batched Query Abstraction*); when that budget runs out the type fails as before. The shutdown flag `m_shutdownRequested` is passed to `executeWithRetry`, which checks it before each attempt and during inter-retry sleep (split into 1-second chunks).

### Graceful Shutdown

`IocSync` supports responsive shutdown via `requestShutdown()`:

- Sets `m_shutdownRequested` (`std::atomic<bool>`) to `true`.
- `synchronize()` checks the flag at multiple points: before starting, before each IOC type iteration, and in the outer `catch` block (where types left `UPDATING` are reset to `READY`).
- `executeWithRetry` aborts early when the flag is set, and so does the wait before a retried page of the download (`WIndexerConnector::requestShutdown()`, checked every 100 ms).
- An error of one type while the flag is set (download, target creation, hot-swap or any other error of the type) is treated as caused by the stop, whatever its text. Only the download reacts to a stop (the connector throws between pages and when the wait before a retried page is cut); an error of a local step that coincides with the stop is reported the same way, with its cause in the line, and shows as a WARNING after the next start if it persists. `logTypeFailure()` logs it at INFO as `[IOC::Sync] Synchronization aborted for IOC type '<type>' by the shutdown: <error>` instead of the WARNING or the escalation ERROR, and it does not count toward [failure escalation](#failure-escalation), nor does a cycle aborted by the flag. The type still returns `FAILED` and keeps its stored hash, so it is synchronized again after the next start.
- If the underlying indexer throws `IndexerConnectorException` during `streamIocsByType()` (due to `WIndexerConnector::requestShutdown()`), the exception propagates through `downloadAndPopulateDB()` which triggers a rollback of the temporary database — **preventing promotion of a partially-downloaded dataset via hot-swap**.
- The module is registered in the exit handler in `main.cpp`; on SIGINT/SIGTERM, `requestShutdown()` is called and the sync cycle aborts within one batch round-trip.

### Rollback on Failure

If the download-and-populate step fails or the consumer turns out not ready, the temporary database is removed. If ensuring the target database or the hot-swap itself fails, the temporary database is also cleaned up. The target database remains untouched, and the local hash is not updated, so the next cycle retries. A forced resync of an empty database that fails keeps the stored hash too, so `GET /status` keeps reporting the type `available` (its database exists).

### Error Text in Log Lines

An indexer connector error ends with the whole response body; a circuit-breaker `429` is more than a kilobyte,
its root cause repeated. Every `WARNING` and escalation `ERROR` that carries a caught error passes it through `summarizeError()`
(`src/errorSummary.hpp`): the text before the body (which holds the HTTP status), then the body's `error.type`
and `error.reason` (the reason cut to 160 characters), the whole line's error part bounded to 400 characters.

### Persistence

Sync state is stored in the engine's internal store under `iocsync/status/0` as a JSON array of `SyncedIOCDatabase` entries (an object with a `/databases` array is also accepted on load). Each entry tracks the IOC type, its last known data hash and the Unix time of its last successful update. On first setup (no document), every type from `getSupportedIocTypes()` is added and the document is written.

## Directory Structure

```
iocsync/
├── CMakeLists.txt
├── interface/iocsync/
│   └── iiocsync.hpp              # IIocSync — abstract synchronization interface
├── include/iocsync/
│   └── iocsync.hpp               # IocSync — concrete implementation
├── src/
│   ├── iocsync.cpp               # Full implementation + SyncedIOCDatabase class
│   └── errorSummary.hpp          # summarizeError(): bounded indexer error text for log lines
└── test/
    ├── mocks/iocsync/
    │   └── mockIocSync.hpp       # GMock of IIocSync
    └── src/
        ├── unit/
        │   ├── iocsync_status_test.cpp
        │   └── errorSummary_test.cpp
        └── component/
            └── iocsync_load_test.cpp # Sync over a real KVDBManager (and a real WIndexerConnector)
```

## Public Interface

### `IIocSync` (iiocsync.hpp)

```cpp
namespace ioc::sync {
struct IocTypeStatus {
    std::string type;
    bool available {false};
    base::SyncStatus status {base::SyncStatus::READY};
    std::string hash;
    uint32_t lastSuccessfulUpdate {0};
};

class IIocSync {
    virtual void synchronize() = 0;
    virtual void requestShutdown() = 0;
    virtual std::vector<IocTypeStatus> getIocStatus() const = 0;
};
}
```

- `synchronize()` performs a full sync cycle for all configured IOC types.
- `requestShutdown()` signals the module to abort as soon as possible (idempotent, thread-safe).
- `getIocStatus()` returns the last published per-type snapshot (wait-free read of a `base::StatusSnapshot`); `available` is true when the type has a hash and its database exists, `status` is `base::SyncStatus` (`READY`, `UPDATING`, `FAILED`, rendered `ready`/`updating`/`failed` by `GET /status`).

## Implementation Details

### `IocSync` (iocsync.hpp / iocsync.cpp)

**Constructor**: `IocSync(indexerPtr, kvdbiocManagerPtr, storePtr, maxRetries, retryIntervalSeconds, iocSyncBatchSize)` — the three resources are `shared_ptr<IWIndexerConnector>`, `shared_ptr<IKVDBManager>` and `shared_ptr<store::IStore>` (stored as weak pointers); `main.cpp` passes the three `analysisd.ioc_indexer_connector_*` settings. On first run (no persisted state), initializes the sync list with all IOC types from `ioc::kvdb::details::getSupportedIocTypes()`.

**Key Members**:

| Member | Type | Purpose |
|--------|------|---------|
| `m_indexerPtr` | `weak_ptr<IWIndexerConnector>` | Remote IOC data source |
| `m_kvdbiocManagerPtr` | `weak_ptr<IKVDBManager>` | Local IOC database manager |
| `m_store` | `weak_ptr<store::IStore>` | Persistence for sync state |
| `m_databasesState` | `vector<SyncedIOCDatabase>` | Per-type sync state (type, last hash, last successful update, sync status; in memory only: consecutive failures and known-empty hash) |
| `m_mutex` | `shared_mutex` | Protects `m_databasesState` and sync operations |
| `m_attempts` | `size_t` | Retry count for remote operations (`maxRetries`) |
| `m_waitSeconds` | `size_t` | Wait between retries (`retryIntervalSeconds`) |
| `m_iocSyncBatchSize` | `size_t` | Documents per indexer batch during download |
| `m_shutdownRequested` | `std::atomic<bool>` | Abort flag checked at multiple points during sync |
| `m_iocStatus` | `base::StatusSnapshot<IocTypeStatus>` | Lock-free status snapshot served by `getIocStatus()` |

**`synchronize()`**: Acquires the KVDB manager, checks consumer readiness and remote availability, fetches hashes, iterates all configured IOC types calling `syncIOCType()` for each, and persists state if anything changed. A missing index or an error before the per-type loop counts a failure for every type (`countCycleFailure()`, which counts nothing once a shutdown is requested); an error after it does not, each type has counted its own. That `!reachedTypes` guard of the outer `catch` is defensive: nothing after the per-type loop reaches this catch today.

**`syncIOCType()`**: Per-type logic — compares hashes (and checks `isEmpty()` when they match), downloads to temp DB via `downloadAndPopulateDB()`, ensures target is registered, performs `hotSwap()`, updates local hash and the known-empty hash, and counts its failures by cause (`countTypeFailure()`, which logs the escalation ERROR). Its four error sites (download, target creation, hot-swap, any other error) report through `logTypeFailure()`, the one place that chooses the line: the abort INFO after a shutdown request, otherwise the ERROR at the threshold or the site's WARNING. Returns a `TypeSyncResult`: `UPDATED` (database replaced), `UNCHANGED` (hash matches), `SKIPPED` (no remote hash for the type, or the consumer turned not ready) or `FAILED` (download, target creation or hot-swap error, or any other error of the type, e.g. `isEmpty()` throwing on the same-hash check). `synchronize()` maps it to the type's `status`, so an error is never reported as `ready`.

**`downloadAndPopulateDB()`**: Streams IOC documents from the indexer in batches of `m_iocSyncBatchSize` via `streamIocsByType()`, passing `IOC_ENRICHMENT_CONSUMER_ID` for consumer validation. Returns `bool` (false if consumer not ready). Each document's key is normalized to lowercase. Values are stored via `ioc::kvdb::details::updateValueInDB()` which appends to arrays if the key already exists; it reads the previous value with `IKVDBManager::getForLoad()`, so a download does not fill the shared block cache with blocks only the load reads. On consumer-not-ready or download failure, rolls back the temp database.

### `SyncedIOCDatabase` (internal class in iocsync.cpp)

Tracks per-type sync state with JSON serialization:

```json
{ "ioc_type": "connection", "last_data_hash": "abc123...", "last_successful_update": 1735689600 }
```

`m_consecutiveFailures` and `m_knownEmptyHash` are members too, but `toJson()`/`fromJson()` leave them out: they start at 0 and empty with the process.

## CMake Targets

| Target | Type | Alias | Description |
|--------|------|-------|-------------|
| `iocsync_iiocsync` | INTERFACE | `iocsync::iiocsync` | Public interface (`IIocSync`) |
| `iocsync_iocsync` | STATIC | `iocsync::iocsync` | Implementation (links `iockvdb::ikvdb`, `wIndexerConnector::iwIndexerConnector`, `store::istore`) |
| `iocsync_mocks` | INTERFACE | `iocsync::mocks` | GMock mock of `IIocSync` (`ENGINE_BUILD_TEST`) |
| `iocsync_utest` | Executable | — | Unit tests (`ENGINE_BUILD_TEST`) |
| `iocsync_ctest` | Executable | — | Component tests over a real `KVDBManager` (RocksDB; `ENGINE_BUILD_TEST`); links `wIndexerConnector::wIndexerConnector` for the real connector over a fake `IIndexerConnectorAsync` |

## Testing

`iocsync_status_test.cpp` (`iocsync_utest`) covers the status snapshot and failure reporting with mocked store, indexer connector and KVDB manager: initial status, failed cycles marking unsynced types `FAILED`, a failed per-type download reported `FAILED` while the old version stays available, a successful per-type sync reported `READY`, a type with no remote hash and no version reported `FAILED`, an index-check error retried then failing the cycle, a missing IOC index not retried, and restoring `last_successful_update` from the store. It also covers the empty database: same hash with an empty database forcing a full resync, a legitimately empty type not downloaded again, the known-empty hash cleared once the type gets data, a failed forced resync keeping the hash and availability. The escalation is covered by `ThirdConsecutiveFailureLogsOneError`, `EscalationNamesThePreviousVersion`, the three `EscalationSaysNoData*` cases (database empty, gone, or its emptiness check throwing), `CycleFailureLogsOneErrorNamingEveryType` and the parameterized `ByCause/IocSyncEscalationTest.CountByCause/*`, which asserts `consecutiveFailures()` after one cycle of each cause (counts, does not count, resets) and, for the causes that count, runs a third failure to check that the ERROR replaces the cause's WARNING (or joins the cycle's); log lines are asserted with `base::test::LogCapture`. Its `StopDuringDownload`, `StopDuringEnsureTarget`, `StopDuringHotSwap` and `StopDuringEmptinessCheck` rows request the shutdown from inside the mocked call that then throws, and assert that the type logs the abort INFO with the error, no WARNING and no ERROR, is not counted and is reported `FAILED`; `StopOnTheThirdFailureLogsOnlyTheAbort` does the same on what would have been the third failure of a streak. `StopDuringDownloadOfTheFirstType` stops the first of two types and checks that the cycle then logs `Synchronization aborted during IOC type iteration` after the type's abort line and does not attempt the next type (the strict mocks allow one download). `errorSummary_test.cpp` (same executable) covers `summarizeError()`: a 429 circuit-breaker body reduced to status, type and a short reason; a message without a body unchanged; an unparseable body dropped; a plain-string `error` kept; a long message bounded.

`iocsync_load_test.cpp` (`iocsync_ctest`) runs `synchronize()` over a real `KVDBManager` (8 MiB block cache, temporary directory) with mocked indexer connector and store: the stream delivers 60 000 unique `url_domain` documents of ~400 B (enough for the first memtable to be on disk) and then 1 000 repeated keys. Right after the sync no data block is cached; then the repeated keys are served as 2-element arrays, a sample of early unique keys is served as objects, and those `get()` reads do fill the cache. `EmptyDatabaseWithSameHashIsRefilled` refills an empty database whose hash matches the indexer's, and `MissingDirectoryIsRefilledByTheNextSync` fills a database registered without an instance (its directory missing at start-up). `ThrottledPageIsRetriedAndTheTypeIsUpdated` runs the real `WIndexerConnector` over a fake `IIndexerConnectorAsync` (consumer ready, IOC index present, a manifest naming only `url_domain`, the second page of `url_domain` answered `429` twice and then served on the same `search_after`, an injected `RetryTiming` so nothing sleeps): the page is retried and `url_domain` ends `READY` with the manifest's hash and every IOC stored.

## Consumers

| Consumer | Dependency | Usage |
|----------|------------|-------|
| **main.cpp** | `iocsync::iocsync` | Creates `IocSync`, registers `requestShutdown()` in the exit handler and schedules `ioc-sync-task` |
| **api/status** | `IIocSync` | `GET /status` reports `getIocStatus()` per IOC type |
