# IOC Sync

## Overview

`iocsync` keeps the Engine's IOC enrichment databases in step with the wazuh-indexer. Each supported
IOC type is one content topic whose sink ([`cmcontent::IocTypeSink`](../cmcontent/README.md)) loads it
into a staging KVDB and hot-swaps it onto the live one, so readers never see a half-written
database.

This module decides **when** the topics run and **what their outcome means**: it runs every type
once per `synchronize()`, forces a full reload of a database that has gone missing, turns each
outcome into the per-type status `GET /status` reports, and persists each type's hash — which is also
the topic's change-detection token.

`main.cpp` builds it only when `analysisd.server_enable_event_processing` is true. The
operator-facing settings are on the engine [configuration](../../../../docs/ref/modules/engine/configuration.md) page.

## Architecture

```
   main.cpp: TriggerableTask "ioc-sync-task"  ◄── POST /content/ioc/sync (trigger)
                     │ synchronize()
                     ▼
            ┌──────────────────┐
            │     IocSync      │── status snapshot ──► GET /status
            │  one IocType per │── hashes ───────────► store  iocsync/status/0
            │  supported type  │
            └────────┬─────────┘
                     │ runWithRetries(topic)
                     ▼
            ContentRegister (content_manager) ──► wazuh-indexer
                     │ IContentSink
                     ▼
            IocTypeSink (cmcontent) ──► iockvdb (staging + hot-swap)
```

## Behaviour

### One runner

`synchronize()` is the only thing that runs the topics, one call at a time (`m_syncMutex`). It
runs from the scheduler task `ioc-sync-task` (a `scheduler::TriggerableTask`): at startup, then every
`analysisd.ioc_sync_interval` seconds (default 360; `0` = only on request, no startup run either), and
whenever `POST /content/ioc/sync` triggers it. A request that arrives during a run makes the task run once more right after.

### Per type, per run

1. If the type's database is missing, the cycle is a forced full reload: a matching hash says the
   content has not moved, not that its database still exists. So is one whose database exists but
   holds no key (`IKVDBManager::isEmpty()`, one iterator seek) while a hash is stored for it, unless
   that hash was promoted empty (see [Empty databases](#empty-databases)): WARNING `[IOC::Sync]
   Database '<db>' for IOC type '<type>' exists but holds no IOCs; forcing a full resync`. If that
   check throws, the type is `FAILED` for the run and counts a failure; the other types still run.
2. The cycle compares the type's hash in the manifest with the stored one and, when it moved,
   downloads and swaps the database. The token store (`cmcontent::EngineTokenStore`) reads and
   writes the hash in this module's state; it is only touched from inside `synchronize()`.
3. The type is reported `UPDATING` while its cycle runs; the outcome becomes the type's status:

| Cycle status | Type status | Persisted | Failure count |
|---|---|---|---|
| `Updated` | READY | new hash, `last_successful_update` = now | reset to 0 |
| `Unchanged` | READY | — | reset to 0 |
| `Unchanged` with no hash for the type in the indexer (`IocTypeSink::sourceMissing()`) | READY | — | +1 if the type had a stored hash (WARNING `Hash not found for IOC type '<type>', skipping`); unchanged without one (new installation). "Had" is read at the start of the run: after a forced reload that failed, which cleared the hash, a later run without a hash in the indexer is taken as a new installation and neither counts nor warns |
| `SkippedConsumerNotReady`, `SkippedPreconditionUnmet` | READY (the database in force is still usable) | — | unchanged |
| `FailedTransport`, `FailedSink` (after the retries), `FailedConfig` | FAILED | — | +1, unless a shutdown is requested |
| `SkippedStopRequested`, `SkippedAlreadyRunning` | unchanged (nothing ran) | — | unchanged |

`available` is true when the type has a hash and its database exists. A forced full reload clears
the type's token (its hash) before downloading, so if that download fails the type has no hash and
is reported `available` = false until a synchronization of it succeeds. The state document is written
once at the end of a run, only when something changed. `FailedTransport` and `FailedSink` are retried
within the run, up to `analysisd.ioc_indexer_connector_max_retries` attempts,
`analysisd.ioc_indexer_connector_retry_interval` seconds apart.

### Empty databases

A type that is legitimately empty in the indexer is not downloaded again every run. After every
successful promotion — `Updated`, or `Unchanged` when `IocTypeSink::promotedThisCycle()` says a commit
swapped in a staging database with no document — `syncType()` checks `isEmpty()` on the target and
keeps the stored hash in `IocType::knownEmptyHash` when the database is empty (it clears it otherwise,
and also when the check throws, with WARNING `[IOC::Sync] Could not check whether IOC type '<type>' is
empty: <error>`; the type is still `READY` and the failure count is not touched). The same hash with an
empty database and `knownEmptyHash` equal to it is not reloaded. A run that finds no hash for the type
in the indexer does not touch it. The field lives in memory only, so after a restart a legitimately
empty type logs the WARNING above and is downloaded once more (at most one extra download per empty
type and start). A manual sync from a file (`ioccrud`) swaps in all six databases, empty ones included, and stores
only the file's hash: a type the file did not carry is left empty with its own stored hash, so the next scheduled
run logs the WARNING above and downloads it from the indexer. `syncType()` calls `IocTypeSink::resetCycleFlags()` before each run, because a cycle
can end without opening a session.

### Failure escalation

Each type counts, in memory (`IocType::consecutiveFailures`, not persisted; read with the public
`IocSync::consecutiveFailures(type)`, outside `IIocSync` and the status snapshot, which takes the sync
lock), the consecutive runs that left it without fresh data, as in the table above. The count that
reaches `IOC_FAILURE_ESCALATION` (3) is logged once as an ERROR instead of the usual WARNING:
`[IOC::Sync] IOC type '<type>' failed to synchronize 3 times in a row; IOC detection for it uses <the
previous version | no data>: <error>` (`the previous version` when the type has a stored hash and its
database exists and holds IOCs; `no data` otherwise, also when the emptiness check throws). Further
failures of the streak log the usual WARNING again.

### Error text in log lines

An indexer connector error ends with the whole response body; a circuit-breaker `429` is more than a
kilobyte, its root cause repeated. The `WARNING` of a failed type, and the escalation `ERROR`, pass the error through
`summarizeError()` (`src/errorSummary.hpp`): the text before the body (which holds the HTTP status),
then the body's `error.type` and `error.reason` (the reason cut to 160 characters), the whole error
part bounded to 400 characters.

### The record

`iocsync/status/0` is an array with one entry per type (an object holding the array under
`databases` is also read):

```json
{ "ioc_type": "url_domain", "last_data_hash": "abc123...", "last_successful_update": 1700000000 }
```

The tracked types are always `ioc::kvdb::details::getSupportedIocTypes()`; entries for other types
are ignored.

### Shutdown

`requestShutdown()` sets the shutdown flag, which ends the run before the next type and the retry
waits, and stops every topic. An interrupted cycle never promotes: its staging database is dropped.
Each `IocType` declares its topic after its sink, so destroying the service waits for an in-flight
cycle before the sink goes away.

## Directory Structure

```
iocsync/
├── CMakeLists.txt
├── README.md
├── interface/iocsync/iiocsync.hpp    # IIocSync + IocTypeStatus
├── include/iocsync/iocsync.hpp       # IocSync
├── src/
│   ├── iocsync.cpp
│   └── errorSummary.hpp              # summarizeError(): bounded indexer error text for log lines
└── test/
    ├── mocks/iocsync/mockIocSync.hpp # MockIocSync
    └── src/unit/
        ├── iocsync_test.cpp          # Orchestration, through a scripted topic
        └── errorSummary_test.cpp     # summarizeError()
```

## Public Interface

```cpp
namespace ioc::sync
{
struct IocTypeStatus
{
    std::string type;
    bool available {false};           // the type has a hash and its database exists
    base::SyncStatus status {base::SyncStatus::READY}; // READY, UPDATING, FAILED
    std::string hash;
    uint32_t lastSuccessfulUpdate {0};
};
// Private to IocSync, one per supported type: type, targetDb, sink, topic, hash and
// lastSuccessfulUpdate (persisted), status, and, in memory only, consecutiveFailures and
// knownEmptyHash.

class IIocSync
{
public:
    virtual void synchronize() = 0;                               // one cycle per IOC type
    virtual void requestShutdown() = 0;                           // idempotent, thread-safe
    virtual std::vector<IocTypeStatus> getIocStatus() const = 0;  // wait-free snapshot
};

class IocSync final : public IIocSync
{
public:
    IocSync(const std::shared_ptr<ioc::kvdb::IKVDBManager>& kvdbiocManagerPtr,
            const std::shared_ptr<store::IStore>& storePtr,
            const cmcontent::TopicFactory& topicFactory,
            const cmcontent::Options& contentOptions,
            cmcontent::RetryPolicy retry);

    std::size_t consecutiveFailures(std::string_view type) const; // not from the sync thread
};
}
```

## CMake Targets

| Target | Type | Alias | Links |
|---|---|---|---|
| `iocsync_iiocsync` | INTERFACE | `iocsync::iiocsync` | `base` |
| `iocsync_iocsync` | STATIC | `iocsync::iocsync` | `iocsync::iiocsync`, `cmcontent::cmcontent`, `store::istore`, `iockvdb::ikvdb` |
| `iocsync_mocks` | INTERFACE | `iocsync::mocks` | `GTest::gmock`, `iocsync::iiocsync` |
| `iocsync_utest` | Executable | — | `iocsync::iocsync`, `store::mocks`, `iockvdb::mocks`, `cmcontent::mocks`, `base::test`, GTest |

## Testing

`iocsync_utest`: one topic per supported type, each starting from its persisted hash, both state
document shapes, an unreadable state rejected, the forced reload of a missing database, a committed
hash reported and persisted, nothing written when nothing changed, the status table above, retries,
and shutdown; `summarizeError()` over a circuit-breaker body, a plain message and a truncated body.
Empty databases: `EmptyDatabaseWithSameHashForcesFullResync`, `LegitimatelyEmptyTypeIsNotDownloadedAgain`,
`TypeWhoseDocumentsAreAllDiscardedIsNotDownloadedAgain`, `KnownEmptyIsClearedWhenTheTypeGetsData`,
`SourceMissingDoesNotTouchKnownEmpty`, `NewInstallEmptyDatabasesAreNotWarned`,
`AClearedHashIsNotCheckedAgainstAKnownEmptyDatabase`,
`ForcedResyncFailureClearsTheHashUntilTheNextSync` and `MissingDirectoryIsRefilledByTheNextSync`. The
escalation: `ThirdConsecutiveFailureLogsOneError`, `EscalationNamesThePreviousVersion`, the three
`EscalationSaysNoData*` cases (database empty, gone, or its emptiness check throwing),
`MissingHashEscalatesWithItsOwnReason` and the parameterized `ByCause/IocSyncEscalationTest.CountByCause/*`,
which asserts `consecutiveFailures()` after one run of each cause (counts, does not count, resets).
Log lines are asserted by text with `base::test::LogCapture`.
The download and the swap are covered by `cmcontent_utest` and `content_manager_utest`.

## Consumers

| Consumer | Dependency | Usage |
|---|---|---|
| `main.cpp` | `iocsync::iocsync` | Builds `IocSync` (only when event processing is enabled), registers `requestShutdown()` in the exit handler, and the `ioc-sync-task` that runs it |
| `api::status` | `iocsync::iiocsync` | Reports per-type status through `GET /status` |
