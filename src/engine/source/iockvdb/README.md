# IOC KVDB — Indicator of Compromise Key-Value Database

## Overview

`iockvdb` is a RocksDB-backed key-value database manager designed for high-throughput, real-time Indicator of Compromise (IOC) lookups. It provides **lock-free reads** via an RCU-like publish/subscribe pattern and supports **atomic hot-swap** of entire database instances, allowing readers to transparently switch to updated data without interruption.

The module is purpose-built for the IOC enrichment pipeline: each IOC type (connection, URL, hash, etc.) maps to a dedicated database, and runtime synchronization replaces databases atomically via `hotSwap()`.

## Architecture

```
                    ┌───────────────────────────────────────────┐
                    │              KVDBManager                  │
                    │  ┌─────────────────────────────────────┐  │
                    │  │  Registry  (shared_mutex)           │  │
                    │  │  map<name, shared_ptr<DbHandle>>    │  │
                    │  └──────────┬──────────────────────────┘  │
                    │             │                              │
                    │    ┌────────┼─────────┐                   │
                    │    ▼        ▼         ▼                   │
                    │ DbHandle  DbHandle  DbHandle              │
                    │ (atomic)  (atomic)  (atomic)              │
                    │    │        │         │                   │
                    │    ▼        ▼         ▼                   │
                    │ DbInstance DbInstance DbInstance           │
                    │ (RocksDB)  (RocksDB)  (RocksDB)          │
                    │                                           │
                    │  ┌─────────────────────────────────────┐  │
                    │  │  Retired Queue (mutex)              │  │
                    │  │  deque<RetiredInstance>              │  │
                    │  │  → old instances pending cleanup    │  │
                    │  └─────────────────────────────────────┘  │
                    └───────────────────────────────────────────┘

    Reader threads ─────► DbHandle::load() ───► atomic shared_ptr ───► DbInstance::get()
                          (lock-free)              (acquire)             (RocksDB read)

    Hot-swap ────► structuralMutex lock ──► DbHandle::exchange() ──► old → retired queue
                                              (atomic swap)
```

### Concurrency Model

| Operation | Lock Acquired | Contention |
|-----------|---------------|------------|
| `KVDBManager::get()` / `getForLoad()` / `multiGet()` | Registry shared_lock (handle lookup only), then atomic load | Readers-only |
| `DbHandle::get()` / `multiGet()` (`IReadOnlyKVDBHandler`), `DbHandle::getForLoad()` | None (atomic load) | Lock-free |
| `exists()` / `isRegistered()` | Registry shared_lock | Readers-only |
| `isEmpty()` | Registry shared_lock (handle lookup only), then atomic load | Readers-only |
| `add()` | Registry shared_lock check, unique_lock insert, then structural mutex | Serialized per-DB |
| `put()` | Registry shared_lock + structural mutex | Serialized per-DB |
| `hotSwap()` | Registry shared_lock + both structural mutexes; unique_lock to drop the source | Serialized per-DB pair |
| `remove()` | Registry unique_lock + structural mutex | Serialized per-DB |

## Key Concepts

### RCU-Like Hot Swap

The core design enables zero-downtime database replacement:

1. A new `DbInstance` is built and populated (e.g., from downloaded IOC data)
2. `DbHandle::exchange()` atomically publishes the new instance
3. Readers holding the old `shared_ptr<DbInstance>` continue reading safely
4. The old instance is enqueued in the **retired queue**
5. Opportunistic cleanup (at the end of `add()`, `hotSwap()` and `remove()`) destroys retired instances whose `use_count == 1`

### IOC Type Routing

The `helpers.hpp` header provides a single source of truth mapping IOC types to database names:

| IOC Type | Database Name |
|----------|---------------|
| `connection` | `ioc_connections` |
| `url_full` | `ioc_urls_full` |
| `url_domain` | `ioc_urls_domain` |
| `hash_md5` | `ioc_hashes_md5` |
| `hash_sha1` | `ioc_hashes_sha1` |
| `hash_sha256` | `ioc_hashes_sha256` |

Helper functions extract `/name` (used as the KVDB key) and `/type` (used for routing) from IOC JSON documents.

### Persistence

`KVDBManager` persists its state (database names, instance paths relative to the root directory, and a `created` timestamp that every save refreshes) to the engine's internal `store::IStore` under the document `kvdb-ioc/status/0`. On construction, if that document exists, it reopens every RocksDB instance still on disk, rewriting the tables of any instance written without a bloom filter (see [Bloom filter migration](#bloom-filter-migration)); an instance that fails to open is logged as a warning and its database is registered without an instance.

### Bloom filter migration

Stores written before the bloom filter was added (5.0.0) have tables without one, and RocksDB only builds a filter when it writes a table. A store that is only read is never compacted by RocksDB on its own, and IOC synchronization only rebuilds a store whose remote data changed, so `loadStateFromStore()` migrates them in place:

- **Detection**: after opening a store it reads its table properties (`GetPropertiesOfAllTables`). A table without a filter has an empty `filter_policy_name`. No separate format version is persisted: whether a table carries a filter is recorded in the table itself, so the check reads it directly and cannot disagree with the files. Once every table carries a filter, this is all it does.
- **Rewrite**: if any table has no filter, a forced full compaction (`CompactRange` with `BottommostLevelCompaction::kForce`, so a single table already at the bottommost level is rewritten too) rewrites every table with the current options. A store close to the largest real one (900,000 keys, ~100-byte values) is rewritten in well under a second; it needs about the store's size in free disk while it runs.
- **Verification**: the table properties are read again, and the rewrite only counts as done when every table carries a filter.
- **Ordering**: all of this runs before the instance is published to its handle, so no lookup or hot swap can race it.
- **Failure**: a failed or incomplete rewrite is logged as a warning and the store is served from the tables it has (unfiltered tables answer correctly, only slower). The next start detects them again and retries. A compaction interrupted by a crash leaves the old tables in place; RocksDB discards the partial output on the next open.

### Retired Instance Queue

When a `hotSwap()` or `remove()` replaces an active instance, the old one is:

1. Marked for deletion (`markForDeletion()`)
2. Enqueued in the retired queue
3. Cleaned up opportunistically at the end of `add()`, `hotSwap()` and `remove()`, once no reader holds it
4. On destroy: flushes the memtable, cancels background work, flushes again, closes, deletes the instance directory, and removes the parent directory if it is now empty

## Directory Structure

```
iockvdb/
├── CMakeLists.txt
├── interface/iockvdb/               # Public interfaces (consumed by dependents)
│   ├── iManager.hpp                 # IKVDBManager — full manager interface
│   ├── iReadOnlyHandler.hpp         # IReadOnlyKVDBHandler — read-only handle
│   ├── types.hpp                    # DbState, ErrorCode enums
│   └── helpers.hpp                  # IOC type routing, DB/key extraction, updateValueInDB
├── include/iockvdb/                 # Implementation headers
│   ├── manager.hpp                  # KVDBManager — concrete manager
│   ├── dbHandle.hpp                 # DbHandle — RCU-like stable indirection point
│   └── dbInstance.hpp               # DbInstance — RocksDB wrapper with lifecycle
├── src/
│   ├── manager.cpp                  # Manager lifecycle, persistence, retired queue
│   ├── dbHandle.cpp                 # Lock-free get/getForLoad/multiGet/put delegation
│   └── dbInstance.cpp               # RocksDB get/getForLoad/multiGet/put, JSON parsing
└── test/
    ├── mocks/iockvdb/
    │   ├── mockManager.hpp          # GMock of IKVDBManager
    │   └── mockReadOnlyHandler.hpp  # GMock of IReadOnlyKVDBHandler
    └── src/
        ├── unit/
        │   ├── kvdb_handler_test.cpp
        │   └── kvdb_manager_test.cpp
        └── component/
            └── kvdb_test.cpp
```

## Public Interface

### `IKVDBManager` (iManager.hpp)

Full lifecycle manager for IOC databases.

```cpp
namespace ioc::kvdb {
class IKVDBManager {
    virtual void add(std::string_view dbName) = 0;
    virtual bool exists(std::string_view dbName) const noexcept = 0;
    virtual bool isRegistered(std::string_view dbName) const noexcept = 0;
    virtual bool isEmpty(std::string_view dbName) const = 0;
    virtual void put(std::string_view dbName, std::string_view key, std::string_view value) = 0;
    virtual void hotSwap(std::string_view sourceDb, std::string_view targetDb) = 0;
    virtual std::optional<json::Json> get(std::string_view dbName, std::string_view key) const = 0;
    virtual std::optional<json::Json> getForLoad(std::string_view dbName, std::string_view key) const = 0;
    virtual std::vector<std::optional<json::Json>> multiGet(
        std::string_view dbName, const std::vector<std::string_view>& keys) const = 0;
    virtual void remove(std::string_view dbName) = 0;
};
}
```

`getForLoad()` returns what `get()` returns and throws the same errors (same messages), but its RocksDB read uses
`ReadOptions::fill_cache = false`, so the data blocks it touches are not inserted into the shared block cache. It is the
read of the loaders, which read each key once (`updateValueInDB()`): a full load through `get()` would fill the cache with
blocks nobody reads again and evict the ones that serve enrichment lookups. Enrichment keeps reading with `get()` /
`multiGet()`, which fill the cache.

A name can be **registered without an instance**: `loadStateFromStore()` registers a database whose directory is missing
or does not open with no instance behind it. `exists()` is `true` only for a registered name with an instance;
`isRegistered()` is `true` for every registered name, with or without one (it is the set `add()` refuses and `remove()`
accepts). Such a handle is filled by the next `hotSwap()` onto it; until then every read of it (`get()`, `getForLoad()`, `multiGet()`,
`isEmpty()`) throws, so enrichment of that IOC type fails term by term, as it does with no database.

`isEmpty()` is `true` if the database holds no key. It opens a RocksDB iterator at the first key (`fill_cache = false`)
on the live instance, so it costs one seek whatever the size. It throws if the name is not registered, has no instance,
or the read fails (the iterator's status is not OK). A database can exist and still be empty, e.g. when its data was lost
while the state that names it survived: callers that trust a stored content hash (`iocsync`) check it too.

### `IReadOnlyKVDBHandler` (iReadOnlyHandler.hpp)

A handle bound to a specific database that transparently follows hot-swap updates.

```cpp
namespace ioc::kvdb {
class IReadOnlyKVDBHandler {
    virtual const std::string& name() const noexcept = 0;
    virtual std::optional<json::Json> get(std::string_view key) const = 0;
    virtual std::vector<std::optional<json::Json>> multiGet(
        const std::vector<std::string_view>& keys) const = 0;
    virtual bool hasInstance() const noexcept = 0;
};
}
```

### Helper Functions (helpers.hpp)

Namespace `ioc::kvdb::details`:

| Function | Description |
|----------|-------------|
| `getKeyFromIOC(json)` | Extracts `/name` field as KVDB key (throws if missing or empty) |
| `getTypeFromIOC(json)` | Extracts `/type` field for routing (throws if missing or empty) |
| `getDbAndKeyFromIOC(json)` | Returns `(dbName, key)` pair from an IOC document (throws on an unknown type) |
| `getDbNameFromType(typeStr)` | Maps a type string to its database name (throws on an unknown type) |
| `initializeDBs(manager, suffix = "")` | Creates all 6 IOC databases (name + `suffix`) that are not registered (`isRegistered()`); a name registered without an instance is left for the next `hotSwap()` to fill |
| `updateValueInDB(manager, db, key, value)` | Upserts a value, appending to arrays if key exists; reads the previous value with `getForLoad()`, so a load does not fill the block cache |
| `getSupportedIocTypes()` | Returns all supported IOC type strings |
| `findIOCTypeInfo(key)` | Looks up `IOCTypeInfo` for a type string |
| `parseIOCType(key)` | Maps a type string to `IOCType` (`UNKNOWN` if unsupported) |

### Types (types.hpp)

- **`DbState`**: `READY`, `DELETING`
- **`ErrorCode`**: `OK`, `DB_NOT_FOUND`, `NO_INSTANCE`, `ALREADY_EXISTS`, `BUILD_IN_PROGRESS`, `NO_BUILD`, `STATE_BUSY`, `IN_USE`, `ROCKSDB_ERROR`, `JSON_PARSE_ERROR`, `FILESYSTEM_ERROR`, with `toString()`. No operation returns it: `KVDBManager`, `DbHandle` and the helpers report every failure by throwing `std::runtime_error`.

## Implementation Details

### `KVDBManager` (manager.hpp / manager.cpp)

- **Constructor**: Takes `filesystem::path rootDir` + `shared_ptr<store::IStore>` + an optional `size_t blockCacheBytes` (default `kDefaultBlockCacheBytes`, 64 MiB, in `types.hpp`). Creates the shared block cache, logs its capacity, creates the root directory and loads persisted state from store if available.
- **Registry**: `unordered_map<string, shared_ptr<DbHandle>>` protected by `shared_mutex`. Read operations use shared locks; structural operations use unique locks.
- **`add()`**: Creates a new `DbHandle` and `DbInstance` with a fresh RocksDB at a new instance path (`makeNextInstancePath()`, below). RAII rollback guard removes the handle if creation fails. It is not idempotent: a name already in the registry throws, even when its handle has no instance (`exists()` is `false` for such a handle, `isRegistered()` is `true`): callers that create the databases check `isRegistered()`, not `exists()`.
- **`hotSwap(source, target)`**: Rejects a swap onto itself or from a source without an instance. Locks both structural mutexes atomically (deadlock-free via `std::lock`). Transfers the instance pointer from source to target (zero-copy: the target now serves from the source's directory), enqueues the old target instance for retirement, removes source from registry.
- **Path generation**: `makeNextInstancePath()` creates `rootDir/dbName/<8 random hex chars>` (`base::utils::generators::randomHexString(8)`; a timestamp-derived suffix collided under rapid `add()`/`hotSwap()` cycles).
- **RocksDB tuning**: `applyIocStoreTuning()` is applied when a store is created (`add()`) and when it is reopened at start-up (`loadStateFromStore()`). It sets `write_buffer_size` to 8 MiB and `manifest_preallocation_size` to 64 KiB, so each store does not preallocate a ~70 MB WAL and a 4 MiB manifest. It also installs a block-based table factory with a whole-key bloom filter (`NewBloomFilterPolicy(10)`: 10 bits per key, ~1% false positives, no prefix extractor). Enrichment reads are whole-key `Get`/`MultiGet` lookups that mostly miss, and the filter answers a miss without reading a data block. The filter costs ~1.25 bytes per key, held in memory with each open table (`cache_index_and_filter_blocks` keeps its default, `false`). Only tables written with these options carry a filter; stores written before it are migrated on load, see [Bloom filter migration](#bloom-filter-migration). Every store also gets the manager's **shared block cache**: one LRU of `blockCacheBytes` (`rocksdb::NewLRUCache`) created by the constructor and set as `block_cache` of each store's table options — the live stores, the temporary ones a load writes before `hotSwap()` and the ones reopened at start-up — so the data blocks of all IOC stores are bounded by one capacity instead of RocksDB's default 32 MiB per store. The capacity is the engine option `analysisd.ioc_kvdb_block_cache_bytes` (`main.cpp` passes it to the constructor; see the [engine settings](../../../../docs/ref/modules/engine/configuration.md#synchronization)). A capacity of `0` disables block caching for every store (`no_block_cache = true`; leaving `block_cache` unset would bring the per-store default back). Closing a retired store does not evict its blocks (RocksDB drops only its table readers): after a `hotSwap()` they stay in the shared cache, unreachable, until newer lookups push them out, so the capacity also bounds what a swap leaves behind. The cache is not flushed at the swap: `EraseUnRefEntries()` would drop the warm blocks of every other store too. The constructor logs `[IOC::KVDB] block cache: <N> bytes shared by all IoC stores` or `[IOC::KVDB] block cache: disabled (capacity 0)` at INFO, also on a first start with no persisted state. For tests and diagnostics, `blockCache()` returns the shared cache, `blockCacheOf(name)` the cache a store's live instance was opened with and `blockCacheCapacityOf(name)` its `rocksdb.block-cache-capacity` property (`std::nullopt` without a cache).
- **Persistence**: `saveStateToStore()` / `loadStateFromStore()` serialize the registry to a JSON array in the store.

### `DbHandle` (dbHandle.hpp / dbHandle.cpp)

- Implements `IReadOnlyKVDBHandler` for transparent read access.
- **`getForLoad(key)`**: the load-time read behind `KVDBManager::getForLoad()`. It is public but outside `IReadOnlyKVDBHandler`, which serves readers, not loaders; it shares with `get()`/`multiGet()` the "no instance / being deleted" checks.
- **Atomic instance pointer**: `shared_ptr<DbInstance> m_current` accessed via `atomic_load_explicit` / `atomic_exchange_explicit` with acquire/release semantics.
- **State machine**: Atomic `DbState` with `tryEnterDeleting()` using `compare_exchange_strong`.
- **Structural mutex**: Per-handle `std::mutex` serializes `add`/`put`/`hotSwap`/`remove` without blocking readers.

### `DbInstance` (dbInstance.hpp / dbInstance.cpp)

- Wraps a raw `rocksdb::DB*` pointer with a custom deleter (`DbDeleter`).
- **`get(key)`**: Reads from RocksDB, parses result as JSON. Returns `std::nullopt` if not found.
- **`getForLoad(key)`**: Same read and parsing as `get()` (one shared private helper) with `fill_cache = false`: the blocks read are not kept in the block cache.
- **`multiGet(keys)`**: Batch-reads via `rocksdb::DB::MultiGet()`, returns vector of optional JSON values.
- **`put(key, value)`**: Writes directly to RocksDB.
- **`isEmpty()`**: Seeks a local iterator (`fill_cache = false`) to the first key: empty when it is not valid and its status is OK; a non-OK status throws `std::runtime_error` with it.
- **Destruction**: `~DbInstance` flushes the memtable; the custom `DbDeleter` then cancels background work, flushes again and closes. If `markForDeletion()` was called, the directory (and its parent, if empty) is removed from disk.

## CMake Targets

| Target | Type | Alias | Description |
|--------|------|-------|-------------|
| `iockvdb_ikvdb` | INTERFACE | `iockvdb::ikvdb` | Public interfaces + helpers |
| `iockvdb_kvdb` | STATIC | `iockvdb::kvdb` | Implementation (links RocksDB, store::istore) |
| `iockvdb_mocks` | INTERFACE | `iockvdb::mocks` | GMock mocks for testing |
| `iockvdb_utest` | Executable | — | Unit tests |
| `iockvdb_ctest` | Executable | — | Component tests |

## Testing

- **Unit tests** (`iockvdb_utest`: `kvdb_handler_test.cpp`, `kvdb_manager_test.cpp`): exercise the interfaces through `MockReadOnlyKVDBHandler` and `MockKVDBManager` (`HandlerUnitTest`, `HandlerMultiThreadTest`, `ManagerUnitTest`, the `*StrictTest` cases), plus `DbHandleTest`, the only cases on a real `DbHandle` (`get()`/`multiGet()` throw without an instance or while deleting, `name()`). No unit test runs `KVDBManager`.
- **Component tests** (`iockvdb_ctest`: `kvdb_test.cpp`, `KVDBComponentTest.*`): `KVDBManager` on real RocksDB instances with a mocked store: concurrent reads, puts and hot-swaps, persistence across restarts and its failure paths (`DBState::fromJson` rejections, unopenable or missing instances), `add()` rollback, and the rejections of `put()`, `hotSwap()` and `remove()`. `LoadReadsDoNotFillBlockCache` loads every key of a reopened store with `updateValueInDB()` and checks that no data block is cached before any `get()`; `GetForLoadMatchesGet` and `GetForLoadMatchesGetWithoutInstance` check that `getForLoad()` returns and throws exactly what `get()` does. The bloom filter and migration tests check a new store's OPTIONS file, the table properties of a reloaded store, that a store written without a filter gets its tables rewritten with one on reload (data unchanged), and that a store whose tables all carry a filter is left untouched on the next reload.
  `IsEmptyTracksContent`, `IsEmptyThrowsWhenTheReadFails` (a `DbInstance` over a `rocksdb::StackableDB` whose iterator
  fails) and `IsRegisteredSeesHandlesWithoutInstance` cover the two queries, and `IsEmptyDoesNotFillBlockCache` checks that `isEmpty()`
  leaves no data block in the cache; `InitializeDBsLeavesAHandleWithoutInstanceRegistered`
  checks that `initializeDBs()` does not throw on a handle registered without an instance, leaves it so and logs no warning.

## Consumers

| Consumer | Dependency | Usage |
|----------|------------|-------|
| **builder** | `iockvdb::ikvdb` | IOC enrichment builders use `IKVDBManager` + helpers to look up IOCs during event processing |
| **iocsync** | `iockvdb::ikvdb` | Synchronization module that downloads IOCs from the indexer, populates temp DBs, and hot-swaps into live databases |
| **api/ioccrud** | `iockvdb::ikvdb` | API handlers for IOC CRUD operations via `IKVDBManager` |
| **conf** | `iockvdb::ikvdb` | Takes `kDefaultBlockCacheBytes` as the default of `analysisd.ioc_kvdb_block_cache_bytes` |
| **main.cpp** | `iockvdb::kvdb` | Instantiates `KVDBManager`, calls `initializeDBs()`, passes manager to dependents |
