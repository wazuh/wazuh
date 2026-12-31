# KVDB Store Module

## Overview

The **kvdbstore** module provides an in-memory, read-only key-value database (KVDB) layer for the Wazuh Engine. It materializes KVDB resources from the Content Manager store (`cmstore`) into immutable `KVMapStore` instances (an `unordered_map<string, json::Json>` plus the compacted source document that owns its string data) and exposes them through lightweight handlers, enabling fast O(1) key lookups during event processing.

The module implements a **weak-pointer cache** strategy: once a KVDB is loaded, the handlers created while its registry entry is alive share the same underlying map. When all handlers of that map are released, the entry expires (it stays in the registry as an expired pointer until it is overwritten or invalidated), and the next request rebuilds the map from the store. While the entry is alive the cache does not look at the store again, so whoever changes a KVDB or removes its namespace in the store must invalidate the entry (`invalidate`, `invalidateNamespace`); `cmcrud` does it for every change made through it.

## Architecture

```
                    ┌───────────────────────────────┐
                    │        IKVDBManager            │  Public interface
                    │  getKVDBHandler(nsReader, db)  │
                    │  invalidate(ns, db)            │
                    │  invalidateNamespace(ns)       │
                    └──────────────┬────────────────┘
                                   │
                    ┌──────────────▼────────────────┐
                    │         KVDBManager            │  Implementation
                    │  Registry: ns → db → weak_ptr  │
                    │   <const KVMapStore>           │
                    │  shared_mutex for thread safety │
                    └──────────────┬────────────────┘
                                   │
                         ┌─────────▼─────────┐
                    hit? │  Cache lookup      │
                         │  (shared lock)     │
                         └─────┬───────┬─────┘
                          hit  │       │ miss
                    ┌──────────▼┐  ┌───▼───────────────────────────┐
                    │  Return   │  │ nsReader.getResourceByName    │  Fetch from
                    │  handler  │  │   <KVDB>(db).getData()        │  Content Manager
                    └───────────┘  │ → require JSON object         │
                                   │ → compact + extract members   │
                                   │ → cache weak_ptr (unique lock)│
                                   └───────┬───────────────────────┘
                                           │
                    ┌──────────────────────▼────────────────┐
                    │            KVDBHandler                 │
                    │  shared_ptr<const KVMapStore> m_store  │
                    │  get(key) → const json::Json&          │
                    │  contains(key) → bool                  │
                    └───────────────────────────────────────┘
```

## Key Concepts

| Concept | Description |
|---|---|
| **KVDB** | A key-value database stored as a JSON object in the Content Manager. Keys are string field names; values are arbitrary JSON. |
| **KVMap** | `unordered_map<string, json::Json>` — the in-memory representation of a KVDB's entries. |
| **KVMapStore** | `{ json::Json sourceDoc; KVMap entries; }` — the compacted source document keeps the string pool alive for the entries swapped out of it; shared immutably across all handlers. |
| **KVDBHandler** | A read-only view over a single `KVMapStore`. Returns direct references to stored JSON values (zero-copy). |
| **KVDBManager** | Manages a two-level cache (namespace → dbName → `weak_ptr<const KVMapStore>`). Builds maps on demand from the Content Manager store. |
| **Weak Cache** | The registry holds `weak_ptr<const KVMapStore>`. While any handler of a cached map is alive, the map stays cached unless it is invalidated. When all of them expire, the next request rebuilds from fresh data. A handler whose read overlapped an invalidation holds a map that was never cached. |
| **Invalidation** | Removal of a registry entry on request, after the KVDB changed in the store. A request that arrives afterwards finds no entry and reads the store, or shares the map of another request that read the store after the invalidation; handlers created before keep the map they have. |
| **Namespace Isolation** | KVDBs are scoped to Content Manager namespaces. The same dbName in different namespaces produces independent maps. |

## Directory Structure

```
kvdbstore/
├── CMakeLists.txt
├── README.md
├── interface/kvdbstore/
│   ├── ikvdbhandler.hpp       # IKVDBHandler — read-only key-value interface
│   └── ikvdbmanager.hpp       # IKVDBManager — handler factory interface
├── include/kvdbstore/
│   ├── kvdbHandler.hpp        # KVDBHandler implementation header
│   └── kvdbManager.hpp        # KVDBManager implementation header
├── src/
│   ├── kvdbHandler.cpp        # KVDBHandler — get(), contains()
│   └── kvdbManager.cpp        # KVDBManager — cache + build logic
└── test/
    ├── mocks/kvdbstore/
    │   ├── mockKvdbHandler.hpp  # GMock mock for IKVDBHandler
    │   └── mockKvdbManager.hpp  # GMock mock for IKVDBManager
    └── src/
        ├── unit/
        │   ├── kvdb_handler_test.cpp   # Handler unit tests
        │   └── kvdb_manager_test.cpp   # Manager unit tests
        └── component/
            └── kvdb_test.cpp           # Integration tests
```

## Public Interface

### `IKVDBHandler` ([ikvdbhandler.hpp](interface/kvdbstore/ikvdbhandler.hpp))

Read-only access to a single KVDB:

| Method | Description |
|---|---|
| `get(const std::string& key) → const json::Json&` | Returns a direct reference to the stored value. Throws `std::out_of_range` if key is not found or the store is null. |
| `contains(const std::string& key) → bool` (`noexcept`) | Checks if a key exists. Returns `false` if the backing store is null. |

### `IKVDBManager` ([ikvdbmanager.hpp](interface/kvdbstore/ikvdbmanager.hpp))

Handler factory:

| Method | Description |
|---|---|
| `getKVDBHandler(const cm::store::ICMStoreNSReader& nsReader, const std::string& dbName) → shared_ptr<IKVDBHandler>` | Returns a handler bound to the specified namespace and database. Fetches from the Content Manager on cache miss. Never returns `nullptr`: throws `std::runtime_error` if the KVDB does not exist or cannot be read (from `getResourceByName`) or if its payload is not a JSON object. |
| `invalidate(const cm::store::NamespaceId& nsId, const std::string& dbName)` (`noexcept`) | Forgets the loaded copy of one KVDB. To be called after every update, rename or removal of the KVDB in the store. An entry is removed whether it is alive or expired; when the registry has none for that KVDB there is nothing to remove. In every case the call counts for the reads in flight (see [Invalidation](#invalidation)). |
| `invalidateNamespace(const cm::store::NamespaceId& nsId)` (`noexcept`) | Forgets the loaded copy of every KVDB of a namespace. To be called after the removal of the namespace from the store, and after a store call that failed without saying which KVDB it changed (a failed write may have been applied in part). Its entries are removed whether they are alive or expired; when the registry has none for that namespace there is nothing to remove. In every case the call counts for the reads in flight. |

## Implementation Details

### KVDBHandler

The handler holds a `shared_ptr<const KVMapStore>` and provides zero-copy access:
- `get()` returns a `const json::Json&` aliasing the stored value directly — no copies.
- `contains()` is `noexcept` and handles a null backing store gracefully.
- Multiple handlers over the same map all return references to the same underlying data.
- Thread-safe for concurrent reads (the map is immutable after construction).

### KVDBManager — Cache Strategy

`getKVDBHandler()` uses a double-checked locking pattern:

1. **Fast path (shared lock)**: Check registry for `(namespaceId, dbName)`. If a live `weak_ptr` is found, lock it and return a new handler wrapping the existing map.

2. **Cold path (no lock)**: Fetch the KVDB JSON from the Content Manager via `nsReader.getResourceByName<cm::store::dataType::KVDB>(dbName).getData()`, reject a non-object payload, compact it (`json::Json::compact()`) and move its members out with `extractObjectMembers()` into a `KVMapStore` (no deep copy).

3. **Publish (unique lock)**: Insert the new store as a `weak_ptr` into the registry. If another thread won the race and its store is still alive, reuse it instead; an expired entry is overwritten. A store whose read (step 2) overlapped an invalidation is returned to its caller but not inserted (see [Invalidation](#invalidation)).

The `Registry` type is `unordered_map<cm::store::NamespaceId, DBMap>` with `DBMap = unordered_map<string, weak_ptr<const KVMapStore>>`, providing O(1) lookup by namespace and database name.

### Automatic Cache Expiry

Since the registry stores `weak_ptr`, the cached map is automatically freed when all handlers are destroyed. The next `getKVDBHandler()` call detects the expired pointer and rebuilds from the Content Manager, picking up any updated content.

Expiry alone does not refresh a KVDB that is in use. A tester session or a route is rebuilt while the environment it replaces is still running (`Tester::rebuildEntry`, `Router::rebuildEntry`, one router worker after another), so the handlers of the old environment are alive during the build and the cached map would be handed out again.

### Invalidation

`invalidate(nsId, dbName)` erases one registry entry and `invalidateNamespace(nsId)` erases every entry of a namespace, both under the unique lock. Handlers that already exist are not touched: an environment keeps the content it was built with until it is replaced, and a `getKVDBHandler()` for that name that arrives afterwards misses and reads the store (or finds the entry of another request that read the store after the invalidation).

The caller changes the store first and invalidates afterwards. A build can therefore read the old content, lose the CPU while the store is changed and the entry invalidated, and then publish what it read. To keep that copy out of the cache the manager counts invalidations (`m_invalidations`): `getKVDBHandler()` samples the counter before reading the store and, if it moved by the time it publishes, returns its handler without inserting the store in the registry. The counter is global, so an invalidation of any KVDB or namespace has this effect on every read that is in flight at that moment: each of those builds holds a copy of the KVDB it was reading that no other build shares, and a request for that KVDB that arrives afterwards reads the store again unless another request loaded it in between. Each invalidation takes the unique lock of the registry: `invalidate()` for one erase, `invalidateNamespace()` to destroy the entries of that namespace, which is linear in the number of KVDBs it has in the registry.

Both calls are `noexcept`: the caller runs them after the store call, also while an exception of that call is on its way out. Nothing they do with the registry throws; if the lock itself cannot be taken (`std::system_error`), the process ends.

`cmcrud::CrudService` invalidates after every store call that can change a KVDB. When the call succeeds it invalidates the KVDB the store reports it changed: the created name, the name an updated or deleted KVDB had, and also the new name after a rename. When the call throws it invalidates the whole namespace, because the store may have applied the change in part and does not say to which resource. The deletion of a namespace invalidates the namespace. `api/tester`'s `logtestDelete` removes its temporary namespace directly in the store, without invalidating: it removes the session that used the namespace first, so the entries of that namespace expire unless something else was built from it.

## CMake Targets

| Target | Type | Description |
|---|---|---|
| `kvdbstore::ikvdb` (`kvdbstore_ikvdb`) | INTERFACE | Public interfaces (`IKVDBHandler`, `IKVDBManager`) |
| `kvdbstore::kvdb` (`kvdbstore_kvdb`) | STATIC | Implementation (`KVDBHandler`, `KVDBManager`) |
| `kvdbstore::mocks` (`kvdbstore_mocks`) | INTERFACE | GMock mocks for testing (`ENGINE_BUILD_TEST` only) |
| `kvdbstore_utest` | Executable | Unit tests (handler, manager; `ENGINE_BUILD_TEST` only) |
| `kvdbstore_ctest` | Executable | Component tests with mocked `cmstore` (`ENGINE_BUILD_TEST` only) |

**Key dependencies**: `base`, `cmstore::icmstore`

## Testing

### Unit Tests

**Handler** (`kvdb_handler_test`):
- Basic get/contains for string, number, and object values
- Direct reference verification (no copies — pointer equality)
- Multiple handlers over the same map share references
- Null map safety
- Empty key and empty value handling
- Concurrent readers safety (8 threads × 2000 iterations)
- Large value verbatim return (20KB string)

**Manager** (`kvdb_manager_test`):
- Cache hit does not re-fetch from Content Manager
- Cache hit reuses the exact same underlying map
- Cache expiry after all handlers are released triggers rebuild with new content
- Different dbNames within the same namespace use separate maps
- Parallel warm reads return the same pointer (no re-fetch)
- Parallel cold race converges on one cached map
- Parallel requests for the same namespace/db share the cached map; different namespaces or dbNames stay isolated
- An invalidated KVDB is read again while a handler of the old copy is alive, and that handler keeps its content
- Invalidating one KVDB keeps the other KVDBs and namespaces cached; invalidating a namespace drops only its KVDBs
- Invalidating something that was never loaded leaves the loaded KVDBs cached
- A copy read while a change is announced (the KVDB itself, its namespace, another KVDB, another namespace, or several changes in a row) is returned but not cached
- That late copy does not replace a newer one another build loaded in the meantime
- Three builds reading the store when one change is announced: none of their copies is cached, each holds its own
- A KVDB without entries is loaded and invalidated like any other
- Changes announced while four threads read and keep their copies: a request made after the last change gets the last content

### Component Tests

- Build-once-then-cache workflow with pointer stability verification
- Expire-all-handlers-then-rebuild with updated content
- Update-then-invalidate: a new handler has the new content while the old handler keeps the old one
- Cross-namespace and cross-dbName isolation (distinct caches)
- Concurrent cold race convergence (parallel first-time requests)
- A non-object payload throws
- Nested values are accessible and compare equal to the source

## Consumers

| Consumer | Usage |
|---|---|
| **`builder`** | The `Builder` holds an `IKVDBManager` reference. KVDB operation map builders (`opmap/kvdb`) use handlers to resolve key lookups during event processing. |
| **`cmcrud`** | `CrudService` holds an `IKVDBManager` reference and invalidates the KVDBs it changes or removes. |
| **`main.cpp`** | Engine entry point — creates `KVDBManager` and passes it to the builder configuration and to `CrudService`. |
