# wiconnector

## Overview

The **wiconnector** module provides the **Wazuh Indexer Connector** — a thread-safe client that the engine uses to communicate with the wazuh-indexer (OpenSearch). It exposes a unified interface for:

- **Indexing events** — pushing processed / raw-event JSON documents into data-stream indices.
- **Retrieving policy resources** — fetching the full content of a policy space (KVDBs, decoders, filters, integrations, policy definition) for content synchronization.
- **Policy metadata queries** — checking policy existence, retrieving the SHA-256 hash and enabled status.
- **IOC operations** — checking whether the IOC index exists (`false` only on a 404; any other failure throws), reading hash manifests, and streaming IOC records by type with batched pagination.
- **CTI consumer readiness** — a pre-flight check on `.wazuh-cti-consumers`.
- **Remote engine configuration** — pulling runtime engine settings from `.wazuh-settings`.
- **Queue introspection** — reporting the pending-queue size in bytes and the dropped, requeued and deduplicated event counts (exported by `main.cpp` as the `indexer.*` metrics).

Internally the module wraps an asynchronous `IndexerConnectorAsync` instance (from the shared `indexer_connector` library in `src/shared_modules/indexer_connector/`; operator page [indexer_connector](../../../../docs/ref/modules/indexer_connector/README.md)) behind the internal `IIndexerConnectorAsync` interface (`IndexerConnectorAsyncAdapter`, so tests can inject a mock), and protects every operation with a `std::shared_mutex` for concurrent access.

## Architecture

```
 ┌──────────┐ ┌─────────┐ ┌──────────┐ ┌──────────────┐ ┌──────────┐ ┌──────────┐
 │ builder  │ │ cmsync  │ │ iocsync  │ │rawevtindexer │ │confremote│ │ main.cpp │
 └────┬─────┘ └────┬────┘ └────┬─────┘ └──────┬───────┘ └────┬─────┘ └────┬─────┘
      │            │           │               │              │   metrics  │
      └────────────┴─────┬─────┴───────────────┴──────────────┴────────────┘
                         │  IWIndexerConnector
                         ▼
              ┌─────────────────────┐
              │  WIndexerConnector  │
              │                     │
              │  • shared_mutex     │
              │  • queryByBatches() │
              │  • PIT pagination   │
              └─────────┬───────────┘
                        │  IIndexerConnectorAsync → IndexerConnectorAsync
                        ▼
              ┌─────────────────────┐
              │  indexer_connector   │
              │  (OpenSearch client) │
              └─────────────────────┘
                        │
                        ▼
              ┌─────────────────────┐
              │   wazuh-indexer     │
              │   (OpenSearch)      │
              └─────────────────────┘
```

## Key Concepts

### Consumer Validation via Point-In-Time (PIT)

To prevent **TOCTOU (time-of-check time-of-use) races** between policy/IOC hash validation and subsequent data download, the connector implements **consumer validation within a PIT snapshot**. When downstream modules (`cmsync`, `iocsync`) pass a `consumerIdToValidate` parameter:

1. A **multi-index PIT** is created that includes both the data index AND `.wazuh-cti-consumers`.
2. Within the same PIT snapshot, the consumer document is queried and validated to be in the `ready` status.
3. If the consumer is not ready, the method returns `std::nullopt` (graceful skip — data download is deferred). A missing consumer document, or one without a `status`, inside the PIT is an error (`IndexerConnectorException`).
4. If the consumer is ready, data retrieval proceeds within the same PIT, guaranteeing consistency.

Before the PIT, `isConsumerReadyForSync(consumerId)` is a cheap pre-flight check. It reads the consumer document directly (no PIT) and returns `true` only for `status == "ready"` and `local_offset != 0`.
- It returns `false` when the document or the `.wazuh-cti-consumers` index is missing; the index answers 404 `index_not_found_exception`, which `IndexerConnectorException::statusCode()` identifies.
- It throws on any other error (transport, 429, 5xx, 401/403), so the caller's retry covers it.

This pattern is used by:
- `getPolicy()` — validates `STANDARD_RULESET_CONSUMER_ID` before fetching policy resources.
- `getPolicyHashAndEnabled()` — validates consumer before checking hash.
- `getIocTypeHashes()` → `queryByBatches()` — validates `IOC_ENRICHMENT_CONSUMER_ID` before reading hashes.
- `streamIocsByType()` → `queryByBatches()` — validates consumer before pagination.

The consumer IDs are passed by the callers (`cmsync`, `iocsync`); the connector only validates the one it is given.

### Well-Known Consumer IDs

| Constant | Value | Used By | Purpose |
|---|---|---|---|
| `STANDARD_RULESET_CONSUMER_ID` | `"cti:catalog:consumer:ruleset"` | cmsync | Validates policy consumer before sync |
| `IOC_ENRICHMENT_CONSUMER_ID` | `"cti:catalog:consumer:iocs"` | iocsync | Validates IOC consumer before sync |

### Thread Safety

Every public method except `requestShutdown()` acquires either a **shared lock** (read operations, indexing) or an **exclusive lock** (`shutdown`). After `shutdown()` resets the internal connector, subsequent calls degrade: `index()` returns (debug log), `getQueueSize()`/`getDroppedEvents()`/`getRequeuedEvents()`/`getDeduplicatedEvents()` return `0`, `isConsumerReadyForSync()` returns `false`, and the other query methods throw `std::runtime_error` (`IndexerConnectorAsync is not initialized`).

### Graceful Shutdown

`WIndexerConnector` supports a two-phase shutdown for responsive process termination:

1. **`requestShutdown()`** — sets an `std::atomic<bool> m_shutdownRequested` flag (non-destructive, idempotent, no lock). This flag is checked between batches in the two pagination loops (`getPolicy()` and `queryByBatches()`), and every 100 ms of the wait before a retried page of the IOC download (see [Batched Query Abstraction](#batched-query-abstraction-with-consumer-validation)), which then throws the page's last failure without the rest of the wait. When set, both loops throw `IndexerConnectorException` to abort the current operation. This is critical for preventing promotion of partial datasets (e.g. IocSync would otherwise hot-swap a half-downloaded IOC database).

2. **`shutdown()`** — also sets the flag (defense in depth), then acquires the exclusive lock and destroys the underlying `IndexerConnectorAsync`.

In `main.cpp`, the exit handler registers both: `requestShutdown()` executes first (LIFO) so in-flight pagination loops release their shared locks quickly, then `shutdown()` acquires the exclusive lock without blocking.

### Point-In-Time (PIT) Pagination

For large result sets (`getPolicy`, `queryByBatches`), the connector always opens a **Point-In-Time** snapshot on the wazuh-indexer with a keep-alive of `5m` (`PIT_KEEP_ALIVE`). Results are retrieved in pages sorted by `_shard_doc`, `document.id` (`queryByBatches`) or `_shard_doc`, `_id` (`getPolicy`) using `search_after` cursors, guaranteeing a consistent view even if the index is being concurrently updated. The PIT is automatically deleted via an RAII guard (a failed delete is logged, not thrown). `getPolicy` pages by `maxHitsPerRequest` (the constructor argument; `main.cpp` passes `analysisd.cmsync_indexer_connector_sync_batch_size`; `0` is replaced by `1` with a warning).

Every page must be complete. The shared `IndexerConnectorAsync` asks the indexer to refuse a PIT or a search it cannot answer over every shard (`allow_partial_pit_creation=false`, `allow_partial_search_results=false`); the indexer then answers `503`/`500` instead of leaving shards out, and the connector throws `IndexerConnectorException` with that status (see [Searches and points in time](../../../../docs/ref/modules/indexer_connector/README.md#searches-and-points-in-time)). In the IOC download a `503` on a page is retried on the same cursor (see [Batched Query Abstraction](#batched-query-abstraction-with-consumer-validation)); a `500`, or a `503` that outlasts the retries, fails the type. On top of that, `getPolicy` refuses a walk that ends before the `total_hits` its first page announced (`Policy download for space '<space>' ended after <n> of <total> documents`): a page that comes back empty before that total would otherwise end the walk early, and the policy would then reference assets that were never downloaded. Either way nothing is returned, and the caller (CMSync) retries the download.

Both page loops end when the indexer says so (the announced total, an empty or a short page), so they also carry ceilings of their own. A host answering in the indexer's place must not decide how much memory and time a download takes:

| Loop | Ceiling | Value |
|---|---|---|
| `getPolicy` | documents of one space, checked on the total the first page announces, before any memory is reserved for it (`MAX_POLICY_DOCUMENTS`) | 100 000 |
| `getPolicy` | serialised bytes of the documents of one space (`MAX_POLICY_BYTES`) | 1 GiB |
| `queryByBatches` | pages of one query (`MAX_STREAM_PAGES`; 10^8 documents at the 1000-document page cap) | 100 000 |
| `queryByBatches` | serialised bytes of the documents of one query (`MAX_STREAM_BYTES`) | 8 GiB |

A page whose `search_after` cursor equals the one that produced it is refused too (`the page cursor did not advance`): the next request would repeat this one forever. Passing a ceiling or repeating a cursor throws `IndexerConnectorException`, nothing is returned, and the caller retries the download on its next cycle. The values are constants in `windexerconnector.cpp`, far above any real content; one page is bounded separately by the shared connector (size and nesting depth, see [Limits on indexer answers](../../../../docs/ref/modules/indexer_connector/README.md#limits-on-indexer-answers)).

Every member of an answer is read through a check (`hits`, `hits.hits`, each hit, `_index`, `sort`, `total.value`): a missing or mistyped member is an exception, never a lookup on a document that does not have it.

### Batched Query Abstraction with Consumer Validation

The private `queryByBatches()` method provides the pagination loop used by `getIocTypeHashes()` and `streamIocsByType()`. It accepts:

- An index name, query body, and batch size (clamped to `[1, SAFE_STREAM_PAGE_SIZE = 1000]`).
- An `onDocument` callback invoked for each hit's `_source` (plus its `_id`); a hit without `_source` or a callback exception is logged as a warning and skipped.
- An optional source filter for field-level projection.
- An **optional `consumerIdToValidate`** parameter:
  - When provided: PIT is created over both the data index AND `.wazuh-cti-consumers`; consumer is validated to be `ready` before pagination begins.
  - When not provided: PIT is created over the data index only; no consumer validation.
  - **Returns `std::optional<std::size_t>`**: `std::nullopt` if consumer not ready, otherwise the number of documents processed.
- A **`retryThrottledPages`** flag (default `false`), set by `streamIocsByType()` only. `getIocTypeHashes()` reads one document and `IocSync` already wraps it in `executeWithRetry`, so nesting a page retry there would only multiply the wait.

The walk ends on an empty page, or on a page with fewer hits than **it asked for**: the page size lives in the loop (`currentSize`), so a page cut down by a retry that comes back full is not taken for the last one.

**Per-page retry of the IOC download.** With `retryThrottledPages`, each page goes through `searchPageWithRetry()`. A failure is transient when `statusCode()` is `429`, `502`, `503` or `504`, or when it is `0` or negative with `Category::Other` (no HTTP answer: a curl error, a timeout, an answer over the size limit). Then the same page is asked again on the **same point in time and `search_after` cursor**, nothing already delivered is discarded, and:

| Aspect | Behaviour |
|---|---|
| Page size | halved on every retry (at least 1); doubled again, up to the batch size, after each page that goes through. Retries do not count toward `MAX_STREAM_PAGES` |
| Wait before retry *n* | `min(30 s, 2 s · 2^(n-1) · (1 + j))`, `j` uniform in [-0.5, 0.5]: the cap applies after the jitter (`PAGE_RETRY_BASE`, `PAGE_RETRY_CAP`) |
| Budget | at most 5 retries per page (`MAX_PAGE_RETRIES`), and no wait that would end more than 240 s (`PAGE_RETRY_WINDOW`) after the **send** of the last request that went through (the previous page, the consumer check, or the PIT creation): the indexer renews the `5m` keep-alive when it receives a request, so the window keeps a 60 s margin before that keep-alive |
| Stop | the wait is slept in 100 ms slices (`PAGE_RETRY_SLICE`) and `m_shutdownRequested` is checked before each one |
| Gives up | rethrows the last failure, as before the retry existed: `IocSync` drops the temporary database and the type is `FAILED` |
| Log | one WARNING per retry: `[indexer-connector] Page <n> of '<index>' failed (status <status>); retrying <n> of 5 with <hits> hits in <ms> ms`; without an HTTP status (transport failure) the status is followed by the connector's whole error message, `failed (status -1: <error>)` |

Any other status (a `400`, a `500`), a body that cannot be used (`Category::DocumentRejected`, statusCode `0`) or an error that is not an `IndexerConnectorException` goes to the caller at once. A failure of the PIT creation or of the consumer check is not retried either: nothing has been downloaded yet, and the next cycle repeats it. The clock, the sleep and the jitter come from `RetryTiming` (see [`WIndexerConnector`](#windexerconnector)).

### Well-Known Indices

| Constant | Index Name | Purpose |
|---|---|---|
| `POLICY_INDEX` | `wazuh-threatintel-policies` | Policy metadata (hash, enabled, integrations) |
| `POLICY_ALIASES` | `wazuh-threatintel-kvdbs`, `wazuh-threatintel-decoders`, `wazuh-threatintel-filters`, `wazuh-threatintel-integrations`, `wazuh-threatintel-policies` | Full policy resource retrieval |
| `IOC_INDEX` | `wazuh-threatintel-enrichments` | Indicators of Compromise (and the `__ioc_type_hashes__` manifest) |
| `REMOTE_CONF_INDEX` | `.wazuh-settings` | Remote engine runtime configuration |
| `CTI_CONSUMERS_INDEX` | `.wazuh-cti-consumers` | CTI consumer state (readiness checks) |

### Configuration

The `Config` struct encapsulates connection parameters. `main.cpp` builds it only in standalone mode (from the `analysisd.indexer_hosts` / `analysisd.indexer_ssl_*` options); on a manager the base JSON is the `indexer` section of `wazuh-manager.conf` (`base::managerConfig::sectionJson("indexer")`):

```cpp
struct Config
{
    std::vector<std::string> hosts;    // e.g. ["https://localhost:9200"]
    size_t maxQueueBytes {0};          // 0 = unlimited (bytes)
    size_t maxRetryDelaySeconds {15};  // Upper bound of the retry backoff

    struct {
        std::vector<std::string> cacert; // CA bundle paths
        std::string cert;                // Client certificate
        std::string key;                 // Client private key
    } ssl;

    std::string toJson() const;      // Serialises to JSON for IndexerConnectorAsync
};
```

Credentials are not part of `Config`: the shared `indexer_connector` library reads them from the keystore (`indexer` / `username`, `password`).

`main.cpp` uses the JSON-string constructor in both modes: it takes the base JSON above and folds in eight more settings
from the same `conf` mechanism (env var, `wazuh-manager-internal-options.conf`, or
default — env var wins), validating their ranges first (an out-of-range value aborts startup). They are documented in the
[engine configuration reference § Indexer connector settings](../../../../docs/ref/modules/engine/configuration.md#indexer-connector-settings);
each one lands in a key of the JSON passed to `IndexerConnectorAsync`:

| Internal option | JSON key |
|-----------------|----------|
| `analysisd.indexer_queue_max_bytes` | `/max_queue_bytes` |
| `analysisd.indexer_bulk_max_bytes` | `/bulk_max_bytes` |
| `analysisd.indexer_flush_interval` | `/flush_interval_seconds` |
| `analysisd.indexer_logger_queue_size` | `/logger_queue_size` |
| `analysisd.indexer_logger_threads` | `/logger_threads` |
| `analysisd.indexer_max_retry_delay` | `/max_retry_delay_seconds` |
| `analysisd.indexer_request_timeout` | `/request_timeout_seconds` |
| `analysisd.indexer_monitoring_interval` | `/monitoring_interval_seconds` |

## Directory Structure

```
wiconnector/
├── CMakeLists.txt
├── README.md
├── interface/wiconnector/
│   └── iwindexerconnector.hpp        # IWIndexerConnector pure-virtual interface, PolicyResources, consumer IDs
├── include/wiconnector/
│   ├── windexerconnector.hpp         # WIndexerConnector concrete implementation + Config
│   └── iindexerConnectorAsync.hpp    # IIndexerConnectorAsync seam over the shared library
├── src/
│   ├── windexerconnector.cpp         # Implementation
│   └── indexerConnectorAsyncAdapter.hpp # Adapter: IIndexerConnectorAsync → IndexerConnectorAsync
└── test/
    ├── mocks/wiconnector/
    │   ├── mockswindexerconnector.hpp     # GMock mock (MockWIndexerConnector)
    │   └── mockIndexerConnectorAsync.hpp  # GMock mock of IIndexerConnectorAsync
    └── src/unit/
        └── wic_test.cpp              # Unit tests
```

## Public Interface

### `IWIndexerConnector` (namespace `wiconnector`)

```cpp
class IWIndexerConnector
{
public:
    using IocRecordCallback = std::function<void(const std::string&, const std::string&)>;

    virtual ~IWIndexerConnector() = default;

    // ── Indexing ───────────────────────────────────────────
    virtual void index(std::string_view index, std::string_view data) = 0;

    // ── Policy retrieval ──────────────────────────────────
    virtual std::optional<PolicyResources>
    getPolicy(std::string_view space, const std::optional<std::string_view>& consumerIdToValidate = std::nullopt) = 0;
    virtual std::optional<std::pair<std::string, bool>>
    getPolicyHashAndEnabled(std::string_view space,
                            const std::optional<std::string_view>& consumerIdToValidate = std::nullopt) = 0;
    virtual bool existsPolicy(std::string_view space) = 0;

    // ── IOC operations ────────────────────────────────────
    virtual bool existsIocDataIndex() = 0;
    virtual std::optional<std::unordered_map<std::string, std::string>>
    getIocTypeHashes(const std::optional<std::string_view>& consumerIdToValidate = std::nullopt) = 0;
    virtual std::optional<std::size_t>
    streamIocsByType(std::string_view iocType,
                     std::size_t batchSize,
                     const IocRecordCallback& onIoc,
                     const std::optional<std::string_view>& consumerIdToValidate = std::nullopt) = 0;

    // ── CTI consumer pre-flight ───────────────────────────
    virtual bool isConsumerReadyForSync(std::string_view consumerId) = 0;

    // ── Remote configuration ──────────────────────────────
    virtual json::Json getEngineRemoteConfig() = 0;

    // ── Queue introspection ───────────────────────────────
    virtual uint64_t getQueueSize() = 0;     // bytes pending
    virtual uint64_t getDroppedEvents() = 0;
    virtual uint64_t getRequeuedEvents() = 0; // requeue attempts after per-item 429 / cluster block
};
```

### `PolicyResources`

```cpp
struct PolicyResources
{
    std::vector<json::Json> kvdbs {};       // List of KVDB definitions
    std::vector<json::Json> decoders {};    // List of decoder definitions
    std::vector<json::Json> filters {};     // List of filter definitions
    std::vector<json::Json> integration {}; // List of integration definitions
    json::Json policy {};                   // The policy document
};
```

## Implementation Details

### `WIndexerConnector`

```cpp
class WIndexerConnector : public IWIndexerConnector
{
public:
    WIndexerConnector(const Config&, const LogFunctionType& logFunction, const std::size_t maxHitsPerRequest);
    WIndexerConnector(std::string_view jsonOssecConfig, const std::size_t maxHitsPerRequest); // used by main.cpp
    WIndexerConnector(std::unique_ptr<IIndexerConnectorAsync> async,
                      const std::size_t maxHitsPerRequest,
                      RetryTiming timing = {}); // tests

    void shutdown();          // Destructive: resets the async connector under exclusive lock
    void requestShutdown();   // Non-destructive: sets abort flag for in-flight pagination loops
    uint64_t getDeduplicatedEvents(); // Concrete class only (not in IWIndexerConnector): forwards to IIndexerConnectorAsync::getDeduplicatedEvents(); 0 after shutdown() or without a connector
    // ... all IWIndexerConnector overrides ...

private:
    std::unique_ptr<IIndexerConnectorAsync> m_indexerConnectorAsync;
    std::shared_mutex m_mutex;
    std::size_t m_maxHitsPerRequest;
    std::atomic<bool> m_shutdownRequested {false}; // Checked between pagination batches and during a page retry wait
    RetryTiming m_retryTiming;                     // Clock, sleep and jitter of the per-page retry

    std::optional<std::size_t>
    queryByBatches(std::string_view indexName,
                   std::string_view query,
                   std::size_t batchSize,
                   const std::function<void(const json::Json&)>& onDocument,
                   const std::optional<std::string_view>& sourceFilter = std::nullopt,
                   const std::optional<std::string_view>& consumerIdToValidate = std::nullopt,
                   bool retryThrottledPages = false);
    bool existsIndex(std::string_view indexName);
};

struct RetryTiming
{
    std::function<std::chrono::steady_clock::time_point()> now; // empty: steady_clock::now
    std::function<void(std::chrono::milliseconds)> sleep;       // empty: std::this_thread::sleep_for
    std::function<double()> jitter;                             // empty: uniform in [-0.5, 0.5], per-thread engine
};
```

### Anonymous-Namespace Helpers

| Helper | Purpose |
|---|---|
| `fromIndexName(indexName)` | Maps an index name (substring `kvdbs`, `decoders`, `filters`, `integrations`, `policies`) to the `IndexResourceType` enum (`KVDB`, `DECODER`, `FILTER`, `INTEGRATION_DECODER`, `POLICY`); throws `IndexerConnectorException` otherwise |
| `getQueryFilter(space)` | Builds a `bool/filter/term` query filtering by `space.name` |
| `getSortCriteria()` | Returns `[{"_shard_doc": "asc"}, {"_id": "asc"}]` for deterministic pagination |
| `getBatchSortCriteria()` | Returns `[{"_shard_doc": "asc"}, {"document.id": {"order": "asc", "unmapped_type": "keyword"}}]` for the pages of `queryByBatches`: `document.id` tells apart documents of different indices of the PIT, for the documents that carry it, using doc values, not `_id` fielddata |
| `getConsumerSortCriteria()` | Returns `[{"_shard_doc": "asc"}]` for the consumer lookup inside a PIT: one document by id, so no tiebreaker, and no `_id` fielddata built on the data index of the PIT |
| `getSearchAfter(hits)` | Extracts the `sort` array from the last hit for cursor-based pagination |
| `getTotalHits(hits)` | Extracts total hit count from the response, handling both object and numeric formats |
| `extractDocumentFromHit(hit)` | Extracts `_source.document` field as `json::Json` |
| `parseIocHashesDocument(doc)` | Parses the `__ioc_type_hashes__` manifest into a `map<type, sha256>` |
| `buildIocSourceFilter()` | Builds a JSON source filter with the 12 IOC field projections (`IOC_SOURCE_FILTER_INCLUDES`) |
| `makePitGuard(pit, async)` | RAII guard that deletes the PIT |
| `buildPitIndices(base, consumerId)` | Appends `.wazuh-cti-consumers` to the PIT indices when a consumer is to be validated |
| `validateConsumerReadyInPit(async, pit, consumerId)` | Reads the consumer's `status` inside the PIT; `true` only for `ready` |

### Key Flows

#### Indexing an event: `index(index, data)`

1. Acquires the shared lock.
2. Generates a fresh `_id` on **every call** with `base::utils::generators::generateDocId()`: 27 base64url characters made of 8 bytes of a strictly increasing nanosecond clock (per thread) plus 12 random bytes per thread (`RAND_bytes`). Two calls with the same body are two documents: each copy of the per-environment fan-out and the raw document carry their own `_id`.
3. Calls `IIndexerConnectorAsync::indexDataStream(index, id, data)` (three arguments), which queues `{"create":{"_index":"<ds>","_id":"<id>"}}` followed by the body.

The `_id` travels inside the serialised action in the queue, so every resend (timeout, transport error, `429`/`503`, partition after a `413`) repeats the same `_id`. The indexer answers the duplicate with `409` `version_conflict_engine_exception`; the connector counts it as applied (no retry, no per-document log line, one `WARN` per streak) and exposes the count through `getDeduplicatedEvents()` (metric `indexer.events.deduplicated`). See the [indexer_connector](../../../../docs/ref/modules/indexer_connector/README.md) operator page.

Limits and failures:
- `_id` uniqueness is per backing index, so a resend that crosses a rollover of the data stream is indexed again (and its finding is duplicated). Accepted and documented.
- If id generation fails (`RAND_bytes` fails when drawing a thread's prefix), `index()` logs one warning per event and the event is not indexed; it does not enter `indexer.events.dropped`.
- Any other exception is caught and logged as a warning (`Error indexing data: …`) — indexing failures do not propagate to callers.

#### `getPolicy(space, consumerIdToValidate?)`

1. **When `consumerIdToValidate` is provided** (typically `STANDARD_RULESET_CONSUMER_ID`):
   - Opens a **multi-index PIT** including all 5 policy aliases AND `.wazuh-cti-consumers`.
   - Validates consumer is `ready` within the PIT snapshot.
   - Returns `std::nullopt` if consumer not ready (cmsync skips sync cycle).
2. **Otherwise** (no consumer validation):
   - Opens a PIT across all 5 policy aliases only.
3. Filters by `space.name`, paginates through results using `search_after` cursors (aborting with `IndexerConnectorException` if `requestShutdown()` was called). A partial page throws from the connector.
4. Throws `IndexerConnectorException` (`Policy download for space '<space>' ended after <n> of <total> documents`) if the walk ended before `total_hits`.
5. Classifies each hit by index name into `IndexResourceType` (a hit that is not an object or carries no `_index` string → `IndexerConnectorException`); the policy document gets `/hash` from `space.hash.sha256` (any level missing or not a string → `IndexerConnectorException`).
   The ceilings of [Point-In-Time (PIT) Pagination](#point-in-time-pit-pagination) apply.
6. Accumulates resources into `PolicyResources` vectors (with pre-reserved capacity).
7. Sets `/origin_space` on a non-empty policy.
8. PIT is automatically cleaned up via RAII guard.

#### `getPolicyHashAndEnabled(space, consumerIdToValidate?)`

**When `consumerIdToValidate` is provided** (typically `STANDARD_RULESET_CONSUMER_ID`):
- Creates a multi-index PIT including both `wazuh-threatintel-policies` AND `.wazuh-cti-consumers`.
- Validates consumer is `ready` within the PIT snapshot.
- Queries policy within the same PIT to guarantee consistency.
- Returns `std::nullopt` if consumer not ready.

**Otherwise** (no consumer validation):
- Performs a direct search without PIT.

Exactly one policy must match the space (zero or several → `IndexerConnectorException`), and it must carry `space.hash.sha256`, `document.enabled` and `document.integrations`. Returns the hash and `enabled && hasIntegrations && hasRootDecoder`: a policy with no integrations or no root decoder has
nothing to build, so it is reported as disabled. `document.root_decoder` counts as present only when it is a non-empty
string; a missing field, `null`, `""` or any other type counts as no root decoder and never throws.

#### `streamIocsByType(iocType, batchSize, onIoc, consumerIdToValidate?)`

Throws `std::runtime_error` for an empty `iocType` or callback. Uses `queryByBatches()` (always a PIT) with a `term` query on `document.type`, projecting only the 12 IOC source fields. For each hit, extracts `document.name` as key and the serialised `document` as value, invoking the callback; a hit without either is logged and skipped. Returns the number of records delivered.

**With consumer validation**:
- If `consumerIdToValidate` is provided (typically `IOC_ENRICHMENT_CONSUMER_ID`), validates the consumer is ready before streaming.
- Returns `std::nullopt` if the consumer is not ready (allowing `iocsync` to skip the sync cycle).
- Exceptions from the PIT, the validation or the search propagate to the caller.

**Without consumer validation**:
- Streams IOCs without any consumer checks.

#### `getIocTypeHashes(consumerIdToValidate?)`

Uses `queryByBatches()` (always a PIT over `wazuh-threatintel-enrichments`) with an `ids` query for `__ioc_type_hashes__`.

**When `consumerIdToValidate` is provided** (typically `IOC_ENRICHMENT_CONSUMER_ID`):
- The PIT also includes `.wazuh-cti-consumers`; the consumer is validated to be `ready` within the snapshot.
- Returns `std::nullopt` if consumer not ready (iocsync skips sync cycle).

Parses the `__ioc_type_hashes__` manifest into a `map<type, sha256>` (an invalid manifest → `IndexerConnectorException`). When the manifest document is absent (a fresh indexer, no IOC indexed yet), it also returns `std::nullopt`.

#### `getEngineRemoteConfig()`

Searches `.wazuh-settings` (`match_all`, `size=1`, source `engine` only); exactly one document must exist (zero or several → `IndexerConnectorException`). Extracts `_source.engine`, validates it is an object, and returns it as `json::Json` (for example `{ "index_raw_events": false }`, consumed by `confremote`).

## CMake Targets

| Target | Type | Alias | Links |
|---|---|---|---|
| `wIndexerConnector_iwIndexerConnector` | INTERFACE | `wIndexerConnector::iwIndexerConnector` | `base` |
| `wIndexerConnector_wIndexerConnector` | STATIC | `wIndexerConnector::wIndexerConnector` | `base`, `wIndexerConnector::iwIndexerConnector`, `indexer_connector` (all public) |
| `wIndexerConnector_mocks` | INTERFACE | `wIndexerConnector::mocks` | `GTest::gmock`, `wIndexerConnector::iwIndexerConnector` (test builds only) |
| `wIndexerConnector_utest` | Executable | — | `GTest::gtest_main`, `GTest::gmock`, `wIndexerConnector::wIndexerConnector`, `wIndexerConnector::mocks`, `base::test` (`LogCapture`); discovered tests hold the `rocks_db_lock` resource lock (test builds only) |

## Testing

- **Unit tests** (`test/src/unit/wic_test.cpp`) — `ConfigTest` (`Config::toJson()` serialisation), `WIndexerConnectorTest` (constructor validation: empty/invalid JSON, zero `maxHitsPerRequest`; `index()` graceful handling; `shutdown()` / `requestShutdown()` semantics; concurrent indexing and shutdown) and `WIndexerConnectorMockTest`, which drives every query path (policy, hashes, IOC streaming, PIT and consumer validation, remote config, readiness, shutdown during pagination) through `MockIndexerConnectorAsync`. The `_id` and deduplication cases are `IndexGeneratesDistinctIdPerCall`, `IndexPassesDocIdFormat`, `IndexIdsUniqueAcrossThreads`, `IndexDropsEventWhenIdGenerationFails`, `GetDeduplicatedEventsForwardsToBackend` and `GetDeduplicatedEventsReturnsZeroAfterShutdown` (fixture `WIndexerConnectorMockTest`), plus `IndexerConnectorAsyncAdapterTest.ForwardsIdAsSecondArgument`. The per-page retry is driven through an injected `RetryTiming` (a fake clock moved by each sleep, nothing sleeps) and a paged fake backend: `ByStatus/IocThrottleTest.ThrottledPageIsRetriedOnTheSameCursor/{S429,S502,S503,S504}` (same PIT and cursor, sizes 1000→500→250 and back to 500, one WARNING per retry), `ByStatus/IocTransportTest.TransportFailureIsRetried/{Minus1,Zero}`, `ShrunkPageThatComesBackFullIsNotTheLast`, `HashReadIsNotRetriedPerPage`, `ClientErrorIsNotRetried`, `ServerErrorIsNotRetried`, `InvalidBodyIsNotRetried`, `PermanentThrottlingGivesUpAfterFiveRetries` (exact waits 3/6/12/24/30 s and 1/2/4/8/16 s), `StopDuringTheWaitEndsTheDownload`, `StopDuringTheRealWaitReturnsQuickly` (real clock), `ShrunkPageNeverAsksForZeroHits`, `RetryWindowIsCountedFromTheLastGoodRequest`, `RetryWindowMovesWithEveryGoodPage`, `RetryWindowStartsAtTheSendOfTheConsumerCheck`, `RetryWindowDoesNotStartAtTheAnswerOfTheConsumerCheck` and `RetryWindowStartsAtTheSendOfThePitCreation`.
- **Mocks** — `MockWIndexerConnector` (`test/mocks/wiconnector/mockswindexerconnector.hpp`, namespace `wiconnector::mocks`) implements all `IWIndexerConnector` methods for downstream consumers; `MockIndexerConnectorAsync` (`mockIndexerConnectorAsync.hpp`) mocks the internal async seam.

## Consumers

| Module | Dependency | Role |
|---|---|---|
| `builder` | `wIndexerConnector::iwIndexerConnector` | Uses the connector to push indexed events via the `indexerOutput` stage builder |
| `cmsync` | `wIndexerConnector::iwIndexerConnector` | Fetches policy resources and hashes from the indexer for content synchronization |
| `iocsync` | `wIndexerConnector::iwIndexerConnector` | Reads IOC type hashes and streams IOC records for local KVDB synchronization |
| `rawevtindexer` | `wIndexerConnector::iwIndexerConnector` | Indexes raw events into the wazuh-indexer |
| `confremote` | `wIndexerConnector::iwIndexerConnector` | Retrieves remote engine configuration from `.wazuh-settings` |
| `main.cpp` | `wIndexerConnector::wIndexerConnector` | Creates the `WIndexerConnector` (only when event processing is enabled), injects it into consuming modules, exports `getQueueSize()`/`getDroppedEvents()`/`getRequeuedEvents()`/`getDeduplicatedEvents()` as metrics, and registers `requestShutdown()`/`shutdown()` on exit |
