# indexer_connector — the manager's client of the Wazuh Indexer

Manager-only C++20 shared library (`libindexer_connector.so`) through which the C++ side of the manager
writes to and reads from the Wazuh Indexer over HTTP: bulk writes, by-query deletes and updates, searches and
points in time, behind a health monitor and a round-robin host selector. It is a library, not a daemon: it
runs inside the process that links it, with that process's threads, working directory and log sink.

Three layers document it, each with its own job:

- this README: why the code is built the way it is, and what a consumer must obey;
- the operator pages [docs/ref/modules/indexer_connector/README.md](../../../docs/ref/modules/indexer_connector/README.md)
  and [configuration.md](../../../docs/ref/modules/indexer_connector/configuration.md): the `indexer` section,
  the credentials, every log line, and the full per-status behaviour tables. They are the single copy of those
  facts; the requirements below point at them instead of repeating them;
- the test tool's own reference, [testtool/README.md](testtool/README.md).

What it deliberately is not: it does not read `wazuh-manager.conf` (each consumer builds the JSON it passes),
it does not provision or rotate credentials (the [keystore](../keystore/README.md) holds them, the credential
resolver writes them), it creates no index, template or data stream, and it persists nothing: every buffer and
queue is memory.

## Consumers

| Consumer | Process | Classes used | Built in |
|---|---|---|---|
| Vulnerability scanner | `wazuh-manager-modulesd` | `IndexerSession`, `IndexerConnectorSync` | [vulnerabilityScannerFacade.cpp](../../wazuh_modules/vulnerability_scanner/src/vulnerabilityScannerFacade.cpp) |
| Inventory sync server | `wazuh-manager-modulesd` | `IndexerSession`, `IndexerConnectorSync`, `IndexerConnectorAsync` (behind its own adapter interfaces) | [indexer/](../../wazuh_modules/inventory_sync_server/src/indexer/) ([README](../../wazuh_modules/inventory_sync_server/README.md)) |
| Content manager | `wazuh-manager-modulesd` | `IndexerConnectorSync` (searches and points in time) | [indexerConnectorSearchClient.hpp](../content_manager/src/components/indexerConnectorSearchClient.hpp) |
| Engine (`wiconnector`) | `wazuh-manager-analysisd` | `IndexerConnectorAsync` | [windexerconnector.cpp](../../engine/source/wiconnector/src/windexerconnector.cpp) ([README](../../engine/source/wiconnector/README.md)) |
| `indexer_connector_tool` | developer tool, not installed | both connectors | [testtool/](testtool/) |

The Python framework does not use this library; it has its own Indexer client and reaches the same credentials
through the [keystore server](../../wazuh_modules/keystore_server/README.md).

## Public interface

One installed header, [include/indexerConnector.hpp](include/indexerConnector.hpp). Everything else under
[src/](src/) is private.

| Type | Role |
|---|---|
| `IndexerConnectorSync` | Stages bulk operations and by-query deletes in memory and sends them when the caller flushes, when staging passes `max_bulk_size`, or from an optional timer thread. Also the synchronous reads: `executeSearchQuery()`, `executeSearchQueryWithPagination()`, `createPointInTime()`/`search()`/`deletePointInTime()`, plus `executeUpdateByQuery()` and `refresh()` |
| `IndexerConnectorAsync` | Queues operations (`index()`, `indexDataStream()`, `deleteById()`) for a background dispatch thread; fire-and-forget, observed through `getQueueSize()`, `getDroppedEvents()`, `getRequeuedEvents()`, `getDeduplicatedEvents()`. Also point-in-time and plain searches |
| `IndexerSession` | One health monitor and one resolved set of transport settings, to be shared by several connectors of a process |
| `PointInTime` | Value holding a PIT id, its creation time and keep-alive |
| `IndexerConnectorException` | The failure type of every operation, with a `Category` (`Other`, `DocumentRejected`, `RetryExhausted`, `ConflictsExhausted`) and `statusCode()` |
| `LoggingContext` | Caller name plus log callback; the tag becomes `<caller>(indexer-connector)` |
| `IndexerBulkRequestStats`, `UnchangedDocument` | `_bulk` request counters of a sync connector; what a versioned write does with an unchanged document |

The configuration is a JSON object. `hosts` is required; `ssl.certificate_authorities`, `ssl.certificate` and
`ssl.key` are optional. The tunables are read by the constructors and fall back to the template defaults when
absent or of another type:

| Key | Read by | Default |
|---|---|---|
| `monitoring_interval_seconds` | whoever builds the monitor (a session, or a connector built without one); minimum 1 | 10 |
| `request_timeout_seconds` | both connectors; 0 disables the bound | 60 |
| `max_retry_delay_seconds` | both connectors; not below the 1 s base delay | 15 |
| `flush_interval_seconds` | both connectors; 0 on the sync connector starts no timer thread | 20 |
| `max_bulk_size` | sync | 10 MiB |
| `max_retry_attempts`, `max_retry_duration_seconds` | sync; 0 disables that bound | 5, 15 |
| `bulk_max_bytes` | async | 4 MiB |
| `max_queue_bytes` | async; 0 is unlimited | 0 |
| `logger_queue_size`, `logger_threads` | async; 0 falls back to the default | 8, 1 |

Which internal option of each consumer feeds which key is documented on the consumer's own pages (linked from
[configuration.md](../../../docs/ref/modules/indexer_connector/configuration.md#internal-options)).

## Requirements

### Functional

| # | Requirement | Where |
|---|---|---|
| RF-1 | Construction validates synchronously and throws `IndexerConnectorException`: `hosts` present and not empty (checked first), a single configured CA file exists, the keystore holds a user and a password, the tunables are in range. An unreachable host does not fail construction | constructors in [indexerConnectorSyncImpl.hpp](src/indexerConnectorSyncImpl.hpp), [indexerConnectorAsyncImpl.hpp](src/indexerConnectorAsyncImpl.hpp), [indexerSession.cpp](src/indexerSession.cpp) |
| RF-2 | Every request authenticates with HTTP basic authentication, with the `username` and `password` of the keystore's `indexer` column family. There is no built-in credential | [indexerTransport.cpp](src/indexerTransport.cpp) |
| RF-3 | TLS trust: one configured CA is used as is, several are merged into `tmp/root-ca-merged.pem`, and with none and an `https` host the operating system's bundle is named explicitly; when the system has none, construction fails. A configured client pair is presented | [indexerTransport.cpp](src/indexerTransport.cpp) |
| RF-4 | A monitor thread probes `GET /_cluster/health/wazuh-*,.wazuh-*` on every host at construction and then every interval, and classifies each host `Available` (green or yellow), `Throttled` (the probe was answered 429) or `Down` (anything else). State changes are logged once, on the edge | [monitoring.hpp](src/monitoring.hpp) |
| RF-5 | Host selection is round-robin over `Available` hosts, falls back to `Throttled` ones only when none is available, and throws `No available server` when all are down. `isAvailable()` and `hasAvailableServer()` inspect without moving the cursor | [serverSelector.hpp](src/serverSelector.hpp) |
| RF-6 | An `IndexerSession` lets several connectors share one monitor thread, one startup probe round and one resolved set of transport settings; a connector whose `hosts` differ from the session's is refused at construction | [indexerSession.hpp](src/indexerSession.hpp) |
| RF-7 | Sync staging: `bulkIndex()`, `bulkDelete()` and `deleteByQuery()` accumulate in memory; staged data is sent by `flush()`, by a staging call that would pass `max_bulk_size`, or by the timer thread. By-query deletes are sent before the bulk | `processBulk()` in [indexerConnectorSyncImpl.hpp](src/indexerConnectorSyncImpl.hpp) |
| RF-8 | A versioned `bulkIndex()` is a scripted upsert guarded by the stored `state.document_version` (not OpenSearch's `_version`), with `retry_on_conflict`; `UnchangedDocument::Skip` adds a no-op for an identical document | `VERSION_GUARD_SCRIPT`, `SKIP_UNCHANGED_SCRIPT` in [indexerConnectorSyncImpl.hpp](src/indexerConnectorSyncImpl.hpp) |
| RF-9 | A sync `_bulk` answer is validated item by item: a 200 without `errors`, an unparsable body or a rejected item fails the flush. A delete of an absent document counts as done. Notify callbacks registered with `registerNotify()` run only after a confirmed write, outside the internal mutex; `trackStored()`/`takeStored()` report the ids a bulk confirmed even when the flush failed | `validateBulkResponse()` in [indexerConnectorSyncImpl.hpp](src/indexerConnectorSyncImpl.hpp) |
| RF-10 | Sync retry rules per status, within a budget of attempts and wall-clock time: 429, no HTTP answer and 502/503/504 are retried; 413 splits the batch; a request-level 409, a 500 and any other status drop the batch and throw. A spent budget throws `Category::RetryExhausted` | see [Retry rules](#retry-rules-per-status) |
| RF-11 | By-query operations fail closed: a 200 whose body reports `failures`, cannot be parsed, or (update) lacks its counters fails the call; `version_conflicts` are retried on a separate allowance and then fail under `Category::ConflictsExhausted`. `_delete_by_query` tolerates a 404; a search or an update does not | `processBulk()`, `executeUpdateByQuery()` in [indexerConnectorSyncImpl.hpp](src/indexerConnectorSyncImpl.hpp) |
| RF-12 | Reads refuse partial answers: every PIT creation carries `allow_partial_pit_creation=false` and every search, with or without a PIT, on both connectors, carries `allow_partial_search_results=false`. A failed read keeps the indexer's status in `statusCode()` | the `url +=` lines of both `*Impl.hpp` files |
| RF-13 | Async queue: FIFO, bounded in bytes (`max_queue_bytes`), dispatched in batches of up to `bulk_max_bytes` (at least one item) when the threshold is reached or every `flush_interval_seconds`. A failed batch goes back to the front. Overflow, discards and what a stop leaves queued are counted in `getDroppedEvents()` | [indexerBulkQueue.hpp](src/indexerBulkQueue.hpp) |
| RF-14 | Async retry rules per status: no HTTP answer, 429, a request-level 409 and 502/503/504 are resent without an attempt limit; 413 halves the bulk threshold; a 500 is sent at most 10 consecutive times; any other status discards and counts the batch | see [Retry rules](#retry-rules-per-status) |
| RF-15 | An async 2xx `_bulk` answer that reports errors is classified per item: an item rejected with a `cluster_block_exception` or a per-item 429 is requeued at the front in its original order; a `create` answered 409 `version_conflict_engine_exception` counts as already applied (`getDeduplicatedEvents()`); any other item error is logged and never resent | `classifyBulkItems()`, `isAppliedCreateConflict()` in [indexerConnectorAsyncImpl.hpp](src/indexerConnectorAsyncImpl.hpp) |
| RF-16 | Answers are bounded before they are used: a size limit per request kind (1 MiB control, 64 MiB `_bulk`, 128 MiB `_search`), a nesting depth checked on the raw text before a DOM exists, no redirection followed, and indexer text made one bounded line before it reaches a log or an exception | [indexerResponse.hpp](src/indexerResponse.hpp) |
| RF-17 | An index name that reaches a URL or a request body must match `[a-zA-Z0-9._*-]` and not be empty; anything else throws before any request | [safeIndexName.hpp](src/safeIndexName.hpp) |

### Non-functional

| # | Requirement | Where |
|---|---|---|
| RNF-1 | Manager only: registered in the `if(NOT IS_AGENT)` branch of [src/CMakeLists.txt](../../CMakeLists.txt). `SHARED`, C++20, installed as `lib/libindexer_connector.so` and resolved by its consumers through `$ORIGIN/../lib` | [CMakeLists.txt](CMakeLists.txt) |
| RNF-2 | The public header names neither the HTTP client nor the monitor: both connectors and the session are pimpl facades, and `IndexerSessionData` stays in `src/` so that no consumer translation unit pulls in libcurl | [indexerSession.hpp](src/indexerSession.hpp) |
| RNF-3 | Availability reads are wait-free and no lock is held across an HTTP call: host state is an atomic per host in a map whose structure is frozen once the monitor's constructor returns | [monitoring.hpp](src/monitoring.hpp) |
| RNF-4 | A request that was accepted and never answered is bounded by `request_timeout_seconds`; a health probe by 5 s per host | `m_requestTimeoutMs` in both `*Impl.hpp`; `HEALTH_CHECK_TIMEOUT_MS` |
| RNF-5 | A stop never waits for the indexer: the sync destructor wakes a sleeping retry before it takes the staging mutex, the monitor's stop flag is set without a lock, and the async queue discards what is left instead of sending it | destructors in [indexerConnectorSyncImpl.hpp](src/indexerConnectorSyncImpl.hpp), [monitoring.hpp](src/monitoring.hpp), `dispatch()` in [indexerBulkQueue.hpp](src/indexerBulkQueue.hpp) |
| RNF-6 | The log lines about queued events count them and never quote one | [indexerBulkQueue.hpp](src/indexerBulkQueue.hpp) |

## Consumer contract

Each rule below yields working code when ignored, and breaks an invariant.

1. **Credentials are read once per process.** `buildSecureCommunication()` keeps the user and password in
   function-local statics behind one mutex, in a single translation unit, so every connector and session of a
   process shares one keystore read. Nothing re-reads them: rotating the credentials means restarting every
   process that links the library. Whatever the first read returned is cached, an empty value included, so a
   process that found no credentials keeps failing every construction until it is restarted. A session-built
   connector performs no read at all; it copies the session's settings.
2. **A write is idempotent only with a per-write `_id`.** Resends happen without the caller knowing (a timeout,
   a 502/504 whose request may have been applied, a requeue). With an `_id` a resent `index` or `delete`
   repeats itself and a resent data-stream `create` comes back as a per-item 409, counted as deduplicated.
   `indexDataStream(index, data)` and a `bulkIndex()` with an empty id have no such protection and can be
   indexed twice. An async data-stream id is limited to 512 bytes and must be valid UTF-8.
3. **A read is complete or it throws** (RF-12). A caller must treat an exception from a paginated walk as an
   incomplete walk: `onResponse` has already run for the earlier pages. A 404 keeps meaning a missing index.
4. **The sync staging calls do not lock.** `bulkIndex()`, `bulkDelete()`, `deleteByQuery()`,
   `registerNotify()` and `trackStored()` must run under `scopeLock()`. `flush()`, `takeStored()` and
   `invokePendingCallbacks()` take the same non-recursive mutex themselves, so they must be called after the
   lock is released. The searches, the point-in-time calls, `executeUpdateByQuery()` and `refresh()` do not use
   that mutex.
5. **A failed flush in front of its caller leaves nothing staged**, bulk data and by-query deletes alike: the
   caller re-stages. A failed timer flush has nobody to tell; set `flush_interval_seconds` to 0 when the caller
   must answer for every flush.
6. **A session's connectors use the session's `hosts`**, in the same order: the list is compared with `!=`
   at construction. `monitoring_interval_seconds`, `ssl.*` and the credentials of a session-built connector
   come from the session. Nothing retains the session; it may be destroyed once the connectors exist.
7. **The log callback is per shared object and assigned once.** `Log::assignLogFunction()` keeps the first
   callback it is given, and this library's `Log::GLOBAL_LOG_FUNCTION` is the one the statically linked
   keystore archive defines. Every connector in a process therefore logs through the callback of the first
   one constructed; later callbacks are ignored. The tag is per connector.
8. **The process's working directory must be the manager home.** `queue/keystore` and `tmp/root-ca-merged.pem`
   are relative paths.
9. **`refresh()` reports nothing.** A failed refresh is a warning in the log, not an exception.

### Retry rules per status

The complete tables, with the log line of every case, are in
[Retry and backoff behavior](../../../docs/ref/modules/indexer_connector/README.md#retry-and-backoff-behavior);
this is the map from each rule to its code. Both connectors use `IndexerExponentialBackoff`
([exponentialBackoff.hpp](src/exponentialBackoff.hpp)): base 1 s, doubling to `max_retry_delay_seconds`, each
delay drawn at random so that connectors that failed together do not retry together.

| Answer to `_bulk` | Sync (`onError` in `processBulk()`, `processBulkChunk()`) | Async (`onError` in the queue processor) |
|---|---|---|
| no HTTP answer (status ≤ 0) | retried within the budget | resent, no attempt limit |
| 429 | retried within the budget | resent, no attempt limit |
| 502, 503, 504 | retried within the budget | resent, no attempt limit |
| 413 | split and resent on the same budget; a single operation that is still too large throws | bulk threshold halved and resent; below 4096 bytes the batch is dropped |
| 409 at the request level | batch dropped, throws | resent |
| 500 | batch dropped, throws | resent; the 10th consecutive 500 discards the batch |
| anything else, a redirection included | batch dropped, throws | discarded and counted |
| answer over the size limit | retried within the budget (it arrives as a transport failure) | not resent: the indexer did process the bulk |

`executeSearchQuery()` and `executeUpdateByQuery()` retry what a sync `_bulk` retries. A PIT search on the
sync connector retries only a 429. `deleteByQuery` retries only a 429 on the budget, plus version conflicts on
their own allowance. The async searches and point-in-time calls are not retried.

## Design decisions

| # | Decision | Reason given in the code |
|---|---|---|
| D1 | The transport settings are built by one function in its own translation unit (`buildSecureCommunication()`), shared by both connectors and the session | The block was duplicated between the two implementation headers, so identical validation was kept by hand. In one translation unit the credential mutex and cache are unique process-wide, and `queue/keystore` is opened once per process instead of once per connector class |
| D2 | No fallback credential: an empty user or password throws | A credential every installation shares turned a missing key into an authentication attempt with a known password. The credential resolver refuses the start while the key is unresolved, so an empty read means the keystore was emptied behind a running manager |
| D3 | With no CA configured and an `https` host, the system bundle is passed explicitly, and its absence is an error | Left to itself the HTTP client looks for a bundle and, finding none, sends the credentials over a connection whose peer it does not verify. The same rule is applied at validation time by `needsSystemCaBundle()` in [semantics.cpp](../manager_config/src/semantics.cpp); the two copies are kept identical by hand |
| D4 | `hosts` is checked before anything else | It is the cheapest check and the most common to fail, and a configuration without hosts then never opens the keystore |
| D5 | `IndexerSession` shares the monitor and the transport settings, not the round-robin cursor | Without a session every connector runs its own startup round of probes (5 s timeout per host) and its own monitor thread. The cursor stays private because the wrap-around detection in `getNext()` is value-based and can miss its starting index when several threads advance one cursor |
| D6 | Host state is published once per probe into atomics; the monitor's mutex guards only its interval wait | The monitor used to hold one mutex for a whole round, and `isAvailable()` took it: every bulk, search and PIT of every consumer queued behind up to 5 s per unreachable host. Publishing a pessimistic value first and the real one later would make a healthy host read as unavailable for the length of its own probe |
| D7 | The probe asks about `wazuh-*,.wazuh-*` only; the pattern is a constant and every element is a wildcard | A whole-cluster probe let one unassigned primary in an unrelated index stop all of the manager's traffic. A configurable pattern that matched nothing would answer green forever; a concrete name that does not exist yet makes the indexer wait and answer red. Two unit tests pin the string and the wildcard rule |
| D8 | A probe answered 429 leaves the host in rotation as `Throttled` | The node is alive and shedding load; requests sent to it back off on their own 429s |
| D9 | The heap-sizing warning needs three consecutive probes answering a `PERMANENT` circuit breaker | One such answer can be a trip on garbage the next collection frees |
| D10 | Availability probes do not advance the cursor | A probe that consumed a host would make the next real request skip it and bias the distribution |
| D11 | Every sync retry loop has a budget, and the chunks of a 413 split draw from their flush's budget | Without one, a persistent 429 or an unreachable indexer blocks the flushing thread long after the caller's response window closed; a split must not multiply what a flush may spend |
| D12 | A by-query version conflict has its own allowance: three attempts from a 3 s base | The conflict clears after one index refresh, so it must not spend the budget a later 429 needs. The base is 3 s because the second delay is drawn from `[base, 2*base]` and the cumulative wait has to clear the longest refresh interval of the state indices on every draw |
| D13 | A failed flush drops what was staged when a caller ran it, and keeps it when the timer ran it | Kept after a caller's failure, the operations would be sent by a later flush whose result then depends on operations it did not stage, or a query would run again after the retry already succeeded. Dropped after a timer failure, their owner would flush an empty buffer and read it as stored |
| D14 | No success callback throws; a verdict is recorded and thrown after `post()` returns | The HTTP client reports an exception from a success callback as a transport failure, which the error path would retry: resending a batch the indexer already processed |
| D15 | The async connector classifies a bulk answer on the dispatch thread, before the next batch is taken, and requeues only items the indexer did not write | Requeued items must be at the front before newer data is sent; an item that was written, resent without an `_id`, would be duplicated |
| D16 | Async resends 502/503/504 without a limit and a 500 at most 10 times | The first three say the indexer cannot be reached or cannot take writes now, like a refused connection. A 500 may be caused by the batch itself, and resent forever it would hold the head of the queue |
| D17 | The async backoff is reset only by `reportHealthyResponse()`, and each send attempt carries a sequence number | "Nothing pending" may only mean the last answer is not classified yet; a stale, out-of-order classification must not win |
| D18 | The head of a bulk answer is scanned for `"errors":false` before any parse | The happy path then never parks a copy of the payload and the answer in the logger queue, the main driver of resident memory under sustained load |
| D19 | On stop the async queue discards what it holds, counted and logged, instead of sending it | A send during shutdown could block it for as long as the indexer is unreachable |
| D20 | The nesting depth of an answer is checked on the raw text | The parser is iterative, but copying or serialising the resulting DOM recurses once per level, and the callers do both |
| D21 | An answer over the size limit is not resent by the async `_bulk` | The transfer is aborted, so it surfaces as a transport failure, but the request did reach the indexer and may have been applied |

## Threading and lifetime

| Thread | Owner | Notes |
|---|---|---|
| monitor | `TMonitoring`, one per session or per session-less connector | Shared by `shared_ptr`: it lives until the last connector using it is destroyed. The first probe round runs synchronously in the constructor, on the caller's thread |
| timer flush | `IndexerConnectorSync`, absent when `flush_interval_seconds` is 0 | Holds the staging mutex for the whole flush, its retry sleeps included: `scopeLock()` waits for it |
| dispatch | `IndexerBulkQueue`, one per `IndexerConnectorAsync` | Runs the processor and both HTTP callbacks; the per-window log state and the 500 counter are touched only here and need no lock |
| error logger | `IndexerConnectorAsync`, `logger_threads` threads | Only writes the per-document lines of non-retried item errors; its queue is bounded, and a full queue loses log lines, never data |

Every blocking call of the sync connector runs on the caller's thread and can last for the retry budget plus
one request timeout. Destroying a connector joins its threads: the sync destructor sets the stop flag, wakes
the retry wait, then the timer; the async destructor stops the queue, which discards and counts what is left.

## Layout

| File | Responsibility |
|---|---|
| [include/indexerConnector.hpp](include/indexerConnector.hpp) | The whole public contract. Read this first |
| [src/indexerConnectorSync.cpp](src/indexerConnectorSync.cpp), [src/indexerConnectorAsync.cpp](src/indexerConnectorAsync.cpp) | The pimpl facades: they instantiate the templates below with the real HTTP client and selector |
| [src/indexerConnectorSyncImpl.hpp](src/indexerConnectorSyncImpl.hpp) | Sync implementation, templated on selector and HTTP client so the unit tests inject mocks |
| [src/indexerConnectorAsyncImpl.hpp](src/indexerConnectorAsyncImpl.hpp) | Async implementation, same templating |
| [src/indexerBulkQueue.hpp](src/indexerBulkQueue.hpp) | The async queue and its dispatch thread |
| [src/indexerSession.hpp](src/indexerSession.hpp), [src/indexerSession.cpp](src/indexerSession.cpp) | The shared session and the host-list check |
| [src/indexerTransport.hpp](src/indexerTransport.hpp), [src/indexerTransport.cpp](src/indexerTransport.cpp) | TLS material and the credential cache |
| [src/monitoring.hpp](src/monitoring.hpp), [src/serverSelector.hpp](src/serverSelector.hpp) | Health monitor and host selector (over [roundRobinSelector.hpp](../utils/roundRobinSelector.hpp)) |
| [src/exponentialBackoff.hpp](src/exponentialBackoff.hpp) | `IndexerExponentialBackoff` and `IndexerRetryBudget` |
| [src/indexerResponse.hpp](src/indexerResponse.hpp), [src/safeIndexName.hpp](src/safeIndexName.hpp) | Limits on answers; the index-name allowlist |

The HTTP client is the `http-request` submodule under `src/shared_modules/`; the library links its
`urlrequest` target privately, together with `keystore`, `rocksdb`, `simdjson` and `wazuhext`.

## Tests

| Suite | What it is | CI lane |
|---|---|---|
| `indexer_connector_utest` ([tests/unit/](tests/unit/)) | GoogleTest and GoogleMock over the implementation templates, with a mocked HTTP client and selector: both connectors, the queue, the backoff, the monitor, the selector, the answer limits and the shared session. It compiles `src/indexerTransport.cpp` in, instead of linking the library, so the credential cache stays unique in the binary | [5_testunit_indexerconnector.yml](../../../.github/workflows/5_testunit_indexerconnector.yml): a coverage job and an ASAN job |
| `indexer_connector_ctests` ([tests/component/](tests/component/)) | The built library against an in-process fake indexer ([fakeIndexer.hpp](tests/component/fakeIndexer.hpp)): construction, sessions and their probe count, bulk round trips, the health probe's limits | [5_testcomponent_indexer-connector.yml](../../../.github/workflows/5_testcomponent_indexer-connector.yml): a plain leg (named `valgrind`, which it does not run) and an ASAN leg, no skipped test allowed |
| [qa/test_efficacy_log.py](qa/test_efficacy_log.py) | pytest driving `indexer_connector_tool` against a real OpenSearch container: sync and async pushes, a 413 split, rejected documents, a missing index, an outage | [5_testintegration_indexer-connector.yml](../../../.github/workflows/5_testintegration_indexer-connector.yml) |

The ctest label of each suite is its target name. From `src/`, in a tree configured with `UNIT_TEST=ON`:

```bash
cmake --build build -j --target indexer_connector_utest indexer_connector_ctests
ctest --test-dir build -L indexer_connector_utest
ctest --test-dir build -L indexer_connector_ctests
```

Both suites read the credentials from a keystore under the working directory. The consumers carry their own
tests of the connector's contract behind their adapter interfaces.

## Known limitations

- The credential cache never expires and has no invalidation (consumer contract 1).
- The async queue is memory only: a stop discards it, counted and logged; a kill loses it silently.
- Deduplication rests on the indexer answering a resent `create` with a per-item 409; the operator page
  records, as an accepted limit, that a resend crossing a rollover of the data stream can still duplicate.
- The async connector judges each item on its own: when one batch holds several operations on the same
  document and an earlier one is requeued, it is applied after the later one.
- With `max_queue_bytes` 0 the async queue grows without bound for as long as the indexer refuses writes.
- The indexer's `Retry-After` header is not honoured: the transport hands the connector only the status and
  the body of a failed request.
- `deleteByQuery` and the searches see only documents that are already searchable; the connector does not
  refresh on the caller's behalf.
- Several CA files are merged into one fixed path, `tmp/root-ca-merged.pem`, shared by every process whose
  working directory is the manager home.
- The system-bundle rule exists twice (D3) and no test ties the two copies.

The operator-facing statement of these limits, with their log lines and counters, is in
[docs/ref/modules/indexer_connector/README.md](../../../docs/ref/modules/indexer_connector/README.md).
