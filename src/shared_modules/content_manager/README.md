# Content Manager

The Content Manager keeps a host's copy of indexer content in step with the Wazuh Indexer. It is a
generic library: the Vulnerability Detection module (the CVE feed) and the Engine's ruleset and IOC
syncs (`cmcontent`) all use it, each with its own change-detection strategy, its own destination
and its own token storage. A host describes what to read and where it goes; the library owns how it
is read.

## The cycle

Every topic runs the same cycle, once per scheduled or requested execution:

```
pre-flight: is the consumer "ready"? (cheap, cached)        (cost gate)
open a PIT over {data indices} ∪ {consumer status index}
  → validate the consumer is "ready" INSIDE the PIT          (consistency)
  → probe the remote change token and compare it locally     (change detection)
  → if it moved: paginate the PIT with search_after          (fetch)
  → the sink accepts pages, then promotes atomically         (delivery)
  → persist the new token after promotion; a durable page    (durability)
    persists a resume point before it
close the PIT
tell the sink how the cycle ended                            (cycleFinished)
```

Only change detection, delivery and token storage differ between topics. Fetching differs only by
*configuration* — indices, query, `_source` filter, page size, slice count.

Validating the consumer from inside the PIT rather than before opening it closes the window in
which the indexer starts rewriting content between the check and the snapshot. It has two
consequences the library handles:

- every sort on a content field carries an `unmapped_type`. The consumer status index never maps
  the field, and a shard of an index that does not map a sort field fails ("No mapping found");
  with `allow_partial_search_results=false`, which every search sends, that fails the whole search.
  On a cold start the data index has no mapping either — exactly a new manager's first feed load;
- consumer documents are excluded from results twice — query-side with a `must_not` on `_index`, and
  hit-side by dropping anything that still arrives from that index.

## Components

| Component | Responsibility |
|---|---|
| `ContentRegister` | The public handle of one topic (`contentRegister.hpp`). Owns its `TopicDriver`. |
| `TopicDriver` | One topic: validates the spec, opens the token store, holds the run slot (one cycle at a time), runs the optional driver thread and the pending request, escalates transport backoff, logs each outcome. |
| `ContentCycle` | Runs the cycle exactly once and returns a `CycleOutcome`. Never throws, never waits on a gate. |
| `ConsumerGate` | The consumer document's format (query, `_source` filter, parser) and the cached pre-flight probe, shared across topics watching the same consumer. An answer is reused for the topic's cache TTL; an `Unreachable` one (the probe itself failed, e.g. `client_closed`) for `min(TTL, 1 s)` only, so the next cycle re-probes at once while the topics of a consumer over a dead indexer still share one probe per second. |
| `PitSession` | Opens and closes the PIT; validates consumer readiness inside it with the gate's parser; scopes queries to the data indices. |
| `IChangeDetector` | `OffsetCursorDetector` (monotonic integer cursor) and `ContentHashDetector` (content hash, document- or query-probed). |
| `PitPaginator` | `search_after` pagination, optionally sliced, with sink calls serialised; halves a page that is too large for a query. No domain knowledge. |
| `FactoryContentUpdater` | Turns a validated `TopicSpec` into a `ContentCycle`. |
| `RocksDbTokenStore` | The built-in token store, one RocksDB per topic under `state.databasePath`. |
| `IContentIndexer` | The host's indexer: the four read operations the cycle needs (`contentIndexer.hpp`), with its adapter over an `indexer_client::IClient` (D1). |
| `IContentSink` | Where the content goes, and who decides it is safe to keep. Implemented by the host. |
| `IContentTokenStore` | Where the change-detection token lives, when the host keeps it. |

Operator-facing behaviour (indices, state on disk, logs, configuration) is documented in the published
reference, [docs/ref/modules/content_manager/README.md](../../../docs/ref/modules/content_manager/README.md).
This README covers the library's interface and internals.

## Usage

```cpp
// Once, before the first registration: the library logs through the host, under the host's tag.
content_manager::setLogFunction(logFunction, "wazuh-manager-modulesd:content-updater");

// The host's indexer_client Client — its one connection to the indexer (D1). Time budgets are optional.
content_manager::ContentIndexerOptions options;   // callDeadline 120 s, pageDeadline 90 s, probeDeadline 10 s
const auto indexer = content_manager::makeContentIndexer(myClient, options);
ContentRegister registration {"my.topic", spec, std::make_shared<MySink>(), indexer};

// Host-driven (no schedule.intervalSeconds): run a cycle from your own scheduler.
const auto outcome = registration.runOnce();

// Library-driven (schedule.intervalSeconds set): the driver thread runs a cycle at start and then
// on the interval; a request runs one now and answers when it ends.
registration.requestRun({/*forceFullReload=*/false},
                        [](content_manager::OnDemandResult result) { /* map result.code */ });
```

The `Client` comes from the process's `indexer_client` runtime (`RuntimeRef::client(consumer, buckets)`); a
host that only downloads content can ask for one with no buckets. `contentIndexerOptionsFor(requestTimeout,
probeTimeout)` derives budgets above the runtime's own timeouts.

| Option | Default | Bounds |
|---|---|---|
| `callDeadline` | 120 s | A whole `openPit` or `search` call. Above the client's request timeout (60 s by default), so a hung attempt can time out, mark its node and still be retried on another one inside the call. |
| `pageDeadline` | 90 s | One page, from its first attempt. |
| `probeDeadline` | 10 s | The pre-flight `searchIndex` probe, and any call made while no indexer node is usable. |

The PIT is managed by the library: a page retried after a transient failure reuses the same PIT and
cursor, and `closePit` only drops the adapter's handle — the library deletes the PIT in the
background once the last handle is released. A `keepAlive` is `<n>` plus one of
`nanos|micros|ms|s|m|h|d` and at least 1 ms; anything else throws `std::invalid_argument`. A `Client`
that is null, or whose `query()` is null (a closed one), and a `ContentIndexerOptions` deadline that is not
positive are rejected with `std::invalid_argument`.
A failure reaches the cycle as a `std::runtime_error` carrying the library's cause; so does a search
response without `hits`. A response over the client's size cap is the subclass
`content_manager::ResponseTooLargeError` (`contentIndexer.hpp`), typed by the library's
`Outcome::responseTooLarge` rather than by the reason's text. The cap depends on the call:
`openPit` asks for `PitOptions::wholeResponseCap`, so the **content pages** (`search` on a PIT) are
capped by `max_response_bytes` itself (64 MiB by default) — single CVE5 documents of the CTI feed
reach ~17 MB (`CVE-2016-10243`), over the plain query cap; the pre-flight probe (`searchIndex`)
keeps the query cap, `max_response_bytes / QUERY_DOM_FACTOR` (8 MiB). The price is memory: a page
near the cap parses into a DOM of several times its size, per slice in flight.

### Page size under the response cap

`PitPaginator` asks for `pageSize` hits per request. When a page fails with `ResponseTooLargeError`,
it asks the **same page again** — same PIT, `search_after` and slice — with half the hits, down to
one; the pages that follow keep the reduced size and double back (up to `pageSize`) after
`PageSizer::REGROW_AFTER` (4) pages in a row that fit, so one stretch of large documents does not
slow the rest of the fetch down. Each cut is a DEBUG line, `Page of '<topic>' (slice <i>/<n>) too
large for a query at <n> hits; retrying it with <m>.` (with the whole cap on content pages this
needs a page over `max_response_bytes`). Only a single document over the cap fails the
fetch, with the error it always had. The end of the data is a page shorter than the size *it asked
for*, never than `pageSize`, so a page cut down for size is not mistaken for the last one. Every
slice sizes its pages on its own; the vulnerability feed and the Engine's topics share this path.

A page the indexer keeps answering `429` (a circuit breaker, a full search queue) is handled the same
way. The adapter bounds a content read by its page deadline, not by the 15 s default of a retry
series, and reports a read that still ended on `429`s as a `ThrottledError`; the paginator asks that
page again on the same PIT with half the hits, up to `MAX_THROTTLED_RETRIES` (3) times in a row for
one page, with a WARN each time (`The indexer throttled a page of '<topic>' …`). Failing at once
would restart the download from its first page and repeat the load that caused the throttling.

### Resume point of an interrupted download

A sink that answers `PageStatus::Durable` vouches for that page **and every page it accepted before
in the session**; the library then persists a resume point, and the next cycle of a cursor topic
continues from it as an incremental fetch (`range` over the cursor, `gt` the token) instead of
starting over. Two rules make that point safe:

- **One below the token.** Pages are sorted by (cursor, `_id`) and the page token is the cursor of
  the last hit, so other documents with that same value may still be on the next page. The point
  stored is the token minus one; a download that completes stores its real final token at commit.
- **Low watermark on a sliced fetch.** Each slice reads in ascending cursor order, so everything
  below the lowest token among the slices still running has been delivered. That value (minus one)
  is the resume point; there is none until every slice has delivered a page with a token or read
  its last page. A slice that read its last page stops counting; one that failed keeps holding the mark back. The cycle that resumes is
  unsliced and fetches again what the faster slices had read past the mark, so a sink of a cursor
  topic must store documents idempotently.

A document **without the cursor field** is still delivered by a full load that was interrupted. The resumed
fetch is a `range` over the cursor, which never returns such a document, so the cursor sort asks for them
**first** (`missing: _first`): each slice delivers them before any page with a token, their pages carry no
token, and no resume point is stored until every running slice has one. When a resume point exists they are
already delivered, and durable with the page that stored it. What remains: an **incremental** fetch never
returns a document without the field, so one added to the index after a completed load is only picked up by
the next full reload. The sink's commit is the safety net there (the vulnerability feed's rejects a feed
without its global maps and forces a full reload).

After a `PageStatus::Reject` the session is dead: no page of another slice reaches the sink and no
resume point is stored.

While no indexer node is usable (at host start every node is `Down` until the first round of health
probes) a call does not fail at once: its deadline becomes `min(callDeadline, probeDeadline)` and the
library waits for a node without sending anything. The error that comes out, if none appears, is the
library's own (`Unavailable`, `Shutdown`, `ClientClosed`).

`runOnce` is bounded: every gate is single-pass, and a deferred cycle reports
`CycleOutcome::retryAfter` instead of parking the calling thread. The driver thread honours
`retryAfter` when it is non-zero — otherwise a topic whose consumer is briefly busy would wait a
whole interval, which for VD's 60-minute default means an hour with no data.

Cycles are mutually exclusive per topic, whoever asks for them. A second one gets
`CycleStatus::SkippedAlreadyRunning` — deliberately **not** `SkippedStopRequested`: a caller folding a
cycle's result into its own state has to tell "nothing ran, so I observed nothing" from "a cycle ran
and found nothing to do". `requestRun` answers `AlreadyRunning` inline in the same situation, or when
a request is already pending.

`IContentSink::cycleFinished(outcome)` is called after every cycle that ran — including one a gate
stopped before `beginSession` — inside the run slot, after the token was written. A sink that
reports status sees every result there, and nothing else can start a cycle of the topic until it
returns.

`requestRun`'s `OnDemandCode` says what a request handler answers:

| Code | Cycle status |
|---|---|
| `Completed` | `Updated`, `Unchanged` |
| `Deferred` | `SkippedConsumerNotReady`, `SkippedPreconditionUnmet` |
| `AlreadyRunning` | a cycle was running or already requested |
| `ShuttingDown` | `SkippedStopRequested`, or the registration is stopping |
| `Failed` | `FailedTransport`, `FailedSink`, `FailedConfig`, or the topic has no interval |

`requestStop()` is permanent: every later cycle returns `SkippedStopRequested`. Hosts that tear down
in two steps (stop everything, then destroy) use it; destroying a registration stops it anyway and
waits for an in-flight cycle.

### Configuration

A registration is a `content_manager::TopicSpec` (`include/contentTopicSpec.hpp`), grouped by
concern: `schedule` (the interval; none = host-driven), `source` (indices, query, source filter,
paging, slices, PIT lease), an optional `readiness` gate (the CTI consumer document; absent means
never gated), `detection` (a cursor or a content hash, each carrying only its own settings),
`fullLoad` (documents a full load requires) and `state` (the built-in token store). Defaults are the
library's; a host sets only what differs. `ContentRegister` validates the values at construction and
names the field at fault (D2).

### Example — Vulnerability Detection

```cpp
content_manager::TopicSpec spec;
spec.schedule.intervalSeconds = 3600;
spec.source.indices = {".wazuh-threatintel-vulnerabilities"};
spec.source.slices = 2;
spec.source.sourceFilter = getCve5SourceFilter();
spec.readiness = content_manager::Readiness {".wazuh-cti-consumers", "cti:catalog:consumer:vulnerabilities"};
spec.detection = content_manager::CursorDetection {"offset", "unsigned_long"}; // the type `offset` is mapped with
spec.fullLoad.requiredDocumentIds = {"FEED-GLOBAL", "OSCPE-GLOBAL", "CNA-MAPPING-GLOBAL"};
spec.state.databasePath = "queue/vd/vd_updater/rocksdb";
```

### Example — Engine ruleset sync (one topic per space)

```cpp
content_manager::TopicSpec spec; // no interval: the Engine's scheduler runs the topic
spec.source.indices = {"wazuh-threatintel-kvdbs", "wazuh-threatintel-decoders", "wazuh-threatintel-filters",
                       "wazuh-threatintel-integrations", "wazuh-threatintel-policies"};
spec.source.expandWildcards = true;
spec.source.query = nlohmann::json {{"bool", {{"filter", {{{"term", {{"space.name", "standard"}}}}}}}}};
spec.readiness = content_manager::Readiness {".wazuh-cti-consumers", "cti:catalog:consumer:ruleset"};

content_manager::HashDetection hash;
hash.probe = content_manager::QueryProbe {/* space.name = standard AND _index wildcard *policies* */};
hash.tokenPointers = {"/space/hash/sha256"};
hash.metadata = {{"enabled", "/document/enabled"},
                 {"integrations", "/document/integrations"},
                 {"root_decoder", "/document/root_decoder"}};
spec.detection = hash;
```

> The Content Manager ships a [test tool](./testtool/main.cpp) that starts an `indexer_client` runtime,
> registers one topic against a live indexer and prints the delivery contract as it happens. Hosts and
> credentials come from the command line and the environment (no keystore); it exits 0 when its requested
> cycle completes (`--help` lists the options):
> `content_manager_test_tool --hosts http://localhost:9400 --user U --password-file FILE --index <data-index>
> [--ca FILE] [--readiness-index I --readiness-id ID] [--state-dir DIR] [--full] [--timeout S]`. The password
> can also come from `CM_TESTTOOL_PASSWORD` or `--password P` (visible in `/proc/<pid>/cmdline`).

## Design decisions (D1–D4)

| ID | Decision |
|---|---|
| D1 | **The library never owns an indexer connection; every registration uses the host's.** One `indexer_client` runtime per process means one node-health view, one set of credentials, and an indexer outage reported once. |
| D2 | **Registrations are described by concern, and each change-detection strategy carries only its own settings.** The shape of `TopicSpec` rules out mixed strategies and unknown keys; what is left to validate is values. |
| D3 | **The library is dual-licensed `GPL-2.0-only OR AGPL-3.0-or-later`, and the Engine starts it only when it can use it.** Both modulesd (GPL-2.0) and the Engine (AGPL-3.0) link it. |
| D4 | **One owner per job: the library runs topics; hosts run nothing of their own around it.** Two layers (`ContentRegister` → `TopicDriver` → `ContentCycle`), no process-wide registry, a per-topic request instead of a shared lane, every outcome reaching the sink, and the host's tag on every log line. |

### D1 in detail

**Contract.** `include/contentIndexer.hpp` defines `content_manager::IContentIndexer` — the four
operations a cycle needs:

| Operation | Used for |
|---|---|
| `openPit(indices, keepAlive, expandWildcards)` | The snapshot a cycle reads from |
| `closePit(pit)` | Releasing it; never throws (a leaked PIT expires after `keepAlive`) |
| `search(pit, size, query, sort, searchAfter, source, slice)` | Every probe and every page, sliced or not |
| `searchIndex(index, size, query, source)` | The pre-flight consumer probe, outside any PIT. Returns the **hits object** (`{"total": …, "hits": [...]}`) |

An implementation **must accept concurrent calls** — slice workers and several topics use the one
instance at once — and must not hold a lock of its own across a request. `ContentRegister` takes it
as a required argument and holds the `shared_ptr` for its whole life, so the `Client` cannot be
destroyed under a running cycle whatever order the host tears down in.

**Adapter.** `include/contentIndexerAdapters.hpp` ships
`content_manager::makeContentIndexer(std::shared_ptr<indexer_client::IClient>, ContentIndexerOptions)`.
The header forward-declares `indexer_client::IClient` instead of including the client's headers, so the
C++17 public-header guard compiles with the include directories a foreign host gets. A future host uses
it or implements the interface. The adapter keeps the `Client` alive for as long as any registration
holds it, and so keeps the host's consumer name reserved. The host owes it two things:

- **Call `requestStop()` on its content registrations, then `requestClose()` on its `Client`, before it
  destroys them.** A call in flight then returns at once instead of at its deadline, and the driver logs
  the cycle it ends at debug level as stopped, not as a transport failure to retry.
- **Drop every registration before creating a new `Client` with the same consumer name.** The adapters
  and sessions hold the old `Client`, which holds the name; until they are released the new `Client` is
  rejected.

**Why sharing is safe.** A download uses only the `Client`'s query handle (`IClient::query()`: PITs and
searches), never a bucket's writer, so it takes no write quota and does not queue behind the host's
bulk writes. Requests run on the runtime's network threads and node health is the runtime's, shared by
every `Client` of the process.

**Hosts.** The Vulnerability Scanner reads the feed through its own `Client` (consumer
`vulnerability_scanner`), the one its scans write with; the Engine passes the `Client` of its
`indexer_client` runtime to every content topic.

### D2 in detail

**Shape.** Every field is optional unless marked:

| Block | Fields |
|---|---|
| `schedule` | `intervalSeconds` (absent = host-driven) |
| `source` | `indices` (required, non-empty), `expandWildcards`, `query`, `sourceFilter`, `pageSize` (100), `slices` (1), `pitKeepAlive` ("5m") |
| `readiness` | `consumerIndex`, `consumerId` (both required when present), `retrySeconds` (60), `cacheSeconds` (5). Absent = never gated |
| `detection` | `CursorDetection {field = "offset", unmappedType = "long"}` or `HashDetection {probe, tokenPointers, metadata, tiebreakField = "document.id"}`, with `probe` a `DocumentProbe {id}` or a `QueryProbe {query}` |
| `fullLoad` | `requiredDocumentIds` |
| `state` | `databasePath` (empty = host-supplied store), `resetOnRegister` |

`source.query` narrows both strategies: a full fetch runs it as is, an incremental cursor fetch runs
it AND the cursor range. The sort is implied by the strategy — cursor sorts on its field (always
with its `unmappedType`, which a cold start needs) then `_id`, hash on `_shard_doc` then `tiebreakField` (with `unmapped_type: keyword`; `_shard_doc` needs a PIT and an
OpenSearch that implements it, verified on 3.6.0 and 3.9.0 — 2.x rejects it even inside a PIT). `_shard_doc` only
identifies a document inside its own index, so `tiebreakField` must not repeat across the indices of the PIT; a
missing value counts as a value, and a `keyword` with doc values keeps the sort off the `_id` fielddata. It must
be mapped as `keyword` in every data index: mapped as `text` (a dynamic mapping without a template) it cannot be
sorted on, and every fetch and probe of the topic fails as a transport failure until the mapping is fixed. The
consumer check of every topic sorts on `_doc` alone, and only the required-documents count uses `_doc` then `_id`. `unmappedType` must be the type the cursor field is
mapped with in the content indices (`unsigned_long` for the vulnerability feed's `offset`): the search
also spans the consumer index, where the field is not mapped, and OpenSearch rejects a sort whose
field types differ across indices.

**Validated once.** `validateTopicSpec` rejects what the shape cannot rule out — empty indices, a zero
page size or slice count, a consumer index that is a pattern, a list or an exclusion (both
consumer-document defences compare against the concrete `_index`), a token pointer that is not a JSON
pointer — and names the field. Every later stage reads the typed spec.

### D3 in detail

**License.** Every file of `src/shared_modules/content_manager/` carries
`GPL-2.0-only OR AGPL-3.0-or-later`, with the notice `indexer_client` uses, and the directory ships
the same `COPYING`. `content_manager` is in `DUAL_DIRS` in `.github/scripts/spdx_scope.py`. Everything
the library includes or links is compatible with both: `utils` and `indexer_client` are dual,
nlohmann/json is MIT. `src/shared/include` (GPL-2.0 C headers) is not on its include path.

**Started only when used.** The Engine sets the library's log function only when
`analysisd.server_enable_event_processing` is on — the switch that decides whether CMSync and IocSync
exist. The standalone Engine, which runs with it off, loads `libcontent_manager.so` without using it.

**Shared, not static.** Linking a static build into the Engine was considered and dropped: it would
need a second build of the same sources with link rules that can drift, put the code twice on disk,
and split `Log::GLOBAL_LOG_FUNCTION`, which the shared library defines — while the Engine already
exchanges `nlohmann::json`, strings and `shared_ptr`s with `libindexer_client.so` across the same boundary.

### D4 in detail

**Layers.** `ContentRegister` owns a `TopicDriver`, which owns a `ContentCycle`. There is no
process-wide registry: a registration is reached through its handle, and topic names only label log
lines and sink calls.

**Running a topic.** A topic with `schedule.intervalSeconds` gets a driver thread: a cycle at start,
then one per wake-up — the timer (`retryAfter`, or the interval), or a request. `requestRun` never
blocks; it is answered inline when it cannot be queued (a cycle running or already requested, a
stopping topic, a topic without an interval) and on the driver thread otherwise. A topic without an
interval is the host's to run with `runOnce`, from its own scheduler. Both paths share the one run
slot.

**Forced reloads.** `RunRequest::forceFullReload` plans with an empty token and clears the stored one
only once the sink has accepted the full session. A forced request that a gate stops — consumer busy,
required documents missing, an unreachable indexer — leaves the stored token, and with it the host's
reported offset, unchanged.

**Every outcome reaches the sink.** `cycleFinished` is how a host learns about deferrals and
transport failures that never reached `beginSession`, and it runs inside the run slot, so its state
always belongs to the cycle it follows.

**Logging.** `content_manager::setLogFunction(fn, tag)` installs the host's sink and the tag every
library line carries, so each daemon's content downloads appear under that daemon.

**What a host writes.** A sink, optionally a token store, a `TopicSpec`, a `setLogFunction` call, and
either `runOnce` from its own scheduler or an interval plus `requestRun` for on-demand updates.

## Verification

Automated, and run by CI:

| Suite | Covers |
|---|---|
| `content_manager_utest` | Every component through `IContentIndexer`: the full `CycleStatus` matrix, which paths write the token, `retryAfter` per status, slicing, the consumer gate and its cache, the driver (thread, requests, codes, backoff, run slot), spec validation, the token store. |
| `content_manager_ctest` | Whole registrations through the public API against a scripted indexer: the consumer-flip race, forced reloads, requested runs, destruction waiting for a cycle. |
| `ContentIndexerClientAdapter*` (in `content_manager_utest`) | The `IClient` adapter against a real `indexer_client` runtime and the fake indexer of `indexer_client`'s tests: PIT lifecycle and slices, bounded wait without a usable node (`NoUsableNodeBoundedByProbe`, `FirstCallWaitsForFirstProbe`), `requestClose()` waking a held search, a closed `Client`, releasing the consumer name. `ContentIndexerClientAdapterReal.SlicesCoverOnce` runs against a real OpenSearch when `INDEXER_URL` is set; `ContentIndexerClientAdapterReal.LargeDocumentFromARealCatalog` (read only, also `CM_REAL_DOC_ID`, optional `INDEXER_USER`/`INDEXER_PASSWORD`/`INDEXER_CA`/`CM_REAL_INDEX`) reads one document over the query cap from a real catalog through a content page, and checks a plain query still refuses it. `ContentPagesTakeTheWholeResponseCap` is the same on the fake. |
| `ContentCycleOnClientAdapter*` (in `content_manager_utest`) | `PitSession` → `PitPaginator` → `ContentCycle` over that adapter: full download, abort midway, restart from the token, resume after an expired PIT, pages over the response cap halved (`TooLargePagesAreHalved`). |
| `content_manager_public_abi_c17` | The public headers alone, under C++17, with only the include directories a foreign host gets. Fails on a C++20 construct in a public header, and on a private header leaking into `include/`. |

Two properties are asserted here rather than left to an integration run, because both would otherwise
surface only in production:

- **A deferred cycle comes back on `retryAfter`, not on the interval.** Driven with VD's real
  3600-second interval and a busy consumer, the driver retries within seconds.
- **A deferred request is not reported as completed.** A request whose cycle the consumer gate
  stops answers `Deferred`, so a handler cannot answer "ok" for a download that did not happen.

### Against a live cluster

`ContentIndexerClientAdapterReal.SlicesCoverOnce` runs the adapter against a real OpenSearch: it is
gated by the `INDEXER_URL` environment variable and skipped without it. It checks that two slices over
one PIT return every document once, and that the PIT is created and deleted once.

The query contract — the sort surviving the consumer index joining the PIT, and slicing over that
PIT neither losing nor duplicating documents — is automated in
[`testtool/integration`](./testtool/integration/). It needs a cluster but **not** a build: both are
pure query-shape questions issued straight at the REST API.

```bash
cd testtool/integration
docker compose -f docker-compose.yml up -d && ./query_contract_test.py
```

The [test tool](./testtool/main.cpp) runs a whole registration over the `IClient` adapter against the same
cluster (a full download through `indexer_client`); the commands are in the integration README.

What remains manual is **end-to-end promotion** for each consumer, which needs the built binaries: a
vulnerability feed cold start, a full load with a concurrent consumer update, an Engine ruleset sync
with a mid-download consumer flip, an IOC sync with one type changing, on-demand under a running
update, and a graceful shutdown mid-download for each. The table in
[`testtool/integration/README.md`](./testtool/integration/README.md) says what must hold for each.
