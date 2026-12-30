# cmcontent

## Overview

`cmcontent` is what is Engine-specific about downloading content from the wazuh-indexer through the
shared content manager (`src/shared_modules/content_manager`). The library owns how content is read —
the Point-in-Time, pagination, consumer readiness, change detection, the token rules. This module
owns:

1. **Topic specs** — what each ruleset space and each IOC type looks like as a content topic.
2. **Sinks** — how the downloaded documents become Engine state, and when they are safe to keep.
3. **The topic seam** — the interface the sync services drive a topic through, and the retry policy
   they share.

When topics run and what their outcome means for the reported status belongs to the sync services,
[`cmsync`](../cmsync/README.md) and [`iocsync`](../iocsync/README.md).

## Architecture

```
  ┌─────────┐                 ┌──────────┐
  │ cmsync  │                 │ iocsync  │
  └────┬────┘                 └────┬─────┘
       │ one topic per space       │ one topic per IOC type
       ▼                           ▼
  ┌──────────────────────────────────────────┐
  │              cmcontent                    │
  │  registration     topic names + specs     │
  │  contentTopic     IContentTopic, retries  │
  │  rulesetSink      namespace + route       │
  │  iocTypeSink      staging KVDB + swap     │
  │  engineTokenStore token over owner state  │
  └──────────────────┬───────────────────────┘
                     │ IContentSink / IContentTokenStore
                     ▼
  ┌──────────────────────────────────────────┐
  │   content_manager (shared .so)            │
  └──────────────────┬───────────────────────┘
                     ▼
              wazuh-indexer
```

## Components

### `registration.hpp` — what a topic is

`rulesetSpec()` and `iocSpec()` build the `content_manager::TopicSpec` of a topic. Both use hash
change detection, no interval (the Engine's scheduler runs each topic) and no `databasePath` (the
token lives in Engine state, see below).

Topic names are `content.ruleset.<space>` and `content.ioc.<type>` — one topic per space and per
type, because the hash, the promotion and the status are all per space and per type.

- **The ruleset hash probe selects the policies index with a wildcard on `_index`.** Its PIT spans
  every resource alias with wildcard expansion, so `_index` reports the concrete, suffixed backing
  index and an exact match would miss it. No document field can stand in for it: `enabled` is
  required on decoders and filters as well as on the policy. The wildcard (`*policies*`) is the
  rule the sink classifies hits by, so the two agree on which document is the policy.
- **The `custom` space has no consumer gate.** No CTI consumer writes it, so a CTI re-index of the
  standard content says nothing about whether its documents are complete.
- **The IOC hash probe accepts two manifest shapes**, the nested `type_hashes` one and a flat one.
  The first pointer that resolves wins.
- The page size is capped at `MAX_PAGE_SIZE` (1000) whatever the configuration asks for.

### `contentTopic.hpp` — the seam

**`IContentTopic` + `TopicFactory`.** `ContentRegister` is concrete and talks to an indexer; the
sync services hold an `IContentTopic` instead, built by a `TopicFactory`, so their orchestration —
which outcome makes a space FAILED, when a missing database forces a full reload — is unit-tested
against a scripted topic (`cmcontent::mocks::FakeTopicRegistry`). `defaultTopicFactory(indexer)`
builds real registrations over the Engine's content indexer.

**`runWithRetries`.** Runs a topic and retries `FailedTransport` and `FailedSink` up to
`RetryPolicy::maxAttempts`, `waitSeconds` apart, stopping early on shutdown. A deferral, a
configuration failure or a stop returns at once: retrying cannot change it within one run.

**Which indexer the topics read through.** The topics read through `content_manager::makeContentIndexer` over the Engine's
`indexer_client` `Client` `analysisd`, the same connection as the event writes
(see [`wiconnector`](../wiconnector/README.md)). The Engine builds the options with `contentIndexerOptionsFor(requestTimeout, probeTimeout)` from the runtime's
`request_timeout_ms` and `probe_timeout_ms`: the call and page deadlines are above the former, the first-probe wait above the latter, never below the library's defaults.
It sets `failFastWithoutNode`: once every node has been probed and none is usable, a content call fails at once with the library's cause
instead of waiting `probeDeadline`; before the first probe round the wait stays. Each attempt of a cycle with no node therefore fails in well under a second; the cycle keeps the retry waits of `runWithRetries`.

**Keep-alive.** `content_pit_keep_alive` (`analysisd.content_pit_keep_alive`) is validated when a topic is registered, with the library's
`parseKeepAlive`: `<n><unit>`, unit `nanos|micros|ms|s|m|h|d` in lower case, `n` an integer of at least 1, surrounding spaces ignored
(`5m`, `300s`, ` 5m ` accepted; `5M`, `1.5m`, `5` rejected, as OpenSearch does). A bad value fails the engine's start with an error naming it, instead of failing every content download later.

### `rulesetSink.hpp` — assemble in memory, swap the route

One `RulesetSpaceSink` per space. It owns the space's deployment — the route `cmsync_<space>` and
the namespaces `cmsync_<space>_<suffix>` it creates and retires — and the router is the record of
it: the namespace the route serves is the one in force, and its hash is the topic's token. The sink
is therefore also the topic's `IContentTokenStore`: `load` reads the served hash, `store` and `clear`
write nothing (the commit's route swap already recorded it). A route deleted out of band reads back
as "no token", and the next cycle rebuilds it.

The sink buckets each hit by the index it came from, stashes the space hash onto the policy
document, and on commit imports the namespace, points the route at it (creating the route when
missing) and deletes the namespace the route used to serve. Staging is in memory: a ruleset is
small and nothing exists anywhere a reader could see until `commit`, so every page is `Accepted`.

`collectOrphanNamespaces()` deletes the space's namespaces that no route serves — what a process
killed between import and route swap leaves behind. Without a readable router it deletes nothing.

A failed route swap is logged at `ERROR`. After `requestShutdown()` — which `CMSync` calls when the
engine stops, before the router goes down — it is logged at `INFO` as `Synchronization aborted for
space '<space>' by the shutdown: <error>`; the commit is rejected and rolled back either way. A failed
route removal of a disabled policy follows the same rule: `WARNING` (`Failed to delete route …`), or the
`INFO` abort line after `requestShutdown()`.

| Situation | Result | Why |
|---|---|---|
| No policy document in the indexer | `Skip` | Nothing to deploy, nothing to tear down |
| Policy without a boolean `enabled` or an `integrations` array | `Abort` | A malformed document must not stop event processing; the deployed ruleset stays |
| Policy disabled, or with no integrations | teardown + `Skip` | Deploying it would route nothing |
| Teardown could not remove the route | `Abort`, namespace kept | The route still serves the namespace; the next cycle retries the removal |
| Unrecognised `_index`, or a policy with no hash | page `Reject` | Dropping it would deploy a namespace quietly missing resources |
| No policy document delivered | `RejectedRetryFull` | A content problem: re-fetch from scratch |
| Import or route swap failed | `RejectedRetrySame` + rollback | A promotion problem; the staging namespace is removed |

### `iocTypeSink.hpp` — stage on disk, swap the database

One `IocTypeSink` per IOC type. It stages into a KVDB named `iocsync_<type>_staging`, writes each
document under its lower-cased `document.name`, and on commit hot-swaps it onto the live database,
creating that database first if it does not exist. A repeated name is appended to an array by
`ioc::kvdb::details::updateValueInDB()`, which reads the previous value with
`IKVDBManager::getForLoad()`, so a download does not fill the shared block cache with blocks only
the load reads.

The staging name is fixed per type: two cycles of a type never run at once, and a fixed name is one
the next session can still find and remove after a crash. Pages are only `Accepted` — a partial
staging database is thrown away, never resumed. Malformed documents are skipped: one bad indicator
must not discard a whole feed. A `NoChange` session is skipped; rebuilding a database that went
missing is `iocsync`'s to ask for, with a forced full reload.

Three methods tell `iocsync` what the last cycle observed, which the cycle's status cannot: a
promotion with no document reports `Unchanged`, and a type the source has no hash for reports
`Unchanged` too.

- `sourceMissing()` — `true` when the last session was `NoChange` with an empty remote token, which
  is how the change detector reports a type the source holds no hash for. Every `beginSession`
  reassigns it, so a later session of the same run (a full reload) clears it.
- `promotedThisCycle()` — `true` once a `commit` hot-swapped the staging database in, even one that
  held no document. A failed commit leaves it as it was.
- `resetCycleFlags()` — sets both to `false`. `iocsync` calls it before each run, because a cycle
  can end without opening a session (consumer not ready, stop requested), and the previous cycle's
  flags must not be read as this one's.

### `engineTokenStore.hpp` — a token over its owner's state

An `IContentTokenStore` over two callbacks, for a token that lives in state its owner already
persists: `iocsync` keeps each type's hash in `iocsync/status/0` and writes that document once per
run, so it stays the document's only writer. A clear stores "".

## The DSO boundary

`content_manager` is a shared library built outside the Engine tree, and `wazuh-engine` links
libstdc++ statically while the library links it dynamically, so nothing may be thrown across the
boundary: the whole `IContentSink` / `IContentTokenStore` surface and `ContentRegister::runOnce` are
`noexcept` and report failure by value, and every sink and token-store method here catches
everything. `content_manager` is a `PUBLIC` dependency of this target because its public headers
name the library's types.

## Directory Structure

```
cmcontent/
├── CMakeLists.txt
├── README.md
├── include/cmcontent/
│   ├── registration.hpp        # Topic names and specs
│   ├── contentTopic.hpp        # IContentTopic, TopicFactory, runWithRetries
│   ├── rulesetSink.hpp         # Sink and token store for one ruleset space
│   ├── iocTypeSink.hpp         # Sink for one IOC type
│   └── engineTokenStore.hpp    # Token store over the owner's state
├── src/                        # One .cpp per header
└── test/
    ├── mocks/cmcontent/fakeContentTopic.hpp   # FakeTopicRegistry
    └── src/
        ├── unit/                              # One test per component
        └── component/iocTypeSink_load_test.cpp # IocTypeSink over a real KVDBManager
```

## CMake Targets

| Target | Type | Alias | Links |
|---|---|---|---|
| `cmcontent_cmcontent` | STATIC | `cmcontent::cmcontent` | `base`, `cmcrud::icmcrud`, `router::irouter`, `iockvdb::ikvdb`, `content_manager` |
| `cmcontent_mocks` | INTERFACE | `cmcontent::mocks` | `GTest::gmock`, `cmcontent::cmcontent` |
| `cmcontent_utest` | Executable | — | `cmcontent::cmcontent`, `iockvdb::mocks`, `cmcrud::mocks`, `router::mocks`, GTest |
| `cmcontent_ctest` | Executable | — | `cmcontent::cmcontent`, `iockvdb::kvdb`, `store::mocks`, `rocksdb`, GTest |

## Testing

`cmcontent_utest`:

- **registration** — topic names, no interval and no state path, the ruleset probe, the ungated
  `custom` space, both IOC manifest shapes, the IOC projection, page-size capping.
- **contentTopic** — which statuses are retried, the attempt budget, stopping early.
- **rulesetSink** — the token read from the router, orphan collection, malformed metadata, teardown (and a
  route removal that fails: namespace kept, session aborted, retried on the next cycle),
  resource bucketing, route creation and hot-swap, old-namespace deletion, every reject and rollback,
  and the level of a failed route swap with and without the shutdown.
- **iocTypeSink** — staging naming, lower-cased keys, malformed documents skipped, target creation,
  hot-swap, rollback, abort, leftover staging cleanup, an unregistered staging handle, and the
  per-cycle flags (`SessionFlagsFollowTheCycle`).
- **engineTokenStore** — delegation, clear as an empty token, failures reported by value, callback
  exceptions contained.

`cmcontent_ctest` (`iocTypeSink_load_test.cpp`) runs a full reload of an `IocTypeSink` over a real
`KVDBManager` (8 MiB block cache, temporary directory, mocked store): the pages deliver 60 000
unique `url_domain` documents of ~400 B (enough for the first memtable to be on disk) and then 1 000
repeated keys. Right after the commit no data block is cached; then the repeated keys are served as
2-element arrays, a sample of early unique keys is served as objects, and those `get()` reads do
fill the cache.

## Consumers

| Module | Role |
|---|---|
| `cmsync` | One topic per tracked ruleset space |
| `iocsync` | One topic per IOC type |
| `main.cpp` | Builds the `defaultTopicFactory` over the content indexer of the Engine's `indexer_client` `Client` |
