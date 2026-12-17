# Agent metadata cache

Header-only C++17 library used by enriched-event ingestion to share parsed, identity-validated
agent metadata across batches. Operator settings and metrics live in the
[engine reference](../../../../docs/ref/modules/engine/configuration.md#agent-metadata-cache).

## Requirements

| Requirement | Status | Test coverage |
|---|---|---|
| Bind reuse to a canonical trusted ID and identical header bytes; reject ambiguous or mismatched identity | kept | Identity and pair-binding cases |
| Retain at most one header per agent, within each enabled entry/byte limit | kept | Admission and accounting cases |
| Return valid metadata even when retention does not fit | kept | Capacity bypass cases |
| Preserve exact modeled accounting through replacement, expiry and clear | kept | Accounting and lifecycle cases |
| Allow concurrent lookup, admission, cleanup and clear; returned documents remain valid | kept | Thread-safety and shared-lifetime cases |

## Design decisions

| Decision | Reason |
|---|---|
| Index by trusted ID and compare full header bytes | One entry per agent; no content-hash collision ambiguity |
| Parse and validate on a miss outside the lock; double-check before publication | Concurrent identical misses converge without serializing parsing |
| Admit only when both limits fit; do not evict unrelated entries at capacity | Constant-time admission without a victim scan |
| Use replacement's net byte delta; remove the old version if the new one bypasses | Do not retain metadata the agent no longer uses |
| Use TTL expiry with a two-phase sweep | Refreshes use a shared lock and atomic timestamp; phase two revalidates candidates |
| Register pull callbacks with weak ownership | Metrics remain safe after cache destruction |

## Layout

| Path | Responsibility |
|---|---|
| `include/agentcache/agentMetadataCache.hpp` | Cache, limits, cleanup-interval validator and metric registration |
| `include/agentcache/canonicalAgentId.hpp` | Canonical producer identity check |
| `include/agentcache/identityError.hpp` | Typed identity rejection |
| `test/src/unit/agentMetadataCache_test.cpp` | Identity, retention, metrics, lifecycle and concurrency regressions |
| `CMakeLists.txt` | `agentcache::agentcache` interface library and optional test/benchmark targets |

## Consumer contract

Link `agentcache::agentcache` (transitively `base` and `fastmetrics::fastmetrics`) and call
`fastmetrics::registerManager()` before construction. Supply a positive TTL up to 86400 seconds,
`Limits` and optionally a monotonic clock. Each zero limit independently means unlimited.
`Limits::MAX_ENTRIES` and `Limits::MAX_BYTES` bound representable constructor inputs. The engine
resolves defaults through `conf` and calls `validateCleanInterval()` before scheduling cleanup.

`getOrParse(trustedId, header)` returns `shared_ptr<const json::Json>` and an operation:

| Condition | Operation / effect |
|---|---|
| Same ID and exact bytes retained | `Retrieved`; refresh last use, no parse |
| New valid pair fits | `Inserted` |
| Changed valid header fits after releasing old cost | `Updated` |
| Valid header cannot fit | `BypassedCapacity`; return parsed header, remove only its obsolete entry |
| Invalid JSON or identity | Throw; leave existing retention unchanged |

The producer authenticates or otherwise establishes the trusted ID. The cache checks canonical
spelling, a unique string at `/wazuh/agent/id`, and exact equality before admission. It also rejects
literal `wazuh.agent` and `wazuh.agent.id` members at the root, and `agent.id` under `wazuh`,
regardless of their values. These decoded names would resolve to the same indexed identity path;
trailing-dot forms along this path are rejected as well. Dots elsewhere remain ordinary JSON
member-name bytes. Rejection happens before capacity admission and leaves any previously retained
header unchanged. Capacity bypass never skips identity validation. Admission occurs before event-body validation, so a
header-only or later-invalid batch can retain its valid header.

The document returned is not the header as received. After the identity checks, `keepAllowedMembers()` keeps
only the objects `wazuh.agent` and `wazuh.cluster`, whole, and drops every other member of the root and of
`wazuh` (also a `wazuh.cluster` that is not an object): the header is merged into every event of its batches, and
the fields the engine sets on an event must not come from it. The kept members are copied into a new document
instead of erasing the others by name, because a member name may hold any byte. The entry is still found by the
raw header bytes, so a header is filtered once, when it is parsed. Dropping never rejects the batch.

`getOrParse()` takes an optional third argument, the registry metadata: what the producer's own agent
registry holds for the agent, as the JSON object `{"name": string, "groups": [string...]}` with either member
optional. A producer that relays a header the agent wrote passes it (the ingress handler reads it from
`X-Wazuh-Agent-Metadata`); one that authors the header itself passes nothing. When it is given,
`applyRegistryMetadata()` runs after `keepAllowedMembers()`: it erases every `wazuh.agent.name` and
`wazuh.agent.groups` of the header and writes the registry's members in their place, so a member the registry
lacks is absent from the events rather than taken from the header. The rest of `wazuh.agent` (version, host)
is left as received: no producer holds a record of its own for it. Metadata that is not such an object is an
`IdentityError`, raised before admission like the identity failures. The metadata is part of what an entry
is found by: a hit needs the same id, the same header bytes and the same metadata bytes (or none on both
sides), so a renamed agent or a changed membership replaces the entry on its next batch. Its length is
accounted with the header's.

## Accounting model

Each retained entry accounts:

```
raw header length + registry metadata length + trusted ID length + Json::getAllocatedMemory() + fixed overhead
```

The fixed overhead is `sizeof(CacheEntry) + sizeof(json::Json) + sizeof(CacheMap::value_type)
+ 6 * sizeof(void*)`, estimating the map node and two shared-owner control blocks. Checked
arithmetic prevents wrapping. A document's allocated pool capacity and saved cost are immutable;
mutation of the index and running total shares one exclusive lock. A new agent that cannot fit
the current snapshot (entry limit reached, or bytes over the limit) bypasses under the shared lock,
so a full cache does not serialise traffic from agents it will not retain; an agent that already
has an entry always takes the exclusive path, because its replacement may fit.

This models retained cache state. It excludes allocator rounding, spare string capacity, bucket
arrays, JSON pool bookkeeping, transient parse candidates and documents kept alive by callers
or queued events after removal. It does not bound process memory or request size. Clearing or
expiry immediately releases accounted bytes even while returned shared pointers remain alive.

## Metrics

Names are defined in [metric_names.hpp](../fastmetrics/interface/fastmetrics/metric_names.hpp).
The cache owns hit, insertion, update, TTL eviction, dropped-member and two capacity-bypass counters; the
ingress handler owns identity rejections. Dropped members also feed a warning throttled like the bypass one
(`reportDroppedMembers()`, at most one per 90 s). Call `registerCacheMetrics()` once after constructing the
shared cache to expose entries, accounted bytes and configured limits. Pull callbacks use weak
pointers and return zero after destruction. Each failed capacity predicate increments its own
counter; both can increment for one admission. Removing an obsolete entry on bypass is not a
TTL eviction. A bypass also feeds a throttled warning (`reportBypass()`): at most one per 90 s, with
the bypasses since the previous report, occupancy against the limits and the setting to raise. It
uses the steady clock, not the injectable one, and never throws, so reporting cannot fail a batch. See the [operator metric catalog](../../../../docs/ref/modules/engine/README.md#agent-cache-metrics).

## Tests

`test/src/unit/agentMetadataCache_test.cpp` covers canonical/unique/matching identity, the members kept and
dropped from a header, the registry metadata (replacement, removal of what it lacks, repeated members, hits by
its bytes, accounting, malformed values), dotted identity
aliases (including escaped names, both member orders, warm caches and capacity bypass), exact-byte
hits, replacement, independent/unlimited limits, exact fits, arithmetic overflow, exception
safety, TTL/clear accounting, shared-document lifetime, bypass counters, pull lifetimes and
concurrent mutations. Build and run in the configured engine-test tree:

```bash
cmake --build "$WAZUH_REPO/src/build" -j22 --target agentcache_utest
"$WAZUH_REPO/src/build/engine/source/agentcache/agentcache_utest"
```
