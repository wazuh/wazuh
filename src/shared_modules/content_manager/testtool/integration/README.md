# Live-cluster gates

Some properties of this module cannot be verified against a fake, because the fake is not what
would reject them. The query-shape ones need no build and are automated here, one gate each (table
below). End-to-end promotion needs the binaries and is described at the bottom.

## Automated: the query contract

```bash
docker compose -f docker-compose.yml up -d
./query_contract_test.py          # defaults to http://localhost:9400
docker compose -f docker-compose.yml down
```

No build, no dependencies beyond Python 3 — it talks to the REST API directly. The cluster is two
nodes on purpose: the slicing gate is about how a PIT partitions documents across shards, and on a
single-shard cluster every slice but one comes back empty, so the gate would pass without having
tested anything.

What it asserts:

| Gate | Why only a real cluster can answer it |
|---|---|
| The emitted sort works over a PIT spanning both indices | Steady state: the data index maps the cursor field, the consumer index does not. |
| `unmapped_type` is needed on every cursor search | The consumer index never maps the cursor field, and a shard of an index that does not map a sort field fails ("No mapping found"); with `allow_partial_search_results=false` the whole search is rejected (without it, the consumer shard would silently drop out). A fresh install, whose data index has no mapping either, fails the same way — a new manager's first feed load. Asserted both ways, with and without data: rejected without the injection, accepted with it. |
| `_doc`/`_id` works over the same PIT | Only the required-documents count (`countDocuments`) sorts on it, without an `unmapped_type`, on the grounds that metafields exist in every index. That is an assumption about OpenSearch, so it is checked rather than trusted. |
| The hash order walks a multi-index PIT once | Hash topics fetch and probe on `[_shard_doc, <tiebreakField>]` with `unmapped_type: keyword`. Two one-shard data indices with colliding `_shard_doc` values plus the consumer index, walked with `search_after` at page sizes 1 and 7, deliver every document exactly once, one of them without the tiebreak field and tied on `_shard_doc` with a document of the other index; `[_shard_doc]` alone must lose documents (or the fixture met no tie and the gate fails), and without `unmapped_type` the cluster must reject the search. Pinned in C++ by `FactoryContentUpdaterTest.HashDetectionSortsOnShardDocThenTiebreakField` and `ContentHashDetectorTest.ProbeSortsOnTheConfiguredOrder`. |
| The consumer check and the hash reads build no `_id` fielddata | The consumer check sorts on `[_doc]` (`FactoryContentUpdaterTest.ConsumerCheckSortsOnDocOnly`); with it, the probe and the fetch pages, `_stats/fielddata?fields=_id` of the data index does not change, and the negative control `[_doc, _id]` raises it. |
| Consumer documents are excluded query-side | `must_not` on the `_index` metafield. This is exactly where an alias would silently stop matching. |
| Slicing neither loses nor duplicates | The correctness property. Every document must be delivered by exactly one slice, paged in the order a sliced full load uses (`[offset, _id]` with `unmapped_type`). Skew is *reported*, not asserted — it costs wall-clock, not correctness, and it legitimately varies with the cluster's shape. |

The sort bodies in the script are written out literally rather than derived, so what the gate
protects is visible in one place. Every search runs with `allow_partial_search_results=false`, as the indexer client does, so a shard that fails to resolve the sort fails the search. They must stay in step with `FactoryContentUpdater::cursorSort` and `ContentHashDetector::hashSort`; the unit test
`FactoryContentUpdaterTest.InjectsUnmappedTypeOnNonMetafieldSortKeys` pins the other end.

## Not automated: end-to-end promotion

This one needs the built binaries and a configured manager, so it stays a manual gate. Run it
against a live cluster before shipping a change to the cycle, the sinks, or the token rules.

| Scenario | What must hold |
|---|---|
| Vulnerability feed cold start, no consumer document | Deferred, not failed. The feed starts within ~1 minute of the consumer turning `ready` — **not** at the next hourly tick. This is the one that would otherwise ship as an hour of missing CVE data. |
| Vulnerability feed full load with a concurrent consumer update | The cycle is skipped, the cursor does not move, and the next cycle picks up cleanly. |
| Engine ruleset sync with a mid-download consumer flip | The staging namespace is rolled back; the deployed route is untouched. |
| Engine IOC sync with one type changing | Only that type's database is swapped; the others keep serving. |
| On-demand under a running update | `409`, not a silent second cycle. On-demand while the consumer is busy: `503 update_deferred`, and the offset is unchanged. |
| Graceful shutdown mid-download, each consumer | No staging database or namespace left behind, and the stored token has not advanced past content that was discarded. |
| A deleted IOC database | Rebuilt on the next cycle even though the hash matches. |

The [test tool](../main.cpp) starts an `indexer_client` runtime, registers one topic against a live
indexer through the library's `IClient` adapter and prints the delivery contract as it happens, which
covers most of the observation these need. Hosts and credentials come from the command line and the
environment (no keystore), and it exits 0 when its requested cycle completes, 2 on a bad command line
(`--help` prints the usage and exits 0). `--user` and a password are required: the client library refuses to
start without credentials, even though this cluster runs without the security plugin, so any pair will do.
The password comes from `--password-file FILE` (its first line), else `--password P`, else the
`CM_TESTTOOL_PASSWORD` variable; `--password` leaves it in `/proc/<pid>/cmdline` and `ps` for every local
user, so keep it for throwaway clusters like this one. `--timeout S` (default 120) must be 1–86400. Against
this cluster, after the gates with `--keep`:

```bash
./query_contract_test.py --keep
CM_TESTTOOL_PASSWORD=admin ../../../../build/bin/content_manager_test_tool --hosts http://localhost:9400 \
    --user admin --index cmtest-threatintel-data \
    --readiness-index cmtest-cti-consumers --readiness-id cti:catalog:consumer:test \
    --state-dir /tmp/cm-testtool/rocksdb --full
```

The seeded topic has 120 documents: the requested full cycle commits them all (`commit ... documents=120`)
and the tool prints `requested cycle: code=0`.
