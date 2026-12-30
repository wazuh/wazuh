#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
"""Live-cluster gates for the content manager's query shape.

Some properties of the in-PIT consistency model cannot be asserted against a fake, because the fake
is not what would reject them -- OpenSearch is. They are cheap to check against a real cluster and
none needs the project to be built: they are pure query-shape questions, issued straight at the
REST API. The two original ones follow; the gates for the hash order and the `_id` fielddata are
described in their own docstrings.

  1. **The cursor sort survives a cold start.** Validating consumer readiness from inside the
     snapshot means the PIT spans `.wazuh-cti-consumers` as well as the data indices, and that index
     does not map `offset`, and the shard of an index that does not map a sort field fails ("No mapping
     found"). With `allow_partial_search_results=false`, as every search here and in the indexer client
     sends, that fails the whole search -- and without it the consumer shard would silently drop out. On
     a fresh install the data index has no mapping either, and the first feed load of a new manager
     fails. `FactoryContentUpdater::cursorSort` injects `unmapped_type`, and this asserts both cases:
     rejected without it, accepted with it, with and without data.

  2. **Slicing over that PIT neither loses nor duplicates documents.** PIT slicing is shard-derived,
     so adding the consumer index changes how `{"id": i, "max": n}` partitions the data. Correctness
     does not depend on even distribution -- the two-sided consumer-document filter handles that --
     but it does depend on the slices summing to exactly the corpus. Skew is reported rather than
     asserted, since it is a performance property, not a correctness one.

Standard library only, so it runs anywhere Python 3 does.

Usage:
    docker compose -f docker-compose.yml up -d
    ./query_contract_test.py [--host http://localhost:9400]
    docker compose -f docker-compose.yml down -v
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

# Index names are the shapes under test, not the production ones: the point is the mapping
# relationship between them, and a test that wrote to real index names could not be pointed at a
# cluster that had any.
DATA_INDEX = "cmtest-threatintel-data"
CONSUMER_INDEX = "cmtest-cti-consumers"
CONSUMER_ID = "cti:catalog:consumer:test"

DATA_SHARDS = 3
DOCUMENT_COUNT = 120

# Exactly what FactoryContentUpdater::cursorSort emits for the VD topic, whose cursor is declared
# `unsigned_long` like `offset` in the real `.wazuh-threatintel-vulnerabilities`. Kept literal, and
# kept next to the negative control below, so the thing this gate protects is visible in one place.
VD_SORT_WITH_UNMAPPED_TYPE = [{"offset": {"order": "asc", "unmapped_type": "unsigned_long"}}, {"_id": "asc"}]
VD_SORT_WITHOUT_UNMAPPED_TYPE = [{"offset": "asc"}, {"_id": "asc"}]

# What the fetch and the probe of hash topics sort on (ContentHashDetector::hashSort with the default
# tiebreak field). `_shard_doc` identifies a document only inside its own index, so `document.id`
# tells apart the documents of different indices; its `unmapped_type` covers the consumer index.
HASH_SORT = [{"_shard_doc": "asc"}, {"document.id": {"order": "asc", "unmapped_type": "keyword"}}]
HASH_SORT_WITHOUT_UNMAPPED_TYPE = [{"_shard_doc": "asc"}, {"document.id": "asc"}]

# What the consumer check of every topic sorts on (PitSession::consumerSort): a lookup of one document.
CONSUMER_SORT = [{"_doc": "asc"}]

# What only the required-documents count sorts on (PitSession::docSort). `_doc` and `_id` are metafields
# every index of the PIT has, so they need no `unmapped_type` -- this gate proves that claim rather than
# trusting it. Sorting on `_id` loads its fielddata in every index of the PIT, which is why nothing else
# uses it. Not `_shard_doc`: OpenSearch 2.x rejects it.
COUNT_SORT = [{"_doc": "asc"}, {"_id": "asc"}]

SEARCH_PATH = "/_search?allow_partial_search_results=false"


class Failure(Exception):
    """A gate that did not hold."""


def require_created(index, status, body):
    """Fail the run if an index of the fixture was not created with its explicit mapping.

    Otherwise the bulk load creates it with dynamic mappings (`offset` as `long`), and the gates fail for
    a reason that has nothing to do with what they check -- e.g. a disk watermark blocking index creation.
    """
    if status not in (200, 201):
        raise Failure(f"could not create the fixture index {index} (HTTP {status}): {json.dumps(body)[:400]}")


def rejected_for_missing_mapping(status, body, field):
    """True if the search was refused because a shard does not map the sort field, and for no other reason."""
    return status != 200 and f"No mapping found for [{field}]" in json.dumps(body)


def request(host, method, path, body=None, expect_status=True):
    """Issue one request. Returns (status, parsed-body-or-None)."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        url=f"{host}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            payload = response.read()
            return response.status, (json.loads(payload) if payload else None)
    except urllib.error.HTTPError as error:
        payload = error.read()
        parsed = None
        if payload:
            try:
                parsed = json.loads(payload)
            except json.JSONDecodeError:
                parsed = {"raw": payload.decode(errors="replace")}
        if expect_status:
            return error.code, parsed
        raise
    except urllib.error.URLError as error:
        raise Failure(f"cannot reach {host}: {error.reason}") from error
    except ConnectionError as error:
        # A node that is still starting can accept the connection and then reset it.
        raise Failure(f"cannot reach {host}: {error}") from error


def wait_for_cluster(host, timeout_seconds=120):
    deadline = time.time() + timeout_seconds
    while time.time() < deadline:
        try:
            status, body = request(host, "GET", "/_cluster/health?wait_for_status=yellow&timeout=5s")
            if status == 200 and body.get("status") in ("yellow", "green"):
                return
        except Failure:
            pass
        time.sleep(2)
    raise Failure(
        f"cluster at {host} did not become ready within {timeout_seconds}s. "
        "Start one with: docker compose -f docker-compose.yml up -d"
    )


def seed(host):
    """Build the mapping relationship the gates are about: a data index that maps `offset`, and a
    consumer index that deliberately does not."""
    for index in (DATA_INDEX, CONSUMER_INDEX):
        request(host, "DELETE", f"/{index}")

    status, body = request(
        host,
        "PUT",
        f"/{DATA_INDEX}",
        {
            "settings": {"index": {"number_of_shards": DATA_SHARDS, "number_of_replicas": 0}},
            "mappings": {"properties": {"offset": {"type": "unsigned_long"}, "type": {"type": "keyword"}}},
        },
    )
    require_created(DATA_INDEX, status, body)

    # `local_offset`, NOT `offset`: the consumer index never maps the cursor field, mirroring the real
    # `.wazuh-cti-consumers` mapping.
    status, body = request(
        host,
        "PUT",
        f"/{CONSUMER_INDEX}",
        {
            "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
            "mappings": {"properties": {"local_offset": {"type": "long"}, "status": {"type": "keyword"}}},
        },
    )
    require_created(CONSUMER_INDEX, status, body)

    bulk = []
    for i in range(1, DOCUMENT_COUNT + 1):
        bulk.append(json.dumps({"index": {"_index": DATA_INDEX, "_id": f"CVE-{i:05d}"}}))
        bulk.append(json.dumps({"offset": i, "type": "CVE"}))
    bulk.append(json.dumps({"index": {"_index": CONSUMER_INDEX, "_id": CONSUMER_ID}}))
    bulk.append(json.dumps({"status": "ready", "local_offset": DOCUMENT_COUNT}))

    payload = "\n".join(bulk) + "\n"
    req = urllib.request.Request(
        url=f"{host}/_bulk?refresh=wait_for",
        data=payload.encode(),
        method="POST",
        headers={"Content-Type": "application/x-ndjson"},
    )
    with urllib.request.urlopen(req, timeout=60) as response:
        result = json.loads(response.read())
    if result.get("errors"):
        raise Failure(f"seeding failed: {json.dumps(result)[:500]}")


def open_pit(host):
    status, body = request(host, "POST", f"/{DATA_INDEX},{CONSUMER_INDEX}/_search/point_in_time?keep_alive=5m")
    if status != 200:
        raise Failure(f"could not open a PIT over both indices: {body}")
    return body["pit_id"]


def close_pit(host, pit_id):
    request(host, "DELETE", "/_search/point_in_time", {"pit_id": pit_id})


def search(host, pit_id, sort, size=10, slice_spec=None, query=None):
    body = {
        "size": size,
        "query": query if query is not None else {"match_all": {}},
        "sort": sort,
        "pit": {"id": pit_id, "keep_alive": "5m"},
    }
    if slice_spec is not None:
        body["slice"] = slice_spec
    return request(host, "POST", SEARCH_PATH, body)


def gate_sort_works_in_steady_state(host):
    """Gate 1a: the sort the factory emits is accepted once the data index has content.

    The consumer index never maps `offset`, so the un-injected form fails its shard; with
    `allow_partial_search_results=false` the whole search is rejected (negative control below). Gate 1b
    covers the cold start, where the data index has no mapping either.
    """
    pit_id = open_pit(host)
    try:
        status, body = search(host, pit_id, VD_SORT_WITH_UNMAPPED_TYPE)
        if status != 200:
            raise Failure(
                "the sort the factory emits was REJECTED by the cluster. Every cycle of every "
                f"cursor-mode topic would fail. Response: {json.dumps(body)[:600]}"
            )

        status_without, body_without = search(host, pit_id, VD_SORT_WITHOUT_UNMAPPED_TYPE)
        if not rejected_for_missing_mapping(status_without, body_without, "offset"):
            raise Failure(
                "the cursor sort WITHOUT unmapped_type was not rejected for the missing mapping over a PIT whose "
                "consumer index does not map the field; with allow_partial_search_results=false it must be, or "
                f"this gate no longer shows why every cursor sort needs unmapped_type. Response: {json.dumps(body_without)[:400]}"
            )

        status_engine, body_engine = search(host, pit_id, COUNT_SORT)
        if status_engine != 200:
            raise Failure(
                "_doc/_id is not usable over a PIT spanning both indices, so the "
                f"required-documents count cannot sort at all. Response: {json.dumps(body_engine)[:600]}"
            )

        return f"{DATA_SHARDS} data shards + 1 consumer shard; _doc/_id usable too"
    finally:
        close_pit(host, pit_id)


def gate_cursor_sort_survives_a_cold_start(host):
    """Gate 1b: the cold start, where no index of the PIT maps the cursor field.

    A fresh install has a data index with no documents in it yet, so the cursor field has no dynamic
    mapping either -- the field is unmapped across every index in the PIT, which OpenSearch rejects
    whatever the partial-results setting. That is precisely the cold start on which the vulnerability scanner performs its first
    full load, so without the injection the very first cycle of a new manager fails, and so does
    every cycle after it until something else creates the mapping.

    The negative control is the point of this gate: it proves the injection is doing work.
    """
    empty_index = f"{DATA_INDEX}-cold"
    request(host, "DELETE", f"/{empty_index}")
    request(
        host,
        "PUT",
        f"/{empty_index}",
        {
            "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
            # No `offset`: exactly what a data index looks like before its first document lands.
            "mappings": {"properties": {"type": {"type": "keyword"}}},
        },
    )

    status, body = request(
        host, "POST", f"/{empty_index},{CONSUMER_INDEX}/_search/point_in_time?keep_alive=5m"
    )
    if status != 200:
        raise Failure(f"could not open a cold-start PIT: {body}")
    pit_id = body["pit_id"]

    try:
        status_without, body_without = search(host, pit_id, VD_SORT_WITHOUT_UNMAPPED_TYPE)
        if not rejected_for_missing_mapping(status_without, body_without, "offset"):
            raise Failure(
                "the sort WITHOUT unmapped_type was not rejected for the missing mapping on a cold start. This gate can no "
                "longer detect the regression it exists for -- either this cluster version stopped "
                "rejecting fully-unmapped sort keys, or the fixture is no longer reproducing a "
                "cold start."
            )

        status_with, body_with = search(host, pit_id, VD_SORT_WITH_UNMAPPED_TYPE)
        if status_with != 200:
            raise Failure(
                "the injected sort was rejected on a cold start, so a fresh manager could never "
                f"perform its first feed load. Response: {json.dumps(body_with)[:600]}"
            )

        return "rejected without unmapped_type, accepted with it"
    finally:
        close_pit(host, pit_id)
        request(host, "DELETE", f"/{empty_index}")


def gate_consumer_documents_are_excluded(host):
    """The query-side half of the two-sided defence: `must_not` on the `_index` metafield.

    Not one of the original three, but it costs one request on a PIT that is already open and it is
    the other thing that only a real cluster can confirm -- `_index` matching is exactly where an
    alias would silently stop matching.
    """
    pit_id = open_pit(host)
    try:
        scoped = {
            "bool": {
                "must": [{"match_all": {}}],
                "must_not": [{"terms": {"_index": [CONSUMER_INDEX]}}],
            }
        }
        status, body = search(host, pit_id, COUNT_SORT, size=500, query=scoped)
        if status != 200:
            raise Failure(f"the scoped query was rejected: {json.dumps(body)[:600]}")

        hits = body["hits"]["hits"]
        leaked = [hit["_id"] for hit in hits if hit["_index"] == CONSUMER_INDEX]
        if leaked:
            raise Failure(f"consumer documents reached the results despite the must_not: {leaked}")
        if len(hits) != DOCUMENT_COUNT:
            raise Failure(f"expected {DOCUMENT_COUNT} data documents, got {len(hits)}")

        return f"{len(hits)} data documents, 0 consumer documents"
    finally:
        close_pit(host, pit_id)


def gate_slicing_neither_loses_nor_duplicates(host, slices=2):
    """Gate 2."""
    pit_id = open_pit(host)
    try:
        seen = {}
        per_slice = []
        for slice_id in range(slices):
            collected = []
            search_after = None
            while True:
                body = {
                    "size": 10,
                    "query": {
                        "bool": {
                            "must": [{"match_all": {}}],
                            "must_not": [{"terms": {"_index": [CONSUMER_INDEX]}}],
                        }
                    },
                    # The order a sliced full load fetches in (cursor topics: `FactoryContentUpdater::cursorSort`).
                    "sort": VD_SORT_WITH_UNMAPPED_TYPE,
                    "pit": {"id": pit_id, "keep_alive": "5m"},
                    "slice": {"id": slice_id, "max": slices},
                }
                if search_after is not None:
                    body["search_after"] = search_after
                status, response = request(host, "POST", SEARCH_PATH, body)
                if status != 200:
                    raise Failure(
                        f"sliced search failed for slice {slice_id}/{slices}: {json.dumps(response)[:600]}"
                    )
                hits = response["hits"]["hits"]
                if not hits:
                    break
                for hit in hits:
                    collected.append(hit["_id"])
                    seen[hit["_id"]] = seen.get(hit["_id"], 0) + 1
                if len(hits) < 10:
                    break
                search_after = hits[-1]["sort"]
            per_slice.append(len(collected))

        duplicated = sorted(doc for doc, count in seen.items() if count > 1)
        if duplicated:
            raise Failure(f"{len(duplicated)} document(s) were delivered by more than one slice: {duplicated[:5]}")
        if len(seen) != DOCUMENT_COUNT:
            missing = DOCUMENT_COUNT - len(seen)
            raise Failure(f"{missing} document(s) were delivered by no slice at all")

        # Returned, not asserted: uneven slices cost wall-clock, not correctness, and the split is
        # shard-derived, so it legitimately changes with the cluster's shape.
        return per_slice
    finally:
        close_pit(host, pit_id)


HASH_INDEX_A = "cmtest-hash-a"
HASH_INDEX_B = "cmtest-hash-b"
FIELDDATA_INDEX = "cmtest-fielddata"
SCOPED_QUERY_TEMPLATE = {
    "bool": {"must": [{"match_all": {}}], "must_not": [{"terms": {"_index": [CONSUMER_INDEX]}}]}
}


def bulk(host, lines):
    payload = "\n".join(json.dumps(line) for line in lines) + "\n"
    req = urllib.request.Request(
        url=f"{host}/_bulk?refresh=true",
        data=payload.encode(),
        method="POST",
        headers={"Content-Type": "application/x-ndjson"},
    )
    with urllib.request.urlopen(req, timeout=60) as response:
        result = json.loads(response.read())
    if result.get("errors"):
        raise Failure(f"seeding failed: {json.dumps(result)[:500]}")


def create_keyword_index(host, index):
    request(host, "DELETE", f"/{index}")
    status, body = request(
        host,
        "PUT",
        f"/{index}",
        {
            "settings": {"index": {"number_of_shards": 1, "number_of_replicas": 0}},
            "mappings": {"properties": {"document": {"properties": {"id": {"type": "keyword"}}}}},
        },
    )
    if status != 200:
        raise Failure(f"could not create {index}: {body}")


def open_pit_over(host, indices):
    status, body = request(host, "POST", f"/{','.join(indices)}/_search/point_in_time?keep_alive=5m")
    if status != 200:
        raise Failure(f"could not open a PIT over {indices}: {body}")
    return body["pit_id"]


def walk(host, pit_id, sort, page_size):
    """Walk the scoped query with `search_after`; returns the list of (_index, _id) delivered, in order."""
    delivered = []
    search_after = None
    while True:
        body = {
            "size": page_size,
            "query": SCOPED_QUERY_TEMPLATE,
            "sort": sort,
            "pit": {"id": pit_id, "keep_alive": "5m"},
        }
        if search_after is not None:
            body["search_after"] = search_after
        status, response = request(host, "POST", SEARCH_PATH, body)
        if status != 200:
            raise Failure(f"walk with sort {json.dumps(sort)} failed: {json.dumps(response)[:600]}")
        if response["_shards"]["failed"] != 0:
            raise Failure(f"walk with sort {json.dumps(sort)} had failed shards: {json.dumps(response['_shards'])}")
        hits = response["hits"]["hits"]
        if not hits:
            return delivered
        delivered.extend((hit["_index"], hit["_id"]) for hit in hits)
        search_after = hits[-1]["sort"]


def gate_hash_order_walks_a_multi_index_pit_once(host, per_index=10):
    """Gate 3: the order hash topics fetch and probe in delivers every document exactly once.

    `_shard_doc` identifies a document inside its own index, so over a PIT with several indices two
    documents can have the same value. The tiebreak field (`document.id`, a `keyword` that differs
    between indices) is what keeps `search_after` from skipping one of them. The fixture is two
    one-shard data indices plus the consumer index, so the shard-doc values collide by construction,
    and one document has no `document.id` at all (its cursor is `[0, null]`). It is indexed first, so it
    shares its `_shard_doc` with the first document of the other index and the missing value has to break
    a real tie.
    """
    for index in (HASH_INDEX_A, HASH_INDEX_B):
        create_keyword_index(host, index)

    lines = [{"index": {"_index": HASH_INDEX_A, "_id": "a-no-document-id"}}, {"other": "a document without document.id"}]
    for index, prefix in ((HASH_INDEX_A, "a"), (HASH_INDEX_B, "b")):
        for i in range(per_index):
            lines.append({"index": {"_index": index, "_id": f"{prefix}-{i:03d}"}})
            lines.append({"document": {"id": f"{prefix}-{i:03d}"}})
    lines.append({"index": {"_index": CONSUMER_INDEX, "_id": CONSUMER_ID + ":hash"}})
    lines.append({"status": "ready", "local_offset": 1})
    bulk(host, lines)
    expected = {(index, f"{prefix}-{i:03d}") for index, prefix in ((HASH_INDEX_A, "a"), (HASH_INDEX_B, "b")) for i in range(per_index)}
    expected.add((HASH_INDEX_A, "a-no-document-id"))

    pit_id = open_pit_over(host, [HASH_INDEX_A, HASH_INDEX_B, CONSUMER_INDEX])
    try:
        for page_size in (1, 7):
            delivered = walk(host, pit_id, HASH_SORT, page_size)
            duplicated = sorted({doc for doc in delivered if delivered.count(doc) > 1})
            missing = sorted(expected - set(delivered))
            if duplicated or missing or len(delivered) != len(expected):
                raise Failure(
                    f"the hash order did not deliver every document exactly once at page size {page_size}: "
                    f"{len(delivered)} delivered of {len(expected)}, missing {missing[:5]}, duplicated {duplicated[:5]}"
                )

        # Positive control: `[_shard_doc]` alone must lose documents on this fixture, or the walks above never met
        # a tie and proved nothing about the tiebreak field.
        lost = len(expected - set(walk(host, pit_id, [{"_shard_doc": "asc"}], 1)))
        if lost == 0:
            raise Failure(
                "`[_shard_doc]` alone lost no document: the fixture produces no `_shard_doc` ties on this version, "
                "so this gate cannot show that the tiebreak field is needed"
            )

        # Negative control: no `unmapped_type`, so the consumer index fails to resolve the sort field.
        status, body = request(
            host,
            "POST",
            SEARCH_PATH,
            {
                "size": 1,
                "query": SCOPED_QUERY_TEMPLATE,
                "sort": HASH_SORT_WITHOUT_UNMAPPED_TYPE,
                "pit": {"id": pit_id, "keep_alive": "5m"},
            },
        )
        if not rejected_for_missing_mapping(status, body, "document.id"):
            raise Failure(
                "the hash order WITHOUT unmapped_type was accepted over a PIT with the consumer index: "
                "this gate can no longer show that the injection matters"
            )
        return f"{len(expected)} documents once each at page sizes 1 and 7; [_shard_doc] alone loses {lost} at page size 1"
    finally:
        close_pit(host, pit_id)
        for index in (HASH_INDEX_A, HASH_INDEX_B):
            request(host, "DELETE", f"/{index}")


def id_fielddata_bytes(host, index):
    status, body = request(host, "GET", f"/{index}/_stats/fielddata?fields=_id")
    if status != 200:
        raise Failure(f"could not read the fielddata stats of {index}: {body}")
    fields = body["indices"][index]["total"]["fielddata"].get("fields", {})
    return fields.get("_id", {}).get("memory_size_in_bytes", 0)


def gate_the_reads_build_no_id_fielddata(host, documents=20):
    """Gate 4: the consumer check, the probe and the fetch pages leave the `_id` fielddata alone.

    Sorting on `_id` makes the indexer build its fielddata for every index of the PIT. On a real IOC
    index that is about 21 MB per PIT, so the reads of a cycle must not sort on it.
    """
    create_keyword_index(host, FIELDDATA_INDEX)
    lines = []
    for i in range(documents):
        lines.append({"index": {"_index": FIELDDATA_INDEX, "_id": f"d-{i:03d}"}})
        lines.append({"document": {"id": f"d-{i:03d}"}})
    lines.append({"index": {"_index": CONSUMER_INDEX, "_id": CONSUMER_ID + ":fielddata"}})
    lines.append({"status": "ready", "local_offset": 1})
    bulk(host, lines)

    pit_id = open_pit_over(host, [FIELDDATA_INDEX, CONSUMER_INDEX])
    try:
        before = id_fielddata_bytes(host, FIELDDATA_INDEX)

        def one_search(query, sort, size):
            status, body = request(
                host,
                "POST",
                SEARCH_PATH,
                {"size": size, "query": query, "sort": sort, "pit": {"id": pit_id, "keep_alive": "5m"}},
            )
            if status != 200:
                raise Failure(f"search with sort {json.dumps(sort)} failed: {json.dumps(body)[:600]}")

        # The cycle's order: consumer check, probe, then the pages of the fetch.
        one_search({"ids": {"values": [CONSUMER_ID + ":fielddata"]}}, CONSUMER_SORT, 1)
        one_search({"bool": {"must": [{"ids": {"values": ["d-000"]}}], "must_not": SCOPED_QUERY_TEMPLATE["bool"]["must_not"]}}, HASH_SORT, 1)
        walk(host, pit_id, HASH_SORT, 7)
        after = id_fielddata_bytes(host, FIELDDATA_INDEX)
        if after != before:
            raise Failure(f"the reads of a cycle changed the `_id` fielddata of the data index: {before} -> {after} bytes")

        # Negative control: `[_doc, _id]` is what the consumer check used to send.
        one_search({"ids": {"values": [CONSUMER_ID + ":fielddata"]}}, COUNT_SORT, 1)
        raised = id_fielddata_bytes(host, FIELDDATA_INDEX)
        if raised <= before:
            raise Failure("sorting on [_doc, _id] did not raise the `_id` fielddata: this gate can no longer detect it")
        return f"`_id` fielddata {before} bytes after the cycle's reads; {raised} bytes after a [_doc, _id] sort"
    finally:
        close_pit(host, pit_id)
        request(host, "DELETE", f"/{FIELDDATA_INDEX}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--host", default="http://localhost:9400", help="OpenSearch REST endpoint")
    parser.add_argument("--slices", type=int, default=2, help="slice count for the slicing gate")
    parser.add_argument("--keep", action="store_true", help="leave the test indices behind for inspection")
    args = parser.parse_args()

    print(f"content-manager query contract gates against {args.host}")

    try:
        wait_for_cluster(args.host)
        seed(args.host)

        detail = gate_sort_works_in_steady_state(args.host)
        print(f"  PASS  the emitted sort works over a PIT spanning both indices — {detail}")

        detail = gate_cursor_sort_survives_a_cold_start(args.host)
        print(f"  PASS  unmapped_type is needed on a cold start too — {detail}")

        detail = gate_consumer_documents_are_excluded(args.host)
        print(f"  PASS  consumer documents are excluded query-side — {detail}")

        per_slice = gate_slicing_neither_loses_nor_duplicates(args.host, args.slices)
        spread = f"{min(per_slice)}..{max(per_slice)}"
        print(
            f"  PASS  slicing neither loses nor duplicates — {DOCUMENT_COUNT} documents across "
            f"{args.slices} slices, per-slice {per_slice} (spread {spread}; skew is a performance "
            f"property, not asserted)"
        )

        print(f"  PASS  hash order — {gate_hash_order_walks_a_multi_index_pit_once(args.host)}")
        print(f"  PASS  no _id fielddata from the cycle's reads — {gate_the_reads_build_no_id_fielddata(args.host)}")
        print(f"  INFO  cluster version {request(args.host, 'GET', '/')[1]['version']['number']}")

    except Failure as failure:
        print(f"  FAIL  {failure}", file=sys.stderr)
        return 1
    finally:
        if not args.keep:
            for index in (DATA_INDEX, CONSUMER_INDEX, HASH_INDEX_A, HASH_INDEX_B, FIELDDATA_INDEX):
                try:
                    request(args.host, "DELETE", f"/{index}")
                except Failure:
                    pass

    print("all gates held")
    return 0


if __name__ == "__main__":
    sys.exit(main())
