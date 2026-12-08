"""User annotations (`wazuh.case`) across a full resync: Cleans + ModuleDelta.

A clean deletes the agent's documents, and with them whatever a user wrote into `wazuh.case`. The server reads
those annotations before each index's delete and gives them back to the documents the agent sends again -- only
when the resend CREATES the document, and only on the server instance that ran the clean. Everything here is
asserted on the final documents in a real OpenSearch, plus the `sync.case_stash.*` statistics.

Not here: indexer permissions (the suite's node runs without the security plugin), the one-hour expiry and the
memory cap (unit suite), and what a failed or partial clean leaves behind (unit suite, injected failures).
"""

import json

import pytest

from helpers.session_builder import build_session, default_start

FILES = "wazuh-states-fim-files"
PACKAGES = "wazuh-states-inventory-packages"


def _ok(response):
    assert response.status == 200, response.body
    return json.loads(response.body)


def _doc_id(cluster, agent_id, item_id):
    return f"{cluster}_{agent_id}_{item_id}"


def _values(index, ids, version=None):
    values = [{"id": item_id, "index": index, "data": {"file": {"path": f"/etc/{item_id}"}}} for item_id in ids]
    if version is not None:
        for value in values:
            value["version"] = version
            value["data"]["state"] = {"document_version": version}
    return values


def _send(client, cluster, agent_id, values, **start):
    start.setdefault("module", "fim")
    return _ok(client.post_stateful(build_session(default_start(agent_id, cluster, **start),
                                                  {"sync_data": {"values": values}}), agent_id=agent_id))


def _clean(client, cluster, agent_id, indices, **start):
    start.setdefault("module", "fim")
    return _ok(client.post_stateful(build_session(default_start(agent_id, cluster, **start),
                                                  {"cleans": indices}), agent_id=agent_id))


def _case_of(indexer, index, doc_id):
    """The stored `wazuh.case` of one document: None when the document has none, fails when it is missing."""
    indexer.refresh(index)
    document = indexer.get(index, doc_id)
    assert document is not None, f"{doc_id} is not in {index}"
    return document["_source"].get("wazuh", {}).get("case")


def _metrics(client):
    return {metric["name"]: metric["value"] for metric in json.loads(client.metrics().body)["metrics"]}


def _moved(before, after, name):
    return after.get(name, 0) - before.get(name, 0)


def _metrics_with_a_fresh_gauge(client, cluster, agent_id):
    """The entries gauge is published by cleans and agent deletions only. A clean of an index where the agent
    has nothing publishes its present value, so a difference taken from here is exact."""
    _clean(client, cluster, agent_id, [PACKAGES])
    return _metrics(client)


def test_full_resync_gives_the_annotations_back(client, cluster, indexer, agent_id):
    other_agent = f"{int(agent_id) + 1:03d}"
    _send(client, cluster, agent_id, _values(FILES, ["f1", "f2", "f3"]))
    _send(client, cluster, other_agent, _values(FILES, ["g1"]))
    indexer.refresh()

    scalars = {"status": "open", "priority": 3}
    nested = {"owner": {"team": "soc", "tags": ["a", "b"]}, "notes": "reviewed"}
    indexer.annotate(FILES, _doc_id(cluster, agent_id, "f1"), scalars)
    indexer.annotate(FILES, _doc_id(cluster, agent_id, "f2"), nested)
    indexer.annotate(FILES, _doc_id(cluster, other_agent, "g1"), {"status": "theirs"})

    before = _metrics_with_a_fresh_gauge(client, cluster, agent_id)
    assert _clean(client, cluster, agent_id, [FILES]) == {"status": "ok"}
    assert indexer.wait_for_docs(agent_id, 0) == []
    after_clean = _metrics(client)
    assert _moved(before, after_clean, "sync.case_stash.captures.failed") == 0
    assert _moved(before, after_clean, "sync.case_stash.entries") == 2

    # What was kept belongs to the agent: the same item id sent by the sibling for the first time gets nothing.
    _send(client, cluster, other_agent, _values(FILES, ["f1"]))
    assert _case_of(indexer, FILES, _doc_id(cluster, other_agent, "f1")) is None

    # The resend: the three documents again and a new one.
    _send(client, cluster, agent_id, _values(FILES, ["f1", "f2", "f3", "f4"]))
    assert len(indexer.wait_for_docs(agent_id, 4)) == 4

    assert _case_of(indexer, FILES, _doc_id(cluster, agent_id, "f1")) == scalars
    assert _case_of(indexer, FILES, _doc_id(cluster, agent_id, "f2")) == nested
    assert _case_of(indexer, FILES, _doc_id(cluster, agent_id, "f3")) is None
    assert _case_of(indexer, FILES, _doc_id(cluster, agent_id, "f4")) is None
    # The clean is agent-scoped: the sibling agent's document and annotation never moved.
    assert _case_of(indexer, FILES, _doc_id(cluster, other_agent, "g1")) == {"status": "theirs"}

    after = _metrics(client)
    assert _moved(before, after, "sync.case_stash.restores.applied") == 2
    assert _moved(before, after, "sync.case_stash.restores.skipped") == 0


def test_versioned_resend_gets_the_annotation_back(client, cluster, indexer, agent_id):
    _send(client, cluster, agent_id, _values(FILES, ["v1"], version=3))
    indexer.refresh()
    indexer.annotate(FILES, _doc_id(cluster, agent_id, "v1"), {"status": "open"})

    _clean(client, cluster, agent_id, [FILES])
    assert indexer.wait_for_docs(agent_id, 0) == []
    _send(client, cluster, agent_id, _values(FILES, ["v1"], version=4))

    assert len(indexer.wait_for_docs(agent_id, 1)) == 1
    assert _case_of(indexer, FILES, _doc_id(cluster, agent_id, "v1")) == {"status": "open"}


def test_a_stale_versioned_resend_changes_nothing(client, second_client, cluster, indexer, agent_id):
    """The document comes back through another node with a newer version. The node that kept the annotation
    then sends an older version: neither its data nor the kept annotation reach the document."""
    doc_id = _doc_id(cluster, agent_id, "v1")
    _send(client, cluster, agent_id, _values(FILES, ["v1"], version=3))
    indexer.refresh()
    indexer.annotate(FILES, doc_id, {"status": "open"})
    _clean(client, cluster, agent_id, [FILES])
    assert indexer.wait_for_docs(agent_id, 0) == []

    newer = [{"id": "v1", "index": FILES, "version": 9,
              "data": {"file": {"path": "/etc/newer"}, "state": {"document_version": 9}}}]
    _send(second_client, cluster, agent_id, newer)
    assert len(indexer.wait_for_docs(agent_id, 1)) == 1
    _send(client, cluster, agent_id, _values(FILES, ["v1"], version=4))

    assert _case_of(indexer, FILES, doc_id) is None
    source = indexer.get(FILES, doc_id)["_source"]
    assert (source["file"]["path"], source["state"]["document_version"]) == ("/etc/newer", 9)


def test_two_resyncs_in_a_row_keep_the_annotation(client, cluster, indexer, agent_id):
    doc_id = _doc_id(cluster, agent_id, "f1")
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    indexer.refresh()
    indexer.annotate(FILES, doc_id, {"status": "open"})

    for _ in range(2):
        _clean(client, cluster, agent_id, [FILES])
        assert indexer.wait_for_docs(agent_id, 0) == []
        _send(client, cluster, agent_id, _values(FILES, ["f1"]))
        assert len(indexer.wait_for_docs(agent_id, 1)) == 1
        assert _case_of(indexer, FILES, doc_id) == {"status": "open"}


def test_a_later_update_never_touches_what_the_user_wrote_since(client, cluster, indexer, agent_id):
    """The kept value is for the write that creates the document. Once the document exists, the user's own
    edits -- a newer value, a removal -- are what later upserts keep."""
    doc_id = _doc_id(cluster, agent_id, "f1")
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    indexer.refresh()
    indexer.annotate(FILES, doc_id, {"status": "open"})
    _clean(client, cluster, agent_id, [FILES])
    assert indexer.wait_for_docs(agent_id, 0) == []
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    assert _case_of(indexer, FILES, doc_id) == {"status": "open"}

    indexer.annotate(FILES, doc_id, {"status": "closed"})
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    assert _case_of(indexer, FILES, doc_id) == {"status": "closed"}

    indexer.remove_annotation(FILES, doc_id)
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    assert _case_of(indexer, FILES, doc_id) is None


@pytest.mark.parametrize("since, removed", [({"status": "newer"}, False), (None, False), (None, True)],
                         ids=["annotated-again", "left-without", "annotated-then-removed"])
def test_a_kept_value_never_lands_on_a_document_that_already_exists(client, second_client, cluster, indexer,
                                                                    agent_id, since, removed):
    """The document comes back through another node, without its annotation; the user annotates it again,
    leaves it as it is, or annotates it and removes that annotation. The node that kept the old value then
    writes the same document: what the document has now stays and the kept value is given up."""
    doc_id = _doc_id(cluster, agent_id, "f1")
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    indexer.refresh()
    indexer.annotate(FILES, doc_id, {"status": "open"})
    _clean(client, cluster, agent_id, [FILES])
    assert indexer.wait_for_docs(agent_id, 0) == []

    _send(second_client, cluster, agent_id, _values(FILES, ["f1"]))
    assert len(indexer.wait_for_docs(agent_id, 1)) == 1
    if since is not None:
        indexer.annotate(FILES, doc_id, since)
    if removed:
        indexer.annotate(FILES, doc_id, {"status": "short-lived"})
        indexer.remove_annotation(FILES, doc_id)

    before = _metrics(client)
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    after = _metrics(client)

    assert _case_of(indexer, FILES, doc_id) == since
    assert _moved(before, after, "sync.case_stash.restores.settled") == 1
    assert _moved(before, after, "sync.case_stash.restores.applied") == 0


def test_an_item_the_agent_deletes_loses_its_kept_annotation(client, cluster, indexer, agent_id):
    """After the clean the agent declares the item gone; a later item with that id starts without annotation."""
    doc_id = _doc_id(cluster, agent_id, "f1")
    _send(client, cluster, agent_id, _values(FILES, ["f1", "f2"]))
    indexer.refresh()
    indexer.annotate(FILES, doc_id, {"status": "open"})
    indexer.annotate(FILES, _doc_id(cluster, agent_id, "f2"), {"status": "kept"})
    _clean(client, cluster, agent_id, [FILES])
    assert indexer.wait_for_docs(agent_id, 0) == []

    _send(client, cluster, agent_id, [{"id": "f1", "index": FILES, "operation": "delete"}])
    _send(client, cluster, agent_id, _values(FILES, ["f1", "f2"]))

    assert len(indexer.wait_for_docs(agent_id, 2)) == 2
    assert _case_of(indexer, FILES, doc_id) is None
    assert _case_of(indexer, FILES, _doc_id(cluster, agent_id, "f2")) == {"status": "kept"}


def test_deleting_the_agent_drops_what_was_kept(client, cluster, indexer, agent_id):
    doc_id = _doc_id(cluster, agent_id, "f1")
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    indexer.refresh()
    indexer.annotate(FILES, doc_id, {"status": "open"})
    before = _metrics_with_a_fresh_gauge(client, cluster, agent_id)
    _clean(client, cluster, agent_id, [FILES])
    assert indexer.wait_for_docs(agent_id, 0) == []
    assert _moved(before, _metrics(client), "sync.case_stash.entries") == 1

    assert client.delete_agent({"agent_id": agent_id}).status == 200
    assert _moved(before, _metrics(client), "sync.case_stash.entries") == 0
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))

    assert len(indexer.wait_for_docs(agent_id, 1)) == 1
    assert _case_of(indexer, FILES, doc_id) is None


def test_an_empty_annotation_is_not_kept(client, cluster, indexer, agent_id):
    """An empty `wazuh.case` object has no indexed value: the read before the clean does not see it."""
    doc_id = _doc_id(cluster, agent_id, "f1")
    _send(client, cluster, agent_id, _values(FILES, ["f1", "f2"]))
    indexer.refresh()
    indexer.annotate(FILES, doc_id, {})
    assert _case_of(indexer, FILES, doc_id) == {}
    indexer.annotate(FILES, _doc_id(cluster, agent_id, "f2"), {"status": "kept"})

    _clean(client, cluster, agent_id, [FILES])
    assert indexer.wait_for_docs(agent_id, 0) == []
    _send(client, cluster, agent_id, _values(FILES, ["f1", "f2"]))

    assert len(indexer.wait_for_docs(agent_id, 2)) == 2
    assert _case_of(indexer, FILES, doc_id) is None
    assert _case_of(indexer, FILES, _doc_id(cluster, agent_id, "f2")) == {"status": "kept"}


def test_the_scan_lane_restores_too(client, cluster, indexer, agent_id):
    """A VD-flagged clean runs on the ordinary pipeline and its resend rides the scan lane: both share what
    was kept."""
    doc_id = _doc_id(cluster, agent_id, "pkg-1")
    package = [{"id": "pkg-1", "index": PACKAGES, "data": {"package": {"name": "openssl", "version": "1.0"}}}]
    before = _metrics(client)
    _send(client, cluster, agent_id, package, module="syscollector", option="vdsync")
    indexer.refresh()
    indexer.annotate(PACKAGES, doc_id, {"status": "open"})

    _clean(client, cluster, agent_id, [PACKAGES], module="syscollector", option="vdsync")
    assert indexer.wait_for_docs(agent_id, 0) == []
    _send(client, cluster, agent_id, package, module="syscollector", option="vdsync")

    assert len(indexer.wait_for_docs(agent_id, 1)) == 1
    assert _case_of(indexer, PACKAGES, doc_id) == {"status": "open"}
    # Both sends rode the scan lane (the clean does not).
    assert _moved(before, _metrics(client), "vd.scans.skipped") == 2


def test_a_resend_through_another_node_is_not_restored(client, second_client, cluster, indexer, agent_id):
    """What is kept lives in the memory of the node that ran the clean: a resend that reaches another node
    creates the documents without their annotations."""
    doc_id = _doc_id(cluster, agent_id, "f1")
    _send(client, cluster, agent_id, _values(FILES, ["f1"]))
    indexer.refresh()
    indexer.annotate(FILES, doc_id, {"status": "open"})
    before = _metrics_with_a_fresh_gauge(client, cluster, agent_id)
    _clean(client, cluster, agent_id, [FILES])
    assert indexer.wait_for_docs(agent_id, 0) == []
    assert _moved(before, _metrics(client), "sync.case_stash.entries") == 1

    _send(second_client, cluster, agent_id, _values(FILES, ["f1"]))

    assert len(indexer.wait_for_docs(agent_id, 1)) == 1
    assert _case_of(indexer, FILES, doc_id) is None
    # Nothing stays kept on the first node for the tests that follow.
    assert client.delete_agent({"agent_id": agent_id}).status == 200
