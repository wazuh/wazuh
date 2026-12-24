"""Identical versioned re-sends are written again outside the feed-not-ready loop.

Only a vulnerability-detection session that the server stores while its scanner is not ready asks the indexer to
skip documents identical to the stored ones: the agent re-sends that session unchanged until the scanner is ready.
Every other session writes them again, so the indexer stores a new version of each one. Under --no-vd the scanner
counts as ready, so both cases here take that path. The document is read back with a realtime GET, and a higher
`_seq_no` means the indexer stored a new version.
"""

from helpers.session_builder import build_session, default_start

PACKAGES = "wazuh-states-inventory-packages"


def _package(version):
    return {
        "id": "pkg-openssl",
        "index": PACKAGES,
        "version": version,
        "data": {
            "package": {"name": "openssl", "version": "3.0.2", "architecture": "amd64", "type": "deb"},
            "state": {"modified_at": "2026-11-30T10:07:12.431Z", "document_version": version},
        },
    }


def _post(client, cluster, agent_id, value, **start):
    session = build_session(default_start(agent_id, cluster, **start), {"sync_data": {"values": [value]}})
    response = client.post_stateful(session, agent_id=agent_id)
    assert response.status == 200, response.body


def _seq_no(indexer, cluster, agent_id, value):
    document = indexer.get(value["index"], f"{cluster}_{agent_id}_{value['id']}")
    assert document is not None and document.get("found", True), f"{value['id']} is not in {value['index']}"
    return document["_seq_no"]


def test_an_identical_regular_resend_is_written_again(client, cluster, indexer, agent_id):
    value = _package(5)
    _post(client, cluster, agent_id, value)
    first = _seq_no(indexer, cluster, agent_id, value)

    _post(client, cluster, agent_id, value)

    assert _seq_no(indexer, cluster, agent_id, value) > first


def test_an_identical_vd_resend_with_the_scanner_ready_is_written_again(client, cluster, indexer, agent_id):
    value = _package(5)
    _post(client, cluster, agent_id, value, option="vdfirst")
    first = _seq_no(indexer, cluster, agent_id, value)

    _post(client, cluster, agent_id, value, option="vdfirst")

    assert _seq_no(indexer, cluster, agent_id, value) > first
