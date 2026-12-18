"""Fixtures for the inventory_sync_server integration QA.

The suite attacks the REAL server over its Unix socket (the exact wire remoted
uses) and asserts final state in a REAL OpenSearch -- no agent emulation, no
protocol acks (the HTTP response IS the result).

Environment (all optional):
  INVSYNC_TESTTOOL   path to inventory_sync_server_testtool (default: src/build/bin/...)
  FLATC              path to flatc (default: src/external/flatbuffers/build/flatc)
  INDEXER_URL        an already-running OpenSearch (default: http://127.0.0.1:9200;
                     when unreachable, one is started with docker)
"""

import json
import os
import pathlib
import shutil
import subprocess
import sys
import time

import pytest

QA_DIR = pathlib.Path(__file__).resolve().parent
SRC_DIR = QA_DIR.parents[2]  # .../src
SCHEMA = SRC_DIR / "shared_modules" / "utils" / "flatbuffers" / "schemas" / "inventorySync.fbs"
GENERATED = QA_DIR / ".generated"
SOCKET_RELPATH = "queue/sockets/inventory-sync-http.sock"


def _generate_bindings():
    """flatc --python of the shared schema into .generated/ (never committed)."""
    flatc = os.environ.get("FLATC", str(SRC_DIR / "external" / "flatbuffers" / "build" / "flatc"))
    marker = GENERATED / ".from"
    if marker.exists() and marker.read_text() == str(SCHEMA.stat().st_mtime):
        return
    shutil.rmtree(GENERATED, ignore_errors=True)
    GENERATED.mkdir(parents=True)
    subprocess.run([flatc, "--python", "-o", str(GENERATED), str(SCHEMA)], check=True, timeout=60)
    for package in (GENERATED, GENERATED / "Wazuh", GENERATED / "Wazuh" / "SyncSchema"):
        (package / "__init__.py").touch()
    marker.write_text(str(SCHEMA.stat().st_mtime))


# At import time, before the test modules import helpers.session_builder.
_generate_bindings()
sys.path.insert(0, str(GENERATED))
sys.path.insert(0, str(QA_DIR))

from helpers.indexer import Indexer  # noqa: E402  (needs sys.path above)
from helpers.testtool import start_server, stop_server, testtool_path  # noqa: E402
from helpers.uds_client import ServerClient  # noqa: E402

CONFIG = json.loads((QA_DIR / "config.json").read_text())

# The production templates of the two indices the /stats and /config reports write. Both are
# `strict_allow_templates`, so installing the real ones is what makes the suite prove that the
# documents the server builds are accepted, rather than mapped dynamically by a permissive index.
INDEXER_PLUGINS_RAW = "https://raw.githubusercontent.com/wazuh/wazuh-indexer-plugins"
INDEXER_PLUGINS_STATES_PATH = "plugins/setup/src/main/resources/templates/states"
AGENT_INDEX_TEMPLATES = ("agent-stats", "agent-config")

# A permissive template with the few fields the server's own queries need typed:
# the checksum sort and the term/update-by-query filters require keyword, and a
# dynamic (text) mapping would fail the sort outright.
STATE_TEMPLATE = {
    "index_patterns": ["wazuh-states-*"],
    "template": {
        "settings": {"number_of_replicas": 0},
        "mappings": {
            "dynamic": True,
            "properties": {
                "checksum": {"properties": {"hash": {"properties": {"sha1": {"type": "keyword"}}}}},
                "state": {"properties": {"document_version": {"type": "long"}}},
                "wazuh": {
                    "properties": {
                        "agent": {
                            "properties": {
                                "id": {"type": "keyword"},
                                "name": {"type": "keyword"},
                                "version": {"type": "keyword"},
                                "groups": {"type": "keyword"},
                            }
                        },
                        "cluster": {"properties": {"name": {"type": "keyword"}}},
                    }
                },
            },
        },
    },
}


def _ensure_opensearch(url):
    indexer = Indexer(url)
    if indexer.available():
        return indexer

    # Same bring-up the sibling suites use: dockerized single node, security off.
    import docker  # local import: not needed when INDEXER_URL points at a live one

    client = docker.from_env()
    try:
        container = client.containers.get("opensearch-test")
        if container.status != "running":
            container.remove(force=True)
            raise docker.errors.NotFound("recreate")
    except docker.errors.NotFound:
        # The version line the wazuh-indexer is built on (see _require_shard_doc_sort for the floor; the
        # agent-stats/agent-config templates also need strict_allow_templates, 2.16+).
        client.containers.run(
            "opensearchproject/opensearch:3.6.0",
            detach=True,
            name="opensearch-test",
            ports={"9200/tcp": 9200},
            environment={
                "discovery.type": "single-node",
                "DISABLE_SECURITY_PLUGIN": "true",
                "DISABLE_INSTALL_DEMO_CONFIG": "true",
                "OPENSEARCH_JAVA_OPTS": "-Xms512m -Xmx512m",
            },
        )

    for _ in range(120):
        if indexer.available():
            return indexer
        time.sleep(1)
    raise RuntimeError(f"OpenSearch never became available at {url}")


def _git_refs():
    """The refs src/Makefile tries for its indexer template downloads, in the same order."""
    override = os.environ.get("GIT_REFS") or os.environ.get("INDEXER_PLUGINS_REFS")
    if override:
        return override.split()
    script = SRC_DIR.parent / "tools" / "get_git_refs.sh"
    result = subprocess.run(["bash", str(script)], capture_output=True, text=True, check=False)
    return result.stdout.split()


def _agent_index_template(name):
    """The production template `name` from wazuh-indexer-plugins, at the first ref that has it.

    The current branch comes first, so a branch named like an indexer-plugins branch tests
    against the templates being changed there."""
    import requests

    for ref in _git_refs():
        response = requests.get(f"{INDEXER_PLUGINS_RAW}/{ref}/{INDEXER_PLUGINS_STATES_PATH}/{name}.json",
                                timeout=10)
        if response.status_code == 200:
            return response.json()
    raise RuntimeError(f"Could not download the {name} index template from any of {_git_refs()}")


def _require_shard_doc_sort(url):
    """The read that keeps the `wazuh.case` annotations across a clean pages a point in time sorted by
    `_shard_doc`, which OpenSearch accepts from 3.3 on. An older node would fail those tests one by one with
    no visible cause, so the suite stops here instead."""
    import requests

    number = requests.get(url, timeout=10).json()["version"]["number"]
    if tuple(int(part) for part in number.split(".")[:2]) < (3, 3):
        raise RuntimeError(f"the indexer at {url} is OpenSearch {number}; this suite needs 3.3 or later "
                           "(remove a stale `opensearch-test` container, or point INDEXER_URL at a newer node)")


@pytest.fixture(scope="session")
def indexer():
    import requests

    url = os.environ.get("INDEXER_URL", CONFIG["indexer"]["hosts"][0])
    client = _ensure_opensearch(url)
    _require_shard_doc_sort(url.rstrip("/"))
    response = requests.put(f"{url.rstrip('/')}/_index_template/qa-wazuh-states",
                            json=STATE_TEMPLATE, timeout=10)
    response.raise_for_status()
    for name in AGENT_INDEX_TEMPLATES:
        response = requests.put(f"{url.rstrip('/')}/_index_template/qa-{name}",
                                json=_agent_index_template(name), timeout=10)
        response.raise_for_status()
    yield client


def _run_server(tmp_path_factory, name):
    """The real module pair booted by the testtool's --serve mode (see helpers/testtool.py)."""
    workdir = tmp_path_factory.mktemp(name)

    config = dict(CONFIG)
    # Override only the host, keeping whatever else config.json declares.
    config["indexer"] = {**CONFIG["indexer"],
                         "hosts": [os.environ.get("INDEXER_URL", CONFIG["indexer"]["hosts"][0])]}

    process, socket_path = start_server(testtool_path(), workdir, config)
    yield {"socket": str(socket_path), "cluster": config["clusterName"]}
    stop_server(process)


@pytest.fixture(scope="session")
def server(indexer, tmp_path_factory):
    yield from _run_server(tmp_path_factory, "server")


@pytest.fixture(scope="session")
def second_server(indexer, tmp_path_factory):
    """A second, independent instance on the same indexer: what a second manager node is to the indexer."""
    yield from _run_server(tmp_path_factory, "second_server")


@pytest.fixture()
def client(server):
    return ServerClient(server["socket"])


@pytest.fixture()
def second_client(second_server):
    return ServerClient(second_server["socket"])


@pytest.fixture()
def cluster(server):
    return server["cluster"]


@pytest.fixture(autouse=True)
def clean_states(indexer):
    """Every test starts from empty state indices."""
    indexer.delete_states()
    yield


_AGENT_COUNTER = iter(range(100, 100000))


@pytest.fixture()
def agent_id():
    """A fresh 3-digit-padded agent id per test, so runs never share documents."""
    return f"{next(_AGENT_COUNTER):03d}"
