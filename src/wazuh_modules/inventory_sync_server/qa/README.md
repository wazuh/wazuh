# inventory_sync_server — integration QA

End-to-end tests of the real server over its real Unix socket, asserting final
state in a real OpenSearch. No agent emulation and no protocol acks: a session
is ONE `POST /stateful` whose HTTP response IS the result, so the suite builds
FlatBuffers `Message{FullSession}` buffers in Python and reads documents back
from the indexer.

## How it runs

- `conftest.py` regenerates the Python FlatBuffers bindings from the shared
  `inventorySync.fbs` (into `.generated/`, never committed) with `flatc`.
- The server under test is the real module pair booted by
  `inventory_sync_server_testtool --serve --no-vd --config config.json` in a
  temp directory; the suite talks to `queue/sockets/inventory-sync-http.sock` there.
  `--no-vd` keeps the vulnerability scanner facade down, which makes VD-flagged
  sessions take the scan lane and resolve as D22's *legitimate skip* (index +
  200) — deterministic, no CVE feed required. The scan-gating rows (failed
  scan → 500) are unit-suite territory; the real-scanner path belongs to the
  vulnerability-detection integration workflow.
- OpenSearch: an already-running one at `INDEXER_URL` (default
  `http://127.0.0.1:9200`) is used as-is; otherwise a single-node container
  (`opensearch-test`, OpenSearch 3.6, security disabled) is started via
  docker. An already-running node must be OpenSearch 3.3 or later as well (the
  suite stops at start-up otherwise): the annotation tests need the
  point-in-time sort `_shard_doc`, which an older node rejects (the server
  then cleans without keeping annotations). A minimal index template is
  installed so the fields the server's own
  queries sort and filter on (`checksum.hash.sha1`, `wazuh.agent.id`, ...) are
  `keyword`. The production `wazuh-agent-stats` and `wazuh-agent-config`
  templates are installed as they are, downloaded from wazuh-indexer-plugins
  with the same ref walk as the build (`tools/get_git_refs.sh`, or `GIT_REFS`):
  they are `strict_allow_templates`, so a document that does not fit them fails
  the suite instead of being mapped dynamically.
  Note that the container runs with the security plugin DISABLED, so nothing
  here exercises indexer permissions — a role whose write/delete privileges do
  not cover the `wazuh-agent-config` / `wazuh-agent-stats` patterns would pass
  this suite and fail in production.
- `config.json` carries only the indexer host and the credentials: there is no flush timer to tune any more.
  `POST /config` and `POST /stats` post into the `agent-state` bucket of the indexer client, which sends on its
  own size and age bounds (age 5 s by default), so a test that reads one of those two indices back waits up to
  that age; `test_delete_agent.py` budgets for it. The testtool also takes an optional `internal_options` string
  (`key=value` lines of the indexer client runtime's options): `test_agent_sweep.py` boots a server of its own
  with `wazuh_modules.indexer_client_request_timeout_ms=2000`, which shortens the post-deletion sweep window.

## Running locally

```bash
# once: build the harness
cmake --build src/build --target inventory_sync_server_testtool -j

cd src/wazuh_modules/inventory_sync_server/qa
pip install -r requirements.txt
python -m pytest
```

Environment overrides: `INVSYNC_TESTTOOL` (harness binary), `FLATC`,
`INDEXER_URL`, `QA_RACE_ROUNDS` and `QA_RACE_DOCS` (size of the race test).

## What is covered

| File | Contract |
|---|---|
| `test_transport_and_validation.py` | Health probe, strand-side 400s (missing, non-numeric or non-canonical identity header, another spelling of the claimed agent id, empty or junk body, non-FullSession message, empty values D8, checksum shape) + the `mode`×`payload` matrix + identity/cluster 403 + agent-id padding + unknown route `404` / wrong verb `405` |
| `test_ingestion.py` | ModuleDelta×SyncData: `_id` shape, the authoritative `wazuh.*` overlay (anti-impersonation), deletes, multi-index sessions, per-document skips (forbidden index, empty id, malformed JSON, vulnerabilities write-protection), no-op 200, idempotent re-POST, contexts not indexed |
| `test_cleans_and_resync.py` | Cleans single/multi-index (agent-scoped, deduplicated), forbidden-index noop, and the composed full resync (D19: Cleans + ModuleDelta) |
| `test_annotations_resync.py` | The user's `wazuh.case` annotations across a full resync: kept before the clean and given back when the resend creates the document (plain and versioned upserts, both lanes, two resyncs in a row), never onto a document that already exists nor onto another agent's; dropped by an item delete and by the agent's deletion; an empty annotation is not kept; a resend through another node is not restored; the `sync.case_stash.*` statistics each case moves |
| `test_checksum.py` | **ModuleCheck for real** (the legacy suite's hole): match, mismatch→409, agent scoping, `search_after` pagination past 1000 documents, empty-set aggregate |
| `test_metadata_groups.py` | MetadataDelta/GroupDelta across declared indices, the `global_version` stale-writer guard, MetadataCheck repair-if-needed, forbidden-indices noop |
| `test_agent_reports_metadata.py` | The root `agent` object of `POST /stats` and `POST /config`: groups and host copied into `wazuh.agent.groups`/`wazuh.agent.host` (the agent's `name` is not), a report without it indexed with neither, and a bad value left empty rather than turning the report into a 400 |
| `test_delete_agent.py` | `POST /_internal/agents/delete`: agent-scoped wipe across the whole deletion scope — `wazuh-states-*` by query, **plus** `wazuh-agent-config` and `wazuh-agent-stats` by document id, one Group on the `agent-state` bucket that writes them — 404-as-success retries (an agent with no `wazuh-agent-*` indices answers 200 and creates none), body validation (including both JSON spellings of the agent id), FIFO vs the agent's own sessions, and a `/config`/`/stats` report still pending in that bucket when the deletion runs (cancelled, or ordered ahead of its delete, so it cannot land afterwards). The tests refresh the indices before deleting, because the server does not. The route answers at COMPLETION — the by-query done and flushed, the by-id deletes resolved — so these cases deliberately do **not** poll for the purge: the documents are already gone when the response arrives, and the absence of a `wait_for_docs()` IS the assertion. Carries one **skipped** test recording the remaining known limitation: a `wazuh-states-*` document written inside the index refresh interval survives the deletion |
| `test_agent_sweep.py` | The post-deletion sweep, on a server of its own (request timeout 2 s, so a 7 s window): a `wazuh-agent-stats` document written straight into the indexer after the deletion's 200 — as a node that had timed out on the report would apply it — is gone within two windows, and `sync.agent_delete.sweep.residual` on `GET /metrics` grew by exactly that one |
| `test_identical_resends.py` | Identical versioned re-sends outside the feed-not-ready loop — a regular sync and a VD session with the scanner ready — are written again (a higher `_seq_no` on a realtime GET): only VD sessions stored while the scanner is not ready ask the indexer to skip unchanged documents. Not covered here: what that skipping script does on an indexer (an identical re-send stored as a no-op, changed content at the same version written). It needs a server whose scanner reports the feed as not ready, which this harness cannot start: the unit suites pin which sessions choose it, and `indexer_client_opensearch_test` (`OpenSearchPreserve.SkipUnchangedLeavesAnIdenticalDocumentUntouched`) runs the script against an indexer |
| `test_vd_lane.py` | VD-flagged sessions under `--no-vd`: the legitimate-skip row indexes + 200, VD Cleans take the normal pipeline, and `GET /metrics` reflects the lane traffic. Also `POST /_internal/vd/scan`, the on-demand rescan the Task Manager drives: answered at COMPLETION, agent id read from the body with no agent header, body rejections, and nothing indexed (it carries no inventory). Under `--no-vd` its outcome is `503 {"error":"no vulnerability scanner on this node"}` — deliberately not a `200`, which the dispatcher records as `completed` and therefore as a scan that ran; retrying is bounded by `vd_scan`'s attempt budget, so the row dead-letters instead of looping. The Ok path needs a real scanner and runs in the vulnerability-detection integration workflow |
| `test_concurrent_group_update.py` | A sync session and a group or metadata session of one agent applied at once by two server instances (two manager nodes on one indexer): no `200` for a session whose data is missing, plus a one-instance control. The versioned upsert carries `retry_on_conflict` and a 409 that survives it is retried on the `inventory` bucket, then fails the session. Starts a second server instance. Timing dependent: the default is 20 rounds of 3000 documents in each of four cases, tune with `QA_RACE_ROUNDS` and `QA_RACE_DOCS` |

Deliberately NOT here: capacity/budget rejections (413/503) and scan-failure
gating need injected limits/scanners — both are pinned by the unit suite; and
the feed-download 503 + Retry-After path runs in the VD integration workflow.
