# Inventory Sync Server Test Tools

Four things live with the module's sources: a raw HTTP sender for the transport and routes, a
driver for the whole-agent deletion, a full integration driver that exercises the pipeline together
with the real vulnerability scanner (doubling as the QA suite's server harness), and the
integration QA suite itself.

## `send_sync.py` — UDS smoke sender

> **Not shipped:** `send_sync.py` and `send_delete_agent.py` exist only in the source tree under `src/wazuh_modules/inventory_sync_server/tools/`; the DEB/RPM manager packages do not install them. Copy them to the manager host from a checkout to use them.

`src/wazuh_modules/inventory_sync_server/tools/send_sync.py` is a standard-library-only Python
script (it runs on the manager's embedded interpreter without installing anything) that speaks the same bytes remoted puts on the wire: HTTP/1.1 over an
`AF_UNIX` stream, `Content-Length` delimited, `Connection: close`. Useful to probe a live module
and to reproduce the transport-level rejections below by hand.

Run it from the manager's home directory so the default relative socket path resolves, or pass
`--socket` with an absolute path.

The scripts' shebang asks for a system `python3`, which a manager host may not have, so the
examples run them with the manager's embedded interpreter; give the path the script was copied to.

```bash
# Liveness probe (expects 200)
/var/wazuh-manager/framework/python/bin/python3 send_sync.py --health

# Junk payload to POST /stateful (expects 400: not a valid FullSession)
/var/wazuh-manager/framework/python/bin/python3 send_sync.py --size 1024

# Missing identity header (expects 400)
/var/wazuh-manager/framework/python/bin/python3 send_sync.py --agent-id ""

# Unknown route (404) and wrong verb (405 + Allow header)
/var/wazuh-manager/framework/python/bin/python3 send_sync.py --bad-route
/var/wazuh-manager/framework/python/bin/python3 send_sync.py --method PUT

# A session declaring more than the total in-flight budget (expects 413)
/var/wazuh-manager/framework/python/bin/python3 send_sync.py --size 335544320

# 100 requests to an unknown route, to watch the throttled 404 log line aggregate
/var/wazuh-manager/framework/python/bin/python3 send_sync.py --bad-route --repeat 100 --quiet
```

Options: `--socket`, `--path` (default `/stateful`), `--method`, `--size`, `--repeat`,
`--content-type`, `--timeout`, `--agent-id` (the `X-Wazuh-Agent-Id` header remoted would set;
empty string omits it), `--health`, `--bad-route`, `--quiet`. The exit code is `0` only when every
response was a 2xx, so it can anchor a shell check.

The server answers an over-budget request from its headers and closes the connection without
reading the body, so the tool's write of the rest of the body fails; it then reads the `413` already
waiting on the socket and prints it. Only when no answer arrived does it report the write error
(`failed: [Errno 32] Broken pipe`).

Sending a VALID session requires a FlatBuffers `FullSession` body, which this script deliberately
does not build — that is the integration driver's job below.

## `send_delete_agent.py` — whole-agent deletion driver

`src/wazuh_modules/inventory_sync_server/tools/send_delete_agent.py` takes the same
standard-library-only approach, aimed at `POST /_internal/agents/delete`: it speaks the bytes
**the Task Manager's dispatcher** puts on the wire — the agent id in the body, no headers — so it
exercises the real deletion rather than an approximation. The endpoint is manager-internal and
UDS-local (remoted has no downstream route to it), so this script (or `curl --unix-socket`) is how
to drive it by hand.

The deletion covers the whole scope — `wazuh-states-*` by delete-by-query, `wazuh-agent-config` and
`wazuh-agent-stats` by document id (see the
[deletion semantics](api-reference.md#whole-agent-deletion-semantics)). `--verify` counts the agent's documents on the
indexer before and after, which is the only way to see what the `200` actually did: the endpoint
answers the same `{"status":"ok"}` whether it deleted thousands of documents or none.

`--verify` reads the indexer with the indexer's admin client certificate (`--cert` / `--key`), so it
works only where that certificate is available: a manager node of a distributed deployment does not
have it, and the tool exits `2` with `could not read the indexer`. There, run the count on a host
that holds the certificate, once per index of the scope (`wazuh-states-*`, `wazuh-agent-config`,
`wazuh-agent-stats`):

```bash
curl -sk --cert admin.pem --key admin-key.pem -H 'Content-Type: application/json' \
  "https://<indexer>:9200/wazuh-states-*/_search?size=0" \
  -d '{"query":{"term":{"wazuh.agent.id":"900"}}}'
```

`--verify` refreshes the indices itself before counting, which is what makes its numbers meaningful:
the server does NOT refresh before its delete-by-query (see the
[deletion semantics](api-reference.md#whole-agent-deletion-semantics)), so a document the agent's
last session wrote inside the index refresh interval can survive a `200`. When `--verify` reports a
non-zero count after a successful deletion, that window — not a failed request — is the usual cause,
and re-running the deletion clears it.

```bash
# Delete agent 900; proves the UDS hop and the status, nothing more
/var/wazuh-manager/framework/python/bin/python3 send_delete_agent.py --agent-id 900

# Count the agent's documents before and after (needs indexer certificates)
sudo /var/wazuh-manager/framework/python/bin/python3 send_delete_agent.py --agent-id 900 --verify

# Prove the deletion is per agent: 900 goes, 901 is untouched
sudo /var/wazuh-manager/framework/python/bin/python3 send_delete_agent.py --agent-id 900 --verify --witness 901

# Contract checks: missing and non-numeric ids (both expect 400)
/var/wazuh-manager/framework/python/bin/python3 send_delete_agent.py --agent-id ''
/var/wazuh-manager/framework/python/bin/python3 send_delete_agent.py --agent-id not-numeric
```

Options: `--socket`, `--agent-id` (default `900`), `--timeout` (default 60 s — the deletion does
indexer I/O), `--verify`, `--witness`, `--indexer` (default `https://127.0.0.1:9200`: pass `--indexer https://<indexer>:9200`
with the host from `/var/wazuh-manager/bin/wazuh-manager-conf get indexer.hosts` unless the indexer runs on this host, so
the indexer's admin client certificate is never presented to a local service that is not it), `--cert` /
`--key` (default the indexer's `admin.pem` / `admin-key.pem` under `/etc/wazuh-indexer/certs/`),
`--client-keys` (default `/etc/wazuh-manager/client.keys`), `--force`. It exits `0` on a `200` (with `--verify`, only when no document is left), `1` otherwise, and
`2` when it refuses to run or cannot read the indexer.

Three guards worth knowing, all of them there because their absence produces a *reassuring* wrong
answer:

- **It refuses an agent that is enrolled in `client.keys`**, unless `--force`. Deleting a live
  agent's documents destroys inventory that only a full agent resync restores.
- **With `--verify`, it aborts when the indexer cannot be read** (bad certificates, indexer down)
  instead of reporting every count as zero.
- **It warns when the agent has no documents to begin with.** A deletion that answers `200` having
  found nothing proves nothing; seed first with `POST /config` and `POST /stats` (see
  `src/remoted/remoted_module/tools/send_agent_json.py`), and remember both are queued on the
  `agent-state` bucket, so wait for the documents to appear before deleting.

## `inventory_sync_server_testtool` — integration driver

The C++ driver behind the vulnerability-detection integration workflow
(`src/wazuh_modules/vulnerability_scanner/qa/test_efficacy_log.py`). It boots the REAL module pair —
the vulnerability scanner and this server, in one process — converts a JSON description into one
FlatBuffers `Message{FullSession}` per input file, and POSTs it to the server's real UDS socket
with the `X-Wazuh-Agent-Id` header, exactly as remoted would. Because a VD `200` guarantees
scan-then-ingest, the driver needs no scan-completion polling: the HTTP status IS the outcome.

Built as the `inventory_sync_server_testtool` CMake target (into `src/build/bin/`); sources in
`src/wazuh_modules/inventory_sync_server/testtool/`.

```text
inventory_sync_server_testtool <input.json>|<directory>
                               [--config <file>]        # module config: clusterName + <indexer> block
                               [--logFile <file>]       # scanner log lines, "function():message" format
                               [--wait <seconds>]       # settle time after the last session (default 3)
                               [--feed-timeout <secs>]  # how long to retry 503 feed-not-ready (default 300)
                               [--verbose]

inventory_sync_server_testtool --serve [--no-vd] [--config <file>] [--logFile <file>]   # QA harness mode
```

Behavior worth knowing:

- A `503` with `Retry-After` (the CVE feed still downloading, or the scanner still starting up)
  is retried, honoring the header, until `--feed-timeout` expires — so a test run can start
  before the feed finished seeding. Each refused attempt has already indexed the session's
  inventory; the retry is for the scan.
- A directory input processes every `*.json` in it, sorted, as one session each.
- The exit code is non-zero if any session did not answer `200`.
- `--serve` boots the module pair and keeps the socket open until SIGTERM/SIGINT instead of
  feeding inputs; `--no-vd` additionally skips the vulnerability scanner facade, which makes
  VD-flagged sessions resolve as the legitimate-skip row (index + `200`) with no CVE feed
  involved. This is how the integration QA gets a real server to talk to.

### Input format

```json
{
  "Start": {
    "agentid": "001",
    "module": "syscollector",
    "option": "VDFirst",
    "mode": "delta",
    "agentname": "test-agent-001",
    "agentversion": "5.0.0",
    "architecture": "x86_64",
    "hostname": "test-host",
    "osname": "Ubuntu",
    "osplatform": "ubuntu",
    "ostype": "linux",
    "osversion": "22.04",
    "groups": ["default"],
    "indices": ["wazuh-states-inventory-packages"],
    "feed_offset": 12345
  },
  "data_values": [
    {
      "operation": "upsert",
      "index": "wazuh-states-inventory-packages",
      "id": "document-id-1",
      "payload": {"package": {"name": "openssl"}, "checksum": {"hash": {"sha1": "..."}}}
    }
  ],
  "data_context": [
    {"index": "wazuh-states-inventory-system", "id": "os-1", "payload": {"host": {"os": {"name": "Ubuntu"}}}}
  ]
}
```

Only `Start` is required. Every `Start` field has a default: `option` is `VDSync` (`VDFirst`,
`VDSync` or `Sync`), `mode` is `delta` (`check` or `ModuleCheck` select `ModuleCheck`), `module` is
`syscollector`, `agentid` is `001`, `groups` is `["default"]`, and `indices` is inferred from the
data. `operation` is `upsert` or `delete`.

Index inference when `index` is omitted: a payload with `package.hotfix` maps to
`wazuh-states-inventory-hotfixes`, any other `package` to `wazuh-states-inventory-packages`, and a
`host` to `wazuh-states-inventory-system`.

`Start.feed_offset` matters only for `VDFirst`/`VDSync` sessions: the server rejects one whose
offset doesn't match this node's current VD feed offset with `409 version_mismatch` (see
[api-reference.md](api-reference.md)). When the input JSON omits it, the driver stamps the
scanner's ACTUAL current offset instead of leaving it at 0 — queried fresh immediately before
building each session, including on every retry of the `503`-feed-not-ready loop below, so a
session built while the feed was still downloading never goes stale by the time it is resent.
Set it explicitly only to deliberately exercise the mismatch path.

The `--config` file is the same JSON the QA suite uses (`qa/config.json`): a
`clusterName` (which the driver stamps into every session's `Start.cluster_name`, since the server
answers `403` on a cluster mismatch; `cluster01` when absent), the `<indexer>` block with the hosts the module and the
scanner should reach, `username`/`password` for the indexer, and an optional `internal_options`
string of `key=value` lines handed to the indexer client's runtime as its internal options (for
example `"wazuh_modules.indexer_client_request_timeout_ms=2000"`, which the sweep IT uses to shorten
the sweep window).

## The integration QA (`qa/`)

`src/wazuh_modules/inventory_sync_server/qa/` is a pytest suite that drives the served module over
its real socket: it regenerates the Python FlatBuffers bindings from the shared schema, builds
`Message{FullSession}` buffers per scenario, POSTs them as remoted would, and asserts the FINAL
STATE in a real OpenSearch (documents, `_id` shape, the `wazuh.*` overlay) rather than protocol
acks. It covers the validation matrix and identity rejections, ingestion and per-document skips,
cleans and the composed full resync, checksum verification (including `search_after` pagination),
metadata/group reconciliation with the `global_version` guard, the agent groups/host that `/stats`
and `/config` copy from their reports, agent deletion, the on-demand scan route and the VD
legitimate-skip lane. `qa/README.md` documents how to run it locally; CI runs it in the
`5_testintegration_inventory-sync-server.yml` workflow.

## Load and performance (`tools/manager_benchmark/`)

Correctness lives in the QA above; load lives in `tools/manager_benchmark/` (plain path — outside
this book): a Go sender that reproduces the agent's wire over the module's UDS socket or through
remoted's relay. Its `contract_*` scenarios pin this module's `400`/`503` contracts under
pressure (including the admission-queue shed and the VD lane's capacity); `contract_oversized_413`
sends ~13 MB sessions, which a default manager accepts (with `wazuh_modules.inventory_sync_server_max_body_size`
at its default `0` the only limit is the 256 MiB in-flight budget), so its `413` appears only against a
smaller configured cap. Its `real_*` scenarios
replay real captured payloads, and every run scrapes `GET /metrics` (catalog:
[Metrics](metrics.md)) alongside the client-side counters. `tools/manager_benchmark/README.md`
and `SCENARIOS.md` are the entry points.

## See Also

- [API Reference](api-reference.md)
- [Schemas](flatbuffers.md)
- [Architecture](architecture.md)
