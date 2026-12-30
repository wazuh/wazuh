# Inventory Sync Server Module

Manager-side synchronization service for agent state data, exposed over an HTTP/1.1 Unix domain
socket (`queue/sockets/inventory-sync-http.sock`) by `wazuh-manager-modulesd`. A whole synchronization
session travels as ONE FlatBuffers `Message{FullSession}` request through
[Remoted](../remoted/README.md)'s authenticated `POST /stateful` route, and the HTTP response
relayed back to the agent IS the session result — no acks, no retransmission, no session store.

## Key Features

- **One request = one session** (`FullSession`): delta data, cleans, integrity checksums, and
  metadata/group reconciliation, all answered synchronously with the contract's status codes
  (`200` ok/noop, `400`, `403` identity mismatch, `409` checksum mismatch (or `version_mismatch`
  for a VDFirst/VDSync session whose `feed_offset` is stale), `413` over budget, `500` failed and the session must be sent again (the indexer rejected items of the batch, or a vulnerability scan failed), `503` + optional `Retry-After`; no `Retry-After` when the indexer answered `5xx` to a checksum read).
- **Per-agent ordering by construction**: sessions are applied by workers sharded on the agent id
  (one indexer connector per worker, group-commit bulk flushes), so two requests of the same agent
  can never be reordered.
- **Synchronous vulnerability scanning**: sessions with option `VDFirst`/`VDSync` run through a
  dedicated scan lane that indexes their inventory first and then executes the
  [Vulnerability Scanner](../vulnerability-scanner/README.md) — a `200` guarantees the scan ran AND
  the inventory was flushed (on a node that runs no scanner the inventory is indexed without a scan,
  and still answered `200`). The inventory stays indexed whatever the scan does: a failed scan
  answers `500`, a stale `feed_offset` `409`, and a still-downloading CVE feed, or a scanner enabled
  here but still starting up, `503 + Retry-After`; the agent re-sends the session for the scan.
- **Agent deletion endpoint** (`POST /_internal/agents/delete`): manager-internal and UDS-local,
  called by the Task Manager's dispatcher to execute a durable deletion task that
  `wazuh-manager-authd` created when the agent was removed. It reaches every index holding
  the agent's documents in two halves, one per writer: `wazuh-states-*` by delete-by-query on the
  agent's worker shard (so it orders correctly against in-flight sessions of that same agent), and
  the `wazuh-agent-config` / `wazuh-agent-stats` documents by document id, deleted through the
  `agent-state` bucket that writes them (so it orders after a `/config` or `/stats` report that bucket
  has accepted, and a best-effort sweep removes what a late write leaves). The whole deletion runs in
  the agent's shard worker. It answers at COMPLETION — the `200` means the delete-by-query ran and
  flushed and the by-id deletes were confirmed — which is what lets the task be recorded as `completed`
  and have that mean purged.
- **On-demand scan endpoint** (`POST /_internal/vd/scan`): manager-internal and UDS-local, called by
  the Task Manager's dispatcher to rescan one agent on the same scan lane, so the scan can never run
  while a session of that agent is being applied. Also answered at completion.
- HTTP/1.1 over a Unix domain socket, so no TCP port is exposed; admission control before a body is
  read (in-flight byte budget, connection cap); two-phase shutdown; the socket does not open until
  the indexer session and connectors are constructed successfully.

## Components

- [Architecture](architecture.md) - the request pipeline, the sync workers, the vulnerability
  scan lane, agent deletion, transport, startup gate, shutdown, and the design decisions
- [API Reference](api-reference.md) - the routes, their statuses and their bodies
- [Configuration](configuration.md) - the internal options, their ranges and their defaults
- [Metrics](metrics.md) - the `GET /metrics` catalog, each metric with the option it helps size
- [Schemas](flatbuffers.md) - the FullSession FlatBuffers contract
- [Test Tools](test-tools.md) - the UDS drivers (smoke sender, agent-deletion driver), the
  integration test driver and the QA suite

## Routes

| Route | Caller | Purpose |
| --- | --- | --- |
| `POST /stateful` | Remoted (relaying agents) | Apply one whole synchronization session |
| `POST /_internal/agents/delete` | The Task Manager's dispatcher | Delete every document of an agent, across `wazuh-states-*`, `wazuh-agent-config` and `wazuh-agent-stats`. Agent id in the body; answered at completion |
| `POST /_internal/vd/scan` | The Task Manager's dispatcher | Rescan one agent's stored inventory for vulnerabilities. Agent id in the body; answered at completion |
| `POST /stats`, `POST /config` | Remoted (relaying agents) | Agent stats/config documents |
| `GET /` | anyone local | Liveness probe |
| `GET /metrics` | anyone local (operators, the benchmark harness) | Runtime statistics as JSON — full catalog in [Metrics](metrics.md) |

## Overview

1. An agent POSTs a whole session to `wazuh-manager-remoted` over authenticated HTTPS
   (`POST /stateful`, a `wazuh-agent+jwt` bearer per agent).
2. Remoted forwards the FlatBuffer verbatim to this module's Unix socket, adding the authenticated
   agent id as the `X-Wazuh-Agent-Id` header.
3. This module verifies the buffer, cross-checks the session's identity against that header (`403`
   on mismatch) and against this manager's cluster name, and applies the session on the agent's
   worker shard — through the vulnerability scan lane first when the session asks for it.
4. The response travels back through Remoted to the agent as its own HTTP response: `200` means
   applied AND flushed to the indexer (and scanned, for VD sessions); any other status tells the
   agent exactly what to do next (retry, resync, or fix the request).

## What flows through it (use cases)

Five agent-side producers feed this one pipeline: **Syscollector** (hardware, OS, packages,
processes, ports, networks, users, groups, services... → `wazuh-states-inventory-*`),
**Syscollector's VD sessions** (the package/OS data that drives vulnerability detection), **FIM**
(files and Windows registry → `wazuh-states-fim-*`), **SCA** (policy checks →
`wazuh-states-sca`), and **agent-info** (metadata and group membership reconciliation across the
agent's documents). The situations an operator will recognize:

- **First connection**: the agent sends each module's full state — large single sessions (a
  Windows FIM registry corpus can be one ~26 MB session, which is what remoted's zstd request
  compression exists for).
- **Steady state**: small periodic deltas per module.
- **Checksum reconciliation**: the agent periodically sends a checksum-of-checksums
  (`ModuleCheck`). A `409` answer is one mismatch observation: the agent repeats the check, and a
  mismatch confirmed on every attempt makes it full-resync that module. A third result: if the
  indexer answered `5xx` to the checksum read, the session is answered `503` (no `Retry-After`,
  never `409`) and the check ends there without a verdict, also when it follows a `409`: no
  resync happens. The agent's sender retries the same request within its attempt budget first, so
  one refused check is answered `503` more than once; the check ends when the last of those
  answers reaches the agent's sync protocol, and the agent tries again at its next periodic check.
- **Full resync**: two ordinary requests — clean the module's indices, then re-send the full
  dataset. Their order is guaranteed by the per-agent worker shard.
- **Agent deletion**: when an agent is removed, authd records a deletion task and the Task Manager's
  dispatcher calls `POST /_internal/agents/delete`, purging every document of that agent across
  `wazuh-states-*`, `wazuh-agent-config` and `wazuh-agent-stats` (this is why deleting an agent also
  removes its data from the dashboard). The task is durable, so an indexer outage delays the purge
  rather than losing it.

## FAQ (operations)

- **Why am I seeing `503`s under load?** Five gates shed on purpose rather than queueing
  unboundedly: the connection cap, the in-flight byte budget, the per-agent cap on pending
  sessions, the pipeline's admission queue, and the VD lane's capacity — see the
  [503 troubleshooting entry](configuration.md#requests-are-answered-503-under-load) for which
  option matches which gate. Sheds are expected backpressure: agents retry on their own.
- **What does `Retry-After` mean?** Two `503`s carry it. One is the CVE feed still downloading, or
  the vulnerability scanner enabled here but still starting up: the vulnerability-detection session's
  inventory is indexed, its scan is deferred, and the agent sends the same session again: between the
  attempts of one synchronization it waits the larger of `Retry-After` and its own backoff, and once those
  attempts are spent it sends the session on its next synchronization cycle. The other is a by-query that ran out of its version-conflict allowance against a
  competing writer. No other `503` carries it, including the one for a checksum read the indexer
  answered `5xx`: the agent's own backoff schedules that retry.
- **Why did an agent full-resync out of nowhere?** Its `ModuleCheck` answered `409` on every
  attempt of the check — the manager-side checksum of that module's documents did not match the
  agent's. The resync is the repair, not the problem.
- **I deleted an agent and its documents are still in the indexer.** The purge is a durable
  `agent_delete_indexer` task that authd records and the [Task Manager](../task_manager/README.md)
  runs no earlier than `authd.purge_delay` (120 s by default) after the removal, then retries with no
  attempt budget until it gets a `200`. So first check whether it has run yet: while the indexer is
  unhealthy this module answers it `503` and logs a throttled `WARNING` (`Rejected ... agent
  deletion(s) with 503 ... no configured indexer host is currently healthy`). Once it succeeds the
  module logs `Deletion of agent <id> state documents completed`. Documents can still survive a
  successful deletion in two narrow cases: a `wazuh-states-*` document written inside the index
  refresh interval is invisible to the deletion's search, and a late `/stats` or `/config` write
  (one that timed out on an indexer node and was applied there after the delete) can recreate its
  document; a best-effort sweep removes the latter a little over a request-timeout later (see
  [Architecture](architecture.md#the-post-deletion-sweep)). The by-id deletes themselves are no longer
  fire-and-forget: the `200` is sent only once the indexer confirmed them, and a stop or an indexer
  failure in between answers `503` so the task is retried. Repeating the deletion clears what is left;
  it is idempotent, so re-running it is always safe. `src/wazuh_modules/inventory_sync_server/tools/send_delete_agent.py --verify` repeats it and
  counts the agent's documents before and after, which is the quickest way to see what a `200`
  actually did; it needs the indexer's admin client certificate, which a manager node of a
  distributed deployment does not have (see [Test Tools](test-tools.md) for the indexer query to
  run instead).
- **Where are the metrics?** `GET /metrics` on the module's socket, UDS-local (agents can never
  reach it): `curl -s --unix-socket /var/wazuh-manager/queue/sockets/inventory-sync-http.sock
  http://localhost/metrics`. Shard depths/bytes tell you whether load is skewed;
  `sync.pipeline.shed.total` counts admission-queue sheds; `vd.lane.*` covers the scan lane;
  `server.*` the transport's own budget and session levels. The full catalog — each metric with
  the setting it helps size — is in [Metrics](metrics.md); the envelope in the
  [API reference](api-reference.md#get-metrics).
- **What should I tune first?** If the admission queue sheds while CPUs sit idle, raise
  `sync_workers` — the queue (`sync_queue_bytes`) is a buffer, not throughput. Raise the byte
  budget or the connection cap only when those specific gates are the ones logging. Every option:
  [configuration](configuration.md).

## Related Modules

- [Remoted](../remoted/README.md) - relays agent sessions to this module.
- [Task Manager](../task_manager/README.md) - its dispatcher drives the agent-deletion and on-demand
  scan routes.
- [Vulnerability Scanner](../vulnerability-scanner/README.md) - executed synchronously by the scan
  lane for VD sessions; coordinates feed-update scans through a shared per-agent registry.
- [Keystore](../keystore/README.md) - the encrypted credential store the indexer connectors read.
- [Indexer Client](../indexer_client/README.md) - the library this module reaches the indexer through, in
  the runtime modulesd owns, configured by the
  [`indexer_client_*` options](../indexer_client/configuration.md#the-wazuh_modulesindexer_client_-family).

## Development

Two in-repo companions to these pages (plain paths — they live outside this book):

- `src/wazuh_modules/inventory_sync_server/README.md` — the developer's map of the module: the
  functional/non-functional requirements catalog, the full set of design decisions (D1–D40), the
  annotated schema, the developer FAQ, and where to touch what.
- `tools/manager_benchmark/` — the load harness: the same wire as a real fleet over UDS or
  through remoted, the `contract_*` scenarios that pin this module's `400`/`413`/`503` contracts,
  and real captured payloads for production-shaped sessions.
