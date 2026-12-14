# Remoted Architecture

## Overview

`remoted` is the communication gateway between Wazuh agents and the manager. It handles secure
connections, authentication, message routing, and event forwarding to the engine.

It runs **two independent channels**, and they share almost nothing — not their transport, their
authentication, their threading, nor their code:

| | HTTPS agent API | Legacy channel |
| --- | --- | --- |
| Port | `1517` | `1514` |
| Transport | TLS 1.3 over TCP | TCP or UDP, payloads encrypted with AES (or Blowfish, when the 4.x agent is set to it) |
| Authentication | per-request `wazuh-agent+jwt` bearer token (HS256) self-signed with the agent's pre-shared key | encryption key derived from the agent's `client.keys` entry |
| Direction | agent-initiated requests only; work is handed back in responses | the manager can send to the agent unprompted (requests, shared files) |
| Enabled | always | only when `<remote><legacy>` is present and enabled — an absent `<legacy>` block is off, the installer writes it on ([`legacy.enabled`](configuration.md#legacyenabled)) |
| Serves | 5.x agents | 4.x agents |
| Implemented in | C++ (`remoted_module`) | C |

A 5.x agent uses the HTTPS API exclusively — it has no legacy code path at all. The legacy channel
exists to keep 4.x agents working during a migration. The installer writes
`<legacy><enabled>yes</enabled>`, so it runs on an installed manager until an operator turns it off;
when `<remote><legacy>` is absent or disabled, `start_legacy_subsystems()` is a no-op: no listener is bound, and the legacy keystore,
metadata cache, event queue and dispatcher threads are never created.

## High-Level Architecture

```mermaid
flowchart LR
    A5["Wazuh agent 5.x"]
    A4["Wazuh agent 4.x"]

    subgraph MGR["Wazuh Manager — wazuh-manager-remoted"]
        direction TB
        subgraph HTTPS["HTTPS server (C++, remoted_module) — :1517"]
            AUTH["Auth middleware<br/>JWT bearer + registered address"]
            EP["Endpoints<br/>/ · cacerts · crl · enroll · stateless · stateful<br/>control · download · stats · config · scan/vd"]
            BUD["In-flight byte budget<br/>+ deferred-work limiter"]
        end
        subgraph LEG["Legacy pipeline (C) — :1514"]
            LIS["TCP/UDP listener<br/>+ decryption"]
            META["Metadata cache<br/>(OSHash)"]
            EQ["Event queue<br/>(round-robin)"]
            DISP["Batch dispatcher<br/>+ enrichment"]
        end
    end

    ENG["Engine<br/>POST /events/enriched"]
    SYNC["Inventory Sync Server"]
    WDB["wazuh-db"]
    AUTHD["authd"]
    TASK["task-manager"]
    VD["vulnerability_scanner"]

    A5 -->|HTTPS| AUTH --> EP
    BUD -.->|503| A5
    A4 -->|"encrypted TCP/UDP"| LIS
    LIS --> META
    LIS -->|"keep-alives"| WDB
    LIS --> EQ --> DISP
    META -.->|"batch header"| DISP

    EP -->|"/stateless"| ENG
    EP -->|"/stateful · /stats · /config"| SYNC
    EP -->|"/control"| WDB
    EP -->|"/control"| TASK
    EP -->|"/control"| VD
    EP -->|"/enroll"| AUTHD
    EP -->|"/scan/vd"| VD
    DISP --> ENG
```

Every downstream hop is a Unix-domain socket under `queue/sockets/`. The engine
(`engine-ingest-http.sock`), the inventory sync server (`inventory-sync-http.sock`), the task
manager (`task-http.sock`) and vulnerability detection (`vd-http.sock`) are spoken to over HTTP;
`authd` (`auth.sock`, for `POST /enroll`) and wazuh-db (`wdb.sock`, for `POST /control` and the
legacy keep-alives) over their own length-prefixed protocol.

## HTTPS agent API (`remoted_module`)

A self-contained C++17 module linked into `wazuh-manager-remoted` and run on its own worker thread.
It is **Linux-manager only** — agents and Windows do not build it.

It starts **synchronously** as part of `remoted`'s startup, with **no retry**: if the TLS
certificate or key is missing or invalid, starting the module fails and `remoted` itself does not
start. This is deliberate — the manager must not come up believing the HTTPS listener is available
when it silently is not.

### Layering

- **Transport** — RESTinio + OpenSSL, behind a transport-agnostic interface, so the HTTP library can
  be swapped without touching a single endpoint. Default bind `0.0.0.0:1517`.
- **Auth middleware** — framework-agnostic verification of the `wazuh-agent+jwt` bearer: compact
  grammar, exact header/claim sets, HS256 with the agent's key (constant-time comparison), time rules,
  identity, and the registered-address check against the agent's `ip` column in `client.keys` (the
  same restriction the legacy listener applies). It authenticates from the headers alone — the body
  is not part of the token — so nothing is decoded on behalf of an unauthenticated peer. The keystore hot-reloads
  on `inotify` plus a periodic poll, so an agent enrolled or removed after startup is picked up
  without a restart.
- **Body decoding** — one cross-cutting step configured once for every authenticated route, so none
  can accidentally opt out. `zstd` only. It runs strictly **after** the MAC is verified, which is
  what stops an unauthenticated peer from spending the manager's CPU or memory on decompression.
  The reverse direction exists on one route: a `/download` `config` response is zstd-compressed when the
  agent offers it in `Accept-Encoding` and `remoted.http_response_content_encoding_enabled` is on, using memory
  reserved from the same in-flight byte budget.
- **Endpoints** — each owns *what* it forwards and *how* it maps the downstream answer. Handlers run
  on a bounded worker pool, off the I/O threads.

### Endpoints

Eleven agent-facing routes, each served under the
[`https.global_prefix`](configuration.md#httpsglobal_prefix) (`/wazuh-manager/` by default). Full
request/response contracts in [HTTPS Agent API](https-events-api.md); machine-readable in
[`agent-api.yaml`](agent-api.yaml).

| Route | Purpose | Downstream |
| --- | --- | --- |
| `GET /` | Unauthenticated liveness probe | — |
| `GET /cacerts` | Unauthenticated CA distribution; the agent must independently authenticate the CA, for example with a pin | filesystem |
| `GET /crl` | Unauthenticated publication of the certificate revocation lists (`crl.pem`) with their `Wazuh-CRL-Digest`; agents do not enforce them yet | filesystem |
| `POST /enroll` | Agent registration; bridges to `authd`, which keeps all enrollment logic | authd local socket |
| `POST /stateless` | Event batches (H/E wire format) | Engine, `POST /events/enriched` |
| `POST /stateful` | Whole inventory sync sessions, relayed opaquely | Inventory Sync Server |
| `POST /control` | `startup` / `notify` / `shutdown`; returns limits, groups, change-detection hashes, the VD feed offset and pending tasks | wazuh-db, task-manager, vulnerability_scanner |
| `POST /download` | Centralized configuration (`merged.mg`, zstd-compressed when the agent offers it) and WPK packages (never compressed); the one streamed response | filesystem, wazuh-db (`config` groups), task-manager (`wpk` authorization) |
| `POST /stats` | Agent-reported module statistics | Inventory Sync Server |
| `POST /config` | Agent-reported configuration | Inventory Sync Server |
| `POST /scan/vd` | On-demand Vulnerability Detection re-scan | vulnerability_scanner |

### Back-pressure

The manager processes what it has capacity for rather than buffering into a fixed queue. Capacity is
bounded in two phases, and excess load is shed with a plain `503`:

1. **In-flight byte budget** — bounds the total unprocessed payload held in memory, reserved before
   a route runs. `GET /`, `GET /cacerts` and `GET /crl` are exempt from this budget; its exhaustion does not
   cause any of them to return `503`. Connection limits and TLS checks still apply.
2. **Deferred-work limiter** — bounds how many requests are parked awaiting a downstream service.

Neither sends `Retry-After`: this is server-side load-shedding, not rate limiting, and the
agent runs its own retry/backoff. See [Configuration](configuration.md) for the sizing knobs and
[Metrics](metrics.md) for what to watch.

Rate limiting is the third, separate bound, on the three routes whose callers hold no agent
credential: `GET /cacerts` and `GET /crl` have each one token bucket of their own, of the same configured rate, in front of the route; `POST /enroll` has two of the
same configured rate, charged by the handler once the credential is classified — one for
enrollments whose password or enrollment token this node verified, one for everything else
(re-enrollment bearers, no credential, spent tokens). Each bucket is a node-wide ceiling, not a
per-caller allowance, and a refusal is a `429` with a `Retry-After` —
[the `remote.https` rate options](configuration.md#rate-limits-of-the-unauthenticated-routes).

### Local admin plane

The module's own metrics are served on a manager-local Unix socket
(`queue/sockets/remote-admin-http.sock`), never on the agent-facing listener — see
[the admin socket](README.md#local-admin-socket).

## Legacy pipeline

Everything in this section runs **only** when `<remote><legacy>` is present and enabled (as the
installer writes it). It exists to serve 4.x agents.

### 1. Network listener

Accepts agent connections over TCP (port `1514` by default) or UDP.

For TCP, remoted keeps a file descriptor reserve (`min(2 × max_parallel_connections + 256, limit / 2)`,
logged at start). A new connection whose descriptor is at or above `limit − reserve` is closed at
accept, and when `accept()` runs out of descriptors the listener is paused and retried once a
second while established connections keep being served. Details and log lines:
[`remoted.rlimit_nofile`](configuration.md#remotedrlimit_nofile).

### 2. Message handler

- **Decryption** — decrypts agent messages with the key derived from `client.keys` (AES, or Blowfish for a message without the `#AES` prefix)
- **Validation** — verifies message integrity and agent authentication
- **Classification** — control message vs event

Control messages carry the `#!-` header: keep-alive, startup, shutdown, and `req` requests.

Over TCP, the connection of an agent's first message that decrypts becomes that agent's session,
whether the message is a control message or an event
(see [`legacy.connection_overtake_time`](configuration.md#legacyconnection_overtake_time)). The answer
to a `req` request is taken only from the agent the request was sent to: the same counter from
another agent is ignored.

Two 4.x message types are **discarded** rather than processed, because their 5.0 replacements are
HTTPS-only; a third keeps working:

| Legacy header | Meaning | 5.0 disposition |
| --- | --- | --- |
| `5:` (`DBSYNC_HEADER`) | dbsync deltas | Discarded — not supported in 5.0 |
| `s:` (`INVENTORY_SYNC_HEADER`) | incremental inventory sync | Discarded — the manager only accepts whole sessions, via `POST /stateful` |
| `u:upgrade_module:` (`UPGRADE_ACK_HEADER`) | WPK upgrade acknowledgment | **Still honored** — answered with `clear_upgrade_result` and also forwarded to the engine as an event, so remote upgrade of a 4.x agent keeps working |

### 3. Metadata database

In-memory cache of the agent metadata extracted from keep-alives:

- OSHash table indexed by agent ID
- Thread-safe with read/write locks
- Holds agent name, version, OS details, architecture and hostname from the keep-alive, and the agent's groups from wazuh-db (see [Stateless Metadata](stateless-metadata.md#group-updates))

### 4. Event queue and dispatcher

A round-robin queue buffers events from all agents; a dispatcher thread batches them, enriches each
batch from the metadata cache, and forwards it to the engine.

### 5. Engine client

- **Transport** — HTTP over a Unix-domain socket
- **Socket** — `queue/sockets/engine-ingest-http.sock`
- **Route** — `POST /events/enriched`
- **Framing** — `x-wev1` (see [Event Protocol](event-protocol.md))

### Data flow

Agent sends event → listener → decrypt and validate → classify:

- **Control message** → parse keep-alive → update metadata cache → update wazuh-db
- **Event message** → event queue → batch and enrich → `POST /events/enriched` to the engine

## Configuration

The `<remote>` section of `/etc/wazuh-manager/wazuh-manager.conf` holds the listeners (`<https>`,
`<legacy>`), the HTTPS body cap and the rate limits of the three unauthenticated routes, and the agent
version policy (`<agents>`); the block the installer writes is in
[Configuration — Installed Configuration](configuration.md#installed-configuration). Everything
else is an internal option in `/etc/wazuh-manager/wazuh-manager-internal-options.conf`: the HTTPS
server's transport, capacity and downstream knobs (`remoted.http_*`, `remoted.max_*`,
`remoted.downstream_*`, ...) and the legacy pipeline's (`remoted.worker_pool`,
`remoted.control_msg_queue_size`, `remoted.batch_events_capacity`, ...). Every option is in
[Configuration](configuration.md).

## References

- [HTTPS Agent API](https-events-api.md) — the agent-facing protocol and all eleven endpoints
- [OpenAPI contract](agent-api.yaml) — the same contract as OpenAPI 3 (rendered in the book by the `agent-api-reference.html` viewer beside this page)
- [Configuration](configuration.md)
- [Metrics](metrics.md)
- [Load balancers](load-balancers/README.md)
- [Stateless Metadata](stateless-metadata.md) — legacy-channel metadata enrichment
- [Event Protocol](event-protocol.md) — the `x-wev1` framing both channels use downstream
