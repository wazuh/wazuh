# Architecture

The Wazuh Server API is a layered system where an HTTP server delegates to a Python framework, which in turn communicates with internal daemons and databases through Unix sockets.

---

## System Architecture Overview

```mermaid
graph TD
    A["Client (curl / SDK / Dashboard)"] --> B["Wazuh Server API (REST, JWT, RBAC)"]
    B --> C["Wazuh Python Framework"]
    C --> D["Core Logic Layer"]
    
    D --> E["Daemon Unix sockets"]
    D --> F["wazuh-manager-db"]
    D --> G["Configuration files"]
    D --> H["rbac.db"]

    style A fill:#f9f,stroke:#333,stroke-width:2px,color:#fff
    style B fill:#bbf,stroke:#333,stroke-width:2px,color:#fff
    style C fill:#baf,stroke:#333,stroke-width:2px,color:#fff
    style D fill:#1ad,stroke:#333,stroke-width:2px,color:#fff
    style E fill:#666,stroke:#333,color:#fff
    style F fill:#666,stroke:#333,color:#fff
    style G fill:#666,stroke:#333,color:#fff
    style H fill:#666,stroke:#333,color:#fff
```

---

## Directory Structure

### API Interface Layer
`framework/wazuh/`

This layer:
- Exposes API-facing functions
- Validates input
- Enforces RBAC
- Formats responses

It **must not** contain business logic.

| Module | Responsibility | Main Endpoints |
|--------|----------------|----------------|
| `agent.py` | Agent lifecycle and queries, groups, enrollment tokens | `/agents`, `/groups`, `/overview/agents` |
| `manager.py` | Manager status and configuration | used by `cluster_controller.py` (no dedicated route) |
| `cluster.py` | Cluster operations | `/cluster` |
| `security.py` | Authentication and users | `/security` |
| `rbac/` | Authorization logic | `/security/*` |
| `mitre.py` | MITRE ATT&CK mappings | `/mitre` |
| `stats.py` | Daemon statistics | `/cluster/{node_id}/daemons/stats` |
| `vulnerability_scan.py` | On-demand vulnerability scans | `/agents/scan/vulnerability` |

---

### Core Logic Layer
`framework/wazuh/core/`

This layer contains **all real logic**. It is **API-agnostic** and can be reused internally.

| Component | Description |
|-----------|-------------|
| `agent.py`, `manager.py`, etc. | Business logic implementation |
| `common.py` | Global constants, paths, context variables, and utility functions |
| `results.py` | Standardized result model (`WazuhResult`, `AffectedItemsWazuhResult`) |
| `InputValidator.py` | Regex-based input validation (names, lengths) |
| `utils.py` | General utilities (caching, process management, helpers) |
| `wazuh_socket.py` | IPC with `wazuh-manager-authd`, `wazuh-manager-db` and `wazuh-manager-remoted` over length-prefixed Unix sockets |
| `wdb.py` | Sync and async clients for `wazuh-manager-db`'s `wdb.sock` (length-prefixed protocol) |
| `wdb_http.py` | HTTP client for `wazuh-manager-db`'s `wdb-http.sock` (via `httpx`) |
| `engine_http.py` | HTTP clients for the engine, vulnerability scanner, remoted admin and wazuh-db status sockets |
| `task_http.py` | HTTP client for the task manager (`task-http.sock`): agent restart, reload and upgrade tasks |
| `manager_conf.py` | Reads, validates and writes `wazuh-manager.conf` by running `bin/wazuh-manager-conf` |
| `manager_conf_policy.py` | Options of `wazuh-manager.conf` the API refuses to change (`upload_configuration`, the cluster key) |
| `configuration.py` | Agent group configuration (`agent.conf`), internal options, and the active configuration read from the daemons |
| `enrollment_token.py` | Enrollment tokens, managed through `wazuh-manager-authd` |
| `exception.py` | Custom exception hierarchy and error code catalog |
| `wlogging.py` | Custom log rotation with gzip compression |
| `pyDaemonModule.py` | UNIX daemonization (double-fork pattern) |
| `stats.py` | Statistics processing logic |
| `cluster/` | Cluster architecture (master, worker, DAPI) |
| `indexer/` | Wazuh Indexer integration (credentials, disconnected agents) |

---

### API Server Layer
`api/api/`

This layer implements the **HTTP server** that exposes the REST API.

| Component | Description |
|-----------|-------------|
| `controllers/` | Route handlers (one per resource: agent, cluster, security, etc.) |
| `authentication.py` | JWT token generation and validation using EC keys (PyJWT) |
| `middlewares.py` | Request/response pipeline (login lockout, rate limiting, body size limits, access logging) and the definition of the [security headers](authentication.md#security-headers) uvicorn sends |
| `error_handler.py` | Turns exceptions (unauthorized, other HTTP errors, problem, oversized body, failed expectation, recursion) into the API's JSON error responses |
| `api_exception.py` | The API process's own exceptions: the startup error codes (`2000`–`2012`) and the 403/413/417/429 responses raised by the middlewares |
| `util.py` | Shared helpers, including the mapping of framework exceptions to HTTP status codes |
| `validator.py` | Regex-based validation for API input parameters, and the JSON schemas of `api.yaml` and `security.yaml` |
| `parameter_validator.py` | Connexion parameter validator wiring |
| `signals.py` | ASGI lifespan: the `Listening on ...` line and background tasks (JWT key rotation watch, rate-limit counters cleanup). The watch is an inotify one and the API runs without it: when the host has no inotify instance or watch left, `api.log` gets one `WARNING` (`Could not watch '<path>' for changes of the JWT key pair: ...`) and a changed key pair is still detected when it is next used |
| `constants.py` | API filesystem paths (`/api/configuration`, `/api/security`, etc.) |
| `encoder.py` | Custom JSON serialization |
| `uri_parser.py` | URI parsing utilities |
| `alogging.py` | Async-aware API logging |
| `spec/spec.yaml` | OpenAPI 3.0 specification (defines all endpoints, schemas, parameters) |
| `configuration.py` | `api.yaml` and `security.yaml` defaults, loading and validation |
| `configuration/` | The `api.yaml` template installed with the manager |
| `models/` | Data models for request/response objects |

#### Controllers

Each controller wraps framework calls in the **DAPI (Distributed API)** layer to transparently route requests across cluster nodes.

| Controller | Responsibility |
|------------|----------------|
| `agent_controller.py` | Agent CRUD and lifecycle |
| `cluster_controller.py` | Cluster node operations |
| `security_controller.py` | Users, roles, policies, RBAC |
| `mitre_controller.py` | MITRE ATT&CK mappings |
| `overview_controller.py` | Agent overview/summary |
| `default_controller.py` | Basic API info (version, hostname, timestamp) |

---

### RBAC Sub-module
`framework/wazuh/rbac/`

| File | Responsibility |
|------|----------------|
| `decorators.py` | `expose_resources` decorator that enforces action/resource permissions |
| `orm.py` | ORM models for roles, policies, and user-role mappings |
| `preprocessor.py` | Resource preprocessing before permission checks |
| `default/{roles,policies,rules,relationships,users}.yaml` | Built-in default RBAC data, loaded via `orm.py`'s `insert_default_resources` |
| `auth_context.py` | `RBAChecker`: matches a `run_as` authorization context against the rules |
| `utils.py` | Policy and resource caches, canonical resource IDs |

The actions, resources and default roles are described in [RBAC](../rbac/README.md).

---

### Cluster Sub-module
`framework/wazuh/core/cluster/`

| File | Responsibility |
|------|----------------|
| `dapi/` | **Distributed API** — routes requests to the correct cluster node |
| `master.py` | Master node logic |
| `worker.py` | Worker node logic |
| `client.py` | Worker → master communication |
| `server.py` | Cluster server |
| `local_client.py` | Local cluster client |
| `local_server.py` | Local cluster server |
| `control.py` | Cluster control operations |
| `cluster.py` | Core cluster logic |
| `common.py` | Cluster-specific shared utilities |
| `utils.py` | Cluster utilities (`get_cluster_items`, etc.) |

---

### Indexer Sub-module
`framework/wazuh/core/indexer/`

| File | Responsibility |
|------|----------------|
| `base.py` | Shared base for the indexer clients |
| `indexer.py` | Main Wazuh Indexer client |
| `credential_manager.py` | Indexer credentials, read from the keystore (`keystore.sock`) |
| `disconnected_agents.py` | Handling disconnected agents in the indexer |
| `active_response.py` | Active response document indexing |
| `metrics.py` | Indexer metrics collection |
| `metrics_snapshot.py` | Cluster-wide metrics snapshot aggregation |
| `states_components.py` | Component state indexing |

---

## Execution Flow

Example: `GET /agents?status=active`

1. HTTP request reaches the Server API (Starlette/Connexion)
2. Middlewares process the request (rate limiting, access logging)
3. JWT token is validated via `authentication.py`
4. Input parameters are validated via `validator.py` (regex-based)
5. Request is routed to the controller (`agent_controller.py`)
6. Controller wraps the call in the **DAPI** layer for cluster routing
7. DAPI determines the target node (`local_master`, `local_any`, etc.)
8. Framework function (`wazuh/agent.py`) is invoked
9. RBAC permissions are checked via `expose_resources` decorator
10. Core logic (`core/agent.py`) is executed
11. Data is fetched from:
    - `wazuh-manager-db` (`wdb.sock` or `wdb-http.sock`)
    - Other manager daemons (their Unix sockets)
    - Filesystem
12. Result is wrapped in `AffectedItemsWazuhResult` or `WazuhResult`
13. Result is serialized to JSON and returned

---

## Startup and socket binding

`api/scripts/wazuh_manager_apid.py` opens the API's listening sockets itself, before uvicorn is started, and hands them to `uvicorn.Server(config).run(sockets=...)`. uvicorn never binds anything on its own.

One socket is bound per address that each entry in `api.yaml`'s `host` (a list, `['0.0.0.0', '::']` by default) resolves to. Entries are resolved with `socket.getaddrinfo()` -- not by checking for a literal `:` in the string, so a hostname with both A and AAAA records is bound on both, and one with no colon in it that only resolves to an AAAA record is still bound as IPv6 -- and every IPv6 socket is bound `IPV6_V6ONLY`, so an IPv4 client is always served by the IPv4 socket and its address reaches the access log and the brute-force IP blocking as `1.2.3.4` rather than the v4-mapped `::ffff:1.2.3.4`.

A real bind failure (the port already in use, permission denied, ...) is all-or-nothing per attempt: every socket opened so far in that attempt is closed before the next attempt or before raising. The one exception is an address whose family isn't available on this system at all -- opening the socket fails with `EAFNOSUPPORT` on a kernel booted with `ipv6.disable=1`, or the bind fails with `EADDRNOTAVAIL`/`EAFNOSUPPORT` when IPv6 is disabled through `net.ipv6.conf.all.disable_ipv6` -- which is what `asyncio.loop.create_server()` tolerated too: that address is skipped and the attempt proceeds with whatever else binds, so the API can end up serving on only one address family if the other one isn't available on this host at all. The attempt only fails this way if every address ends up skipped.

Before it daemonizes, while still in the foreground and after dropping privileges (unless run with `-r`), the launcher binds every configured address once, with no retry, and closes those sockets again (`_check_bind_addresses()`). Any failure there other than a busy port ends the launch itself: an address this host cannot bind (not assigned to any interface, so every address is skipped and the error is `could not bind on any address out of [...]`), a host that cannot be resolved, or a permission error. The reason is logged in `api.log` at `ERROR` level and printed as `Error when trying to start the Wazuh API. <reason>`, and the launch exits with code 1, so `wazuh-manager-control start` reports `wazuh-manager-apid did not start correctly.` and exits 1. A busy port (`EADDRINUSE`) is not failed there: the bind after daemonizing retries it, as described below.

```
                  ┌──────────────────────────────────────────────┐
                  │  foreground, before daemonizing: bind every  │
                  │  resolved 'host' address once, then close it │
                  └──────────────────────────────────────────────┘
                        │                          │
            any error but EADDRINUSE   all bound, or EADDRINUSE
                        │                          │
       ┌────────────────▼───────────────┐          │
       │ ERROR in api.log, exit 1;      │          │
       │ wazuh-manager-control reports  │          │
       │ did not start correctly        │          │
       └────────────────────────────────┘          ▼
                                      daemonize, write PID files
                                                   │
                                                   ▼
                  ┌──────────────────────────────────────────────┐
                  │  bind one socket per resolved 'host' address │
                  └──────────────────────────────────────────────┘
                        │                          │
                 EADDRINUSE                   all bound
                        │                          │
       ┌────────────────▼───────────────┐          │
       │ attempts left?                 │          │
       │  yes -> WARNING in api.log,    │          │
       │         wait 2^n * 2s + jitter │          │
       │  no  -> ERROR 2010, exit       │          │
       └────────────────┬───────────────┘          │
                        │ retry                    ▼
                        └──────────────► uvicorn.Server.run(sockets=...)
                                            │
                                            ▼
                                         ASGI lifespan startup
                                         logs "Listening on ..."
```

### Retry on a busy port

A bind that fails with `EADDRINUSE` is retried 7 times on top of the first attempt, with an exponential backoff of `2 ** attempt * 2` seconds plus up to a second of jitter, i.e. roughly 254 seconds of waiting in the worst case. This covers a port that is momentarily held by something else, for example an unrelated outbound connection that was given it as an ephemeral source port, and a `TIME-WAIT` socket left by such a connection, which holds the port for 60 seconds even when it starts after the first attempt.

- Each failed attempt is logged in `api.log` at `WARNING` level with the hosts, the port, the attempt number and the wait before the next one.
- Any other `OSError` (for example `EACCES` on a privileged port) is not retried: retrying cannot change the outcome. The exception is an address family that isn't available on this host (see above), which is tolerated by skipping that address rather than by retrying -- it only reaches this retry/exit logic if it leaves every address skipped.
- Exhausting every attempt logs error `2010` at `ERROR` level, and the process exits: `Error when trying to start the Wazuh API. 2010 - Error while attempting to bind on address: address already in use: port <port> is held by a listener or by a connection that uses it as its local port, such as an outbound one; 'ss -tan' shows both, 'ss -ltn' only listeners.` **This failure is only visible in `api.log`**: it is not written to `logs/wazuh-manager.log`, and it does not change `wazuh-manager.service`'s own unit state, which stays `active` because the other manager daemons are still running.

Because the bind succeeds before uvicorn is started, the `Listening on ...` line emitted from the ASGI lifespan startup hook (`api/api/signals.py`) can only be logged once a real socket exists. It lists the addresses that were bound, as the sockets report them: a configured address that was skipped is not in it, and a host name appears as the addresses it resolved to. uvicorn's own `Uvicorn running on http://...` line is not logged at all when it is given pre-bound sockets.

The process daemonizes and writes its PID files before it reaches this point, so for as long as the retry loop keeps waiting the daemon exists and `wazuh-manager-control status` reports `wazuh-manager-apid is running...` while nothing is bound and the API answers nothing. `api.log`'s retry warnings are what distinguish that window from a served API.

Any other failure after daemonizing (an absent or corrupt `rbac.db`, an unreadable API specification, an error raised by uvicorn's startup) is logged in `api.log` at `ERROR` level too, as `Error when trying to start the Wazuh API. <code> - <reason>` for an API error or `Internal error when trying to start the Wazuh API. <reason>` followed by its traceback for anything else, and the process exits with code 1. stdout is `/dev/null` by then, so the same line printed to the terminal is only seen with `-f`.

### Ephemeral port reservation

The default port, `55000`, is inside Linux's default ephemeral port range (`net.ipv4.ip_local_port_range`, `32768 60999`). An outbound TCP connection that the kernel gives `55000` as its local port makes the API's bind fail with `EADDRINUSE` although nothing listens on it, and it shows in `ss -tan`, not in `ss -ltn`. A connection that outlives the retry budget leaves the API down.

At every start, while still root and before dropping privileges, the launcher adds the configured `port` to `net.ipv4.ip_local_reserved_ports` (`/proc/sys/net/ipv4/ip_local_reserved_ports`), after the ports already listed there, unless a listed port or range already covers it. The kernel does not give a reserved port to an outbound connection. Adding it is logged at `INFO` level (`Added port 55000 to net.ipv4.ip_local_reserved_ports`). `wazuh-manager.service` keeps `/proc/sys` read-only for the manager (`ProtectKernelTunables=yes`) and leaves this one file writable (`ReadWritePaths=-/proc/sys/net/ipv4/ip_local_reserved_ports`), so the reservation is also made when systemd starts the manager; a unit copy or drop-in that removes that line makes the write fail. A failure to read or write the file (a read-only `/proc/sys`, as in most containers) is logged as a `WARNING` in `api.log` (`Could not add port 55000 to net.ipv4.ip_local_reserved_ports: [Errno 30] Read-only file system. …`) and the start goes on without the reservation. The reservation is not removed when the API stops, and it does not survive a reboot: the next start adds it again. A connection that already holds the port when the reservation is added keeps it.

### Shutdown during startup

The retry wait is backed by a `threading.Event` that `exit_handler`, the `SIGTERM` handler, sets before it removes the API's PID files. A stop issued while apid is still waiting to retry therefore ends the process immediately, instead of leaving it retrying in the background with its PID files already gone and `wazuh-manager-control status` reporting it stopped. The same event is checked once more after the bind succeeds and before uvicorn is started, so a stop that lands during the bind itself does not leave the API serving with its PID files already removed.

---

## Distributed API (DAPI)

The API runs only on the master, but some requests concern a worker: its configuration, logs, daemon
statistics, or the agents whose data it holds. The DAPI layer (`core/cluster/dapi/`) routes each
request by the type its controller declares:

| Routing Mode | Description |
|--------------|-------------|
| `local_master` | Executed on the master node (a request made on a worker would be sent to the master) |
| `local_any` | Executed on the node that received it |
| `distributed_master` | The master forwards it to the worker nodes it concerns (`node_id`, `nodes_list`, or the agents' nodes), or executes it itself, and merges the answers |

```mermaid
graph LR
    A["Client"] --> B["API (master node)"]
    B --> C{"DAPI"}
    C -->|local_master / local_any| D["Master node"]
    C -->|distributed_master| F["Worker node(s)"]
```

---

## Result Model

All framework functions return standardized result objects defined in `core/results.py`:

| Class | Description |
|-------|-------------|
| `WazuhResult` | Base dict-like result wrapper |
| `AffectedItemsWazuhResult` | Tracks affected/failed items with error details |

Results support:
- Merge operations (`|` operator) for combining results across cluster nodes
- Iteration, length, and containment checks
- Pagination metadata

---

## Socket Communication Protocol

The framework communicates with the Wazuh daemons through **Unix domain sockets** under
`/var/wazuh-manager/queue/sockets/`, whose paths are defined in `framework/wazuh/core/common.py`. Two
protocols are in use:

- **Length-prefixed**: each message is preceded by a **4-byte little-endian header** holding the
  payload length, in both directions (`WazuhSocket`/`WazuhSocketJSON` in `core/wazuh_socket.py`,
  `WazuhDBConnection`/`AsyncWazuhDBConnection` in `core/wdb.py`).
- **HTTP over the Unix socket**: the `*-http.sock` sockets (`wdb_http.py`, `engine_http.py`,
  `task_http.py`).

### Socket Paths

| Socket | Owner | Used for |
|--------|-------|----------|
| `wdb.sock` | wazuh-manager-db | Database queries (length-prefixed), daemon statistics, active configuration (`wazuh-manager-db` component) |
| `wdb-http.sock` | wazuh-manager-db | Agent queries over HTTP (`wdb_http.py`), and the daemon's readiness for node status (`GET /v1/status`, read by `engine_http.py`) |
| `engine-api-http.sock` | wazuh-manager-analysisd | Engine metrics and status (`engine_http.py`) |
| `auth.sock` | wazuh-manager-authd | Agent registration and removal, enrollment tokens, active configuration (`auth` component) (length-prefixed) |
| `remote.sock` | wazuh-manager-remoted | Daemon statistics, active configuration (`request` component) (length-prefixed) |
| `remote-admin-http.sock` | wazuh-manager-remoted | Metrics, TLS listener state (`/cluster/{node_id}/daemons/remoted/tls`) and status (`engine_http.py`) |
| `vd-http.sock` | wazuh-manager-modulesd (vulnerability scanner) | On-demand scans (`/agents/scan/vulnerability`) and status (`engine_http.py`) |
| `task-http.sock` | wazuh-manager-modulesd (task manager) | Agent restart, reload and upgrade tasks (`task_http.py`) |
| `keystore.sock` | wazuh-manager-modulesd (keystore server) | Indexer credentials (`core/indexer/credential_manager.py`) |
| `control.sock` | wazuh-manager-modulesd (control module) | Manager restart and reload (`core/cluster/utils.py`) |
| `cluster-internal.sock` | wazuh-manager-clusterd | The API's requests to the local cluster daemon (`core/cluster/local_client.py`) |

`queue/sockets/` also holds `engine-ingest-http.sock` (the engine's event-ingest endpoint, used by remoted), `inventory-sync-http.sock` (modulesd's inventory-sync server) and `wmodules.sock` (modulesd's active configuration, read by `core/configuration.py` for the `wmodules` component). The API uses only the last; the full table is in the [architecture overview](../../architecture.md).

---

## Logging Architecture

### Custom Log Rotation (`core/wlogging.py`)
- `logs/api.log` and `logs/api.json` are rotated by the API process itself, with two handlers that extend Python's logging:
  - `TimeBasedFileRotatingHandler` rotates at midnight (the default), `SizeBasedFileRotatingHandler` when the file reaches `logs.max_size.size` (when `logs.max_size.enabled` is `true`, which replaces the midnight rotation)
  - The rotated file is compressed with **gzip** into `logs/api/<YYYY>/<Mon>/api.log-<DD>.gz` (`api.json-<DD>.gz`; a size rotation appends `_<n>`, counted from `1` within the day), the directory created with mode `0750` and the file set to `0640`

### API Access Logging (`api/alogging.py`)
- Every API request generates an access log entry, including one for a request the API rejected: the entry is written after the response, so a body the OpenAPI validator refused has still been recorded
- If a client disconnects before sending the body declared by `Content-Length`, the API treats the body as empty and continues request handling. The attempt still reaches the normal authentication and rate-limit checks and is written to the access log after the response; it does not produce an ASGI traceback
- The entry carries the query string, and the request body whenever the caller was authenticated and the body is under `MAX_LOGGED_BODY_SIZE`, with sensitive values **masked** as `****` by `redact_sensitive_fields`, at any depth of the body and inside arrays
- A field is masked when its name matches `password`, `passwd`, `pwd`, `pass`, `passphrase`, `auth`, `key`, `token`, `secret`, `credential`, `credentials`, `authorization`, `bearer`, `session_id` or `cookie`, case-insensitively, either exactly or as the tail of a compound name — `api_key`, `x-api-key`, `clientSecret`, `sessionId` and `accessToken` all match, `keyword` and `monkey` do not. `secret` also matches as any word of a compound name (`api_secret_value`), `secretary` does not. Hyphens and camelCase boundaries are folded before matching, and the plain lowercased spelling is tested too, so `PaSsWoRd` is caught as well as `accessToken`
- This is a denylist: a secret sent under a field name outside that set is still written to the log
- The `run_as` authorization context is **not** written out at `info` level. It is arbitrary third-party JSON under names the denylist cannot anticipate, so the entry carries only its `hash_auth_context`; raise `logs.level` to `debug` to see the context itself
