# Task Manager API Reference

All routes are served over a Unix domain socket at `queue/sockets/task-http.sock`, relative to the
installation directory (`/var/wazuh-manager/queue/sockets/task-http.sock` by default). There is no TCP
listener and no authentication: the socket's filesystem permissions (group `wazuh-manager`) are the
whole access control. Requests are HTTP/1.1, `Content-Length` delimited, one request per connection
(`Connection: close`); routing is exact-match on the path, with no path parameters.

The [README](README.md#http-interface) summarises the surface; this page is the per-route contract.

## Routes

| Method | Path | Class | Handler |
|---|---|---|---|
| `POST` | `/v1/tasks` | Data | [Create an agent task](#post-v1tasks) |
| `POST` | `/v1/tasks/bulk` | Data | [Create a batch of agent tasks](#post-v1tasksbulk) |
| `POST` | `/v1/tasks/pending` | Data | [Take an agent's pending tasks](#post-v1taskspending) |
| `POST` | `/v1/tasks/wpk-authorization` | Data | [Look up the task authorizing a WPK download](#post-v1taskswpk-authorization) |
| `POST` | `/v1/manager-tasks` | Control | [Create a manager task](#post-v1manager-tasks) |
| `POST` | `/v1/manager-tasks/get` | Control | [Get a manager task by id](#post-v1manager-tasksget) |
| `POST` | `/v1/manager-tasks/by-agent` | Control | [Get an agent's manager task of one type](#post-v1manager-tasksby-agent) |
| `POST` | `/v1/manager-tasks/list` | Control | [List manager tasks of one type](#post-v1manager-taskslist) |
| `POST` | `/v1/manager-tasks/count` | Control | [Count manager tasks of one type and status](#post-v1manager-taskscount) |
| `POST` | `/v1/agents/upgrade` | Control | [Agent upgrades](#agent-upgrade-routes) — asynchronous |
| `POST` | `/v1/agents/upgrade-custom` | Control | [Agent upgrades](#agent-upgrade-routes) — asynchronous |
| `GET` | `/v1/health` | Liveness | `200` `{"status":"ok"}`, answered from resident state |
| `GET` | `/v1/metrics` | Control | The metrics dump — see [Metrics](metrics.md) |

Every path is versioned, the two `GET`s included; an unversioned or unknown path answers `404`
`{"error":"Unknown endpoint","code":404}`, and a known path with the wrong method `405`. All thirteen routes are registered on every start; the
upgrade routes stay registered with `<upgrade_enabled>no</upgrade_enabled>` and refuse every agent
instead.

**Classes** are the transport's shedding contract ([uds_http_server](../utils/uds-http-server/README.md)):

- **Data** — the agent-task routes carry producer-authored payloads whose volume something outside
  the manager can drive (`/v1/tasks/wpk-authorization` is a read-only lookup with a two-field body), so they are
  charged the in-flight byte budget and shed first (`503`) under memory pressure.
- **Control** — other daemons depend on these (authd's deletion record is created here), so agent-task
  pressure never sheds them; each is bounded by its own body and session cap instead.
- **Liveness** — `/v1/health` keeps answering under any pressure.

## Limits

| Limit | Value | Over it |
|---|---|---|
| Server-wide body cap | 8 MiB, or the manager-task create cap if larger | `413` from the transport |
| `POST /v1/manager-tasks` body cap | `max_payload_bytes` + 64 KiB of envelope | `413` from the transport, before the handler |
| Other Control routes' body cap | the Control class default (64 KiB) | `413` from the transport |
| Serialized `payload` | [`max_payload_bytes`](configuration.md#max_payload_bytes) (1 MiB) | `413` `payload_too_large` from the handler |
| Concurrent Control-class connections | 256 (the transport's class default) | `503` from the transport |
| Concurrent `POST /v1/manager-tasks` connections | 128, in addition to the class cap | `503` from the transport |
| Concurrent connections per upgrade route | 32, in addition to the class cap | `503` from the transport (the Server API retries it like a per-agent error 4) |
| Tasks handed out per poll | [`max_tasks_per_poll`](configuration.md#max_tasks_per_poll) (100) | the rest stay `pending` for the next poll |

## Errors

Every JSON route (all but the upgrade routes and the two `GET`s) answers errors as
`{"error": "<code>", "message": "<text>"}`; the transport's own refusals (`404`, `405`, `413`, `503`,
and `504` when a handler has not answered within the transport's 300 s response backstop) are
`{"error": "<text>", "code": <status>}` instead:

| Status | `error` | When |
|---|---|---|
| `400` | `invalid_json` | the body is not valid JSON (a valid non-object body is treated as `{}`), or it nests objects and arrays deeper than 256 levels (`body nests deeper than the allowed limit`) |
| `400` | `parsing_error` | a required field is missing, empty or out of range — the message names it |
| `404` | `not_found` | `/v1/manager-tasks/get` for an id with no row |
| `413` | `payload_too_large` | the serialized `payload` exceeds `max_payload_bytes` (message `payload exceeds max_payload_bytes (<limit>)` on the agent-task routes, `payload exceeds max_payload_bytes` on `/v1/manager-tasks`) |
| `500` | `internal_error` | an unexpected exception in the handler, including `/v1/tasks` failing to store its row (logged; the message says "see the manager log") |
| `503` | `queue_full` | `/v1/manager-tasks`: the type's admission bound is reached (body also carries `"result":"queue_full"`) |

## Agent tasks

### `POST /v1/tasks`

```json
{"agent_id": "001", "task_type": "remote_upgrade", "create_time": 1759132800,
 "payload": {"...": "..."}, "source_id": "optional"}
```

| Field | Required | Rule |
|---|---|---|
| `agent_id` | yes | non-empty JSON **string** (a number such as `1` is refused as `agent_id is required`; send `"001"`) |
| `task_type` | yes | non-empty string |
| `create_time` | yes | integer, Unix seconds, within `[now - 1 year, now + 60 s]` — otherwise `Timestamp is too old (>1 year)` / `Timestamp is in the future`; a fraction, string, `null` or a value outside the signed 64-bit range is `create_time must be an integer within range` |
| `payload` | yes | any JSON value; stored serialized, capped at `max_payload_bytes` |
| `source_id` | no | string; part of the task id derivation — **an absent `source_id` and an empty one produce the same id** |

Answers `200` `{"task_id": "<id>"}`. The id is derived deterministically from `source_id`, `agent_id`,
`task_type` and `create_time`, so repeating a create is idempotent: an existing id is success, not an
error. A create evicts the agent from the negative poll cache before answering.

### `POST /v1/tasks/bulk`

`{"tasks": [ <entry>, … ]}`, each entry shaped like a `POST /v1/tasks` body. **Every entry is validated
before any is written**: one malformed entry fails the whole request with that entry's `400`, and
nothing is stored. The rows are then written in one transaction.

Answers `200` `{"results": [{"agent_id", "task_id", "created"}, …]}`, one per entry in order. An id
that already exists counts as `"created": true` — ids are deterministic, so a repeat is the same task.
A store failure rolls the whole transaction back and is reported as `"created": false` on **every**
row rather than as a `500`, so the framework's halve-and-retry path handles it.

### `POST /v1/tasks/pending`

`{"agent_id": "001"}` (required). Answers `200` `{"tasks": [{"task_id", "task_type", "payload"}, …]}`,
at most `max_tasks_per_poll` of them, or `{"tasks": []}`. `payload` is the JSON value the producer
stored, not a string. **Handing a task out marks it delivered** — a read with a side effect; delivery
retries are the caller's (remoted's) job. An agent known to have nothing pending is answered from the
negative cache without touching the database.

### `POST /v1/tasks/wpk-authorization`

| Field | Required | Rule |
|---|---|---|
| `agent_id` | yes | non-empty string |
| `wpk_file` | yes | non-empty string |

A missing or empty field, or a non-string one, answers `400` `parsing_error`. Answers `200`
`{"task_id": "<id>"}` or `{"task_id": null}`.

The `task_id` is that of the agent's most recent `remote_upgrade` task (`create_time` descending, ties
broken by `task_id` descending) that is either `delivered` and delivered at most `task_ttl` seconds ago
(and still present: the cleanup pass deletes delivered rows 24 h after delivery), or `pending` or
`expired` and created at most `2 * task_ttl + cleanup_interval` seconds ago (see
[Agent upgrades](agent-upgrades.md)), and whose `payload.wpk_file` equals the
requested name exactly. Rows whose payload is not an object with a string `wpk_file` are ignored.

Read-only: it marks nothing delivered and neither reads nor changes the negative cache of
`/v1/tasks/pending`. It is a Data route, so under memory pressure it is answered `503` before the
Control routes; a caller must treat any answer other than `200` as a failure, never as a refusal.

## Manager tasks

Rows are described in [Manager tasks](manager-tasks.md). Statuses: `pending`, `claimed`, `completed`,
`failed`, `dead_letter`, `superseded`.

### `POST /v1/manager-tasks`

| Field | Required | Rule |
|---|---|---|
| `task_id` | yes | non-empty string, chosen by the producer (deterministic per type) |
| `task_type` | yes | non-empty string |
| `payload` | yes | a JSON string is stored as-is; any other value is serialized; capped at `max_payload_bytes` |
| `agent_id`, `schedule_id` | no | strings |
| `scheduled_run_at` | no | Unix seconds |
| `create_time` | no | Unix seconds; defaults to now |
| `next_attempt_at` | no | Unix seconds; defaults to `create_time` |
| `coalesce`, `max_pending` | no | **honoured only for a task type this build does not know** — a registered type takes both from its descriptor. For an unknown type a `max_pending` that is absent, `0` or negative means the fixed bound of 100 |

The three times must be integers in the signed 64-bit range and an honoured `max_pending` an
integer in the 32-bit `int` range; anything else (a fraction, a string, `null`, a value out of range)
answers `400` `parsing_error` `<field> must be an integer within range`.

Answers `200` `{"result": "created"|"coalesced"|"collided", "task_id": "<id>"}`, or `503` with
`"result": "queue_full"`. `collided` means a row with that `task_id` already exists and nothing was
written; a repeated `task_id` answers `collided` also while its type is at its admission bound. On `coalesced` the `task_id` is the **surviving** row's, not the requested one — returning the
requested one would hand the caller an id with no row behind it. A `created` row is handed to the
executor immediately — there is no poll interval.

`task_type` is not validated against the registered types. A row of a type this build has no handler
for is stored and never run; the next start of the module retires it as `failed` with `last_error`
`unknown task type`, and logs it at ERROR. Until then such a type is admitted only up to 100 pending
rows (or its positive `max_pending`), and refused beyond that with `503` `queue_full`.

### `POST /v1/manager-tasks/get`

`{"task_id": "<id>"}` (required). Answers `200` `{"task": <row>}` or `404` `not_found`. The row carries
`task_id`, `task_type`, `payload`, `create_time`, `status`, `attempts`, `defer_count`,
`next_attempt_at`, and — only when set, never as `null` — `agent_id`, `owner`, `claim_time`,
`last_error`, `schedule_id`, `scheduled_run_at`, `end_time`.

### `POST /v1/manager-tasks/by-agent`

`{"agent_id", "task_type"}` (both required). Answers `200` `{"task": <row>}` with the agent's most
recently created row of that type, whatever its status, or `200` `{}` when the agent has no such task — "none" is an answer here, not an error (it is what authd's pending-purge check
asks).

### `POST /v1/manager-tasks/list`

`{"task_type"}` (required), plus optional `status` (an unknown value is a `400`), `last_task_id` and
`limit` (default 100, at most 1000 — a larger value is clamped; a value of 0 or less means the default;
anything but an integer in the 32-bit `int` range — a fraction, a string, `null` — answers `400`
`parsing_error` `limit must be an integer within range`). Answers `200` `{"tasks": [{"task_id", "status", "create_time", "agent_id"?,
"last_error"?}, …]}` — deliberately narrow; use `/get` for the full row. Paged on task id: pass the last
id back as `last_task_id` until a page comes back empty.

### `POST /v1/manager-tasks/count`

`{"task_type", "status"}` (both required; an unknown status is a `400`). Answers `200` `{"count": N}`.

## Agent upgrade routes

`POST /v1/agents/upgrade` and `POST /v1/agents/upgrade-custom` differ from every other route in two
deliberate ways:

- **They are asynchronous.** The handler parses the body, hands the batch to the upgrade worker pool
  and returns without answering; the reply is sent from the pool when the batch finishes, normally
  within [`upgrade_batch_deadline`](configuration.md#internal-options-the-upgrade-path-adds) (180 s).
  The deadline is checked between downloads, not inside one: a transfer already in flight when it
  passes runs out its own `upgrade_download_timeout` first, and the per-agent wazuh-db lookups that
  precede the downloads are bounded by their own 10 s socket deadline instead.
- **They always answer `200`**, including for a body that could not be parsed. The verdicts are in
  the body, and the Server API turns each per-agent `error` into an exception code by adding 1810; a
  non-2xx would make that client raise before it ever read them.

### Request

| Field | Route | Required | Rule |
|---|---|---|---|
| `agents` | both | yes | non-empty array of positive integer agent ids (missing or empty: error 2; a non-integer or non-positive id: error 3); more than [`upgrade_max_agents`](configuration.md#internal-options-the-upgrade-path-adds) (500) answers every agent with error 2 |
| `request_time` | both | yes | number, Unix seconds, non-zero, within `[now - 1 year, now + 60 s]`; a fraction is accepted and truncated to whole seconds (`1767225600.9` is `1767225600`, and one that truncates to `0` is the missing case below); it becomes the task's `create_time`, so every cluster node derives the same task id. Missing or `0`: error 3 `Missing required parameter: request_time`; not a number: error 3; outside the window (any magnitude): error 2 `Parameter "request_time" is in the future` / `is too old (>1 year)` |
| `version` | `/upgrade` | no | target version; defaults to the manager's own |
| `wpk_repo` | `/upgrade` | no | repository for this request. Accepted only when it names the repository the manager uses anyway: [`<wpk_repository>`](configuration.md#xml-options) or, when that is not set, the built-in one for the target version (same host, path and scheme; the host is compared without regard to case). Any other value fails every agent of the request with code 19: which hosts the manager fetches from is set in its configuration, not by the requester |
| `use_http` | `/upgrade` | no | boolean, default `false`. The scheme is the node's: `true` is accepted only when the node's [`<wpk_repository>`](configuration.md#xml-options) names its scheme (`http://` or `https://`), where it changes nothing; otherwise it fails every agent of the request with code 19. `false` changes nothing |
| `force_upgrade` | `/upgrade` | no | boolean; lifts the version gates that can be forced ([Version constraints](agent-upgrades.md#version-constraints)) |
| `package_type` | `/upgrade` | no | `rpm` or `deb` (anything else: error 3). Used only for a Linux target of v4.9.0 or later: for an agent that reports no package family; one that reports a different family keeps its own unless `force_upgrade` is set |
| `file_path` | `/upgrade-custom` | yes | the WPK, which must resolve to a file directly inside `var/upgrade/`. Not checked at admission: an absent, empty or misplaced one answers each agent that passes the version and delivery checks with error 14 |
| `installer` | `/upgrade-custom` | no | installer script name; defaults to `upgrade.bat` on Windows and `upgrade.sh` elsewhere |

### Response

```json
{"error": 0,
 "data": [{"error": 0,  "message": "Success", "agent": 4},
          {"error": 12, "message": "The repository is not reachable: https://packages.wazuh.com/5.x/wpk/linux/deb/amd64/. Check that the manager can reach it, or upgrade with a WPK file (PUT /agents/upgrade_custom)", "agent": 5}],
 "message": "Success"}
```

One `data` entry per requested agent, in order. A body that cannot be admitted at all (invalid JSON,
a missing or malformed field) answers with that error at the top level and a single `data` entry
without an `agent`. The per-agent codes:

| `error` | Server API code | Message |
|---|---|---|
| 0 | — | `Success` |
| 1 | 1811 | `Could not parse message JSON` |
| 2 | 1812 | `Required parameters in json message where not found` (or the parser's own text) — also every agent of a request larger than `upgrade_max_agents` |
| 3 | 1813 | `JSON parameter not recognized` (or the parser's own text) |
| 4 | 1814 | `Task manager communication error` — the batch queue is full, the module is shutting down, or the rows could not be stored; the Server API halves the chunk and retries |
| 6 | 1816 | `Agent information not found in database` — no such agent in this node's wazuh-db, the query did not complete, or the agent's record is missing what a repository upgrade needs (platform, architecture, OS major version — and minor on Ubuntu — or a readable agent version). After five consecutive lookups that did not complete in one batch, the remaining agents get this code without being queried. In a cluster the Server API drops it for an agent another node reported on, so it reaches the top level only when no node could create the task |
| 7 | 1817 | `The WPK for this platform is not available` |
| 8 | 1818 | `Remote upgrade is not available for this agent version` |
| 9 | 1819 | `Direct upgrade to v5.0.0 is not supported. Please upgrade to v4.14.x first` |
| 10 | 1820 | `Current agent version is greater or equal` |
| 11 | 1821 | `Upgrading an agent to a version higher than the manager requires the force flag` |
| 12 | 1822 | `The repository is not reachable: <directory>. Check that the manager can reach it, or upgrade with a WPK file (PUT /agents/upgrade_custom)`, naming the repository directory of the `versions` file or WPK that failed, so cluster nodes report one text per agent — also when the batch runs out of `upgrade_batch_deadline`. A failed request to the repository is logged at WARNING, at most once a minute per kind of request (`versions` file, WPK download): `Request to the WPK repository failed for '<url>': <HTTP status or transport error>.`; so is a `versions` file that holds no usable line (`The WPK repository answered for '<url>' but the file holds no usable version line.`). An expired batch deadline is not logged |
| 13 | 1823 | `The version of the WPK does not exist in the repository` |
| 14 | 1824 | `The WPK file does not exist` — on `/upgrade-custom`, `The WPK file does not exist in <absolute var/upgrade/ path> or cannot be read: copy it there, readable by the manager, and pass its file name`, also for a custom WPK whose name the delivery paths refuse (see [Custom WPK files](agent-upgrades.md#custom-wpk-files)); when a repository download produced no file, `The WPK file does not exist: <url> could not be downloaded or stored in var/upgrade/. Check that the manager can reach the repository and write to var/upgrade/, or upgrade with a WPK file (PUT /agents/upgrade_custom)` |
| 15 | 1825 | `The WPK sha1 of the file is not valid` |
| 16 | 1826 | `The manager's HTTPS verification_mode is not 'none'; …` |
| 17 | 1827 | `Upgrade procedure could not start` — the answer to every agent while `<upgrade_enabled>` is `no`, and to an unexpected error while admitting the request |
| 18 | 1828 | `The agent is below v5.0.0 and the manager's legacy delivery (remote.legacy.enabled) is disabled; …` |
| 19 | 1829 | `The WPK repository of the request is not the one this manager is configured to use; …` — a `wpk_repo` other than the node's repository, or `use_http` set while the node's `<wpk_repository>` names no scheme (or is unset). In a cluster each node judges it against its own `<wpk_repository>`, so set the same value on every node |
| 20 | 1830 | `The WPK file exceeds the maximum size` — the repository served a file over 512 MiB; it is discarded and not downloaded again for the request |

The Server API (`PUT /agents/upgrade`, `PUT /agents/upgrade_custom`) reports 6 to 16 and 18 to 20 per agent:
each such agent is a failed item carrying the code and message above, and the agents whose task was
created in the same answer stay in `affected_items`. The request-level and node-level codes — 1 to 3,
error 2 for a request over `upgrade_max_agents`, 4 once the halve-and-retry is down to a single agent,
and 17 — fail the whole request with a `500`.

The flow is in [Agent upgrades](agent-upgrades.md); the options in
[configuration](configuration.md#agent-upgrades).
