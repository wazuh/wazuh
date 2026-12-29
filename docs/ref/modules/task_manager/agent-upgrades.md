# Agent upgrades

Remote agent upgrades are served by the Task Manager, on two routes of its own socket. This page is
the manager side end to end: what a request does, which agents it accepts, and what it leaves behind
for the agent to pick up.

The agent's half — verifying the WPK's signature and running the installer — belongs to the
[Agent Upgrade module](../agent_upgrade/README.md), which exists only on an agent.

**Configuration:** [`<task-manager>`](configuration.md#agent-upgrades)

---

## What a request does

```
API / agent_upgrade CLI
        │  POST /v1/agents/upgrade  (or /v1/agents/upgrade-custom)
        ▼
queue/sockets/task-http.sock ──► parse, hand the batch to a worker ──► answer when the batch ends
                                            │
                        ┌───────────────────┴───────────────────┐
                        │  PER AGENT                            │
                        │  read its row, check platform,        │
                        │  version and delivery gates,          │
                        │  work out which WPK it needs          │
                        └───────────────────┬───────────────────┘
                                            │
                        ┌───────────────────┴───────────────────┐
                        │  PER DISTINCT WPK, not per agent      │
                        │  fetch `versions` once, download once,│
                        │  stage, SHA-1-verify, rename into     │
                        │  var/upgrade/                         │
                        └───────────────────┬───────────────────┘
                                            │
                        ┌───────────────────┴───────────────────┐
                        │  ONE transaction for the whole batch  │
                        │  task_type:   remote_upgrade          │
                        │  agent_id:    <id>                    │
                        │  create_time: <request timestamp>     │
                        │  payload:                             │
                        │    wpk_file:  <bare WPK filename>     │
                        │    wpk_sha1:  <hex digest>            │
                        │    installer: upgrade.sh|.bat         │
                        │    wpk_version: <target, or empty>    │
                        └───────────────────────────────────────┘
```

**Only the first stage is per agent, and that is the point.** Agents that resolve to the same package
share one repository-index fetch and one download, and every surviving agent's task row is written in
a single database transaction. A 500-agent request against one platform costs one index fetch, one
download and one transaction — not 500 of each. The per-agent stage is one wazuh-db lookup each,
with a 10 s socket deadline; after five consecutive lookups that did not complete, the rest of the
batch is answered with error 6 without being queried.

**The response is a per-agent envelope**, so one agent failing its version check does not affect the
rest of the request. The Server API keeps that shape: an agent refused with any per-agent verdict
(errors 6 to 16, and 18 to 20) is a failed item in the response, while the agents whose task was created in
the same answer are still reported as affected (see the
[per-agent codes](api-reference.md#agent-upgrade-routes)).

`wpk_version` is empty for a custom WPK, which the delivery side reads as a 5.x target.

Requests are answered from a pool of batch workers rather than inline: a cold batch may need a
repository fetch and a 100 MB download before the first task exists, and the same socket is serving
every agent's task polling at the same time. If that pool's queue is full the request is refused with
per-agent error 4 (*Task manager communication error*), which the Server API answers by halving the
chunk and retrying.

Task IDs are derived deterministically from `agent_id`, `task_type`, the request timestamp
forwarded by the API and the WPK file, installer and target version the request resolves to, so
the same request reaching several cluster nodes produces the same `task_id` on each, and a repeated
request on one node is one row rather than two. Two different upgrade requests for one agent within
the same second get one task each.

---

## Version constraints

| Condition | Behavior |
| --- | --- |
| Agent below `v3.0.0` | Rejected (error 8) — minimum supported version |
| Upgrade target ≥ `v5.0.0` and current agent version < `v4.14.0` | Rejected (error 9) with `Direct upgrade to v5.0.0 is not supported. Please upgrade to v4.14.x first`, even with `force_upgrade`. On the custom path the target is read from the file name's `_v<version>_` token, and the rule applies only when one is found |
| Target version ≤ current agent version | Rejected (error 10) unless `force_upgrade` is set; repository path only |
| Target version > manager version | Rejected (error 11) unless `force_upgrade` is set; repository path only |
| Upgrade target ≥ `v5.0.0` and the resolved `remote.https.verification_mode` is not `none` (it is `certificate` when `remote.https.ca` is set and the mode is not) | Rejected (error 16). The repository path allows `force_upgrade` to override, with a logged warning; the custom-WPK path treats every file as a 5.x target, has no `force` parameter and so cannot be overridden |
| Agent below `v5.0.0` and `remote.legacy.enabled` false (also when the `<legacy>` block is absent, which disables it) | Rejected (error 18) — there would be no way to deliver the task. Not overridable |

The two `remote` checks are skipped for every agent when modulesd could not read the `remote`
section at start-up.

---

## The WPK file

A WPK is a signed, compressed archive holding the agent binaries and an installer script
(`upgrade.sh` on Linux/macOS, `upgrade.bat` on Windows) for one platform and version. Each is
published alongside a SHA-1 checksum used to validate it end to end.

The repository URL defaults to `packages.wazuh.com/production/<major>.x/wpk/`, derived from the
target version (`packages.wazuh.com/4.x/wpk/` for 4.x, `packages.wazuh.com/wpk/` below v4.0.0),
and is overridden with [`<wpk_repository>`](configuration.md#xml-options). A request's `wpk_repo` must name that same
repository: any other value is refused per agent (error 19). The scheme follows the same rule: a
repository with no scheme is fetched over `https://`, and a request's `use_http` is accepted only when the
node's `<wpk_repository>` names its scheme (`http://` or `https://`), where it changes nothing; otherwise every agent of the
request is refused with error 19. In a cluster each node compares both with its own configuration, so set
the same `<wpk_repository>` on every node.

**Downloads are staged, verified, then renamed into place**, so a partially written file is never
visible at the path agents fetch from. The partial file is `var/upgrade/.staging/<sha1>.part`; the
directory is created on the first download, and a failed attempt removes its file.

**Peer verification is never disabled, and only the configuration selects plain HTTP**: an
`https://` repository is always verified, and `http://` is used only when `<wpk_repository>` names it,
never at a request's choice. The SHA-1 a WPK is checked against comes from the
repository's own index over the same connection, so an unverified channel would let a man in the
middle supply a matching pair and the integrity check would confirm his work rather than ours. A host
with no CA bundle has every download refused, and is told so once at start-up.

### Custom WPK files

`file_path` must resolve to a file **directly inside `var/upgrade/`** — symlinks are followed before
the check, and anything landing elsewhere, in a subdirectory included, is rejected with *The WPK file
does not exist*. The file is hashed locally; nothing is downloaded. The task payload carries
only the file's **basename**, and both delivery paths join that name to `var/upgrade/`, so a path
anywhere else would name a file the agent could never fetch.

**The file name must be one the delivery paths serve**: ASCII letters, digits, `.`, `_` and `-`, ending
in `.wpk`, not starting with a dot, at most 255 characters. The Server API refuses any other
`file_path` name with a `400` error, and the module refuses any other resolved name, a symlink's target
included, with *The WPK file does not exist* and a `WARNING` in the manager log that names the
file and the rule.

**In a cluster the file must exist on every manager node**, inside each node's `var/upgrade/`. Every
node creates its own copy of the task and checks the file on its own disk: a node without it creates
no task, and a download that reaches that node is answered 404.

---

## After the task is stored

The manager does **not** push WPK data to the agent, and does not connect to Remoted from the request
path. Delivery depends on the agent's version:

- **5.x agents** pull the task from `POST /control` on their next poll, fetch the WPK with
  `POST /download` over the same HTTPS interface, and hand the file to their local upgrade module.
- **Agents below v5.0.0** are served by `remoted`'s own task-polling thread, which pushes the WPK
  over the agent's existing session. See
  [`remoted.legacy_task_polling_interval`](../remoted/configuration.md).
  Only agents connected over TCP are served: the task of an agent connected over UDP stays `pending`
  until it expires (see
  [Remote agent upgrade](../../../guide/migration/remote-agent-upgrade.md#5-confirm-the-agents-connect-over-tcp)).

**Who may download the WPK.** `remoted` serves a `wpk` `POST /download` only to an authenticated agent
that has an open `remote_upgrade` task whose `payload.wpk_file` is exactly the requested name. It asks
the task manager with `POST /v1/tasks/wpk-authorization` (see the [API reference](api-reference.md)).
A task is open while it is `delivered` and was delivered at most `task_ttl` seconds ago and has not
yet been deleted by the cleanup pass, which removes delivered rows 24 h after delivery, or while it is
`pending` or `expired` and was created at most `2 * task_ttl + cleanup_interval` seconds ago. That
includes a task the agent never received, on a single node too: within that window the agent may
download the file even if `/control` never handed the task out. The
second window covers clusters: each node holds its own copy of the task, only the node that delivers
it marks it delivered, and a copy is handed out until the cleanup pass expires it, up to
`task_ttl + cleanup_interval` after creation. A node that did not deliver the task therefore keeps it
open as long as the delivering node can, and the agent may download from any node that holds the
task. A node holds it only if it received the upgrade request and already knew the agent's platform
from a notify; one that did not answers the download with the same 404, and the upgrade has to be
launched again. It holds while
`2 * task_ttl + cleanup_interval` stays under 24 h, the age at which the cleanup pass deletes an
expired row. Without one, the response is the same 404 as for a file that does
not exist; if the task manager does not answer, the response is a 503 with a `Retry-After` of 20 to 40 s, longer than a `reload`, which restarts the task manager while remoted keeps serving. A 5.0.0 agent waits that long before its next attempt, makes up to `agent.https_download_attempts` attempts in total (2 by default) and then abandons the upgrade; the task is already
delivered and is not sent again, so the upgrade has to be launched again.

A 4.x agent installs the WPK with its own 4.x upgrade module, which is why a 5.0.0 WPK still has to
be consumable by 4.x code: the WPK's `upgrade.sh` / `upgrade.bat` and `pkg_installer.sh` run under
the agent being replaced.

**No outcome comes back.** An agent task is stored and handed out; the manager never learns what came
of it. Progress is observable through the agent's reported version, the agent's own log, and
`remoted`'s log for the legacy path.

---

## Interface

| Socket | Direction | Purpose |
| --- | --- | --- |
| `queue/sockets/task-http.sock` | Inbound | `POST /v1/agents/upgrade` and `POST /v1/agents/upgrade-custom` from the framework's upgrade function, which both the Server API and the `agent_upgrade` CLI call |

Outbound, the only traffic is HTTP(S) to the WPK repository.

The request fields, the always-`200` per-agent envelope and every per-agent code are in
[Agent upgrade routes](api-reference.md#agent-upgrade-routes).

---

## Key source files

Under `src/wazuh_modules/task_manager/src/upgrade/`.

| File | Purpose |
| --- | --- |
| `upgradeApi.{hpp,cpp}` | The two routes. Parses, hands the batch to the pool, answers later through the retained responder |
| `upgradeService.{hpp,cpp}` | Bounded worker pool. Its shutdown answers every parked request rather than dropping it |
| `upgradeOrchestrator.{hpp,cpp}` | The three phases: resolve per agent, materialise per WPK, persist in one transaction |
| `versionPolicy.{hpp,cpp}` | The version gates, including the un-forceable `v4.14.0` rule |
| `platform.{hpp,cpp}` | Platform tables, package family and architecture naming |
| `repoLayout.{hpp,cpp}` | The repository URL and WPK file-name shapes, selected by platform and by two version epochs (v3.4.0 and v4.9.0) |
| `deliveryGate.{hpp,cpp}` | The `remote.legacy.enabled` and `verification_mode` checks |
| `wpkCache.{hpp,cpp}` | One download per file, stage-then-rename, digest memo |
| `versionsCache.{hpp,cpp}` | One `versions` fetch per repository path, TTL-cached |
| `httpWpkRepository.{hpp,cpp}` | The outbound HTTPS client, with peer verification that cannot be turned off, a 1 MiB limit on a `versions` body and a 512 MiB limit on a WPK (judged when its transfer ends: a larger file is removed, logged at WARNING and not downloaded again for the request) |

---

## See Also

- [Task Manager Configuration](configuration.md#agent-upgrades) — options, monitoring, troubleshooting
- [Task Manager Module](README.md) — the surrounding module
- [Agent Upgrade module](../agent_upgrade/README.md) — the agent's half: signature verification and the installer
