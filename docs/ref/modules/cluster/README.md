# Wazuh server cluster

For the full per-option reference (all options, defaults and allowed values verified against the parser) see [Cluster Configuration](configuration.md).

> **Note:** The `<cluster>` XML section is **mandatory**: every 5.x manager is a cluster node, even a
> single one. It is validated against the manager configuration schema like every other section of
> `wazuh-manager.conf`: `key` is required and pattern-checked, and `port` must be within
> `1025`–`65534`. See [Cluster Configuration](configuration.md) for details.

## Introduction

The Wazuh server cluster is composed of multiple Wazuh server nodes running in a distributed environment. This deployment strategy provides horizontal scalability and improved performance. In environments with a large number of monitored endpoints, this setup can be combined with a network load balancer to distribute Wazuh agent connections across multiple nodes (see [A Wazuh server cluster behind a load balancer](lb.md)).

The Wazuh server cluster consists of one **master node** and any number of **worker nodes**. A manager installed on its own is a master with no workers.

---

## Architecture

There are two types of nodes in a Wazuh server cluster: **master nodes** and **worker nodes**, selected by `<cluster><node_type>`. These roles define the responsibilities of each node and establish a hierarchy used during synchronization processes.

A Wazuh server cluster can have only one master node. During synchronization, data from the master node always takes precedence over data from worker nodes. This ensures consistency and uniformity across the cluster.

> **Note**
> Configuration changes applied to the file
> `/etc/wazuh-manager/wazuh-manager.conf`
> on the master node are **not synchronized** to worker nodes (the file is on the cluster's
> exclusion list). Apply them on each node — by hand, or through the Server API on the master with
> `PUT /cluster/{node_id}/configuration`, which replaces the named node's file — and restart that
> node for them to take effect.

---

## Master node

The master node centralizes coordination and ensures that critical data remains consistent across all nodes in the cluster. Its responsibilities include:

- Creating agent identities: enrollment requests received by a worker are forwarded to the master
- Minting enrollment tokens
- Serving the Server API: `wazuh-manager-control` starts `wazuh-manager-apid` only on the master, so agent deletion, group management and every other API operation go through it
- Accepting the worker connections on the cluster port (`1516` by default)

---

## Worker node

Worker nodes are responsible for:

- Forwarding enrollment requests to the master node
- Pulling the synchronized files from the master node
- Receiving and processing events from Wazuh agents
- Sending agent status information to the master node

If a synchronized file is modified on a worker node, the change is discarded during the next synchronization cycle and replaced with the master node's version.

---

## What is synchronized

The synchronized set is fixed in `framework/wazuh/core/cluster/cluster.json`. Every entry flows from
the master to the workers:

| Path | Files | Mode written on the worker |
|---|---|---|
| `/etc/wazuh-manager/` | `client.keys`, `authd.pass`, `enrollment_tokens.json` | `0660` |
| `/etc/wazuh-manager/shared/` | everything, recursively (group configuration) | `0660` |
| `var/multigroups/` | `merged.mg`, recursively | `0660` |

`wazuh-manager.conf` is excluded, and so are files ending in `~`, `.tmp`, `.lock` or `.swp`. Nothing
else is synchronized: not `/etc/wazuh-manager/certs/`, not the RBAC database, not `var/upgrade/`, not
`queue/tasks/`. In particular the CA bundle a worker publishes to agents
(`/etc/wazuh-manager/certs/root-ca.pem`) does not follow the master's: a worker pulls it with
`wazuh-manager-certs --from-master`, the only command of `wazuh-manager-certs` that changes a worker's bundle. Nor does
`crl.pem`, the revocation list next to it: `--from-master` imports the master's CRLs into the worker's, and `wazuh-manager-certs revoke`,
which also runs on a worker, signs with the CA key of the node it runs on, and `wazuh-manager-certs import-crl`, which also runs on a worker, imports a CRL signed elsewhere (see the
[CA Bundle Rotation Runbook](../remoted/ca-rotation.md) and
[Revoking a leaf certificate](../remoted/ca-rotation.md#revoking-a-leaf-certificate)). What that means for agents reaching the
cluster through a load balancer is described in [What the cluster replicates, and what it does not](lb.md#4-what-the-cluster-replicates-and-what-it-does-not).

---

## Settings a worker takes from the master

`wazuh-manager.conf` is not synchronized: each node is configured on its own. One setting is the
exception, because it must be the same on every node.

| Setting | Why it must match | How a worker gets it |
|---|---|---|
| `vulnerability-detection.enabled` | A node that stores the agents' inventory without scanning it, next to nodes that scan, leaves vulnerability findings that depend on which node the load balancer picked for each agent | After connecting, the worker asks the master (`vd_enabled` request) and stores the answer in `queue/vd/master_enabled` |

What an operator sees:

- A worker whose own file says otherwise applies the master's value, and its own setting is ignored.
  `wazuh-manager-modulesd` logs a warning at every start while they differ: `Vulnerability detection
  is <enabled|disabled> in this node's configuration and <disabled|enabled> on the master node. The
  master's setting is applied: it is the same for every node of the cluster.`
- If the worker's vulnerability scanner is running with the other value when the worker connects,
  `cluster.log` records a warning and the worker reloads itself once. If the scanner still does
  not follow after that reload, an error is logged and the node is not reloaded again. A reload
  request that was refused is tried again on the next connection.
- The value in effect is the `enabled` field the node's scanner reports: in the Server API's
  `GET /cluster/{node_id}/status` (under `wazuh-manager-modulesd` → `modules` → `vulnerability-detector`), or
  locally in [`GET /vulnerability-detector/status`](../vulnerability-scanner/api-reference.md).
  Reading the worker's `wazuh-manager.conf`, directly or through the API, shows its local value.
- To switch vulnerability detection for the cluster, change it on the master and reload every node
  (`PUT /cluster/reload`). Each worker restarts twice: the reload starts it with the value it had
  stored, and once it reconnects and learns the new one it reloads itself. Every daemon but
  `wazuh-manager-remoted` restarts each time.
- The worker asks its local scanner until it answers, for as long as the connection to the master
  lasts, so a scanner that is slow to start is still checked.
- A worker that cannot reach the master keeps the last value it received; one that never reached it
  uses its own. While that lasts the node can differ from the rest of the cluster.

See the [`enabled` option](../vulnerability-scanner/configuration.md#enabled) for what the
vulnerability scanner does when it is disabled and when it is enabled again.

---

## How it works

The Wazuh server cluster is managed by the `wazuh-manager-clusterd` daemon, which runs on **every**
node and implements a master–worker architecture. Every connection is opened by a worker to the
address in `<cluster><nodes>`; the master answers and pushes data over those connections. The
cluster traffic is encrypted with per-connection keys derived from `<cluster><key>` (see
[Transport Protection](../../security/cluster-model.md#transport-protection)).

When a worker connects, the master refuses it if its node name is not made of letters, digits, `_`
and `-` (error `3060`), is already connected (`3028`) or equals the master's own (`3029`), if its
`<cluster><name>` differs (`3030`), or if its Wazuh version differs (`3031`); the worker logs each of
these refusals as `Could not connect to master: <error>`. A worker whose key does not match is not told
why: the master cannot decrypt its messages, logs `3025` (`Could not decrypt message`) in its own
`cluster.log` and closes the connection. The worker logs `The master closed the connection` (INFO) on
every attempt and, after 3 such attempts in a row that never completed the handshake (and every 30
more after that), a WARNING: `The master closed the connection before the handshake completed <n> times
in a row. Check that the cluster key of this node is the same as the master's …`. The count spans the
reconnections and starts again from 0 after a handshake that completes, or when clusterd restarts. A
worker that loses the connection retries every 10 seconds.

On the master, a connection that closes before identifying itself (a port probe or a load-balancer
health check, for instance) is logged at INFO as `Connection from <ip> closed before the handshake
completed.` when it closes cleanly. One that resets the connection instead (a TCP RST: HAProxy
`mode tcp` checks, port scanners, or a peer that closes with data still unread) is logged today as an
ERROR, `Error during handshake with incoming connection: [Errno 104] Connection reset by peer.`,
followed by a traceback; it is harmless and changes nothing on the master. When the master itself
closed the connection (a refusal, a deadline, a message it cannot decrypt), only that reason is
logged.

Periodic tasks, with their intervals (internal, not configurable):

| Task | Runs on | Interval | What it does |
|---|---|---|---|
| Keep alive | worker | 60 s | Sends a keep-alive to the master. After 2 failed attempts in a row the worker disconnects. |
| Keep alive | master | 60 s | Closes the connection of a worker that has sent no keep-alive for 120 s. |
| Integrity check / Integrity sync | worker | 9 s | Sends the metadata of its synchronized files to the master, which compares it with its own and sends back the missing and different files plus the list of extra ones, which the worker deletes. |
| Local integrity | master | 8 s | Recalculates the metadata (BLAKE2b hash, modification time) of its synchronized files, so the comparison is not repeated for each worker. |
| Agent-info sync | worker | 10 s | Sends the agent information held by its local `wazuh-manager-db` (status, keep-alive, agent metadata) to the master's `wazuh-manager-db`. |
| Local agent-groups | master | 10 s, after a 30 s start delay | Reads the agent-group assignments not yet synchronized from its `wazuh-manager-db` and broadcasts them to every connected worker. |
| Agent-groups recv / recv full | worker | on each broadcast | Applies the assignments and compares its agent-groups checksum with the master's; after 5 mismatches in a row the worker requests the whole table. |
| Registry publish | worker | after each chunk it writes | After a worker writes a chunk of agent group assignments to its local database, it tells the local `wazuh-manager-remoted` which agents the chunk named (`POST /_internal/agents/groups` on remoted's local admin socket), whether or not the write succeeded. remoted then stops trusting those agents' cached memberships and reads their groups from the database on their next request, so configuration downloads follow the new groups at once instead of when remoted's cached membership expires (`remoted.control_groups_refresh_interval`). The publication never carries the groups themselves: it can reach remoted after a newer read of the database, which it must not overwrite. Publication is best effort: when remoted is unreachable the worker logs a warning under the `Registry publish` tag and remoted falls back on expiry; it never delays or changes the synchronization with the master. |

Registry publish runs on workers only, because a worker's group changes arrive through the cluster.
On the master, and on a standalone node, group changes are made through the server API (or
`agent_groups`, which goes through it), and the API tells the local `wazuh-manager-remoted` itself,
the same way, once it has written them to `wazuh-manager-db`. That covers assigning and removing
a group, and deleting one: the API then removes the group from the database right away, instead of
leaving it to `wazuh-manager-modulesd`, so the notification follows the change. Every notification
is best effort. One that never arrives (remoted down or restarting, its admin socket unreachable, a
worker's publication queue full), or a change that nothing announces (a group assigned at enrollment,
or a group directory removed by hand), leaves remoted trusting its cached membership of those agents
until it expires, at most `remoted.control_groups_refresh_interval`
([remoted configuration](../remoted/configuration.md#remotedcontrol_groups_refresh_interval)). That
includes an agent that restarts in the meantime: `/control` startup answers from a fresh cached
membership without querying the database.

`wazuh-manager-clusterd` also runs indexer-dependent tasks, started only while the indexer is
reachable: on every node, the [active-response](../active-response/README.md) fetch task; on the
master, the group and cluster-name synchronization of disconnected agents' indexed documents, and a
periodic metrics snapshot. `<indexer><hosts>` is mandatory, so these tasks are always set up; only
when the daemon cannot read the `<indexer>` section at its start does it log the WARNING
`Indexer configuration is unavailable; Indexer tasks will not be started.` (the master logs
`Error loading indexer configuration: <reason>` before it), and then it runs none of them until it
is restarted.

The indexer is checked every 300 s while it is reachable. The scheme of `<indexer><hosts>` decides
TLS: `https://` hosts use `<ssl>`, `http://` hosts ignore it, and a list mixing both is refused. Two
kinds of failure are told apart:

- **A configuration that cannot work** — an `<indexer>` section that does not parse, mixed schemes, a
  `<certificate>` without its `<key>`, a TLS file that cannot be loaded, or a missing indexer
  credential in the keystore — is logged once, as an error: `Indexer tasks cannot start, the indexer
  configuration is not usable: <reason>`. It is logged again only when the reason changes, and is
  checked again every 300 s.
- **An unreachable indexer** is logged as a warning on every check, and checked again with an
  exponential backoff from 300 s, capped at 3600 s.

Either wait ends within 10 s of a change to `wazuh-manager.conf`, so a corrected configuration is
picked up without a restart. A change to the keystore alone is picked up at the next check.

---

## Local socket

Local processes reach the cluster through `/var/wazuh-manager/queue/sockets/cluster-internal.sock`,
which `wazuh-manager-clusterd` binds on every node with mode `0660`. It is used by `cluster_control`
and the Server API (node lists, health, distributed API requests), and by `wazuh-manager-authd` and
`wazuh-manager-remoted` on a worker to forward requests that only the master can execute (agent
enrollment, group assignment). If the socket cannot be reached, the C daemons retry 10 times, one
second apart.

On the master, `wazuh-manager-clusterd` hands each forwarded request to its own
`wazuh-manager-authd` or `wazuh-manager-remoted`, one request at a time, and keeps serving the rest
of the cluster while that daemon answers. It waits for the answer for up to 600 seconds, or only
until the enrollment's deadline when the request carries one. Past that, the worker receives an
error (`1014`), and the forwarding daemon retries the same way. A slow daemon
on the master delays only the forwarded requests queued behind it.

Only an enrollment through `POST /enroll` carries a deadline. Past it, the master's `authd` refuses
the request, so a retry never applies it twice. An agent removal, an enrollment through port 1515
and a group assignment carry none. The worker gives up on those after the same 600 seconds, and
because its wait started earlier, it may retry while the first copy is still waiting in the
master's daemon. Once that daemon answers again it receives both copies, so the guarantee above
does not cover these requests.

---

## The daemon

`wazuh-manager-control start` starts `wazuh-manager-clusterd` on every node, master or worker. Its
command-line options, for running it by hand:

| Option | Effect |
|---|---|
| `-f` | Run in the foreground |
| `-d` | Enable debug messages; repeat (`-dd`) for more verbosity |
| `-V` | Print the version and exit |
| `-r` | Run as root instead of dropping privileges to `wazuh-manager`. `wazuh-manager-control` only acts on processes that run as `wazuh-manager`: `status` reports a daemon started this way as not running and `stop` leaves it running (`<daemon>: Process <pid> does not run as wazuh-manager, left running.`), so stop it by hand |
| `-t` | Read and check the cluster configuration, then exit (`0` when valid, `1` otherwise). A valid configuration prints nothing; a refused one prints `ERROR: <reason>` on standard error (schema violations read `ERROR: Error 3006 - Error reading cluster configuration: ...`, a bad `nodes` entry `Error 3004`), and also writes it to `logs/cluster.log` only when the file checked is the live configuration (a copy named with `-c` reports refusals on standard error only; a non-fatal warning, such as more than one `<node>`, is written to the live `logs/cluster.log` even for a copy) |
| `-c <file>` | Configuration file to read the `<cluster>` section from (default `/etc/wazuh-manager/wazuh-manager.conf`) |
| `-h` | Print the help and exit |

The debug level can also be set with the `wazuh_clusterd.debug` internal option (see
[Internal Options](configuration.md#internal-options)); when it is non-zero it takes precedence over
`-d`. When the option is absent or `0`, the `-d` level applies, so `wazuh-manager-control enable debug`
(which starts every daemon with `-d`) raises the cluster log to debug level 1.

All cluster logs are written to `/var/wazuh-manager/logs/cluster.log`, in the form
`<date> <level>: [<tag>] [<subtag>] <message>`. The daemon rotates the file itself at midnight into
`/var/wazuh-manager/logs/cluster/<YYYY>/<Mon>/cluster.log-<DD>.gz` (mode `0640`, directories
`0750`); it is not rotated by the manager's log rotation task.

At start, as root, the daemon gives an existing `cluster.log` to `wazuh-manager` with mode `0660` when the file
belongs to root or already to `wazuh-manager`. A `cluster.log` that belongs to any other user is not taken over and
the start is refused, `Error when trying to start the Wazuh cluster. Refusing a log file that belongs to another
user (uid <n>): <path>` on the standard error (the journal under systemd). This happens, for example, to a log tree
restored from a host where `wazuh-manager` has another uid: `chown wazuh-manager:wazuh-manager` the file.

---

## Inspecting the cluster: `cluster_control`

`/var/wazuh-manager/bin/cluster_control` queries the running cluster through the local socket, so
it works on any node (a worker forwards node and health queries to the master).

| Option | Effect |
|---|---|
| `-l`, `--list-nodes` | List the connected nodes: name, type, version and address |
| `-l -fn <node> [<node> …]`, `--filter-node` | List only the named nodes |
| `-a`, `--list-agents` | List the agents: ID, name, IP, status and version |
| `-a -fs <status> [<status> …]`, `--filter-agent-status` | List only the agents with the given statuses: `active`, `disconnected`, `never_connected` or `pending` (`-fs` is accepted only with `-a`) |
| `-i`, `--health` | Show the last completed synchronizations of each connected worker |
| `-i more` | Show the detailed health report of every node, the master included (the `Connected nodes (<n>)` count includes it): keep-alive, integrity check and sync, agent-info and agent-groups timings |
| `-i -fn <node> [<node> …]` | Health of the named nodes only |
| `-d`, `--debug` | Print debug messages |
| `-u`, `--usage` | Print usage examples |
| `-h`, `--help` | Print the help |

`-a`, `-l`, `-i` and `-u` are mutually exclusive; with none of them the help is printed. A wrong combination of
arguments (for example `-fs` without `-a`, `-fn` without `-l` or `-i` or with no node name, or a status `-fs` does not know) prints the usage and the reason on standard error and exits
`2`, before the cluster configuration is read. An error is
printed as `Error <code>: <message>` (as `agent_groups` prints it), or `Internal error: <message>`,
and the command exits `1`: a node named with `-fn` that is not connected gives
`Error 1730: Node does not exist`, with `-l` and `-i` alike and on a worker too, which relays the
master's answer at once. For example:

```bash
/var/wazuh-manager/bin/cluster_control -l
/var/wazuh-manager/bin/cluster_control -i more
```

The same views are available through the Server API on the master: `GET /cluster/nodes` (the
`-l` list), `GET /cluster/healthcheck` (the `-i` report) and `GET /cluster/{node_id}/status`, which
`cluster_control` has no equivalent for: whether each daemon of that node is running and ready. See
the [Server API reference](../server-api/api-reference.md#cluster).
