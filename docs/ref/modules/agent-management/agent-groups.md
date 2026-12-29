# Agent Groups

## Introduction

Agent groups organize Wazuh agents into collections that share a centralized configuration. Each group
is a directory on the manager holding the group's `agent.conf` and any other file to distribute to its
agents.

An agent enrolled without a group is placed in the `default` group. An agent can belong to several
groups at once, up to 128.

## How it works

1. The administrator creates a group (API or `agent_groups`), which creates
   `/etc/wazuh-manager/shared/<GROUP_NAME>/` with a copy of `/etc/wazuh-manager/shared/agent-template.conf` as its
   `agent.conf`. The shipped template configures nothing: it holds an empty `<agent_config>` and
   commented examples (see [File location](centralized-configuration.md#file-location), and
   [Configuration format](centralized-configuration.md#configuration-format) for the elements it accepts).
2. Agents are assigned to the group; the assignment is stored by `wazuh-manager-db`.
3. `wazuh-manager-remoted` builds a `merged.mg` file from every file of each group (and of each
   combination of groups an agent has, under `var/multigroups/`).
4. Agents fetch their `merged.mg` on their next configuration poll and apply it as their
   `agent.conf` — see [Centralized Configuration](centralized-configuration.md).

## Group directory structure

```text
/etc/wazuh-manager/shared/
├── agent-template.conf      ← copied into every new group
├── default/
│   └── agent.conf
├── web-servers/
│   └── agent.conf
└── database-servers/
    └── agent.conf
```

A group name may contain `a-z`, `A-Z`, `0-9`, `_`, `-` and `.`, up to 128 characters when the API
creates it and up to 255 when `agent_groups` does (the API still lists, assigns and deletes a longer
group made with `agent_groups`; the agents' `POST /download` accepts a wider set when it looks a group up,
adding `:` `;` `=` `+` `!` `@` `(` `)`, but the API and `agent_groups` never create such a name);
`.`, `..`, `all` and `null` are refused, and so is `default`, which always exists
and cannot be deleted; creating `default` is refused in any letter case (`Default`, `DEFAULT`) with
`1711`. A `null` group created before the name was reserved can only be deleted
(`DELETE /groups?groups_list=null` or `agent_groups -r -g null`). Other names are case-sensitive: `Web` and `web` are two groups, with their own directories
and configurations, and looking up a group's agents (`GET /groups/{group_id}/agents`, `GET /agents?group=`,
`agent_groups -l -g`) matches the name exactly. A new group directory is created `wazuh-manager:wazuh-manager`, mode `0700`,
with its `agent.conf` at mode `0660`.

## Managing groups with the Wazuh API

| Task | Request | RBAC action |
|------|---------|-------------|
| Create a group | `POST /groups` with body `{"group_id": "<GROUP_NAME>"}` | `group:create` |
| List groups | `GET /groups` | `group:read` |
| List a group's agents | `GET /groups/<GROUP_NAME>/agents` | `group:read`, `agent:read` |
| List a group's files | `GET /groups/<GROUP_NAME>/files` | `group:read` |
| Read one of a group's files | `GET /groups/<GROUP_NAME>/files/<FILE_NAME>` | `group:read` |
| Read a group's `agent.conf` | `GET /groups/<GROUP_NAME>/configuration` | `group:read` |
| Replace a group's `agent.conf` | `PUT /groups/<GROUP_NAME>/configuration` with an `application/xml` body | `group:update_config` |
| Assign an agent to a group | `PUT /agents/<AGENT_ID>/group/<GROUP_NAME>` (`force_single_group=true` removes it from its other groups) | `agent:modify_group`, `group:modify_assignments` |
| Assign several agents | `PUT /agents/group?group_id=<GROUP_NAME>&agents_list=<ID>,<ID>` | `agent:modify_group`, `group:modify_assignments` |
| Remove an agent from a group | `DELETE /agents/<AGENT_ID>/group/<GROUP_NAME>` | `agent:modify_group`, `group:modify_assignments` |
| Remove an agent from several groups | `DELETE /agents/<AGENT_ID>/group?groups_list=<GROUP>,<GROUP>` | `agent:modify_group`, `group:modify_assignments` |
| Remove several agents from a group | `DELETE /agents/group?group_id=<GROUP_NAME>&agents_list=<ID>,<ID>` | `agent:modify_group`, `group:modify_assignments` |
| List agents without a group | `GET /agents/no_group` | `agent:read` |
| Delete groups | `DELETE /groups?groups_list=<GROUP_NAME>` (`all` for every group but `default`) | `group:delete` |
| Restart / reload a group's agents | `PUT /agents/group/<GROUP_NAME>/restart`, `.../reload` | `agent:restart` (or `agent:reload`), `agent:read`, `group:read` |

Example using `curl`:

```bash
TOKEN=$(curl -u <USER>:<PASSWORD> -k -X POST "https://<MANAGER_IP>:55000/security/user/authenticate" | jq -r '.data.token')

curl -k -X POST "https://<MANAGER_IP>:55000/groups" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"group_id": "web-servers"}'

curl -k -X PUT "https://<MANAGER_IP>:55000/agents/001/group/web-servers" \
  -H "Authorization: Bearer $TOKEN"
```

Errors you may meet: `1710` the group does not exist, `1711` it already exists, `1712` `default`
cannot be deleted, `1713` (*Invalid group ID. Some IDs are restricted for internal purposes*) the name is taken by a file in `/etc/wazuh-manager/shared/` (such as
`agent-template.conf`), `1734` the agent is not in that
group, `1737` the agent already has 128 groups, `1745` the agent's only group is `default`, `1751` the
agent already belongs to the group, `1752` `force_single_group=true` was asked but the caller lacks
`group:modify_assignments` over one of the agent's current groups (the message does not name them, since
the caller may not be allowed to read them). An invalid
group name never reaches these checks through the API: the request schema refuses it with a `400` that
carries no error code (`title` *Bad Request* and a `detail` naming the parameter). Error `1722` (*Incorrect
format for group_id*) is what the `agent_groups` tool below reports for the same name.

Removing an agent from its last group other than `default` puts it back in `default`.

## Managing groups with `agent_groups`

`/var/wazuh-manager/bin/agent_groups` (source `framework/scripts/agent_groups.py`) does the same
through the framework, forwarded to the master node in a cluster. Every change asks for confirmation
unless `-q` is given.

| Command | Does |
|---------|------|
| `agent_groups` or `agent_groups -l` | List every group with its agent count, and the number of agents without a group |
| `agent_groups -l -g <GROUP_NAME>` | List the agents in a group |
| `agent_groups -c -g <GROUP_NAME>` | List the group's files with their MD5 hashes |
| `agent_groups -a -g <GROUP_NAME> [-q]` | Create a group |
| `agent_groups -a -i <AGENT_ID> -g <GROUP_NAME> [-q] [-f]` | Add the group to the agent; with `-f`, replace the agent's other groups with it |
| `agent_groups -s -i <AGENT_ID>` | Show the groups of an agent |
| `agent_groups -r -i <AGENT_ID> -g <GROUP_NAME> [-q]` | Remove the agent from the group |
| `agent_groups -r -i <AGENT_ID> [-q]` | Remove the agent from all its groups (`default` last), so it ends up in `default` alone. An agent whose only group is `default` is refused with `Error 1745` (exit `1`); an agent with no group at all prints `Agent '<AGENT_ID>' does not belong to any group.` and exits `0` |
| `agent_groups -r -g <GROUP_NAME> [-q]` | Delete the group |
| `agent_groups -u` | Print the usage text |

| Flag | Long form |
|------|-----------|
| `-l` | `--list` |
| `-c` | `--list-files` |
| `-a` | `--add` |
| `-f` | `--force` (with `-a -i`: force a single group) |
| `-s` | `--show-group` |
| `-r` | `--remove` |
| `-i` | `--agent-id` |
| `-g` | `--group-id` |
| `-q` | `--quiet` (no confirmation) |
| `-d` | `--debug` (re-raise errors with a traceback) |
| `-u` | `--usage` |

Only one of `-l`, `-c`, `-a`, `-s`, `-r` may be given (otherwise it prints
`Invalid options: Bad argument combination.` and exits `1`), and `-g` or `-i` without one of them
prints `Invalid options: Missing action: -l, -c, -a, -s or -r.` and exits `1` rather than listing every
group; `-h` prints argparse's help. Every
error, an unknown agent or group included, is printed as `Error <code>: <message>` (for example
`Error 1701: Agent does not exist`) and exits `1`; an unexpected failure prints `Internal error: <message>`
and exits `1` too. Answering anything but `y` (or `Y`) to a confirmation prints `Cancelled.` and exits `0`.

## Verifying assignments

```bash
/var/wazuh-manager/bin/agent_groups -s -i 001
# The agent 'web-01' with ID '001' belongs to groups: default, web-servers.
```

or `GET /groups/<GROUP_NAME>/agents` through the API.

## Multi-group agents

When an agent belongs to several groups, the files of all of them are merged into one `merged.mg`
for that combination of groups, stored under `/var/wazuh-manager/var/multigroups/`.

### Configuration merge order

When an agent belongs to multiple groups, the configurations are merged in the order the groups were assigned to the agent, not by group name. Each group's `agent.conf` is appended to the merged `agent.conf` in that order, preceded by the comment `<!-- Source file: <GROUP_NAME>/agent.conf -->`, and the agent reads it top to bottom. If a conflict occurs (the same setting defined in multiple groups), the value from the group assigned last takes precedence. Other shared files with the same name in several groups are overwritten the same way, so the copy from the group assigned last is the one distributed.

### Example

An agent in the `default` group that is then assigned to `web-servers` and, after that, to `database-servers`:

1. The `default` group configuration is applied first.
2. The `web-servers` group configuration is merged.
3. The `database-servers` group configuration is merged.

If `web-servers` and `database-servers` set the same option, the `database-servers` value applies.

## Shared files

Every file placed in a group's directory, not only `agent.conf`, is included in the group's
`merged.mg` and written into the agent's shared directory (`/var/ossec/etc/shared/` on Linux agents),
with two exceptions: hidden files (names starting with `.`) are skipped, and a file that is not text is
left out with the error `Invalid shared file '<file>'. Ignoring it.` in the manager log until it is
modified into a valid one. `merged.mg` itself is generated and must not be edited:
`wazuh-manager-remoted` rewrites it.

### Size limits

An agent does not apply a `merged.mg` that is too large or takes too long to download. Both limits are
[internal options of the agent](../client/configuration.md). To change one, set it in the agent's
`local_internal_options.conf` and restart the agent:

| Option | Default | When it is exceeded |
|---|---|---|
| `agent.https_config_max_download_bytes` | `1073741824` (1 GiB) | The agent waits 10 minutes before it tries that configuration again, and twice as long after each new failure, up to 4 hours. |
| `agent.https_stateful_timeout` | `90000` (90 seconds) | The agent waits 30 seconds before it tries that configuration again, and twice as long after each new failure, up to 10 minutes. |

The size is that of the whole `merged.mg` once decompressed: the files of all the agent's groups, plus a
short header for each one. A single 1 GiB file is therefore slightly over the default limit. The time
limit depends on the network: 1 GiB in 90 seconds needs about 95 Mbit/s if the files do not compress.

While it downloads a configuration, the agent sends no keepalives and receives no tasks, active responses
included. Before raising `agent.https_stateful_timeout`, check these two limits:

- **Disconnection.** Keep the timeout well below the manager's
  [`agents_disconnection_time`](../task_manager/configuration.md#agents_disconnection_time), or the agent
  can be marked as disconnected during the download.
- **Synchronization sessions.** The same timeout applies to each attempt of an inventory synchronization.
  `agent.https_stateful_attempts` (5 by default) multiplied by the timeout, plus the waits between
  attempts, must stay under a fixed limit of 15 minutes. With 5 attempts, a timeout of 3 minutes
  already reaches it, so lower the attempts if you raise the timeout that far. See
  [Connection Timing Tuning](../remoted/timing-tuning.md).

The timeout also applies to the packages of a remote upgrade.

The agent also needs free disk space: the size of `merged.mg` in the system's temporary directory, and up
to twice that size where the agent is installed. Without it, the agent keeps trying, with the same waits
as for a download that takes too long.

When a limit is exceeded, or the temporary file cannot be written, the agent logs a warning that names the
option or the file, and repeats it about every 10 minutes while the problem lasts. An agent that is
already running keeps its current configuration. One that has just started keeps its modules on hold,
because they wait for the manager's configuration: file integrity monitoring, log collection and the rest
do not run until the configuration is applied.

In a cluster, the workers get `merged.mg` from the master, which does not send files over 1 GiB
(`File too large to be synced` in the master's cluster log). Raising
`agent.https_config_max_download_bytes` over that only helps the agents that connect to the master, or to
a manager without a cluster. The files a worker is missing must also stay under 1 GiB in total once
decompressed, counting each group's files, its `merged.mg` and the one of each combination of groups;
otherwise the worker can reject the whole synchronization.
