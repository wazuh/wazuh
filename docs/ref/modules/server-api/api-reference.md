# API Reference

This document covers the key API endpoints with practical examples, the `q` query filter syntax, error handling, and input validation.

> All paths are validated against `api/api/spec/spec.yaml` (OpenAPI 3.0), which is the complete
> endpoint specification: parameters, bodies, responses and the RBAC actions of each operation
> (`x-rbac-actions`). The actions themselves are listed in [RBAC](../rbac/README.md#actions-reference).

---

## Common Query Parameters

Most `GET` endpoints that return a list accept these standard parameters (`pretty` and `wait_for_complete` are accepted by almost every endpoint):

| Parameter | Type | Default | Description |
|-----------|------|---------|-------------|
| `pretty` | boolean | `false` | Human-readable output |
| `wait_for_complete` | boolean | `false` | Disable the request timeout (`intervals.request_timeout`) |
| `offset` | int | `0` | First element to return (max: 2,147,483,647) |
| `limit` | int | `500` | Max elements to return (1 to 100,000) |
| `search` | string | — | Free-text search (prefix `-` for complementary). It matches the **stored** value of each field, not the one a response renders: a 4.x agent's version is stored as `Wazuh v4.14.5`, so `search=wazuh` finds 4.x agents although responses show `v4.14.5`. The text is matched literally, as a substring and ignoring case: `%`, `_` and `\` are ordinary characters, not wildcards, so `search=web_01` does not match `webX01` |
| `sort` | string | — | Sort by fields (comma-separated, dot notation for nested); one leading `+` (asc, default) or `-` (desc) applies to the whole list, e.g. `-name,id`. In a URL write the `+` as `%2B` (`sort=%2Bname`): a bare `+` in a query string decodes to a space, and `sort=+name` is refused with `400`, error `1403` |
| `select` | string | — | Fields to return (comma-separated) |
| `q` | string | — | Query filter (see [Query filter syntax](#query-filter-syntax)) |
| `distinct` | boolean | `false` | Return distinct values |

---

## Authentication

### Obtain JWT token

```bash
curl -u <USER>:<PASSWORD> -k -X POST "https://localhost:55000/security/user/authenticate"
```

```json
{
  "data": {
    "token": "<YOUR_JWT_TOKEN>"
  },
  "error": 0
}
```

All subsequent requests must include the token:

```bash
curl -k -X <METHOD> "https://localhost:55000/<ENDPOINT>" \
  -H "Authorization: Bearer <YOUR_JWT_TOKEN>"
```

The token expires after [`auth_token_exp_timeout`](configuration.md#auth_token_exp_timeout) seconds (900 by default), set with `PUT /security/config`. `DELETE /security/user/authenticate` logs out, invalidating every token of the current user; called with a `run_as` token it invalidates only the tokens granted for the same authorization context, since the account that logged in is shared by every end user it logs in.

---

## Key Endpoints & Examples

### API Info

**`GET /`** — Returns the API title, version, revision, license, hostname, and timestamp. It needs a token but no RBAC action.

```bash
curl -k -X GET "https://localhost:55000/?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

```json
{
  "data": {
    "title": "Wazuh API REST",
    "api_version": "5.0.4",
    "revision": "alpha0",
    "license_name": "GPL 2.0",
    "license_url": "https://github.com/wazuh/wazuh/blob/v5.0.4-alpha0/LICENSE",
    "hostname": "wazuh-manager",
    "timestamp": "2026-02-20T12:00:00Z"
  },
  "error": 0
}
```

---

### Agents

#### List agents

**`GET /agents`** — Return all agents with optional filters.

```bash
# List active agents, limit 5
curl -k -X GET "https://localhost:55000/agents?status=active&limit=5&pretty=true" \
  -H "Authorization: Bearer $TOKEN"

# Filter with q: active agents whose OS name contains "Ubuntu"
curl -k -X GET "https://localhost:55000/agents?q=status%3Dactive%3Bos.name~Ubuntu&pretty=true" \
  -H "Authorization: Bearer $TOKEN"

# Select specific fields
curl -k -X GET "https://localhost:55000/agents?select=id,name,status,ip&sort=-id&pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

Key filters: `agents_list`, `status`, `older_than`, `os.type`, `os.platform`, `os.version`, `os.major`, `os.minor`, `os.arch`, `os.name`, `version`, `group`, `name`, `ip`, `registerIP` (an exact match against the stored text; IPv4, IPv6 and CIDR values such as `10.0.0.0/24` are accepted, so an agent registered for a range is found by that range; an IPv6 value matches in any spelling, compact or expanded, since it is rewritten to the expanded form the manager stores, for example `fd00:e2e::/64` to `FD00:0E2E:0000:0000:0000:0000:0000:0000/64`). A mask is **not** rewritten: registration stores a single address without its mask and a network as `<address>/<prefix length>`, so `10.250.0.1/32` or `10.250.6.0/255.255.255.0` finds nothing — give `10.250.0.1` and `10.250.6.0/24`.

`version` is rewritten to the form a 4.x agent's version is stored in: `4.14.3`, `v4.14.3` and `wazuh 4.14.3` all become `wazuh v4.14.3`, which matches a 4.x agent's stored `Wazuh v4.14.3`. A 5.x agent's version is stored as `v5.0.0`, without the `Wazuh` prefix, so the `version` filter **never matches a 5.x agent**; `q` is not rewritten, so `q=version~5.0.0` (contains) finds the agents of that version in either stored form. Responses show both generations as `vX.Y.Z`. In `q`, `version<` and `version>` compare **versions**, not text,
whichever generation stored them: the operand is `vX.Y.Z`, `X.Y.Z`, `Wazuh vX.Y.Z` or a shortened `vX`/`vX.Y` (missing
parts read as `0`), a pre-release suffix such as `-rc2` is ignored on both sides, an agent with no version (never
connected) never matches, and an operand that is not a version is refused with `1407`. So `q=version<v5.0.0` finds
the 4.x agents and `q=version>v4.14.5` leaves a `v4.14.5` agent out. `GET /agents/outdated` lists the agents older
than the manager. The 4.x `node_name` field no longer exists on agents: it cannot be selected, sorted or filtered
by (`select=node_name` is refused with `1724`, `sort` with `1403`, `q` with `1408`). `group` matches a group name exactly, case included: `Web` and `web` are two groups. Inside `q` an IPv6 value is not rewritten and must be given in the stored, expanded form.

#### Add agent

**`POST /agents`** — Create a new agent (`name` required; `ip` takes an address, a network in CIDR form or `any`, and defaults to `any`, so the agent may connect from any address). Returns the agent ID and registration key.

The request needs `agent:create`. A `force` object with `enabled: true` (on `POST /agents` and `POST /agents/insert`) removes the agent that holds the requested name or IP, so it also needs `agent:delete` over every agent: an allow on `agent:id:*` and no deny on any agent. Without it the request answers `403` (`4000`) and nothing is added or removed. `POST /agents/insert` sent without `force` follows the node's `auth.force` policy only for a caller with that same permission; for any other caller it replaces no agent, and a duplicate name or IP is refused (`1705`/`1706`).

```bash
curl -k -X POST "https://localhost:55000/agents?pretty=true" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name": "web-server-01", "ip": "10.0.10.11"}'
```

```json
{
  "data": {
    "id": "009",
    "key": "MDA5IHdlYi1zZXJ2ZXItMDEgMTAuMC4xMC4xMSA..."
  },
  "error": 0
}
```

#### Restart agent

**`PUT /agents/{agent_id}/restart`** — Restart a specific agent. Requires agent v5.0.0+: an older agent fails with error `1761`.

```bash
curl -k -X PUT "https://localhost:55000/agents/002/restart?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Reload agent

**`PUT /agents/{agent_id}/reload`** — Reload configuration on a specific agent without a full restart. Requires agent v5.0.0+.

```bash
curl -k -X PUT "https://localhost:55000/agents/002/reload?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Reload agents

**`PUT /agents/reload`** — Reload configuration on all agents or a specified list. Requires agent v5.0.0+.

```bash
# Reload all agents
curl -k -X PUT "https://localhost:55000/agents/reload?pretty=true" \
  -H "Authorization: Bearer $TOKEN"

# Reload specific agents
curl -k -X PUT "https://localhost:55000/agents/reload?agents_list=001,002&pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Reload agents in group

**`PUT /agents/group/{group_id}/reload`** — Reload configuration on all agents belonging to a group. Requires agent v5.0.0+.

```bash
curl -k -X PUT "https://localhost:55000/agents/group/web-servers/reload?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Delete agents

**`DELETE /agents`** — Delete agents by ID or criteria. Requires `agents_list` and `status`. `older_than` defaults to `7d`, so only agents whose last keep alive (register date for `never_connected` ones) is older than 7 days are deleted unless another value is given; `older_than=0s` selects every agent.

Deleting an agent also removes its documents from the Wazuh Indexer (inventory state, reported
configuration and statistics), which is why its data disappears from the dashboard. That cleanup is
not part of this call: `wazuh-manager-authd` records a durable `agent_delete_indexer` task that the
task manager runs no earlier than `authd.purge_delay` (120 seconds by default) after the removal, and
retries until the indexer accepts it — see the
[Inventory Sync Server FAQ](../inventory-sync-server/README.md#faq-operations) for how to check it.

```bash
# Delete disconnected agents older than 30 days
curl -k -X DELETE "https://localhost:55000/agents?agents_list=all&status=disconnected&older_than=30d&pretty=true" \
  -H "Authorization: Bearer $TOKEN"

# Delete a specific agent permanently, whatever its last keep alive
curl -k -X DELETE "https://localhost:55000/agents?agents_list=009&status=all&older_than=0s&purge=true&pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Agent overview

**`GET /overview/agents`** — Full summary: status counts, OS distribution, versions, groups, and last registered agent.

```bash
curl -k -X GET "https://localhost:55000/overview/agents?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Trigger vulnerability scan

**`PUT /agents/scan/vulnerability`** — Request an on-demand Vulnerability Detection scan for all agents or a specified list. All agents are selected by default if `agents_list` is not specified.

```bash
# Scan all agents
curl -k -X PUT "https://localhost:55000/agents/scan/vulnerability?pretty=true" \
  -H "Authorization: Bearer $TOKEN"

# Scan specific agents
curl -k -X PUT "https://localhost:55000/agents/scan/vulnerability?agents_list=001,003&pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

---

### Groups

#### List groups

**`GET /groups`** — List all agent groups with agent count and checksums.

```bash
curl -k -X GET "https://localhost:55000/groups?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Create group

**`POST /groups`** — Create a new agent group.

```bash
curl -k -X POST "https://localhost:55000/groups?pretty=true" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"group_id": "web-servers"}'
```

#### Assign agent to group

**`PUT /agents/{agent_id}/group/{group_id}`** — Add an agent to a group.

```bash
curl -k -X PUT "https://localhost:55000/agents/002/group/web-servers?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

---

### Cluster

#### Cluster status

**`GET /cluster/status`** — Whether `wazuh-manager-clusterd` is running on the master (`running`: `yes` or `no`).

```bash
curl -k -X GET "https://localhost:55000/cluster/status?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### List nodes

**`GET /cluster/nodes`** — List all cluster nodes with type, version, and IP.

```bash
# All nodes
curl -k -X GET "https://localhost:55000/cluster/nodes?pretty=true" \
  -H "Authorization: Bearer $TOKEN"

# Only worker nodes
curl -k -X GET "https://localhost:55000/cluster/nodes?type=worker&pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Restart cluster

**`PUT /cluster/restart`** — Restart every cluster node, or those named in `nodes_list`. It answers `202`. The
`202` says the request was sent, not that the node restarted: on a systemd installation the node checks its
configuration and credentials after answering, and a refusal leaves it running with the reason in its log
([Error Handling](#error-handling)).

```bash
curl -k -X PUT "https://localhost:55000/cluster/restart?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

---

### Security

#### List users

**`GET /security/users`** — List all security users with their roles.

```bash
curl -k -X GET "https://localhost:55000/security/users?pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

#### Revoke tokens

**`PUT /security/user/revoke`** — Revoke all active JWT tokens. Repeating the call answers `200` again.

```bash
curl -k -X PUT "https://localhost:55000/security/user/revoke" \
  -H "Authorization: Bearer $TOKEN"
```

---

### MITRE ATT&CK

The bundled dataset is MITRE ATT&CK Enterprise **v20.1** (STIX 2.0 bundle from github.com/mitre/cti), loaded into `var/db/mitre.db` at installation time.
`GET /mitre/metadata` does not report that release: its `mitre_version` is the bundle's STIX
`spec_version` (`2.0`), and `db_version` the version of the database layout.

**`GET /mitre/techniques`** — Query MITRE techniques with full details (tactics, mitigations, software, groups, references).

```bash
# Search for specific technique
curl -k -X GET "https://localhost:55000/mitre/techniques?search=phishing&limit=3&pretty=true" \
  -H "Authorization: Bearer $TOKEN"

# Get by ATT&CK ID (T1566); `technique_ids` takes the STIX IDs (attack-pattern--…) instead
curl -k -X GET "https://localhost:55000/mitre/techniques?q=external_id%3DT1566&pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

Other MITRE endpoints: `/mitre/tactics`, `/mitre/groups`, `/mitre/software`, `/mitre/mitigations`, `/mitre/references`, `/mitre/metadata`.

Techniques, mitigations, groups and software include the objects MITRE has deprecated or revoked, next to the
current ones. A deprecated object has `deprecated` set to `1`. A revoked object has `revoked_by` set to the ID of
the object that replaces it. The two fields are independent, so to get only current objects filter on both:

```bash
curl -k -X GET "https://localhost:55000/mitre/mitigations?q=deprecated%3Dfalse%3Brevoked_by%3Dnull&pretty=true" \
  -H "Authorization: Bearer $TOKEN"
```

---

## Full Endpoint Index

<details>
<summary>Click to expand all endpoints</summary>

### API Info
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/` | API info |

### Agents
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/agents` | List agents |
| POST | `/agents` | Create agent. authd issues and stores a re-enrollment secret for it, but the response carries only `id` and `key` and the secret is never returned, so an agent registered this way (or through the two `insert` routes below) cannot rotate its key by re-enrolling under its id |
| DELETE | `/agents` | Delete agents |
| POST | `/agents/insert` | Insert agent with key (`force` replacement also needs `agent:delete` over every agent) |
| POST | `/agents/insert/quick` | Quick insertion |
| POST | `/agents/enrollment-tokens` | Mint an enrollment token (the `token` is returned once) |
| GET | `/agents/enrollment-tokens` | List enrollment tokens (never their credential) |
| DELETE | `/agents/enrollment-tokens/{token_id}` | Revoke an enrollment token (`404` `1767` for an unknown id; an already revoked one answers `200` again). The record stays listed as revoked until a purge: no call removes one token alone |
| DELETE | `/agents/enrollment-tokens` | Purge enrollment tokens: `status=dead` (default) removes the ones that can no longer enrol anybody, `status=all` empties the store |
| PUT | `/agents/{agent_id}/restart` | Restart agent (v5.0.0+) |
| PUT | `/agents/{agent_id}/reload` | Reload agent config (v5.0.0+) |
| GET | `/agents/{agent_id}/key` | Get agent key. Requires `agent:read_secrets` over that agent, not `agent:read`; serving the key is logged as `secret_read` |
| DELETE | `/agents/{agent_id}/group` | Remove from all groups |
| PUT | `/agents/{agent_id}/group/{group_id}` | Assign to group |
| DELETE | `/agents/{agent_id}/group/{group_id}` | Remove from group |
| PUT | `/agents/restart` | Restart all (v5.0.0+) |
| PUT | `/agents/reload` | Reload all agents config (v5.0.0+) |
| PUT | `/agents/group` | Bulk assign to group |
| DELETE | `/agents/group` | Bulk remove from group |
| PUT | `/agents/group/{group_id}/restart` | Restart group (v5.0.0+) |
| PUT | `/agents/group/{group_id}/reload` | Reload group config (v5.0.0+) |
| GET | `/agents/no_group` | Without group |
| GET | `/agents/outdated` | Agents older than the manager (versions compared as versions, `5.0.0` equals `v5.0.0`; only major, minor and patch count, as in the upgrade check, so `v5.0.0-rc1` is not outdated against a `v5.0.0` manager) |
| PUT | `/agents/upgrade` | Upgrade agents |
| PUT | `/agents/upgrade_custom` | Custom upgrade |
| PUT | `/agents/scan/vulnerability` | Request on-demand vulnerability scan |
| GET | `/agents/uninstall` | Check whether the calling user holds `agent:uninstall` (resource `*:*:*`); it takes no agent list |
| GET | `/agents/stats/distinct` | Distinct fields: one row per combination of the `fields` values, with the `count` of agents that have it; `total_affected_items` counts the rows |
| GET | `/agents/summary` | Summary |
| GET | `/agents/summary/os` | OS summary |
| GET | `/agents/summary/status` | Status summary |

### Groups
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/groups` | List groups |
| POST | `/groups` | Create group |
| DELETE | `/groups` | Delete groups |
| GET | `/groups/{group_id}/agents` | Group agents |
| GET | `/groups/{group_id}/configuration` | Group config, as JSON: one entry per set of `<agent_config>` filters, with those `filters` and the `config` of every block that has them. Sections are keyed by tag (a wodle by its `name`); `syscheck`, `rootcheck`, `sca`, `syscollector` and `client` sections are merged into one object, any other section is a list with one object per occurrence, including sections the manager does not know |
| PUT | `/groups/{group_id}/configuration` | Update group config. The body is checked with `verify-agent-conf` before it is stored: an XML error is `1113`, and so is a body nested more than 31 levels deep or holding more than 50,000 elements, comments and processing instructions, which is refused before it is parsed into a document; an element the agent configuration readers do not accept (an unknown section included) is `1114` (`Wazuh syntax error`, with the validator's message) and nothing is written. A `<localfile>` `<label>` whose key starts with `_` is refused the same way (`1114`, `Invalid value for element 'label': keys starting with _ are reserved for internal use.`). A validator that has not finished one second before [`intervals.request_timeout`](configuration.md#request_timeout) elapses (9 seconds by default) is killed and the request answers `1115` (`Error executing verify-agent-conf: the configuration could not be verified within <n> seconds; it was not applied`), with `verify-agent-conf did not finish within <n> seconds and was killed` in `api.log`; raise `request_timeout` on a manager that needs longer. A credential option sent back masked (`*****`) keeps its current value, or is refused with `1133` when the current file has no counterpart at the same place (see [Authentication](authentication.md#sensitive-configuration-values)) |
| GET | `/groups/{group_id}/files` | Group files |
| GET | `/groups/{group_id}/files/{file_name}` | File content |

### Cluster
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/cluster/status` | Cluster status |
| GET | `/cluster/nodes` | List nodes |
| GET | `/cluster/healthcheck` | Healthcheck |
| GET | `/cluster/local/info` | Local node info |
| GET | `/cluster/local/config` | Local node config. The cluster key comes back masked unless the caller holds `cluster:read_secrets` over this node |
| GET | `/cluster/api/config` | API config |
| PUT | `/cluster/restart` | Restart all nodes, or a given list |
| PUT | `/cluster/reload` | Restart manager daemons on all nodes, or a given list, keeping active agent connections |
| GET | `/cluster/configuration/validation` | Validate config |
| GET | `/cluster/{node_id}/status` | Node status |
| GET | `/cluster/{node_id}/info` | Node info |
| GET | `/cluster/{node_id}/configuration` | Node config. Sensitive values are masked unless the caller holds `cluster:read_secrets` over that node |
| PUT | `/cluster/{node_id}/configuration` | Update node config. A body over 1 MiB, the most the manager reads from its configuration file, is refused with `1130` (`configuration file larger than 1048576 bytes`) whatever [`max_upload_size`](configuration.md#max_upload_size) allows. A cluster key sent back masked keeps the current one; changing it, or changing the indexer section, requires `cluster:read_secrets` over that node (`1132` otherwise). A node whose current file is not valid is repaired the same way ([Error Handling](#error-handling)) |
| GET | `/cluster/{node_id}/configuration/{component}/{configuration}` | Active config, from the daemon that holds it. The valid pairs are `auth/auth`, `request/global`, `request/remote`, `request/internal` (remoted's `remoted.*` internal options), `wazuh-manager-db/wdb`, `wazuh-manager-db/internal` (`wazuh_db.*` internal options) and `wmodules/wmodules`; any other pair is an error. `auth/auth` carries the enrollment password, masked unless the caller holds `cluster:read_secrets` over that node; serving it in clear is logged as `secret_read` in that node's `cluster.log` |
| GET | `/cluster/{node_id}/daemons/stats` | Daemon stats |
| GET | `/cluster/{node_id}/daemons/remoted/tls` | TLS certificate validity of remoted's listener and its CA bundle (dates, `x509-sha256` identities, which CA signs the leaf). `available: false` with a `reason` when remoted on that node cannot answer |
| GET | `/cluster/{node_id}/logs` | Node logs |
| GET | `/cluster/{node_id}/logs/summary` | Log summary |

### Security
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/security/user/authenticate` | Login (get JWT) |
| DELETE | `/security/user/authenticate` | Logout (invalidate all of the current user's tokens, or of the current authorization context with a `run_as` token) |
| POST | `/security/user/authenticate/run_as` | Login with auth context |
| PUT | `/security/user/revoke` | Revoke tokens |
| GET | `/security/users` | List users |
| POST | `/security/users` | Create user |
| DELETE | `/security/users` | Delete users |
| PUT | `/security/users/{user_id}` | Update user |
| PUT | `/security/users/{user_id}/run_as` | Set run_as |
| POST | `/security/users/{user_id}/roles` | Assign roles |
| DELETE | `/security/users/{user_id}/roles` | Remove roles |
| GET | `/security/users/me` | Current user |
| GET | `/security/users/me/policies` | My policies |
| GET | `/security/roles` | List roles |
| POST | `/security/roles` | Create role |
| DELETE | `/security/roles` | Delete roles |
| PUT | `/security/roles/{role_id}` | Update role |
| POST | `/security/roles/{role_id}/policies` | Assign policies |
| DELETE | `/security/roles/{role_id}/policies` | Remove policies |
| POST | `/security/roles/{role_id}/rules` | Assign rules |
| DELETE | `/security/roles/{role_id}/rules` | Remove rules |
| GET | `/security/policies` | List policies |
| POST | `/security/policies` | Create policy (a policy whose content equals an existing one, a default included, is refused with `4009` even under another name; an `effect` other than `allow` or `deny`, an unknown action or resource type is refused with `4006`: see [What a create or update accepts](../rbac/README.md#what-a-create-or-update-accepts)) |
| DELETE | `/security/policies` | Delete policies |
| PUT | `/security/policies/{policy_id}` | Update policy |
| GET | `/security/rules` | List rules |
| POST | `/security/rules` | Create rule |
| DELETE | `/security/rules` | Delete rules |
| PUT | `/security/rules/{rule_id}` | Update rule |
| GET | `/security/actions` | RBAC actions |
| GET | `/security/resources` | RBAC resources |
| GET | `/security/config` | Security config |
| PUT | `/security/config` | Update config |
| DELETE | `/security/config` | Reset config |

### MITRE
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/mitre/techniques` | Techniques |
| GET | `/mitre/tactics` | Tactics |
| GET | `/mitre/groups` | Groups |
| GET | `/mitre/software` | Software |
| GET | `/mitre/mitigations` | Mitigations |
| GET | `/mitre/references` | References |
| GET | `/mitre/metadata` | Metadata |

### Overview
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/overview/agents` | Agent overview |

</details>

---

## Query filter syntax

The `q` parameter allows server-side filtering of large datasets, reducing payload size and avoiding client-side filtering.

### Syntax

```
field operator value[;connector field operator value]
```

### Operators

| Operator | Meaning |
|----------|---------|
| `=` | Equals |
| `!=` | Not equals |
| `>` | Greater than |
| `<` | Less than |
| `~` | Contains. `%` and `_` are literal characters, as on the collections filtered in memory, not `LIKE` wildcards: `q=name~web_01` does not match `webX01` |

Any other operator (`>=`, `<=`, `~=`) is rejected: with error `1409` (*Invalid query operator*) on the
collections whose `q` is turned into a `wazuh-manager-db` query (agents), and with error `1407` (*Query does
not match expected format*) on the collections the framework filters in memory (groups, MITRE, users,
roles, policies, enrollment tokens and cluster nodes, for example).
Clauses can be grouped with parentheses: `(status=active,status=pending);os.platform=ubuntu`.
On the agents collection the value `all` filters nothing, with any operator: the clause is always true, so
`q=status=active;os.platform=all` is `q=status=active`, and `q=status=active,os.platform=all` matches every agent.
A value holds letters, digits, spaces, `_ - . : ? \ / ' " = @ % < > { }`, `[ ]` and balanced parentheses, plus
`+` on the collections filtered in memory and `$` on the agents collection. Any other character (`*`, `#`, `&`, `|`, `!`, ...) makes the clause invalid:
error `1407`, on every collection — the value is never cut at that character and matched by what precedes it.
A value needs at least one character outside parentheses: a value made only of a parenthesised group, such as
`q=name=(web)`, reads the parentheses as grouping and is rejected with `1407`; `q=name=(web)x` and `q=name=a(web)` are
accepted and match those literal names.

### Connectors

| Connector | Meaning |
|-----------|---------|
| `;` | AND |
| `,` | OR |

### Value types on in-memory collections

Endpoints whose records are filtered in memory rather than in SQL — `/agents/enrollment-tokens`
among them — accept `=`, `!=`, `<`, `>` and `~` only, and read the literal as the type of the field
it is compared against. With `=`, `!=`, `<` and `>`, a date field takes `YYYY-MM-DD`,
`YYYY-MM-DDTHH:MM:SSZ`, `YYYY-MM-DD HH:MM:SS` or `YYYY-MM-DDTHH:MM:SS.ffffffZ`
(`q=created>2026-01-01`), all read as UTC, or a timestamp with a numeric UTC offset —
`YYYY-MM-DDTHH:MM:SS±HH:MM`, optionally with `.ffffff` fractional seconds, a space instead of the
`T`, or the offset written `±HHMM` — converted to UTC before it is compared, so a timestamp read back
from a response body (`2026-01-01T00:00:00+00:00`) can be passed back as-is with every operator.
Encode a `+` in the offset as `%2B` in the URL; left bare, it is decoded as a space and the literal is
no longer a date but plain text, which a date field cannot be ordered against (`<`/`>` answer 400,
`=` matches nothing, `!=` matches every record). A date's stored value keeps second-level precision, so `=`/`!=` need the
full timestamp to match a specific record (`q=created=2026-01-01T00:00:00Z`); a bare `YYYY-MM-DD`
parses as exact midnight UTC and matches only a record created at that instant. Bound a whole day
with `<`/`>` instead.

With `=` and `!=`, a boolean field takes `true`, `false`, `1` or `0` (`q=revoked=true`; any other
literal is rejected with a 400). A date-shaped literal against a boolean field is read as a date
rather than an unrecognized literal, so it takes a different path than that 400 and falls through
to Python's own cross-type comparison: `=` matches nothing and `!=` matches everything. A literal
whose type the field cannot address is a property of the record, not of the query -- the same
clause evaluates normally against a differently-typed record -- so it excludes only its own record,
and `q` is reported invalid with a 400 once, after the whole collection, only when no record could
evaluate the clause at all. A field that no record has is not an error here: `q=nosuchfield=x` answers
`200` with no items, where the agents collection, filtered in SQL, refuses it with error `1408`
(*Field does not exist*, listing the available fields). The `search` parameter is case-insensitive and matches the
rendered value, so `search=true` also finds records
whose boolean field is set. `~` is case-sensitive on a boolean field, unlike `=`/`!=`/`search`: it
matches the exact rendered value (`q=revoked~True`, `q=revoked~False`), not `true`/`false`.

The MITRE fields `deprecated`, `network_requirements` and `remote_support` are booleans returned as `0` or `1`.
`=` and `!=` also take `true` and `false` for them, in any case (`q=deprecated=false`); `<` and `>` refuse
those words with error `1407`. A numeric literal compares as a number with every operator.

On the MITRE endpoints, the literal `null` (in any case) with `=` and `!=` matches a field that has no value:
`q=revoked_by=null` returns the objects that are not revoked, and `q=revoked_by!=null` the revoked ones. An
empty list has no value either, nor does a nested field that is missing. On a list, each item counts on its
own and one is enough, as with every other operator: `q=references.url=null` returns the objects with at least
one reference that has no URL, and `q=references.url!=null` those with at least one that has it, so an object
with both kinds of reference is returned by both. A MITRE field that holds the text `null` is not matched by it.
On the other collections filtered in memory `null` is plain text. The collections filtered in SQL, such as
agents, read the lowercase `null` as "no value" for any field, a date included (`q=version=null` returns the
agents with no version, `q=lastKeepAlive!=null` those that reported at least once) and any other case as text;
there `null` takes only `=` and `!=`, and `<`, `>` or `~` answer `400` with error `1409`.

With any other literal or operator, a clause on a nested field that no item has matches nothing
(`q=references.nosuch!=x` returns no objects).

### Examples

```bash
# Active agents
curl -k -X GET "https://localhost:55000/agents?q=status%3Dactive" \
  -H "Authorization: Bearer $TOKEN"

# Active agents whose OS name contains "Ubuntu"
curl -k -X GET "https://localhost:55000/agents?q=status%3Dactive%3Bos.name~Ubuntu" \
  -H "Authorization: Bearer $TOKEN"

# Agents whose OS platform is set and is not Windows (`!=` never matches a NULL field, so agents that have
# never connected, which have no OS yet, are left out)
curl -k -X GET "https://localhost:55000/agents?q=os.platform!%3Dwindows" \
  -H "Authorization: Bearer $TOKEN"
```

---

## Error Handling

Errors follow a structured JSON response format: `title`, `detail` and, when a Wazuh error caused
it, the Wazuh error code in `error` and a `remediation` when the code has one, and `dapi_errors`, keyed by node name, when the error came back
from the Distributed API (`api/api/util.py`, `api/api/error_handler.py`). The example of the
specification's `PermissionDeniedResponse`:

```json
{
  "title": "Permission Denied",
  "detail": "Permission denied: Resource type: *:*, action: cluster:status",
  "remediation": "Please, make sure you have permissions to execute the current request. For more information on how to set up permissions, please visit https://documentation.wazuh.com/5.0/user-manual/api/rbac/configuration.html",
  "error": 4000,
  "dapi_errors": {
    "unknown-node": {
      "error": "Permission denied: Resource type: *:*, action: cluster:status"
    }
  }
}
```

### HTTP Status Codes

| HTTP Code | Meaning           | Notes                    |
|-----------|-------------------|--------------------------|
| 400       | Bad Request       | Invalid parameters. A request body that is not valid UTF-8 carries error `1911` (`Error parsing body request to UTF-8`), on JSON and XML operations alike |
| 401       | Unauthorized      | Invalid credentials, or an invalid or expired token |
| 403       | Forbidden         | RBAC denied a single-resource or mutating call (list endpoints answer `200` with empty results instead), or the client IP is blocked after too many failed logins (`6000`) |
| 404       | Not Found         | Invalid endpoint, or the named resource does not exist: a group (`1710`), a file in a group (`1006`), a cluster node (`1730`), an enrollment token (`1767`). A request without a valid token to an invalid endpoint gets `401` |
| 405       | Method Not Allowed | Invalid HTTP method. A request without a valid token gets `401` |
| 413       | Payload Too Large | Request body too large. The body carries `"error": 413` (the HTTP status, not an error code) |
| 415       | Unsupported Media Type | A body sent with no `Content-Type` at all carries error `6002`, on every operation that takes a body, the `run_as` login included; `PUT /cluster/{node_id}/configuration` accepts `application/octet-stream`, but a body with no `Content-Type` is still refused there, not read as one. The request validator runs first and reads a body with no `Content-Type` as the operation's first listed type, so a body that also fails the operation's schema answers `400`: `6002` is the answer to an otherwise valid body. A `Content-Type` the operation's specification does not list is refused earlier, by the request validator: the body has only `title` and `detail` (`Unsupported Media Type`), with no Wazuh error code |
| 417       | Expectation Failed | An `Expect` header other than `100-continue`, on a declared route |
| 429       | Too Many Requests | Rate limit exceeded (`6001` authenticated, `6005` unauthenticated; both carry a `Retry-After` header with the seconds until the limit's minute ends), or too many logins already being checked, in the login queue or for one user from one client (`6006`, no `Retry-After`) |
| 500       | Internal Error    | Check `logs/api.log`; also a request that exceeded `intervals.request_timeout` without `wait_for_complete=true` (`3021`), or a core daemon that is down (`1017`, below) |

An invalid endpoint or method counts against the same rate limit as a declared route: `max_request_per_minute`
(`6001`) with a valid token, `max_unauthenticated_request_per_minute` (`6005`) without one. A request with a bearer token
also pays for verifying it, as a declared route does, so a client that keeps requesting undeclared paths with a valid token
loads the master up to `max_request_per_minute` times a minute.

A path written with trailing slashes (`/route/`, `/route//`, `/route%2F`) is served as `/route`; the API
does not answer it with a redirect, which would tell a caller without a token which routes exist. A reverse
proxy or WAF in front of the API that filters by exact path, such as `location = /security/user/authenticate/run_as`
in nginx, must also match those forms, for example with a prefix rule or on the normalized path.

### Exception Hierarchy

All exceptions inherit from `WazuhException` (defined in `core/exception.py`), with a numeric error code catalog:

| Range | Category | Examples |
|-------|----------|----------|
| 900–901 | API process pool errors | A child process of the API terminated while it held the request (`901`) or before it took it (`900`). The request fails, the pool is created again (`A process pool of the API stopped working and was created again.` in the log) and the requests that follow run. This holds for the pool that runs the requests and for the authentication pool, whatever [`authentication_pool_size`](configuration.md#authentication_pool_size) is |
| 999–1099 | Core Wazuh errors | Incompatible Python, internal error, command errors, socket issues |
| 1100–1199 | Configuration errors | Invalid section/field/type, validation, protected options (`1127`, `1129`, `1132`), a masked value with no counterpart (`1133`) |
| 1300–1399 | Statistics errors | Invalid parameters |
| 1400–1499 | Query and pagination errors | Invalid offset/limit/sort, invalid `q` query filter or operator, invalid time frame |
| 1700–1799 | Agent errors | Agent not found, duplicate, version mismatch |
| 1900–1999 | Manager errors | Control socket, configuration validation, request body |
| 2000–2099 | Internal service errors | wazuh-db, engine, modulesd and remoted admin sockets |
| 2200–2299 | Indexer errors | Connection, credentials |
| 3000–3999 | Cluster errors | Cluster configuration, distributed API requests, worker not connected |
| 4000–4500 | RBAC errors | Permission denied, invalid role/policy/resources |
| 5000–5999 | User management errors | User not found, insecure password, invalid `allow_run_as` |
| 6000–6999 | Security errors | Blocked IP, request rate limit reached, login queue full, `run_as` not enabled for the user |
| 8000–8999 | Vulnerability scan errors | Scanner or feed not ready, scan queue full |

Agents are the exception to the 404 rule. Every endpoint that names agents, the single-agent paths
included (`GET /agents/{agent_id}/key`, `PUT /agents/{agent_id}/group/{group_id}`,
`PUT /agents/{agent_id}/restart`), answers `200` with the unknown agent as a failed item (`1701`), the
same shape a list of agents gets, where some may exist and others not. A missing group or cluster node
named in the same request is still a `404`, except in the node lists of `GET /cluster/nodes`,
`GET /cluster/healthcheck` and `GET /cluster/configuration/validation` (`nodes_list`): there an unknown
node is a failed item (`1730`, *Node does not exist*) of a `200` answer, next to the nodes that exist.
`PUT /cluster/restart` and `PUT /cluster/reload` report it the same way in their `202` answer. An empty
node name in `nodes_list` (`nodes_list=`) is a `400`.

`DELETE /agents/{agent_id}/group/{group_id}` is the exception to that exception: it names exactly one agent and
one group and answers with a message, not with affected and failed items. An unknown agent is a `404` with
`1701`, an unknown group a `404` with `1710`, and removing the agent from a group it cannot leave is a plain
`400` — `1745` when `default` is its only group, `1734` when it does not belong to the group. Use
`DELETE /agents/group?group_id=<group>&agents_list=<id>` for the failed-item shape.

While one of the core daemons (`wazuh-manager-modulesd`, `wazuh-manager-analysisd`, `wazuh-manager-db`,
`wazuh-manager-remoted`) is stopped, failed or restarting, requests are refused with `500` and error
`1017`, naming the node and the daemons. Logging in and out, the status and health endpoints
(`GET /cluster/status`, `GET /cluster/healthcheck`, `GET /cluster/{node_id}/status`) and
`PUT /cluster/restart` and `PUT /cluster/reload` keep working, so a node can be inspected and restarted
remotely. They work without `wazuh-manager-modulesd` too: when its control socket (`control.sock`) does not
exist or refuses the connection, the node does what modulesd would and logs a `WARNING` naming the socket
error. On a systemd installation it has systemd run `bin/wazuh-manager-service-control` as root through a
request file ([Restart and reload under systemd](../control/README.md#restart-and-reload-under-systemd)) and
answers without waiting for it; a request it cannot make (the action's path unit is not active, or the file
cannot be created) is `1903`. A refusal by the configuration and credentials
check the helper runs first is then not an API error: the manager keeps running and the reason is in
`wazuh-manager.log` and in the journal of `wazuh-manager-service-control@restart.service` (or `@reload`).
A start that fails after that check passed (a daemon that does not come up) is not an API error either, and
it can leave the manager stopped: `wazuh-manager.log` and the journal of `wazuh-manager.service` tell why.
Otherwise (no systemd) the node runs the helper itself and waits up to 5 seconds for it to accept, then up to 4
more for that check. A refusal in either is a failed item `1904` (*The manager service-control helper
refused the restart request*, or *the reload request*, with its exit code and reason, such as `the manager
configuration or credentials check failed; the manager was not restarted`, or `… was not reloaded` for a
reload), and the manager keeps running; a helper that cannot be run is `1903`. A failure the node no longer
waits for (a longer check, or the action itself) is logged as an `ERROR` in `api.log` (`cluster.log` on a
worker): `The manager restart run by
wazuh-manager-service-control failed (exit code 1): …`. While modulesd runs, the request goes through its
control socket instead, which answers as soon as the request file is written (with systemd) or the helper
accepts. On a systemd installation a successful answer (`Restart request sent`, `Reload request sent`) therefore
means only that the request was handed over, on either path: the check runs after it, as `root`, and the node
cannot run it itself beforehand, because the credentials check and the daemons' own tests need `root`. To confirm
a restart or reload, look for the refusal in `wazuh-manager.log` (`wazuh-manager-control: ERROR: …`) or in the
journal named above. See [the control module](../control/README.md#manager-restart-and-reload).

`wazuh-manager-clusterd` is what the master reaches the other nodes through. While it is down on the
master, `GET /cluster/status` reports `"running": "no"`, `GET /cluster/{node_id}/status` still answers for
the master itself, and `PUT /cluster/restart` and `PUT /cluster/reload` restart or reload the master alone
(which starts the daemon again); a worker named in `nodes_list` is a failed item with error `3009`, as is
any other name, since the nodes cannot be listed. Asked for every node (`nodes_list` omitted), the answer
names only the master and its message says that the other nodes could not be reached. Every
other `/cluster/*` request answers `500` with error `3009` (*Error executing distributed API request*) and
the reason the local socket gave, and the same line is in `api.log`. This holds for a daemon that is not
running: one that runs but does not answer makes every `/cluster/*` request but `GET /cluster/status` answer
`500` with error `3020` after the request timeout, the master's status, restart and reload included, and is
recovered from a shell.

A node whose `wazuh-manager.conf` stopped being valid while it runs keeps answering.
`GET /cluster/configuration/validation` reports it as a failed item with error `1130` and the validator's
text, and `PUT /cluster/{node_id}/configuration` can replace the file: there is then no valid configuration to
compare the new one with, so the upload is accepted only from a caller holding `cluster:read_secrets` over
the node (`1132` otherwise), with both `upload_configuration` protections allowed (`1127`, `1129` otherwise),
and a masked cluster key is refused by the schema (`1130`): send the key itself. The protections are read from
the `api.yaml` of the node that owns the file, as for any upload. A file that does not exist is `1101`, and one
the service account cannot read is refused with `1005` (*Error reading file*, with the reason and the account
that read it): both are fixed from a shell. So is a master whose file
is invalid while its `wazuh-manager-clusterd` is down, since the upload needs that daemon and a restart is
refused by the configuration check.

These codes are the framework's catalog (`framework/wazuh/core/exception.py`). The API process has a
separate, startup-only catalog (`api/api/api_exception.py`) whose codes overlap numerically: `2000`
invalid `api.yaml`, `2003` TLS certificate errors, `2004` configuration file not loadable, `2010`
address already in use, `2011` logger setup error, `2012` `rbac.db` absent or failing its integrity check. They stop
`wazuh-manager-apid` from starting and are printed as *Error when trying to start the Wazuh API* (or
logged in `api.log` once the logger is set up); they are never returned to a client. An absent `rbac.db` gives
`2012` only when `wazuh-manager-apid` is run by hand: a start of the manager on a master seeds a new database
first, with the default users, roles and policies and none of the previous ones
([The published passwords](../../getting-started/credentials.md#the-published-passwords)).

---

## Input Validation

The API layer (`api/validator.py`) validates all inputs with pre-compiled regex patterns before they reach the framework:

| Pattern | Description |
|---------|-------------|
| Hashes | MD5 (32), SHA1 (40), SHA224 (56), SHA256 (64), SHA384 (96), SHA512 (128) |
| Groups | Group name validation (excludes `.`, `..`, `all`) |
| Base64 | Standard base64 encoded strings |
| Dates | Date and datetime format validation |
| `q` filter | Query syntax (`field operator value;connector`) |
| XML | Parsed with `defusedxml` |
| Special chars | Separate patterns for names vs. paths |

Three things this validation does not do:

- **User names are case-sensitive.** `WAZUH` and `wazuh` are two users, and each logs in only with its
  own spelling.
- **A repeated key in a JSON body is not an error.** The last value is the one used.
- **A JSON body is read as UTF-8.** A `charset` written after a space in the `Content-Type`
  (`application/json; charset=utf-16`) is ignored; a body that is not valid UTF-8 answers `400` with
  error `1911`.
