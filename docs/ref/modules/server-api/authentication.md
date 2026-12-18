# Authentication & Security

All access to the Wazuh Server API is protected by JWT authentication and RBAC authorization. Additional protections include rate limiting, brute-force prevention, and security headers.

---

## JWT Authentication

- All endpoints require a JWT token, except `POST /security/user/authenticate` and `POST /security/user/authenticate/run_as`, which take HTTP basic authentication
- Tokens are short-lived: `auth_token_exp_timeout`, **900 seconds** by default (see [Configuration](configuration.md#auth_token_exp_timeout))
- Tokens must be included in every request: `Authorization: Bearer <JWT_TOKEN>`
- Tokens are signed with **ES512** (an EC P-521 key pair) by `PyJWT`. The keys are `api/configuration/security/private_key.pem` and `public_key.pem`, generated when missing and regenerated whenever every token is revoked (`PUT /security/user/revoke`, `PUT` or `DELETE /security/config`)
- Credentials are validated against the users in `rbac.db`
- The API, and so authentication, runs **only on the master node**

### Authentication Flow

```mermaid
sequenceDiagram
    participant C as Client
    participant API as Server API
    participant Auth as authentication.py
    participant RBAC as RBAC ORM

    C->>API: POST /security/user/authenticate
    API->>Auth: Validate credentials
    Auth->>RBAC: Check user in database
    RBAC-->>Auth: User record
    Auth-->>API: Generate JWT (EC-signed)
    API-->>C: 200 + JWT token

    C->>API: GET /agents (Authorization: Bearer <token>)
    API->>Auth: Verify JWT signature
    Auth-->>API: Token valid + user context
    API->>API: Proceed with RBAC check
```

---

## Default Users

A fresh installation seeds `rbac.db` from `rbac/default/*.yaml` with exactly two users, both linked to the `administrator` role:

| ID | User | `allow_run_as` | Used by |
|----|------|----------------|---------|
| 1 | `wazuh` | No | Operators and scripts calling the API directly |
| 2 | `wazuh-internal-client` | Yes | The Wazuh dashboard backend, to call the API on behalf of the indexer user who logged in. It is not an account to log into the dashboard with |

Only `wazuh-internal-client` can authenticate with an authorization context, because resolving one into roles is the dashboard's mechanism for mapping the indexer user who logged in onto a Wazuh role (see the rules in `rbac/default/rules.yaml`). `wazuh` has no use for it, so the flag is off: `POST /security/user/authenticate/run_as` as `wazuh` answers `403` with error `6004`. Either flag can be changed with `PUT /security/users/{user_id}/run_as`.

A `run_as` token carries only the roles of the rules the context matched, never the account's own
(`administrator` for both default users); see [Model](../rbac/README.md#model). A plain login
(`POST /security/user/authenticate`) carries the account's own roles.

The flag on its own does not grant the shipped mappings, which is easy to miss. `RBAChecker.get_user_roles` evaluates a rule holding a reserved ID — the five in `rules.yaml` get IDs `1..5`, while rules created through the API start at `100` — only when the caller is user ID 2. Enabling `allow_run_as` on any other account therefore lets it resolve **custom rules only**, and a context that matches one grants that role whatever the account's own role links say.

Because the account's operator chooses the context, the flag puts every role linked to such a rule within reach — the rules linked **when it logs in**, not when the flag was enabled. Any role can gain a custom rule later, `administrator` included (an SSO mapping usually does exactly that), so an account with the flag reaches every role, present or future. `PUT /security/users/{user_id}/run_as` with `allow_run_as=true` therefore asks for what linking any role directly would (`POST /security/users/{user_id}/roles`): `security:update` over **every** role, on top of `security:edit_run_as`. In `white` RBAC mode that means an allow on `role:id:*` — listing every role that exists today is not enough — and in both modes no deny on any existing role. It answers `403` with error `4000`, listing the existing roles missing, or naming `role:id:*` when only the wildcard is. Disabling the flag asks for nothing more. A password reset of another user (`PUT /security/users/{user_id}`) is held to the same standard: `security:update` over the roles linked to that user, and over every role when its flag is on; resetting your own password is exempt, but only from a regular login. A `run_as` token is never the target's own account: its `sub` is the run_as account it logged in through, shared by every end user whose context maps to a role, so resetting that account's password with it is held to the same standard (every role, since the account has the flag). The stock `users_admin` role holds no `role:id` permission, so on its own it can disable run_as but never enable it, and reset the password only of users without the flag that are linked to no role.

**Neither user ships with a password.** `rbac/default/users.yaml` carries none: the credential resolver seeds `wazuh` with `WAZUH_MANAGER_API_PASSWORD` and `wazuh-internal-client` with `WAZUH_MANAGER_WUI_PASSWORD`, taking each from the process environment or `/etc/wazuh-manager/local.env`; when neither sets one, from the value already published in `/etc/wazuh-manager/export/credentials.env` (left by an earlier run whose database was never seeded or was removed); otherwise it generates a 32-character password. The result is published in `credentials.env` (readable by root only; the dashboard on the same host reads its password there). Only a master seeds: the Server API runs there. Two installations therefore never share a credential. An already-seeded database is never reseeded, so both keys are ignored from that point on however they are set. See [Credentials](../../getting-started/credentials.md).

They are reserved IDs (`<= MAX_ID_RESERVED`), so only another reserved user, logged in without `run_as`, can change their password or their `allow_run_as` flag — `update_user` and `edit_run_as` need a `current_user` naming who is asking, which the API takes from the token's `sub`, and refuse a `run_as` token with `5011` whoever holds it.

The `administrator` role these two users carry is also the only one that receives `secrets_read`,
the policy behind `cluster:read_secrets` and `agent:read_secrets`.

**Default RBAC data reaches an existing `rbac.db` only through a version bump.** Every
`wazuh-manager-apid` start runs `check_database_integrity()` (`framework/wazuh/rbac/orm.py`): when the
database's version is lower than `CURRENT_ORM_VERSION`, it is rebuilt from the shipped defaults and the
existing users (with their password hashes) and the roles, policies and rules created through the API are
copied across with their links. With an equal
version nothing is re-inserted, so a default policy, role or rule added without bumping
`CURRENT_ORM_VERSION` reaches fresh installations only.

`rbac.db` is created by the credential resolver, which runs `framework/scripts/rbac_control.py seed --passwords-file -` with the bundled interpreter (the subcommand `bin/rbac_control seed` runs). It reads a JSON object mapping the default usernames to their passwords from `--passwords-file` (`-` for the standard input), generates a password for any user left out, and leaves an existing, non-empty database untouched.

Change them with `bin/rbac_control change-password`, which prompts for each password when run without options (an empty answer leaves that one unchanged) and can also be driven from a file so that installers and password tools can use it:

```bash
# One user, password read from the first line of a file (use '-' for the standard input)
bin/rbac_control change-password -u wazuh-internal-client -p /root/internal-client.pass

# Every default user in a single execution
echo '{"wazuh": "...", "wazuh-internal-client": "..."}' | bin/rbac_control change-password --passwords-file -
```

Passwords are never accepted as a command-line argument, so they do not reach the process list. The command exits non-zero if any requested change was not applied. It always changes the master's database: run on a worker, the change is forwarded to the master (see [Cluster deployments](../../getting-started/credentials.md#cluster-deployments) for what that means after a promotion). A new password must satisfy the policy enforced by `framework/wazuh/security.py`: 12 to 64 printable ASCII characters without spaces, with at least one letter and one digit (PCI DSS v4.0 requirement 8.3.6). Changing `wazuh-internal-client`'s password requires updating the dashboard configuration to match.

Neither `PUT /security/users/{user_id}` nor `rbac_control change-password` updates `/etc/wazuh-manager/export/credentials.env`: `rbac.db` is the only authority once seeded, and the file holds the install-time value, which is stale after any change (see [Rotation](../../getting-started/credentials.md#rotation)).

`bin/rbac_control factory-reset` (asks for confirmation unless `-f`/`--force` is given) recreates `rbac.db` and gives both default users new random passwords that are neither printed nor written to `/etc/wazuh-manager/export/credentials.env`. The running API keeps authenticating against the previous database until the manager restarts, so run `change-password` and then restart the manager.

### What a password change does and does not do

The policy above is enforced by `security.update_user` and `security.create_user`: a password outside 12-64 characters fails with error `5009`, one missing a character class or using a character outside that set with `5007`. A caller that is not itself a reserved user gets `5011`, however privileged its role, and these users cannot be deleted at all (`5004`).

Once a change goes through:

- It is written to the **master** node's `rbac.db`. `check_user` and `update_user` are `local_master` requests, so a worker forwards every authentication and needs no action while it stays a worker. The cluster does not synchronize `rbac.db` (`cluster.json` shares `client.keys`, `authd.pass` and `enrollment_tokens.json`, `/etc/wazuh-manager/shared/` and `var/multigroups/` only), and the credential resolver seeds one only on a node configured as master. A fresh install generates every node's configuration as master, so a worker already holds the `rbac.db` it seeded at install: with the `WAZUH_MANAGER_API_PASSWORD` / `WAZUH_MANAGER_WUI_PASSWORD` values the resolver found or generated on that node (lookup order in [The keys](../../getting-started/credentials.md#the-keys)), which are not the master's unless the same values were supplied there. A worker promoted to master serves that database, never this change. Set those keys on every node that may take the role before installing it, and repeat this change there.
- **No daemon restart** is required. The next `POST /security/user/authenticate` already uses the new password.
- Every token held by the modified user is **revoked immediately** (`update_user` calls `invalid_users_tokens`), so a script that changes its own user's password must authenticate again before its next call. Tokens of other users are untouched; `PUT /security/user/revoke` revokes all of them at once.
- A client left with the old password — typically a dashboard whose stored copy was not updated — is counted against `max_login_attempts` (50) and that user is then blocked from its IP, answering `403`, until `block_time` (300 seconds) has passed since the first failed attempt counted. The block is lifted when that time elapses, not when the password is corrected.
- No manager component authenticates with `wazuh` or `wazuh-internal-client`, so the keystore and the manager configuration files are unaffected. The only copy outside the manager is the dashboard's `wazuh_core.hosts.<host>.password`, which is why changing `wazuh-internal-client` — and only that user — needs the dashboard updated and restarted.

The step-by-step procedure, including the dashboard side and the container variants, is in [Installation](../../getting-started/installation.md#server-api-users). The certificate the dashboard verifies the API with is covered in [What the dashboard takes from the manager](../../getting-started/credentials.md#what-the-dashboard-takes-from-the-manager).

---

## RBAC Enforcement

RBAC is enforced **before** any core logic is executed.

- Permissions are evaluated per endpoint
- Framework functions are decorated with `expose_resources` from `rbac/decorators.py`
- RBAC policies can allow or deny access even with valid tokens
- Two RBAC modes: **white** (deny by default) and **black** (allow by default)
- A `403 Forbidden` on a mutating or single-resource call usually means RBAC blocked it, but RBAC also *filters* lists: a user with no role gets `200` with empty results from list endpoints (`/agents`, `/groups`, `/security/users`, `/cluster/nodes`, `/overview/agents`). `403` also answers a blocked client IP (`6000`) and a denied `run_as` login (`6004`)
- Current user, RBAC mode, and cluster context are stored in `contextvars` for request-scoped access
- The actions, resources and default roles are described in [RBAC](../rbac/README.md); the files that implement it in [RBAC Sub-module](architecture.md#rbac-sub-module)

### Sensitive configuration values

`GET /cluster/local/config` and the two node-configuration endpoints answer with the enrollment
password (`authd.pass`) and the cluster key in them. Those two values, and any field named like a
credential (`password`, `api_key`, `client_secret` and the other names in `SENSITIVE_FIELD_NAMES` of
`framework/wazuh/rbac/decorators.py`), come back masked as `*****` unless the caller holds
**`cluster:read_secrets`**, an action of its own: being allowed to change the
configuration does not entitle anyone to read the secrets inside it. It is granted by the default
policy `secrets_read`, which only the `administrator` role carries.

The action is checked **against the node that answers**, with the same matcher every other permission
goes through: a policy that grants it over `node:id:master-node` does not uncover a worker's values,
a later `deny` over the node being served wins, and in `rbac_mode: black` the values come back in
clear unless a policy denies them, as everything else does in that mode. The default policy grants
it over `node:id:*`, so an `administrator` sees them on every node.

> **Warning:** a holder of `cluster:read_secrets` reads the **cluster key in clear** —
> `GET /cluster/local/config` returns it in its `key` field, and the node-configuration reads return
> it inside `cluster` — and with that key any host can join the cluster as a node. Keep the action
> out of custom roles and policies: leave it to the built-in `secrets_read` policy, and grant that only
> to the accounts that administer the cluster itself.

The same action guards the **write** side of the cluster key. Knowing the key is what lets a host join
the cluster as a peer, so being able to choose it is worth as much as being able to read it:
`PUT /cluster/{node_id}/configuration` refuses a new `cluster.key` with error `1132` unless the
caller holds `cluster:read_secrets` over that node. A configuration read masked and sent back
unchanged keeps working: the mask `*****`, written quoted as the value of `cluster.key`
(`key: "*****"`), is replaced with the node's current key before the text is written (unquoted,
`*****` is a YAML alias: the text is not valid YAML and the request is refused with error `1131`), so
`cluster:update_config` alone still edits every other option, cluster membership (`node_type`, `nodes`,
`bind_addr`, `port`) included — without the key those grant nothing. The key is put back only there: a
mask anywhere else (in a comment, under another option) is plain text that never receives the key, and
the schema judges it like any other value.

The raw read (`raw=true`) masks the file by position: the value of `cluster.key`, and every other copy of
the current key in the text, comments included. A different, older key left in a comment is not
recognised. A file that is not valid YAML is not served to a caller without `cluster:read_secrets`
(error `1131`), since the key cannot be located in it. Nor is a file that does not validate, unless all its
problems are at `cluster.key` itself and the key is written as is (plain or quoted, without escapes, not a
block scalar): any other problem, such as a second `key:` under a mistyped section, may hold a key that no
mask covers, so that caller gets the validation error (`1130`) instead.

It also guards the **indexer section**, which is not a secret but chooses where one goes. Every
indexer client of the manager (clusterd, modulesd, the engine) authenticates to each `indexer.hosts`
entry with the manager's indexer service-account credential, and `indexer.ssl` decides whether that
peer is trusted. Pointing them at a host of one's choosing hands that credential over, so any change
under `indexer` is refused with `1132` without `cluster:read_secrets` over the node. The section is
served in clear, and sending it back unchanged keeps working. The api.yaml knob
`upload_configuration.indexer.allow` (error `1127`) is an extra lock on top, for every caller: setting
it to `true` never lifts this check.

A group's `agent.conf` gets the same write-back treatment. `GET /groups/{group_id}/files/agent.conf`
and `GET /groups/{group_id}/configuration` serve every credential-named element (`<api_token>`, `<secret_key>`, …) masked to a caller without
`cluster:read_secrets`, and `PUT /groups/{group_id}/configuration` puts the current value back in every
such element whose whole value is the mask `*****`, so editing that text and sending it back
(`group:read` and `group:update_config` are enough) keeps the group's secrets. The value is taken from
the group's current `agent.conf` at the same place: the same chain of sections with the same attributes
(`<agent_config os="Linux">`, `<wodle name="aws-s3">`, `<bucket type="cloudtrail">`) and the same rank
among the elements found there, element names compared without case, as the mask is applied. When the
current file holds no such element, or a different number of elements at that place (an option moved
to another block, a new block that repeats a masked one), the request is refused with `1133`, naming the
place, and nothing is written: send the real value instead. Any other value is stored as sent, so a
new secret needs no read permission. The restore applies to **every** caller, `cluster:read_secrets`
included: the literal `*****` can never be stored as a credential through the API. A mask inside a
comment is not an element and is written back as the mask. The other options next to a kept secret
stay editable.

### Agent keys

An agent's pre-shared key — the `client.keys` line that authenticates it — is the third secret behind
`secrets_read`, through an action of its own, **`agent:read_secrets`**. `GET /agents/{agent_id}/key`
requires it and answers `403` without it; unlike the configuration values there is nothing to mask,
since the key is the whole answer. It is scoped per agent and per group, so a policy may uncover one
agent's key and not another's.

`agent:read` no longer grants it. The boundary worth remembering is *existing* versus *new*:
`agent:create` still answers `POST /agents` with the key of the agent it just created, because an
agent cannot be created without one, and that is not the same risk as reading the credential of an
agent that already exists and may be running. An operator who provisions agents therefore keeps
`agents_all` — `POST /agents`, or minting an enrollment token — and only re-reading an existing
agent's key needs `administrator`.

### Auditing a disclosure

Every disclosure is recorded as a `secret_read` line naming the user and the fields, never the value.
The fields are every value the mask would have hidden: `authd.pass`, `cluster.key` and each credential-named
field, such as the `access_key` and `secret_key` of a group's `agent.conf`
(`secret_read: user='alice' served in clear: access_key, secret_key`).
It lands in the log of the process that served the read: `logs/api.log` on the master for
`GET /cluster/local/config`, for the group configuration endpoints, and for the two node-configuration
endpoints when the master answers them itself; `logs/cluster.log` of the worker when a node-configuration
request names a worker and is forwarded to its `wazuh-manager-clusterd`. `GET /agents/{agent_id}/key`
records its own line the same way, naming the agents served rather than a field. If the masking itself fails, the request fails: a response nobody could
mask is not served.

---

## Rate Limiting & Brute-Force Protection

- **Brute-force protection**: only logins that fail their credentials count towards the lockout. Every request to `POST /security/user/authenticate` or `POST /security/user/authenticate/run_as` is counted as a login attempt in flight for its client IP and the user named in its Basic credentials before authentication runs; it becomes a failed attempt only if the request fails authentication (missing or wrong credentials, `401`), and is given back otherwise. A successful login gives it back, and so does a login refused for any other reason: the login queue being full (`429`, `6006`), the authenticated rate limit (`429`, `6001`), a password check that timed out (`500`, `3021`), any other error after the credentials were accepted, or a request cancelled before it finished. Only failed attempts lock a user out, so concurrent logins with the right password never do, whatever `access.max_login_attempts` is set to. Attempts in flight still take room under it: while the failed attempts plus those in flight reach the limit, a further login is not checked and answers `429` (`6006`) without being counted, so no more password checks than the limit leaves room for ever run at once. With the default of 50 that takes 50 simultaneous logins of one user from one address; with a small value, clients that log in in bursts should retry a `6006`. A failed login that the unauthenticated rate limit answers `429` (`6005`, ten unauthenticated requests per minute) instead of `401` still failed its credentials and stays counted: a burst of 50 or more wrong-password requests from one client reaches the lockout although only ten of them were answered `401`. The `403` message says "the current IP has been blocked", but only that user is blocked from that IP (below). When a user reaches `access.max_login_attempts` (50) failed attempts from one IP (an IPv6 client by its `/64`), its logins from that IP answer `403` with error `6000` until `access.block_time` (300 seconds) has passed since the first attempt counted. Other users logging in from the same IP are not affected until the IP reaches ten times `access.max_login_attempts` failed attempts across all users, which blocks it for every user. Failures for one account therefore do not lock the dashboard out; failures for `wazuh-internal-client` itself still do, from any client that shares its address. Keep untrusted processes off the dashboard host, and do not put a reverse proxy there that hides the client addresses from the API.
- **Login queue**: password checks are bounded per API process by [`authentication_pool_size`](configuration.md#authentication_pool_size); a login that finds the queue full answers `429` with error `6006` (the same answer as one that `access.max_login_attempts` leaves no room for, above), and one that waits in it longer than `intervals.request_timeout` answers `500` with error `3021`. Neither counts towards `access.max_login_attempts`. A login refused with `6006` is charged to its client's unauthenticated request budget ([`access.max_unauthenticated_request_per_minute`](configuration.md#access)) like one that fails its credentials, so a client that keeps asking while the queue is full is answered `6005` once that budget is spent; `api.log` names the full queue (`Too many login attempts are being processed. IP: <ip>.`) at most once a minute per client.
- **Request rate**: each client address may make `access.max_request_per_minute` (300) authenticated requests per minute, and `access.max_unauthenticated_request_per_minute` (10) unauthenticated or failed-authentication ones. Beyond them the API answers `429` with error `6001` or `6005`. A request whose path or method matches no API operation is charged like a declared route: to `access.max_request_per_minute` with a valid token, to `access.max_unauthenticated_request_per_minute` without one. See [Configuration](configuration.md#request-rate-limiting).
- The state is kept in memory by `api/api/middlewares.py`, so it is lost when `wazuh-manager-apid` restarts.

---

## Security Headers

The API sets the following security headers on every final response, including the ones uvicorn writes itself (interim `1xx` responses excepted):

| Header | Value |
|--------|-------|
| `Server` | `Wazuh` |
| `Strict-Transport-Security` | `max-age=63072000; includeSubdomains` |
| `X-Frame-Options` | `deny` |
| `X-XSS-Protection` | `0` |
| `X-Content-Type-Options` | `nosniff` |
| `Content-Security-Policy` | `default-src 'none'; frame-ancestors 'none'` |
| `Referrer-Policy` | `no-referrer, strict-origin-when-cross-origin` |
| `Cache-Control` | `no-store` |

`secure_headers` in `api/api/middlewares.py` defines them with the `secure` Python library (pinned at
`0.3.0` in `framework/requirements.txt`): `Server`, `Content-Security-Policy` and `X-Frame-Options` are
set explicitly, the others are that library's defaults. `start()` in `api/scripts/wazuh_manager_apid.py`
hands the list to uvicorn (`uvicorn.Config(headers=...)`), which prepends it to every response it writes:
the application's and its own `500` when the application fails before answering. `SecureH11Protocol` in
`api/api/middlewares.py` adds the same headers to the `400 Invalid HTTP request received.` that uvicorn
writes when the HTTP parser rejects a request (for example a header line without `:` or oversized
headers). The provisional `100 Continue` carries none; the final response does.

Because uvicorn prepends these headers instead of replacing existing ones, an endpoint or middleware that
set one of them would send it twice. None does.

---

## Best Practices

- Handle token expiration gracefully — re-authenticate before the token expires
- Treat `403` on a mutating or single-resource call as an RBAC error, not an authentication failure; an empty `200` list may mean RBAC filtered it
- Never embed credentials in scripts — use environment variables or secret managers
- In cluster deployments, send every request to the master node: workers do not run the API
- Use the `rbac_mode` setting appropriate for your security posture (`white` for strict environments)
