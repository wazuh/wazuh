# Server API Configuration Reference

Complete configuration reference for the Server API (`wazuh-manager-apid`).

The Server API is configured through YAML files, not through `wazuh-manager.conf`.

- **Module:** Manager-only; `wazuh-manager-apid` runs on the master node only
- **Configuration format:** YAML
- **Security:** JWT authentication, RBAC authorization, TLS

For module overview and architecture, see [Server API Module](README.md).

---

## Configuration files

| Path | Contents | Owner:group mode |
|------|----------|------------------|
| `/var/wazuh-manager/api/configuration/api.yaml` | API settings ([options](#api-options)). Installed as a template with every option commented out | root:wazuh-manager 0660 |
| `/var/wazuh-manager/api/configuration/security/security.yaml` | [Security settings](#security-configuration). Not installed: written by `PUT /security/config` | directory root:wazuh-manager 0770 |
| `/var/wazuh-manager/api/configuration/security/rbac.db` | RBAC database (users, roles, policies, rules) | wazuh-manager:wazuh-manager 0640 |

**XML Section:** None. **Internal Options:** None.

Both YAML files are merged over built-in defaults (`api/api/configuration.py`) and validated against a
JSON schema (`api/api/validator.py`) whenever the API code loads, `wazuh-manager-apid -t` included: an unknown
option or a value of the wrong type is error `2000`. Every string value is lowercased except `https.key`,
`https.cert`, `https.ca` and `https.ssl_ciphers`, and the strings `yes`/`no` are read as booleans.

`wazuh-manager-control` runs `wazuh-manager-apid -t` before every start, restart and reload, and in `check`, on
**every** node, workers included, where the API does not run: an `api.yaml` or `security.yaml` that fails the schema
refuses the whole manager start (error `20` in `-j` output) and logs
`wazuh-manager-apid: Configuration error: <reason>` in `logs/wazuh-manager.log`.

A change to `api.yaml` takes effect when the process that reads it restarts — `wazuh-manager-apid` on the
master, and `wazuh-manager-clusterd` for [`upload_configuration`](#upload_configuration) on a worker: under
systemd with `/var/wazuh-manager/bin/wazuh-manager-control check && systemctl restart wazuh-manager` (or
`systemctl reload wazuh-manager`, which restarts every daemon but remoted), or with `PUT /cluster/restart` or
`PUT /cluster/reload`, which run the same check first; without systemd with
`/var/wazuh-manager/bin/wazuh-manager-control restart`. A shell `wazuh-manager-control restart` on a systemd
host relaunches the daemons outside the unit
([`wazuh-manager-control`](../../architecture.md#wazuh-manager-control)).

Validate a file without starting the API:

```bash
/var/wazuh-manager/bin/wazuh-manager-apid -t -c /var/wazuh-manager/api/configuration/api.yaml
```

It prints nothing and exits `0` when the file is valid, and prints `Configuration not valid. ERROR: <code> - ...`
and exits `1` otherwise: `2000` for the schema, `2011` for `logs.max_size.size`, `2003` for a cipher list that
selects nothing; a `-c` file that does not exist is reported without a code. With `-c`, `logs.max_size.size` (when
`logs.max_size.enabled` is true) and, when HTTPS is enabled, the cipher list are checked as well. Always pass `-c`: without it, those two checks run
against the built-in defaults, and the installed `api.yaml` is checked against the schema only. The
installed `api.yaml` and `security.yaml` are read even with `-c`, so an invalid one fails `-t` for any file, with
the same `Configuration not valid. ERROR: 2000 - ...` line naming the installed file.

### `wazuh-manager-apid` options

`wazuh-manager-control start` runs `wazuh-manager-apid` without arguments. The options are for manual
runs and debugging:

| Option | Effect |
|--------|--------|
| `-f` | Run in the foreground, logging to the console as well as to the log files |
| `-r` | Run as root: do not drop privileges to `wazuh-manager`. `api.yaml` has no option for it. `wazuh-manager-control` only acts on processes that run as `wazuh-manager`: `status` reports a daemon started this way as not running and `stop` leaves it running (`<daemon>: Process <pid> does not run as wazuh-manager, left running.`), so stop it by hand |
| `-c <file>` | Use this API configuration file (merged over the built-in defaults) instead of `api.yaml`; when starting, a file that does not exist is error `2004` |
| `-t` | Validate the configuration file given with `-c` and exit `0` when it is valid, otherwise print `Configuration not valid. ERROR: <reason>` and exit `1` (see above) |
| `-V` | Print the version and exit |
| `-d` | Accepted, but has no effect: the log level is [`logs.level`](#logs) |

---

## API options

### host

Addresses the API listens on.

- **Default value:** `['0.0.0.0', '::']`
- **Allowed values:** List of IP addresses or host names. One socket is bound per address each entry
  resolves to (see [Startup and socket binding](architecture.md#startup-and-socket-binding)).
- **Note:** An entry that does not resolve, or a list in which no address can be bound (`could not bind on any
  address out of [...]`), makes the API fail its start before it daemonizes: `wazuh-manager-control start` reports
  `wazuh-manager-apid did not start correctly.` and exits 1, and the reason is logged in `api.log`. An address
  that is not assigned to this host, listed beside one that binds, is skipped with the `api.log` warning
  `Skipping <address>:<port>, its address family is not available on this system: ...` and the API starts on
  the others.

### port

- **Default value:** `55000`
- **Allowed values:** An integer from `1` to `65535`. The schema checks only that the value is a number, so a value
  outside this range is not refused by `-t` or `check`: do not use one
- **Note:** Use a port of `1024` or higher. The API binds its sockets after it has switched to the `wazuh-manager`
  user, so a privileged port (below `1024`, such as `443`) fails at start with `EACCES` and the API does not start.
  To serve the API on such a port, keep it on its own port and put a reverse proxy or a port redirect (for example
  an `iptables` `REDIRECT` rule) in front of it. At start the API adds the port to the kernel's
  `net.ipv4.ip_local_reserved_ports`, so that no outbound connection is given it as its local port (see
  [Ephemeral port reservation](architecture.md#ephemeral-port-reservation)).

### max_upload_size

Maximum size, in bytes, of a request body the API accepts.

- **Default value:** `10485760` (10 MB)
- **Allowed values:** Non-negative integer; `0` disables this limit
- **Note:** A request whose body exceeds this value is refused with `413 Payload Too Large` and a
  detail naming the limit, whatever its content type and whether or not it sends an
  `Expect: 100-continue` header. The refusal is also recorded in `api.log` at `WARNING` level with
  the endpoint and the limit that rejected it.
- **Note:** This is the general limit only. `POST /security/user/authenticate/run_as` is additionally
  bounded by [`auth_context_max_payload_size`](#auth_context_max_payload_size), a limit that setting
  `max_upload_size` to `0` does **not** lift: that endpoint still answers `413` for a body every other
  endpoint would accept.

### auth_context_max_payload_size

Maximum size, in bytes, of the authorization context body accepted by `POST
/security/user/authenticate/run_as`.

- **Default value:** `65536` (64 KB)
- **Allowed values:** Integer from `1024` to `1048576`
- **Note:** A body above this value is refused with `413 Payload Too Large` before the credentials are
  checked, even when `max_upload_size` is `0`. `max_upload_size`, when set, still bounds the same body,
  so the effective limit is the lower of the two.
- **Note:** Raise it when AD/LDAP/SSO logins with large group memberships are refused with `413`. The
  API buffers up to this many bytes of each `run_as` request before authenticating it.

### authentication_pool_size

Number of worker processes dedicated to authentication requests.

- **Default value:** `2`
- **Allowed values:** Integer from `1` to `50`
- **Note:** Increase for high-concurrency environments with many simultaneous login attempts
- **Note:** At most `authentication_pool_size - 1` password checks (at least one) run at once, so with
  two or more workers one is always left for validating tokens. Once eight times that many logins are
  running or waiting, a further login is refused with `429` and error `6006` before its password is checked.
  The refusal does not count towards `access.max_login_attempts`: only logins that fail their credentials do
- **Note:** A login admitted to the queue still counts against `intervals.request_timeout`: under load, one
  that waits longer than that for its password check answers `500` with error `3021` (a timeout, not a wrong
  password, so it does not count towards the lockout either). Retry it, or raise this pool size if it happens
  routinely

### intervals

#### request_timeout

Maximum time in seconds for API request processing.

- **Default value:** `10`
- **Allowed values:** Non-negative number (seconds, decimals allowed)
- **Note:** A request that exceeds it is answered with a timeout error, unless it is sent with
  `wait_for_complete=true`

### https

TLS settings of the listener. File names are resolved under `/etc/wazuh-manager/certs/` and may
contain only letters, digits, `_`, `-` and `.`. The defaults below are the file names; the resolved
configuration, as `GET /cluster/api/config` returns it, shows the absolute paths
(`/etc/wazuh-manager/certs/apid-key.pem`).

| Option | Default | Description |
|--------|---------|-------------|
| `enabled` | `true` | Serve HTTPS. With `false` the API serves plain HTTP |
| `key` | `apid-key.pem` | Private key |
| `cert` | `apid.pem` | Certificate |
| `use_ca` | `false` | Require a client certificate signed by `ca` |
| `ca` | `root-ca.pem` | CA used to verify client certificates when `use_ca` is `true` |
| `ssl_ciphers` | `""` | OpenSSL cipher list for TLS 1.2, passed to OpenSSL as written (keywords are case-sensitive: `!kRSA`, not `!KRSA`). Empty serves `ECDHE+AESGCM:ECDHE+CHACHA20`: forward-secret AEAD suites only. TLS 1.3 suites are not selected by this list. A list OpenSSL rejects as written but accepts uppercased is applied uppercased with a warning in `logs/api.log` |

The credential resolver (`wazuh-manager-resolve-credentials --install`, run by the package post-install
step or `install.sh` on a clean installation) issues `apid.pem` and `apid-key.pem` from the manager's CA,
with their own subject alternative names (`WAZUH_MANAGER_APID_CERT_SANS`, never remoted's list), and
before every start checks that the pair chains to `/etc/wazuh-manager/ca/root-ca.pem`. The profile, the
checks and the SAN discovery are in [Server pairs](../../getting-started/credentials.md#server-pairs) and
[Subject alternative names](../../getting-started/credentials.md#subject-alternative-names).

`wazuh-manager-apid` generates no certificate. When `enabled` is `true` and the configured pair is
missing, not readable by `wazuh-manager`, or the key does not match the certificate — or `use_ca` is
`true` and `ca` is missing, or `ssl_ciphers` selects no cipher even uppercased — it logs error
`2003` naming the files in `logs/api.log` and does not start. A start through `systemctl start wazuh-manager`
or `wazuh-manager-control start` rarely gets that far: the credential check runs before any daemon and
refuses the whole start for a pair it finds wrong (`INVALID <certificate>: half a pair (<key> is missing)`,
`INVALID <certificate>: its key <key> does not match it`, `UNSAFE <file>: group is root, not wazuh-manager`),
so no daemon starts and `logs/api.log` gets no line ([When the manager does not start](../../getting-started/credentials.md#when-the-manager-does-not-start)).

A connection the HTTP server cannot read a request from (a TLS probe such as `openssl s_client` that sends
no valid request, a scanner) is logged by the HTTP server as `WARNING: Invalid HTTP request received.`,
with no peer address; the access log has no line for it, since no request was read.

A client that verifies the API trusts the manager's CA, published for clients on the same host in
`/etc/wazuh-manager/export/ca.pem` (the same CA as in `ca/root-ca.pem` and `certs/root-ca.pem`), and checks any of
those names or addresses. What the dashboard takes from there, and how to copy it to a dashboard on another host, is
in [What the dashboard takes from the manager](../../getting-started/credentials.md#what-the-dashboard-takes-from-the-manager). `use_ca` is
unchanged: it requires a client certificate. To serve another certificate, place it in `/etc/wazuh-manager/certs` under
other file names (`root:wazuh-manager 0640`) and point `key` and `cert` at them. The credential resolver checks the
configured pair before every start and refuses a path outside that directory
([Configured file names](../../getting-started/credentials.md#configured-file-names)).

### logs

At start, as root, the API creates each log file that is missing and gives it to `wazuh-manager` with mode `0660`
when it belongs to root or already to `wazuh-manager`. A log file that is a symbolic link, is not a regular file, has
more than one link or belongs to any other user is not taken over and the start is refused, `Error when trying to
start the Wazuh API. ... Refusing a log file ...: <path>` on the standard output (the journal under systemd). A log tree
restored from a host where `wazuh-manager` has another uid needs `chown wazuh-manager:wazuh-manager` on those files.

| Option | Default | Description |
|--------|---------|-------------|
| `level` | `info` | (`-t` does not check the value against this list: any string passes it, and an unknown one fails the start with a Python traceback) `debug2`, `debug`, `info`, `warning`, `error` or `critical`. It applies to the framework's messages too (the `wazuh` logger: the restart fallback, upgrade exclusions, indexer warnings), which the API writes to the same files. `debug2` also writes each request's headers, with credential values (`Authorization`, `Proxy-Authorization`, `Cookie`, API keys) masked |
| `format` | `plain` | `plain` (`logs/api.log`), `json` (`logs/api.json`), or both: `plain,json` / `json,plain` |
| `max_size.enabled` | `false` | Rotate by size instead of at midnight |
| `max_size.size` | `1M` | `<number>K` or `<number>M`, at least `1M` (error `2011` otherwise) |

### cors

Cross-origin resource sharing, applied with Starlette's `CORSMiddleware`.

| Option | Default | Description |
|--------|---------|-------------|
| `enabled` | `false` | Enable CORS |
| `source_route` | `"*"` | Allowed origins |
| `expose_headers` | `"*"` | Headers exposed to the browser (string or list) |
| `allow_headers` | `"*"` | Headers allowed in requests (string or list) |
| `allow_credentials` | `false` | Allow credentials |

### access

`-t` checks only that these four values are integers: a negative value is not rejected.

| Option | Default | Description |
|--------|---------|-------------|
| `max_login_attempts` | `50` | Failed logins for one user from one client before that user is blocked from it (`403`, error `6000`). Ten times this many failures across all users block the client for every user. It also bounds the logins of one user from one client being checked at once: those beyond the room it leaves answer `429` (`6006`) and are not counted (see [Authentication](authentication.md#rate-limiting--brute-force-protection)) |
| `block_time` | `300` | Length, in seconds, of the window the failed logins are counted in, starting at the first one: a block lasts until that window ends |
| `max_request_per_minute` | `300` | Authenticated requests per minute per client address (`429`, error `6001`); `0` disables it |
| `max_unauthenticated_request_per_minute` | `10` | Unauthenticated or failed-authentication requests per minute per client address (`429`, error `6005`); `0` disables it. A request whose path or method matches no API operation is charged here only when it carries no valid token |

The client address is always the TCP peer of the connection. The API ignores `X-Forwarded-For` and
`X-Forwarded-Proto` from any peer, loopback included, so behind a reverse proxy every client shares
the proxy's address for the lockout, the limits and `api.log`. The login lockout and the
unauthenticated limit group an IPv6 client by its `/64` network (and an IPv4-mapped address by the
IPv4 address it carries); the authenticated limit counts the exact address. Each limit counts in a
fixed 60-second window that starts with the first request it counts.

Refusals are recorded in `api.log` at `WARNING` level at most once a minute, the next line adding
`<n> more request(s) refused since the previous warning`: `Maximum number of requests per minute
reached` (error `6001`, also when the request is refused before its token is checked because the caller's
quota is already spent) once per client address and user, `Maximum number of unauthenticated requests per
minute reached` (`6005`) and `IP blocked due to exceeded number of logins attempts` once per client (grouped as the
lockout groups it), whatever user name the requests claim.

See [Request rate limiting](#request-rate-limiting) and
[Rate Limiting & Brute-Force Protection](authentication.md#rate-limiting--brute-force-protection).

### upload_configuration

Options of `wazuh-manager.conf` that `PUT /cluster/{node_id}/configuration` may change. The node that writes the
file applies its own `api.yaml`: the master the one `wazuh-manager-apid` loaded, a worker the one its
`wazuh-manager-clusterd` loaded when it started. Set the block on every node.

| Option | Default | Description |
|--------|---------|-------------|
| `indexer.allow` | `true` | With `false`, a new configuration that changes the `indexer` section is refused with error `1127`, for every caller. With `true` a change still requires `cluster:read_secrets` over the node (error `1132` otherwise): the indexer hosts receive the manager's indexer credential |
| `agents.allow_higher_versions.allow` | `true` | With `false`, a change to `auth.agents.allow_higher_versions` or `remote.agents.allow_higher_versions` is refused with error `1129` |

The cluster key is protected by RBAC rather than by this block: see
[Sensitive configuration values](authentication.md#sensitive-configuration-values).

The schema also accepts `upload_configuration.remote_commands` (`localfile`, `wodle_command`) and
`upload_configuration.limits.eps`, and a top-level `cache` block (`enabled`, `time`). Nothing reads
them: they are accepted for compatibility and have no effect.

---

## Security configuration

Stored in `api/configuration/security/security.yaml`, and read and changed through
`GET`, `PUT` and `DELETE /security/config` (`security:read_config`, `security:update_config`).
`PUT` changes only the fields in the request body; the others keep their value. `DELETE` restores
the defaults. Changing or resetting it revokes every issued token.

### auth_token_exp_timeout

JWT token expiration time in seconds.

- **Default value:** `900` (15 minutes)
- **Allowed values:** Integer from `30` to `2147483647` through `PUT /security/config` (out of range: `400`).
  `security.yaml` accepts any integer up to `2147483647` (a larger one: the API does not start); the
  `30` floor applies only to the endpoint
- **Note:** Shorter timeouts increase security but require more frequent re-authentication

### rbac_mode

Role-Based Access Control enforcement mode.

- **Default value:** `white`
- **Allowed values:**
  - `white` - Deny by default (recommended)
  - `black` - Allow by default
- **Note:** White-list mode provides better security by requiring explicit permission grants

---

## Configuration Examples

### Default API Configuration

The values the API uses when `api.yaml` sets nothing:

```yaml
host: ["0.0.0.0", "::"]
port: 55000
max_upload_size: 10485760  # 10 MB
auth_context_max_payload_size: 65536  # 64 KB
authentication_pool_size: 2
intervals:
  request_timeout: 10
https:
  enabled: true
  key: apid-key.pem
  cert: apid.pem
  use_ca: false
  ca: root-ca.pem
  ssl_ciphers: ""
logs:
  level: info
  format: plain
  max_size:
    enabled: false
    size: 1M
cors:
  enabled: false
  source_route: "*"
  expose_headers: "*"
  allow_headers: "*"
  allow_credentials: false
access:
  max_login_attempts: 50
  block_time: 300
  max_request_per_minute: 300
  max_unauthenticated_request_per_minute: 10
upload_configuration:
  agents:
    allow_higher_versions:
      allow: true
  indexer:
    allow: true
```

### Secure Production Configuration

Stricter access limits, client certificates, and no configuration changes to the indexer section
through the API:

```yaml
access:
  max_login_attempts: 3
  block_time: 900  # 15 minutes
  max_request_per_minute: 100
  max_unauthenticated_request_per_minute: 10
upload_configuration:
  indexer:
    allow: false
logs:
  level: warning
https:
  enabled: true
  key: apid-key.pem    # file names only, resolved under /etc/wazuh-manager/certs/
  cert: apid.pem
  use_ca: true
  ca: root-ca.pem
```

### Development Configuration

Relaxed settings for development and testing:

```yaml
max_upload_size: 52428800  # 50 MB
auth_context_max_payload_size: 262144  # Room for large AD/LDAP group lists
authentication_pool_size: 4
intervals:
  request_timeout: 30  # Longer for debugging
cors:
  enabled: true
  source_route: "*"
  expose_headers: "*"
  allow_headers: "*"
  allow_credentials: true
access:
  max_login_attempts: 10
  block_time: 60
  max_request_per_minute: 1000
logs:
  level: debug
```

### Custom JWT Configuration

```bash
curl -k -X PUT "https://localhost:55000/security/config" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"auth_token_exp_timeout": 1800, "rbac_mode": "white"}'
```

---

## Framework Configuration

The framework reads, validates and writes the manager configuration file,
`/etc/wazuh-manager/wazuh-manager.conf`, by running `bin/wazuh-manager-conf`
(`framework/wazuh/core/manager_conf.py`): a new file is parsed and checked against the schema with
`--skip-file-checks`, written, then checked with `validate` (file checks included) and the previous file
restored on any failure. It is served and changed through `/cluster/{node_id}/configuration`, and a written
file applies at the next restart. The credential checks of a start are not part of this: a `remote` or `auth`
TLS path outside `/etc/wazuh-manager/certs` passes the `PUT` and refuses the next start (error `22`). Agent group configuration
(`/etc/wazuh-manager/shared/<group>/agent.conf`) is parsed with `defusedxml`. See the
[Manager Configuration Reference](../../configuration/manager/README.md) for the options.

---

## Performance Considerations

### Request Rate Limiting

`access.max_request_per_minute` is counted per client address, not shared by every caller: raise it when one
address (a dashboard, a reverse proxy, an automation host) legitimately makes more authenticated requests than
that. Failed and unauthenticated requests draw from the separate `max_unauthenticated_request_per_minute`
allowance, which bounds probing rather than legitimate demand, so it need not grow with the deployment (see
[access](#access)).

A request to a path (`404`) or method (`405`) the API does not expose is billed like a declared route: to
`max_request_per_minute` when it carries a valid token, to the smaller `max_unauthenticated_request_per_minute`
allowance otherwise. While an address's `max_request_per_minute` quota is spent, every request from it is
refused with error `6001` before authentication runs, logins and unauthenticated requests included (unless
`max_unauthenticated_request_per_minute` is `0`, which also removes this early check).

### Database Query Limits

Page large result sets with `offset` and `limit` (500 by default, at most 100,000): see
[Common Query Parameters](api-reference.md#common-query-parameters).

---

## Monitoring

### Check API Status

Verify the API is running and responsive (every endpoint but the login ones needs a token):

```bash
TOKEN=$(curl -s -k -u wazuh:<PASSWORD> -X POST "https://localhost:55000/security/user/authenticate?raw=true")
curl -k -X GET "https://localhost:55000/" -H "Authorization: Bearer $TOKEN"
```

`/var/wazuh-manager/bin/wazuh-manager-control status` reports `wazuh-manager-apid is running...` on
the master; see [Startup and socket binding](architecture.md#startup-and-socket-binding) for the case
where it runs but is not yet listening.

### View API Logs

Monitor API activity and errors:

```bash
# Plain-text log (requests, errors and startup messages), when logs.format includes plain
tail -f /var/wazuh-manager/logs/api.log

# Same events as JSON, one object per line, when logs.format includes json
tail -f /var/wazuh-manager/logs/api.json
```

### Authentication Monitoring

Track failed logins (access log lines of the login endpoints answered `401`):

```bash
grep -E '"POST /security/user/authenticate(/run_as)?" .*: 401$' /var/wazuh-manager/logs/api.log
```

### Performance Metrics

Check API response times and request rates:

```bash
# Requests logged so far
grep -cE '"(GET|POST|PUT|DELETE) ' /var/wazuh-manager/logs/api.log

# Slow requests (>1s)
grep -E 'done in [1-9][0-9]*\.[0-9]{3}s:' /var/wazuh-manager/logs/api.log
```

---

## Troubleshooting

### API Won't Start

**Validate the configuration:**
```bash
/var/wazuh-manager/bin/wazuh-manager-apid -t -c /var/wazuh-manager/api/configuration/api.yaml
```

**Check the startup errors** (bind failures, certificates, logger, `rbac.db` integrity):
```bash
grep -E 'ERROR|CRITICAL' /var/wazuh-manager/logs/api.log | tail
```

**Verify permissions:**
```bash
ls -l /var/wazuh-manager/api/configuration/api.yaml
# Should be owned by root:wazuh-manager with mode 0660
```

### Authentication Failures

**Check token expiration and RBAC mode:**
```bash
curl -k -H "Authorization: Bearer $TOKEN" "https://localhost:55000/security/config"
```

**Verify user exists:**
```bash
# List API users (needs a token with security:read)
curl -k -H "Authorization: Bearer $TOKEN" "https://localhost:55000/security/users"
```

A `403` with error `6000` on a login means the user is blocked from the client IP; it is lifted `block_time`
seconds after the first failed attempt that was counted, and a successful login does not lift it.

### High Load

**Lower the per-client request rate:**
```yaml
access:
  max_request_per_minute: 100
  max_unauthenticated_request_per_minute: 10
```

### CORS Issues

**Enable CORS for development:**
```yaml
cors:
  enabled: true
  source_route: "*"
  expose_headers: "*"
  allow_headers: "*"
  allow_credentials: true
```

**Note:** Restrict CORS in production to specific origins.

**Restrict CORS to specific origins:**
```yaml
cors:
  enabled: true
  source_route:
    - "https://dashboard.example.com"
    - "https://admin.example.com"
  expose_headers: "*"
  allow_headers: ["Authorization", "Content-Type"]
```

`source_route`, `expose_headers` and `allow_headers` take a list or a string; a string is split on
commas (`"https://a.example, https://b.example"`). An origin is allowed only when it equals one of the
entries, scheme and port included. A CORS preflight is answered for the methods the API serves:
`GET`, `POST`, `PUT` and `DELETE`.

---

## See Also

- [Server API Module](README.md) - Module overview and architecture
- [API Reference](api-reference.md) - API endpoint documentation
- [RBAC](../rbac/README.md) - Role-based access control
- [Manager Configuration Reference](../../configuration/manager/README.md) - All manager configuration options
