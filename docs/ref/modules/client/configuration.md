# Client Configuration Reference

Complete configuration reference for the Wazuh agent daemon (agentd).

**Configuration file:** `/var/ossec/etc/ossec.conf` (Linux/Unix) or `C:\Program Files (x86)\ossec-agent\ossec.conf` (Windows)

**XML Sections:** `<agent>`, `<anti_tampering>`

**Module:** Agent-only

**Internal Options:** `agent.*`, `windows.*` (Windows only)

For module overview and architecture, see [Client Module](README.md).

---

## Agent Configuration (`<agent>`)

Configures the agent's connection to the Wazuh manager.

`<client>` is the 4.X name of this block and is renamed to `<agent>` in 5.0; the inner block is `<manager>`. A configuration left by a 4.X agent still starts, and two things are read out of the legacy block: the manager in `<client><server>`, an `<address>` with the port defaulting to `1517` or an `<endpoint>`, and the whole `<client><enrollment>` sub-block, so an upgraded agent keeps the identity it enrolls with. An `<agent>` block that sets a manager wins wherever it sits in the file; otherwise the first `<client>` block naming one decides it (its last `<endpoint>`, else its last `<address>`), and every other manager is named in a warning. Every other option directly inside `<client>` is ignored and warned about at startup (`config-profile`, `notify_time`, `auto_restart` and `disable-active-response` with `Configure it under <agent>.`); the other options nested in its `<server>` block, such as `<port>` and `<protocol>`, are dropped without a message. Renaming `<client>` to `<agent>` is not enough, since `<agent>` rejects `<server>`: write the manager as `<agent><manager><endpoint>` (for a legacy `<address>`, the startup log prints the line to paste) and move the other options under `<agent>`.

### manager

Manager connection configuration block.

**Sub-options:**

#### endpoint

The complete connection target: the manager's address, optionally a port, and optionally the
URL path prefix it is served under. This one option replaces the separate `address` and `port`
tags.

```text
endpoint = [ "https://" ] host [ ":" port ] [ "/" [ prefix ] ]
```

- **Required:** Yes — `host` is the only mandatory part.
- **Allowed values:** `host` is an IPv4 address, a hostname, or a **bracketed** IPv6 literal
  (the brackets keep its colons from reading as the port separator, and are dropped from the
  stored value). A link-local IPv6 address may carry a zone id with `%` percent-encoded as
  `%25`; an interface name is resolved to its index while the configuration is parsed, so an
  unknown name is rejected there. `port` defaults to `1517`. An `https://` scheme is accepted
  and ignored; any other scheme is rejected.
- **Example:** `192.168.1.100`, `manager.example.com:8443/gateway`,
  `[2001:db8::1]:1517`, `[fe80::1%25eth0]:1517`
- **Note on the prefix:** omitting the slash entirely selects the default prefix
  `wazuh-manager`, matching a manager whose `<remote><https><global_prefix>` is the shipped
  `/wazuh-manager/`. A **trailing slash with nothing after it** is the explicit opt-out for a
  manager serving unprefixed endpoints — so `192.168.1.100` and `192.168.1.100/` mean
  different things. This mirrors the manager, where `<global_prefix>` is `/` to serve no
  prefix; on both sides an **empty** value is a configuration error, not an opt-out. A prefix
  mismatch between the two surfaces as `404`.

#### address

**DEPRECATED:** folded into `endpoint`. Still read so that an agent upgraded in place — an
upgrade never rewrites `ossec.conf` — keeps connecting: the agent composes the target from
`address`, `port` (or its `1517` default) and the default prefix, and logs at `INFO` the single
`<endpoint>` line that replaces them. If `endpoint` is also present it wins, whatever the order,
and `address`/`port` are ignored with a warning.

- **Allowed values:** Valid IPv4, IPv6 address, or hostname
- **Example:** `192.168.1.100`, `manager.example.com`, `::1`

#### port

**DEPRECATED:** folded into `endpoint`. See `address`.

- **Default value:** `1517`
- **Allowed values:** Valid port number (1-65535)
- **Note:** A `<port>` inside a legacy `<client><server>` block is not read.

#### protocol

**DEPRECATED:** This option is parsed but ignored. Communication protocol is hard-coded to TCP.

- **Status:** Deprecated (kept for backward compatibility)
- **Behavior:** Always uses TCP regardless of configured value
- **Note:** The parser accepts this tag but logs "Ignoring the 'protocol' option. Switching to TCP."

#### max_retries

**DEPRECATED:** parsed but ignored. Server rotation and the connection-retry loop were removed
with the HTTPS transport; the parser accepts the tag so an upgraded configuration does not fail
and logs that it no longer has any effect.

#### retry_interval

**DEPRECATED:** parsed but ignored. See `max_retries`.

### ssl

TLS configuration for the agent's HTTPS connection to the manager. Controls how the agent
verifies the manager's certificate and, optionally, presents its own client certificate.

**Sub-options:**

#### certificate

Path to an optional client (mTLS) certificate the agent presents to the manager.

- **Default value:** None (no client certificate presented)
- **Allowed values:** Path to a PEM-encoded certificate file, readable by the agent
- **Note:** Must be set together with `<key>`; setting only one of the two is rejected.

#### key

Path to the private key matching `<certificate>`.

- **Default value:** None
- **Allowed values:** Path to a PEM-encoded private key file, readable by the agent
- **Note:** Must be set together with `<certificate>`; setting only one of the two is rejected.

#### certificate_authorities

Path to the CA bundle used to verify the manager's certificate.

- **Default value:** None in `ossec.conf`. When the option is absent and the resolved mode is
  `full` or `certificate`, the agent uses the trust anchor described below as the CA, so an
  agent that bootstrapped from an enrollment token verifies without this option being set at
  all.
- **Allowed values:** Path to a PEM-encoded CA bundle file, readable by the agent
- **Required:** Only when neither this option nor the trust anchor is present and
  `<verification_mode>` is `full` or `certificate` -- the agent then fails closed (refuses to
  start) with `(4118)`.
- **Note:** Must NOT be set when `<verification_mode>` is `system` -- the agent fails closed
  with `(4120)` if it is, since the OS trust store is used as the anchor instead and a
  configured CA would go silently unused. Ignored when `<verification_mode>` is `none`.
- **Note:** A file that is readable but holds no certificate the agent can parse is refused at
  startup with `(4123)`, rather than at the first handshake. Readable is not usable.

#### verification_mode

How strictly the agent verifies the manager's TLS certificate.

- **Default value:** There is no single default. The mode is resolved at startup from what
  `<ssl>` says and whether a trust anchor is on disk (`w_agent_resolve_ssl_posture()`):

  | What is configured | Resolved mode |
  |---|---|
  | An explicit `<verification_mode>` | That mode, `none` included |
  | `<certificate_authorities>`, no explicit mode | `certificate` (mirrors the manager's own inference for `<remote><https><ca>`), logged as a warning |
  | Neither, but the trust anchor is present | `full`, with the anchor as the CA |
  | Nothing at all | `none`, or a refusal to start with `(4125)` when `etc/certs/.anchor-committed` shows the agent has held an anchor |

  Two consequences worth reading twice:

  * **A stock install with no trust material verifies nothing**, and logs
    `TLS verification is DISABLED (verification_mode=none)` at warning level. `none` is never chosen over
    a usable anchor, but it *is* what an agent given nothing falls back to, because `system` could
    only ever refuse: the manager's certificate is signed by its own `root-ca.pem`, which is in no
    OS trust store.
  * **Placing a CA at `etc/certs/root-ca.pem` promotes the agent to `full`**, which includes the
    hostname check, without any configuration change. Behind a load balancer in TLS passthrough that
    requires every manager node's certificate to carry the address the agent dials; see
    [A Wazuh server cluster behind a load balancer](../cluster/lb.md). If it does not, the agent
    fails with a TLS error and no HTTP status.

- **Allowed values:**
  - `full` -- verify the certificate against the CA AND check that it matches the manager's
    hostname (strictest).
  - `certificate` -- verify the certificate against the CA, but do not check the hostname.
  - `none` -- no TLS verification at all. Insecure; intended for quick testing only. Does not
    apply to enrollment with a token, which is always verified (see the note below).
  - `system` -- verify the certificate (and hostname, like `full`) against the operating
    system's own trusted CA store instead of `<certificate_authorities>`, the way a web
    browser trusts a public website. Useful when the manager's certificate is issued by a
    publicly (or OS-) trusted CA, so a CA bundle does not need to be distributed to every
    agent by hand. On Windows and macOS this uses the native certificate store (Windows
    Certificate Store / Keychain); on Linux it probes a fixed set of well-known distribution
    paths (e.g. `/etc/ssl/certs/ca-certificates.crt` on Debian-family systems,
    `/etc/pki/tls/certs/ca-bundle.crt` on RHEL-family systems) and fails closed at startup if
    none is found on the host.
- **Note:** an explicit `none` is honoured even with an anchor on disk, and warns, since that is the
  one combination an operator is most likely to have reached by accident:

  ```console
  WARNING: (4122): <ssl><verification_mode> is 'none' and the trust anchor 'etc/certs/root-ca.pem' is present: TLS verification stays disabled, as configured, and the anchor is not used. Remove <verification_mode>none</verification_mode> to verify against it.
  ```

- **Note:** the mode applies to the agent's connections after enrollment. Enrollment with a token,
  on first start or through `wazuh-agent-auth`, is always verified as `full` against the token's
  CA -- the one it embeds, or the one it pins -- whatever `<verification_mode>` says, so an
  explicit `none` does not let an agent enroll with a manager whose certificate that CA does not
  vouch for. Before it enrolls, the agent logs this to `ossec.log` (`wazuh-agent-auth` does not
  print it):

  ```console
  WARNING: (4127): <ssl><verification_mode> is 'none', but that only applies once the agent is enrolled: token enrollment still verifies the manager's certificate against the enrollment token's CA.
  ```

- **Note:** the resolution runs once, at startup. An anchor written while the agent is running is
  picked up on its next start, except during the enrollment-token bootstrap, which is sequenced to
  take effect on the same start.
- **Note:** `<ssl>` cannot be set through centralized configuration. A group's `agent.conf` rejects
  it, so an agent's verification posture is never remotely settable by the manager it verifies.
- **Note:** Any value other than the four above is rejected at config-parse time.
- **Note:** An explicit mode always wins, and that includes turning verification off on a host
  that could verify. An explicit `none` with a trust anchor present keeps `none` and logs
  `(4122)` at warning level, naming the anchor it is declining to use.

#### ciphers

TLS 1.3 ciphersuite list to offer during the handshake.

- **Default value:** None (libcurl/OpenSSL default TLS 1.3 ciphersuites)
- **Allowed values:** Colon-separated list of TLS 1.3 ciphersuite names: `TLS_AES_128_GCM_SHA256`,
  `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_CCM_SHA256`, `TLS_AES_128_CCM_8_SHA256`.
  Any other name (a TLS 1.2 cipher included) or an empty element is rejected at startup.
- **Example:** `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`

### The trust anchor

The certificate authority the agent verifies the manager against when `<ssl>` does not name
one. It is a file, not a configuration option, and its presence **is** the default
verification state -- see the resolution table under `verification_mode` above.

| | Path | Ownership |
|---|---|---|
| Linux, macOS | `etc/certs/root-ca.pem`, relative to the installation directory | `0640 wazuh:wazuh`, in a `01770 root:wazuh` directory |
| Windows | `certs\root-ca.pem` | The inherited ACL of the directory the agent creates |

Four things write it:

- **The enrollment-token bootstrap**, on the agent's first start after a token install, or when
  `wazuh-agent-auth` enrolls the agent or refreshes its CA with `--certs-only`. It fetches the
  manager's CA, checks it against the token's pin and installs only the certificate that matched.
  A token minted with `--embed-ca` installs the certificates it carries instead, with no fetch.
- **A WPK upgrade from 4.x**, where the manager delivers its CA over the upgrade channel. See
  [Trust anchor delivery to legacy agents](../../../guide/migration/remote-agent-upgrade.md#trust-anchor-delivery-to-legacy-agents).
- **An operator**, placing the file by hand or through configuration management.
- **The manager's CA publication**, while the agent runs. When the manager publishes a newer CA
  bundle, the agent downloads it over its verified connection and replaces the file with it.
  This is how an agent enrolled with a pinned token, which starts out trusting a single CA,
  comes to trust every CA the manager publishes, and how enrolled agents follow a CA rotation.
  It only applies to this file: an agent whose `<certificate_authorities>` names a different file,
  or whose `<verification_mode>` is `none` or `system`, is never refreshed.

The agent never edits it in place: it only ever replaces the whole file, which is why the
directory is group-writable with the sticky bit set -- the agent can replace its own anchor
but nothing root-owned beside it.

### config-profile

Agent configuration profile (used with centralized configuration via `agent.conf`).

- **Default value:** None
- **Allowed values:** Any string, usually a comma-separated list of profile names. It is not validated
- **Example:** `webserver,production,linux`
- **Usage:** The agent itself applies an `<agent_config profile="...">` block of the shared `agent.conf` only when
  the block's `profile` pattern matches this value. See [Targeting agents](../agent-management/centralized-configuration.md#targeting-agents)

### notify_time

Interval between agent keep-alive notifications to the manager.

- **Default value:** `10`
- **Allowed values:** Non-negative integer (seconds, digits only). `0` means the default (`10`).
- **Note:** This is not what decides when the agent is marked `disconnected`. The manager uses
  `<global><agents_disconnection_time>` (default `15m`) against the last keepalive it recorded, so
  `notify_time` only has to be comfortably below that figure — see
  [agents_disconnection_time](../task_manager/configuration.md#agents_disconnection_time) and the
  [manager configuration reference](../../configuration/manager/reference.md#global).

### time-reconnect

**DEPRECATED:** parsed but ignored. There is no persistent connection to reconnect under the
HTTPS transport; the parser accepts the tag so an upgraded configuration does not fail and logs
that it no longer has any effect.

### ip_update_interval

**DEPRECATED:** parsed but ignored. The agent no longer sends periodic IP updates; the parser
accepts the tag so an upgraded configuration does not fail and logs that it no longer has any
effect.

### auto_restart

Reload the agent when the manager provides a changed shared configuration (`agent.conf` and the group's files), or
changed module limits.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`
- **Behavior:** The reload restarts every daemon except `wazuh-agentd` on Linux and macOS, and the whole service on
  Windows. With `no`, a changed configuration is stored but not applied until the agent restarts, and the agent logs
  `Agent must restart to apply the new shared configuration; auto_restart is disabled.`
- **Note:** Not consulted for the configuration the modules are waiting for at startup: a freshly enrolled agent
  reloads once to apply its group configuration whatever this option says (see
  [After enrollment](README.md#after-enrollment)). The exception is an agent that starts with manager tasks
  waiting: it starts with the configuration it already has to run them, and this option then applies to the new
  one as on a running agent (see [Manager Tasks](#manager-tasks))

### crypto_method

**DEPRECATED:** This option is parsed but ignored. Encryption method is hard-coded to AES.

- **Status:** Deprecated (kept for backward compatibility)
- **Behavior:** Always uses AES regardless of configured value
- **Note:** The parser accepts this tag but logs "Ignoring the 'crypto_method' option. Switching to AES."

### enrollment

Agent auto-enrollment configuration block (optional). Since 5.0.0,
enrollment runs over the same HTTPS channel and TLS material as every other
manager endpoint — it dials `<agent><manager>` and presents `<agent><ssl>`,
instead of opening a second connection to `authd` on port 1515. There is no
longer a separate address/port/certificate/key/CA/cipher configuration for
enrollment: the options that used to duplicate that (see **Removed options**
below) are gone.

**Sub-options:**

#### enabled

Enable automatic agent enrollment.

- **Default value:** `yes`
- **Allowed values:** `yes`, `no`

#### agent_name

Custom agent name for enrollment.

- **Default value:** System hostname
- **Allowed values:** Any string

#### groups

Comma-separated list of groups to assign during enrollment.

- **Default value:** None. The request names no group, and the manager assigns the agent to `default`
- **Allowed values:** Comma-separated group names

#### Enrollment token

Not an `ossec.conf` option: a one-shot file the installer leaves for the agent to consume on
its first start.

| | Path | Ownership |
|---|---|---|
| Linux, macOS | `etc/enrollment_token` | `0600`, readable only by root |
| Windows | `enrollment_token` | SYSTEM and Administrators |

Written by the installer from `WAZUH_ENROLLMENT_TOKEN` (see
[Installation](../../getting-started/installation.md#enrollment)).
An agent enrolled after its install is enrolled with
[`wazuh-agent-auth`](README.md#enrolling-or-re-pointing-an-agent), which reads a token from any
path and leaves it alone.

The bootstrap runs at agent start, before the privilege drop, and takes these steps in order:
decode the token, open an unverified connection to the address it names and fetch the manager's
CA, compare the SHA-256 of that certificate's SubjectPublicKeyInfo against the token's pin,
install only the matching certificate as the trust anchor, open a **new** fully verified
connection, enroll, and delete this file. No credential crosses the unverified connection. A
pin mismatch aborts with a named error and no enrollment is attempted.

The file is also deleted, unused, whenever it can no longer be consumed -- on an agent that
already holds an anchor or an identity, and when the manager reports the token as expired,
revoked, out of uses, or unknown to the master. A worker that has not received the token yet is
retried instead. It is a credential; it is not left at rest once it is spent.

Failures are split into permanent and transient. A
transient one -- an unreachable manager, a misprovisioned CA, a `5xx` -- is retried in place, on
the same ramp as enrollment itself -- the `agent.enrollment_retry_delta` and
`agent.enrollment_retry_max` internal options under **Enrollment Retry** below -- so an agent
that starts before its manager does still bootstraps. A `401` from `/enroll` naming
`token_unknown` or `stale_token` -- a node whose copy of the token store has not caught up yet,
or clocks that disagree -- is retried on the same ramp for a minute: the first attempt that still
fails after that stops the agent with an error (75 seconds after the first `401` with the default
ramp) and keeps the token, so a restart tries again. A refusal the manager's state can change -- a group that
does not exist yet, a duplicate agent, enrollment disabled -- is retried with the same token on the same ramp,
with no time limit: the first refusal is logged at `INFO` (`Token bootstrap: the manager refused the enrollment;
retrying with the same enrollment token.`), the consecutive ones at debug level. A permanent one -- a malformed
token, a pin mismatch, a `404` from `/cacerts` -- is not retried. The service start does not wait
for the retries: once the first attempt fails in a way worth retrying, the agent reports itself
started and keeps retrying in the background.

#### authorization_pass_path

Path to file containing enrollment authorization password.

- **Default value:** `etc/authd.pass` (`authd.pass` on Windows)
- **Allowed values:** Valid file path
- **Note:** Password must match manager's authd password. Re-read on every
  enrollment attempt, so rotating the file does not require an agent restart.
- **Removed from the endpoint in 5.0.** This is a *fleet-wide* secret: one value
  that enrolls any endpoint, stored at rest on every endpoint that has it. Use
  an enrollment token (`WAZUH_ENROLLMENT_TOKEN` at install time), which is
  single-use and per-endpoint, and the per-agent re-enrollment secret the
  manager issues thereafter (see *Re-enrollment* below).
- A **fresh 5.0 install never creates** `etc/authd.pass`. `WAZUH_REGISTRATION_PASSWORD`
  is accepted but ignored, and says so in `ossec.log`.
- The **5.0 package upgrade deletes** an existing `etc/authd.pass` — once, at
  upgrade, in the package scripts rather than in the agent, so it does not
  depend on the agent ever reaching a manager. It is overwritten before it is
  unlinked.
- Only the compiled default path is removed. A path configured **explicitly**
  here is operator-owned — a shared mount, a templated file, one kept for
  re-imaging — and is never touched, so an agent that still reads a password
  from a path of your choosing keeps working.

#### Re-enrollment

An agent that enrolls against a 5.0 manager receives a **per-agent
re-enrollment secret** in the `/enroll` response and stores it at
`etc/reenroll.secret` (`reenroll.secret` on Windows), as `<id> <secret>`. It is
rotated on every subsequent enrollment.

The secret is what the agent re-enrolls with when the manager reports that its
key is no longer known, and it replaces the fleet password as the endpoint's
unattended recovery capability:

- It is **narrower**: it rotates the key of that one agent id and cannot mint a
  new identity. A stolen secret is worth one endpoint, not the fleet.
- It gets `client.keys`'s protection (mode `0640`, group `wazuh`), because it
  has `client.keys`'s power. A process that can rewrite the key already owns the
  agent. Its owner is the agent user that writes it (`wazuh:wazuh`), while the
  packaged `client.keys` is `root:wazuh`.
- It must stay writable by the unprivileged agent user: every rotation is
  performed by the running daemon, after the privilege drop.

**Agents enrolled before the 5.0 upgrade.** The secret is only ever issued in an
`/enroll` response, and an agent that is already enrolled has no way to ask for
one: the manager refuses an enrollment whose `key_hash` matches an agent it
already knows, and omitting the hash re-registers the agent under a new id. Such
an agent keeps working on the key it holds, but the upgrade removes its
`authd.pass`, so it has no unattended recovery left. If it is ever removed on the
manager, register it again with
[`wazuh-agent-auth --force-enroll`](README.md#enrolling-or-re-pointing-an-agent).

The agent only discards an identity when the manager explicitly says it is
unknown. Any other authentication failure — a clock outside the manager's
accepted window, an enrollment key that has not synced to the node serving the
request, or a response whose failure class cannot be read — is retried with the
existing credential. A credential the manager has judged and refused stops the
retry loop instead of repeating for ever.

#### Moving an agent to another manager or CA

Use [`wazuh-agent-auth`](README.md#enrolling-or-re-pointing-an-agent): `--certs-only` when the
same deployment rotated its certificate authority or changed its address, `--force-enroll` for a
deployment that has never seen this agent.

The bootstrap that runs at first start does not repeat once the agent holds a trust anchor or an
identity, so editing these files by hand does not move an agent.

#### agent_address

Agent's IP address to use for enrollment (overrides auto-detected address).

- **Default value:** None. The request carries no address, and the manager registers `any`, or the
  connection's source address when its `<auth><use_source_ip>` is enabled
- **Allowed values:** Valid IPv4 or IPv6 address
- **Note:** Useful when agent has multiple network interfaces. Set together with `use_source_ip`, it wins and
  `use_source_ip` is ignored with a warning.

#### delay_after_enrollment

Delay in seconds after successful enrollment before starting normal agent operations.

- **Default value:** `20`
- **Allowed values:** Positive integer (seconds) from `1` upward
- **Note:** Allows time for manager to process new agent before receiving events; `0` is invalid and rejected by parser
- **Re-enrollment:** applied too when the running agent enrolls again on its own (see
  [After enrollment](README.md#after-enrollment)).
- **Enrollment token:** not applied after an enrollment-token bootstrap. The agent connects at once, and a node that has not loaded the new key yet answers `401 unknown_agent`, which the agent retries with that key for up to `agent.https_unknown_agent_retry` (see [HTTPS Connection Timing](#https-connection-timing)) instead of re-enrolling.

#### use_source_ip

Use agent's source IP address for enrollment instead of configured address.

- **Default value:** `no`
- **Allowed values:** `yes`, `no`
- **Note:** The manager registers the source address of the enrollment connection. Useful for NAT scenarios.
  Ignored, with a warning, when `agent_address` is also set.

#### Removed options

The following options are **no longer used**: `manager_address`, `port`,
`interface_index` (superseded by `<agent><manager>`; the interface for a link-local
IPv6 manager is now the zone id inside `<endpoint>`, e.g.
`<endpoint>[fe80::1%25eth0]:1517</endpoint>`) and `ssl_cipher`,
`server_ca_path`, `agent_certificate_path`, `agent_key_path` (superseded by
`<agent><ssl>`), and `auto_method` (removed outright: enrollment always negotiates
TLS 1.3). A configuration carrying them — e.g. left over from a 4.x
`ossec.conf`, which an in-place upgrade does not rewrite — still starts the
agent normally: each is recognized and logged at `INFO`, not rejected.

### batch

Size and cadence of the accumulator behind the HTTPS `POST /stateless` route. The same size is the ceiling held
for one `/stateful` session.

```xml
<agent>
  <batch>
    <size>1MB</size>
    <interval>10s</interval>
  </batch>
</agent>
```

- **`size`** — Default `1MB`. Positive byte count with the usual suffixes, up to `1GB`.
- **`interval`** — Default `10s`. Positive duration, up to one day.
- **Centralized configuration:** `<batch>` is the only `<agent>` option a group's `agent.conf` can set. A limit
  it names overrides the local one; a limit it leaves out keeps the local value (see
  [Centralized configuration](../agent-management/centralized-configuration.md)).
- **Note:** `size` has to stay under the manager's request-body caps, which the agent cannot see.
  Up to `remoted.auth_max_body_size` (5 MiB by default) an oversized batch is answered `413` and the
  agent splits it and resends smaller without losing events. Above `<remote><https><max_body_size>`
  (10 MiB by default) the manager closes the connection with no response; the agent reads that as a
  network failure, keeps the batch and retries it indefinitely, and no further events leave the
  agent. If this value is raised, raise both manager settings first and keep `size` at or below the
  auth cap. See [remoted's configuration](../remoted/configuration.md#httpsmax_body_size). Because
  `size` counts bytes before compression, it must also stay under the manager's decoded-body cap,
  [`remoted.auth_max_decoded_body_size`](../remoted/configuration.md#remotedauth_max_decoded_body_size)
  (32 MiB by default). `/stateful` sessions are bounded instead by the agent's byte share on the
  manager,
  [`remoted.max_inflight_bytes_per_agent`](../remoted/configuration.md#remotedmax_inflight_bytes_per_agent)
  (128 MiB by default), which is what a vulnerability-detection first sync, sent unsplit, has to
  fit in.

### stats_report

Periodic push of the agent's internal statistics to the manager's `/stats` endpoint.

```xml
<agent>
  <stats_report>
    <enabled>yes</enabled>
    <interval>60s</interval>
  </stats_report>
</agent>
```

- **`enabled`** — Default `no`. Allowed values: `yes`, `no`.
- **`interval`** — Default `60` seconds. Positive duration with the usual suffixes (`60s`, `5m`, `1h`), up to one day (`86400`). `0` is rejected.

### config_report

Periodic push of the agent's effective configuration to the manager's `/config` endpoint.

```xml
<agent>
  <config_report>
    <enabled>yes</enabled>
    <interval>1h</interval>
  </config_report>
</agent>
```

- **`enabled`** — Default `yes`. Allowed values: `yes`, `no`.
- **`interval`** — Default `3600` seconds. Positive duration with the usual suffixes, up to one day (`86400`). `0` is rejected.
- **Note:** The manager relies on this snapshot even when the configuration was never changed, which is why it ships enabled.
- **Where it lands:** the manager indexes the report into `wazuh-agent-config`, one document per agent, with each
  module's configuration under `wazuh.agent.configuration.content.<module>`.
- **Anti-tampering:** on every agent except Windows the `agent` module carries the effective
  [`<anti_tampering><package_uninstallation>`](#package_uninstallation) value (`yes` or `no`, after the group's
  `agent.conf` is applied), at `wazuh.agent.configuration.content.agent.package_uninstallation.package_uninstallation`.
  The option name appears twice because that is how the agent nests it; the other sections it reports sit under
  their own section name.
- **Credentials:** The report keeps the key of an inline credential but shows its value as `*****`: `access_key` and `secret_key` (aws-s3), `api_token` (github), `client_secret` (office365), `secret_value` (ms-graph), `application_key` and `account_key` (azure-logs). A credential that is not set is left out. Paths to a file holding a credential, such as `client_secret_path`, `auth_path` or `credentials_file`, are reported as they are. Free-text options, such as a `command` line, are reported verbatim, so don't put credentials in them. To report the credentials in clear, set `wazuh_modules.unmask_credentials=1` in `local_internal_options.conf` (see [Common Internal Options](../../configuration/agent/README.md#common-internal-options)); the same values then also appear in the index.

---

## Client Buffer Configuration (`<client_buffer>`)

Removed in 5.0.0: buffering and pacing belong to the HTTPS transport's
accumulator, configured under `<agent><batch>`. The section is still accepted
and ignored, with the `INFO` line `'client_buffer' is no longer used and will be ignored. Event batching is
configured under <agent><batch>.`

---

## Anti-Tampering Configuration (`<anti_tampering>`)

Protects the agent package against uninstallation.

**Platform:** Linux agents installed from a DEB or RPM package: their uninstaller enforces it. Windows
agents do not know the section, and a configuration holding it is invalid there.

**Where to set it:** the agent's local `ossec.conf`, or the group's `agent.conf` inside an
`<agent_config os="Linux">` block (see [Centralized configuration](../agent-management/centralized-configuration.md)).
A value in the group's `agent.conf` wins over the local one. A commented-out block counts as absent.

**To turn it off:** set `package_uninstallation` to `no`, or remove the block. The section has no other
option: any other child, `<disabled>` included, makes the configuration invalid.

### package_uninstallation

Prevent agent package uninstallation.

- **Default value:** `no`
- **Allowed values:** `yes`, `no`
- **Behavior:** When `yes`, removing the package (`apt remove`, `yum remove`, ...) is refused unless it is
  validated against the Server API with the `VALIDATION_HOST` and `VALIDATION_TOKEN` (or
  `VALIDATION_LOGIN`) variables, from the environment or `etc/uninstall_validation.env`, owned by root
  and with mode 0600. The package deletes that file once the agent is removed.

---

## Internal Options

Additional client settings can be configured in the internal options file.

**Configuration file:** `/var/ossec/etc/local_internal_options.conf` (recommended) or `/var/ossec/etc/internal_options.conf`

**Note:** Modify `local_internal_options.conf` instead of `internal_options.conf` to preserve settings across upgrades.

### General Settings

```ini
# Debug level of wazuh-agentd and wazuh-agent-auth (0=no debug, 1=basic, 2=verbose; default: 0)
agent.debug=0

# Apply the group's shared agent.conf (0=no, 1=yes, default: 1)
agent.remote_conf=1

# Seconds between rewrites of var/run/wazuh-agentd.state (0-86400, 0 disables the file, default: 5)
agent.state_interval=5
```

On Windows, `wazuh-agentd` and the modules run inside the agent service, whose debug level is
`windows.debug` (`0`-`2`, default `0`) instead of `agent.debug`.

### HTTPS Connection Timing

These control the agent's half of the HTTPS timing contract with the manager. Each one pairs with
a manager-side deadline, so they should be changed together with the corresponding
`remoted.*` option rather than on their own — see
[remoted configuration](../remoted/configuration.md#https-agent-server-remoted_module) for the
manager half, and
[connection timing tuning](../remoted/timing-tuning.md) for which pairs must move together and
what measurably breaks when only one does.

An attempt count is the **total** number of tries, not retries after the first: `1` means "send
once, never retry". Only retryable failures and back-pressure (`503`) consume an attempt;
authentication failures, permanent errors and version rejections stop immediately. A step's worst
case is therefore about `attempts × timeout` plus the jittered backoff between tries — check that
figure against `<global><agents_disconnection_time>` before raising either.

```ini
# Per-request budget for /control, /stateless, /stats and /config, in
# milliseconds (default: 10000, range 1000-600000). Covers DNS, TCP, TLS and
# transfer -- there is no separate connect or handshake timeout. It does not
# apply to /enroll, which has its own budget below.
agent.https_request_timeout=10000

# Per-request budget for POST /enroll, in milliseconds (default: 35000,
# range 1000-600000). It applies to every enrollment the agent sends: the
# first-boot token bootstrap, wazuh-agent-auth, and re-enrollment. All of them
# read it from internal_options.conf / local_internal_options.conf in the
# installation directory, so an override in local_internal_options.conf holds
# for each. It has to stay above what the manager still spends on the request
# -- remoted's http_request_timeout (30 s by default) -- so the agent receives
# the manager's answer instead of abandoning an enrollment that is applied
# anyway. Below 30000 the agent logs a warning once.
agent.https_enroll_timeout=35000

# Per-request budget for large transfers: /stateful and both POST /download
# kinds, config and WPK (default: 90000, range 1000-3600000)
agent.https_stateful_timeout=90000

# Retry backoff, full jitter: the delay before attempt n is uniform in
# [0, min(cap, base * 2^n)], reset on success, tracked per stream.
# Base in milliseconds (default: 1000, range 100-60000); cap in
# milliseconds (default: 60000, range 1000-3600000)
agent.https_backoff_base=1000
agent.https_backoff_cap=60000

# Retry cadence for Startup after the manager rejects the agent's version,
# in seconds (default: 60, range 1-86400)
agent.https_rejected_retry_interval=60

# How long a 401 unknown_agent (a manager node that has not synced this
# agent's key yet) is retried with the current credential before
# re-enrolling, in milliseconds (default: 30000, range 1000-600000). An
# attempt started just before the end still runs to its request timeout.
agent.https_unknown_agent_retry=30000

# Compress request bodies with zstd (default: 1, range 0-1). On a 415 the
# agent retries once uncompressed and stops compressing for the rest of the run;
# see the remoted timing-tuning page for the manager-side switch.
agent.https_compression_enabled=1

# Largest WPK accepted by a remote_upgrade download, in bytes
# (default: 209715200 = 200 MiB, range 1048576-2147483647)
agent.https_wpk_max_download_bytes=209715200

# Largest shared configuration (merged.mg) accepted from the manager, in bytes,
# once decompressed (default: 1073741824 = 1 GiB, range 1048576-2147483647).
# A larger one is not applied: see "Size limits" in the agent groups page.
# In a cluster, workers do not get a merged.mg over 1 GiB from the master.
agent.https_config_max_download_bytes=1073741824

# Per-stream retry budgets, total tries (range 1-64)
agent.https_control_attempts=4
agent.https_stateless_attempts=5
agent.https_stateful_attempts=5
agent.https_download_attempts=2

# Consecutive undeliverable /control steps before event producers pause;
# one deliverable step releases the pause (default: 2, range 1-1000)
# Undeliverable means unreachable, a rejected key, a rejected version or connections the
# manager refuses with HTTP 403. Answers that
# clear on their own (5xx, 429, 503, 413, 400) are excluded and reset the streak, so
# persistent 503s never reach this threshold. The pause warning names the cause, and is
# logged again if the cause changes while paused, at most once an hour for each cause.
agent.https_producer_pause_threshold=2
```

### Manager Tasks

The manager marks a task (active response, restart, reload, upgrade) as delivered when a `/control`
response carries it, and does not send it again. The agent therefore keeps each task until it can
run it: until its daemons have started, while a reload or restart is in progress, and, except for
active responses, while an upgrade is running.

A changed shared configuration is applied after the tasks that arrived with it or before it, because
applying it reloads the daemons those tasks are handed to. When the agent starts with tasks waiting
and the manager reports a different configuration, it starts with the configuration it already has,
runs the tasks, and then applies the new configuration. With `<auto_restart>` disabled, that new
configuration is written to disk and takes effect at the next restart, as for any configuration
change on a running agent. An agent with no validated configuration on disk, such as a new
installation, applies the configuration first.

```ini
# Longest a task waits for the agent to be ready to run it before it is
# dropped and counted as failed, and longest a changed shared configuration
# waits for those tasks (or for a restart or reload still in progress)
# before it is applied anyway. On Windows, where applying it restarts the
# agent, tasks still waiting then are dropped as failed; on Linux and macOS
# they keep waiting, each up to its own limit. An upgrade in progress holds
# the configuration until it finishes, and the wait for the tasks counts from
# then. In seconds (default: 300, range 60-3600).
agent.https_config_defer_max=300
```
### How the agent handles each answer

`/control`, `/stateless`, `/stateful` and `POST /download` go through the same retry loop. It
classifies each answer, retries the retryable ones with the backoff above up to the stream's
budget (`agent.https_*_attempts`), and hands the last answer back to the stream. `POST /enroll`
follows its own rules (see [Re-enrollment](#re-enrollment)).

| Answer | Retry loop | Afterwards |
|---|---|---|
| No HTTP status (timeout, connect, DNS or TLS failure), or a `2xx` whose body cannot be decoded | Retried with backoff | `/stateless` keeps the batch. On `/control` it counts toward pausing the event producers (`agent.https_producer_pause_threshold`). |
| `2xx` | Done, backoff reset | - |
| `401` | One immediate retry with a fresh token, after correcting the clock from the manager's `Date` header if it is skewed. A second `unknown_agent` is retried with the current credential for `agent.https_unknown_agent_retry`; if it persists, every stream pauses and the agent re-enrolls. Any other class is logged as an `ERROR` and the identity is kept. | `/stateless` keeps the batch and backs off. On `/control` it counts toward the producer pause. |
| `429`, `503` | Retried; each wait is the longer of `Retry-After` and the backoff | `/stateless` keeps the batch. |
| `403`, `426`, `500`, `502`, `504` and any other `5xx` | Retried with backoff | `/stateless` keeps the batch. A `403` or `426` usually comes from an intermediary (proxy, WAF, load balancer) or, on `POST /download`, from a group change the node has not applied yet. |
| `404` | Not retried | `/stateless` keeps the batch. `/control` logs one `ERROR` naming the request target: `<endpoint>` and the manager's global prefix disagree. |
| `409` | Not retried | On `/control` the version is rejected: Startup is retried every `agent.https_rejected_retry_interval` and it counts toward the producer pause. |
| `413` | Not retried | `/stateless` splits the batch and sends it again. A single event that still gets `413` is dropped and counted. |
| `415` | One immediate retry without compression; compression stays off on the agent for the rest of the run | - |
| `3xx` (redirects are not followed) and any other `4xx` (`400`...) | Not retried | `/stateless` drops the batch: the same bytes cannot succeed. It keeps it when the agent ID changed while the batch was in flight. |

`/stateful` passes the final status and body to the module that built the session, which decides
what to do (see the sync protocol's [result handling](../utils/sync-protocol/lifecycle.md)). A
`/stateful` session built for an agent ID or a cluster name the agent no longer has is not sent at
all: the module gets no answer (`0`) and builds it again on its next cycle.

### Enrollment Retry

Not part of the HTTPS request path, but it bounds how long the agent can be held up before it
next talks to the manager.

```ini
# Enrollment retry ramp, shared by the initial-enrollment loop and the
# https_client re-enrollment loop: the delay grows by <delta> seconds after
# each failed attempt, up to <max>. Both loops read these same two options,
# so they cannot drift apart. Delta in seconds (default: 5, range 1-3600);
# max in seconds (default: 60, range 1-86400).
agent.enrollment_retry_delta=5
agent.enrollment_retry_max=60
```

Both values are resolved once, when the agent starts, and the loops use the resolved value for the
life of the process. Editing either one on a running agent has no effect until it restarts, and an
out-of-range value refuses the start rather than terminating the agent later, at its first failed
re-enrollment.

### Stateful Sync Cycle

```ini
# Most stateful sync sessions (blocks) one FIM, SCA or Syscollector sync cycle
# sends (default: 50, range 1-1000). Each block is bounded by <agent><batch><size>.
agent.sync_max_blocks_per_cycle=50
```

Whatever is still queued after the last block waits for the module's next synchronization interval,
so one cycle carries at most about `sync_max_blocks_per_cycle × <batch><size>` (about 50 MiB with the
defaults). A first synchronization larger than that, such as the Windows registry baseline, takes
several intervals to reach the indexer, and items queued after it wait their turn. Syscollector's
vulnerability detection sync is bounded too, but it has no byte budget, so its first block already
carries everything queued. FIM's recovery resync (after an agent ID change or a failed integrity check)
queues every entry while it holds the scan locks and sends them after releasing them, in one cycle with
this same limit; if entries are left, it logs that they will be sent in the next synchronization. The
value is read once, when the agent starts.

### Buffer Settings

```ini
# Warning level for buffer usage percentage (1-100, default: 90)
agent.warn_level=90

# Normal level for buffer usage percentage (0 to agent.warn_level - 1, default: 70)
agent.normal_level=70

# Seconds the buffer must stay full before the agent reports flooding (1-600, 0 uses the default, default: 15)
agent.tolerance=15
```

### Log Rotation Settings

```ini
# Compress rotated logs (0=no, 1=yes, default: 1)
monitord.compress=1

# Days to keep rotated logs (0-500, default: 31)
monitord.keep_log_days=31

# Seconds to wait after midnight before the daily rotation (0-600, default: 10)
monitord.day_wait=10

# Log file size in MB that triggers a rotation (0-4096, 0 = no size-based rotation, default: 512)
monitord.size_rotate=512

# Maximum number of rotations per day (1-256, default: 12)
monitord.daily_rotations=12

# Enable automatic log rotation (0=no, 1=yes, default: 1)
monitord.rotate_log=1
```

---

## Configuration Examples

### Basic Client Configuration

Single manager, standard settings:

```xml
<agent>
  <manager>
    <endpoint>10.0.0.10:1517</endpoint>
  </manager>
  <config-profile>webserver,production</config-profile>
  <notify_time>60</notify_time>
  <auto_restart>yes</auto_restart>
</agent>
```

### Auto-Enrollment Configuration

Automatic agent registration:

```xml
<agent>
  <enrollment>
    <enabled>yes</enabled>
    <agent_name>web-server-prod-01</agent_name>
    <groups>webservers,production</groups>
  </enrollment>
  <manager>
    <endpoint>manager.example.com:1517</endpoint>
  </manager>
</agent>
```

Enrollment dials the address/port from `<manager>` above (and, if configured,
presents the TLS material from `<ssl>`) — there is no separate
`manager_address`/`port` to set under `<enrollment>` any more.

### Client Buffer Configuration

High-volume environment:

```xml
<agent>
  <batch>
    <size>10MB</size>
    <interval>5s</interval>
  </batch>
</agent>
```

### Anti-Tampering Configuration

Maximum protection (Linux only):

```xml
<anti_tampering>
  <package_uninstallation>yes</package_uninstallation>
</anti_tampering>
```

### Complete Agent Configuration

Full example with all sections:

```xml
<ossec_config>
  <agent>
    <manager>
      <endpoint>manager1.example.com:1517</endpoint>
    </manager>
    <config-profile>webserver,production,linux</config-profile>
    <notify_time>60</notify_time>
    <auto_restart>yes</auto_restart>
    <enrollment>
      <enabled>yes</enabled>
      <groups>webservers,production</groups>
    </enrollment>
  </agent>

  <anti_tampering>
    <package_uninstallation>yes</package_uninstallation>
  </anti_tampering>

  <logging>
    <log_format>plain</log_format>
  </logging>
</ossec_config>
```

---

## Deprecated Options

### disable-active-response

**DEPRECATED:** The `<disable-active-response>` tag within `<agent>` is parsed (`yes` or `no`; any other value is a
configuration error).

- **Behavior on Linux and macOS:** no effect.
- **Behavior on Windows:** with `yes`, the current code drops every active-response task the manager sends (logged at
  debug level as `https_client: active_response task <id> dropped: execd queue not available.`) and does not expire
  active-response timeouts. Do not set it on Windows agents.
- **Note:** Active response behavior is controlled by the active-response module configuration, not by this client-side setting
- **Recommendation:** Remove from configuration; use `<active-response><disabled>` in the active-response module instead

### Other legacy tags under `<agent>`

Accepted so an old configuration still starts:

| Tag | Behavior |
|---|---|
| `<server-ip>`, `<server-hostname>` | Still read as a manager address (port `1517`, the default prefix), with the warning `The <server-ip> tag is deprecated, please use <manager><endpoint> instead.`. `<server-ip>` must be an IP address; a `<server-hostname>` holding `/` is rejected |
| `<local_ip>` | No effect; warns `The <local_ip> tag has no functionality, so it will have no effect.` |
| `<force_reconnect_interval>` | No effect; warns `Deprecated option 'force_reconnect_interval' is not longer available.` |

---

## See Also

- [Client Module](README.md) - Module overview and architecture
- [Remoted Configuration](../remoted/configuration.md) - Manager-side agent listener configuration
- [Centralized Configuration](../agent-management/centralized-configuration.md) - Group-based configuration
- [Enrollment lifecycle](../authd/enrollment-lifecycle.md) - Agent registration, end to end
